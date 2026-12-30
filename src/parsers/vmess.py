"""Vmess protocol parser.

Format: ``vmess://BASE64(JSON)`` — the payload after the scheme is
base64-encoded JSON describing the server.  An optional ``#remark`` fragment
may follow the payload (``vmess://BASE64#remark``); it is used as the display
name when the JSON ``ps`` field is empty.  A ``?query`` part is tolerated too
(``vmess://BASE64?allowInsecure=1``): the base64 alphabet has no ``?``, so
appending query parameters used to make the strict decode fail and the whole
link was discarded.  The query is kept in ``raw_link`` and is read for the TLS
verification parameters.

JSON field mapping (see :class:`src.parsers.base.Config`):

============  ====================  ==========================================
JSON field    Config field          Notes
============  ====================  ==========================================
``add``       ``address``           server host
``port``      ``port``              coerced with the shared ASCII-digit rule
``id``        ``uuid_or_password``  vmess UUID
``ps``        ``remark``            display name (falls back to ``#remark``)
``net``       ``network``           default ``"tcp"``; ``http`` == ``h2``
``type``      ``header_type``       TCP header obfuscation: ``http`` is
                                    expressed, anything else is withheld
``host``      ``host``              ws Host header / grpc authority
``path``      ``path``              ws path / grpc serviceName
``tls``       ``security``          ``"tls"`` if value is ``"tls"`` else ``"none"``
``sni``       ``sni``
``alpn``      ``alpn``
``fp``        ``fp``                fingerprint
``flow``      ``flow``              xtls-rprx-vision etc.
``aid``       ``alter_id``          alterId; Xray >= 1.8.5 ignores it (AEAD-only)
``scy``       —                     vmess encryption mode; ignored
``v``         —                     version; ignored
============  ====================  ==========================================

TLS verification parameters are read with the shared
:func:`~src.parsers.base.parse_tls_verification_params`, from the payload and
from a ``?query`` tail (the query wins):

======================================  =====================  ==============
Key                                      Config field           Notes
======================================  =====================  ==============
``allowInsecure``/``insecure``/          ``tls_insecure``       JSON ``true``/
``allow_insecure``                                               ``0``/``"1"``
``pinSHA256``/``pin_sha256``/            ``certificate_pin``    colon form or
``pin-sha256``                                                   base64/hex
======================================  =====================  ==============
"""

from __future__ import annotations

import json
import logging
from typing import ClassVar

from src.parsers.base import (
    _TLS_VERIFICATION_KEYS,
    _UUID_RE,
    BaseParser,
    Config,
    _coerce_port,
    cap_remark,
    extract_remark,
    is_known_tcp_header_type,
    is_valid_host,
    normalize_tcp_header_type,
    normalize_transport,
    parse_qs_single,
    parse_tls_verification_params,
    safe_b64decode,
)

logger = logging.getLogger(__name__)


def _json_str_or_none(value: object) -> str | None:
    """Coerce an optional vmess JSON field to ``str | None``.

    The vmess JSON spec says these fields are strings, but panels emit numbers
    freely (``"ps": 2`` for an auto-numbered node, ``"path": 0``).  Storing the
    raw value put a non-``str`` into :class:`Config`, and the first consumer to
    call a string method on it (``is_garbage_config`` does ``remark.upper()``)
    raised, killing the whole pipeline run over a single link.

    ``json.loads`` also accepts ``\\uXXXX`` escapes for lone surrogates
    (``A\\ud800B``), which no downstream ``.encode()`` can serialize. The
    character is **kept**, not stripped: an earlier repair dropped it with
    ``errors="ignore"``, which is not injective — ``"a\\udcffb"`` and
    ``"ab"`` became the same text, so two different servers (different SNI, host
    or path) hashed to one dedup key and one of them was silently dropped. The
    decode is now total (``Config.dedup_key`` encodes with ``surrogatepass``), so
    a surrogate can stay distinct all the way to
    :func:`~src.parsers.base.publish_gate`, which refuses the config from BOTH
    output twins with a reason instead of publishing a mangled one.

    Args:
        value: Raw JSON value (``str``, number, ``None``, ...).

    Returns:
        ``None`` for falsy values (matching the previous ``x or None``), the
        string itself when already a ``str``, else ``str(value)``.
    """
    if not value:
        return None
    return value if isinstance(value, str) else str(value)


def _alter_id(value: object) -> int | None:
    """Coerce a vmess ``aid`` to ``int | None``, garbage included.

    Panels emit ``aid`` as an int, a numeric string or an integral float, and
    anything else at all. Unusable values are IGNORED (``None``) instead of
    dropping the link — the field is optional and a legacy client defaults it.
    ASCII digits only, like the port: ``int()`` happily read "6٤" and "0_64"
    as 64, so two links differing only in a digit spelling shared a value.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, float):
        return int(value) if value.is_integer() and 0 <= value <= 65535 else None
    if isinstance(value, int):
        return value if 0 <= value <= 65535 else None
    if isinstance(value, str):
        text = value.strip()
        if not text.isascii() or not text.isdigit():
            return None
        try:
            number = int(text)
        except ValueError:
            return None
        return number if 0 <= number <= 65535 else None
    return None


def _tls_verification_params(
    obj: dict[str, object],
    link_query: dict[str, str],
) -> tuple[bool | None, str | None] | None:
    """Read ``allowInsecure`` / ``pinSHA256`` from the payload and the query.

    Vmess carried the endpoint as base64 JSON, so these keys were never looked
    at: ``tls_insecure`` stayed empty and the Clash twin emitted
    ``skip-cert-verify: false`` for a server that had explicitly asked to skip
    verification — a config the client then cannot connect to.  Both spellings
    are merged here and handed to the shared parser every other protocol uses.

    The link's ``?query`` wins over the JSON payload: it is the more specific
    of the two for one and the same link.

    This only reaches the PUBLISHED config, never the L3 probe:
    ``xray_probe._stream_settings`` still refuses any config that asks to skip
    verification (fail-closed, unchanged — see SECURITY.md), so such a server
    is recorded "unsupported" and, with the shipped
    ``xray_drop_unsupported: true``, dropped from the run. Reading the flag
    keeps the Clash twin honest for the runs that publish anyway
    (``xray_enabled: false`` / ``xray_drop_unsupported: false``) and for the
    fast-track reparse of an already published subscription; the raw link, with
    its original flag, is what reaches subscribers.

    Returns:
        ``(tls_insecure, certificate_pin)``, or ``None`` when a value is
        unparseable or self-contradictory (the link is then dropped, as
        everywhere else).  ``tls_insecure`` stays ``None`` when the link says
        nothing at all, so a plain vmess link keeps hashing exactly like the
        same server reached through vless/trojan.
    """
    params: dict[str, str] = {}
    for key, value in obj.items():
        name = str(key).strip().lower()
        if name in _TLS_VERIFICATION_KEYS:
            # JSON ``null`` is "no value", not "an unparseable value": panels
            # emit it for an untouched toggle, and stringifying it to "None"
            # made the shared parser reject the whole link over an optional
            # field. Skip it so the endpoint survives like a missing key.
            if value is None:
                continue
            # A PRESENT key is stringified even when its value is falsy: JSON
            # spells "no" as ``false``/``0``, and mapping those to "" made the
            # shared parser reject the value — a link asking for a VERIFIED
            # certificate was dropped.
            params[name] = value if isinstance(value, str) else str(value)
    params.update(
        {
            key: value
            for key, value in link_query.items()
            if key in _TLS_VERIFICATION_KEYS
        },
    )
    if not params:
        return None, None
    try:
        return parse_tls_verification_params(params)
    except ValueError:
        return None


class VmessParser(BaseParser):
    """Parser for ``vmess://`` links (base64-encoded JSON payload)."""

    protocol: ClassVar[str] = "vmess"

    def parse(self, link: str) -> Config | None:
        """Parse a ``vmess://`` link into a :class:`Config`.

        Returns ``None`` if the link is malformed, not vmess, contains
        invalid base64, or holds invalid/missing JSON fields.
        """
        try:
            stripped = link.strip()
            if not stripped.lower().startswith("vmess://"):
                return None

            payload = stripped[len("vmess://") :]
            # ``vmess://BASE64#remark`` occurs in the wild.  The fragment must
            # be removed BEFORE decoding: remark chars are valid base64 and
            # would otherwise be spliced into the stream, breaking the JSON.
            payload, _, fragment = payload.partition("#")
            if not payload:
                return None
            # Same for a ``?query`` tail (``vmess://BASE64?allowInsecure=1``).
            # "?" is not in the base64 alphabet, so the strict decode rejected
            # the payload and the whole link was dropped over an extra
            # parameter. The query is read for the TLS verification flags and
            # stays in raw_link, so nothing is lost on output.
            payload, _, query_str = payload.partition("?")
            if not payload:
                return None
            link_query = parse_qs_single(query_str)

            decoded = safe_b64decode(payload)
            if not decoded:
                return None

            try:
                obj = json.loads(decoded)
            except (json.JSONDecodeError, ValueError):
                return None
            if not isinstance(obj, dict):
                return None

            # JSON field names are case-insensitive here, like the query keys
            # everywhere else (``parse_qs_single`` lowercases): a panel emitting
            # ``"Net": "ws"`` or ``"Host"`` used to lose the transport/host and
            # fall back to ``tcp``/``None`` — a working server silently
            # downgraded. Lower once and read canonically; the TLS helpers
            # already do the same for their keys.
            lowered: dict[str, object] = {}
            for raw_key, raw_value in obj.items():
                if isinstance(raw_key, str):
                    lowered.setdefault(raw_key.strip().lower(), raw_value)

            # ``add``/``id`` must be strings: they feed DNS lookups, the dedup
            # key and the UUID check, so a numeric value means this is not a
            # real vmess payload.  Checked explicitly instead of relying on
            # ``.strip()`` raising into the catch-all below.
            address_raw = lowered.get("add")
            uuid_raw = lowered.get("id")
            if not isinstance(address_raw, str) or not isinstance(uuid_raw, str):
                return None
            address = address_raw.strip()
            port_raw = lowered.get("port")
            uuid = uuid_raw.strip()
            if not address or port_raw is None or not uuid:
                return None
            # An IPv6 ``add`` may be bracketed ("[2001:db8::1]").  Every other
            # parser goes through urlparse/split_host_port, which strip the
            # brackets, so strip them here too: otherwise the dedup key differs
            # from the same server seen via another protocol and getaddrinfo
            # rejects the bracketed form at connect time.
            if address.startswith("[") and address.endswith("]"):
                address = address[1:-1].strip()
                if not address:
                    return None
            if not is_valid_host(address):
                return None
            # A vmess ``id`` must be a valid UUID (8-4-4-4-12 hex, hyphens
            # optional). Rejecting here honours the documented contract
            # ("invalid JSON fields → None") and stops garbage early. Uses
            # the same regex as is_garbage_config for consistency.
            if not _UUID_RE.match(uuid):
                return None

            # ``_coerce_port`` is the shared, ASCII-strict port rule every
            # other protocol uses. The raw ``int()`` here accepted unicode
            # digits ("٤٤٣") and digit separators ("4_43") that no client can
            # dial, and it also silently truncated a float port.
            port = _coerce_port(port_raw)
            if port is None:
                return None

            tls_field = lowered.get("tls")
            # Panels emit "tls", "TLS", "true", "1" — all mean TLS enabled —
            # and "reality" means REALITY, which is not plain TLS: the pbk/sid
            # pair is what makes the handshake work. Reporting it as "none"
            # made the Xray probe build a plain-TCP outbound, so a live
            # REALITY server was probed over the wrong transport and recorded
            # dead, while the Clash twin published an entry with no
            # tls/reality-opts at all.
            tls_value = str(tls_field).strip().lower()
            if tls_value == "reality":
                security = "reality"
            elif tls_value in ("tls", "true", "1"):
                security = "tls"
            else:
                security = "none"

            tls_params = _tls_verification_params(obj, link_query)
            if tls_params is None:
                return None
            tls_insecure, certificate_pin = tls_params

            # Xray-core >= 1.8.5 removed legacy vmess MD5 auth and ignores
            # ``aid`` (the client is AEAD-only; modern servers accept AEAD
            # for the primary UUID regardless of aid). Older cores still
            # need the panel's real value, so it is preserved, not dropped.
            alter_id = _alter_id(lowered.get("aid"))

            def _opt(key: str) -> str | None:
                raw = _json_str_or_none(lowered.get(key))
                if raw is None:
                    return None
                cleaned = raw.strip()
                return cleaned or None

            ps_raw = _json_str_or_none(lowered.get("ps"))

            network = (
                str(_json_str_or_none(lowered.get("net")) or "")
            ).strip().lower() or "tcp"
            # Transport (``net``). ``http`` is the v2rayN spelling of the HTTP/2
            # transport — the same thing as ``h2``, and NOT the TCP header
            # obfuscation, which is the ``type`` field below. normalize_transport
            # folds both spellings onto one name and refuses anything no writer
            # or probe can express (legacy kcp, a typo) with a logged reason,
            # instead of parsing a config a later stage drops.
            normalized_network = normalize_transport(network)
            if normalized_network is None:
                logger.warning(
                    "vmess: unsupported transport %r on %s — link dropped.",
                    network,
                    address,
                )
                return None
            network = normalized_network
            # ``type``/``headerType`` is the TCP header obfuscation, not a
            # transport. It is stored, not discarded: ``net=tcp, type=http`` is
            # the standard HTTP request obfuscation both writers express, and
            # any other value stays in the dedup identity and is refused at
            # publication with an explicit reason (normalize_tcp_header_type /
            # transport_verdict). Rejecting the link over this field dropped
            # working servers, ``type=http`` included.
            header_type = normalize_tcp_header_type(
                _json_str_or_none(lowered.get("headertype"))
                or _json_str_or_none(lowered.get("type")),
                network=network,
            )
            if header_type and not is_known_tcp_header_type(header_type):
                logger.warning(
                    "vmess: unknown TCP headerType %r on %s — kept, but the "
                    "config will not be published (no writer can express it).",
                    header_type,
                    address,
                )

            return Config(
                protocol=self.protocol,
                address=address,
                port=port,
                uuid_or_password=uuid,
                network=network,
                security=security,
                header_type=header_type,
                path=_opt("path") or _opt("servicename"),
                host=_opt("host"),
                sni=_opt("sni"),
                alpn=_opt("alpn"),
                fp=_opt("fp"),
                # REALITY parameters. Panels that emit ``"tls": "reality"``
                # carry the key pair in ``pbk``/``sid`` (sometimes spelled
                # ``publicKey``/``shortId``); without them the config cannot
                # handshake, and publish_gate refuses a reality config that has
                # no usable key.
                pbk=_opt("pbk") or _opt("publickey"),
                sid=_opt("sid") or _opt("shortid"),
                flow=_opt("flow"),
                tls_insecure=tls_insecure,
                certificate_pin=certificate_pin,
                alter_id=alter_id,
                remark=cap_remark(ps_raw)
                if (ps_raw or "").strip()
                else extract_remark(fragment),
                raw_link=stripped,
            )
        except Exception:
            # Never raise on malformed input — fail soft to None.
            return None
