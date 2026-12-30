"""Vless protocol parser.

Format: ``vless://UUID@HOST:PORT?QUERY_PARAMS#REMARK``

Parsed with :func:`urllib.parse.urlparse` and
:func:`src.parsers.base.parse_qs_single`.

Query param mapping (see :class:`src.parsers.base.Config`):

==============  ====================  ==========================================
Param           Config field          Notes
==============  ====================  ==========================================
``type``        ``network``           tcp / ws / grpc / h2 (default ``"tcp"``);
                                       ``http`` is the same transport as ``h2``
``security``    ``security``          tls / reality / none (default ``"none"``)
``path``        ``path``              URL-decoded
``host``        ``host``
``sni``         ``sni``
``alpn``        ``alpn``
``fp``          ``fp``                fingerprint
``pbk``         ``pbk``               reality public key
``sid``         ``sid``               reality shortId
``flow``         ``flow``
``insecure``    ``tls_insecure``      also ``allow_insecure`` / ``allowinsecure``
``pinSHA256``   ``certificate_pin``   also ``pin_sha256`` / ``pin-sha256``
``encryption``  —                     always ``"none"`` for vless; ignored
``headerType``  ``header_type``       TCP header obfuscation: ``http`` is
                                       expressed, anything else is withheld
===============  ====================  ==========================================
"""

from __future__ import annotations

import logging
from typing import ClassVar
from urllib.parse import quote, urlparse

from src.parsers.base import (
    _ALLOWED_SECURITIES,
    _UUID_RE,
    BaseParser,
    Config,
    _rewrite_userinfo,
    _safe_unquote,
    extract_remark,
    is_known_tcp_header_type,
    is_valid_host,
    normalize_tcp_header_type,
    normalize_transport,
    parse_qs_single,
    tls_verification_from_query,
)

logger = logging.getLogger(__name__)


class VlessParser(BaseParser):
    """Parser for ``vless://`` links (URL with query params)."""

    protocol: ClassVar[str] = "vless"

    def parse(self, link: str) -> Config | None:
        """Parse a ``vless://`` link into a :class:`Config`.

        Returns ``None`` if the link is malformed or missing required parts
        (UUID, host, port).
        """
        try:
            stripped = link.strip()
            if not stripped.lower().startswith("vless://"):
                return None

            parsed = urlparse(stripped)
            # Percent-decode before validating: some sources percent-encode the
            # uuid (``%31%31…``), and an encoded uuid failed the _UUID_RE check
            # below and dropped the link.  Same treatment as the trojan /
            # hysteria2 / tuic credentials.  A whitespace-only userinfo still
            # fails the emptiness check after decoding+stripping.
            decoded_uuid = _safe_unquote(parsed.username or "")
            uuid = decoded_uuid.strip()
            host = parsed.hostname
            port = parsed.port
            if not uuid or not host or port is None:
                return None
            if not is_valid_host(host):
                return None
            # A trailing ":garbage" userinfo means the link is malformed —
            # silently keeping the username part would publish a config whose
            # credential was truncated.
            if parsed.password is not None:
                return None
            # raw_link is published verbatim, so a normalized uuid must be
            # written back into it: otherwise the subscriber's client sends
            # the original "%20" tail the probe never tested.
            userinfo = parsed.username or ""
            userinfo_changed = uuid != decoded_uuid
            if userinfo_changed:
                userinfo = quote(uuid, safe="")
            # Explicit port range check (defence in depth). CPython's urlparse
            # raises for out-of-range ports, but relying on that is implicit
            # and fragile; vmess validates the range explicitly, so we do too.
            if not (1 <= port <= 65535):
                return None
            # A vless userinfo must be a valid UUID (8-4-4-4-12 hex, hyphens
            # optional). Same regex as is_garbage_config — a non-UUID userinfo
            # is malformed and would be filtered as garbage downstream anyway,
            # so rejecting it here is safe and matches the documented contract.
            if not _UUID_RE.match(uuid):
                return None

            query = parse_qs_single(parsed.query)

            def _clean(key: str) -> str | None:
                raw = query.get(key)
                return raw.strip() if raw and raw.strip() else None

            network = (query.get("type") or "").strip().lower() or "tcp"
            security = (query.get("security") or "").strip().lower() or "none"
            if security not in _ALLOWED_SECURITIES:
                logger.warning(
                    "vless: unsupported security %r on %s — link dropped.",
                    security,
                    host,
                )
                return None
            # Transport: `http` here is the v2rayN spelling of the HTTP/2
            # transport (same thing as `h2`), NOT the TCP header obfuscation
            # that `headerType=http` asks for. normalize_transport folds both
            # spellings onto one name and refuses anything no writer or probe
            # can express (legacy kcp, a typo) — with a logged reason, instead
            # of parsing a config that is dropped by a later stage.
            normalized_network = normalize_transport(network)
            if normalized_network is None:
                logger.warning(
                    "vless: unsupported transport %r on %s — link dropped.",
                    network,
                    host,
                )
                return None
            network = normalized_network
            # ``headerType`` picks an obfuscation of the plain-TCP stream; it is
            # not a transport. It is stored, not discarded: ``headerType=http``
            # (``type=tcp``) is the standard HTTP request obfuscation both
            # writers express, any other value is kept in the dedup identity
            # and refused at publication with an explicit reason (see
            # normalize_tcp_header_type / transport_verdict). Only the
            # ``headerType`` key is read: in a vless link ``type`` names the
            # transport, and feeding it in here would turn every `?type=tcp`
            # into a header field.
            header_type = normalize_tcp_header_type(
                query.get("headertype"),
                network=network,
            )
            if header_type and not is_known_tcp_header_type(header_type):
                logger.warning(
                    "vless: unknown TCP headerType %r on %s — kept, but the "
                    "config will not be published (no writer can express it).",
                    header_type,
                    host,
                )
            # allowInsecure / pinSHA256 are read, exactly like every other
            # protocol, and the L3 policy acts on them
            # (:data:`src.parsers.base.INSECURE_L3_POLICY`): the Xray probe
            # refuses a config that asks to skip verification, so under the
            # shipped `xray_drop_unsupported: true` such a link is reported
            # "unsupported" and dropped, and neither twin publishes it. Reading
            # it here is what makes that decision protocol-independent — left
            # unread, the same server reached through a vless link was published
            # (and told the client to skip verification) while the identical
            # vmess link was dropped. `certificate_pin` is the supported way to
            # accept a self-signed endpoint. See SECURITY.md.
            tls_insecure, certificate_pin = tls_verification_from_query(query)
            return Config(
                protocol=self.protocol,
                address=host,
                port=port,
                uuid_or_password=uuid,
                network=network,
                security=security,
                header_type=header_type,
                path=((query.get("path") or query.get("servicename")) or "").strip()
                or None,
                host=_clean("host"),
                sni=_clean("sni"),
                alpn=_clean("alpn"),
                fp=_clean("fp"),
                pbk=_clean("pbk"),
                sid=_clean("sid"),
                flow=_clean("flow"),
                tls_insecure=tls_insecure,
                certificate_pin=certificate_pin,
                remark=extract_remark(parsed.fragment),
                raw_link=_rewrite_userinfo(stripped, userinfo)
                if userinfo_changed
                else stripped,
            )
        except Exception:
            # Never raise on malformed input — fail soft to None.
            return None
