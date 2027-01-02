"""Base parser interface and Config dataclass.

Every parser (vmess, vless, trojan, ss, subscription) implements BaseParser.
Config is the unified internal representation of a proxy server.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import ipaddress
import json
import logging
import re
import unicodedata
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar
from urllib.parse import quote, unquote

from src.utils.net import is_reserved_hostname

logger = logging.getLogger(__name__)


def _normalize_address_key(address: str) -> str:
    """Canonical dedup spelling of a non-IP address (a hostname).

    Hostnames are case-insensitive and a fully-qualified one may carry the
    root's trailing dot (``example.com.``) — both spellings resolve to the
    same host, so they must share one dedup key. The trailing dot used to
    survive, and the same server reached through two spellings was published
    twice. A value that is nothing but dots keeps its original spelling so the
    key never degrades to an empty address.
    """
    text = str(address or "").strip().lower()
    trimmed = text.rstrip(".")
    return trimmed or text


def _dedup_port_value(value: Any) -> int | None:
    """Strict ASCII-digit port coercion for :attr:`Config.dedup_key`.

    ``int()`` accepts unicode digits and digit separators (``"٤٤٣"``,
    ``"4_43"``) that no client can dial, so those spellings hashed exactly
    like the real port. The parsers reject them at parse time
    (:func:`_coerce_port`); this keeps dedup total — and equally strict — for
    hand-built or reloaded :class:`Config` objects. ``None`` means "not a
    clean port", and the caller folds the raw value into the credential hash
    instead of silently using a different number.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, str):
        text = value.strip()
        if not text.isascii() or not text.isdigit():
            return None
        try:
            return int(text)
        except ValueError:
            return None
    return None


@dataclass
class Config:
    """Unified proxy configuration extracted from any protocol link."""

    protocol: str  # vmess / vless / trojan / ss
    address: str
    port: int
    uuid_or_password: str  # uuid for vmess/vless, password for trojan/ss
    # transport
    network: str = "tcp"  # tcp / ws / grpc / h2
    # TCP header obfuscation (vmess ``type`` / ``headerType``, vless/trojan
    # ``headerType``). Normalized by :func:`normalize_tcp_header_type`:
    # ``None`` is plain TCP, ``"http"`` is the one obfuscation the writers
    # can express, and any other value is a header they cannot — the twins
    # refuse such a config with an explicit reason instead of publishing a
    # link whose header nobody reproduced. Kept in the dedup identity: two
    # links that differ only in the header reach different endpoints.
    header_type: str | None = None
    security: str = "none"  # none / tls / reality
    # ws / grpc params
    path: str | None = None  # ws path, grpc serviceName
    host: str | None = None  # ws Host header, grpc authority
    # tls
    sni: str | None = None  # TLS SNI
    alpn: str | None = None  # TLS ALPN
    tls_insecure: bool | None = None
    certificate_pin: str | None = None
    # reality
    fp: str | None = None  # fingerprint (chrome, firefox, etc.)
    pbk: str | None = None  # reality public key
    sid: str | None = None  # reality shortId
    # xtls
    flow: str | None = None  # xtls-rprx-vision
    # shadowsocks specific
    ss_method: str | None = None  # aes-256-gcm, chacha20-ietf-poly1305, etc.
    shadowtls_version: int | None = None
    # vmess specific
    alter_id: int | None = None  # vmess "aid"; ignored by Xray >= 1.8.5
    # hysteria2 specific (salamander obfuscation). Stored so the Clash writer
    # and the sing-box probe can dial an obfs-required server; excluded from
    # is_garbage_config and detect_country inputs by the parsers.
    obfs: str | None = None  # "salamander"
    obfs_password: str | None = None
    # tuic v5 specific. Stored so the Clash writer can express them (Mihomo
    # TuicOption accepts both); Xray cannot dial tuic at all, so only the
    # sing-box probe consumes them — via the raw_link, which carries them.
    congestion_control: str | None = None  # "bbr" / "cubic" / "new_reno"
    udp_relay_mode: str | None = None  # "native" / "quic"
    # hysteria2 port-hopping range (e.g. "443-500" or "443,8443"). The Config
    # port holds the first port clients dial; the full spec selects the
    # endpoint, so it is part of the dedup hash (see dedup_key). Stored
    # explicitly instead of reparsing raw_link so authority-range and mport
    # forms survive _collapse_port_hopping.
    hopping_port_range: str | None = None
    # metadata
    remark: str = ""  # server display name (from # fragment or ps field)
    raw_link: str = ""  # original link for output generation
    # validation results (filled by validators, not parsers)
    latency_ms: float | None = None
    country: str | None = None
    is_alive: bool | None = None
    # source metadata (filled by the parsing stage)
    source_name: str | None = None
    source_file: str | None = None
    source_default_country: str | None = None
    # Xray probe bookkeeping (filled by xray_probe validator)
    xray_was_checked: bool | None = None
    xray_attempt_successes: int | None = None
    xray_attempts_per_config: int | None = None
    xray_proxy_successes: int | None = None
    xray_proxy_checks: int | None = None
    # Why a config ended with no verdict (timeout, budget, startup, ...).
    xray_no_verdict_reason: str | None = None
    # quality / health bookkeeping (filled by quality filter / health history)
    quality_score: float | None = None
    quality_block_reason: str | None = None
    health_record: dict[str, Any] | None = None

    @property
    def dedup_key(self) -> tuple[str, str, int, str]:
        """Key for deduplication: (protocol, address, port, cred_hash).

        Different protocols or credentials on the same address:port are
        independent configs (e.g. VLESS + Trojan on one server, or two user
        accounts with different uuid/password on the same node).  The protocol
        and credential hash are both part of the key so they are never merged:
        collapsing distinct credentials silent-dropped working configs (e.g. an
        alive uuid next to a dead one on the same node). For REALITY the ``pbk``
        identifies the endpoint and is included in the hash, so several
        independent Reality endpoints still sharing one address:port survive.

        The transport fields (``network``, ``header_type``, ``path``,
        ``host``, ``sni``, ``alpn``, ``fp``, ``sid``, ``flow``,
        ``alter_id``) are part of the hash too: two links that share a
        credential but reach different endpoints over it — a different ws
        path, a different TCP header obfuscation, a different SNI, a
        different REALITY shortId — are different servers, and collapsing
        them kept only whichever arrived first.  The same holds for
        hysteria2's ``obfs``/
        ``obfs_password``: an obfs-required server and the bare endpoint behind
        the same address:port are not interchangeable, so both fields are
        hashed as well.  Only presentation metadata (``remark``, ``raw_link``)
        and validation bookkeeping stay out of the key, so the same link from
        several sources still dedups.

        Hostnames are case-insensitive and an IPv6 literal has many textual
        spellings, so the address is normalised (lowercased; IPv6 collapsed)
        before it enters the key - otherwise ``Example.COM`` and
        ``example.com`` (or two spellings of one IPv6 literal) would survive
        as duplicates.
        """
        address = str(self.address or "")
        try:
            address_key = str(ipaddress.ip_address(address.strip().strip("[]")))
        except ValueError:
            address_key = _normalize_address_key(address)

        # Credential identity distinguishes configs on the same node: the
        # user credential (uuid/password), the transport/tls/reality fields
        # that select the endpoint behind address:port, and the shadowsocks
        # method.  Hashing keeps the key short and avoids echoing secrets
        # into the (sometimes logged) key.  Fields are length-prefixed
        # instead of joined with a plain separator: a "\x00" is impossible
        # inside the encoded field value but was plausible inside a raw
        # credential ("%7C" == "|"), so "a|b"+"c" and "a"+"b|c" used to
        # collide. host/sni go through the same normalization as the address
        # (lowercased, trailing root dot dropped) — the same endpoint spelled
        # differently is one config.
        def _part(value: Any) -> str:
            # The length prefix must be emitted for an EMPTY value too. An
            # empty field used to contribute a zero-length string, so the
            # prefix protected only non-empty fields: host="a.com", sni=None
            # hashed exactly like host=None, sni="a.com" (and path="/ws" with
            # host=None like path=None with host="/ws"), because an empty
            # neighbour simply vanished instead of anchoring a field boundary.
            # deduplicate() then dropped a distinct live endpoint. Always
            # anchoring the boundary keeps every field position observable.
            part = str(value or "")
            return f"{len(part)}\x00{part}"

        # security/network are case-insensitive ("TLS" == "tls"); UUID hex
        # is case-insensitive per RFC 4122 but passwords are not — lower
        # the credential only for UUID-based protocols.
        protocol_lc = str(self.protocol or "").strip().lower()
        if protocol_lc == "hy2":
            protocol_lc = "hysteria2"
        security_norm = str(self.security or "").strip().lower()
        network_norm = (
            normalize_transport(self.network) or str(self.network or "").strip().lower()
        )
        # The TCP header obfuscation is part of the endpoint: the same
        # credential behind ``type=none`` and ``type=http`` reaches two
        # different servers, and collapsing them dropped whichever arrived
        # second (the surviving link is the one every client then dials).
        header_type_norm = str(self.header_type or "").strip().lower()
        ss_method_norm = str(self.ss_method or "").strip().lower()
        if ss_method_norm == "chacha20-poly1305":
            ss_method_norm = "chacha20-ietf-poly1305"
        sid_norm = str(self.sid or "").strip().lower()
        uuid_part = str(self.uuid_or_password or "")
        if protocol_lc in ("vless", "vmess"):
            uuid_part = uuid_part.strip().lower()
        elif protocol_lc == "tuic" and ":" in uuid_part:
            # TUIC v5 is ``UUID:PASSWORD``: the UUID hex is case-insensitive
            # (RFC 4122) but the password is not, so only the head is lowered.
            # The head is lowered only when it really is a UUID — a v4 token is
            # opaque (colons allowed) and folding its case would merge two
            # genuinely different credentials.
            tuic_uuid, _, tuic_password = uuid_part.partition(":")
            if _UUID_RE.match(tuic_uuid.strip()):
                uuid_part = f"{tuic_uuid.strip().lower()}:{tuic_password}"

        def _all_csv(value: object) -> list[str]:
            seen: dict[str, None] = {}
            for part in str(value or "").replace(";", ",").split(","):
                # _normalize_address_key, not plain lower(): a hostname keeps
                # its meaning without a trailing root dot, so "a.com" and
                # "a.com." are one endpoint and used to hash as two.
                cleaned = _normalize_address_key(part)
                if cleaned:
                    seen.setdefault(cleaned, None)
            return list(seen)

        def _first_csv(value: object) -> str:
            for part in str(value or "").replace(";", ",").split(","):
                cleaned = _normalize_address_key(part)
                if cleaned:
                    return cleaned
            return ""

        # h2 is the one transport whose ``host`` is a LIST rather than a single
        # header (Mihomo ``h2-opts.host`` is an array, and Xray's old h2
        # transport took ``host`` as one too). Hashing only its first member
        # collapsed two configs that differ solely in their second host — two
        # different endpoints behind one address:port, one of them silently
        # dropped. Every other transport takes a single value, so the first
        # member remains the right key there.
        if network_norm == "h2":
            host_norm = ",".join(sorted(_all_csv(self.host)))
        else:
            host_norm = _first_csv(self.host)
        sni_norm = _first_csv(self.sni)
        alpn_values = [
            part.strip()
            for part in str(self.alpn or "").replace(";", ",").split(",")
            if part.strip()
        ]
        # ALPN is a set of tokens, and the order clients negotiate them in is
        # irrelevant: "h2,http/1.1" and "http/1.1,h2" are one endpoint and used
        # to hash differently, so the same config from two sources survived
        # deduplicate() twice. Sorted + de-duplicated is the canonical form.
        alpn_norm = ",".join(sorted(dict.fromkeys(alpn_values)))
        insecure_part = (
            "true"
            if self.tls_insecure is True
            # ``None`` ("the link said nothing") and ``False`` ("the link asks
            # for a verified chain") are one verified endpoint: the URL-shaped
            # parsers store ``None`` for a plain link while hysteria2/tuic and
            # the password core store ``False``, so keeping them apart
            # published ``vless://u@h:443`` and ``vless://u@h:443?insecure=0``
            # twice. Only an explicit bypass splits the key.
            else "false"
            if self.tls_insecure is False or self.tls_insecure is None
            else f"invalid:{type(self.tls_insecure).__name__}:{self.tls_insecure}"
        )
        pin_raw = str(self.certificate_pin or "").strip()
        pin_norm = parse_certificate_pin(pin_raw) if pin_raw else None
        pin_part = pin_norm or (f"invalid:{pin_raw.lower()}" if pin_raw else "")
        shadowtls_version = self.shadowtls_version
        if protocol_lc == "shadowtls" and shadowtls_version is None:
            shadowtls_version = 3
        congestion = str(self.congestion_control or "").strip().lower()
        udp_relay = str(self.udp_relay_mode or "").strip().lower()
        if protocol_lc == "tuic":
            congestion = congestion or "cubic"
            udp_relay = udp_relay or "native"
        # Hysteria2 port-hopping range selects the endpoint: two links
        # that differ only by mport / authority range must not collapse.
        # The parser stores the merged spec in hopping_port_range; older
        # Configs (or hand-built ones) fall back to raw_link parsing so the
        # same links still separate. A spec with no range and no list (a single
        # port) is not hopping at all and stays out of the key.
        hopping_part = str(self.hopping_port_range or "").strip()
        if not hopping_part and protocol_lc == "hysteria2":
            try:
                _raw = str(self.raw_link or "")
                _no_frag = _raw.split("#", 1)[0]
                _qs = _no_frag.split("?", 1)[1] if "?" in _no_frag else ""
                _mport = str(parse_qs_single(_qs).get("mport") or "").strip()
                _authority: str = (
                    _no_frag.split("://", 1)[1] if "://" in _no_frag else _no_frag
                )
                _authority = _authority.split("?", 1)[0]
                if "@" in _authority:
                    _authority = _authority.rsplit("@", 1)[1]
                if "/" in _authority:
                    _authority = _authority.split("/", 1)[0]
                _auth_port = ""
                if _authority.startswith("["):
                    _close = _authority.find("]")
                    if _close != -1 and _authority[_close + 1 :].startswith(":"):
                        _auth_port = _authority[_close + 2 :].strip()
                elif ":" in _authority:
                    _auth_port = _authority.rpartition(":")[2].strip()
                # An EMPTY authority port ("host:") is a missing port, not a
                # broken one, and mport then fills it in — same as the parser.
                # Both sources describe ONE port set, so they are merged here
                # exactly like the parser merges them; letting the authority
                # port win made a hopping link and a plain one hash alike. A
                # single port counts as part of the merge (the loose per-spec
                # regex admits one) and only the FINAL spec decides whether
                # there is hopping at all — "host:443" stays hopping-free while
                # "host:443?mport=2000-3000" is the set {443, 2000..3000}.
                _specs = [
                    spec
                    for spec in (_auth_port, _mport)
                    if spec and _HOPPING_ENTRY_RE.fullmatch(spec)
                ]
                _merged = ",".join(_specs)
                # The hopping regex demands a separator, so a merged spec of a
                # single port ("443", "host:443?mport=443") is not hopping at
                # all and must stay out of the key.
                hopping_part = _merged if _HOPPING_RANGE_RE.fullmatch(_merged) else ""
            except Exception:
                hopping_part = ""

        def _normalize_hopping(value: str) -> str:
            if not value or not _HOPPING_RANGE_RE.fullmatch(value):
                return value
            entries: list[tuple[int, int]] = []
            for entry in value.split(","):
                start_text, separator, end_text = entry.partition("-")
                try:
                    start = int(start_text)
                    end = int(end_text) if separator else start
                except ValueError:
                    # _HOPPING_RANGE_RE is deliberately loose and admits
                    # multi-hyphen entries such as "443-500-600", which are not
                    # reachable through Hysteria2Parser but can arrive on a
                    # hand-built Config. dedup_key must stay total: fall back
                    # to the raw spelling instead of raising, so the two
                    # specs still hash differently.
                    return value
                if start > end:
                    return value
                entries.append((start, end))
            # Merge overlapping/adjacent spans, so two specs covering the SAME
            # ports hash identically: "1000-1500,1500-2000" and "1000-2000" are
            # one endpoint, and without the merge deduplicate() published it
            # twice. Contiguous spans are the same port set too, so the
            # comparison is `start <= previous_end + 1`: "10-20,21-30" must
            # collapse to "10-30". A real gap ("10-20,22-30") stays distinct.
            merged: list[tuple[int, int]] = []
            for start, end in sorted(entries):
                if merged and start <= merged[-1][1] + 1:
                    previous_start, previous_end = merged[-1]
                    merged[-1] = (previous_start, max(previous_end, end))
                else:
                    merged.append((start, end))
            return ",".join(
                str(start) if start == end else f"{start}-{end}"
                for start, end in merged
            )

        if protocol_lc == "hysteria2":
            hopping_part = _normalize_hopping(hopping_part)
            # A spec that collapses to ONE port is not hopping at all — the
            # parser's merge_port_specs already reduces ["443", "443"] to a
            # plain single port (hopping_range=None), so keeping "443" here
            # gave the same endpoint two different keys and published it twice.
            if hopping_part and "," not in hopping_part and "-" not in hopping_part:
                hopping_part = ""
        obfs_norm = str(self.obfs or "").strip().lower()
        cred_parts = [
            _part(security_norm),
            _part(network_norm),
            _part(header_type_norm),
            _part(insecure_part),
            _part(pin_part),
            _part(shadowtls_version),
            _part(self.path),
            _part(host_norm),
            _part(sni_norm),
            _part(alpn_norm),
            _part(self.fp),
            _part(self.pbk),
            _part(sid_norm),
            _part(self.flow),
            _part(ss_method_norm),
            _part(self.alter_id),
            # Hysteria2 obfuscation selects the endpoint as much as a ws path
            # or a REALITY shortId does: without it an obfs-required server
            # and the bare endpoint collapsed into one dedup key and one of
            # the two configs was dropped. The password only matters while
            # obfs is active, though — `?obfs=none` normalizes to no obfs at
            # all, and a leftover obfs-password then split the key of two
            # otherwise identical endpoints.
            _part(obfs_norm),
            _part(self.obfs_password if obfs_norm else None),
            # TUIC v5 congestion control / relay mode select the endpoint
            # like a ws path does: same addr:port with different cc/urm are
            # different servers, collapsing them lost one.
            _part(congestion),
            _part(udp_relay),
            _part(hopping_part if protocol_lc == "hysteria2" else ""),
            _part(uuid_part),
        ]
        # errors="surrogatepass", not "ignore": a lone surrogate smuggled through
        # a crafted vmess JSON payload made .encode() raise UnicodeEncodeError —
        # one link crashed the run and permanently disabled dedup in the filter
        # stage, so the encode must never raise. But DROPPING the malformed
        # characters was the wrong repair for the same input: two configs whose
        # credentials differ only in an undecodable source byte (which now
        # survives decoding as U+DC80-U+DCFF, see
        # src.utils.http.read_limited_text) encoded to the same string, hashed to
        # the same key, and deduplicate() published only whichever arrived first
        # — two different servers silently merged. surrogatepass keeps the key
        # encodable AND injective: a malformed character is no longer a crash
        # primitive or an identity collapse.
        cred = hashlib.sha256(
            "".join(cred_parts).encode("utf-8", errors="surrogatepass"),
        ).hexdigest()
        port_int = _dedup_port_value(self.port)
        if port_int is None:
            # Total function: a malformed port must not disable dedup for
            # the whole batch (filter stage fail-open). The raw value still
            # separates keys via the credential hash.
            cred = hashlib.sha256(
                ("".join(cred_parts) + f"\x00port:{self.port}").encode(
                    "utf-8", errors="surrogatepass"
                ),
            ).hexdigest()
            port_int = 0
        return (protocol_lc, address_key, port_int, cred)

    def to_dict(self) -> dict[str, object]:
        return {
            k: v
            for k, v in self.__dict__.items()
            if v is not None and k not in ("latency_ms", "country", "is_alive")
        }


class BaseParser(ABC):
    """Abstract base for all protocol parsers."""

    # subclasses set this, e.g. "vmess", "vless"
    protocol: ClassVar[str] = ""

    # URL schemes this parser accepts.  Defaults to ``(protocol,)`` — most
    # parsers handle exactly one scheme.  Parsers with aliases (e.g.
    # Hysteria2Parser accepts both ``hysteria2://`` and ``hy2://``) override
    # this.  Used by :data:`src.parsers.PARSER_BY_SCHEME` for O(1) dispatch
    # instead of an O(N) linear scan over ALL_PARSERS.
    schemes: ClassVar[tuple[str, ...]] = ()

    @abstractmethod
    def parse(self, link: str) -> Config | None:
        """Parse a single link into a Config object.

        Returns None if the link is malformed or doesn't match this parser's protocol.
        """
        ...

    def can_parse(self, link: str) -> bool:
        """Check if this parser handles the given link scheme.

        Returns ``False`` (never raises) for ``None`` or empty input —
        callers sometimes pass values from unreliable sources, and
        ``parse()`` already fails soft to ``None`` for the same reason.
        """
        if not isinstance(link, str) or not link:
            return False
        return link.strip().lower().startswith(f"{self.protocol}://")


# --- utility functions shared across parsers ---


# Noise to drop before base64 decoding: any whitespace plus U+FEFF, the BOM as
# it appears once the bytes have been decoded to text.  U+FEFF is NOT matched by
# ``\s`` and NOT removed by ``str.strip()``, yet sources routinely carry one at
# the start of a file (``src/sources/github.py`` decodes bytes to text, keeping
# it), so it has to be listed explicitly.
_B64_NOISE_RE = re.compile(
    r"[\s\ufeff\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060]+"
)


def safe_b64decode(data: str | None) -> str:
    """Base64 decode with padding fix, percent-decoding and utf-8 fallback."""
    if data is None:
        return ""
    try:
        text = unquote(data)
    except Exception:
        return ""
    # Some sources percent-encode the base64 (most visibly the padding:
    # "…fQ%3D%3D"), which plain b64decode rejects. unquote() is safe here:
    # the base64 alphabet contains no "%", and unlike unquote_plus it does
    # not turn "+" into a space. (The shadowsocks parser normalises the same
    # way for the same reason.)
    # Drop ALL noise (not just the outer edges) and normalize URL-safe chars.
    # Interior newlines are ignored by b64decode but would corrupt the padding
    # arithmetic below - a MIME-wrapped payload (64/76 chars per line, no "=")
    # then decoded to "" and the whole subscription was lost.  A leading BOM
    # shifted the length to 4n+1 (padding 3, never valid) and lost it the same
    # way.
    cleaned = _B64_NOISE_RE.sub("", text).replace("-", "+").replace("_", "/")
    # fix padding
    padding = 4 - (len(cleaned) % 4)
    if padding != 4:
        cleaned += "=" * padding
    try:
        # validate=True: without it, non-alphabet characters are silently
        # dropped and the remaining bytes decode SHIFTED — garbage that can
        # still parse as JSON downstream. Reject the payload instead.
        return base64.b64decode(cleaned, validate=True).decode(
            "utf-8", errors="replace"
        )
    except Exception:
        return ""


def _safe_unquote(value: str) -> str:
    """``unquote`` that can never raise, whatever the input.

    :func:`urllib.parse.unquote` is total for a ``str`` on every supported
    interpreter (3.11-3.13): it decodes each ``%xx`` escape separately with
    ``errors="replace"``, so a bad escape or a lone surrogate becomes U+FFFD
    rather than an exception. The three ``try/except`` blocks this function
    replaces therefore never fired — but they were also the ONLY protection on
    the sites that turn a *credential* into a Config field, while
    :func:`is_garbage_config` and :func:`parse_password_host_port`, which do
    exactly that, called ``unquote`` bare. The defence was in the wrong places:
    three dead handlers around harmless query text, none around the credential.

    One documented guard here, used by every credential decode, puts it on the
    path that matters and removes the duplication. On failure the raw text is
    returned unchanged, which is what the old handlers did for a query value and
    what a credential wants too: a link whose password cannot be decoded is
    malformed, and the parser's own validation refuses it with a reason.
    """
    try:
        return unquote(value)
    except Exception as exc:  # pragma: no cover - unreachable on CPython
        logger.debug("Percent-decoding failed, keeping the raw text: %s", exc)
        return value


def parse_qs_single(query_string: str) -> dict[str, str]:
    """Parse query string, returning single values (first occurrence).

    ``+`` is kept literal: unlike :func:`urllib.parse.parse_qs` it is NOT
    decoded as a space.  Reality ``pbk`` and other fields are base64 where a
    literal ``+`` from a non-percent-encoded source silently corrupted the
    key into spaces, producing a config that could never connect.
    """
    if not isinstance(query_string, str) or not query_string:
        return {}
    result: dict[str, str] = {}
    for pair in query_string.split("&"):
        if not pair:
            continue
        key, _, value = pair.partition("=")
        # unquote_plus would turn "+" into a space; plain unquote keeps it.
        # The key is decoded BEFORE the membership check: storage uses the
        # decoded key, so comparing the still-encoded form let an encoded
        # duplicate slip past it ("ab=1&a%62=2" kept whichever pair came
        # last-ish depending on order).  First occurrence still wins,
        # matching the previous parse_qs-based behaviour.
        decoded_key = _safe_unquote(key).strip().lower()
        if not decoded_key:
            continue
        if decoded_key not in result:
            result[decoded_key] = _safe_unquote(value)
    return result


#: Every query key :func:`parse_tls_verification_params` reads, lower-cased.
#: Exported so a parser whose parameters live in a base64 payload (vmess) can
#: pick the same keys out of a JSON object instead of re-listing them.
_TLS_VERIFICATION_KEYS = frozenset(
    {
        "insecure",
        "allow_insecure",
        "allowinsecure",
        "pinsha256",
        "pin_sha256",
        "pin-sha256",
    },
)


def parse_tls_verification_params(
    query: dict[str, str],
) -> tuple[bool, str | None]:
    normalized_query: dict[str, str] = {}
    for raw_key, raw_value in query.items():
        key = str(raw_key).strip().lower()
        if key in normalized_query and normalized_query[key] != raw_value:
            raise ValueError
        normalized_query[key] = raw_value
    insecure_values: list[bool] = []
    for key in ("insecure", "allow_insecure", "allowinsecure"):
        if key not in normalized_query:
            continue
        value = parse_bool_value(normalized_query[key])
        if value is None:
            raise ValueError
        insecure_values.append(value)
    if any(value != insecure_values[0] for value in insecure_values[1:]):
        raise ValueError

    pin_values: list[str] = []
    for key in ("pinsha256", "pin_sha256", "pin-sha256"):
        if key not in normalized_query:
            continue
        pin_value = parse_certificate_pin(normalized_query[key])
        if pin_value is None:
            raise ValueError
        pin_values.append(pin_value)
    if any(value != pin_values[0] for value in pin_values[1:]):
        raise ValueError
    return (
        insecure_values[0] if insecure_values else False,
        pin_values[0] if pin_values else None,
    )


def parse_bool_value(value: object) -> bool | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    if normalized in ("1", "true", "yes", "on"):
        return True
    if normalized in ("0", "false", "no", "off"):
        return False
    return None


#: The L3 certificate-verification policy, stated once for the whole pipeline.
#:
#: A link that asks to skip certificate verification (``insecure=1`` /
#: ``allowInsecure=1`` / ``allow_insecure=1``) is *unsupported by default* — for
#: every protocol, not just the ones whose parser records the flag, which is why
#: every parser reads it (VMess from its payload or query tail, the rest from
#: the query) and hands the decision to :func:`resolve_verification`:
#:
#: * the L3 probes (Xray *and* sing-box) refuse such a config, so it is
#:   reported "unsupported" and dropped under the shipped
#:   ``xray_drop_unsupported: true``;
#: * both published twins refuse it too (:func:`publish_gate`) — the base64
#:   subscription and the Mihomo document — so a link the pipeline never
#:   verified cannot reach a subscriber as a working config, whichever L3 knob
#:   the operator turned off.
#:
#: A valid certificate pin is the supported alternative and keeps such a link
#: under the default policy: the probe verifies the chain AND the pinned
#: digest, and the published link carries the pin with it. A pin always takes
#: precedence over a bypass, in both directions — a pinned config is never
#: probed or published with verification relaxed.
#:
#: :data:`ALLOW_INSECURE_TLS_SETTING` (``validator.allow_insecure_tls``, default
#: ``false``) is the ONE operator opt-in: with it set, a link that asks to skip
#: verification is accepted end to end (the probes dial it with the bypass, the
#: twins keep it) and every occurrence is counted and warned about. It is a
#: trust downgrade for every subscriber of the repository, so it is never set
#: in the shipped configuration, it is never a per-source or per-list knob, and
#: no code path turns it on implicitly — the default is the deny above.
#:
#: :data:`VALIDATION_TLS_VERIFY` (``validator.tls_verify_certificates``) is a
#: different, earlier knob for the standalone TCP/TLS handshake; it is not a
#: substitute for this policy and cannot loosen it.
INSECURE_L3_POLICY = (
    "a link that asks to skip certificate verification is never probed by L3 "
    "and never published in either twin unless validator.allow_insecure_tls is "
    "explicitly enabled; use a certificate pin instead"
)

#: Name of the operator setting that opts into the bypass
#: (:data:`INSECURE_L3_POLICY`).
ALLOW_INSECURE_TLS_SETTING = "allow_insecure_tls"

#: Transport-level refusals, one string per cause. They are deliberately
#: explicit: "unsupported" without a reason is what let an unprobeable
#: transport be parsed, dropped by the L3 stage and published by a twin
#: anyway.
UNPROBEABLE_TRANSPORT_REASON = (
    "the HTTP/2 transport (net=h2/http) is not supported by the pinned Xray "
    "core and no other stage can probe it, so it can never be published as a "
    "verified config"
)
UNSUPPORTED_TRANSPORT_REASON = (
    "the transport {transport!r} is not one this pipeline can express in a "
    "probe or in either output twin, so publishing it would ship a config "
    "nobody can dial"
)
UNSUPPORTED_HEADER_REASON = (
    "the TCP header obfuscation {header!r} is not expressible in the probe or "
    "in either output twin, so publishing it would ship a config whose header "
    "nobody reproduced"
)
HEADER_TRANSPORT_MISMATCH_REASON = (
    "the HTTP header obfuscation needs the plain TCP transport (net=tcp), "
    "but the link says net={network!r}"
)


@dataclass(frozen=True)
class TransportVerdict:
    """Whether the transport (and TCP header) of a config can be reproduced.

    Attributes:
        allowed: Whether every writer and probe here can express the config's
            transport and header obfuscation.
        kind: Empty when ``allowed``; otherwise ``"transport"`` (the HTTP/2
            transport) or ``"header"`` (a TCP header obfuscation no writer
            here implements). A stable token, so the run summary can count
            causes without matching on prose.
        reason: Empty when ``allowed``; otherwise a short stable string naming
            the refusal, for logs and tests.
    """

    allowed: bool
    kind: str
    reason: str


def transport_verdict(cfg: Config) -> TransportVerdict:
    """Decide whether *cfg*'s transport can be reproduced by this pipeline.

    Two independent reasons to refuse, both enforced on BOTH twins so the
    base64 subscription and the Mihomo document can never disagree about the
    supported transports:

    * the HTTP/2 transport (:data:`UNPROBEABLE_TRANSPORTS`) — nothing in this
      pipeline can verify it, so a published H2 link is exactly the unchecked
      config the rest of the policy exists to prevent;
    * a TCP header obfuscation other than the HTTP request one, or that HTTP
      one on a non-TCP transport — the writers cannot express it and would
      otherwise emit a working-looking config that dials plain TCP.

    A link with no header obfuscation and a supported transport is allowed:
    that is the normal path.
    """
    transport = config_transport(cfg)
    if transport in UNPROBEABLE_TRANSPORTS:
        return TransportVerdict(False, "transport", UNPROBEABLE_TRANSPORT_REASON)
    if not transport:
        return TransportVerdict(
            False,
            "transport",
            UNSUPPORTED_TRANSPORT_REASON.format(
                transport=str(cfg.network or "").strip().lower()
            ),
        )
    header = str(cfg.header_type or "").strip().lower()
    if not header:
        return TransportVerdict(True, "", "")
    if header not in SUPPORTED_TCP_HEADER_TYPES:
        return TransportVerdict(
            False, "header", UNSUPPORTED_HEADER_REASON.format(header=header)
        )
    if transport != "tcp":
        return TransportVerdict(
            False,
            "header",
            HEADER_TRANSPORT_MISMATCH_REASON.format(network=transport),
        )
    return TransportVerdict(True, "", "")


@dataclass(frozen=True)
class VerificationVerdict:
    """Outcome of :func:`resolve_verification` for one config.

    Attributes:
        allowed: Whether the caller may proceed with certificate verification
            enforced (or, for a probe that cannot pin, without any bypass).
        pin: The normalized certificate digest to enforce, or ``None``.
        reason: Empty when ``allowed``; otherwise a short stable string naming
            the refusal, for logs and tests.
        bypass: The link asks to skip verification and the caller accepted it
            (only possible with :data:`ALLOW_INSECURE_TLS_SETTING` enabled and
            no pin). The caller must then hand the bypass to the child
            process / the client runtime — dropping it would make a probe or a
            published entry disagree with the link.
    """

    allowed: bool
    pin: str | None
    reason: str
    bypass: bool = False


def resolve_verification(
    cfg: Config,
    *,
    supports_pin: bool,
    allow_insecure_tls: bool = False,
) -> VerificationVerdict:
    """Apply :data:`INSECURE_L3_POLICY` to *cfg*.

    Args:
        cfg: The config under test or about to be written.
        supports_pin: Whether the caller can actually ENFORCE a certificate
            pin. Xray (``pinnedPeerCertSha256``) and Mihomo (``fingerprint``)
            can; sing-box has no certificate-pinning option, so for the QUIC
            protocols a pinned config is unsupported — a capability gap that
            fails closed, never a reason to relax verification.
        allow_insecure_tls: The operator's :data:`ALLOW_INSECURE_TLS_SETTING`
            value. ``False`` (the shipped default) is the deny described in
            :data:`INSECURE_L3_POLICY`. ``True`` accepts a link that asks to
            skip verification and tells the caller to actually apply the
            bypass (``bypass=True``) — a pinned config is unaffected and keeps
            its chain+digest verification, because the pin wins over the
            bypass.

    Returns:
        A :class:`VerificationVerdict`. ``allowed`` is ``False`` for a config
        that asks to skip verification without a usable pin (default policy),
        for an unparsable pin, and for a usable pin the caller cannot enforce.
    """
    raw_pin = cfg.certificate_pin
    # An EMPTY pin is "present but unusable", not "absent": the old checks
    # keyed on `is not None` so `pinSHA256=` (which the parsers already
    # reject) could not slip through a re-parse of a published link.
    pin = parse_certificate_pin(raw_pin) if raw_pin is not None else None
    if raw_pin is not None and pin is None:
        return VerificationVerdict(False, None, "unparsable certificate pin")
    if cfg.tls_insecure is True and pin is None:
        if not allow_insecure_tls:
            return VerificationVerdict(False, None, INSECURE_L3_POLICY)
        return VerificationVerdict(True, None, "", True)
    if pin is not None and not supports_pin:
        return VerificationVerdict(
            False, None, "certificate pin cannot be enforced here"
        )
    # Pinned (with or without the link's bypass flag): the caller verifies the
    # chain AND the digest, so the bypass is never needed. The link's own flag
    # is not handed to the child process or the client runtime as "skip
    # verification" on its own — not even with allow_insecure_tls set, because
    # a client that skips verification never checks the digest.
    return VerificationVerdict(True, pin, "")


def publish_verdict(
    cfg: Config,
    *,
    allow_insecure_tls: bool = False,
) -> VerificationVerdict:
    """Verification half of :func:`publish_gate` for a config ABOUT TO BE PUBLISHED.

    ``supports_pin=True``: the pin travels inside the link itself, so a pinned
    config stays publishable even where the L3 probe could not enforce it (see
    :func:`resolve_verification`). An unparsable pin is not a pin. The result is
    independent of whether the L3 stage ran: with ``xray_enabled: false`` or
    ``xray_drop_unsupported: false`` the probes no longer vouch for anything,
    yet a link that asks to skip certificate verification must still not reach a
    subscriber unless the operator explicitly asked for it.
    """
    if cfg.tls_insecure is not None and not isinstance(cfg.tls_insecure, bool):
        # Fail closed on a hand-built or reloaded Config: a non-boolean
        # tls_insecure means the field is corrupt, not that it is permissive.
        return VerificationVerdict(False, None, "invalid tls_insecure value")
    return resolve_verification(
        cfg,
        supports_pin=True,
        allow_insecure_tls=allow_insecure_tls,
    )


@dataclass(frozen=True)
class PublishGate:
    """Whether one config may be published, and what the writers must emit.

    The single gate both twins apply (:mod:`src.aggregator.output` and
    :mod:`src.aggregator.clash`), so a config one twin refuses can never be
    published by the other.

    Attributes:
        allowed: Whether the config may be published at all.
        reason: Empty when ``allowed``; otherwise a short stable string naming
            the refusal (transport, header or verification), for logs, the
            run summary and tests.
        kind: Empty when ``allowed``; otherwise which part of the contract
            refused it — ``"transport"``, ``"header"`` or ``"verification"``.
            Stable string, not a message, so the run summary can count causes
            without matching on prose.
        pin: The certificate digest the writers must enforce, or ``None``.
        bypass: The link asks to skip verification and the operator allowed it:
            the writers must emit that bypass (``skip-cert-verify: true`` for
            Mihomo) instead of silently dropping the flag.
    """

    allowed: bool
    reason: str
    pin: str | None
    bypass: bool
    kind: str = ""


#: Characters an X25519 public key uses in its base64url encoding (unpadded).
_REALITY_PUBLIC_KEY_RE = re.compile(r"[A-Za-z0-9_-]{43}")
#: ``shortId`` is a hex string of at most eight bytes (16 hex digits).
_REALITY_SHORT_ID_RE = re.compile(r"[0-9a-fA-F]{0,16}")


def _reality_field_problem(cfg: Config) -> str | None:
    """Why a ``reality`` config cannot be expressed, or ``None`` when it can.

    Emptiness alone was not enough. ``public-key`` and ``short-id`` reach
    Mihomo verbatim, and ``NewReality`` rejects a malformed value — at which
    point the YAML provider drops the WHOLE file, not just that entry, so one
    truncated key cost every config in the Clash twin. The base64 twin copied
    the same link without any check at all.

    Both shapes are fixed: an X25519 key is 32 bytes, which is exactly 43
    unpadded base64url characters, and a short id is at most 8 bytes of hex.
    A config failing either is withheld from both twins with the reason naming
    the field.
    """
    pbk = str(cfg.pbk or "").strip()
    if not pbk:
        return "reality without a public key cannot be expressed"
    if _REALITY_PUBLIC_KEY_RE.fullmatch(pbk) is None:
        return (
            "reality public key is not a 43-character base64url X25519 key "
            "and cannot be expressed"
        )
    sid = str(cfg.sid or "").strip()
    if sid and _REALITY_SHORT_ID_RE.fullmatch(sid) is None:
        return "reality short id is not hex and cannot be expressed"
    return None


def publish_gate(
    cfg: Config,
    *,
    allow_insecure_tls: bool = False,
) -> PublishGate:
    """Apply the whole publication contract to *cfg*: transport + verification
    + encodability.

    Ordered so the most specific structural reason wins: a link with an
    unprobeable transport is refused for that reason even when it also asks to
    skip certificate verification, so the recorded reason names the thing the
    operator would have to change first.

    Args:
        cfg: The config about to be written to either output twin.
        allow_insecure_tls: The operator's
            :data:`ALLOW_INSECURE_TLS_SETTING` value (default ``False``).

    Returns:
        A :class:`PublishGate`. ``allowed=False`` means "withhold from both
        twins and say why"; ``allowed=True`` with ``bypass=True`` means "keep the
        config AND hand its verification bypass to the client".
    """
    transport = transport_verdict(cfg)
    if not transport.allowed:
        return PublishGate(False, transport.reason, None, False, transport.kind)
    # Endpoint fields the Mihomo twin cannot express at all. They are checked
    # here, not in that writer, because the base64 twin copies raw_link and
    # would happily publish an entry the Clash twin refuses — the documented
    # invariant is that a config one twin refuses is never published by the
    # other. Both are structural: no client can be handed an equivalent entry.
    if str(cfg.security or "").strip().lower() == "reality":
        reality_problem = _reality_field_problem(cfg)
        if reality_problem:
            return PublishGate(False, reality_problem, None, False, "transport")
    obfs = str(getattr(cfg, "obfs", None) or "").strip().lower()
    obfs_password = str(getattr(cfg, "obfs_password", None) or "").strip()
    if obfs and obfs != "none" and not obfs_password:
        return PublishGate(
            False,
            "obfs without a password cannot be expressed",
            None,
            False,
            "transport",
        )
    verification = publish_verdict(cfg, allow_insecure_tls=allow_insecure_tls)
    if not verification.allowed:
        return PublishGate(False, verification.reason, None, False, "verification")
    # Last: the two verdicts above are about the link, this one is about the
    # bytes. Checked here rather than in one writer because the twins copy
    # different fields from the same config, and a rule applied to one of them
    # is a rule the other one does not know about.
    if unencodable_field(cfg) is not None:
        return PublishGate(False, UNENCODABLE_FIELD_REASON, None, False, "encoding")
    return PublishGate(True, "", verification.pin, verification.bypass)


def tls_policy_report(
    configs: list[Config],
    *,
    allow_insecure_tls: bool = False,
) -> dict[str, int | bool]:
    """Count what the publication contract did to one run's config pool.

    Computed by the write stage over the pool it is about to publish, so the
    numbers in ``output/run-summary.json`` describe the same set the files
    hold. The per-config reasons are logged where the decision is taken; this
    is the one aggregate line an operator reads.

    ``withheld_bypass`` counts every config the certificate-verification
    policy refused — an explicit bypass with no pin, an unparsable pin, or a
    corrupt ``tls_insecure`` value. ``withheld_transport``/``withheld_header``
    count the two structural causes; ``withheld_header`` is the sub-case of an
    inexpressible TCP header obfuscation. Dead configs (``is_alive is False``)
    are ignored: the twins skip them before the gate, so counting them would
    report a policy decision that never happened.

    Returns:
        A JSON-ready mapping.
    """
    report: dict[str, int | bool] = {
        "allow_insecure_tls": bool(allow_insecure_tls),
        "published_bypass": 0,
        "withheld_bypass": 0,
        "withheld_transport": 0,
        "withheld_header": 0,
        "withheld_encoding": 0,
    }
    for cfg in configs:
        if cfg.is_alive is False:
            continue
        gate = publish_gate(cfg, allow_insecure_tls=allow_insecure_tls)
        if gate.allowed:
            if gate.bypass:
                report["published_bypass"] = int(report["published_bypass"]) + 1
        elif gate.kind == "verification":
            report["withheld_bypass"] = int(report["withheld_bypass"]) + 1
        elif gate.kind == "encoding":
            # Not a transport problem: the source bytes could not be spelled in
            # an artifact. Counting it as "transport" (HTTP/2 or a TCP header)
            # published a reason that did not apply to any of those configs.
            report["withheld_encoding"] = int(report.get("withheld_encoding", 0)) + 1
        else:
            report["withheld_transport"] = int(report["withheld_transport"]) + 1
            if gate.kind == "header":
                report["withheld_header"] = int(report["withheld_header"]) + 1
    return report


def warn_tls_policy(
    report: Mapping[str, int | bool],
    *,
    logger: logging.Logger,
    label: str = "",
) -> None:
    """Log ONE loud line per cause for the certificate-verification outcome.

    Rate-limited by construction: the write stage calls this once per run with
    the aggregate :func:`tls_policy_report`, so a source shipping thousands of
    ``insecure=1`` links produces one line with a count instead of one line per
    config. The per-config reasons stay at ``debug`` (where the writers take
    the decision) — what must not be missed is that the run published, or
    withheld, bypassed peers at all.

    Args:
        report: The mapping :func:`tls_policy_report` returned.
        logger: Where to log (the calling stage's logger).
        label: Optional per-list label, so two lists do not read as one.
    """
    suffix = f" ({label})" if label else ""
    if int(report.get("published_bypass") or 0) > 0:
        logger.warning(
            "%s validator.%s is ENABLED: %d config(s) are published with "
            "certificate verification disabled — subscribers inherit that "
            "trust downgrade.",
            suffix,
            ALLOW_INSECURE_TLS_SETTING,
            int(report["published_bypass"]),
        )
    withheld = int(report.get("withheld_bypass") or 0)
    if withheld > 0:
        logger.warning(
            "%s Withheld %d config(s) that ask to skip certificate verification; "
            "use a certificate pin (pinSHA256) to keep such a server.",
            suffix,
            withheld,
        )
    transport = int(report.get("withheld_transport") or 0)
    encoding = int(report.get("withheld_encoding") or 0)
    if transport > 0:
        logger.warning(
            "%s Withheld %d config(s) with a transport this pipeline cannot "
            "verify (HTTP/2 transport or an inexpressible TCP header).",
            suffix,
            transport,
        )
    if encoding > 0:
        logger.warning(
            "%s Withheld %d config(s) carrying a character no output artifact "
            "can spell (an undecodable source byte).",
            suffix,
            encoding,
        )


def tls_verification_from_query(
    query: Mapping[str, str],
) -> tuple[bool | None, str | None]:
    """Read the TLS verification hints a link query string carries.

    Thin wrapper over :func:`parse_tls_verification_params` for the URL-shaped
    parsers (vless, trojan, ...), which read their parameters from the query
    alone. It adds the one distinction those parsers need and the raw function
    cannot express: a query with NO verification parameter at all returns
    ``(None, None)`` — "the link said nothing" — instead of ``(False, None)``,
    so a plain link keeps hashing exactly like the same server reached through
    a link that never mentions verification (see
    :attr:`Config.dedup_key`).

    Raises:
        ValueError: If a value is unparseable or two spellings of the same
            parameter contradict each other. The parsers let it propagate into
            their own ``except Exception`` and drop the link, which is the
            fail-closed answer for a self-contradictory trust request.
    """
    params = {
        key: value for key, value in query.items() if key in _TLS_VERIFICATION_KEYS
    }
    if not params:
        return None, None
    return parse_tls_verification_params(params)


def _coerce_port(value: object) -> int | None:
    if not isinstance(value, (int, str, float)) or isinstance(value, bool):
        return None
    if isinstance(value, float) and not value.is_integer():
        return None
    if isinstance(value, str):
        value = value.strip()
        if not value.isascii() or not value.isdigit():
            return None
    try:
        port = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return port if 1 <= port <= 65535 else None


def parse_certificate_pin(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if not normalized:
        return None
    if ":" in normalized:
        parts = normalized.split(":")
        if len(parts) != 32 or any(
            not re.fullmatch(r"[0-9A-Fa-f]{2}", part) for part in parts
        ):
            return None
        normalized = "".join(parts)
    if len(normalized) == 64 and re.fullmatch(r"[0-9A-Fa-f]{64}", normalized):
        return normalized.lower()
    if not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,1}", normalized):
        return None
    if "=" in normalized and len(normalized) != 44:
        return None
    body = normalized.rstrip("=")
    padding = -len(body) % 4
    if padding == 3 or not body:
        return None
    try:
        decoded = base64.b64decode(
            body + "=" * padding,
            altchars=b"-_",
            validate=True,
        )
    except (UnicodeEncodeError, ValueError, binascii.Error):
        return None
    return decoded.hex() if len(decoded) == 32 else None


#: Every code point ``str.splitlines()`` breaks a string on — and nothing less.
#:
#: It is not the ASCII control block: Python splits on ``\v``/``\f``/``\x1c``-``\x1e``
#: as well, and on three Unicode characters that look like ordinary text —
#: U+0085 NEL, U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR. Every
#: consumer of a published artifact reads it with ``str.splitlines()`` (output
#: validation, the fast-track reparse, the publisher, the notification
#: formatter), so a link carrying one of those is not "a link with a funny
#: character in the remark" but TWO lines as far as the pipeline is concerned:
#: the batch is rejected, the run summary goes with it, and the country fragment
#: — the label the reparse depends on — is cut in half. Defined here, next to
#: the remark helpers that introduce the characters, so the writers that must
#: refuse them share one answer instead of re-deriving an ASCII-only one.
LINE_BOUNDARY_CHARS = frozenset("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")


def has_line_boundary(text: str) -> bool:
    """Whether *text* contains a character :data:`LINE_BOUNDARY_CHARS` names.

    The one answer to "would ``str.splitlines()`` turn this into more than one
    line", shared by the base64 writer's link safety check
    (:func:`src.aggregator.output.published_link`) and the Clash writer's proxy
    naming. The two used to disagree: the first refused C0 controls and DEL,
    the second only ``\\r`` and ``\\n``, so a remark carrying U+2028 was emitted
    across two lines of the published YAML.

    Args:
        text: The string to test. Empty and ``None``-free input is expected;
            callers pass link and remark text, never optional values.

    Returns:
        ``True`` when ``str.splitlines()`` would break *text*.
    """
    return any(char in LINE_BOUNDARY_CHARS for char in text)


#: A remark is a display name; real ones are a few dozen characters. The
#: ``#fragment`` is unbounded external input, so a megabyte-long fragment
#: would ride into every published artifact (Clash name, base64 subscription)
#: unchanged — capped here once, at the single extraction point.
_MAX_REMARK_CHARS = 256

#: HTML entity, semicolon REQUIRED. ``html.unescape`` also decodes the legacy
#: entities that HTML5 recognises without one, so a remark like
#: "Fast&timescale" was rewritten into a different, longer word; requiring the
#: semicolon keeps the unescape to what the source actually encoded. Every real
#: escaper emits it.
_REMARK_ENTITY_RE = re.compile(
    r"&(?:[A-Za-z][A-Za-z0-9]{1,31}|#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6});"
)


def has_surrogate(text: str) -> bool:
    """Whether *text* carries a character that cannot be written as UTF-8.

    Source bodies are decoded with ``errors="surrogateescape"`` (see
    :func:`src.utils.http.read_limited_text`), so a byte the encoding could not
    represent arrives as U+DC80-U+DCFF and encodes back to the ORIGINAL byte.
    That is what lets the publication gate decide on the real bytes instead of on
    a U+FFFD that reads as ordinary text.

    The range is the WHOLE surrogate block, U+D800-U+DFFF, not just the low half
    ``surrogateescape`` produces: a vmess payload can carry a lone high surrogate
    (``"\\ud800"`` is legal JSON), and a predicate that answered ``False`` for it
    would let an unencodable string reach a writer.
    """
    return not text.isascii() and any(0xD800 <= ord(char) <= 0xDFFF for char in text)


def drop_surrogates(text: str) -> str:
    """*text* with every unencodable character replaced by U+FFFD.

    For the fields where losing the character is cosmetic (a display name), and
    where keeping it would make the text unencodable and therefore
    unpublishable. **Not injective**: two different raw characters map to the same
    U+FFFD, so this must never be applied to a field that carries identity — a
    credential, a host, a SNI. Those are refused instead, via
    :func:`publish_gate`; see :func:`has_surrogate`.
    """
    if not has_surrogate(text):
        return text
    return "".join("�" if 0xD800 <= ord(char) <= 0xDFFF else char for char in text)


#: The text fields both output twins copy into an artifact verbatim. A surrogate
#: in any of them means the Mihomo twin would have to emit either an escape the
#: client reads as U+FFFD (a different credential) or a byte no client expects,
#: so such a config is refused from BOTH twins rather than published by one.
_TWIN_TEXT_FIELDS = (
    "address",
    "uuid_or_password",
    "sni",
    "host",
    "path",
    "alpn",
    "fp",
    "pbk",
    "sid",
    "flow",
    "ss_method",
    "obfs_password",
)

UNENCODABLE_FIELD_REASON = (
    "a field carries a character the source encoding could not represent, so "
    "the Mihomo twin would publish a different credential or endpoint"
)


def unencodable_field(cfg: Config) -> str | None:
    """Name of the first field of *cfg* a text artifact cannot spell, or ``None``.

    The shared half of the publication contract for undecodable source bytes, so
    the base64 twin and the Mihomo twin cannot disagree: without it the base64
    side refused the link (with a reason) while the Clash side published
    ``password: "pass\\uDCFFword"`` — the exact "publishes a config that cannot
    connect" outcome the refusal exists to prevent, arrived at through the other
    twin.

    ``remark`` is deliberately absent: it is canonicalised (U+FFFD) at the single
    extraction point, so it is always encodable, and it is the one field where
    losing a character is cosmetic rather than fatal.
    """
    for name in _TWIN_TEXT_FIELDS:
        value = getattr(cfg, name, None)
        if isinstance(value, str) and has_surrogate(value):
            return name
    return None


def _normalize_remark(remark: str) -> str:
    """Canonicalize a display name before the length cap and publication.

    Two spellings of one visible name are a real hazard downstream, because the
    Clash writer de-duplicates proxy NAMES: ``DE-01`` written as a
    percent-encoded fragment, as an HTML-escaped ``&amp;``, or an NFD
    sequence (a combining accent instead of a precomposed letter) all render
    identically to the user while comparing unequal as strings, so the same
    server was published twice under two names and the "base #2" numbering
    appeared out of nowhere. Normalizing here — once, at the single extraction
    point every remark passes through — makes those spellings collapse.

    Undecodable source bytes are dropped to U+FFFD here as well: a remark is a
    display name, so a name that renders as ``�`` is a cosmetic loss, while a
    name that cannot be encoded at all is a name that cannot be published (the
    Clash twin, the run summary and the Telegram report are all UTF-8 text).

    The cap is applied AFTER the canonicalization, so a name that shrinks under
    it (an escaped entity) is not measured at its escaped length.
    """
    if not isinstance(remark, str) or not remark:
        return ""
    text = _REMARK_ENTITY_RE.sub(
        lambda match: html.unescape(match.group(0)),
        remark,
    )
    text = unicodedata.normalize("NFC", drop_surrogates(text))
    return text[:_MAX_REMARK_CHARS]


def extract_remark(fragment: str) -> str:
    """Extract display name from URL fragment (#remark)."""
    if not isinstance(fragment, str) or not fragment:
        return ""
    return _normalize_remark(_safe_unquote(fragment))


def cap_remark(remark: str | None) -> str:
    """Cap an externally-sourced remark to :data:`_MAX_REMARK_CHARS`.

    For remarks that do not come from a URL fragment (the vmess ``ps`` JSON
    field): same bound, same canonicalization, no percent-decoding (the JSON
    string is already decoded).
    """
    if not isinstance(remark, str):
        return ""
    return _normalize_remark(remark or "")


def split_host_port(hostport: str) -> tuple[str, int] | None:
    """Split a ``host:port`` string into ``(host, port)``.

    Handles:
    - Regular hostnames: ``example.com:443``
    - Bracketed IPv6: ``[::1]:443``, ``[2001:db8::1]:443``

    Returns ``None`` when:
    - No port is present (``example.com`` with no ``:``).
    - The port is not an integer in the valid range **1–65535**.
    - The host is empty after stripping brackets/whitespace.
    - A **bare** IPv6 address (multiple colons, no ``[…]`` brackets) is
      supplied — the port boundary is ambiguous per RFC 2732, so a proper
      IPv6 link must use brackets: ``[2001:db8::1]:443``.

    This replaces the ad-hoc ``rsplit(":", 1)`` + ``strip("[]")`` idiom that
    silently turned ``token@2001:db8::1`` (no port, bare IPv6) into the
    garbage config ``address='2001:db8:', port=1``.
    """
    if not isinstance(hostport, str) or not hostport:
        return None

    # Strip the whole input so a padded bracketed IPv6 (e.g. ``  [::1]:443  ``)
    # is detected by the ``startswith("[")`` branch instead of falling through
    # to the bare-hostname branch and being rejected for having ``!= 1`` colons.
    hostport = hostport.strip()
    if not hostport:
        return None

    # Bracketed IPv6: [addr]:port
    if hostport.startswith("["):
        close = hostport.find("]")
        if close == -1:
            return None  # unclosed bracket
        host = hostport[1:close].strip()
        rest = hostport[close + 1 :]
        if not rest.startswith(":"):
            return None  # no port separator after bracket
        # Brackets mark an IPv6 literal per RFC 2732: the inside must be a
        # valid IP containing ':' (a bracketed hostname or IPv4 is malformed).
        if ":" not in host:
            return None
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return None
        port_str = rest[1:]
    else:
        # Regular hostname:port.  A bare IPv6 address (more than one colon,
        # no brackets) is ambiguous — reject it instead of guessing.
        if hostport.count(":") != 1:
            return None
        host, port_str = hostport.rsplit(":", 1)
        host = host.strip()

    if not is_valid_host(host):
        return None

    if not port_str.isascii() or not port_str.isdigit():
        # int() would happily accept unicode digits ("٤٤٣") and underscores
        # ("4_43"); a port is ASCII digits only.
        return None
    try:
        port = int(port_str)
    except (ValueError, TypeError):
        return None
    if not (1 <= port <= 65535):
        return None

    return (host, port)


def _rewrite_userinfo(
    link: str, userinfo: str, *, split_before_path: bool = False
) -> str:
    """Return *link* with a new (already encoded) userinfo before the ``@``.

    Used when the parser normalizes the credential: the writers publish
    ``raw_link`` verbatim, so leaving the original spelling there would hand
    subscribers a different password than the one that was probed.
    """
    scheme, sep, rest = link.partition("://")
    if not sep:
        return link
    # The userinfo ends at the LAST '@' before the path/query/fragment, never
    # at one inside the query or the remark: rpartition over the whole string
    # moved the credential into "#remark@x" and produced a broken link.
    # '?' and '#' terminate the authority. '/' does not terminate the
    # USERINFO: a password may legitimately contain a literal slash
    # (parse_password_host_port keeps it), so cutting authority at the first
    # '/' made such a link lose its '@' and silently publish the ORIGINAL
    # (untested) password. A '/' BEFORE the first '@' belongs to the password;
    # one AFTER it starts the path. Take the last '@' of the authority part
    # up to that path, so an '@' inside the path stays untouched.
    authority_end = len(rest)
    for delimiter in ("?", "#"):
        index = rest.find(delimiter)
        if index != -1:
            authority_end = min(authority_end, index)
    authority, suffix = rest[:authority_end], rest[authority_end:]
    first_at = authority.find("@")
    if first_at == -1:
        return link
    # The manual parsers split at the last '@' BEFORE removing a path.
    # Apply that same boundary when rewriting e.g. a password with both
    # '@' and '/'. URL-based parsers still ignore an '@' inside a path.
    path_start = -1 if split_before_path else authority.find("/", first_at + 1)
    credential_end = len(authority) if path_start == -1 else path_start
    host_part = authority[:credential_end].rpartition("@")[2]
    if path_start != -1:
        suffix = authority[path_start:] + suffix
    return f"{scheme}://{userinfo}@{host_part}{suffix}"


def parse_password_host_port(
    link: str,
    protocol: str,
    *,
    network: str = "tcp",
) -> Config | None:
    """Parse a ``protocol://PASSWORD@HOST:PORT?params#REMARK`` link.

    Shared parser core for password-based protocols that follow the same URL
    shape (currently shadowtls and anytls).  Manual splitting is used instead
    of :func:`urllib.parse.urlparse` because urlparse does not extract userinfo
    for non-standard schemes.

    The password (URL userinfo) is percent-decoded with
    :func:`urllib.parse.unquote`.  ``sni`` and ``alpn`` are read from the query
    string; all other query params stay encoded in ``raw_link``.

    Args:
        link: Raw link string starting with ``protocol://``.
        protocol: Protocol name (must match the scheme prefix in *link*).
        network: Transport network value for the :class:`Config`
            (default ``"tcp"``).

    Returns:
        A :class:`Config` on success, or ``None`` if the link is malformed
        (missing/empty password, host or port; bad port range).
    """
    try:
        normalized = link.strip()
        low = normalized.lower()
        scheme = f"{protocol}://"
        if not low.startswith(scheme):
            return None

        body = normalized.split("://", 1)[1]

        # Split fragment (remark)
        if "#" in body:
            body, fragment = body.split("#", 1)
        else:
            fragment = ""
        remark = extract_remark(fragment)

        # Split query
        if "?" in body:
            hostport, query_str = body.split("?", 1)
        else:
            hostport, query_str = body, ""

        userinfo_changed = False
        userinfo = ""
        # Split userinfo (password) FIRST — before stripping path.
        # If we strip path first, a password containing "/" would be
        # truncated at the first "/" and lose the "@" separator.
        if "@" in hostport:
            userinfo, hostport = hostport.rsplit("@", 1)
            # Strip leading/trailing whitespace after percent-decoding: an
            # encoded leading/trailing space (``%20``) is almost always a
            # copy-paste/templating artifact, not an intentional credential
            # char, and storing it would break authentication.  Mirrors
            # TuicParser which does ``unquote(userinfo).strip()``.
            decoded_userinfo = _safe_unquote(userinfo)
            trimmed = decoded_userinfo.strip()
            password = trimmed
            # The writers publish ``raw_link`` verbatim, so a credential that
            # was normalized here must be re-encoded there too: copying the
            # original ``%20`` tail handed subscribers a password the probe
            # never tested (and dedup_key compares the stripped form, so the
            # two spellings even merged into one config).
            if trimmed != decoded_userinfo:
                userinfo = quote(trimmed, safe="")
                userinfo_changed = True
        else:
            password = ""

        # Strip path component from host:port only (e.g. trailing "/").
        if "/" in hostport:
            hostport = hostport.split("/", 1)[0]

        # Split host:port (handles bracketed IPv6, rejects bare IPv6).
        parsed_hp = split_host_port(hostport)
        if parsed_hp is None:
            return None
        host, port = parsed_hp

        query = parse_qs_single(query_str)

        def _clean(key: str) -> str | None:
            raw = query.get(key)
            return raw.strip() if raw and raw.strip() else None

        # ``tls_verification_from_query``, not ``parse_tls_verification_params``:
        # the latter answers ``False`` ("verified") for a query that mentions no
        # verification flag at all, which made a plain anytls/shadowtls link
        # read as an explicit "verify my chain" request. tls_check resolved that
        # to ``effective_verify = not False = True`` and so overrode an
        # operator's ``tls_verify_certificates: false`` for every plain anytls
        # config, marking self-signed servers DEAD. vless/trojan already store
        # ``None`` here, and dedup_key folds both spellings into one key, so
        # this is the same rule the rest of the parsers follow.
        tls_insecure, certificate_pin = tls_verification_from_query(query)
        shadowtls_version: int | None = None
        if protocol == "shadowtls":
            version_raw = _clean("version")
            if version_raw is None:
                shadowtls_version = 3
            else:
                try:
                    shadowtls_version = int(version_raw)
                except ValueError:
                    return None
                if shadowtls_version not in (1, 2, 3):
                    return None
            if shadowtls_version == 1:
                password = ""
            elif not password:
                return None
        elif not password:
            return None

        return Config(
            protocol=protocol,
            address=host,
            port=port,
            uuid_or_password=password,
            network=network,
            security="tls",
            sni=_clean("sni"),
            alpn=_clean("alpn"),
            tls_insecure=tls_insecure,
            certificate_pin=certificate_pin,
            shadowtls_version=shadowtls_version,
            remark=remark,
            raw_link=(
                _rewrite_userinfo(normalized, userinfo, split_before_path=True)
                if userinfo_changed
                else link.strip()
            ),
        )
    except Exception:
        return None


@dataclass(frozen=True)
class TuicCredential:
    """A stored TUIC credential, split the way the protocol needs it.

    Attributes:
        uuid: The v5 UUID head, or ``None`` for a v4 opaque token.
        secret: The v5 password half, or the whole v4 token.
    """

    uuid: str | None
    secret: str

    @property
    def is_v5(self) -> bool:
        """Whether this is a v5 ``UUID:PASSWORD`` pair (not a v4 token)."""
        return self.uuid is not None


def parse_tuic_credential(credential: object) -> TuicCredential | None:
    """Split a stored TUIC credential into its uuid/password halves.

    The single documented rule for the stored value, shared by every consumer
    so the base64 twin, the Clash twin and the sing-box probe cannot drift:
    the credential is percent-decoded and stripped ONCE, by
    :class:`~src.parsers.tuic.TuicParser`, and is then used VERBATIM. The only
    ``.strip()`` applied here is the emptiness verdict — a whitespace-only
    half is "missing" (the parsers reject such links outright), while a value
    that merely ends in whitespace (``%20``/``%09``) is a real credential and
    is published unchanged. Re-stripping it downstream silently rewrote the
    password, so one twin authenticated and the sibling twins answered
    "auth failed".

    A v5 credential is ``UUID:PASSWORD``. A v4 credential is one opaque token
    that may legally contain ``:``; only a UUID head makes a ``:`` a
    credential separator, so anything else stays a single token.

    Returns:
        The split credential, or ``None`` when it is empty/whitespace-only or
        one half of a v5 pair is blank.
    """
    text = str(credential or "")
    uuid_part, separator, password_part = text.partition(":")
    if separator and _UUID_RE.match(uuid_part.strip()) is not None:
        if not password_part.strip():
            return None
        return TuicCredential(uuid=uuid_part, secret=password_part)
    if not text.strip():
        return None
    return TuicCredential(uuid=None, secret=text)


# Scheme alternation: vmess, vless, trojan, ss, hysteria2, hy2,
# tuic, shadowtls, anytls.
# "hysteria2" requires the literal "2" (Hysteria v1 is a different protocol
# with no parser here). "hy2" is the short alias and must be listed explicitly
# — otherwise hy2:// links in source text are silently dropped by
# find_all_links and never reach the parser.
# wireguard:// is deliberately NOT here: there is no WireGuard parser (and no
# end-to-end support in probes/outputs), so extracting such links only burned
# parse budget on configs that were silently discarded afterwards.
# Scheme alternatives appear in three places below; keep them in sync.
_SCHEME_ALT = r"(?:vmess|vless|trojan|ss|hysteria2|hy2|tuic|shadowtls|anytls)"
# A link body must STOP before the next link: sources routinely join links
# with "," or ";" and a plain character class glued both into one
# unparseable match (both configs lost). The negative lookahead ends the run
# before a following scheme while still allowing commas inside query values
# ("alpn=h3,h2" has no "://" behind it).
# The backtick is excluded too: GitHub READMEs (the primary source) wrap
# links in markdown code spans, and a glued trailing "```" corrupted the port
# past parsing (vless://…:443` -> int("443`") raised) — whole configs lost.
_BEFORE_NEXT_SCHEME = rf"(?!\b{_SCHEME_ALT}://)"
# Not-a-link-character run with the next-scheme lookahead folded in.
# C0 controls (``\x00``-``\x1f``) and DEL are never link text: ``\s`` stops
# only at whitespace, so a NUL inside a remark used to ride into the match
# (``#frag\x00next``) and into the published display name. Excluding the whole
# control block keeps extraction to printable text; a host carrying one is
# still rejected later by :func:`is_valid_host`.
_BODY_RUN = rf"(?:{_BEFORE_NEXT_SCHEME}[^\s\x00-\x1f\x7f<>'\"()\[\]{{}}`])+"

_MAX_LINK_CHARS = 16 * 1024

PROTOCOL_PATTERN = re.compile(
    # Leading \b: scheme names all start with a word char, so \b anchors the
    # match to a scheme boundary.  Without it, substrings matched the ``ss``
    # alternative inside unrelated words — e.g. ``boss://x``, ``sss://x`` and
    # ``less://x`` were all extracted as ``ss://x`` false positives.
    rf"\b{_SCHEME_ALT}://"
    # Optional userinfo terminated by "@".  "?" and "#" are excluded so a
    # remark containing "@" (ad remarks do) is not mistaken for userinfo.
    # "/" is excluded as well — userinfo never spans a path — and the run is
    # POSSESSIVE (*+).  Both keep the scan linear: with "/" allowed, a source
    # file of repeated "scheme://" made this group walk the entire tail hunting
    # for "@" at every match start — O(n²) overall (measured: 240 KB of filler
    # probed for 54 s; a 12 MB download would have burned hours of CPU).  The
    # possessive only cuts the failure-path re-scan; on the success path the
    # class already stops at the first "@", so extraction is unchanged
    # (byte-identical over the whole parser test corpus).
    r"(?:[^/\s\x00-\x1f\x7f<>'\"()\[\]{}@?#]*+@)?"
    # Either a bracketed IPv6 literal in the host position followed by the
    # rest of the link, or a plain (bracket-free) remainder.  Brackets are
    # accepted ONLY in the host position: allowing them anywhere would make
    # ``[vless://a@b:443]`` and markdown links swallow the closing bracket.
    rf"(?:\[[0-9A-Fa-f:.]+\](?:{_BEFORE_NEXT_SCHEME}[^\s\x00-\x1f\x7f<>'\"()\[\]{{}}`])*|{_BODY_RUN})",
    re.IGNORECASE,
)


#: Trailing junk stripped from the authority/query part of an extracted link
#: (see :func:`find_all_links` for why each character is here).
_LINK_BODY_TRAILING_JUNK = ",;:.?)]}>`*~|"
#: Trailing junk stripped from the ``#fragment``. Narrower on purpose: a
#: fragment is a display name, and "?" / "." / "~" / "=" are ordinary
#: characters in one. Only the list separators a source glues on and the
#: markdown code/emphasis markers are removed — everything the extraction
#: pattern cannot even contain (``)``/``]``/``}``/``>``/backtick inside the
#: body class) never reaches here.
_LINK_FRAGMENT_TRAILING_JUNK = ",;`*"


def _strip_link_tail(link: str) -> str:
    """Strip source-glued trailing characters, per half of the link.

    The URI is everything before the FIRST ``#`` (per RFC 3986 the fragment
    starts there and may itself contain ``#``); the fragment is everything
    after it. Both halves are stripped with their own junk set: a ``.``/``,``
    glued to the URI (``...:443.,#frag``) is prose, while inside the fragment
    those characters are ordinary text. The old ``rpartition`` (last ``#``)
    left URI junk before an early ``#`` in place, so the port arrived as
    ``"443.,"`` and the whole config was lost.
    """
    uri, separator, fragment = link.partition("#")
    if not separator:
        return _strip_uri_junk(link)
    return f"{_strip_uri_junk(uri)}#{fragment.rstrip(_LINK_FRAGMENT_TRAILING_JUNK)}"


def _strip_uri_junk(uri: str) -> str:
    clean = uri.rstrip(_LINK_BODY_TRAILING_JUNK)
    stripped = uri[len(clean) :]
    query = clean.partition("?")[2]
    # A trailing dot immediately after a query value is often an FQDN suffix
    # ("?sni=cdn.example.com."): dropping it silently changed the SNI the
    # subscriber would present. Prose punctuation after the dot is still
    # stripped; only the dot itself is restored, and only in a query value.
    if stripped.startswith(".") and "=" in query and clean and clean[-1].isalnum():
        clean += "."
    return clean


def find_all_links(text: str | None) -> list[str]:
    """Find all proxy links in arbitrary text."""
    if not text or not isinstance(text, str):
        return []
    links = [
        match.group(0)
        for match in PROTOCOL_PATTERN.finditer(text)
        if len(match.group(0)) <= _MAX_LINK_CHARS
    ]
    # Trailing characters that real sources glue onto a link without being part
    # of it. The two sets are deliberately DIFFERENT, because the two halves of
    # a link accept different characters (RFC 3986): the authority/query part
    # is a URI whose tail a source may complete with prose, while the fragment
    # is a free-form display name in which these characters are ordinary text.
    #
    # Body (``#`` not reached): prose punctuation (",;:." "?") , closing markup
    # (markdown links, ``</code>``/template braces) and the markdown
    # inline-code backtick. GitHub READMEs routinely wrap links in ``…``, and a
    # trailing backtick used to ride onto the port ("8388`"), fail
    # split_host_port and silently drop the config (vmess/vless still parsed but
    # published the polluted raw_link). Trailing "*" / "~" are prose/emphasis
    # leftovers. Trailing "." is sentence punctuation ("…:443." ends a
    # sentence): base64 alphabets contain no dots, and a fully-qualified root
    # dot ("host.example.com.") is equivalent to none once split — without the
    # strip the port arrived as "443.", failed int() inside split_host_port and
    # the whole config was lost. '=' is deliberately NOT stripped: it is
    # legitimate base64 padding at the end of vmess/ss payloads, and
    # safe_b64decode re-pads anyway; the reported prose case ('#X =') is
    # separated by a space, where the body class already stops.
    #
    # Fragment: only the list/emphasis leftovers are removed. "?" / "." / "~" /
    # "=" are legal fragment characters and a remark ends in them often enough
    # ("v1.0.", "Node A?", "~fast") that stripping them mangled the display name
    # — and two remarks that differ only in a stripped character collapsed into
    # the same Clash proxy name, or into a "base #2" the user never saw.
    return [_strip_link_tail(link) for link in links]


# --- garbage / placeholder detection ---

# Placeholders used in example/template configs (not real servers).
_PLACEHOLDER_PATTERNS = re.compile(
    r"(?i)"
    r"\bUUID\b"  # literal "UUID" instead of real uuid
    r"|\bSERVER_IP"  # SERVER_IP, SERVER_IP_1, SERVER_IP_2... (no trailing \b: _ is a word char)  # noqa: E501
    r"|\bPUBLIC_KEY"  # PUBLIC_KEY, PUBLIC_KEY_1, ... (no trailing \b: would block _N suffix)  # noqa: E501
    r"|\bSHORT_ID"  # SHORT_ID, SHORT_ID_1, ... (no trailing \b: would block _N suffix)  # noqa: E501
    r"|\bPASSWORD\b"  # literal "PASSWORD"
    r"|\byour[_-]?domain\b"  # yourdomain.com, your-domain.com (word-bounded: not yourdomains.com)  # noqa: E501
    r"|\bexample\.com\b",  # example.com (IANA reserved; word-bounded: not bestexample.com)  # noqa: E501
)

# The subset of _PLACEHOLDER_PATTERNS that is safe to match *inside* a
# credential: everything except ``\bUUID\b`` / ``\bPASSWORD\b``, which
# false-positive on real credentials ("super-password-2024", "not-a-uuid-pass").
# Those two are handled by whole-value exact match in _is_garbage_credential.
_CREDENTIAL_PLACEHOLDER_PATTERNS = re.compile(
    r"(?i)"
    r"\bSERVER_IP"
    r"|\bPUBLIC_KEY"
    r"|\bSHORT_ID"
    r"|\byour[_-]?domain\b"
    r"|\bexample\.com\b",
)

# Advertising in remark — Telegram handles, URLs, promotional text.
# These configs are real servers but the remark is an ad for a channel/site.
# We filter them out so the subscription stays clean.
# Case-insensitive: ad remarks frequently use mixed case ("OneClickVPN",
# "V2Ray Pool", "Gozargah", "OPENPROXYLIST").  Without (?i) these slipped
# through the filter — _PLACEHOLDER_PATTERNS already used (?i), this one
# did not, which was an inconsistency that silently let mixed-case ads in.
#
# The TLD alternatives end in ``(?![-\w])`` instead of ``\b``: a word boundary
# also matches before a hyphen, so "Host.ru-1" — a perfectly ordinary
# hostname label — was read as a ".ru" ad and the CONFIG DROPPED. A TLD that
# runs into a letter or a hyphen is part of a longer label, not a domain
# ending. Everything else (".com", "t.me/…", "@handle") still matches, and a
# sentence-final dot ("…CONTACT ME.") still does too.
#
# ``(?i)`` must stay glued to the FIRST alternative. Written on a line of its
# own, the following ``r"|@"`` fragment opens a new — EMPTY — branch: the
# pattern then matches at position 0 of every string, so _has_ad_remark()
# reports every config as an ad and the garbage filter silently empties the
# whole subscription.
_AD_PATTERNS = re.compile(
    # A channel handle is "@name", written in lowercase with at least three
    # characters. A bare "@" matched ordinary display names ("US @ 1Gbps",
    # "DE @ Frankfurt"); requiring merely a non-space character still dropped
    # the no-space spelling ("US @1Gbps"), and requiring a letter still
    # dropped a city ("DE @Frankfurt"). The (?-i:) group is case-SENSITIVE on
    # purpose: remarks spell handles lowercase, while the capitalised word
    # after "@" is a place or a person. The leading (?i) must stay: it is what
    # makes ".RU" / "V2RAY" below match, and a scoped (?-i:) only narrows it
    # for this one alternative.
    r"(?i)(?-i:@(?=[a-z][a-z0-9_]{2,}))"
    r"|https?://"
    r"|\.com(?![-\w])"
    r"|\.net(?![-\w])"
    r"|\.org(?![-\w])"
    r"|\.ru(?![-\w])"
    r"|\.ir(?![-\w])"
    r"|\.io(?![-\w])"
    r"|\.me(?![-\w])"
    r"|t\.me/"
    r"|telegram"
    r"|channel"
    r"|subscribe"
    r"|канал"
    r"|подпиш"
    r"|купить"
    r"|openproxylist"
    r"|oneclickvpn"
    # Bounded quantifier, NOT ``v2ray.*pool``: the unbounded form re-scanned the
    # rest of the remark from every ``v2ray`` occurrence, so a remark that
    # repeats ``v2ray`` without ever containing ``pool`` cost O(n^2) — 17 s at
    # 160 KB, ~28 h at the 12 MB source download limit, with GarbageFilter
    # hanging the whole run before any sampling or dedup could shrink the input.
    # ``.`` (not ``[^\s]``) so the real ad remarks this targets — "V2Ray Pool",
    # "v2ray free pool" — keep matching across their spaces.
    r"|v2ray.{0,64}?pool"
    r"|shadowproxy"
    r"|gozargah",
)

# Upper bound on how much of a remark :func:`_has_ad_remark` inspects.  A remark
# is a display name: real ones are a few dozen characters, while the ``#fragment``
# of a link taken straight from a public source is bounded only by the 12 MB
# download limit.  Ad markers sit at the front of a remark, so scanning a fixed
# prefix loses nothing in practice and keeps the filter's cost constant per
# config no matter what a source ships.
_MAX_AD_SCAN_CHARS = 512

# Valid UUID format: either the hyphenated 8-4-4-4-12 form or 32 hex chars
# with NO hyphens at all. Module-level so it is compiled once, not looked up
# in re's internal cache on every is_garbage_config() call. Both are valid
# RFC 4122 representations that vmess/vless sources emit. Mixed hyphenation
# ("8-4-4 4-12" variants) is not an RFC 4122 representation — accepting it
# used to let hybrid-shaped garbage through and publish dead configs.
# ``\Z`` (not ``$``) so a trailing newline — e.g. from ``json.loads`` of a
# vmess "id" field — cannot sneak past validation.
_UUID_RE = re.compile(
    r"(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{32})\Z",
)

# Port-hopping spec shared with hysteria2.py: at least two ASCII ports joined
# by "-" (range) or "," (list). ASCII digits only — ``\d`` would also match
# e.g. Arabic-Indic numerals, which no client accepts.
_HOPPING_RANGE_RE = re.compile(r"[0-9]{1,5}(?:[-,][0-9]{1,5})+")
#: One hop entry, separator OPTIONAL: a single port ("443") belongs to the same
#: merged set as a range and must take part in the merge. Whether the merged
#: result is hopping at all is decided by :data:`_HOPPING_RANGE_RE`.
_HOPPING_ENTRY_RE = re.compile(r"[0-9]{1,5}(?:[-,][0-9]{1,5})*")

# Transports/securities the downstream writers and probes can express. Anything
# else (legacy kcp, quic on a vless link, typos) fails the parsers' transport
# validation, i.e. the link is rejected with a logged reason: an unrecognised
# TRANSPORT is not merely a renamed header, and publishing it would ship a
# config whose transport nobody can express.
#
# Aliases normalised by :func:`normalize_transport`:
#   * Xray's TransportProtocol.Build maps both ``raw`` and ``tcp`` to TCP;
#   * ``splithttp`` is the former name of xhttp;
#   * ``http`` is the v2rayN ``type=http`` / ``net=http`` spelling of the
#     HTTP/2 TRANSPORT — the same thing as ``h2``, and NOT the TCP header
#     obfuscation ``net=tcp, type=http`` (that one is a headerType; see
#     :func:`normalize_tcp_header_type`). Conflating the two published an
#     H2 link as Mihomo's ``network: http`` (HTTP/1.1 request framing), i.e.
#     a config that cannot connect.
_ALLOWED_NETWORKS = frozenset(
    {"tcp", "ws", "grpc", "h2", "http", "httpupgrade", "xhttp", "splithttp"}
)
_ALLOWED_SECURITIES = frozenset({"none", "tls", "reality"})

#: Canonical transport spellings: every alias above is folded into one name, so
#: ``net=http`` and ``net=h2`` cannot hash differently or take different paths
#: through the writers.
_TRANSPORT_ALIASES = {"raw": "tcp", "splithttp": "xhttp", "http": "h2"}

#: The HTTP/2 transport, after alias folding. The pinned Xray core cannot load
#: it any more (removed in v24.12.18) and the QUIC stage only serves
#: hysteria2/tuic/anytls/shadowtls, which cannot carry it — so NO probe in this
#: pipeline can verify such a config. It is therefore refused everywhere with an
#: explicit reason (:func:`transport_verdict`) instead of being parsed,
#: probed as "unsupported" and then published by a twin anyway.
UNPROBEABLE_TRANSPORTS = frozenset({"h2"})

# TCP ``headerType`` / ``header.type`` values that are RECOGNISED. Unlike the
# transport, this field only selects an obfuscation of the plain-TCP stream —
# the endpoint, credentials and port are unaffected. Values seen in the wild:
#   none / tcp      no obfuscation (also what an absent headerType means)
#   http            HTTP request obfuscation (the one both writers express)
#   srtp / utp      legacy SRTP / UTP framing
#   dtls            DTLS 1.2 framing
#   wireguard       WireGuard framing
#   wechat-video    WeChat video framing
#   tls             TLS-framed TCP (sing-box)
#   ws / grpc / …   panels that duplicate the transport name into headerType
# Anything outside this set is unknown: the caller logs a warning and keeps the
# link, which is then refused by the twins because a header nobody can express
# must not be published as a plain-TCP config.
_KNOWN_TCP_HEADER_TYPES: frozenset[str] = (
    frozenset(
        {
            "",
            "none",
            "tcp",
            "http",
            "srtp",
            "utp",
            "dtls",
            "wireguard",
            "wechat-video",
            "tls",
        }
    )
    | _ALLOWED_NETWORKS
)

#: The TCP header obfuscations this pipeline can EXPRESS, for the plain-TCP
#: transport: ``net=tcp, type=http`` (vmess) / ``type=tcp&headerType=http``
#: (vless, trojan). Xray compiles it to ``tcpSettings.header.type=http`` with a
#: real HTTP/1.1 request; Mihomo expresses the same framing as
#: ``network: http`` + ``http-opts``. Anything else is preserved but refused at
#: publication — see :func:`normalize_tcp_header_type`.
SUPPORTED_TCP_HEADER_TYPES = frozenset({"http"})

#: Spellings that mean "no header obfuscation" (also what an absent field
#: means). ``tcp`` is what most panels emit for a plain stream.
_PLAIN_TCP_HEADER_TYPES = frozenset({"", "none", "tcp"})


def normalize_transport(value: object) -> str | None:
    """Canonical transport name for *value*, or ``None`` when unsupported.

    Case-folded, whitespace-trimmed, aliases folded (see
    :data:`_TRANSPORT_ALIASES`). A value outside :data:`_ALLOWED_NETWORKS`
    (legacy ``kcp``, ``quic`` on a link that is not QUIC, a typo) returns
    ``None``: the caller fails the link closed there and logs the reason,
    instead of parsing a config whose transport no writer or probe can
    reproduce.
    """
    text = str(value or "").strip().lower()
    text = _TRANSPORT_ALIASES.get(text, text)
    return text if text in _ALLOWED_NETWORKS else None


#: Protocols whose transport is fixed by the protocol itself: hysteria2/tuic
#: run over QUIC, anytls/shadowtls over plain TLS-on-TCP. Their parsers set
#: ``network`` themselves and no link parameter can change it, so the value is
#: not validated against the link-transport vocabulary (an ``anytls`` link
#: saying ``type=ws`` is not a ws link — there is no such thing).
_FIXED_TRANSPORT_PROTOCOLS = frozenset(
    {"hysteria2", "hy2", "tuic", "anytls", "shadowtls"}
)


def config_transport(cfg: Config) -> str:
    """Canonical transport of *cfg*, or ``""`` when it cannot be expressed.

    The one place a :class:`Config`'s ``network`` is read, so the probe, both
    twins and the dedup key cannot disagree about it. An empty value means
    "not expressible" and every caller must fail closed on it — an unknown
    transport (``kcp``, ``quic`` on a vless link, a typo) is not plain TCP and
    must never be dialled as such.
    """
    raw = str(cfg.network or "").strip().lower()
    if not raw:
        return "tcp"
    protocol = str(cfg.protocol or "").strip().lower()
    if protocol in _FIXED_TRANSPORT_PROTOCOLS:
        return "quic" if raw == "quic" else "tcp"
    return normalize_transport(raw) or ""


def normalize_tcp_header_type(value: object, *, network: str = "tcp") -> str | None:
    """Canonical TCP header obfuscation for a link, or ``None`` for plain TCP.

    Args:
        value: The raw ``type`` / ``headerType`` spelling from the link.
        network: The link's (already normalized) transport. The header field
            only has meaning on plain TCP: Xray and Mihomo both apply the
            ws/grpc/xhttp framing of the transport, and v2rayN itself only
            emits ``type`` for ``net=tcp``. A header on any other transport is
            therefore dropped to ``None`` — publishing it would keep a field
            in the raw link that every client ignores, i.e. an inert flag.

    Returns:
        ``None`` for plain TCP (absent, empty, ``none``, ``tcp``, or a panel
        that duplicated the transport name into the header field), ``"http"``
        for the HTTP-request obfuscation both writers express, and the
        lower-cased value for anything else — a header this pipeline cannot
        reproduce, which the twins refuse with an explicit reason instead of
        silently downgrading it to plain TCP.
    """
    text = str(value or "").strip().lower()
    if str(network or "").strip().lower() != "tcp":
        # The field only has meaning on plain TCP: Xray and Mihomo both apply
        # the ws/grpc/xhttp framing of the transport, and v2rayN itself only
        # emits ``type`` for ``net=tcp``. A header on any other transport is
        # dropped, rather than kept in the raw link as a field every client
        # ignores (an inert flag is exactly what this module refuses to
        # publish). A hand-built Config that pairs one with another transport
        # is caught by :func:`transport_verdict` instead of being normalised.
        return None
    if text in _PLAIN_TCP_HEADER_TYPES or text == str(network or "").strip().lower():
        return None
    return text or None


def tcp_http_obfuscated(cfg: Config) -> bool:
    """Whether *cfg* is plain TCP with the HTTP-request header obfuscation.

    The single predicate the writers and the probes use, so a config can
    never be published as plain TCP in one twin and as HTTP-obfuscated in the
    other. A hand-built config that pairs the header with a non-TCP transport
    is not obfuscated as far as this pipeline is concerned: it cannot be
    expressed, and :func:`transport_verdict` says so.
    """
    if str(cfg.header_type or "").strip().lower() not in SUPPORTED_TCP_HEADER_TYPES:
        return False
    return config_transport(cfg) == "tcp"


def is_known_tcp_header_type(value: str | None) -> bool:
    """Return ``True`` when *value* is a recognised TCP ``headerType``.

    Shared by the vmess and vless parsers so the two agree on what "known"
    means; see :data:`_KNOWN_TCP_HEADER_TYPES` for the rationale. An empty or
    whitespace-only value is "known": it is a missing header, not a bad one.
    """
    return str(value or "").strip().lower() in _KNOWN_TCP_HEADER_TYPES


def is_valid_host(host: str | None) -> bool:
    """Return ``True`` when *host* is a plausible DNS name / IP literal.

    Rejects empty values, whitespace, path separators, control characters
    (``ord < 33`` or ``127``) and URL delimiters that would split the link
    differently downstream. A ``:`` is only allowed inside a valid IP literal
    (bracketless IPv6 such as ``2001:db8::1``) — the port travels separately,
    so any other colon means the authority was mis-split.
    """
    if not isinstance(host, str):
        return False
    if not host or not host.strip():
        return False
    if "/" in host or "\\" in host:
        return False
    if any(ord(c) < 33 or ord(c) == 127 for c in host):
        return False
    if ":" in host:
        try:
            ipaddress.ip_address(host.strip().strip("[]"))
        except ValueError:
            return False
    else:
        # DNS label rules (RFC 1035 LDH): a name that can never resolve
        # wastes a probe and, via the authority, a whole config. A single
        # trailing root dot (``example.com.``) is a fully-qualified spelling
        # and is allowed; anything else with empty labels or a leading
        # hyphen/dot is not a name no client can dial. Underscore is not
        # LDH (RFC 1035) and never appears in a dialable hostname.
        fqdn = host.strip()
        candidate = fqdn[:-1] if fqdn.endswith(".") and len(fqdn) > 1 else fqdn
        if not candidate or candidate.startswith(("-", ".")) or candidate.endswith("-"):
            return False
        if ".." in candidate:
            return False
        if "_" in candidate:
            return False
        if len(candidate) > 253:
            return False
        for label in candidate.split("."):
            if not label or len(label) > 63:
                return False
            if label.startswith("-") or label.endswith("-"):
                return False
    bad_host_chars = (
        "!",
        "?",
        "#",
        "@",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        "<",
        ">",
        '"',
        "'",
        "`",
        ";",
        ",",
        "%",
        "$",
        "&",
        "+",
        "*",
        "=",
        "~",
        "|",
        "^",
    )
    return not any(c in host for c in bad_host_chars)


def _split_link_userinfo(body: str) -> tuple[str, str]:
    """Split a fragment-less link body into ``(userinfo, link_without_userinfo)``.

    Only the authority component is inspected: the ``@`` must appear before the
    first ``/`` or ``?``, otherwise an ``@`` inside a path or query string would
    be mistaken for the userinfo separator.

    Args:
        body: Link with the ``#fragment`` already removed.

    Returns:
        ``(userinfo, rest)`` where *rest* is *body* with ``userinfo@`` removed.
        ``userinfo`` is ``""`` when the link carries no credentials.
    """
    scheme_end = body.find("://")
    if scheme_end == -1:
        return ("", body)
    after_scheme = body[scheme_end + 3 :]
    authority_end = min(
        (i for i in (after_scheme.find("/"), after_scheme.find("?")) if i != -1),
        default=len(after_scheme),
    )
    at = after_scheme.rfind("@", 0, authority_end)
    if at == -1:
        return ("", body)
    return (after_scheme[:at], body[: scheme_end + 3] + after_scheme[at + 1 :])


def _authority_host(body: str) -> str:
    """Best-effort host of a link authority, without port or userinfo.

    Purely textual: a malformed link yields whatever host part can be read off
    it, and the caller only asks whether that NAME is reserved. A bracketed IPv6
    literal keeps its content; an unbracketed one loses everything after the
    first colon (an authority that cannot be read is not a host name, so it can
    never be mistaken for a reserved one).
    """
    after_scheme = body.split("://", 1)[1] if "://" in body else body
    authority = re.split(r"[/?#]", after_scheme, maxsplit=1)[0]
    host = authority.rsplit("@", 1)[-1].strip()
    if host.startswith("["):
        return host[1:].partition("]")[0]
    return host.split(":", 1)[0]


def _has_ad_remark(remark: str) -> bool:
    """Judge a remark as advertising (channel handle, URL, promotional text).

    Only the first :data:`_MAX_AD_SCAN_CHARS` characters are inspected, so the
    check costs the same for a 30-character display name and for a multi-megabyte
    ``#fragment`` pulled from a public source.  Shared by both branches of
    :func:`is_garbage_config` so a link string and the :class:`Config` parsed
    from it are judged identically.

    Args:
        remark: Display name, already percent-decoded.

    Returns:
        ``True`` when the remark carries an advertising marker.
    """
    return _AD_PATTERNS.search(remark[:_MAX_AD_SCAN_CHARS]) is not None


def _is_garbage_credential(protocol: str, credential: str) -> bool:
    """Judge a single credential (uuid / password) as placeholder or malformed.

    Shared by both branches of :func:`is_garbage_config` so that a link string
    and the :class:`Config` parsed from it are always judged identically — the
    two used to disagree (``vless://garbage@host:443`` passed as a string while
    the equivalent Config was rejected).

    ``UUID`` / ``PASSWORD`` are matched only as the *whole* value: as
    sub-patterns they false-positive on real credentials such as
    ``super-password-2024``.  The remaining placeholders are matched anywhere
    (see :data:`_CREDENTIAL_PLACEHOLDER_PATTERNS`).

    Args:
        protocol: Protocol / link scheme (case-insensitive).
        credential: ``uuid_or_password`` value, already percent-decoded.

    Returns:
        ``True`` when the credential cannot belong to a real server.
    """
    proto = str(protocol or "").lower()
    if not credential:
        # These three protocols cannot work without a credential.
        return proto in ("vless", "vmess", "tuic")
    if credential.upper() in ("UUID", "PASSWORD"):
        return True
    if _CREDENTIAL_PLACEHOLDER_PATTERNS.search(credential):
        return True
    # A vless/vmess uuid must look like a real UUID (8-4-4-4-12 hex, hyphens
    # optional), not literal "UUID" or arbitrary text.
    if proto in ("vless", "vmess"):
        return _UUID_RE.match(credential) is None
    # TUIC v5 uses ``UUID:PASSWORD`` — but a non-UUID head is a v4 token
    # (opaque, colons allowed), not garbage: the parser keeps it and the
    # probe decides. Only literal placeholders ("UUID:pass") are rejected.
    if proto == "tuic" and ":" in credential:
        uuid_part = credential.split(":", 1)[0]
        return uuid_part.upper() in ("UUID", "PASSWORD")
    return False


def is_garbage_config(link_or_config: str | Config) -> bool:
    """Check if a link or Config is a placeholder/template, not a real server.

    Detects:
    - Literal placeholders: UUID, SERVER_IP_1, PUBLIC_KEY, SHORT_ID, PASSWORD
    - Example domains: example.com, yourdomain.com
    - Template remarks: "Replace ... with your ..."

    Returns ``True`` for ``None`` input (treat as garbage — safer to filter
    out than to crash on ``str(None)``).
    """
    if link_or_config is None:
        return True

    # Empty/whitespace-only strings are garbage (no real config is empty).
    if isinstance(link_or_config, str) and not link_or_config.strip():
        return True

    if isinstance(link_or_config, Config):
        cfg = link_or_config
        # Watermark masquerade: a source-crafted vmess with add="0.0.0.0"
        # mimics the display-only watermark the writer prepends. With
        # validators off it would be published and then silently dropped on
        # fast-track reparse (the runner treats it as the watermark).
        if (
            str(cfg.address).strip() == "0.0.0.0"
            and str(cfg.protocol).lower() == "vmess"
        ):
            return True
        # Check address, sni, host, pbk, sid for placeholders.
        # NOTE: uuid_or_password AND remark are deliberately EXCLUDED from the
        # combined regex check because ``\bUUID\b`` and ``\bPASSWORD\b`` would
        # false-positive on real credentials/remarks that contain those words
        # (e.g. trojan password "not-a-uuid-password", remark "free-password-vpn").
        # Both are validated separately below with exact-match checks only.
        fields_to_check = [
            cfg.address or "",
            cfg.sni or "",
            cfg.host or "",
            cfg.pbk or "",
            cfg.sid or "",
        ]
        combined = " ".join(str(f) for f in fields_to_check)
        if _PLACEHOLDER_PATTERNS.search(combined):
            return True
        # Documentation / loopback host NAMES (RFC 2606 example.*, RFC 6761
        # .test/.invalid/.localhost, "localhost"). The address guard refuses
        # the same names (is_blocked_literal), so without this the two stages
        # disagreed: a config on "example.org" was "real" here while no
        # validator would ever connect to it. Checked on the name-shaped fields
        # only — pbk/sid are base64, not hostnames. is_reserved_hostname never
        # resolves anything, and only whole names / TLD-position labels are
        # matched, so "myexample.com" and "test.myserver.com" stay real.
        if any(
            is_reserved_hostname(field) for field in (cfg.address, cfg.sni, cfg.host)
        ):
            return True
        # remark: check for literal placeholder values only (not word-boundary).
        if cfg.remark:
            remark_upper = cfg.remark.upper().strip()
            if remark_upper in (
                "UUID",
                "PASSWORD",
                "SERVER_IP",
                "PUBLIC_KEY",
                "SHORT_ID",
            ):
                return True
            # Filter advertising: @channel, http://, .com, .net, etc.
            if _has_ad_remark(cfg.remark):
                return True
        # uuid_or_password: literal placeholders + per-protocol format.  An
        # empty credential is garbage for vless/vmess/tuic (parsers reject
        # those, but is_garbage_config must be safe if called directly).
        return _is_garbage_credential(cfg.protocol, cfg.uuid_or_password)

    # String link — check raw text for placeholders.
    # Mirror the Config path: ``\bUUID\b`` / ``\bPASSWORD\b`` are NOT run on the
    # URL fragment (remark) nor on the userinfo (credential) because they
    # false-positive on real values such as ``free-password-vpn`` or
    # ``super-password-2024``.  Both go through the same narrower checks the
    # Config path uses (_is_garbage_credential / exact match + ad filter).
    raw = str(link_or_config)
    body, _, remark = raw.partition("#")
    scheme, _, _ = body.partition("://")
    userinfo, body_without_userinfo = _split_link_userinfo(body)
    # A rewritten body is the only reliable "this link carried userinfo" signal:
    # _split_link_userinfo also returns an empty userinfo for ``vless://@host``,
    # which IS garbage, while a link that keeps its credential elsewhere
    # (vmess:// stores it inside the base64 JSON) has no userinfo at all and must
    # not be judged as if the credential were empty.
    if body_without_userinfo != body:
        credential = _safe_unquote(userinfo).strip()
        # Plain shadowsocks userinfo is ``method:PASSWORD``; the Config branch
        # only ever holds the password half (``ss_method`` is not scanned), so
        # the string branch must judge the same part or the two disagree
        # (``ss://aes-256-gcm:PASSWORD@host:8388`` — literal placeholder as
        # the password — passed as a string while its Config was rejected).
        # SIP002 / legacy userinfos are base64 and contain no colon, so they
        # keep the whole-value check.
        if scheme.strip().lower() == "ss" and ":" in credential:
            credential = credential.split(":", 1)[1]
        elif scheme.strip().lower() == "ss" and credential:
            # SIP002 userinfo is base64(method:password) with no colon in
            # the encoded form: decode it and judge the password half, so
            # a placeholder password is caught in both branches.
            try:
                _cleaned = (
                    _B64_NOISE_RE.sub("", credential)
                    .replace("-", "+")
                    .replace("_", "/")
                )
                _body = _cleaned.rstrip("=")
                if _body and len(_body) % 4 != 1:
                    _padded = _body + "=" * (-len(_body) % 4)
                    _decoded = base64.b64decode(_padded, validate=True).decode(
                        "utf-8", errors="replace"
                    )
                    if ":" in _decoded:
                        _pass = _decoded.split(":", 1)[1]
                        if _is_garbage_credential("ss", _pass):
                            return True
            except Exception as exc:  # best-effort decode probe
                logger.debug("ss base64 userinfo probe failed: %s", exc)
        if _is_garbage_credential(scheme.strip(), credential):
            return True
    # The placeholder scan mirrors the Config path's body scan: the whole
    # query must NOT be scanned — that flagged
    # ``hy2://realpass@h:443?obfs-password=abc`` "garbage" because
    # \bPASSWORD\b matched inside the obfs parameter name while the same link
    # parsed into a Config passed as real.
    body_for_placeholder_scan = body_without_userinfo.split("?", 1)[0]
    if _PLACEHOLDER_PATTERNS.search(body_for_placeholder_scan):
        return True
    # Documentation / loopback host NAMES, same rule as the Config branch
    # (see is_garbage_config): the authority is judged as a name, without DNS,
    # so the string and Config verdicts cannot drift apart.
    if is_reserved_hostname(_authority_host(body_for_placeholder_scan)):
        return True
    # But the query values that DO reach Config fields (``sni`` / ``host`` /
    # ``pbk`` / ``sid``, via parse_qs_single in every parser) are scanned by
    # the Config branch, so scan exactly those values here too — otherwise
    # ``trojan://real-pass@real-server.net:443?sni=example.com`` passed as a
    # string while its Config was rejected.
    if "?" in body_without_userinfo:
        query = parse_qs_single(body_without_userinfo.split("?", 1)[1])
        query_fields = " ".join(
            query.get(name) or "" for name in ("sni", "host", "pbk", "sid")
        )
        if _PLACEHOLDER_PATTERNS.search(query_fields):
            return True
        # The Config branch also rejects documentation/loopback NAMES in sni
        # and host (is_reserved_hostname); the string branch only ran the
        # placeholder regex, so `trojan://real-pass@real.net?sni=example.org`
        # was "real" as a string and "garbage" as its own Config.
        if any(
            is_reserved_hostname(query.get(name))
            for name in ("sni", "host")
            if query.get(name)
        ):
            return True
    # vmess:// carries its endpoint inside base64 JSON, not in the authority:
    # a template payload (add/sni/host = SERVER_IP / example.com / ...) never
    # matches the authority scan above because it is still encoded. Decode
    # best-effort and scan the same fields the Config branch scans. A payload
    # that does not decode is left alone — a lost placeholder label is better
    # than a false positive on an undecodable link.
    if scheme.strip().lower() == "vmess":
        try:
            _payload = body_without_userinfo.split("://", 1)[1]
            _payload = _payload.split("?", 1)[0]
            _decoded = safe_b64decode(_payload)
            if _decoded:
                _obj = json.loads(_decoded)
                if isinstance(_obj, dict):
                    _vmess_fields = " ".join(
                        str(_obj.get(name) or "") for name in ("add", "sni", "host")
                    )
                    if _PLACEHOLDER_PATTERNS.search(_vmess_fields):
                        return True
                    # Same reserved-name rule the Config branch applies to
                    # address/sni/host; without it a vmess payload pointing at
                    # example.org passed as a string and failed as a Config.
                    if any(
                        is_reserved_hostname(_obj.get(name))
                        for name in ("add", "sni", "host")
                    ):
                        return True
        except Exception as exc:  # best-effort decode probe, never fail-closed
            logger.debug("vmess placeholder JSON probe failed: %s", exc)
    if remark:
        decoded_remark = _safe_unquote(remark)
        if decoded_remark.upper().strip() in (
            "UUID",
            "PASSWORD",
            "SERVER_IP",
            "PUBLIC_KEY",
            "SHORT_ID",
        ):
            return True
        # Normalized first, exactly like a parsed Config's remark: the Config
        # branch only ever sees the capped 256-char remark, so scanning the raw
        # string up to 512 let an ad marker past the cap be "garbage" as a link
        # and "real" as the same link's Config.
        if _has_ad_remark(_normalize_remark(decoded_remark)):
            return True
    return False
