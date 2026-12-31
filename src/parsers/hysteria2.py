"""Hysteria2 protocol parser.

Hysteria2 links look like:
    hysteria2://PASSWORD@HOST:PORT?params#REMARK
    hy2://PASSWORD@HOST:PORT?params#REMARK

Query parameters:
    sni       — TLS SNI
    insecure  — skip certificate verification
    pinSHA256 — pinned certificate SHA-256
    alpn      — TLS ALPN
    obfs      — obfuscation type (salamander)
    obfs-password — obfuscation password
    mport     — port-hopping spec (``443-500``), equivalent to an authority
                range (``host:443-500``)

Hysteria2 also supports *port hopping*: the port component may be a range or a
comma-separated list (``host:443-500``, ``host:443,8443``); panels that cannot
put the range into the authority emit the same spec as the ``mport`` query
param instead. The two spellings are MERGED into one port set rather than
picking a winner, so ``host:8443?mport=443-500`` keeps both ports; the port
stored on the :class:`~src.parsers.base.Config` is the one the authority named
(else the lowest of the set), and the full spec survives in
``hopping_port_range`` for the Clash ``ports`` field and the dedup key.
"""

from __future__ import annotations

import re
from typing import ClassVar
from urllib.parse import quote

from src.parsers.base import (
    BaseParser,
    Config,
    _rewrite_userinfo,
    _safe_unquote,
    extract_remark,
    parse_qs_single,
    split_host_port,
    tls_verification_from_query,
)

_PORT_HOPPING_RE = re.compile(r"[0-9]{1,5}(?:[-,][0-9]{1,5})+")


def _clean_obfs(value: str | None) -> str | None:
    """Strip obfs values; whitespace-only is missing, not a value."""
    return value.strip() if value and value.strip() else None


def _validate_port_spec(value: str) -> tuple[str | None, int] | None:
    if not value or not value.isascii() or not _PORT_HOPPING_RE.fullmatch(value):
        single = value.isascii() and value.isdigit()
        if not single:
            return None
    # split(",") always yields at least one entry and zero is not a port.
    first_port = 0
    hopping = "," in value
    for entry in value.split(","):
        parts = entry.split("-")
        if len(parts) == 1:
            start_text = end_text = parts[0]
        elif len(parts) == 2:
            start_text, end_text = parts
            hopping = True
        else:
            return None
        if not start_text or not end_text:
            return None
        if not start_text.isascii() or not start_text.isdigit():
            return None
        if not end_text.isascii() or not end_text.isdigit():
            return None
        try:
            start = int(start_text)
            end = int(end_text)
        except (ValueError, OverflowError):
            # int() rejects over-long digit strings (sys digit limit) —
            # a port spec that cannot become an int is not a valid spec.
            return None
        if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
            return None
        first_port = first_port or start
    return (value if hopping else None, first_port)


def _port_spans(value: str) -> list[tuple[int, int]]:
    """Expand a validated port spec into inclusive ``(first, last)`` spans."""
    spans: list[tuple[int, int]] = []
    for entry in value.split(","):
        start_text, separator, end_text = entry.partition("-")
        try:
            start = int(start_text)
            end = int(end_text) if separator else start
        except (ValueError, TypeError):
            msg = f"invalid port spec {value!r}"
            raise ValueError(msg) from None
        spans.append((start, end))
    return spans


def merge_port_specs(specs: list[str]) -> tuple[str, int]:
    """Merge authority-port and ``?mport=`` specs into ONE port set.

    Both spellings describe the same endpoint and a panel may emit both (an
    explicit port plus a hopping range), so they are combined instead of one
    winning: letting the authority port win silently threw the hopping range
    away, and the link then hashed like a non-hopping one — deduplicate()
    published the same server twice and the "ports" hint vanished from the
    Clash entry.

    Args:
        specs: Non-empty list of validated port specs (single port, ``a-b``
            range or ``a,b`` list), in authority-then-query order. Only the
            first one is dialled.

    Returns:
        ``(merged, first_port)`` where *merged* is the canonical spec of the
        union (sorted, overlapping/adjacent spans merged, single ports kept as
        ``n``) and *first_port* is the port the authority named, else the
        lowest port of the merged set — the one :class:`Config` stores.

    Raises:
        ValueError: *specs* is empty (nothing to merge, no port to dial) or
            holds an unvalidated spec (fail-closed with a clear reason
            instead of an ``int()`` conversion error).
    """
    if not specs:
        msg = "merge_port_specs needs at least one validated port spec"
        raise ValueError(msg)
    if not isinstance(specs, list) or any(
        not isinstance(spec, str) or _validate_port_spec(spec) is None for spec in specs
    ):
        msg = f"merge_port_specs needs validated port specs, got {specs!r}"
        raise ValueError(msg)
    spans: list[tuple[int, int]] = []
    for spec in specs:
        spans.extend(_port_spans(spec))
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1] + 1:
            previous_start, previous_end = merged[-1]
            merged[-1] = (previous_start, max(previous_end, end))
        else:
            merged.append((start, end))
    canonical = ",".join(
        str(start) if start == end else f"{start}-{end}" for start, end in merged
    )
    return canonical, _port_spans(specs[0])[0][0]


def _authority_port(hostport: str) -> str | None:
    value = (hostport or "").strip()
    if value.startswith("["):
        close = value.find("]")
        if close == -1:
            return None
        rest = value[close + 1 :]
        # ``host:`` (and ``[::1]:``) carry an EMPTY port. That is a missing
        # port, not a broken one: returning "" made _validate_port_spec fail
        # and the whole link was rejected even when ?mport= held a valid
        # hopping range.
        return rest[1:] if rest.startswith(":") and len(rest) > 1 else None
    if value.count(":") != 1:
        return None
    port = value.rsplit(":", 1)[1].strip()
    return port or None


class Hysteria2Parser(BaseParser):
    """Parser for hysteria2:// and hy2:// links."""

    protocol: ClassVar[str] = "hysteria2"

    # Both "hysteria2://" and the short alias "hy2://" map to this parser.
    schemes: ClassVar[tuple[str, ...]] = ("hysteria2", "hy2")

    def can_parse(self, link: str) -> bool:
        """Check if this parser handles the given link scheme.

        Returns ``False`` (never raises) for ``None`` or empty input.
        """
        if not isinstance(link, str) or not link:
            return False
        low = link.strip().lower()
        return low.startswith("hysteria2://") or low.startswith("hy2://")

    def parse(self, link: str) -> Config | None:
        """Parse a hysteria2:// or hy2:// link into a Config object.

        Returns None if the link is malformed.
        """
        try:
            # Normalize hy2:// -> hysteria2://.  "hy2://" is 6 chars
            # (h,y,2,:,/,/) so we slice [6:] to skip the whole scheme;
            # [5:] would leave the second "/" and corrupt the password
            # with a leading "/" (e.g. "pass" -> "/pass").
            normalized = link.strip()
            low = normalized.lower()
            # Validate scheme — parse() must be self-guarding even if
            # can_parse() was not called (defence in depth: prevents
            # http://, hysteria://, etc. from being silently accepted).
            if not (low.startswith("hysteria2://") or low.startswith("hy2://")):
                return None
            if low.startswith("hy2://"):
                normalized = "hysteria2://" + normalized[6:]

            # urlparse doesn't extract userinfo for non-standard schemes,
            # so we parse manually: hysteria2://PASS@HOST:PORT?QUERY#REMARK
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

            # Split userinfo (password)
            userinfo_changed = False
            userinfo = ""
            if "@" in hostport:
                userinfo, hostport = hostport.rsplit("@", 1)
                decoded = _safe_unquote(userinfo)
                password = decoded.strip()
                # raw_link is published verbatim, so a normalized credential
                # must be written back into it: otherwise the subscriber's
                # client receives the original "%20" tail the probe never
                # tested (see parse_password_host_port).
                userinfo_changed = password != decoded
                if userinfo_changed:
                    userinfo = quote(password, safe="")
            else:
                password = ""

            # Reject empty / whitespace-only passwords (``password`` is already
            # stripped above, so the emptiness check covers both).
            if not password:
                return None

            # Strip path component (e.g. trailing "/" or "/path").
            if "/" in hostport:
                hostport = hostport.split("/", 1)[0]

            query = parse_qs_single(query_str)

            mport = (query.get("mport") or "").strip()
            parsed_mport = _validate_port_spec(mport) if mport else None
            if mport and parsed_mport is None:
                return None

            hostport = hostport.strip()
            authority_port = _authority_port(hostport)
            parsed_authority: tuple[str | None, int] | None = None
            if authority_port is not None:
                parsed_authority = _validate_port_spec(authority_port)
                if parsed_authority is None:
                    return None

            # Authority port and ?mport= are two spellings of ONE port set, so
            # they are merged (see merge_port_specs). A hop range used to be
            # dropped whenever the authority also carried a port.
            specs = [
                spec
                for spec, parsed in (
                    (authority_port, parsed_authority),
                    (mport, parsed_mport),
                )
                if spec is not None and parsed is not None
            ]
            if specs:
                merged_spec, port = merge_port_specs(specs)
                # A merged set of a single port is no hopping at all: it must
                # stay out of hopping_port_range so it hashes like a plain
                # port-only link.
                hopping_range = (
                    merged_spec if ("," in merged_spec or "-" in merged_spec) else None
                )
                # Write the dialled port back into the authority — with a
                # single-port mport the authority carried none, and with a
                # merged spec the authority spelling is not what gets dialled.
                if hostport.startswith("["):
                    close = hostport.find("]")
                    # A query port must not silently replace malformed text
                    # attached to the closing bracket of an IPv6 literal.
                    suffix = hostport[close + 1 :]
                    if close == -1 or (suffix and not suffix.startswith(":")):
                        return None
                    hostport = f"{hostport[: close + 1]}:{port}"
                else:
                    hostport = f"{hostport.rsplit(':', 1)[0]}:{port}"
            else:
                # No port anywhere: leave the authority as it is so
                # split_host_port rejects it (there is nothing to dial).
                hopping_range, port = None, 0

            parsed_hp = split_host_port(hostport)
            if parsed_hp is None:
                return None
            host, parsed_port = parsed_hp
            if parsed_port != port:
                return None

            _sni_raw = query.get("sni")
            sni = _sni_raw.strip() if _sni_raw and _sni_raw.strip() else None
            _alpn_raw = query.get("alpn")
            alpn = _alpn_raw.strip() if _alpn_raw and _alpn_raw.strip() else None

            _obfs = _clean_obfs(query.get("obfs"))
            if _obfs is not None and _obfs.lower() not in ("salamander", "none"):
                return None
            if _obfs is not None and _obfs.lower() == "none":
                # Explicit "no obfuscation": same as the parameter missing.
                # Rejecting it used to drop live configs.
                _obfs = None
            try:
                # ``tls_verification_from_query`` keeps "the link said nothing"
                # (``None``) apart from "the link asks for verification"
                # (``False``): with ``False`` a plain hy2 link overrode the
                # operator's ``tls_verify_certificates: false`` and every
                # self-signed server was reported DEAD.
                tls_insecure, certificate_pin = tls_verification_from_query(query)
            except ValueError:
                return None
            # Hysteria2 is always TLS-based.
            cfg = Config(
                protocol=self.protocol,
                address=host,
                port=port,
                uuid_or_password=password,
                network="quic",
                security="tls",
                sni=sni,
                alpn=alpn,
                tls_insecure=tls_insecure,
                certificate_pin=certificate_pin,
                fp=None,
                pbk=None,
                sid=None,
                flow=None,
                ss_method=None,
                # Salamander obfuscation: without these the Clash writer and
                # the sing-box probe dial an obfs-required server bare, and a
                # working config is recorded dead. is_garbage_config and
                # detect_country examine the authority/remark inputs, not
                # these dedicated fields, so the false positives that
                # motivated keeping the values only in raw_link cannot recur.
                obfs=_obfs,
                obfs_password=_clean_obfs(
                    query.get("obfs-password") or query.get("obfs_password")
                ),
                hopping_port_range=hopping_range,
                remark=remark,
                raw_link=_rewrite_userinfo(normalized, userinfo, split_before_path=True)
                if userinfo_changed
                else link.strip(),
            )
            return cfg
        except Exception:
            return None
