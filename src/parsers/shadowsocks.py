"""Shadowsocks (ss://) link parser.

Handles three ss:// formats:

1. SIP002 (most common)::

       ss://BASE64(method:password)@host:port#remark

   The userinfo before ``@`` is base64-encoded ``method:password``;
   after ``@`` is the plaintext ``host:port``; after ``#`` is the
   URL-encoded remark. Links carrying a ``plugin`` are rejected.

2. Legacy::

       ss://BASE64(method:password@host:port)#remark

   The entire payload after ``ss://`` (before ``#``) is base64-encoded
   ``method:password@host:port``.

3. Plain (no base64, rare)::

       ss://method:password@host:port#remark

   Credentials appear in plaintext.
"""

from __future__ import annotations

import base64
import re
from typing import ClassVar
from urllib.parse import parse_qsl, quote

from src.parsers.base import (
    _B64_NOISE_RE,
    BaseParser,
    Config,
    _safe_unquote,
    extract_remark,
    split_host_port,
)

_B64_BODY_RE = re.compile(r"[A-Za-z0-9+/]+")


def _strict_b64decode(data: str) -> str:
    """Decode base64, returning ``""`` unless *data* is valid base64.

    Unlike :func:`src.parsers.base.safe_b64decode`, characters outside the
    base64 alphabet are a hard failure instead of being silently discarded.
    This keeps ``ss://`` format detection deterministic: a plain-format
    userinfo such as ``aes-256-gcm:pa:ss`` must fail here so the parser falls
    through to the plain-format branch, rather than accepting the garbage
    bytes that lenient decoding happens to produce.

    Args:
        data: Candidate base64 text (standard or URL-safe alphabet, padding
            optional, whitespace ignored).

    Returns:
        The decoded utf-8 text, or ``""`` if *data* is not valid base64.
    """
    cleaned = _B64_NOISE_RE.sub("", data).replace("-", "+").replace("_", "/")
    body = cleaned.rstrip("=")
    if not _B64_BODY_RE.fullmatch(body):
        return ""
    padding = -len(body) % 4
    # A length of 4n+1 encodes no whole byte group and can never be valid.
    if padding == 3:
        return ""
    # No try/except around b64decode: the two guards above leave nothing for it
    # to reject (the body is pure alphabet and never 4n+1 long). The utf-8
    # decode uses replacement characters: a payload with stray non-utf-8 bytes
    # (e.g. an unusual password) is still parsed rather than silently dropped,
    # matching the other link decoders; credential corruption is far less costly
    # than losing a whole config.
    # The utf-8 decode uses replacement characters (never raises), so a payload
    # with stray non-utf-8 bytes (e.g. an unusual password) is still parsed
    # rather than silently dropped, matching the other link decoders.
    return base64.b64decode(body + "=" * padding, validate=True).decode(
        "utf-8", errors="replace"
    )


class ShadowsocksParser(BaseParser):
    """Parser for ``ss://`` Shadowsocks links (SIP002, legacy, and plain)."""

    protocol: ClassVar[str] = "ss"

    def parse(self, link: str) -> Config | None:
        """Parse a single ``ss://`` link into a :class:`Config`.

        Returns ``None`` for malformed input — never raises.
        """
        try:
            raw = link.strip()
            if not raw.lower().startswith("ss://"):
                return None

            body = raw[5:]  # strip "ss://"

            # 1. Split off the remark fragment (#remark, URL-encoded).
            if "#" in body:
                main, remark_raw = body.split("#", 1)
            else:
                main, remark_raw = body, ""
            remark = extract_remark(remark_raw)

            query_str = ""
            if "?" in main:
                main, query_str = main.split("?", 1)
                if any(
                    value.strip()
                    for key, value in parse_qsl(query_str)
                    if key == "plugin"
                ):
                    return None

            method: str | None = None
            password: str | None = None
            host_port: str | None = None

            # 3. Try SIP002: BASE64(method:password)@host:port
            #    unquote first — some sources percent-encode base64 padding
            #    ("=" -> "%3D") which would otherwise be rejected by the
            #    strict alphabet check in _strict_b64decode.
            if "@" in main:
                left, right = main.rsplit("@", 1)
                decoded = _strict_b64decode(_safe_unquote(left))
                if decoded and ":" in decoded:
                    method, password = decoded.split(":", 1)
                    host_port = right

            # 4. Try legacy: BASE64(method:password@host:port)
            legacy_suffix = ""
            if method is None:
                decoded = _strict_b64decode(_safe_unquote(main))
                if decoded and "@" in decoded:
                    # The plugin ban above only inspects the text OUTSIDE the
                    # base64 payload. A legacy link carries "?plugin=…" inside
                    # it: the query was cut off with the path and the config
                    # was published without the plugin, i.e. an entry Mihomo
                    # dials as plain shadowsocks against a plugin-only server.
                    #
                    # Parsed as a QUERY, not as a raw substring: a blanket
                    # ``"/?" in decoded`` also rejected every legacy link that
                    # carried an unrelated parameter (``?udp-over-tcp=true``),
                    # and a percent-encoded key (``?%70lugin=``) slipped past
                    # the substring check and was published pre-stripped.
                    creds, remainder = decoded.rsplit("@", 1)
                    cut = min(
                        (
                            index
                            for index in (remainder.find("/"), remainder.find("?"))
                            if index != -1
                        ),
                        default=-1,
                    )
                    hp = remainder if cut == -1 else remainder[:cut]
                    legacy_suffix = "" if cut == -1 else remainder[cut:]
                    if "?" in legacy_suffix:
                        legacy_query = parse_qsl(legacy_suffix.split("?", 1)[1])
                        if any(
                            value.strip()
                            for key, value in legacy_query
                            if key == "plugin"
                        ):
                            return None
                    if ":" in creds:
                        method, password = creds.split(":", 1)
                        host_port = hp

            # 5. Try plain: method:password@host:port (no base64)
            #    unquote the userinfo before splitting on ":" so that
            #    percent-encoded colons (%3A) in the password are decoded
            #    first and the split point is correct.
            if method is None and "@" in main:
                left, right = main.rsplit("@", 1)
                left = _safe_unquote(left)
                if ":" in left:
                    method, password = left.split(":", 1)
                    host_port = right

            # Whitespace-only credentials are empty: reject before strip so
            # they never become ghost configs (stripped to "" downstream —
            # published in base64, skipped in Clash).
            if (
                not method
                or not method.strip()
                or not password
                or not password.strip()
                or not host_port
            ):
                return None

            # 6. Split host:port — use the shared split_host_port helper which
            #    correctly handles bracketed IPv6 ([2001:db8::1]:443) and
            #    rejects bare IPv6 (ambiguous port boundary).
            #    Strip a trailing path/slash that some links carry.
            host_port = host_port.strip()
            if "/" in host_port:
                host_port = host_port.split("/", 1)[0]
            parsed_hp = split_host_port(host_port)
            if parsed_hp is None:
                return None
            host, port = parsed_hp

            # Unknown ciphers can never connect: reject instead of
            # publishing a config that wastes a probe. The 2022-blake3
            # family are real panel values, so they stay. Unencrypted
            # "none"/"plain" are never published.
            # The stored credential is stripped, so the published raw_link must
            # carry the stripped one too: copying the original spelling handed
            # subscribers a password (trailing space) the probe never tested,
            # while dedup_key already folded both spellings into one config.
            normalized_password = password.strip()
            method_norm = method.strip().lower()
            published_raw = raw
            if normalized_password != password or method_norm != method:
                if "@" in main:
                    left, right = main.rsplit("@", 1)
                    decoded_left = _strict_b64decode(_safe_unquote(left))
                    if decoded_left and ":" in decoded_left:
                        # SIP002: re-encode method:password.
                        cred = f"{method_norm}:{normalized_password}"
                        encoded = base64.b64encode(cred.encode("utf-8")).decode("ascii")
                        rebuilt = f"{encoded}@{right}"
                        published_raw = f"ss://{rebuilt}"
                        if query_str:
                            published_raw += "?" + query_str
                        if "#" in raw:
                            published_raw += "#" + raw.split("#", 1)[1]
                    else:
                        # Plain form: percent-encode the credential, since a
                        # space, slash or '?' must not become URL syntax.
                        cred = (
                            f"{quote(method_norm, safe='')}:"
                            f"{quote(normalized_password, safe='')}"
                        )
                        rebuilt = f"{cred}@{right}"
                        published_raw = f"ss://{rebuilt}"
                        if query_str:
                            published_raw += "?" + query_str
                        if "#" in raw:
                            published_raw += "#" + raw.split("#", 1)[1]
                else:
                    # Legacy base64 payload holds the whole authority. Its
                    # path/query is re-attached.
                    cred = (
                        f"{method_norm}:{normalized_password}@{host_port}"
                        f"{legacy_suffix}"
                    )
                    if query_str:
                        cred += "?" + query_str
                    encoded = base64.b64encode(cred.encode("utf-8")).decode("ascii")
                    published_raw = f"ss://{encoded}"
                    if "#" in raw:
                        published_raw += "#" + raw.split("#", 1)[1]

            method_norm = method.strip().lower()
            # Canonicalise the one alias BEFORE the membership check, so the
            # stored method is a name every consumer knows. Mihomo's
            # sing-shadowsocks2 has no "chacha20-poly1305" entry: it answers
            # "unknown method" and its YAML provider rejects the WHOLE file,
            # while the Xray probe (which does accept the alias) reported the
            # config alive. Config.dedup_key already folds the two spellings,
            # so this keeps the two halves of the pipeline saying the same
            # thing.
            if method_norm == "chacha20-poly1305":
                method_norm = "chacha20-ietf-poly1305"
            if method_norm not in (
                "aes-128-gcm",
                "aes-256-gcm",
                "chacha20-ietf-poly1305",
                "xchacha20-ietf-poly1305",
                "aes-128-cfb",
                "aes-192-cfb",
                "aes-256-cfb",
                "aes-128-ctr",
                "aes-192-ctr",
                "aes-256-ctr",
                "chacha20-ietf",
                "chacha20",
                "xchacha20",
                "rc4-md5",
                "2022-blake3-aes-128-gcm",
                "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305",
            ):
                return None

            return Config(
                protocol="ss",
                address=host,
                port=port,
                uuid_or_password=password.strip(),
                ss_method=method_norm,
                remark=remark,
                raw_link=published_raw,
            )
        except Exception:
            return None
