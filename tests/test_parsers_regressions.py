"""Regression tests for the parser-layer bug-fix pass.

Covers, in order of the findings they close:

1. ``find_all_links`` must keep bracketed IPv6 hosts intact (all schemes).
2. ``safe_b64decode`` must ignore interior whitespace when padding.
3. ``TrojanParser`` must keep a password containing colons.
4. ``VmessParser`` must accept ``vmess://BASE64#remark``.
5. ``is_garbage_config`` must agree between its string and Config branches.
6. ``ShadowsocksParser`` must decode base64 strictly so the plain format is
   detected deterministically.

Second pass (bugs found in / left by the first one):

7. ``VmessParser`` must coerce non-string JSON fields to ``str``.
8. ``is_garbage_config`` must still see placeholders inside the userinfo.
9. ``safe_b64decode`` must ignore a UTF-8 BOM.
10. ``Hysteria2Parser`` must accept port-hopping ports.
11. ``VmessParser`` must unbracket an IPv6 ``add``.

Third pass:

12. The ad filter must stay linear on a hostile remark (ReDoS). The scan window
    is bounded in the pattern itself (a countable bound), the filter's cost is
    bounded by a fixed scan cap, and the pattern really is exercised at the
    measured 320 KB danger size.

Fourth pass:

13. ``find_all_links`` must strip a markdown trailing backtick (and the
    ``=``/``+``/``*``/``~`` wrapping leftovers).
14. ``is_garbage_config`` must scan the query fields and the plain-ss
    password half in its string branch too.

Fifth pass:

15. ``is_garbage_config`` must reject documentation (RFC 2606/5737) and
    loopback host NAMES, without touching DNS and without rejecting a real
    public domain that merely contains a reserved word.
16. A remark must be HTML-unescaped and NFC-normalized BEFORE the length cap,
    so two spellings of one visible name cannot become two Clash proxy names.
17. ``find_all_links`` must keep the sentence punctuation that is legal inside
    a link fragment and only strip it from the URI part.
"""

from __future__ import annotations

import base64
import json
import re
import time

import pytest

from src.parsers import PARSER_BY_SCHEME
from src.parsers.base import (
    _AD_PATTERNS,
    _MAX_AD_SCAN_CHARS,
    _MAX_REMARK_CHARS,
    Config,
    cap_remark,
    extract_remark,
    find_all_links,
    is_garbage_config,
    safe_b64decode,
)
from src.parsers.hysteria2 import Hysteria2Parser
from src.parsers.shadowsocks import ShadowsocksParser, _strict_b64decode
from src.parsers.subscription import SubscriptionParser
from src.parsers.trojan import TrojanParser
from src.parsers.vless import VlessParser
from src.parsers.vmess import VmessParser
from src.scheduler.stages.filter import GarbageFilter
from src.utils.net import is_reserved_hostname

_GOOD_UUID = "11111111-1111-4111-8111-111111111111"
_IPV6 = "2001:db8::1"

# (scheme, link) for every URI-shaped scheme, each with a bracketed IPv6 host.
_IPV6_LINKS: list[tuple[str, str]] = [
    ("vless", f"vless://{_GOOD_UUID}@[{_IPV6}]:443?security=tls#test"),
    ("trojan", f"trojan://secret@[{_IPV6}]:443?sni=real-server.net#test"),
    ("ss", f"ss://YWVzLTI1Ni1nY206cGFzcw@[{_IPV6}]:8388#test"),
    ("hysteria2", f"hysteria2://pass@[{_IPV6}]:443?sni=real-server.net#test"),
    ("hy2", f"hy2://pass@[{_IPV6}]:443#test"),
    ("tuic", f"tuic://{_GOOD_UUID}:pass@[{_IPV6}]:443?sni=real-server.net#test"),
    ("shadowtls", f"shadowtls://pass@[{_IPV6}]:443?sni=real-server.net#test"),
    ("anytls", f"anytls://pass@[{_IPV6}]:443#test"),
]


def test_find_all_links_keeps_bracketed_ipv6_host() -> None:
    """Every scheme's IPv6 link survives extraction whole and still parses."""
    for scheme, link in _IPV6_LINKS:
        found = find_all_links(link)
        assert found == [link], f"{scheme}: {found!r}"
        cfg = PARSER_BY_SCHEME[scheme].parse(found[0])
        assert cfg is not None, f"{scheme} did not parse"
        assert cfg.address == _IPV6, f"{scheme}: address={cfg.address!r}"
        assert cfg.port in (443, 8388), f"{scheme}: port={cfg.port!r}"


def test_find_all_links_ipv6_inside_prose_and_lists() -> None:
    """IPv6 links are extracted from surrounding prose without extra chars."""
    link = f"vless://{_GOOD_UUID}@[{_IPV6}]:443?security=tls#DE-1"
    assert find_all_links(f"Try {link}, it works.") == [link]
    assert find_all_links(f"[{link}]") == [link]
    assert find_all_links(f"see [config]({link})") == [link]
    assert find_all_links(f"<code>{link}</code>") == [link]
    assert find_all_links(f"{link}\n{link}") == [link, link]


def test_find_all_links_strips_markdown_backtick_wrapping() -> None:
    """A trailing backtick must not ride into the link.

    GitHub READMEs routinely wrap links in markdown inline code.  The
    backtick used to glue onto the port (``8388` ``) and split_host_port
    rejected it — ss / tuic / hysteria2 lost the config outright, while
    vmess/vless still parsed but published the polluted raw_link.
    """
    links = [
        "ss://YWVzLTI1Ni1nY206cGFzcw@real-server.net:8388",
        f"tuic://{_GOOD_UUID}:pass@real-server.net:443",
        "hy2://pass@real-server.net:443",
    ]
    for link in links:
        found = find_all_links(f"`{link}`")
        assert found == [link], link
        cfg = PARSER_BY_SCHEME[link.split("://", 1)[0]].parse(found[0])
        assert cfg is not None, link

    # vmess/vless: extraction is clean, so the published raw_link is clean too.
    vmess_payload = json.dumps(
        {"add": "real-server.net", "port": "443", "id": _GOOD_UUID}
    )
    vmess_encoded = base64.b64encode(vmess_payload.encode()).decode("ascii").rstrip("=")
    for link in (
        f"vmess://{vmess_encoded}",
        f"vless://{_GOOD_UUID}@real-server.net:443",
    ):
        found = find_all_links(f"`{link}`")
        assert found == [link], link
        cfg = PARSER_BY_SCHEME[link.split("://", 1)[0]].parse(found[0])
        assert cfg is not None and cfg.raw_link == link, link


def test_find_all_links_still_rejects_scheme_lookalikes() -> None:
    """Brackets in the host must not weaken the leading word-boundary guard."""
    assert find_all_links("boss://x") == []
    assert find_all_links("sss://x") == []
    assert find_all_links("less://x") == []
    assert find_all_links("vmess://") == []
    # A bracketed blob that is not an IPv6 literal must not be swallowed.
    assert find_all_links("ss://abc@[see below]") == ["ss://abc@"]


def test_safe_b64decode_ignores_interior_whitespace() -> None:
    """A MIME-wrapped payload decodes exactly like its single-line form."""
    links = "\n".join(
        [
            f"vless://{_GOOD_UUID}@real-server.net:443#DE-1",
            "trojan://secret@real-server.net:443#FR-1",
        ]
    )
    flat = base64.b64encode(links.encode("utf-8")).decode("ascii").rstrip("=")
    # The padding bug only shows up when the interior newlines shift
    # ``len(payload) % 4`` — MIME's 76-char wrapping of this payload does.
    assert len(flat) % 4 == 3
    wrapped = "\n".join(flat[i : i + 76] for i in range(0, len(flat), 76))
    assert wrapped.count("\n") == 1

    assert safe_b64decode(wrapped) == safe_b64decode(flat)
    assert safe_b64decode(wrapped) == links
    # CRLF wrapping (also common in HTTP subscription bodies) works too.
    assert safe_b64decode(wrapped.replace("\n", "\r\n")) == links


def test_trojan_password_with_colons_is_preserved() -> None:
    """urlparse splits userinfo on ":" — the parser must rejoin the halves."""
    cfg = TrojanParser().parse("trojan://pa:ss:word@real-server.net:443#x")
    assert cfg is not None
    assert cfg.uuid_or_password == "pa:ss:word"
    # A percent-encoded colon decodes to the same credential.
    enc = TrojanParser().parse("trojan://pa%3Ass%3Aword@real-server.net:443#x")
    assert enc is not None and enc.uuid_or_password == "pa:ss:word"
    # Degenerate userinfo made only of separators is still rejected.
    assert TrojanParser().parse("trojan://:@real-server.net:443") is None


def test_vmess_accepts_fragment_after_base64_payload() -> None:
    """``vmess://BASE64#remark`` parses and uses the fragment as remark."""
    payload = {"add": "real-server.net", "port": "443", "id": _GOOD_UUID}
    encoded = (
        base64.b64encode(json.dumps(payload).encode("utf-8"))
        .decode("ascii")
        .rstrip("=")
    )
    cfg = VmessParser().parse(f"vmess://{encoded}#DE%2D01")
    assert cfg is not None
    assert cfg.address == "real-server.net"
    assert cfg.remark == "DE-01"
    # The JSON ``ps`` field wins over the fragment when present.
    with_ps = dict(payload, ps="from-json")
    encoded_ps = (
        base64.b64encode(json.dumps(with_ps).encode("utf-8"))
        .decode("ascii")
        .rstrip("=")
    )
    cfg_ps = VmessParser().parse(f"vmess://{encoded_ps}#from-fragment")
    assert cfg_ps is not None and cfg_ps.remark == "from-json"
    # An empty payload with only a fragment is still rejected.
    assert VmessParser().parse("vmess://#remark") is None


def test_is_garbage_config_string_and_config_branches_agree() -> None:
    """Both branches must judge credentials identically."""
    link = "trojan://super-password-2024@real-server.net:443#DE-1"
    cfg = Config(
        protocol="trojan",
        address="real-server.net",
        port=443,
        uuid_or_password="super-password-2024",
        remark="DE-1",
    )
    assert is_garbage_config(link) is False
    assert is_garbage_config(cfg) is False

    placeholder = "vless://UUID@SERVER_IP:443"
    placeholder_cfg = Config(
        protocol="vless",
        address="SERVER_IP",
        port=443,
        uuid_or_password="UUID",
    )
    assert is_garbage_config(placeholder) is True
    assert is_garbage_config(placeholder_cfg) is True

    # A placeholder host is still caught when the credential is real.
    assert is_garbage_config(f"vless://{_GOOD_UUID}@SERVER_IP_1:443") is True
    # An "@" outside the authority is not a userinfo separator, so the host is
    # still scanned for placeholders.
    assert is_garbage_config("trojan://real-pass@real-server.net:443?x=a@b") is False
    assert is_garbage_config("trojan://real-pass@example.com:443?x=a@b") is True


def test_ss_plain_format_wins_over_lenient_base64() -> None:
    """A plain userinfo must never be misread as base64.

    Lenient decoding silently drops the ``:``/``-`` separators, so some plain
    userinfos decoded into garbage bytes that happened to contain a ``:`` —
    those bytes then replaced the real method/password (``psTqT``) or produced
    an empty password and killed the link outright (``qwhh3YWzbtXY6``).
    """
    parser = ShadowsocksParser()
    for password in ("psTqT", "qwhh3YWzbtXY6", "pa:ss:wo:rd"):
        cfg = parser.parse(f"ss://aes-256-gcm:{password}@real-server.net:8388")
        assert cfg is not None, password
        assert cfg.ss_method == "aes-256-gcm", password
        assert cfg.uuid_or_password == password
        assert cfg.address == "real-server.net"
        assert cfg.port == 8388


def test_ss_base64_formats_still_decode() -> None:
    """SIP002 and legacy base64 forms keep working under strict decoding."""
    sip002 = ShadowsocksParser().parse(
        "ss://YWVzLTI1Ni1nY206cGFzcw@real-server.net:8388#FI-01"
    )
    assert sip002 is not None
    assert (sip002.ss_method, sip002.uuid_or_password) == ("aes-256-gcm", "pass")

    legacy_raw = "aes-256-gcm:password@real-server.net:8388"
    legacy_b64 = base64.b64encode(legacy_raw.encode()).decode()
    legacy = ShadowsocksParser().parse(f"ss://{legacy_b64}#x")
    assert legacy is not None
    assert (legacy.ss_method, legacy.uuid_or_password) == ("aes-256-gcm", "password")

    # Percent-encoded padding ("=" -> "%3D") must still be accepted.
    quoted = ShadowsocksParser().parse(
        "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ%3D@real-server.net:8388"
    )
    assert quoted is not None and quoted.uuid_or_password == "password"


def _vmess_link(payload: dict[str, object], fragment: str = "") -> str:
    """Build a ``vmess://BASE64(JSON)`` link (optionally with a fragment)."""
    encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return f"vmess://{encoded}{fragment}"


def test_vmess_coerces_non_string_json_fields() -> None:
    """Numeric JSON values must reach Config as ``str``, not as ``int``.

    Auto-generated panels number their nodes (``"ps": 2``).  The raw value used
    to land in ``Config.remark``, and the first consumer to call a string method
    on it (``is_garbage_config`` does ``remark.upper()``) raised AttributeError —
    which is not caught anywhere in the pipeline, so one such link aborted the
    entire run.
    """
    cfg = VmessParser().parse(
        _vmess_link(
            {
                "add": "real-server.net",
                "port": 443,
                "id": _GOOD_UUID,
                "ps": 2,
                "net": " WS ",
                "host": 8,
                "path": 9,
                "sni": 10,
                "alpn": 11,
                "fp": 12,
                "flow": 13,
            },
        ),
    )
    assert cfg is not None
    for field in ("remark", "network", "host", "path", "sni", "alpn", "fp", "flow"):
        value = getattr(cfg, field)
        assert isinstance(value, str), f"{field}={value!r}"
    assert cfg.remark == "2"
    # The crash site itself: this must return a verdict instead of raising.
    assert is_garbage_config(cfg) is False

    # A falsy non-string keeps the documented default / None.
    zeros = VmessParser().parse(
        _vmess_link(
            {"add": "real-server.net", "port": 443, "id": _GOOD_UUID, "net": 0},
        ),
    )
    assert zeros is not None
    assert zeros.network == "tcp"

    # Non-string ``add``/``id`` stay rejected outright.
    assert VmessParser().parse(_vmess_link({"add": 1, "port": 443, "id": 2})) is None


def test_vmess_unbrackets_ipv6_address() -> None:
    """A bracketed IPv6 ``add`` must be stored bare, like every other parser."""
    cfg = VmessParser().parse(
        _vmess_link({"add": f"[{_IPV6}]", "port": 443, "id": _GOOD_UUID}),
    )
    assert cfg is not None
    assert cfg.address == _IPV6
    # Same server via vless dedups against it because the keys now match.
    vless = VlessParser().parse(f"vless://{_GOOD_UUID}@[{_IPV6}]:443")
    assert vless is not None
    assert cfg.dedup_key[1:] == vless.dedup_key[1:]
    # A bracket pair with nothing inside is not an address.
    assert (
        VmessParser().parse(_vmess_link({"add": "[]", "port": 443, "id": _GOOD_UUID}))
        is None
    )


# (link, protocol, address, credential) — the Config below is what the parsers
# would build from the link, so both is_garbage_config branches must agree.
_CREDENTIAL_CASES: list[tuple[str, str, str, str]] = [
    ("vless://{cred}@real-server.net:443", "vless", "real-server.net", _GOOD_UUID),
    ("vless://{cred}@real-server.net:443", "vless", "real-server.net", "garbage"),
    ("vless://{cred}@real-server.net:443", "vless", "real-server.net", "SERVER_IP"),
    ("vless://{cred}@real-server.net:443", "vless", "real-server.net", "SERVER_IP_1"),
    ("vless://{cred}@real-server.net:443", "vless", "real-server.net", "UUID"),
    ("vless://{cred}@real-server.net:443", "vless", "real-server.net", ""),
    ("trojan://{cred}@real-server.net:443", "trojan", "real-server.net", "realpass"),
    (
        "trojan://{cred}@real-server.net:443",
        "trojan",
        "real-server.net",
        "super-password-2024",
    ),
    ("trojan://{cred}@real-server.net:443", "trojan", "real-server.net", "PUBLIC_KEY"),
    (
        "trojan://{cred}@real-server.net:443",
        "trojan",
        "real-server.net",
        "PUBLIC_KEY_1",
    ),
    ("trojan://{cred}@real-server.net:443", "trojan", "real-server.net", "SHORT_ID"),
    ("trojan://{cred}@real-server.net:443", "trojan", "real-server.net", "your-domain"),
    ("trojan://{cred}@real-server.net:443", "trojan", "real-server.net", "example.com"),
    ("trojan://{cred}@real-server.net:443", "trojan", "real-server.net", "PASSWORD"),
    (
        "tuic://{cred}@real-server.net:443",
        "tuic",
        "real-server.net",
        f"{_GOOD_UUID}:pw",
    ),
    ("tuic://{cred}@real-server.net:443", "tuic", "real-server.net", "UUID:pw"),
    ("tuic://{cred}@real-server.net:443", "tuic", "real-server.net", "notauuid:pw"),
    ("tuic://{cred}@real-server.net:443", "tuic", "real-server.net", "v5-token"),
    ("tuic://{cred}@real-server.net:443", "tuic", "real-server.net", ""),
    # Plain shadowsocks: the userinfo is ``method:PASSWORD`` but the Config
    # only ever holds the password half (ss_method is not scanned), so the
    # string branch must judge the same part.
    (
        "ss://aes-256-gcm:{cred}@real-server.net:443",
        "ss",
        "real-server.net",
        "realpass",
    ),
    (
        "ss://aes-256-gcm:{cred}@real-server.net:443",
        "ss",
        "real-server.net",
        "super-password-2024",
    ),
    (
        "ss://aes-256-gcm:{cred}@real-server.net:443",
        "ss",
        "real-server.net",
        "PASSWORD",
    ),
    (
        "ss://aes-256-gcm:{cred}@real-server.net:443",
        "ss",
        "real-server.net",
        "SERVER_IP",
    ),
    # A placeholder-looking METHOD is invisible to the Config branch (ss_method
    # is not scanned) — the string branch must not flag it either.
    (
        "ss://SERVER_IP:{cred}@real-server.net:443",
        "ss",
        "real-server.net",
        "realpass",
    ),
]


def test_is_garbage_config_branches_agree_on_credentials() -> None:
    """Every credential shape gets the same verdict from both branches."""
    for template, protocol, address, credential in _CREDENTIAL_CASES:
        link = template.format(cred=credential)
        cfg = Config(
            protocol=protocol,
            address=address,
            port=443,
            uuid_or_password=credential,
        )
        assert is_garbage_config(link) is is_garbage_config(cfg), (
            f"{link!r} vs Config(credential={credential!r})"
        )


def test_is_garbage_config_branches_agree_on_query_fields() -> None:
    """Query values that reach Config fields must be judged identically.

    ``sni`` / ``host`` / ``pbk`` / ``sid`` land in Config fields and are
    scanned there; the string branch used to skip the query entirely, so
    ``trojan://real-pass@real-server.net:443?sni=example.com`` passed as a
    string while its Config was rejected.  Values of unrelated params
    (``obfs-password``) stay unscanned — the Config branch never sees them.
    """
    for param, value, expected in (
        ("sni", "example.com", True),
        ("host", "SERVER_IP_1", True),
        ("pbk", "PUBLIC_KEY", True),
        ("sid", "SHORT_ID", True),
        ("sni", "real-server.net", False),
        ("obfs-password", "PASSWORD", False),
    ):
        link = f"trojan://real-pass@real-server.net:443?{param}={value}"
        cfg = Config(
            protocol="trojan",
            address="real-server.net",
            port=443,
            uuid_or_password="real-pass",
            sni=value if param == "sni" else None,
            host=value if param == "host" else None,
            pbk=value if param == "pbk" else None,
            sid=value if param == "sid" else None,
        )
        assert is_garbage_config(link) is expected, link
        assert is_garbage_config(cfg) is expected, link


def test_is_garbage_config_still_sees_placeholders_in_userinfo() -> None:
    """Excluding the userinfo from the scan must not lose real placeholders.

    Regression: the userinfo was cut out of the placeholder scan wholesale to
    stop ``\\bPASSWORD\\b`` from flagging ``super-password-2024``, which also
    silenced SERVER_IP / PUBLIC_KEY / SHORT_ID / your-domain / example.com.
    """
    for credential in (
        "SERVER_IP",
        "SERVER_IP_1",
        "PUBLIC_KEY",
        "PUBLIC_KEY_1",
        "SHORT_ID",
        "your-domain",
        "example.com",
        "UUID",
        "PASSWORD",
    ):
        assert (
            is_garbage_config(f"trojan://{credential}@real-server.net:443") is True
        ), credential
    # The false positives the exclusion was meant to fix stay fixed.
    for credential in ("super-password-2024", "not-a-uuid-password", "my-uuid-2024"):
        assert (
            is_garbage_config(f"trojan://{credential}@real-server.net:443") is False
        ), credential
    # A vmess link keeps its credential inside the base64 JSON: no userinfo must
    # NOT be read as "empty credential".
    assert (
        is_garbage_config(
            _vmess_link({"add": "real-server.net", "port": 443, "id": _GOOD_UUID}),
        )
        is False
    )
    # Arbitrary text (no scheme at all) has no userinfo to judge either.
    assert is_garbage_config("just some prose about proxies") is False


def test_safe_b64decode_ignores_utf8_bom() -> None:
    """A BOM-prefixed base64 subscription must not be lost.

    ``\\ufeff`` is neither matched by ``\\s`` nor stripped by ``str.strip()``, so
    it stayed in the payload, made its length 4n+1 and decoded to "" — the whole
    source file was dropped with "No links found".
    """
    links = "\n".join(
        [
            f"vless://{_GOOD_UUID}@real-server.net:443#DE-1",
            "trojan://secret@real-server.net:443#FR-1",
        ]
    )
    flat = base64.b64encode(links.encode("utf-8")).decode("ascii")
    assert safe_b64decode(f"﻿{flat}") == links
    # BOM + MIME wrapping (both come from real HTTP/GitHub bodies) still works.
    wrapped = "\n".join(flat[i : i + 76] for i in range(0, len(flat), 76))
    assert safe_b64decode(f"﻿{wrapped}") == links

    parser = SubscriptionParser()
    assert parser.is_subscription(f"﻿{flat}") is True
    assert parser.parse_subscription(f"﻿{flat}") == find_all_links(links)


def test_vmess_reads_tls_verification_parameters() -> None:
    """``allowInsecure`` / ``pinSHA256`` must not be silently dropped.

    The endpoint lives inside base64 JSON, so these keys were never read:
    ``tls_insecure`` stayed empty and the Clash twin emitted
    ``skip-cert-verify: false`` for a server that had explicitly asked to skip
    verification — a config the client then cannot connect to. Cert pins are the
    other half of the same field and must survive too.
    """
    parser = VmessParser()
    pin = ":".join(f"{value:02X}" for value in range(32))
    digest = "".join(f"{value:02x}" for value in range(32))
    cases = {
        "allowInsecure": (True, None),
        "allow_insecure": (True, None),
        "insecure": (True, None),
        "allowInsecure_str": (True, None),
        "allowInsecure_off": (False, None),
        "pinSHA256": (False, digest),
    }
    payloads = {
        "allowInsecure": {"allowInsecure": True},
        "allow_insecure": {"allow_insecure": "1"},
        "insecure": {"insecure": "yes"},
        "allowInsecure_str": {"allowInsecure": "TRUE"},
        "allowInsecure_off": {"allowInsecure": 0},
        "pinSHA256": {"pinSHA256": pin},
    }
    for name, expected in cases.items():
        cfg = parser.parse(
            _vmess_link(
                {
                    "add": "real-server.net",
                    "port": 443,
                    "id": _GOOD_UUID,
                    "tls": "tls",
                    **payloads[name],
                }
            )
        )
        assert cfg is not None, name
        assert (cfg.tls_insecure, cfg.certificate_pin) == expected, name
        # A bypass (True) or a pin selects a different endpoint, so it must
        # not dedup against the plain one. An explicit "verified" (False) is
        # the same verified endpoint as a link that says nothing (None) —
        # both hash alike so ``?insecure=0`` does not publish twice.
        plain_key = parser.parse(
            _vmess_link(
                {
                    "add": "real-server.net",
                    "port": 443,
                    "id": _GOOD_UUID,
                    "tls": "tls",
                }
            )
        ).dedup_key  # type: ignore[union-attr]
        if name == "allowInsecure_off":
            assert cfg.dedup_key == plain_key, name
        else:
            assert cfg.dedup_key != plain_key, name

    # A link that says nothing keeps the field unset, so its credential hash
    # still matches the same server reached through vless (the protocol stays
    # part of the key, so only the hash is comparable).
    plain = parser.parse(
        _vmess_link({"add": "real-server.net", "port": 443, "id": _GOOD_UUID})
    )
    assert plain is not None and plain.tls_insecure is None
    same_via_vless = VlessParser().parse(f"vless://{_GOOD_UUID}@real-server.net:443")
    assert same_via_vless is not None
    assert plain.dedup_key[3] == same_via_vless.dedup_key[3]

    # Contradictory / unparseable values stay fail-closed.
    for extra in (
        {"allowInsecure": "maybe"},
        {"insecure": "1", "allow_insecure": "0"},
        {"pinSHA256": "abcd"},
        {"pinSHA256": ""},
    ):
        assert (
            parser.parse(
                _vmess_link(
                    {"add": "real-server.net", "port": 443, "id": _GOOD_UUID, **extra}
                )
            )
            is None
        ), extra

    # ...and the flag is NOT publishable: INSECURE_L3_POLICY refuses it in the
    # Clash twin (and in the base64 twin), because the L3 probe refuses it too.
    from src.aggregator.clash import config_to_clash_proxy

    insecure = parser.parse(
        _vmess_link(
            {
                "add": "real-server.net",
                "port": 443,
                "id": _GOOD_UUID,
                "tls": "tls",
                "allowInsecure": True,
            }
        )
    )
    assert insecure is not None
    assert config_to_clash_proxy(insecure, set()) is None
    # The same config WITH a pin stays publishable, and the twin pins the
    # certificate instead of bypassing verification.
    pinned = parser.parse(
        _vmess_link(
            {
                "add": "real-server.net",
                "port": 443,
                "id": _GOOD_UUID,
                "tls": "tls",
                "allowInsecure": True,
                "pinSHA256": ":".join(f"{value:02X}" for value in range(32)),
            }
        )
    )
    assert pinned is not None
    pinned_proxy = config_to_clash_proxy(pinned, set())
    assert pinned_proxy is not None
    assert pinned_proxy["skip-cert-verify"] is False
    assert pinned_proxy["fingerprint"] == "".join(f"{value:02x}" for value in range(32))


@pytest.mark.parametrize("protocol", ["vless", "trojan"])
@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("insecure=1", (True, None)),
        ("allow_insecure=1", (True, None)),
        ("allowinsecure=true", (True, None)),
        ("insecure=0", (False, None)),
        ("insecure=0&allow_insecure=0", (False, None)),
        # A pin is the supported alternative and travels with the link.
        (
            "pinSHA256=" + ":".join(f"{value:02X}" for value in range(32)),
            (False, "".join(f"{value:02x}" for value in range(32))),
        ),
        # Contradictory / unparseable values stay fail-closed: the link is
        # dropped rather than published with an unknown trust posture.
        ("insecure=1&allow_insecure=0", "dropped"),
        ("insecure=maybe", "dropped"),
        ("pinSHA256=abcd", "dropped"),
        ("pinSHA256=", "dropped"),
    ],
)
def test_vless_trojan_read_tls_verification_parameters(
    protocol: str, query: str, expected: object
) -> None:
    """``insecure``/``pinSHA256`` are read by every protocol, not just vmess.

    vmess read them from its payload; the URL-shaped parsers ignored them, so
    the same server was dropped as a vmess link and published (bypass implied)
    as a vless/trojan one. INSECURE_L3_POLICY is decided from the parsed flag,
    so the flag has to be parsed everywhere — and a link that says nothing must
    stay ``None`` rather than ``False``, so its dedup key is unchanged.
    """
    from src.parsers.base import parse_certificate_pin

    credential = _GOOD_UUID if protocol == "vless" else "pw"
    link = f"{protocol}://{credential}@real-server.net:443?{query}"
    cfg = (VlessParser() if protocol == "vless" else TrojanParser()).parse(link)
    if expected == "dropped":
        assert cfg is None, query
        return
    assert cfg is not None, query
    insecure, pin = expected  # type: ignore[misc]
    assert cfg.tls_insecure is insecure, query
    assert cfg.certificate_pin == (
        None if pin is None else parse_certificate_pin(pin)
    ), query

    plain = (VlessParser() if protocol == "vless" else TrojanParser()).parse(
        f"{protocol}://{credential}@real-server.net:443"
    )
    assert plain is not None
    assert plain.tls_insecure is None
    assert plain.certificate_pin is None


def test_vmess_keeps_a_link_that_carries_a_query() -> None:
    """``vmess://BASE64?query`` must not cost the whole link.

    "?" is not in the base64 alphabet, so the strict decode rejected the
    payload and the config was discarded over an extra parameter. The query is
    read for the TLS flags and stays in raw_link, so nothing is lost on output.
    """
    parser = VmessParser()
    payload = {"add": "real-server.net", "port": "443", "id": _GOOD_UUID, "tls": "tls"}
    encoded = (
        base64.b64encode(json.dumps(payload).encode("utf-8"))
        .decode("ascii")
        .rstrip("=")
    )
    cfg = parser.parse(f"vmess://{encoded}?allowInsecure=1#DE-01")
    assert cfg is not None
    assert (cfg.address, cfg.port) == ("real-server.net", 443)
    assert cfg.tls_insecure is True
    assert cfg.remark == "DE-01"
    # The query is part of the published link, not silently stripped.
    assert cfg.raw_link == f"vmess://{encoded}?allowInsecure=1#DE-01"
    # An empty query / a bare "?" is still the plain link.
    assert parser.parse(f"vmess://{encoded}?") is not None
    # A payload that is ONLY a query is not a payload.
    assert parser.parse("vmess://?allowInsecure=1") is None


def test_vmess_rejects_non_ascii_port_and_alter_id_spellings() -> None:
    """``int()`` reads unicode digits and "4_43"; a port/alterId may not.

    Those spellings produced a Config a client cannot dial, and hashed like the
    real port, so a dead link collapsed a working one.
    """
    parser = VmessParser()
    for port in ("٤٤٣", "4_43", True, 443.5, 0, 65536, []):
        assert (
            parser.parse(_vmess_link({"add": "a.com", "port": port, "id": _GOOD_UUID}))
            is None
        ), port
    for aid in ("6٤", "0_64", "soon", True, 1.5, -1, 70000, [], "9" * 5000):
        cfg = parser.parse(
            _vmess_link({"add": "a.com", "port": 443, "id": _GOOD_UUID, "aid": aid})
        )
        assert cfg is not None, aid
        assert cfg.alter_id is None, aid
    # A real aid still survives in every panel spelling.
    for aid, expected in ((64, 64), ("100", 100), (64.0, 64)):
        cfg = parser.parse(
            _vmess_link({"add": "a.com", "port": 443, "id": _GOOD_UUID, "aid": aid})
        )
        assert cfg is not None and cfg.alter_id == expected, aid


@pytest.mark.parametrize(
    "remark",
    [
        # A TLD running into a letter or a hyphen is a longer label, not a
        # domain ending: these remarks are ordinary server names and were being
        # dropped as ads.
        "Host.ru-1",
        "Host.me-2",
        "Server.com-1",
        "Node.net-3",
        "edge.org-4",
        "n.io-5",
        "n.ir-6",
        "DE-Frankfurt 01",
    ],
)
def test_ad_filter_keeps_hostname_style_remarks(remark: str) -> None:
    """``\\.ru\\b`` matched "Host.ru-1" — a word boundary also sits before "-".

    Every one of these is a real display name, and the garbage filter was
    deleting the config outright.
    """
    assert is_garbage_config(_ad_probe(remark)) is False, remark


@pytest.mark.parametrize(
    "remark",
    [
        "free.ru",
        "FREE.RU",
        "example.com",
        "example.me",
        "t.me/somechannel",
        "@durov",
        "https://t.me/x",
        "join our telegram channel",
        "подпишись",
    ],
)
def test_ad_filter_still_catches_real_ads(remark: str) -> None:
    """The tighter TLD boundary must not let real ads through."""
    assert is_garbage_config(_ad_probe(remark)) is True, remark


def test_ad_pattern_has_no_empty_alternative() -> None:
    """``(?i)`` glued to the first alternative — not a line of its own.

    Split that way, the next ``r"|@"`` fragment opens an EMPTY branch: the
    pattern matches at position 0 of every string and _has_ad_remark() reports
    every config as an ad, silently emptying the whole subscription.
    """
    from src.parsers.base import _AD_PATTERNS

    assert _AD_PATTERNS.search("a perfectly ordinary display name") is None
    assert _AD_PATTERNS.search("") is None
    assert _AD_PATTERNS.search("@channel") is not None


def test_hysteria2_accepts_port_hopping() -> None:
    """Port ranges/lists are valid hysteria2 — take the first port, keep the link.

    Regression: ``int("443-500")`` raised inside ``split_host_port``, so every
    port-hopping link was silently dropped at parse time.
    """
    parser = Hysteria2Parser()
    for hostport, address in (
        ("real-server.net:443-500", "real-server.net"),
        ("real-server.net:443,8443", "real-server.net"),
        ("real-server.net:443,8443,9443", "real-server.net"),
        (f"[{_IPV6}]:443-500", _IPV6),
    ):
        link = f"hy2://pass@{hostport}?sni=real-server.net#x"
        cfg = parser.parse(link)
        assert cfg is not None, link
        assert (cfg.address, cfg.port) == (address, 443), link
        # The full spec survives in raw_link for the published output.
        assert cfg.raw_link == link

    # A plain port is untouched, and an out-of-range first port is still rejected.
    plain = parser.parse("hy2://pass@real-server.net:443#x")
    assert plain is not None and plain.port == 443
    assert parser.parse("hy2://pass@real-server.net:0-500#x") is None
    assert parser.parse("hy2://pass@real-server.net:99999-100000#x") is None
    # A bare IPv6 host stays ambiguous and rejected.
    assert parser.parse(f"hy2://pass@{_IPV6}#x") is None


def test_hysteria2_mport_query_param_is_a_port_range_source() -> None:
    """``?mport=443-500`` fills in a missing authority port and MERGES with one.

    Panels that cannot put a range into the authority emit the same spec as the
    ``mport`` query param; it used to be dropped silently.  Both spellings
    describe ONE port set, so they are combined: an explicit authority port no
    longer swallows the range (which lost the hopping hint and made the link
    hash like a plain one), and the port that is dialed stays the one the
    authority named.
    """
    parser = Hysteria2Parser()
    via_query = parser.parse("hy2://pass@real-server.net?mport=443-500&sni=x#r")
    via_authority = parser.parse("hy2://pass@real-server.net:443-500?sni=x#r")
    assert via_query is not None and via_authority is not None
    assert via_query.port == via_authority.port == 443
    assert via_query.address == via_authority.address == "real-server.net"
    assert via_query.security == via_authority.security == "tls"
    assert via_query.hopping_port_range == via_authority.hopping_port_range == "443-500"

    # Authority port + mport range: the range survives, the authority port is
    # the one dialed, and the two links no longer collide with a plain port.
    explicit = parser.parse("hy2://pass@real-server.net:443?mport=2000-3000#r")
    assert explicit is not None and explicit.port == 443
    assert explicit.hopping_port_range == "443,2000-3000"
    plain = parser.parse("hy2://pass@real-server.net:443#r")
    assert plain is not None and plain.hopping_port_range is None
    assert explicit.dedup_key != plain.dedup_key

    # An empty authority port ("host:") is a MISSING port, not a broken one:
    # mport fills it in instead of the whole link being rejected.
    empty_authority = parser.parse("hy2://pass@real-server.net:?mport=443-500#r")
    assert empty_authority is not None
    assert empty_authority.port == 443
    assert empty_authority.hopping_port_range == "443-500"
    bracketed = parser.parse("hy2://pass@[2001:db8::1]:?mport=443-500#r")
    assert bracketed is not None
    assert bracketed.address == "2001:db8::1"
    assert bracketed.hopping_port_range == "443-500"
    # ...and with no mport at all there is still no port to dial.
    assert parser.parse("hy2://pass@real-server.net:?sni=x#r") is None

    # An out-of-range port in EITHER source is still rejected.
    assert parser.parse("hy2://pass@real-server.net:443?mport=0-500#r") is None
    assert parser.parse("hy2://pass@real-server.net:0?mport=443-500#r") is None
    differing = parser.parse("hy2://pass@real-server.net:8443?mport=443#r")
    assert differing is not None and differing.port == 8443
    # Without an authority port the mport range is validated like the
    # authority form: an out-of-range first port is rejected, while a plain
    # (non-range) mport fills in the missing port.
    assert parser.parse("hy2://pass@real-server.net?mport=0-500#r") is None
    plain_mport = parser.parse("hy2://pass@real-server.net?mport=443#r")
    assert plain_mport is not None and plain_mport.port == 443
    # A single merged port is not hopping at all, so it stays out of
    # hopping_port_range and hashes like the plain port-only link.
    assert plain_mport.hopping_port_range is None
    assert plain_mport.dedup_key == plain.dedup_key
    # Overlapping/adjacent spans collapse into one canonical spec.
    both = parser.parse("hy2://pass@real-server.net:443,8443?mport=8443-9000#r")
    assert both is not None and both.port == 443
    assert both.hopping_port_range == "443,8443-9000"
    joined = parser.parse("hy2://pass@real-server.net:443-500?mport=500-600#r")
    assert joined is not None
    assert joined.hopping_port_range == "443-600"
    # The canonical merged spec is the dedup identity, whichever way it was
    # spelled.
    assert (
        joined.dedup_key
        == parser.parse("hy2://pass@real-server.net?mport=443-600#r").dedup_key  # type: ignore[union-attr]
    )


def test_hysteria2_validates_every_hopping_port() -> None:
    parser = Hysteria2Parser()
    valid = parser.parse("hy2://pass@real-server.net:443,500-600,65535#r")
    assert valid is not None
    assert valid.hopping_port_range == "443,500-600,65535"
    for spec in (
        "443,0",
        "443,65536",
        "600-500",
        "443-500-600",
        "443,,500",
        "443,",
        "443,abc",
    ):
        assert parser.parse(f"hy2://pass@real-server.net:{spec}#r") is None, spec
    assert parser.parse("hy2://pass@real-server.net:443?mport=0-500#r") is None
    assert parser.parse("hy2://pass@real-server.net?mport=443,65536#r") is None


def test_hysteria2_tls_verification_parameters_are_preserved() -> None:
    parser = Hysteria2Parser()
    secure = parser.parse("hy2://pass@real-server.net:443#r")
    insecure = parser.parse("hy2://pass@real-server.net:443?insecure=1#r")
    pinned = parser.parse(
        "hy2://pass@real-server.net:443?pinSHA256="
        "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:"
        "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99#r"
    )
    # "said nothing" (None) stays distinct from "asked for verification"
    # (False): with False here a plain hy2 link overrode the operator's
    # tls_verify_certificates=false and every self-signed server went DEAD.
    assert secure is not None and secure.tls_insecure is None
    assert insecure is not None and insecure.tls_insecure is True
    assert pinned is not None
    assert pinned.certificate_pin == (
        "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    )
    assert parser.parse("hy2://pass@real-server.net:443?insecure=maybe#r") is None
    assert parser.parse("hy2://pass@real-server.net:443?pinSHA256=abcd#r") is None
    assert secure is not None and pinned is not None
    assert secure.dedup_key != insecure.dedup_key
    assert secure.dedup_key != pinned.dedup_key


def test_tuic_allow_insecure_and_pin_are_preserved() -> None:
    from src.parsers.tuic import TuicParser

    parser = TuicParser()
    secure = parser.parse(f"tuic://{_GOOD_UUID}:pw@real-server.net:443")
    insecure = parser.parse(
        f"tuic://{_GOOD_UUID}:pw@real-server.net:443?allow_insecure=0"
    )
    assert secure is not None and secure.tls_insecure is None
    # An explicit "no bypass" is False and still distinct from None.
    assert insecure is not None and insecure.tls_insecure is False
    assert (
        parser.parse(f"tuic://{_GOOD_UUID}:pw@real-server.net:443?allow_insecure=1")
        is not None
    )
    assert (
        parser.parse(
            f"tuic://{_GOOD_UUID}:pw@real-server.net:443?allow_insecure=invalid"
        )
        is None
    )


def test_vless_and_vmess_normalize_tcp_header_type() -> None:
    """A TCP ``headerType`` is obfuscation, not a transport — never fatal.

    The old rule accepted only ""/none, so every other value — including
    ``http``, the standard HTTP-request obfuscation, and the transport name
    panels duplicate into the field — dropped a working server.  A recognised
    value now normalises to the protocol default and the link survives; an
    unknown one only logs a warning and resets the header.
    """
    for header in (
        "none",
        "tcp",
        "http",
        "grpc",
        "wechat-video",
        "srtp",
        "dtls",
        "wireguard",
        "HTTP",
        " ws ",
    ):
        vless = VlessParser().parse(
            f"vless://{_GOOD_UUID}@real-server.net:443?headerType={header}"
        )
        assert vless is not None, header
        assert vless.network == "tcp", header
        vmess = VmessParser().parse(
            _vmess_link(
                {
                    "add": "real-server.net",
                    "port": 443,
                    "id": _GOOD_UUID,
                    "net": "tcp",
                    "type": header,
                }
            )
        )
        assert vmess is not None, header
        assert vmess.network == "tcp", header

    # A panel that repeats the transport in headerType must not lose the link.
    grpc = VlessParser().parse(
        f"vless://{_GOOD_UUID}@real-server.net:443?type=grpc&headerType=grpc"
        "&serviceName=svc"
    )
    assert grpc is not None and grpc.network == "grpc" and grpc.path == "svc"

    # An UNKNOWN header resets to the default with a warning, still no drop.
    unknown = VmessParser().parse(
        _vmess_link(
            {
                "add": "real-server.net",
                "port": 443,
                "id": _GOOD_UUID,
                "type": "kcp-headers",
            }
        )
    )
    assert unknown is not None and unknown.network == "tcp"
    unknown_vless = VlessParser().parse(
        f"vless://{_GOOD_UUID}@real-server.net:443?headerType=srtp2"
    )
    assert unknown_vless is not None and unknown_vless.network == "tcp"

    # The transport itself is still validated: an unknown net is a real
    # protocol error, not a cosmetic header, and keeps failing closed.
    assert (
        VmessParser().parse(
            _vmess_link(
                {"add": "real-server.net", "port": 443, "id": _GOOD_UUID, "net": "kcp"}
            )
        )
        is None
    )
    assert (
        VlessParser().parse(f"vless://{_GOOD_UUID}@real-server.net:443?type=kcp")
        is None
    )


def test_hysteria2_rejects_whitespace_only_password() -> None:
    """The password is stripped once, so emptiness is the only check needed."""
    parser = Hysteria2Parser()
    for userinfo in ("%20", "%20%09%20", "%0A", "%C2%A0"):
        assert parser.parse(f"hy2://{userinfo}@real-server.net:443#x") is None, userinfo
    assert parser.parse("hysteria2://real-server.net:443#x") is None
    kept = parser.parse("hy2://%20pass%20@real-server.net:443#x")
    assert kept is not None and kept.uuid_or_password == "pass"


def test_strict_b64decode_rejects_invalid_lengths_without_raising() -> None:
    """The length/alphabet guards make the decode itself total."""
    # 4n+1 encodes no whole byte group — rejected before b64decode sees it.
    assert _strict_b64decode("YWJjZQ") != ""
    assert _strict_b64decode("YWJjZ") == ""
    assert _strict_b64decode("=") == ""
    assert _strict_b64decode("") == ""
    # A 4n+1 userinfo must therefore fall through to the plain-format branch.
    cfg = ShadowsocksParser().parse("ss://aes-256-gcm:YWJjZ@real-server.net:8388")
    assert cfg is not None
    assert (cfg.ss_method, cfg.uuid_or_password) == ("aes-256-gcm", "YWJjZ")


def test_strict_b64decode_keeps_non_utf8_payload() -> None:
    """Valid base64 with non-utf-8 bytes is kept (replacement), not dropped.

    ``///+`` decodes to ``b"\\xff\\xfe"``, which is not valid utf-8. A strict
    decode would drop the whole config; decoding with replacement characters
    keeps the config (matching the other link decoders) at the cost of a
    possibly mangled credential — the lesser evil, since a dropped ss:// config
    is a lost proxy rather than a cosmetic glitch.
    """
    assert _strict_b64decode("///+") == "���"


def _ad_probe(remark: str) -> Config:
    """Build a Config that is clean except for its *remark*."""
    return Config(
        protocol="vless",
        address="93.184.216.34",
        port=443,
        uuid_or_password=_GOOD_UUID,
        remark=remark,
    )


#: The size at which the pre-fix pattern was measured to burn real time:
#: 0.15 s at 20 KB, 2.5 s at 80 KB, 68 s at 320 KB.  The old test used an 8 KB
#: remark and a 5 s budget, so it could not fail — it never reached the danger
#: zone and 8 KB of quadratic work finishes in milliseconds.
_REDOS_DANGER_BYTES = 320 * 1024

#: A remark that repeats the first half of an ad marker without ever completing
#: it.  Every ``v2ray`` start makes the engine look for ``pool`` in the rest of
#: the string, which is exactly the shape the pre-fix ``v2ray.*pool`` blew up on.
_REDOS_UNIT = "v2ray"


def _hostile_remark(total_bytes: int) -> str:
    """Build a remark of *total_bytes* chars that never completes the marker."""
    return _REDOS_UNIT * (total_bytes // len(_REDOS_UNIT))


def test_ad_pattern_scan_window_is_countably_bounded() -> None:
    """The ad pattern must not contain an unbounded wildcard.

    This is the machine-independent half of the ReDoS guard, and the one that
    would have caught the original bug. ``v2ray.*pool`` makes the engine
    re-scan the tail of the remark from every ``v2ray`` occurrence, so the work
    is O(n²) with no upper bound on the window. A bounded ``.{0,K}?`` caps the
    work at ``len(remark) × (K + 1)`` — a count, not a stopwatch — which is
    why this can be asserted exactly while a timing assertion can only be
    estimated.

    ``re`` does not expose its step counter, so the bound is derived from the
    pattern source: any unbounded ``.``/``.*``/``.+`` is rejected outright, and
    every explicit window must be finite and small.
    """
    pattern = _AD_PATTERNS.pattern
    unbounded = re.findall(r"\.\*|\.\+", pattern)
    assert not unbounded, (
        "the ad pattern has an unbounded wildcard; a `.*` between two markers "
        f"re-scans the rest of the remark from every match start: {unbounded}"
    )
    windows = [int(hi) for _, hi in re.findall(r"\.\{(\d+),(\d+)\}\??", pattern)]
    assert windows, "the ad pattern no longer has a bounded marker window"
    assert max(windows) <= 64, (
        f"the ad pattern scan window grew to {max(windows)}; the cost per config "
        "is len(remark) x (window + 1)"
    )
    # The ad remark this bound exists for must still be matched.
    assert re.search(rf"v2ray\.\{{0,{max(windows)}\}}\??pool", pattern)


def test_ad_pattern_scan_is_bounded_at_the_measured_danger_size() -> None:
    """Exercise the pre-fix pattern's failure shape at 320 KB, not at 8 KB.

    The 512-char scan cap and the 256-char remark cap mean the end-to-end filter
    can never hand the pattern a hostile input — which is precisely why the old
    test could not fail. The pattern itself is still the thing that has to stay
    bounded (a future caller that bypasses the cap would hit it), so it is
    driven directly, at the size where the unbounded form took 68 s.
    """
    remark = _hostile_remark(_REDOS_DANGER_BYTES)
    assert len(remark) == _REDOS_DANGER_BYTES - (_REDOS_DANGER_BYTES % 5)

    started = time.perf_counter()
    assert _AD_PATTERNS.search(remark) is None
    elapsed = time.perf_counter() - started

    # 0.11 s measured for the bounded pattern at this size. The 2 s budget is
    # ~18x that, so it is not a coin flip on a loaded runner, while the pre-fix
    # form needed 68 s — 34x over the budget, so a regression fails loudly.
    assert elapsed < 2.0, (
        f"the ad pattern took {elapsed:.2f}s on {len(remark)} chars; the bounded "
        "window keeps this at ~0.1s and the pre-fix form needed ~68s"
    )


def test_ad_filter_scan_cap_bounds_the_cost_per_config() -> None:
    """The filter's cost must be independent of the remark length.

    The remark reaches the filter from a link's ``#fragment``, i.e. verbatim
    source text, and ``GarbageFilter`` runs on every parsed config before
    sampling or dedup can shrink anything. The remark is capped at
    :data:`_MAX_REMARK_CHARS` by the parsers and the ad scan at
    :data:`_MAX_AD_SCAN_CHARS`, so the cost is a fixed prefix scan no matter
    what a source ships.
    """
    # The caps really are in force on the way in.
    oversize = "v2ray" * (8 * 1024 // 5)
    link = f"vless://{_GOOD_UUID}@93.184.216.34:443#{oversize}"
    # The fragment really does reach the parser whole — otherwise the rest of
    # this test would pass for the wrong reason.
    assert find_all_links(link) == [link]
    cfg = PARSER_BY_SCHEME["vless"].parse(link)
    assert cfg is not None
    assert len(cfg.remark) == _MAX_REMARK_CHARS

    # A megabyte of hostile remark: the caps must make the filter's cost the
    # same as for a 30-character display name.
    started = time.perf_counter()
    assert is_garbage_config(_ad_probe(_hostile_remark(1024 * 1024))) is False
    assert is_garbage_config(_hostile_remark(1024 * 1024)) is False
    elapsed = time.perf_counter() - started
    assert elapsed < 0.5, (
        f"the garbage filter took {elapsed:.3f}s on a 1 MiB remark; the fixed "
        f"{_MAX_AD_SCAN_CHARS}-char scan cap must make this constant"
    )


def test_ad_scan_cap_hides_markers_past_the_prefix() -> None:
    """The cap is a cost bound, and it is deliberate.

    An ad marker pushed past the scanned prefix is not seen. That is the
    documented trade-off (ad markers sit at the front of a display name); pinning
    it here means nobody "helpfully" removes the cap without seeing this test.
    """
    from src.parsers.base import _has_ad_remark

    assert _has_ad_remark("V2Ray Pool") is True
    assert _has_ad_remark("x" * _MAX_AD_SCAN_CHARS + " V2Ray Pool") is False


def test_ad_filter_still_catches_spaced_v2ray_pool_remarks() -> None:
    """Bounding the quantifier must not narrow it to ``[^\\s]``.

    "V2Ray Pool" — the ad remark the alternative was written for — carries a
    space, so a whitespace-excluding class would quietly stop filtering it while
    still looking like a valid ReDoS fix.
    """
    for remark in (
        "V2Ray Pool",
        "v2ray pool",
        "V2RAY  POOL",
        "v2ray free pool",
        "v2raypool",
        "🚀 V2Ray Pool 🚀",
    ):
        assert is_garbage_config(_ad_probe(remark)) is True, remark
    # Ad markers live at the front, so the scan cap keeps catching them even on
    # an oversized remark, and a plain display name is still published.
    assert is_garbage_config(_ad_probe("t.me/adchannel " + "x" * 100_000)) is True
    assert is_garbage_config(_ad_probe("DE-Frankfurt 01")) is False


class TestBacktickMarkdownLinks:
    """GitHub READMEs wrap links in markdown code spans; a glued backtick
    corrupted the port (vless://...:443` -> int("443`")) and whole configs
    were lost for ss/tuic/hy2/anytls."""

    @pytest.mark.parametrize(
        "link",
        [
            "vless://11111111-1111-4111-8111-111111111111@a.com:443#X",
            "ss://YWJjZA@b.com:443#X",
            "tuic://uuid:pw@c.com:443?sni=s#T",
            "hy2://pw@d.com:443?obfs=x#H",
            "anytls://pw@e.com:443#A",
            "vmess://eyJhZGQiOiJhLmNvbSIsInBvcnQiOiI0NDMifQ==",
        ],
    )
    def test_backtick_wrapped_link_survives(self, link: str) -> None:
        wrapped = f"`{link}`"
        assert find_all_links(wrapped) == [link]

    def test_backtick_suffix_stripped_from_raw_link(self) -> None:
        from src.parsers.vless import VlessParser

        links = find_all_links(
            "x `vless://11111111-1111-4111-8111-111111111111@a.com:443#X` y"
        )
        assert links == ["vless://11111111-1111-4111-8111-111111111111@a.com:443#X"]
        cfg = VlessParser().parse(links[0])
        assert cfg is not None and cfg.port == 443


class TestLoneSurrogateResilience:
    """A crafted vmess JSON payload with \\ud800 escapes must not crash dedup
    (UnicodeEncodeError in dedup_key's .encode()) or the liveness loop.

    The character is **kept**, not stripped: stripping is not injective, so
    ``A\\ud800B`` and ``AB`` became one path, one dedup key and one silently
    dropped server. Keeping it is safe because every writer is guarded —
    ``dedup_key`` encodes with ``surrogatepass`` and :func:`publish_gate` refuses
    such a config from both output twins, so nothing unencodable is ever
    written."""

    def test_lone_surrogate_is_kept_so_the_gate_can_refuse_the_config(self) -> None:
        from src.parsers.base import publish_gate
        from src.parsers.vmess import VmessParser

        raw = (
            '{"v":"2","ps":"X","add":"1.2.3.4","port":"443",'
            '"id":"11111111-1111-4111-8111-111111111111","path":"A\\ud800B"}'
        )
        link = "vmess://" + base64.b64encode(raw.encode()).decode()
        cfg = VmessParser().parse(link)
        assert cfg is not None
        # json.loads decoded the escape to a real lone surrogate, and the parser
        # kept it: that is what lets the publication gate tell "a path with an
        # unencodable character" from "a path", which are different endpoints.
        assert cfg.path is not None
        assert "\ud800" in cfg.path
        gate = publish_gate(cfg)
        assert gate.allowed is False
        assert gate.kind == "encoding"
        # The published line is what must stay clean, and the twin answers
        # identically — the invariant that a one-sided check would miss.
        from src.aggregator.clash import configs_to_clash
        from src.aggregator.output import published_link

        assert published_link(cfg) is None
        assert configs_to_clash([cfg]) == []

    def test_dedup_key_survives_surrogates(self) -> None:
        from src.parsers.base import Config

        cfg = Config(
            protocol="vless",
            address="1.2.3.4",
            port=443,
            uuid_or_password="11111111-1111-4111-8111-111111111111",
            # A real lone surrogate, not U+FFFD: the named test claimed to
            # cover the case where a crafted vmess payload smuggles one in, and
            # U+FFFD is a perfectly encodable character, so a regression that
            # encoded strictly (and raised) would still have passed.
            path="A\ud800B",
        )
        # errors="surrogatepass" in dedup_key keeps it encodable AND distinct
        # (errors="ignore" dropped it, which merged it with the path "AB").
        key = cfg.dedup_key
        assert isinstance(key, tuple)
        assert (
            key[3]
            != Config(
                protocol="vless",
                address="1.2.3.4",
                port=443,
                uuid_or_password="11111111-1111-4111-8111-111111111111",
                path="AB",
            ).dedup_key[3]
        )


class TestParseTimeSSRFGuard:
    """Private/reserved IP literals are filtered at parse time, not only when
    liveness runs — with tcp/tls/xray disabled the old code published them."""

    def test_private_ip_literal_filtered(self) -> None:
        private = Config(
            protocol="vless",
            address="169.254.169.254",
            port=80,
            uuid_or_password="11111111-1111-4111-8111-111111111111",
        )
        public = Config(
            protocol="vless",
            address="93.184.216.34",
            port=443,
            uuid_or_password="11111111-1111-4111-8111-111111111111",
        )
        clean, count = GarbageFilter.filter_garbage([private, public])
        assert count == 1
        assert len(clean) == 1
        assert clean[0].address == "93.184.216.34"


def test_hysteria2_rejects_malformed_authority_and_obfs() -> None:
    parser = Hysteria2Parser()
    assert parser.parse("hy2://pass@[2001:db8::1#r") is None
    assert parser.parse("hy2://pass@real-server.net:443?obfs=unknown#r") is None
    blank = parser.parse("hy2://pass@real-server.net:443?sni=&alpn=#r")
    assert blank is not None
    assert blank.sni is None
    assert blank.alpn is None


def test_hysteria2_accepts_all_port_forms_and_preserves_pin(monkeypatch) -> None:
    from src.parsers import hysteria2 as hysteria_module

    parser = Hysteria2Parser()
    pin = ":".join(f"{value:02X}" for value in range(32))
    cfg = parser.parse("hy2://pass@real-server.net:443,500-600?pinSHA256=" + pin + "#r")
    assert cfg is not None
    assert cfg.hopping_port_range == "443,500-600"
    assert cfg.certificate_pin == "".join(f"{value:02x}" for value in range(32))
    assert cfg.tls_insecure is False
    assert cfg.address == "real-server.net"

    class _PermissiveRange:
        def fullmatch(self, _value: str) -> bool:
            return True

    monkeypatch.setattr(hysteria_module, "_PORT_HOPPING_RE", _PermissiveRange())
    assert hysteria_module._validate_port_spec("1-2-3") is None
    assert hysteria_module._validate_port_spec("a-1") is None
    assert hysteria_module._validate_port_spec("1-a") is None
    assert hysteria_module._validate_port_spec("1-") is None


def test_merge_port_specs_is_total() -> None:
    """The merge helper is called directly by tooling, so it is total.

    An empty spec list has no port to dial and must say so instead of
    returning a bogus port the caller would dial.
    """
    from src.parsers.hysteria2 import merge_port_specs

    with pytest.raises(ValueError, match="at least one validated port spec"):
        merge_port_specs([])
    assert merge_port_specs(["443"]) == ("443", 443)
    assert merge_port_specs(["8443", "443-500"]) == ("443-500,8443", 8443)
    assert merge_port_specs(["443-500", "500-600"]) == ("443-600", 443)
    assert merge_port_specs(["500-600", "443"]) == ("443,500-600", 500)


def test_shadowtls_version_and_anytls_fields_are_strict() -> None:
    from src.parsers.anytls import AnyTlsParser
    from src.parsers.shadowtls import ShadowTlsParser

    anytls = AnyTlsParser().parse(
        "anytls://p%40ss@real-server.net:443?sni=any.example&alpn=h3&insecure=1#r"
    )
    assert anytls is not None
    assert anytls.uuid_or_password == "p@ss"
    assert anytls.sni == "any.example"
    assert anytls.alpn == "h3"
    assert anytls.tls_insecure is True

    assert (
        ShadowTlsParser().parse(
            "shadowtls://pass@real-server.net:443?version=not-a-number#r"
        )
        is None
    )
    assert (
        ShadowTlsParser().parse("shadowtls://pass@real-server.net:443?version=4#r")
        is None
    )


def test_shadowtls_v1_does_not_require_a_password() -> None:
    from src.parsers.shadowtls import ShadowTlsParser

    cfg = ShadowTlsParser().parse("shadowtls://real-server.net:443?version=1")
    assert cfg is not None
    assert cfg.shadowtls_version == 1
    assert cfg.uuid_or_password == ""
    assert ShadowTlsParser().parse("shadowtls://real-server.net:443?version=2") is None


# Was nested INSIDE the function above (indented under its body), so pytest
# never collected it and the loopback-literal guard went unchecked.
def test_loopback_literal_filtered() -> None:
    loopback = Config(
        protocol="vless",
        address="127.0.0.1",
        port=8080,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
    )
    clean, count = GarbageFilter.filter_garbage([loopback])
    assert count == 1
    assert clean == []


# --- 15: documentation / loopback host names are not real servers ---------


def test_garbage_rejects_documentation_and_loopback_hosts() -> None:
    """RFC 2606/5737 documentation space and localhost are placeholders.

    The garbage filter accepted every one of these as a live server, so a
    template link (or a config aimed at the runner itself) was published and
    then probed. The verdict is by NAME and needs no DNS, so it is identical on
    an offline runner and under ``check_hostnames: false``.
    """
    uuid = "11111111-1111-4111-8111-111111111111"
    for host in (
        "example.org",
        "example.net",
        "example.ru",
        "example.edu",
        "example.com",
        "EXAMPLE.ORG",
        "example.org.",  # trailing root dot
        "localhost",
        "LOCALHOST",
        "localhost.localdomain",
        "ip6-localhost",
        "node.test",
        "anything.invalid",
    ):
        cfg = Config(protocol="vless", address=host, port=443, uuid_or_password=uuid)
        assert is_garbage_config(cfg) is True, host
        # The string branch must agree with the Config branch.
        assert is_garbage_config(f"vless://{uuid}@{host}:443#DE-1") is True, host

    # The reserved names are refused in the header fields too: an SNI or Host
    # header of a template is the same template.
    assert (
        is_garbage_config(
            Config(
                protocol="vless",
                address="real-server.net",
                port=443,
                uuid_or_password=uuid,
                sni="example.org",
            ),
        )
        is True
    )


def test_garbage_keeps_legitimate_public_domains() -> None:
    """Only whole names and TLD-position labels are matched, never substrings."""
    uuid = "11111111-1111-4111-8111-111111111111"
    for host in (
        "real-server.net",
        "myexample.com",
        "example-host.net",
        "notexample.org",
        "test.myserver.com",
        "example.ontheserver.net",
        "93.184.216.34",
    ):
        cfg = Config(protocol="vless", address=host, port=443, uuid_or_password=uuid)
        assert is_garbage_config(cfg) is False, host

    assert is_reserved_hostname("example.org") is True
    assert is_reserved_hostname("real-server.net") is False
    assert is_reserved_hostname("") is False
    assert is_reserved_hostname(None) is False
    # An IPv6 literal is not a name: the address guard judges it.
    assert is_reserved_hostname("[2001:db8::1]") is False


def test_garbage_filter_drops_documentation_hosts() -> None:
    """The pipeline stage filters them before any validator sees them."""
    uuid = "11111111-1111-4111-8111-111111111111"
    configs = [
        Config(
            protocol="vless", address="example.org", port=443, uuid_or_password=uuid
        ),
        Config(
            protocol="vless",
            address="localhost",
            port=443,
            uuid_or_password=uuid,
        ),
        Config(
            protocol="vless",
            address="real-server.net",
            port=443,
            uuid_or_password=uuid,
        ),
    ]
    clean, count = GarbageFilter.filter_garbage(configs)
    assert count == 2
    assert [cfg.address for cfg in clean] == ["real-server.net"]


# --- 16: remark canonicalization ------------------------------------------


def test_remark_is_html_unescaped_and_nfc_normalized() -> None:
    """Identical visible names must produce identical strings.

    The Clash writer de-duplicates proxy NAMES, so a remark that renders
    identically but compares unequal publishes the same server twice and
    invents a "base #2" the user never saw.
    """
    assert extract_remark("DE%2D01%20%26%20amp") == "DE-01 & amp"
    assert cap_remark("A&amp;B") == "A&B"
    assert cap_remark("A&#x41;B") == "AAB"
    assert cap_remark("A&#65;B") == "AAB"
    # NFD ("e" + combining acute) and NFC (precomposed "é") are one name.
    assert cap_remark("café") == cap_remark("café")
    assert extract_remark("caf%C3%A9") == "café"
    # A legacy entity without its semicolon is NOT decoded: html.unescape
    # would rewrite "Fast&timescale" into a different word.
    assert cap_remark("Fast&timescale") == "Fast&timescale"
    assert cap_remark("A &amp B") == "A &amp B"


def test_remark_cap_applies_after_normalization() -> None:
    """An escaped entity is measured at its DECODED length, not its raw one."""
    # 255 escaped ampersands: 1275 raw chars, 255 after unescaping.
    raw = "%26" * 255
    assert len(extract_remark(raw)) == 255
    assert extract_remark("%26" * 300) == "&" * _MAX_REMARK_CHARS
    assert len(cap_remark("&amp;" * 300)) == _MAX_REMARK_CHARS


def test_identical_visible_remarks_yield_one_clash_name() -> None:
    """The end-to-end point: one server, one Clash proxy name."""
    from src.aggregator.clash import configs_to_clash

    uuid = "11111111-1111-4111-8111-111111111111"
    nfd = "café"  # decomposed
    nfc = "café"  # precomposed
    first = VlessParser().parse(f"vless://{uuid}@real-server.net:443#{nfd}")
    second = VlessParser().parse(f"vless://{uuid}@real-server.net:443#{nfc}")
    assert first is not None and second is not None
    assert first.remark == second.remark
    proxies = configs_to_clash([first, second])
    assert [proxy["name"] for proxy in proxies] == ["café", "café #2"]


# --- 17: sentence punctuation inside a fragment is kept --------------------


def test_find_all_links_keeps_legal_fragment_tail_characters() -> None:
    """ "?"/"."/"~" are ordinary text inside a remark.

    They were stripped from the whole link, so a remark ending in one lost its
    last character — and two remarks differing only in a stripped character
    collapsed into a single Clash proxy name.
    """
    for fragment in ("v1.0.", "NodeA?", "~fast", "a=b", "ru_1.2.3~"):
        link = f"vless://{_GOOD_UUID}@real-server.net:443#{fragment}"
        assert find_all_links(link) == [link], fragment
        assert find_all_links(f"See {link} now") == [link], fragment


def test_find_all_links_still_strips_prose_punctuation_off_the_uri() -> None:
    """The URI part keeps its prose stripping, and the remark keeps its text."""
    link = "vless://11111111-1111-4111-8111-111111111111@real-server.net:443#DE-1."
    # The trailing dot belongs to the SENTENCE, not to the link.
    assert find_all_links(f"Connect to {link}") == [
        "vless://11111111-1111-4111-8111-111111111111@real-server.net:443#DE-1.",
    ]
    # ...and when the dot is glued to the URI itself it is still stripped.
    bare = "vless://11111111-1111-4111-8111-111111111111@real-server.net:443"
    assert find_all_links(f"{bare}.") == [bare]
    assert find_all_links(f"({bare});") == [bare]
    assert find_all_links(f"`{bare}`") == [bare]
    # Markdown/emphasis leftovers are removed from the remark too.
    marked = f"vless://{_GOOD_UUID}@real-server.net:443#DE-1"
    assert find_all_links(f"`{marked}`*") == [marked]
    assert find_all_links(f"{marked},") == [marked]


# --- audit 2026-09-29: file-by-file correctness/robustness pass --------------


def test_can_parse_never_raises_on_non_str() -> None:
    """``can_parse`` is total: non-str input is ``False``, not an exception.

    Repro: ``VlessParser().can_parse(123)`` raised ``AttributeError`` via
    ``link.strip()``; same for the ``Hysteria2Parser`` override and for
    ``bytes`` (``TypeError`` from ``strip().lower()``).
    """
    from src.parsers.anytls import AnyTlsParser
    from src.parsers.shadowtls import ShadowTlsParser
    from src.parsers.tuic import TuicParser
    from src.parsers.vless import VlessParser

    for parser in (
        VlessParser(),
        Hysteria2Parser(),
        TuicParser(),
        AnyTlsParser(),
        ShadowTlsParser(),
    ):
        assert parser.can_parse(123) is False  # type: ignore[arg-type]
        assert parser.can_parse(b"vless://x") is False  # type: ignore[arg-type]
        assert parser.can_parse(None) is False
        assert parser.can_parse("") is False


def test_split_host_port_and_qs_are_total() -> None:
    """``split_host_port``/``parse_qs_single`` never raise on odd types.

    Repro: ``split_host_port(123)`` raised ``AttributeError``;
    ``parse_qs_single(123)`` raised ``AttributeError`` on ``.split``.
    """
    from src.parsers.base import parse_qs_single, split_host_port

    assert split_host_port(123) is None  # type: ignore[arg-type]
    assert split_host_port(b"a.com:443") is None  # type: ignore[arg-type]
    assert parse_qs_single(123) == {}  # type: ignore[arg-type]
    assert parse_qs_single(None) == {}  # type: ignore[arg-type]
    assert parse_qs_single("") == {}


def test_is_valid_host_rejects_undialable_names() -> None:
    """Leading hyphens/dots, empty labels and overlong labels never resolve.

    Repro: ``split_host_port("-example.com:443")`` returned a config that no
    client can dial (``getaddrinfo`` fails), wasting a probe.
    """
    from src.parsers.base import is_valid_host, split_host_port

    for host in (
        "-example.com",
        ".example.com",
        "example..com",
        "example-.com",
        "-",
        ".",
        "a" * 64 + ".com",
    ):
        assert is_valid_host(host) is False, host
        assert split_host_port(f"{host}:443") is None, host
    # Still accepted: ordinary names, FQDN trailing dot, IPv4, IPv6.
    assert is_valid_host("real-server.net") is True
    assert is_valid_host("example.com.") is True
    assert is_valid_host("93.184.216.34") is True
    assert split_host_port("[2001:db8::1]:443") == ("2001:db8::1", 443)


def test_strip_link_tail_strips_uri_junk_before_fragment() -> None:
    """``...:443.,#frag`` must lose the URI junk, not the whole config.

    Repro: ``find_all_links("vless://u@h:443.,#frag")`` kept ``"443.,"`` in
    the URI (``rpartition`` left the head unstripped), so ``urlparse`` failed
    the port and the config was lost.
    """
    from src.parsers.vless import VlessParser

    link = f"vless://{_GOOD_UUID}@real-server.net:443#frag"
    assert find_all_links(f"vless://{_GOOD_UUID}@real-server.net:443.,#frag") == [link]
    assert find_all_links(f"vless://{_GOOD_UUID}@real-server.net:443.;#frag") == [link]
    cfg = VlessParser().parse(link)
    assert cfg is not None and cfg.port == 443


def test_find_all_links_excludes_control_characters() -> None:
    """C0 controls/DEL are never link text (NUL rode into the remark).

    Repro: ``find_all_links("vless://u@h:443#frag\\x00next")`` returned the
    NUL inside the link; ``\\s`` does not match ``\\x00``, so the body run
    accepted it and it reached the published display name.
    """
    link = f"vless://{_GOOD_UUID}@real-server.net:443#frag"
    assert find_all_links(f"{link}\x00next") == [link]
    assert find_all_links(f"{link}\x01next") == [link]
    assert find_all_links(f"{link}\x7fnext") == [link]
    # The parsers still reject a host carrying one (fail-closed downstream).
    from src.parsers.base import is_valid_host

    assert is_valid_host("a.com\x00") is False


def test_vmess_accepts_uppercase_field_names() -> None:
    """JSON field names are case-insensitive, like query keys.

    Repro: ``{"Net": "ws"}`` fell back to ``tcp`` and ``{"Host": "x"}`` was
    lost (``obj.get("net")`` missed ``"Net"``), silently downgrading a working
    server. Query keys (``parse_qs_single``) and TLS keys already lowercased.
    """
    parser = VmessParser()
    cfg = parser.parse(
        _vmess_link(
            {
                "add": "real-server.net",
                "port": 443,
                "id": _GOOD_UUID,
                "Net": "ws",
                "Host": "h.example",
                "Path": "/ws",
                "Sni": "s.example",
            }
        )
    )
    assert cfg is not None
    assert cfg.network == "ws"
    assert cfg.host == "h.example"
    assert cfg.path == "/ws"
    assert cfg.sni == "s.example"
    # Header aliases too: "Type" (not just "type"/"headerType").
    via_type = parser.parse(
        _vmess_link(
            {"add": "real-server.net", "port": 443, "id": _GOOD_UUID, "Type": "http"}
        )
    )
    assert via_type is not None and via_type.header_type == "http"


def test_vmess_ignores_null_tls_verification() -> None:
    """JSON ``null`` for an optional TLS flag is "absent", not "broken".

    Repro: ``{"allowInsecure": None}`` was stringified to ``"None"``,
    ``parse_bool_value`` rejected it and the whole link was dropped over an
    optional field.
    """
    cfg = VmessParser().parse(
        _vmess_link(
            {
                "add": "real-server.net",
                "port": 443,
                "id": _GOOD_UUID,
                "allowInsecure": None,
            }
        )
    )
    assert cfg is not None
    assert cfg.tls_insecure is None
    assert (
        VmessParser().parse(
            _vmess_link(
                {
                    "add": "real-server.net",
                    "port": 443,
                    "id": _GOOD_UUID,
                    "pinSHA256": None,
                }
            )
        )
        is not None
    )


def test_dedup_folds_explicit_verified_with_plain() -> None:
    """``?insecure=0`` is the same verified endpoint as a plain link.

    Repro: ``vless://u@h:443`` (``None``) and ``vless://u@h:443?insecure=0``
    (``False``) hashed differently (``""`` vs ``"false"``) and published
    twice, while ``hy2`` (``False`` vs ``False``) deduped. Only a bypass
    (``True``) or a pin splits the key.
    """
    plain = VlessParser().parse(f"vless://{_GOOD_UUID}@real-server.net:443")
    explicit = VlessParser().parse(
        f"vless://{_GOOD_UUID}@real-server.net:443?insecure=0"
    )
    bypass = VlessParser().parse(f"vless://{_GOOD_UUID}@real-server.net:443?insecure=1")
    assert plain is not None and explicit is not None and bypass is not None
    assert explicit.dedup_key == plain.dedup_key
    assert bypass.dedup_key != plain.dedup_key


def test_merge_port_specs_rejects_invalid_clearly() -> None:
    """Direct calls with unvalidated specs fail closed with a clear reason.

    Repro: ``merge_port_specs(["abc"])`` raised bare ``int()`` ``ValueError``
    (``invalid literal...``) instead of the documented contract error.
    """
    from src.parsers.hysteria2 import merge_port_specs

    for bad in (["abc"], ["443-"], [""], ["443", "nope"]):
        try:
            merge_port_specs(bad)
        except ValueError as exc:
            assert "validated port spec" in str(exc), bad
        else:
            raise AssertionError(f"{bad} should raise")


def test_hysteria2_port_spec_is_total_on_huge_digits() -> None:
    """``int()`` digit-limit must not escape as the wrong error.

    Repro: ``_validate_port_spec("9"*5000)`` raised ``ValueError: Exceeds
    the limit (4300 digits)...`` instead of returning ``None``;
    ``merge_port_specs(["9"*5000])`` raised the same instead of the
    documented ``validated port spec`` contract error. A port spec that
    cannot become an int is not a valid spec.
    """
    from src.parsers.hysteria2 import _validate_port_spec, merge_port_specs

    huge = "9" * 5000
    assert _validate_port_spec(huge) is None
    assert _validate_port_spec("1" + "0" * 5000) is None
    try:
        merge_port_specs([huge])
    except ValueError as exc:
        assert "validated port spec" in str(exc)
    else:
        raise AssertionError("huge spec should raise contract error")
    # The parser itself stays fail-closed (None) instead of raising.
    assert Hysteria2Parser().parse(f"hy2://pass@real-server.net:{huge}#r") is None


def test_is_valid_host_rejects_underscore_labels() -> None:
    """Underscore is not LDH and never dials (RFC 1035).

    Repro: ``is_valid_host("a_b.com")`` returned ``True`` and
    ``VlessParser().parse("vless://uuid@a_b.com:443")`` succeeded,
    wasting a probe on a name no client can resolve. The docstring
    already claims LDH; the code now enforces it.
    """
    from src.parsers.base import is_valid_host, split_host_port

    for host in ("a_b.com", "ex_ample.com", "test_host", "_dmarc.example.com"):
        assert is_valid_host(host) is False, host
        assert split_host_port(f"{host}:443") is None, host
    assert (
        VlessParser().parse("vless://11111111-1111-4111-8111-111111111111@a_b.com:443")
        is None
    )
    # Still accepted: ordinary names, hyphen, trailing dot.
    assert is_valid_host("real-server.net") is True
    assert is_valid_host("a-b.com") is True
    assert is_valid_host("example.com.") is True


def test_remark_helpers_are_total_on_non_str() -> None:
    """``extract_remark``/``cap_remark`` must not raise on odd types.

    Repro: ``extract_remark(123)`` raised ``TypeError``;
    ``cap_remark(b'abc')`` raised ``TypeError``. Callers pass ``str``,
    but the helpers are exported and must fail closed to ``""``.
    """
    from src.parsers.base import cap_remark, extract_remark

    for bad in (123, ["a"], {"a": 1}, 3.14):
        assert extract_remark(bad) == ""  # type: ignore[arg-type]
        assert cap_remark(bad) == ""  # type: ignore[arg-type]
    assert extract_remark(None) == ""
    assert cap_remark(None) == ""
    assert extract_remark("") == ""
    assert cap_remark("") == ""
