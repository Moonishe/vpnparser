from __future__ import annotations

import base64
import json
from urllib.parse import quote

import pytest

from src.aggregator.clash import config_to_clash_proxy
from src.aggregator.output import generate_base64
from src.parsers import PARSER_BY_SCHEME
from src.parsers.base import (
    _MAX_LINK_CHARS,
    BaseParser,
    Config,
    find_all_links,
    is_garbage_config,
    parse_certificate_pin,
    parse_password_host_port,
    parse_tls_verification_params,
    split_host_port,
)
from src.parsers.hysteria2 import Hysteria2Parser
from src.parsers.shadowsocks import ShadowsocksParser
from src.parsers.subscription import SubscriptionParser
from src.parsers.trojan import TrojanParser
from src.parsers.tuic import TuicParser
from src.parsers.vless import VlessParser
from src.parsers.vmess import VmessParser
from src.validators.country_filter import detect_country


def _vmess_link() -> str:
    payload = {
        "v": "2",
        "ps": "DE-01",
        "add": "de.example.com",
        "port": "443",
        "id": "11111111-1111-4111-8111-111111111111",
        "net": "ws",
        "tls": "tls",
        "path": "/ws",
        "host": "de.example.com",
        "sni": "de.example.com",
    }
    encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return f"vmess://{encoded}"


def _vmess_payload_link(extra: dict) -> str:
    payload = {
        "v": "2",
        "ps": "RU-01",
        "add": "ru.example.com",
        "port": "443",
        "id": "11111111-1111-4111-8111-111111111111",
        "net": "tcp",
        "tls": "none",
    }
    payload.update(extra)
    encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return f"vmess://{encoded}"


def test_vmess_parse_alter_id() -> None:
    """``aid`` must survive parsing: legacy servers reject alterId=0."""
    cfg = VmessParser().parse(_vmess_payload_link({"aid": 64}))
    assert cfg is not None
    assert cfg.alter_id == 64

    # Panels emit aid as string or float just as freely as int.
    str_cfg = VmessParser().parse(_vmess_payload_link({"aid": "100"}))
    assert str_cfg is not None
    assert str_cfg.alter_id == 100

    # Garbage aid is ignored, not fatal; a bool is not an alterId.
    bad_cfg = VmessParser().parse(_vmess_payload_link({"aid": "soon"}))
    assert bad_cfg is not None
    assert bad_cfg.alter_id is None
    bool_cfg = VmessParser().parse(_vmess_payload_link({"aid": True}))
    assert bool_cfg is not None
    assert bool_cfg.alter_id is None

    # No aid field at all.
    plain = VmessParser().parse(_vmess_link())
    assert plain is not None
    assert plain.alter_id is None


def test_core_protocol_parsers_accept_valid_links() -> None:
    links = [
        _vmess_link(),
        "vless://11111111-1111-4111-8111-111111111111@example.com:443"
        "?type=ws&security=reality&sni=example.com&pbk=abc&sid=def#US-01",
        "trojan://secret@example.com:443?type=tcp&sni=example.com#GB-01",
        "ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388#FI-01",
    ]

    parsed = [PARSER_BY_SCHEME[link.split("://", 1)[0]].parse(link) for link in links]

    assert [cfg.protocol for cfg in parsed if cfg] == [
        "vmess",
        "vless",
        "trojan",
        "ss",
    ]
    assert all(cfg and cfg.raw_link for cfg in parsed)


def test_new_protocol_parsers_accept_valid_links() -> None:
    links = {
        "hy2": "hy2://pass@example.com:443?sni=example.com#DE-01",
        "tuic": "tuic://11111111-1111-4111-8111-111111111111:pass@example.com:443"
        "?sni=example.com#NL-01",
        "shadowtls": "shadowtls://pass@example.com:443?sni=example.com#JP-01",
        "anytls": "anytls://pass@example.com:443?sni=example.com#SG-01",
    }

    parsed = {
        scheme: PARSER_BY_SCHEME[scheme].parse(link) for scheme, link in links.items()
    }

    assert parsed["hy2"] and parsed["hy2"].protocol == "hysteria2"
    assert parsed["tuic"] and parsed["tuic"].network == "quic"
    assert parsed["shadowtls"] and parsed["shadowtls"].security == "tls"
    assert parsed["shadowtls"].shadowtls_version == 3
    assert parsed["anytls"] and parsed["anytls"].security == "tls"
    # A link that mentions no verification flag stores None ("the link said
    # nothing"), never False ("verify my chain"). Storing False here made
    # every plain anytls config override the operator's
    # tls_verify_certificates setting and report self-signed servers dead.
    assert parsed["anytls"].tls_insecure is None
    # All four password-core protocols agree, so a plain link is never read as
    # an explicit verification request anywhere.
    for scheme in ("hy2", "tuic", "shadowtls", "anytls"):
        assert parsed[scheme].tls_insecure is None, scheme


def test_find_all_links_includes_all_supported_schemes() -> None:
    text = " ".join(
        [
            "vmess://abc",
            "vless://u@example.com:443",
            "trojan://p@example.com:443",
            "ss://abc@example.com:443",
            "hysteria2://p@example.com:443",
            "hy2://p@example.com:443",
            "tuic://p@example.com:443",
            "shadowtls://p@example.com:443",
            "anytls://p@example.com:443",
        ]
    )

    assert len(find_all_links(text)) == 9


def test_subscription_parser_decodes_base64_blob() -> None:
    links = [
        "vless://11111111-1111-4111-8111-111111111111@example.com:443#DE-01",
        "trojan://secret@example.com:443#FR-01",
    ]
    blob = base64.b64encode("\n".join(links).encode("utf-8")).decode("ascii")

    parser = SubscriptionParser()

    assert parser.is_subscription(blob) is True
    assert parser.parse_subscription(blob) == links


def test_split_host_port_handles_ipv6_and_rejects_bare_ipv6() -> None:
    assert split_host_port("example.com:443") == ("example.com", 443)
    assert split_host_port("[2001:db8::1]:443") == ("2001:db8::1", 443)
    assert split_host_port("2001:db8::1") is None
    assert split_host_port("example.com:70000") is None


def test_garbage_detection_filters_placeholders_without_false_positive_password_words() -> (
    None
):
    bad = Config(
        protocol="vless",
        address="SERVER_IP_1",
        port=443,
        uuid_or_password="UUID",
    )
    good = Config(
        protocol="trojan",
        # A real public host: "example.net" is a reserved documentation name
        # and is now rejected as a placeholder (see
        # test_garbage_rejects_documentation_and_loopback_hosts).
        address="real-server.net",
        port=443,
        uuid_or_password="not-a-uuid-password",
        remark="free password vpn",
    )

    assert is_garbage_config(bad) is True
    assert is_garbage_config(good) is False


def test_country_detection_uses_remark_and_host_without_common_false_positives() -> (
    None
):
    assert detect_country("Frankfurt DE-01") == "DE"
    assert detect_country("contact us") is None
    assert detect_country("", "nl-ams.example.com") == "NL"
    assert detect_country("", "id-jakarta.example.com") == "ID"


# ========================================================================
# Shadowsocks parser edge cases
# ========================================================================


def test_ss_parse_rejects_wrong_scheme() -> None:
    """line 54: non-ss:// link returns None."""
    assert ShadowsocksParser().parse("vmess://abc") is None


def test_ss_parse_no_fragment() -> None:
    """line 62: ss:// link without # fragment."""
    cfg = ShadowsocksParser().parse("ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388")
    assert cfg is not None
    assert cfg.remark == ""


def test_ss_parse_rejects_plugin_query() -> None:
    parser = ShadowsocksParser()
    assert (
        parser.parse("ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388?plugin=obfs-local")
        is None
    )
    assert (
        parser.parse("ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388?plugin=") is not None
    )


def test_ss_parse_legacy_format() -> None:
    """lines 86-91: legacy BASE64(method:password@host:port)."""
    raw = "aes-256-gcm:password@example.com:8388"
    encoded = base64.b64encode(raw.encode()).decode()
    cfg = ShadowsocksParser().parse(f"ss://{encoded}#remark")
    assert cfg is not None
    assert cfg.ss_method == "aes-256-gcm"
    assert cfg.uuid_or_password == "password"


def test_ss_parse_plain_format() -> None:
    """lines 98-102: plain method:password@host:port (no base64)."""
    cfg = ShadowsocksParser().parse("ss://aes-256-gcm:password@example.com:8388")
    assert cfg is not None
    assert cfg.ss_method == "aes-256-gcm"
    assert cfg.uuid_or_password == "password"


def test_ss_parse_missing_credentials() -> None:
    """line 104-105: missing method returns None."""
    assert ShadowsocksParser().parse("ss://:password@example.com:8388") is None


def test_ss_parse_with_trailing_path() -> None:
    """line 113: trailing /path stripped from host:port."""
    cfg = ShadowsocksParser().parse("ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388/path")
    assert cfg is not None
    assert cfg.port == 8388
    assert cfg.address == "example.com"


def test_ss_parse_invalid_hostport() -> None:
    """line 116: port out of range returns None."""
    assert (
        ShadowsocksParser().parse("ss://YWVzLTI1Ni1nY206cGFzcw@example.com:70000")
        is None
    )


def test_ss_parse_exception_returns_none() -> None:
    """lines 128-129: non-str input -> AttributeError -> except -> None."""
    assert ShadowsocksParser().parse(None) is None


# ========================================================================
# Hysteria2 parser edge cases
# ========================================================================


def test_hysteria2_can_parse() -> None:
    """lines 42-45: can_parse for None, empty, valid and wrong schemes."""
    parser = Hysteria2Parser()
    assert parser.can_parse(None) is False
    assert parser.can_parse("") is False
    assert parser.can_parse("hy2://pass@host:443") is True
    assert parser.can_parse("hysteria2://pass@host:443") is True
    assert parser.can_parse("vmess://abc") is False


def test_hysteria2_parse_rejects_wrong_scheme() -> None:
    """line 63: non-hy2 link returns None."""
    assert Hysteria2Parser().parse("vmess://abc") is None


def test_hysteria2_parse_no_scheme_delim() -> None:
    """line 70: missing :// in link returns None."""
    assert Hysteria2Parser().parse("just-a-string") is None


def test_hysteria2_parse_no_fragment() -> None:
    """line 77: link without # fragment."""
    cfg = Hysteria2Parser().parse("hy2://pass@example.com:443")
    assert cfg is not None


def test_hysteria2_parse_no_query() -> None:
    """line 84: link without ? query string."""
    cfg = Hysteria2Parser().parse("hy2://pass@example.com:443#remark")
    assert cfg is not None
    assert cfg.remark == "remark"


def test_hysteria2_parse_no_userinfo() -> None:
    """line 91: no @ means no password -> None."""
    assert Hysteria2Parser().parse("hy2://example.com:443") is None


def test_hysteria2_parse_empty_password() -> None:
    """line 95: empty/whitespace-only password returns None."""
    parser = Hysteria2Parser()
    assert parser.parse("hy2://@example.com:443") is None
    assert parser.parse("hy2://%20@example.com:443") is None


def test_hysteria2_parse_with_trailing_path() -> None:
    """line 99: trailing /path stripped from host:port."""
    cfg = Hysteria2Parser().parse("hy2://pass@example.com:443/path")
    assert cfg is not None
    assert cfg.port == 443


def test_hysteria2_parse_invalid_hostport() -> None:
    """line 104: port out of range returns None."""
    assert Hysteria2Parser().parse("hy2://pass@example.com:70000") is None


def test_hysteria2_parse_exception_returns_none() -> None:
    """lines 138-139: non-str input -> except -> None."""
    assert Hysteria2Parser().parse(None) is None


# ========================================================================
# TUIC parser edge cases
# ========================================================================


def test_tuic_parse_no_credentials() -> None:
    """line 67: link without @ (no credentials) returns None."""
    assert TuicParser().parse("tuic://example.com:443") is None


def test_tuic_parse_with_trailing_path() -> None:
    """line 84: trailing /path stripped from host:port."""
    cfg = TuicParser().parse(f"tuic://{_GOOD_UUID}:pass@example.com:443/path")
    assert cfg is not None
    assert cfg.port == 443


def test_tuic_parse_non_uuid_credential_is_v4_token() -> None:
    """A non-UUID head is not a v5 pair: the credential stays a v4 token.

    v4 tokens are opaque and may contain ":" — dropping them lost live
    configs; the probe decides whether the server accepts the token.
    """
    cfg = TuicParser().parse("tuic://uuid:pass@example.com:443")
    assert cfg is not None and cfg.uuid_or_password == "uuid:pass"
    cfg2 = TuicParser().parse("tuic://not-a-uuid:pass@example.com:443")
    assert cfg2 is not None and cfg2.uuid_or_password == "not-a-uuid:pass"


# ========================================================================
# VLESS parser edge cases
# ========================================================================


def test_vless_parse_rejects_wrong_scheme() -> None:
    """line 56: non-vless:// link returns None."""
    assert VlessParser().parse("vmess://abc") is None


# ========================================================================
# VMESS parser edge cases
# ========================================================================


def test_vmess_parse_rejects_wrong_scheme() -> None:
    """line 52: non-vmess:// link returns None."""
    assert VmessParser().parse("ss://abc") is None


def test_vmess_parse_no_payload() -> None:
    """line 56: empty payload after vmess:// returns None."""
    assert VmessParser().parse("vmess://") is None


def test_vmess_parse_invalid_base64() -> None:
    """line 60: invalid base64 payload returns None."""
    assert VmessParser().parse("vmess://!!!invalid-base64!!!") is None


def test_vmess_parse_invalid_json() -> None:
    """lines 64-65: non-JSON payload returns None."""
    encoded = base64.b64encode(b"not json").decode()
    assert VmessParser().parse(f"vmess://{encoded}") is None


def test_vmess_parse_non_dict_json() -> None:
    """line 67: JSON that is not a dict returns None."""
    payload = json.dumps(["list", "of", "things"])
    encoded = base64.b64encode(payload.encode()).decode()
    assert VmessParser().parse(f"vmess://{encoded}") is None


def test_vmess_parse_typeerror_port() -> None:
    """lines 88-89: port that raises TypeError (list) returns None."""
    payload = json.dumps({"add": "a.com", "port": [], "id": _GOOD_UUID})
    encoded = base64.b64encode(payload.encode()).decode()
    assert VmessParser().parse(f"vmess://{encoded}") is None


def test_vmess_parse_exception_returns_none() -> None:
    """lines 118-120: non-str input -> except -> None."""
    assert VmessParser().parse(None) is None


def test_uuid_regex_rejects_trailing_newline() -> None:
    """``\\Z`` anchoring: a credential with a trailing \\n is not a valid UUID.

    ``$`` matched before a final newline, so ``is_garbage_config`` accepted
    ``"uuid\\n"`` (e.g. from ``json.loads`` of a vmess "id" field).
    """
    from src.parsers.base import is_garbage_config

    cfg = Config(
        protocol="vless",
        address="a.com",
        port=443,
        uuid_or_password=_GOOD_UUID + "\n",
    )
    assert is_garbage_config(cfg) is True
    clean_cfg = Config(
        protocol="vless",
        address="a.com",
        port=443,
        uuid_or_password=_GOOD_UUID,
    )
    assert is_garbage_config(clean_cfg) is False


def test_vmess_tls_field_case_insensitive() -> None:
    """Panels emit "TLS"/"true"/"1" — all must enable TLS security."""
    for tls_value in ("TLS", "True", "true", "1"):
        payload = json.dumps(
            {"add": "a.com", "port": 443, "id": _GOOD_UUID, "tls": tls_value},
        )
        encoded = base64.b64encode(payload.encode()).decode()
        cfg = VmessParser().parse(f"vmess://{encoded}")
        assert cfg is not None and cfg.security == "tls", tls_value
    payload = json.dumps({"add": "a.com", "port": 443, "id": _GOOD_UUID})
    encoded = base64.b64encode(payload.encode()).decode()
    cfg = VmessParser().parse(f"vmess://{encoded}")
    assert cfg is not None and cfg.security == "none"


def test_vmess_network_field_is_normalised() -> None:
    """``"net": "ws "`` must reach Config as ``"ws"``, not a lost transport.

    clash.py matches Config.network against its supported set exactly, so a
    raw value used to publish the config as plain TCP without transport.
    """
    payload = json.dumps(
        {
            "add": "a.com",
            "port": "443",
            "id": _GOOD_UUID,
            "net": "ws ",
            "path": "/ws",
            "host": "a.com",
        }
    )
    encoded = base64.b64encode(payload.encode()).decode()
    cfg = VmessParser().parse(f"vmess://{encoded}")
    assert cfg is not None
    assert cfg.network == "ws"
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["network"] == "ws"
    assert proxy["ws-opts"]["path"] == "/ws"
    assert proxy["ws-opts"]["headers"]["Host"] == "a.com"


def test_parse_qs_single_keeps_plus_literal() -> None:
    """``+`` in a query value stays literal (base64 pbk corruption guard)."""
    from src.parsers.base import parse_qs_single

    parsed = parse_qs_single("pbk=Ym9i+abc/def&sni=a.com")
    assert parsed["pbk"] == "Ym9i+abc/def"
    assert parsed["sni"] == "a.com"


def test_parse_qs_single_decodes_key_before_first_occurrence_check() -> None:
    """``ab=1&a%62=2`` must keep the first value regardless of pair order.

    The membership check used the still-encoded key while storage used the
    decoded one, so an encoded duplicate slipped past it and the surviving
    value depended on ordering.
    """
    from src.parsers.base import parse_qs_single

    assert parse_qs_single("ab=1&a%62=2") == {"ab": "1"}
    assert parse_qs_single("a%62=2&ab=1") == {"ab": "2"}


def test_split_host_port_rejects_unicode_and_underscore_ports() -> None:
    """int() would accept unicode digits / underscores; a port may not."""
    from src.parsers.base import split_host_port

    assert split_host_port("a.com:٤٤٣") is None
    assert split_host_port("a.com:4_43") is None
    assert split_host_port("a.com:443") == ("a.com", 443)


# ========================================================================
# Subscription parser edge cases
# ========================================================================


def test_subscription_parse_empty_data() -> None:
    """line 57: empty/None data returns empty list."""
    parser = SubscriptionParser()
    assert parser.parse_subscription("") == []
    assert parser.parse_subscription("  ") == []
    assert parser.parse_subscription(None) == []


def test_subscription_parse_prefix_empty() -> None:
    """lines 63-65: 'subscription:' prefix with nothing after."""
    parser = SubscriptionParser()
    assert parser.parse_subscription("subscription:") == []
    assert parser.parse_subscription("SUBSCRIPTION:  ") == []


def test_subscription_parse_fallback_plaintext() -> None:
    """line 75: plain text fallback when base64 decode fails."""
    parser = SubscriptionParser()
    result = parser.parse_subscription(
        "vless://11111111-1111-4111-8111-111111111111@example.com:443#test"
    )
    assert result == [
        "vless://11111111-1111-4111-8111-111111111111@example.com:443#test"
    ]


def test_subscription_is_subscription_empty_data() -> None:
    """line 93: is_subscription returns False for empty/None."""
    parser = SubscriptionParser()
    assert parser.is_subscription(None) is False
    assert parser.is_subscription("") is False
    assert parser.is_subscription("  ") is False


def test_subscription_is_subscription_single_proxy_link() -> None:
    """line 100: single proxy link is NOT a subscription."""
    parser = SubscriptionParser()
    assert parser.is_subscription("vless://uuid@host:443") is False


def test_subscription_is_subscription_prefix_empty() -> None:
    """lines 104-106: 'subscription:' prefix with empty content."""
    parser = SubscriptionParser()
    assert parser.is_subscription("subscription:") is False


def test_subscription_is_subscription_multiple_plain() -> None:
    """line 115: multiple plain-text proxy links (no base64)."""
    parser = SubscriptionParser()
    text = (
        "hello vless://11111111-1111-4111-8111-111111111111@host1:443"
        " trojan://secret@host2:443"
    )
    assert parser.is_subscription(text) is True


def _vmess(payload: dict) -> str:
    encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return f"vmess://{encoded}"


_GOOD_UUID = "11111111-1111-4111-8111-111111111111"


def test_parser_rejects_malformed_inputs_found_by_debug() -> None:
    """Regression cases fixed by the parser-debug pass.

    Each input below was previously accepted and is now rejected (None):
    - vmess: bool/non-integral-float port, whitespace address, non-UUID id
    - vless: whitespace/percent-encoded UUID, non-UUID userinfo
    - trojan: whitespace-only password after percent-decoding
    Valid links (including IPv6 hosts, non-hyphenated UUIDs, percent-encoded
    passwords and a percent-encoded vless uuid) must still parse successfully.
    """
    vm, vl, tr = VmessParser(), VlessParser(), TrojanParser()

    reject = [
        (
            "vmess bool port",
            vm,
            _vmess({"add": "a.com", "port": True, "id": _GOOD_UUID}),
        ),
        (
            "vmess non-integral float port",
            vm,
            _vmess({"add": "a.com", "port": 443.5, "id": _GOOD_UUID}),
        ),
        ("vmess port 0", vm, _vmess({"add": "a.com", "port": 0, "id": _GOOD_UUID})),
        (
            "vmess port 65536",
            vm,
            _vmess({"add": "a.com", "port": "65536", "id": _GOOD_UUID}),
        ),
        (
            "vmess whitespace address",
            vm,
            _vmess({"add": "   ", "port": "443", "id": _GOOD_UUID}),
        ),
        (
            "vmess non-uuid id",
            vm,
            _vmess({"add": "a.com", "port": "443", "id": "not-a-uuid"}),
        ),
        ("vmess missing port", vm, _vmess({"add": "a.com", "id": _GOOD_UUID})),
        ("vless empty uuid", vl, "vless://@example.com:443"),
        ("vless whitespace uuid", vl, "vless://%20@example.com:443"),
        ("vless non-uuid", vl, "vless://garbage@example.com:443"),
        ("vless port 0", vl, f"vless://{_GOOD_UUID}@example.com:0"),
        ("vless port out of range", vl, f"vless://{_GOOD_UUID}@example.com:70000"),
        ("trojan empty password", tr, "trojan://@example.com:443"),
        ("trojan whitespace password", tr, "trojan://%20@example.com:443"),
        ("trojan port out of range", tr, "trojan://secret@example.com:99999"),
    ]
    for name, parser, link in reject:
        assert parser.parse(link) is None, f"{name} should be rejected"

    # Valid inputs must still parse.
    assert (
        vm.parse(_vmess({"add": "a.com", "port": "443", "id": _GOOD_UUID})) is not None
    )
    vm_float = vm.parse(_vmess({"add": "a.com", "port": 443.0, "id": _GOOD_UUID}))
    assert vm_float is not None and vm_float.port == 443
    non_hyphen = "11111111" + "1111" + "4111" + "8111" + "111111111111"
    assert (
        vm.parse(_vmess({"add": "a.com", "port": "443", "id": non_hyphen})) is not None
    )
    vl_ipv6 = vl.parse(f"vless://{_GOOD_UUID}@[2001:db8::1]:443")
    assert vl_ipv6 is not None and vl_ipv6.address == "2001:db8::1"
    tr_enc = tr.parse("trojan://p%40ss%21word@example.com:443")
    assert tr_enc is not None and tr_enc.uuid_or_password == "p@ss!word"
    # A percent-encoded vless uuid decodes before the UUID validation
    # ("vless whitespace uuid" above must keep failing the same way: decode +
    # strip still leaves an empty credential).
    vl_enc = vl.parse(f"vless://{quote(_GOOD_UUID, safe='')}@example.com:443")
    assert vl_enc is not None and vl_enc.uuid_or_password == _GOOD_UUID


def test_tuic_shadowtls_anytls_debug_pass() -> None:
    """Regression cases for the tuic/shadowtls/anytls parser-debug pass.

    Covers:
    - Whitespace-only credentials rejected (consistent with trojan fix)
    - Leading/trailing whitespace stripped after percent-decoding
    - TUIC v4 (TOKEN, no colon) and v5 (UUID:PASSWORD, with colon) both parse
    - IPv6 bracketed hosts and path stripping work
    - Port range validation (0 / 99999 rejected)
    - None / empty / wrong-scheme inputs rejected
    """
    from src.parsers.anytls import AnyTlsParser
    from src.parsers.shadowtls import ShadowTlsParser
    from src.parsers.tuic import TuicParser

    tuic, stls, atls = TuicParser(), ShadowTlsParser(), AnyTlsParser()

    # --- rejected ---
    reject = [
        ("tuic empty cred", tuic, "tuic://@real-server.com:443"),
        ("tuic ws-only cred", tuic, "tuic://%20%20@real-server.com:443"),
        ("tuic v5 empty pass", tuic, f"tuic://{_GOOD_UUID}:@real-server.com:443"),
        ("tuic v5 empty uuid", tuic, "tuic://:pass@real-server.com:443"),
        ("tuic port 0", tuic, f"tuic://{_GOOD_UUID}:pass@real-server.com:0"),
        (
            "tuic port 99999",
            tuic,
            f"tuic://{_GOOD_UUID}:pass@real-server.com:99999",
        ),
        (
            "tuic bare ipv6",
            tuic,
            f"tuic://{_GOOD_UUID}:pass@2001:db8::1:443",
        ),
        ("shadowtls ws-only", stls, "shadowtls://%20@real-server.com:443"),
        ("shadowtls no-pass", stls, "shadowtls://real-server.com:443"),
        ("shadowtls port 0", stls, "shadowtls://pass@real-server.com:0"),
        ("anytls ws-only", atls, "anytls://%20@real-server.com:443"),
        ("anytls no-pass", atls, "anytls://real-server.com:443"),
        ("tuic None", tuic, None),
        ("shadowtls empty", stls, ""),
        ("tuic wrong-scheme", tuic, "hysteria2://uuid:pass@real-server.com:443"),
    ]
    for name, parser, link in reject:
        assert parser.parse(link) is None, f"{name} should be rejected"

    # --- whitespace stripped after percent-decoding ---
    tuic_ws = tuic.parse(f"tuic://%20{_GOOD_UUID}:pass@real-server.com:443")
    assert tuic_ws is not None and tuic_ws.uuid_or_password == f"{_GOOD_UUID}:pass"
    stls_ws = stls.parse("shadowtls://%20pass@real-server.com:443")
    assert stls_ws is not None and stls_ws.uuid_or_password == "pass"
    atls_ws = atls.parse("anytls://%20pass@real-server.com:443")
    assert atls_ws is not None and atls_ws.uuid_or_password == "pass"
    # trailing whitespace also stripped
    tuic_trail = tuic.parse(f"tuic://{_GOOD_UUID}:pass%20@real-server.com:443")
    assert (
        tuic_trail is not None and tuic_trail.uuid_or_password == f"{_GOOD_UUID}:pass"
    )

    # --- valid v4 (TOKEN) and v5 (UUID:PASSWORD) ---
    v4 = tuic.parse("tuic://mytoken@real-server.com:443?sni=x#NL-01")
    assert v4 is not None and v4.uuid_or_password == "mytoken"
    assert v4.network == "quic" and v4.security == "tls"
    v5 = tuic.parse(f"tuic://{_GOOD_UUID}:pass@real-server.com:443?sni=x")
    assert v5 is not None and v5.uuid_or_password == f"{_GOOD_UUID}:pass"
    # A non-UUID head is not a v5 pair — the whole credential stays a v4
    # token instead of being dropped (v4 tokens may contain ":").
    v4colon = tuic.parse("tuic://uuid:pass@real-server.com:443")
    assert v4colon is not None and v4colon.uuid_or_password == "uuid:pass"

    # --- IPv6 and path stripping ---
    ipv6 = tuic.parse(f"tuic://{_GOOD_UUID}:pass@[2001:db8::1]:443?sni=x")
    assert ipv6 is not None and ipv6.address == "2001:db8::1" and ipv6.port == 443
    path = stls.parse("shadowtls://pass@real-server.com:443/extra/path?sni=x")
    assert path is not None and path.address == "real-server.com"

    # --- encoded special chars preserved (internal) ---
    enc = stls.parse("shadowtls://p%40ss@real-server.com:443")
    assert enc is not None and enc.uuid_or_password == "p@ss"

    # --- can_parse None guard ---
    assert tuic.can_parse(None) is False
    assert stls.can_parse(None) is False
    assert atls.can_parse(None) is False


def test_base64_output_contains_raw_links() -> None:
    remark = quote("DE-01")
    cfg = Config(
        protocol="vless",
        address="example.com",
        port=443,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        remark="DE-01",
        raw_link=f"vless://11111111-1111-4111-8111-111111111111@example.com:443#{remark}",
    )

    decoded = base64.b64decode(generate_base64([cfg])).decode("utf-8")

    assert decoded.startswith("vmess://")
    assert cfg.raw_link in decoded


# ========================================================================
# Config dataclass — dedup_key & to_dict
# ========================================================================


def test_config_dedup_key() -> None:
    """line 71: dedup_key returns (protocol, address, port, cred_hash)."""
    cfg = Config(protocol="vmess", address="a.com", port=443, uuid_or_password="u")
    assert cfg.dedup_key[:3] == ("vmess", "a.com", 443)
    # The credential distinguishes the config, so the hash is never empty.
    assert cfg.dedup_key[3] != ""


def test_config_dedup_key_distinguishes_credentials() -> None:
    """Different uuid on the same node are distinct configs, not duplicates."""
    first = Config(protocol="vmess", address="a.com", port=443, uuid_or_password="u1")
    second = Config(protocol="vmess", address="a.com", port=443, uuid_or_password="u2")
    assert first.dedup_key != second.dedup_key


def test_config_dedup_key_reality_includes_credentials() -> None:
    """Two Reality endpoints on one address:port are different servers."""
    first = Config(
        protocol="vless",
        address="cdn.example",
        port=443,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        security="reality",
        pbk="pbk-one",
    )
    second = Config(
        protocol="vless",
        address="cdn.example",
        port=443,
        uuid_or_password="22222222-2222-4222-8222-222222222222",
        security="reality",
        pbk="pbk-two",
    )
    assert first.dedup_key != second.dedup_key
    assert first.dedup_key[:3] == second.dedup_key[:3]


def test_config_dedup_key_includes_hysteria2_obfs() -> None:
    """Hysteria2 obfs settings select the endpoint, not presentation metadata.

    ``hy2://pass@h:443?obfs=salamander&obfs-password=x`` and the bare
    ``hy2://pass@h:443`` used to collapse into one dedup key, silently
    dropping one of the two configs.
    """
    parser = Hysteria2Parser()
    plain = parser.parse("hy2://pass@h.example:443")
    obfs = parser.parse("hy2://pass@h.example:443?obfs=salamander&obfs-password=x")
    assert plain is not None and obfs is not None
    assert plain.dedup_key[:3] == obfs.dedup_key[:3]
    assert plain.dedup_key != obfs.dedup_key


def test_config_dedup_key_normalizes_fqdn_trailing_dot() -> None:
    """``example.com.`` is a fully-qualified ``example.com`` — one config.

    The trailing root dot survived into the key, so the same server reached
    through the two spellings was published twice.
    """
    plain = Config("vless", "example.com", 443, _GOOD_UUID)
    fqdn = Config("vless", "Example.COM.", 443, _GOOD_UUID)
    assert fqdn.dedup_key == plain.dedup_key
    # An IP literal spelled with a trailing dot collapses the same way.
    assert (
        Config("vless", "1.2.3.4.", 443, _GOOD_UUID).dedup_key
        == Config("vless", "1.2.3.4", 443, _GOOD_UUID).dedup_key
    )
    # A value that is nothing but dots must not degrade to an empty address.
    assert Config("vless", ".", 443, _GOOD_UUID).dedup_key[1] == "."


def test_config_dedup_key_treats_tuic_uuid_as_case_insensitive() -> None:
    """TUIC v5 is ``UUID:PASSWORD``: only the UUID folds case, not the password.

    RFC 4122 UUID hex is case-insensitive, so two spellings of one uuid are one
    credential. The password half is opaque and case-SENSITIVE, so folding it
    would merge two different accounts.
    """
    uuid_upper = "AAAAAAAA-1111-4111-8111-AAAAAAAAAAAA"
    lower = Config("tuic", "h.example", 443, f"{uuid_upper}:PassWord")
    upper = Config("tuic", "h.example", 443, f"{uuid_upper.lower()}:PassWord")
    assert lower.dedup_key == upper.dedup_key
    assert Config("tuic", "h.example", 443, f"{uuid_upper}:Other").dedup_key != (
        lower.dedup_key
    )
    # A v4 token is opaque: its case must NOT be folded.
    assert (
        Config("tuic", "h.example", 443, "Tok:en").dedup_key
        != Config("tuic", "h.example", 443, "tok:en").dedup_key
    )


def test_config_dedup_key_uses_every_h2_host() -> None:
    """h2 carries a host LIST, so every member selects the endpoint.

    Hashing only the first member collapsed two configs that differ solely in
    their second h2 host, and deduplicate() dropped one of them.
    """

    def cfg(host: str) -> Config:
        return Config(
            "vless",
            "h.example",
            443,
            _GOOD_UUID,
            network="h2",
            host=host,
        )

    assert cfg("a.example").dedup_key != cfg("b.example").dedup_key
    assert (
        cfg("a.example,b.example").dedup_key
        != cfg("a.example,b.example,c.example").dedup_key
    )
    # Order and duplicate separators are not part of the endpoint.
    assert cfg("a.example;b.example").dedup_key == cfg("b.example, a.example").dedup_key
    # Another transport takes a SINGLE host, so the first member is the key.
    ws_first = Config(
        "vless", "h.example", 443, _GOOD_UUID, network="ws", host="a.example"
    )
    ws_first_other = Config(
        "vless", "h.example", 443, _GOOD_UUID, network="ws", host="b.example"
    )
    assert ws_first.dedup_key != ws_first_other.dedup_key


def test_config_dedup_key_alpn_order_is_canonical() -> None:
    """ALPN is a set: "h2,http/1.1" and "http/1.1,h2" are one endpoint."""
    first = Config("vless", "h.example", 443, _GOOD_UUID, alpn="h2,http/1.1")
    second = Config("vless", "h.example", 443, _GOOD_UUID, alpn="http/1.1,h2")
    assert first.dedup_key == second.dedup_key
    assert Config("vless", "h.example", 443, _GOOD_UUID, alpn="h2").dedup_key != (
        first.dedup_key
    )


def test_config_dedup_key_rejects_non_ascii_port_spellings() -> None:
    """``int()`` accepts unicode digits and "4_43"; a port may not.

    Those spellings hashed exactly like the real port, so a config that no
    client can dial collided with a working one.
    """
    real = Config("vless", "h.example", 443, _GOOD_UUID)
    for spelling in ("٤٤٣", "4_43", True, [], "9" * 5000):
        other = Config("vless", "h.example", spelling, _GOOD_UUID)  # type: ignore[arg-type]
        assert other.dedup_key != real.dedup_key, spelling
    # Whitespace and an integral float are padding, not a different number.
    assert Config("vless", "h.example", " 443 ", _GOOD_UUID).dedup_key == real.dedup_key
    assert Config("vless", "h.example", 443.0, _GOOD_UUID).dedup_key == real.dedup_key


def test_config_to_dict_excludes_none_and_metadata() -> None:
    """line 74: to_dict skips None fields and latency_ms/country/is_alive."""
    cfg = Config(
        protocol="vmess",
        address="a.com",
        port=443,
        uuid_or_password="u",
        path=None,
        latency_ms=12.5,
        country="DE",
        is_alive=True,
    )
    d = cfg.to_dict()
    assert d["protocol"] == "vmess"
    assert "path" not in d
    assert "latency_ms" not in d
    assert "country" not in d
    assert "is_alive" not in d


# ========================================================================
# BaseParser — can_parse & abstract parse body
# ========================================================================


class _MinimalParser(BaseParser):
    """Concrete subclass for testing abstract BaseParser internals."""

    protocol = "testproto"
    schemes = ("testproto",)

    def parse(self, link: str) -> Config | None:
        return super().parse(link)


def test_base_parser_parse_abstract_body() -> None:
    """line 100: abstract parse() body is executable via super()."""
    parser = _MinimalParser()
    assert parser.parse("testproto://ignored") is None


def test_base_parser_can_parse_returns_true() -> None:
    """line 111: can_parse returns True for matching scheme."""
    parser = _MinimalParser()
    assert parser.can_parse("testproto://foo@bar:443") is True


# ========================================================================
# split_host_port — remaining edge cases
# ========================================================================


def test_split_host_port_empty_input() -> None:
    """line 166: empty / falsy input returns None."""
    assert split_host_port("") is None
    assert split_host_port(None) is None  # type: ignore[arg-type]


def test_split_host_port_unclosed_bracket() -> None:
    """line 177: unclosed bracket returns None."""
    assert split_host_port("[2001:db8::1:443") is None


def test_split_host_port_no_port_after_bracket() -> None:
    """line 181: no port separator after closing bracket returns None."""
    assert split_host_port("[::1]") is None
    assert split_host_port("[::1]extra") is None


def test_split_host_port_empty_host() -> None:
    """line 192: empty host after bracket or after split returns None."""
    assert split_host_port(":443") is None
    assert split_host_port("[]:443") is None


def test_split_host_port_type_error_port() -> None:
    """lines 196-197: non-integer port returns None."""
    assert split_host_port("example.com:abc") is None
    assert split_host_port("example.com:12.5") is None


# ========================================================================
# parse_password_host_port — exception fallback
# ========================================================================


def test_parse_password_host_port_exception() -> None:
    """lines 295-296: exception (e.g. None input) returns None."""
    assert parse_password_host_port(None, "shadowtls") is None  # type: ignore[arg-type]


# ========================================================================
# is_garbage_config — full coverage of all branches
# ========================================================================


def test_is_garbage_config_none() -> None:
    """line 388: None input returns True."""
    assert is_garbage_config(None) is True


def test_is_garbage_config_empty_string() -> None:
    """line 392: empty/whitespace-only string returns True."""
    assert is_garbage_config("") is True
    assert is_garbage_config("   ") is True


def test_is_garbage_config_remark_literal_placeholder() -> None:
    """line 422: Config remark being literal placeholder returns True."""
    cfg = Config(
        protocol="trojan",
        address="real-server.net",
        port=443,
        uuid_or_password="realpass",
        remark="UUID",
    )
    assert is_garbage_config(cfg) is True


def test_is_garbage_config_remark_advertising() -> None:
    """line 425: Config with ad-like remark returns True."""
    cfg = Config(
        protocol="trojan",
        address="real-server.net",
        port=443,
        uuid_or_password="realpass",
        remark="t.me/my-channel",
    )
    assert is_garbage_config(cfg) is True


def test_is_garbage_config_uuid_or_password_literal() -> None:
    """line 431: uuid_or_password being literal 'UUID'/'PASSWORD' returns True."""
    cfg = Config(
        protocol="trojan",
        address="real-server.net",
        port=443,
        uuid_or_password="PASSWORD",
    )
    assert is_garbage_config(cfg) is True


def test_is_garbage_config_vmess_non_uuid() -> None:
    """lines 436-437: vmess/vless with non-UUID uuid_or_password returns True."""
    cfg = Config(
        protocol="vmess",
        address="real-server.net",
        port=443,
        uuid_or_password="not-a-uuid",
    )
    assert is_garbage_config(cfg) is True


def test_is_garbage_config_tuic_placeholder_uuid_part() -> None:
    """lines 444-448: tuic UUID:PASSWORD with a literal placeholder head."""
    cfg1 = Config(
        protocol="tuic",
        address="real-server.net",
        port=443,
        uuid_or_password="UUID:realpass",
    )
    assert is_garbage_config(cfg1) is True
    # A non-UUID head is a v4 token, not a placeholder — only the literal
    # "UUID"/"PASSWORD" heads are garbage.
    cfg2 = Config(
        protocol="tuic",
        address="real-server.net",
        port=443,
        uuid_or_password="not-a-uuid:realpass",
    )
    assert is_garbage_config(cfg2) is False


def test_is_garbage_config_empty_credential_vless_vmess_tuic() -> None:
    """line 452: vless/vmess/tuic with empty uuid_or_password returns True."""
    for proto in ("vless", "vmess", "tuic"):
        cfg = Config(
            protocol=proto,
            address="real-server.net",
            port=443,
            uuid_or_password="",
        )
        assert is_garbage_config(cfg) is True, f"protocol={proto}"


def test_is_garbage_config_string_link_placeholder_in_body() -> None:
    """lines 460-463: string link with placeholder in body returns True."""
    assert is_garbage_config("vless://UUID@real-server.net:443") is True


def test_is_garbage_config_string_link_placeholder_in_remark() -> None:
    """lines 464-473: string link with placeholder in remark returns True."""
    assert (
        is_garbage_config(
            "vless://11111111-1111-4111-8111-111111111111@real-server.net:443#SERVER_IP"
        )
        is True
    )


def test_is_garbage_config_string_link_ad_in_remark() -> None:
    """lines 474-475: string link with ad in remark returns True."""
    assert (
        is_garbage_config(
            "vless://11111111-1111-4111-8111-111111111111@real-server.net:443#@telegram"
        )
        is True
    )


def test_is_garbage_config_string_link_clean() -> None:
    """line 476: clean string link returns False."""
    assert (
        is_garbage_config(
            "vless://11111111-1111-4111-8111-111111111111@real-server.net:443#US-01"
        )
        is False
    )


# ========================================================================
# TrojanParser — remaining edge cases
# ========================================================================


def test_trojan_parse_wrong_scheme() -> None:
    """line 54: non-trojan:// link returns None."""
    assert TrojanParser().parse("vmess://abc") is None


def test_trojan_parse_scheme_mismatch_after_urlparse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """line 58: urlparse scheme different from 'trojan' returns None.

    urlparse always extracts ``scheme='trojan'`` for ``trojan://`` input,
    so this branch is unreachable through normal strings — we monkeypatch
    urlparse to exercise the code path.
    """

    class _MockParseResult:
        scheme = "vmess"
        username = "secret"
        hostname = "example.com"
        port = 443

    monkeypatch.setattr("src.parsers.trojan.urlparse", lambda _url: _MockParseResult())
    assert TrojanParser().parse("trojan://secret@example.com:443") is None


def test_trojan_parse_port_out_of_range_explicit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """line 75: explicit port range check via monkeypatched urlparse.

    On Python 3.11+ ``urlparse.port`` raises ValueError for out-of-range
    ports, so line 75 is dead code for normal input.  We monkeypatch
    urlparse so that ``port`` returns 99999 without raising.
    """

    class _MockParseResult:
        scheme = "trojan"
        username = "secret"
        password = None
        hostname = "example.com"
        port = 99999
        query = ""
        fragment = ""

    monkeypatch.setattr("src.parsers.trojan.urlparse", lambda _url: _MockParseResult())
    assert TrojanParser().parse("trojan://secret@example.com:99999") is None


# --- audit regressions ------------------------------------------------------


def test_find_all_links_strips_sentence_trailing_dot() -> None:
    """'...:443.' ends a sentence: the dot must not ride onto the port.

    The old rstrip set had no dot, so the port arrived as "443.",
    split_host_port rejected it, and the whole config was lost.
    """
    link = "vless://11111111-1111-4111-8111-111111111111@example.com:443"
    text = f"Connect to {link}."
    assert find_all_links(text) == [link]


def test_ss_accepts_chacha20_poly1305_alias() -> None:
    """chacha20-poly1305 is a common panel alias for chacha20-ietf-poly1305.

    It is accepted AND canonicalised: the stored method is the one every
    consumer knows. Mihomo's sing-shadowsocks2 has no
    ``chacha20-poly1305`` entry and answers "unknown method", which makes its
    YAML provider reject the whole file — so storing the raw alias, as this
    used to, broke every entry in the Clash twin over one config.
    """
    import base64

    from src.parsers.shadowsocks import ShadowsocksParser

    userinfo = base64.b64encode(b"chacha20-poly1305:pw").decode()
    cfg = ShadowsocksParser().parse(f"ss://{userinfo}@example.com:8388#alias")
    assert cfg is not None
    assert cfg.ss_method == "chacha20-ietf-poly1305"
    # The canonical spelling is what the Clash twin emits.
    from src.aggregator.clash import config_to_clash_proxy

    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None and proxy["cipher"] == "chacha20-ietf-poly1305"


def test_uuid_validation_rejects_hybrid_hyphenation() -> None:
    """Only the 8-4-4-4-12 hyphenated or the bare 32-hex forms are UUIDs.

    Per-group optional hyphens used to accept hybrid shapes like
    8-8-4-4-4-12, which no client treats as a valid UUID.
    """
    hybrid = "12345678-12341234-1234-1234-123456789012"
    assert is_garbage_config(Config("vless", "a.com", 443, hybrid)) is True
    assert is_garbage_config(Config("vless", "a.com", 443, _GOOD_UUID)) is False
    assert (
        is_garbage_config(Config("vless", "a.com", 443, _GOOD_UUID.replace("-", "")))
        is False
    )


# --- audit round 2 regressions ------------------------------------------------


def test_trojan_empty_username_keeps_bare_password() -> None:
    """trojan://:pass@host must parse with password "pass", not ":pass"."""
    from src.parsers.trojan import TrojanParser

    cfg = TrojanParser().parse("trojan://:pass@real-server.com:443")
    assert cfg is not None
    assert cfg.uuid_or_password == "pass"


def test_trojan_password_with_colons_survives() -> None:
    from src.parsers.trojan import TrojanParser

    cfg = TrojanParser().parse("trojan://user:pa:ss@real-server.com:443")
    assert cfg is not None
    assert cfg.uuid_or_password == "user:pa:ss"


def test_hysteria2_obfs_none_means_no_obfs() -> None:
    """obfs=none is explicit "no obfuscation", not an unknown obfs type."""
    from src.parsers.hysteria2 import Hysteria2Parser

    cfg = Hysteria2Parser().parse("hy2://secret@real-server.com:443?obfs=none#x")
    assert cfg is not None
    assert cfg.obfs is None


def test_tuic_v4_token_with_colon_survives() -> None:
    """A v4 token containing ":" (e.g. %3A-decoded) is one credential."""
    from src.parsers.tuic import TuicParser

    cfg = TuicParser().parse("tuic://token%3Awith%3Acolons@real-server.com:443")
    assert cfg is not None
    assert cfg.uuid_or_password == "token:with:colons"


def test_tuic_v5_still_requires_both_halves() -> None:
    from src.parsers.tuic import TuicParser

    assert TuicParser().parse(f"tuic://{_GOOD_UUID}:@real-server.com:443") is None
    assert TuicParser().parse("tuic://:pass@real-server.com:443") is None


def test_safe_b64decode_rejects_shifted_garbage() -> None:
    """Without validate=True, junk chars are dropped and bytes shift."""
    from src.parsers.base import safe_b64decode

    assert safe_b64decode("!!!not-base64!!!") == ""
    assert safe_b64decode(None) == ""
    import base64

    assert safe_b64decode(base64.b64encode(b"hello").decode()) == "hello"


def test_find_all_links_rejects_oversized_link_and_keeps_next() -> None:
    oversized = (
        "vless://11111111-1111-4111-8111-111111111111@example.com:443#"
        + "x" * _MAX_LINK_CHARS
    )
    valid = "trojan://secret@example.com:443#ok"
    assert find_all_links(f"{oversized} {valid}") == [valid]


def test_parse_tls_verification_params_is_strict() -> None:
    standard = base64.b64encode(bytes(range(32))).decode("ascii")
    urlsafe = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii")
    colon = ":".join(f"{value:02x}" for value in range(32))
    digest = bytes(range(32)).hex()

    assert parse_certificate_pin(standard) == digest
    assert parse_certificate_pin(urlsafe) == digest
    assert parse_certificate_pin(colon) == digest
    assert parse_certificate_pin(digest.upper()) == digest
    assert parse_certificate_pin(standard + "=") is None
    assert parse_certificate_pin(urlsafe + "==") is None
    assert parse_tls_verification_params({}) == (False, None)
    assert parse_tls_verification_params(
        {"insecure": "TRUE", "allow_insecure": "1"}
    ) == (True, None)
    assert parse_tls_verification_params(
        {"pinSHA256": standard, "pin-sha256": colon}
    ) == (False, digest)

    for query in (
        {"insecure": ""},
        {"insecure": "maybe"},
        {"insecure": "0", "allow_insecure": "1"},
        {"pinSHA256": "abcd"},
        {"pinSHA256": standard, "pin_sha256": urlsafe.replace("A", "B", 1)},
        {"pinSHA256": ""},
    ):
        try:
            parse_tls_verification_params(query)
        except ValueError:
            pass
        else:
            raise AssertionError(query)


def test_config_dedup_key_normalizes_structural_aliases() -> None:
    pin = ":".join(f"{value:02X}" for value in range(32))
    digest = pin.replace(":", "").lower()
    first = Config(
        "hysteria2",
        "example.com",
        443,
        "secret",
        network="splithttp",
        certificate_pin=pin,
        hopping_port_range="500,443-450",
    )
    second = Config(
        "hy2",
        "EXAMPLE.COM",
        443,
        "secret",
        network="xhttp",
        certificate_pin=digest,
        hopping_port_range="443-450,00500",
    )
    assert first.dedup_key == second.dedup_key

    default_tuic = Config("tuic", "example.com", 443, "secret")
    explicit_tuic = Config(
        "tuic",
        "example.com",
        443,
        "secret",
        congestion_control="cubic",
        udp_relay_mode="native",
    )
    assert default_tuic.dedup_key == explicit_tuic.dedup_key


def test_find_all_links_enforces_the_exact_length_boundary() -> None:
    base = "vless://11111111-1111-4111-8111-111111111111@example.com:443#"
    exact = base + "x" * (_MAX_LINK_CHARS - len(base))
    assert len(exact) == _MAX_LINK_CHARS
    assert find_all_links(exact) == [exact]
    assert find_all_links(exact + "x") == []


def test_parse_qs_single_skips_empty_keys() -> None:
    """Pairs with an empty key (``=value``, ``%20=1``) carry no parameter.

    Repro: ``parse_qs_single("=value")`` stored ``{"": "value"}``.
    An empty key is never read downstream, so keeping it only wastes
    memory and risks confusion with a real parameter.
    """
    from src.parsers.base import parse_qs_single

    assert parse_qs_single("=value") == {}
    assert parse_qs_single("%20=1") == {}
    assert parse_qs_single("=value&sni=a.com") == {"sni": "a.com"}
    assert parse_qs_single("sni=a.com&=value") == {"sni": "a.com"}
    # Normal pairs still work, first wins.
    assert parse_qs_single("a=1&a=2") == {"a": "1"}
