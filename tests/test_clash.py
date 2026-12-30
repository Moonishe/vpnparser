"""Tests for the Clash/Mihomo YAML subscription output."""

from __future__ import annotations

import pytest
import yaml

from src.aggregator.clash import (
    config_to_clash_proxy,
    configs_to_clash,
    write_clash_subscription,
)
from src.parsers.base import Config, publish_gate


def _vless(**overrides) -> Config:
    fields: dict = dict(
        protocol="vless",
        address="v.example",
        port=443,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        raw_link="vless://x",
        remark="DE-01",
    )
    fields.update(overrides)
    return Config(**fields)


def test_vless_tls_ws_proxy_shape() -> None:
    cfg = _vless(
        security="tls",
        network="ws",
        path="/ws",
        host="v.example",
        sni="v.example",
        alpn="h2,http/1.1",
    )
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["type"] == "vless"
    assert proxy["tls"] is True
    assert proxy["servername"] == "v.example"
    assert proxy["alpn"] == ["h2", "http/1.1"]
    assert proxy["skip-cert-verify"] is False
    assert proxy["network"] == "ws"
    assert proxy["ws-opts"]["path"] == "/ws"
    assert proxy["ws-opts"]["headers"]["Host"] == "v.example"


def test_vless_reality_fields() -> None:
    key = "a" * 43  # a real X25519 key is 43 unpadded base64url characters
    cfg = _vless(
        security="reality",
        network="grpc",
        path="/grpc-svc",
        pbk=key,
        sid="abcd",
        fp="firefox",
        flow="xtls-rprx-vision",
    )
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["reality-opts"] == {"public-key": key, "short-id": "abcd"}
    assert proxy["client-fingerprint"] == "firefox"
    assert proxy["flow"] == "xtls-rprx-vision"
    assert proxy["grpc-opts"]["grpc-service-name"] == "grpc-svc"


def test_vless_reality_without_pbk_is_inexpressible() -> None:
    """Reality without a public key cannot be expressed in Mihomo.

    Publishing it as plain TLS would hand out an entry that can never
    handshake, while the Xray probe fail-closes the same case.
    """
    cfg = _vless(security="reality", fp="firefox", sid="abcd")
    assert config_to_clash_proxy(cfg, set()) is None


def test_a_malformed_reality_key_is_inexpressible() -> None:
    """``NewReality`` rejects the value, and the provider drops the WHOLE file.

    A truncated key or a non-hex short id reaches Mihomo verbatim, so the cost
    of publishing it is not one dead entry — it is every entry in the Clash
    twin. Emptiness alone was the only check.
    """
    for pbk, sid in (
        ("abc", ""),  # truncated key
        ("!" * 43, ""),  # not base64url
        ("a" * 43, "zzzz"),  # short id is not hex
        ("a" * 43, "0" * 17),  # short id longer than 8 bytes
    ):
        cfg = _vless(security="reality", fp="firefox", pbk=pbk, sid=sid or None)
        assert config_to_clash_proxy(cfg, set()) is None, (pbk, sid)
        # The base64 twin refuses the same config: the gate is shared.
        assert publish_gate(cfg).allowed is False, (pbk, sid)


def test_vmess_carries_client_fingerprint() -> None:
    """The probe-validated uTLS fingerprint must survive into Clash vmess."""
    cfg = _vless(
        protocol="vmess",
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        fp="chrome",
    )
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["client-fingerprint"] == "chrome"


def test_vmess_alter_id_passthrough() -> None:
    cfg = _vless(protocol="vmess", alter_id=64)
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["type"] == "vmess"
    assert proxy["alterId"] == 64
    assert proxy["cipher"] == "auto"


def test_trojan_and_ss_shapes() -> None:
    trojan = config_to_clash_proxy(
        _vless(protocol="trojan", security="tls", sni="t.example"), set()
    )
    assert trojan is not None
    assert trojan["type"] == "trojan"
    assert trojan["password"] == "11111111-1111-4111-8111-111111111111"
    assert trojan["tls"] is True

    ss = config_to_clash_proxy(_vless(protocol="ss", ss_method="aes-256-gcm"), set())
    assert ss is not None
    assert ss["type"] == "ss"
    assert ss["cipher"] == "aes-256-gcm"

    assert config_to_clash_proxy(_vless(protocol="ss", ss_method=None), set()) is None


def test_hysteria2_and_tuic_shapes() -> None:
    hy2 = config_to_clash_proxy(_vless(protocol="hysteria2", sni="h.example"), set())
    assert hy2 is not None
    assert hy2["type"] == "hysteria2"
    assert hy2["skip-cert-verify"] is False

    tuic = config_to_clash_proxy(
        _vless(
            protocol="tuic",
            uuid_or_password="11111111-1111-4111-8111-111111111111:pass",
            sni="t.example",
        ),
        set(),
    )
    assert tuic is not None
    assert tuic["type"] == "tuic"
    assert tuic["uuid"] == "11111111-1111-4111-8111-111111111111"
    assert tuic["password"] == "pass"
    assert tuic["sni"] == "t.example"

    token = config_to_clash_proxy(
        _vless(protocol="tuic", uuid_or_password="token"), set()
    )
    assert token is not None
    assert token["token"] == "token"
    assert "uuid" not in token


def test_clash_preserves_tls_verification_and_hopping() -> None:
    from src.parsers.hysteria2 import Hysteria2Parser

    cfg = Hysteria2Parser().parse(
        "hy2://pass@real-server.net?mport=443-500,8443&insecure=0"
        "&pinSHA256="
        "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899#r"
    )
    assert cfg is not None
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["ports"] == "443-500,8443"
    assert proxy["skip-cert-verify"] is False
    assert proxy["fingerprint"] == (
        "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    )
    insecure = Hysteria2Parser().parse("hy2://pass@real-server.net:443?insecure=1#r")
    assert insecure is not None
    assert insecure.tls_insecure is True
    # ...but it is NOT published: the L3 stage refuses an explicit verification
    # bypass for every protocol, and a ``skip-cert-verify: true`` entry here
    # would be a working-config twin that disagrees with the probe.
    assert config_to_clash_proxy(insecure, set()) is None
    # Pinned + insecure stays publishable: the digest is what is checked.
    pinned_insecure = Hysteria2Parser().parse(
        "hy2://pass@real-server.net:443?insecure=1&pinSHA256="
        "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899#r"
    )
    assert pinned_insecure is not None
    pinned_proxy = config_to_clash_proxy(pinned_insecure, set())
    assert pinned_proxy is not None
    assert pinned_proxy["fingerprint"] == (
        "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    )


def test_clash_rejects_invalid_pin_and_verification_type() -> None:
    configs = [
        _vless(security="tls", certificate_pin="abcd"),
        _vless(protocol="hysteria2", certificate_pin="abcd"),
        _vless(
            protocol="tuic",
            uuid_or_password="11111111-1111-4111-8111-111111111111:pw",
            certificate_pin="abcd",
        ),
        _vless(protocol="anytls", certificate_pin="abcd"),
    ]
    assert configs_to_clash(configs) == []
    invalid_type = _vless(security="tls")
    invalid_type.tls_insecure = "false"
    assert config_to_clash_proxy(invalid_type, set()) is None


def test_duplicate_names_get_suffixes() -> None:
    used: set[str] = set()
    first = config_to_clash_proxy(_vless(remark="same"), used)
    second = config_to_clash_proxy(_vless(address="w.example", remark="same"), used)
    assert first is not None and second is not None
    assert first["name"] == "same"
    assert second["name"] == "same #2"


def test_httpupgrade_translated_to_ws_upgrade() -> None:
    cfg = _vless(
        security="tls",
        network="httpupgrade",
        path="/up",
        host="up.example",
        sni="up.example",
    )
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["network"] == "ws"
    assert proxy["ws-opts"]["v2ray-http-upgrade"] is True
    assert proxy["ws-opts"]["path"] == "/up"
    assert proxy["ws-opts"]["headers"]["Host"] == "up.example"


def test_xhttp_transport_fields() -> None:
    cfg = _vless(security="tls", network="xhttp", path="/x", host="x.example")
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["network"] == "xhttp"
    assert proxy["xhttp-opts"] == {"path": "/x", "host": "x.example"}


def test_configs_without_raw_link_skipped() -> None:
    cfg = _vless(raw_link="")
    assert configs_to_clash([cfg]) == []


def test_write_clash_subscription_writes_yaml(tmp_path) -> None:
    configs = [
        _vless(security="tls", sni="v.example"),
        _vless(protocol="hysteria2", sni="h.example", raw_link="hy2://x"),
    ]
    out = tmp_path / "clash.yaml"
    count = write_clash_subscription(configs, str(out))
    assert count == 2
    data = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert [p["type"] for p in data["proxies"]] == ["vless", "hysteria2"]


def test_write_clash_subscription_write_error(tmp_path, monkeypatch) -> None:
    """A failed write raises instead of reporting a 0-proxy success.

    Returning 0 on OSError was indistinguishable from a legitimately empty
    document: the stage logged "Wrote 0 proxies", returned the path as a
    success, and the runner put the PREVIOUS run's Clash file into the
    publish set. The stage's own handler empties the file and drops the path.
    """
    target = tmp_path / "clash.yaml"

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise OSError("disk gone")

    monkeypatch.setattr("src.aggregator.clash.write_text_atomic", _boom)
    with pytest.raises(OSError, match="disk gone"):
        write_clash_subscription([_vless(security="tls", sni="v.example")], str(target))
    assert not target.exists()


# ---------------------------------------------------------------------------
# Transport branches: splithttp rename, h2 opts
# ---------------------------------------------------------------------------


def test_splithttp_transport_mapped_to_xhttp() -> None:
    """splithttp is Xray's name for the transport; Mihomo only knows xhttp."""
    cfg = _vless(security="tls", network="splithttp", path="/sp", host="sp.example")
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["network"] == "xhttp"
    assert proxy["xhttp-opts"] == {"path": "/sp", "host": "sp.example"}


def test_h2_transport_is_withheld_from_both_twins() -> None:
    """The HTTP/2 transport cannot be verified, so it is published nowhere.

    ``net=h2`` (and its v2rayN alias ``net=http``) is a TRANSPORT, not the
    TCP-HTTP header obfuscation. The pinned Xray core removed it in v24.12.18
    and no other stage can probe it, so the gate refuses it with an explicit
    reason instead of emitting an entry that would be published as a verified
    config. The base64 twin applies the same gate (see
    tests/test_tls_transport_contract.py).
    """
    cfg = _vless(
        security="tls",
        network="h2",
        path="/h2",
        host="a.example; b.example,,c.example",
        sni="a.example",
    )
    gate = publish_gate(cfg)
    assert gate.allowed is False
    assert gate.kind == "transport"
    assert "HTTP/2 transport" in gate.reason
    assert config_to_clash_proxy(cfg, set()) is None
    # The v2rayN alias of the same transport is refused the same way.
    assert publish_gate(_vless(security="tls", network="http")).kind == "transport"


# --- TCP-HTTP header obfuscation: net=tcp, type=http ---------------------


def test_tcp_http_header_obfuscation_is_expressible() -> None:
    """``net=tcp, type=http`` is HTTP/1.1 request framing over plain TCP.

    Mihomo spells it ``network: http`` with ``http-opts`` — its documented
    shape is a ``method`` string, a ``path`` LIST and ``headers`` as a
    ``map[string][]string``. The writer used to emit a bare path string (and
    only for the unrelated H2 transport), so a subscriber's client got an
    option it could not load; it then emitted ``headers`` as a LIST, which the
    YAML decoder rejects with "'headers' expected a map" — and ``ParseProxy``
    then drops the WHOLE provider, not just the offending entry.
    """
    cfg = _vless(
        security="tls",
        header_type="http",
        path="/h",
        host="a.example; b.example",
    )
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["network"] == "http"
    assert proxy["http-opts"] == {
        "method": "GET",
        "path": ["/h"],
        "headers": {"Host": ["a.example", "b.example"]},
    }
    vmess = _vless(
        protocol="vmess",
        security="tls",
        header_type="http",
        path="/h",
    )
    vmess_proxy = config_to_clash_proxy(vmess, set())
    assert vmess_proxy is not None
    assert vmess_proxy["http-opts"] == {"method": "GET", "path": ["/h"]}
    # No params at all still emits a valid request: Mihomo defaults to
    # "GET /", and Xray needs an explicit path list.
    bare = config_to_clash_proxy(_vless(header_type="http"), set())
    assert bare is not None and bare["http-opts"] == {"method": "GET", "path": ["/"]}
    # Trojan's Mihomo option carries no http transport: still skipped rather
    # than published as a dead entry.
    assert (
        config_to_clash_proxy(_vless(protocol="trojan", header_type="http"), set())
        is None
    )


def test_inexpressible_tcp_header_is_withheld() -> None:
    """A header obfuscation no writer implements is refused, not downgraded.

    Normalising it to plain TCP (the old behaviour) published a link whose
    ``type=wechat-video`` every client ignores, i.e. a working-looking config
    that cannot connect.
    """
    cfg = _vless(security="tls", header_type="wechat-video")
    gate = publish_gate(cfg)
    assert gate.allowed is False
    assert gate.kind == "header"
    assert "wechat-video" in gate.reason
    assert config_to_clash_proxy(cfg, set()) is None


def test_vmess_insecure_link_never_reaches_the_clash_twin() -> None:
    """``allowInsecure`` in the payload must not buy a published bypass.

    The parser used to ignore the flag, so the entry said "verify" for a server
    that had explicitly asked otherwise — a config the client cannot connect to.
    Now the flag IS read, and it is the L3 stage that acts on it: an explicit
    verification bypass is unsupported for every protocol
    (:data:`src.parsers.base.INSECURE_L3_POLICY`), so the config is dropped
    rather than shipped as a ``skip-cert-verify: true`` entry no probe ever
    checked. The base64 twin keeps the original link.
    """
    import base64
    import json

    from src.parsers.vmess import VmessParser

    payload = {
        "add": "real-server.net",
        "port": 443,
        "id": "11111111-1111-4111-8111-111111111111",
        "tls": "tls",
        "allowInsecure": True,
    }
    link = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    cfg = VmessParser().parse(link)
    assert cfg is not None and cfg.tls_insecure is True
    assert config_to_clash_proxy(cfg, set()) is None
    # A pinned insecure config carries the pin as Mihomo's fingerprint, which
    # IS checked, so it stays publishable.
    payload["pinSHA256"] = ":".join(f"{value:02X}" for value in range(32))
    pinned = VmessParser().parse(
        "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    )
    assert pinned is not None
    pinned_proxy = config_to_clash_proxy(pinned, set())
    assert pinned_proxy is not None
    assert pinned_proxy["fingerprint"] == "".join(f"{value:02x}" for value in range(32))


# ---------------------------------------------------------------------------
# Inexpressible configs: missing credentials, unknown protocol
# ---------------------------------------------------------------------------


def test_config_without_credentials_or_endpoint_skipped() -> None:
    """A config with no address, port or credential cannot become a proxy."""
    assert config_to_clash_proxy(_vless(address=""), set()) is None
    assert config_to_clash_proxy(_vless(port=0), set()) is None
    assert config_to_clash_proxy(_vless(uuid_or_password=""), set()) is None


def test_clash_rejects_invalid_port_values() -> None:
    for port in (70000, True, "abc", 443.5):
        assert config_to_clash_proxy(_vless(port=port), set()) is None


def test_unknown_protocol_is_inexpressible() -> None:
    """Protocols Mihomo has no type for are skipped, not corrupted."""
    assert config_to_clash_proxy(_vless(protocol="wireguard"), set()) is None


# ---------------------------------------------------------------------------
# Per-protocol extras: trojan fingerprint, hysteria2 obfs
# ---------------------------------------------------------------------------


def test_trojan_carries_client_fingerprint() -> None:
    proxy = config_to_clash_proxy(_vless(protocol="trojan", fp="chrome"), set())
    assert proxy is not None
    assert proxy["client-fingerprint"] == "chrome"


def test_hysteria2_obfs_passthrough() -> None:
    """Without the salamander fields an obfs-required server is dead on arrival."""
    proxy = config_to_clash_proxy(
        _vless(protocol="hysteria2", obfs="salamander", obfs_password="hunter2"),
        set(),
    )
    assert proxy is not None
    assert proxy["obfs"] == "salamander"
    assert proxy["obfs-password"] == "hunter2"

    plain = config_to_clash_proxy(_vless(protocol="hysteria2"), set())
    assert plain is not None
    assert "obfs" not in plain
    assert "obfs-password" not in plain

    missing_password = _vless(
        protocol="hysteria2",
        obfs="salamander",
    )
    assert config_to_clash_proxy(missing_password, set()) is None
    assert (
        config_to_clash_proxy(
            _vless(protocol="hysteria2", obfs="none", obfs_password="ignored"),
            set(),
        )
        is not None
    )
    assert (
        config_to_clash_proxy(
            _vless(protocol="hysteria2", obfs="unknown", obfs_password="secret"),
            set(),
        )
        is None
    )


# ---------------------------------------------------------------------------
# configs_to_clash: dead configs are skipped like in the base64 twin
# ---------------------------------------------------------------------------


def test_configs_to_clash_skips_dead_configs() -> None:
    """The YAML twin must never publish a config the base64 twin refuses."""
    alive = _vless()
    dead = _vless(address="dead.example", raw_link="vless://dead", is_alive=False)
    unchecked = _vless(address="maybe.example", raw_link="vless://maybe")
    servers = [p["server"] for p in configs_to_clash([alive, dead, unchecked])]
    assert servers == ["v.example", "maybe.example"]


# ---------------------------------------------------------------------------
# write_clash_subscription: failure paths
# ---------------------------------------------------------------------------


def test_write_clash_subscription_serialize_error(monkeypatch) -> None:
    """A yaml.safe_dump failure propagates, not a silent 0."""

    def _boom(*args: object, **kwargs: object) -> str:
        raise ValueError("cannot represent")

    monkeypatch.setattr(yaml, "safe_dump", _boom)
    with pytest.raises(ValueError, match="cannot represent"):
        write_clash_subscription([_vless()], "output/clash.yaml")


def test_write_clash_subscription_atomic_write_failure(monkeypatch, tmp_path) -> None:
    """An OSError from the atomic writer propagates, not a silent 0."""

    def _boom(_path: object, _payload: str, **_kw: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("src.aggregator.clash.write_text_atomic", _boom)
    with pytest.raises(OSError, match="disk full"):
        write_clash_subscription([_vless()], str(tmp_path / "clash.yaml"))


class TestTuicAlpn:
    """Tuic entries carry ALPN like every other protocol's writer."""

    def test_tuic_alpn_emitted(self) -> None:
        from src.parsers.tuic import TuicParser

        cfg = TuicParser().parse(
            "tuic://11111111-1111-4111-8111-111111111111:pw@a.com:443?sni=s&alpn=h3#T"
        )
        assert cfg is not None and cfg.alpn == "h3"
        proxy = config_to_clash_proxy(cfg, set())
        assert proxy["alpn"] == ["h3"]

    def test_tuic_without_alpn_omits_key(self) -> None:
        from src.parsers.tuic import TuicParser

        cfg = TuicParser().parse(
            "tuic://11111111-1111-4111-8111-111111111111:pw@a.com:443?sni=s#T"
        )
        proxy = config_to_clash_proxy(cfg, set())
        assert "alpn" not in proxy


class TestNetworkWhitespace:
    """Untrimmed network= values must not demote a ws entry to plain TCP."""

    def test_vless_type_ws_with_space(self) -> None:
        from src.parsers.vless import VlessParser

        cfg = VlessParser().parse(
            "vless://11111111-1111-4111-8111-111111111111@a.com:443"
            "?type=ws%20&path=/p&host=a.com#X"
        )
        assert cfg is not None
        assert cfg.network == "ws"
        proxy = config_to_clash_proxy(cfg, set())
        assert proxy.get("network") == "ws"
        assert "ws-opts" in proxy

    def test_vless_type_uppercase_ws(self) -> None:
        from src.parsers.vless import VlessParser

        cfg = VlessParser().parse(
            "vless://11111111-1111-4111-8111-111111111111@a.com:443?type=WS#X"
        )
        assert cfg is not None and cfg.network == "ws"

    def test_trojan_type_ws_with_space(self) -> None:
        from src.parsers.trojan import TrojanParser

        cfg = TrojanParser().parse("trojan://pw@a.com:443?type=ws%20&path=/p#X")
        assert cfg is not None
        assert cfg.network == "ws"
        proxy = config_to_clash_proxy(cfg, set())
        assert proxy.get("network") == "ws"


class TestTuicAdvancedParams:
    """tuic congestion/udp-relay reach the Clash entry (stored since 0.2.0)."""

    def test_tuic_congestion_and_udp_relay(self) -> None:
        from src.parsers.tuic import TuicParser

        cfg = TuicParser().parse(
            "tuic://11111111-1111-4111-8111-111111111111:pw@a.com:443?sni=s"
            "&congestion_control=cubic&udp_relay_mode=native#T",
        )
        assert cfg is not None
        proxy = config_to_clash_proxy(cfg, set())
        assert proxy["congestion-controller"] == "cubic"
        assert proxy["udp-relay-mode"] == "native"

    def test_tuic_without_params_uses_explicit_defaults(self) -> None:
        from src.parsers.tuic import TuicParser

        cfg = TuicParser().parse(
            "tuic://11111111-1111-4111-8111-111111111111:pw@a.com:443?sni=s#T"
        )
        proxy = config_to_clash_proxy(cfg, set())
        assert proxy["congestion-controller"] == "cubic"
        assert proxy["udp-relay-mode"] == "native"

    def test_tuic_invalid_hand_values_are_skipped(self) -> None:
        cfg = _vless(
            protocol="tuic",
            uuid_or_password="11111111-1111-4111-8111-111111111111:pw",
            congestion_control="invalid",
        )
        assert config_to_clash_proxy(cfg, set()) is None
        cfg.congestion_control = "cubic"
        cfg.udp_relay_mode = "invalid"
        assert config_to_clash_proxy(cfg, set()) is None


def test_skipped_proxy_does_not_burn_a_name(tmp_path) -> None:
    """Name reservation happens after expressibility checks.

    An inexpressible config (reality without pbk) used to reserve its remark
    first, so the next same-remark proxy came out "name #2" instead of "name".
    """
    from src.aggregator.clash import configs_to_clash

    bad = _vless(security="reality", sni="v.example")
    bad.remark = "dup"
    good = _vless(security="tls", sni="v.example")
    good.remark = "dup"
    proxies = configs_to_clash([bad, good])
    assert [p["name"] for p in proxies] == ["dup"]


def test_all_expressible_proxies_carry_names() -> None:
    """Every emitted entry needs "name": hysteria2/tuic returns used to
    skip the reservation done for the other protocols."""
    from src.aggregator.clash import configs_to_clash

    hy2 = _vless(
        protocol="hysteria2",
        raw_link="hy2://x",
        remark="hy",
        uuid_or_password="secret",
    )
    tuic = _vless(
        protocol="tuic",
        remark="tu",
        uuid_or_password="11111111-1111-4111-8111-111111111111:pw",
    )
    proxies = configs_to_clash([hy2, tuic])
    assert len(proxies) == 2
    assert [p["name"] for p in proxies] == ["hy", "tu"]
    assert all("server" in p and "port" in p for p in proxies)


def test_clash_preserves_v4_token_with_colon() -> None:
    from src.aggregator.clash import configs_to_clash

    cfg = _vless(
        protocol="tuic",
        remark="v4",
        uuid_or_password="tok:en",
    )
    proxies = configs_to_clash([cfg])
    assert proxies[0]["token"] == "tok:en"
    assert "uuid" not in proxies[0]
    assert "password" not in proxies[0]


# --- SNI field name and per-protocol transport support (Mihomo docs) ---
# TrojanOption names the SNI "sni" (no "servername"); vless/vmess use
# "servername". Mihomo ignores unknown keys, so a trojan entry used to lose
# its SNI. And `network` is per-protocol: an unsupported value silently
# degrades to TCP, so it must be skipped rather than published dead.


def _clash_qa_config(
    protocol: str,
    *,
    network: str = "tcp",
    security: str = "tls",
    sni: str | None = "sni.example.invalid",
    path: str | None = None,
    host: str | None = None,
):
    """Build a Config for the Clash SNI / transport cases."""
    return Config(
        protocol=protocol,
        address="203.0.113.10",
        port=443,
        uuid_or_password="qa-secret",
        network=network,
        security=security,
        path=path,
        host=host,
        sni=sni,
    )


def test_trojan_sni_is_written_as_sni_not_servername() -> None:
    from src.aggregator.clash import config_to_clash_proxy

    proxy = config_to_clash_proxy(_clash_qa_config("trojan"), set())
    assert proxy is not None
    assert proxy["sni"] == "sni.example.invalid"
    assert "servername" not in proxy


def test_vless_sni_is_written_as_servername() -> None:
    from src.aggregator.clash import config_to_clash_proxy

    proxy = config_to_clash_proxy(_clash_qa_config("vless"), set())
    assert proxy is not None
    assert proxy["servername"] == "sni.example.invalid"
    assert "sni" not in proxy


def test_vmess_sni_is_written_as_servername() -> None:
    from src.aggregator.clash import config_to_clash_proxy

    proxy = config_to_clash_proxy(_clash_qa_config("vmess"), set())
    assert proxy is not None
    assert proxy["servername"] == "sni.example.invalid"
    assert "sni" not in proxy


def test_trojan_xhttp_network_is_skipped() -> None:
    from src.aggregator.clash import config_to_clash_proxy

    cfg = _clash_qa_config("trojan", network="xhttp")
    assert config_to_clash_proxy(cfg, set()) is None


def test_trojan_ws_network_is_kept() -> None:
    from src.aggregator.clash import config_to_clash_proxy

    cfg = _clash_qa_config(
        "trojan", network="ws", path="/qa", host="ws.example.invalid"
    )
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["network"] == "ws"
    assert "ws-opts" in proxy


def test_vmess_xhttp_network_is_skipped() -> None:
    from src.aggregator.clash import config_to_clash_proxy

    cfg = _clash_qa_config("vmess", network="xhttp")
    assert config_to_clash_proxy(cfg, set()) is None


def test_vless_xhttp_network_is_kept() -> None:
    from src.aggregator.clash import config_to_clash_proxy

    cfg = _clash_qa_config("vless", network="xhttp", path="/qa")
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["network"] == "xhttp"
    assert "xhttp-opts" in proxy


def test_converter_error_skips_config_not_batch(monkeypatch, caplog) -> None:
    """A raising converter skips its config instead of killing the batch.

    ``config_to_clash_proxy`` is total by contract (``None`` means
    inexpressible), but link fields arrive from untrusted subscriptions, so
    the ``ValueError``/``TypeError``/``AttributeError`` net around each
    conversion keeps one poisoned entry from dropping the whole YAML twin.
    """
    import logging

    import src.aggregator.clash as clash_module

    real_converter = clash_module.config_to_clash_proxy

    def _boom(cfg, used, **kwargs):
        if cfg.address == "boom.example":
            raise ValueError("poisoned link fields")
        return real_converter(cfg, used, **kwargs)

    monkeypatch.setattr(clash_module, "config_to_clash_proxy", _boom)
    caplog.set_level(logging.WARNING, logger="src.aggregator.clash")
    bad = _vless(address="boom.example", remark="bad")
    good = _vless(address="ok.example", remark="ok")
    proxies = clash_module.configs_to_clash([bad, good])
    assert [p["server"] for p in proxies] == ["ok.example"]
    assert "Skipping Clash-inexpressible config" in caplog.text


def test_clash_vmess_invalid_alter_id_is_skipped() -> None:
    assert (
        config_to_clash_proxy(
            _vless(protocol="vmess", alter_id="not-an-integer"), set()
        )
        is None
    )


def test_hysteria2_clash_alpn_and_hopping_are_preserved() -> None:
    proxy = config_to_clash_proxy(
        _vless(
            protocol="hysteria2",
            sni="h.example",
            alpn="h2, h3; h2",
            hopping_port_range="443-500,8443",
        ),
        set(),
    )
    assert proxy is not None
    assert proxy["alpn"] == ["h2", "h3", "h2"]
    assert proxy["ports"] == "443-500,8443"


def test_anytls_clash_fields_and_invalid_pin() -> None:
    pin = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    proxy = config_to_clash_proxy(
        _vless(
            protocol="anytls",
            sni="any.example",
            alpn="h2,http/1.1",
            tls_insecure=True,
            certificate_pin=pin,
        ),
        set(),
    )
    assert proxy is not None
    assert proxy["type"] == "anytls"
    assert proxy["password"] == "11111111-1111-4111-8111-111111111111"
    assert proxy["sni"] == "any.example"
    assert proxy["alpn"] == ["h2", "http/1.1"]
    # A pinned config keeps the pin, not the link's bypass: the two are not
    # independent knobs, and a client that honours `skip-cert-verify` would stop
    # checking the pinned digest too — the exact unchecked peer the L3 probe
    # refused to vouch for.
    assert proxy["skip-cert-verify"] is False
    assert proxy["fingerprint"] == pin
    assert (
        config_to_clash_proxy(_vless(protocol="anytls", certificate_pin="abcd"), set())
        is None
    )


def test_tuic_empty_password_is_not_expressible() -> None:
    assert (
        config_to_clash_proxy(
            _vless(
                protocol="tuic",
                uuid_or_password="11111111-1111-4111-8111-111111111111:",
            ),
            set(),
        )
        is None
    )


def test_shadowtls_is_not_expressible_as_standalone_clash_proxy() -> None:
    assert (
        config_to_clash_proxy(
            _vless(protocol="shadowtls", uuid_or_password="password"), set()
        )
        is None
    )


def test_clash_name_sanitizes_line_breaks() -> None:
    proxy = config_to_clash_proxy(_vless(remark="first\nsecond"), set())
    assert proxy is not None
    assert proxy["name"] == "first second"


def test_configs_to_clash_continues_after_converter_attribute_error(
    monkeypatch, caplog
) -> None:
    import logging

    import src.aggregator.clash as clash_module

    real_converter = clash_module.config_to_clash_proxy

    def _boom(cfg: Config, used: set[str], **kwargs: object) -> dict[str, object]:
        if cfg.address == "bad.example":
            raise AttributeError("missing field")
        return real_converter(cfg, used, **kwargs)

    monkeypatch.setattr(clash_module, "config_to_clash_proxy", _boom)
    caplog.set_level(logging.WARNING, logger="src.aggregator.clash")
    proxies = clash_module.configs_to_clash(
        [
            _vless(address="bad.example", raw_link="vless://bad"),
            _vless(address="good.example", raw_link="vless://good"),
        ]
    )
    assert [proxy["server"] for proxy in proxies] == ["good.example"]
    assert "Skipping Clash-inexpressible config" in caplog.text


def test_write_clash_subscription_handles_yaml_error(monkeypatch, tmp_path) -> None:
    def _boom(*_args: object, **_kwargs: object) -> str:
        raise yaml.YAMLError("cannot encode")

    monkeypatch.setattr(yaml, "safe_dump", _boom)
    with pytest.raises(yaml.YAMLError, match="cannot encode"):
        write_clash_subscription([_vless()], str(tmp_path / "clash.yaml"))


# ---------------------------------------------------------------------------
# Credentials: written exactly as parsed
# ---------------------------------------------------------------------------


def test_tuic_credential_is_written_verbatim() -> None:
    """The stored credential reaches the YAML unchanged.

    The writer re-stripped both halves of a v5 pair, so a password whose
    stored value really does end in whitespace (``%20`` / ``%09`` on the wire)
    was silently rewritten here while the base64 twin published the original:
    the YAML entry then answered "auth failed" on a server the link worked
    against. The parser already decodes and strips once, which is the single
    documented rule.
    """
    from src.parsers.tuic import TuicParser

    cfg = TuicParser().parse("tuic://pass%20@real-server.net:443")
    assert cfg is not None
    cfg.protocol = "tuic"
    cfg.uuid_or_password = "uuid-token-with-space "  # a hand-built/edge value
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["token"] == "uuid-token-with-space "


def test_tuic_v5_password_is_written_verbatim() -> None:
    from src.parsers.tuic import TuicParser

    good = "11111111-1111-4111-8111-111111111111"
    # A whitespace-only password half is "missing": the parser rejects the
    # link outright, so the writer never sees one.
    assert TuicParser().parse(f"tuic://{good}:%20@real-server.net:443") is None
    cfg = TuicParser().parse(f"tuic://{good}:pass@real-server.net:443")
    assert cfg is not None
    # A password that merely ENDS in whitespace is a real credential.
    cfg.uuid_or_password = f"{good}:pa ss\t"
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["password"] == "pa ss\t"
    assert proxy["uuid"] == good
    # ...but a whitespace-only half is still inexpressible.
    cfg.uuid_or_password = f"{good}: "
    assert config_to_clash_proxy(cfg, set()) is None


def test_trojan_and_ss_passwords_are_written_verbatim() -> None:
    """One rule for every protocol: the parsed credential, unmodified."""
    for protocol in ("trojan", "ss", "anytls", "hysteria2"):
        cfg = _vless(protocol=protocol, uuid_or_password="secret ")
        if protocol == "ss":
            cfg.ss_method = "aes-256-gcm"
        proxy = config_to_clash_proxy(cfg, set())
        assert proxy is not None, protocol
        assert proxy["password"] == "secret ", protocol


# ---------------------------------------------------------------------------
# Proxy names: bounded and deterministic
# ---------------------------------------------------------------------------


def test_proxy_name_is_capped_with_a_deterministic_digest() -> None:
    from src.aggregator.clash import _MAX_CLASH_NAME_CHARS

    long_a = "A" * 400
    proxy = config_to_clash_proxy(_vless(remark=long_a), set())
    assert proxy is not None
    name = proxy["name"]
    assert len(name) == _MAX_CLASH_NAME_CHARS
    # Deterministic: the same remark always yields the same name.
    assert config_to_clash_proxy(_vless(remark=long_a), set())["name"] == name


def test_two_long_remarks_sharing_a_prefix_stay_distinct() -> None:
    from src.aggregator.clash import _MAX_CLASH_NAME_CHARS

    used: set[str] = set()
    prefix = "N" * 200
    first = config_to_clash_proxy(_vless(remark=f"{prefix}-alpha"), used)
    second = config_to_clash_proxy(
        _vless(address="w.example", remark=f"{prefix}-beta"),
        used,
    )
    assert first is not None and second is not None
    # A plain truncation would have made both names identical and invented a
    # "base #2"; the digest keeps them apart.
    assert first["name"] != second["name"]
    assert all(len(proxy["name"]) <= _MAX_CLASH_NAME_CHARS for proxy in (first, second))
    assert "#2" not in first["name"]
    assert "#2" not in second["name"]


def test_long_name_suffix_numbering_stays_within_the_cap() -> None:
    from src.aggregator.clash import _MAX_CLASH_NAME_CHARS

    used: set[str] = set()
    long_a = "A" * 400
    first = config_to_clash_proxy(_vless(remark=long_a), used)
    second = config_to_clash_proxy(_vless(address="w.example", remark=long_a), used)
    assert first is not None and second is not None
    # Both names stay inside the documented cap: the duplicate suffix trims
    # the base instead of appending past it.
    assert len(first["name"]) == _MAX_CLASH_NAME_CHARS
    assert len(second["name"]) <= _MAX_CLASH_NAME_CHARS
    assert second["name"].endswith(" #2")
    assert second["name"] != first["name"]


def test_vmess_alter_id_rejects_bool_and_fractional_float() -> None:
    """A bool or fractional alterId is junk input, not alterId 1/64."""
    assert config_to_clash_proxy(_vless(protocol="vmess", alter_id=True), set()) is None
    assert (
        config_to_clash_proxy(_vless(protocol="vmess", alter_id=False), set()) is None
    )
    assert config_to_clash_proxy(_vless(protocol="vmess", alter_id=64.5), set()) is None
    # Integral floats and digit strings keep their integer meaning.
    assert (
        config_to_clash_proxy(_vless(protocol="vmess", alter_id=64.0), set())["alterId"]
        == 64
    )
    assert (
        config_to_clash_proxy(_vless(protocol="vmess", alter_id="64"), set())["alterId"]
        == 64
    )


def test_vmess_alter_id_rejects_non_ascii_digits() -> None:
    """Unicode digits are not an ASCII alterId, even though int() accepts them."""
    assert (
        config_to_clash_proxy(_vless(protocol="vmess", alter_id="٤٤٣"), set()) is None
    )


def test_ws_like_transports_omit_blank_path_and_host() -> None:
    """Whitespace-only path/host must be omitted, not emitted as blank."""
    for network in ("ws", "httpupgrade", "xhttp"):
        cfg = _vless(
            security="tls",
            network=network,
            path="   ",
            host="  ,,  ",
            sni="v.example",
        )
        proxy = config_to_clash_proxy(cfg, set())
        assert proxy is not None, network
        opts_key = "ws-opts" if network in ("ws", "httpupgrade") else "xhttp-opts"
        assert proxy[opts_key] == (
            {"v2ray-http-upgrade": True} if network == "httpupgrade" else {}
        ), network


def test_tuic_and_anytls_alpn_split_semicolons_like_the_rest() -> None:
    """Tuic/anytls share _host_list: ',' and ';' both separate ALPN."""
    from src.parsers.tuic import TuicParser

    cfg = TuicParser().parse(
        "tuic://11111111-1111-4111-8111-111111111111:pw@a.com:443?sni=s&alpn=h2;h3,h2#T"
    )
    assert cfg is not None
    assert config_to_clash_proxy(cfg, set())["alpn"] == ["h2", "h3", "h2"]
    anytls = _vless(protocol="anytls", alpn="h2; h3")
    assert config_to_clash_proxy(anytls, set())["alpn"] == ["h2", "h3"]


# ---------------------------------------------------------------------------
# The L3 policy, applied at the twin (INSECURE_L3_POLICY)
# ---------------------------------------------------------------------------


def test_insecure_config_is_refused_for_every_protocol_and_security() -> None:
    """The refusal sits in ONE place, ahead of every protocol branch.

    Checked per branch, a ``security: none`` config (whose branch never reaches
    the TLS field helper) would have been published with the link's bypass still
    implied, while the Xray probe refused the very same config — a working-config
    twin that quietly disagreed with the verdict it was built from.
    """
    from src.validators.xray_probe import _stream_settings

    cases = [
        _vless(security="tls", tls_insecure=True),
        _vless(security="none", tls_insecure=True),
        _vless(protocol="vmess", security="tls", tls_insecure=True),
        _vless(protocol="trojan", security="tls", tls_insecure=True),
        _vless(protocol="vmess", security="none", tls_insecure=True),
        _vless(protocol="hysteria2", uuid_or_password="pw", tls_insecure=True),
        _vless(
            protocol="tuic",
            uuid_or_password="11111111-1111-4111-8111-111111111111:pw",
            tls_insecure=True,
        ),
        _vless(protocol="anytls", tls_insecure=True),
    ]
    for cfg in cases:
        assert config_to_clash_proxy(cfg, set()) is None, cfg.protocol
        assert _stream_settings(cfg) is None, cfg.protocol
    # A corrupt (non-boolean) flag is a broken field, not a permissive one.
    assert (
        config_to_clash_proxy(_vless(security="tls", tls_insecure="true"), set())
        is None
    )
    # A pin keeps it publishable everywhere, with verification still on.
    pin = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    pinned = _vless(security="tls", tls_insecure=True, certificate_pin=pin)
    proxy = config_to_clash_proxy(pinned, set())
    assert proxy is not None
    assert proxy["skip-cert-verify"] is False
    assert proxy["fingerprint"] == pin
    # An unparsable pin is not a pin: refused, like the insecure link it came with.
    assert (
        config_to_clash_proxy(
            _vless(security="tls", tls_insecure=True, certificate_pin="abcd"), set()
        )
        is None
    )


def test_both_twins_agree_on_an_insecure_config() -> None:
    """The base64 subscription and this document must drop the same configs.

    Each twin is written from a different helper, so the policy is shared
    (:func:`src.parsers.base.publish_verdict`) rather than re-implemented per
    output: a config the document omits can never still be published as a
    working link to subscribers.
    """
    from src.aggregator.output import generate_plain

    insecure = _vless(
        security="tls",
        tls_insecure=True,
        raw_link="vless://11111111-1111-4111-8111-111111111111@v.example:443"
        "?security=tls&allowInsecure=1",
    )
    assert config_to_clash_proxy(insecure, set()) is None
    assert configs_to_clash([insecure]) == []
    assert insecure.raw_link not in generate_plain([insecure])
    # Alive or not checked, the verdict does not change: this gate is about what
    # the pipeline may vouch for, not about the liveness bookkeeping.
    assert _vless(security="tls", tls_insecure=True, is_alive=True).raw_link not in (
        generate_plain([_vless(security="tls", tls_insecure=True, is_alive=True)])
    )


# ---------------------------------------------------------------------------
# Document contract: a subscription payload, not a standalone profile
# ---------------------------------------------------------------------------


def test_written_document_states_it_is_a_provider_payload(tmp_path) -> None:
    """The published file cannot be mistaken for a full Clash profile.

    It carries ``proxies:`` and no ``proxy-groups`` / ``rules``, so the note
    naming it a provider payload has to be in the file itself — a user who
    downloads it would otherwise read the missing groups as "Mihomo dropped my
    proxies". No ruleset is invented: group names and routing policy belong to
    the profile that imports this file.
    """
    out = tmp_path / "subscription-clash.yaml"
    count = write_clash_subscription(
        [_vless(security="tls", sni="v.example")],
        str(out),
    )
    assert count == 1
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# vpnparser")
    assert "proxy-providers" in text
    document = yaml.safe_load(text)
    assert set(document) == {"proxies"}
    assert document["proxies"][0]["type"] == "vless"
