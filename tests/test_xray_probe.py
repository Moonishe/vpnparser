"""Tests for Xray probe validator — 100% coverage."""

from __future__ import annotations

import asyncio
import io
import logging
import os
import shutil
import socket
import ssl
import tempfile
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from conftest import (
    ManualClock,
    ScriptedClock,
    pin_probe_temp_root,
    real_system_tempdir,
)

from src.parsers.base import Config
from src.validators import address_guard, xray_probe
from src.validators.xray_probe import (
    _alpn,
    _clean_transport_field,
    _extract_probe_ip,
    _first_csv,
    _free_local_port,
    _http_status_code,
    _https_probe_response,
    _https_probe_via_socks,
    _is_https_probe_url,
    _is_ip,
    _is_local_outbound_ip,
    _normalize_probe_urls,
    _proxy_outbound,
    _release_local_port,
    _rotated_proxy_urls_for_config,
    _server_name,
    _stream_settings,
    _valid_server_name,
    _wait_for_port,
    build_xray_config,
    discover_public_ip,
    find_xray_executable,
    is_xray_supported,
    validate_configs_xray,
    xray_probe_check,
)


@pytest.fixture(autouse=True)
def _no_real_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve every hostname to a public IP so no test touches real DNS."""

    async def _resolve(host: str, *, timeout: float = 5.0) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(address_guard, "resolve_host_addresses", _resolve)


def _fake_xray_proc() -> MagicMock:
    """Stand-in for a live ``asyncio.subprocess.Process``."""
    proc = MagicMock()
    proc.returncode = None
    proc.terminate = MagicMock()
    proc.kill = MagicMock()
    proc.wait = AsyncMock(return_value=0)
    return proc


# ===================== _first_csv ======================


def test_first_csv_none() -> None:
    assert _first_csv(None) is None


def test_first_csv_empty() -> None:
    assert _first_csv("") is None


def test_first_csv_single() -> None:
    assert _first_csv("hello") == "hello"


def test_first_csv_comma() -> None:
    assert _first_csv("a, b, c") == "a"


def test_first_csv_semicolon() -> None:
    assert _first_csv("x; y; z") == "x"


def test_first_csv_quotes() -> None:
    assert _first_csv('"quoted"') == "quoted"
    assert _first_csv("'single'") == "single"


def test_first_csv_all_empty() -> None:
    assert _first_csv(" ; ") is None


def test_first_csv_mixed() -> None:
    assert _first_csv("a;b,c") == "a"


# ===================== _is_ip ======================


def test_is_ip_valid() -> None:
    assert _is_ip("8.8.8.8") is True
    assert _is_ip("::1") is True
    assert _is_ip("[::1]") is True


def test_is_ip_invalid() -> None:
    assert _is_ip("") is False
    assert _is_ip(None) is False
    assert _is_ip("notanip") is False


# ===================== _server_name ======================


def _make_cfg(**overrides: object) -> Config:
    defaults: dict[str, object] = dict(
        protocol="vless",
        address="1.2.3.4",
        port=443,
        uuid_or_password="uuid",
        network="tcp",
        security="none",
        sni=None,
        host=None,
        alpn=None,
        fp=None,
        pbk=None,
        sid=None,
        path=None,
        flow=None,
        ss_method=None,
    )
    defaults.update(overrides)
    return Config(**defaults)  # type: ignore[arg-type]


def test_server_name_from_sni() -> None:
    cfg = _make_cfg(sni="example.com", address="1.2.3.4")
    assert _server_name(cfg) == "example.com"


def test_server_name_from_host() -> None:
    cfg = _make_cfg(sni="1.2.3.4", host="host.example.com", address="10.0.0.1")
    assert _server_name(cfg) == "host.example.com"


def test_server_name_from_address() -> None:
    cfg = _make_cfg(sni=None, host=None, address="server.example.com")
    assert _server_name(cfg) == "server.example.com"


def test_server_name_all_ips() -> None:
    cfg = _make_cfg(sni="8.8.8.8", address="1.2.3.4")
    assert _server_name(cfg) is None


def test_server_name_rejects_invalid_sni_falls_back() -> None:
    """SNI with garbage characters must not reach the Xray config."""
    cfg = _make_cfg(
        sni="bad name with spaces",
        host="good.example.com",
        address="1.2.3.4",
    )
    assert _server_name(cfg) == "good.example.com"


def test_server_name_rejects_slash_and_quotes() -> None:
    cfg = _make_cfg(sni='evil.example.com/path"quote')
    assert _server_name(cfg) is None


def test_server_name_keeps_wildcard_and_underscore() -> None:
    """Leaders like *.cdn and _tls style names are valid SNI values."""
    assert _valid_server_name("*.example.com") is True
    assert _valid_server_name("_tls.example.com") is True
    assert _valid_server_name("a" * 254) is False
    assert _valid_server_name("") is False
    assert _valid_server_name(None) is False


# ===================== _alpn ======================


def test_alpn_none() -> None:
    assert _alpn(None) is None


def test_alpn_empty() -> None:
    assert _alpn("") is None


def test_alpn_single() -> None:
    assert _alpn("h2") == ["h2"]


def test_alpn_multiple() -> None:
    assert _alpn("h2, http/1.1") == ["h2", "http/1.1"]


def test_alpn_semicolon() -> None:
    assert _alpn("h2;http/1.1") == ["h2", "http/1.1"]


# ===================== _stream_settings ======================


def test_stream_settings_basic_tcp() -> None:
    cfg = _make_cfg(network="tcp", security="none")
    result = _stream_settings(cfg)
    assert result == {"network": "tcp"}


def test_stream_settings_unsupported_network() -> None:
    cfg = _make_cfg(network="quic", security="none")
    assert _stream_settings(cfg) is None


def test_stream_settings_ws() -> None:
    cfg = _make_cfg(network="ws", security="none", path="/ws", host="example.com")
    result = _stream_settings(cfg)
    assert result is not None
    assert result["network"] == "ws"
    assert result["wsSettings"]["path"] == "/ws"
    assert result["wsSettings"]["headers"]["Host"] == "example.com"


def test_stream_settings_ws_no_path() -> None:
    cfg = _make_cfg(network="ws", security="none", path=None, host=None)
    result = _stream_settings(cfg)
    assert result is not None
    assert result["network"] == "ws"
    assert "wsSettings" in result


def test_stream_settings_grpc() -> None:
    cfg = _make_cfg(
        network="grpc", security="none", path="/service", host="auth.example.com"
    )
    result = _stream_settings(cfg)
    assert result is not None
    assert result["network"] == "grpc"
    assert result["grpcSettings"]["serviceName"] == "service"
    assert result["grpcSettings"]["authority"] == "auth.example.com"


def test_stream_settings_reality() -> None:
    cfg = _make_cfg(
        network="tcp",
        security="reality",
        pbk="pubkey123",
        fp="firefox",
        sni="real.example.com",
        sid="abc",
    )
    result = _stream_settings(cfg)
    assert result is not None
    assert result["security"] == "reality"
    assert result["realitySettings"]["publicKey"] == "pubkey123"
    assert result["realitySettings"]["fingerprint"] == "firefox"
    assert result["realitySettings"]["serverName"] == "real.example.com"
    assert result["realitySettings"]["shortId"] == "abc"


def test_stream_settings_reality_no_pbk() -> None:
    cfg = _make_cfg(network="tcp", security="reality", pbk=None)
    assert _stream_settings(cfg) is None


def test_stream_settings_tls() -> None:
    cfg = _make_cfg(
        network="tcp",
        security="tls",
        sni="tls.example.com",
        fp="chrome",
        alpn="h2,http/1.1",
    )
    result = _stream_settings(cfg)
    assert result is not None
    assert result["security"] == "tls"
    assert result["tlsSettings"]["serverName"] == "tls.example.com"
    assert result["tlsSettings"]["fingerprint"] == "chrome"
    assert result["tlsSettings"]["alpn"] == ["h2", "http/1.1"]


def test_stream_settings_tls_pin_and_insecure_fail_closed() -> None:
    pin = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    secured = _make_cfg(
        security="tls",
        certificate_pin=pin,
    )
    result = _stream_settings(secured)
    assert result is not None
    assert result["tlsSettings"]["pinnedPeerCertSha256"] == pin

    insecure = _make_cfg(security="tls", tls_insecure=True)
    assert _stream_settings(insecure) is None
    insecure.certificate_pin = pin
    assert _stream_settings(insecure) is not None

    invalid = _make_cfg(security="tls", certificate_pin="abcd")
    assert _stream_settings(invalid) is None


def test_stream_settings_tls_no_sni() -> None:
    cfg = _make_cfg(network="tcp", security="tls", sni=None, fp=None, alpn=None)
    result = _stream_settings(cfg)
    assert result is not None
    assert result["security"] == "tls"
    assert "serverName" not in result["tlsSettings"]


def test_stream_settings_unknown_security() -> None:
    cfg = _make_cfg(network="tcp", security="xtls")
    assert _stream_settings(cfg) is None


def test_stream_settings_h2_removed_transport() -> None:
    """H2 was removed from Xray-core (v24.12.18): such configs must be
    treated as unsupported instead of dying on an Xray startup error."""
    assert _stream_settings(_make_cfg(network="h2", security="none")) is None
    # v2rayN exports HTTP/2 as ``type=http`` — same removed transport.
    assert _stream_settings(_make_cfg(network="http", security="none")) is None


def test_stream_settings_reality_requires_tcp_grpc_xhttp() -> None:
    """REALITY over ws/httpupgrade never loads in Xray — skip, don't probe."""
    ws = _make_cfg(network="ws", security="reality", pbk="pbk", sni="r.example.com")
    assert _stream_settings(ws) is None
    upgrade = _make_cfg(
        network="httpupgrade", security="reality", pbk="pbk", sni="r.example.com"
    )
    assert _stream_settings(upgrade) is None


def test_stream_settings_httpupgrade() -> None:
    cfg = _make_cfg(
        network="httpupgrade", security="tls", path="/up", host="up.example.com"
    )
    result = _stream_settings(cfg)
    assert result is not None
    assert result["network"] == "httpupgrade"
    assert result["httpupgradeSettings"] == {"path": "/up", "host": "up.example.com"}
    assert result["security"] == "tls"


def test_stream_settings_xhttp_and_splithttp_alias() -> None:
    cfg = _make_cfg(
        network="xhttp",
        security="reality",
        path="/x",
        host="x.example.com",
        pbk="pbk",
    )
    result = _stream_settings(cfg)
    assert result is not None
    assert result["network"] == "xhttp"
    assert result["xhttpSettings"] == {"path": "/x", "host": "x.example.com"}
    assert result["security"] == "reality"

    legacy = _stream_settings(
        _make_cfg(network="splithttp", security="none", path="/x")
    )
    assert legacy is not None
    assert legacy["network"] == "xhttp"
    assert legacy["xhttpSettings"] == {"path": "/x"}


def test_stream_settings_rejects_control_chars_in_host_or_path() -> None:
    """Untrusted host/path with control characters (CRLF header injection
    etc.) must fail the probe instead of reaching Xray settings verbatim."""
    crlf_host = _make_cfg(
        network="ws",
        security="none",
        path="/ws",
        host="a.example\r\nX-Injected: 1",
    )
    assert _stream_settings(crlf_host) is None
    nul_path = _make_cfg(
        network="ws",
        security="none",
        path="/ws\x00evil",
        host="a.example",
    )
    assert _stream_settings(nul_path) is None
    tab_host = _make_cfg(
        network="httpupgrade",
        security="tls",
        path="/up",
        host="a.example\n",
    )
    assert _stream_settings(tab_host) is None


def test_clean_transport_field_accepts_normal_values() -> None:
    """The guard rejects only control characters — every ordinary spelling
    (query strings, commas, unicode remarks in path) keeps probing."""
    assert _clean_transport_field("/ws?x=1&y=2") is True
    assert _clean_transport_field("a.example,b.example") is True
    assert _clean_transport_field("/vérification-ütf8") is True
    assert _clean_transport_field(None) is True
    assert _clean_transport_field("") is True
    assert _clean_transport_field("/a\r\nb") is False
    assert _clean_transport_field("a\x7fb") is False
    assert _clean_transport_field("a\x1bb") is False


# ===================== _proxy_outbound ======================


def test_proxy_outbound_socks5() -> None:
    r = _proxy_outbound("socks5://user:pass@1.2.3.4:1080")
    assert r is not None and r["protocol"] == "socks"
    assert r["settings"]["servers"][0]["address"] == "1.2.3.4"


def test_proxy_outbound_no_auth() -> None:
    r = _proxy_outbound("socks5://1.2.3.4:1080")
    assert r is not None and "users" not in r["settings"]["servers"][0]


def test_proxy_outbound_http() -> None:
    r = _proxy_outbound("http://1.2.3.4:8080")
    assert r is not None and r["protocol"] == "http"


def test_proxy_outbound_default_port_socks() -> None:
    r = _proxy_outbound("socks5://1.2.3.4")
    assert r is not None and r["settings"]["servers"][0]["port"] == 1080


def test_proxy_outbound_default_port_http() -> None:
    r = _proxy_outbound("http://1.2.3.4")
    assert r is not None and r["settings"]["servers"][0]["port"] == 8080


def test_proxy_outbound_unsupported() -> None:
    assert _proxy_outbound("https://1.2.3.4") is None
    assert _proxy_outbound("socks5://") is None


# ===================== build_xray_config ======================


@pytest.fixture
def cfg_vless() -> Config:
    return _make_cfg(
        protocol="vless",
        address="1.2.3.4",
        port=443,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        network="tcp",
        security="none",
    )


def test_build_xray_config_vless(cfg_vless: Config) -> None:
    r = build_xray_config(cfg_vless, socks_port=10800)
    assert r is not None
    assert r["outbounds"][0]["protocol"] == "vless"
    assert r["inbounds"][0]["port"] == 10800


def test_build_xray_config_vless_with_flow(cfg_vless: Config) -> None:
    cfg_vless.flow = "xtls-rprx-vision"
    r = build_xray_config(cfg_vless, socks_port=10800)
    assert r is not None
    assert (
        r["outbounds"][0]["settings"]["vnext"][0]["users"][0]["flow"]
        == "xtls-rprx-vision"
    )


def test_build_xray_config_trojan() -> None:
    cfg = _make_cfg(
        protocol="trojan",
        address="5.6.7.8",
        port=443,
        uuid_or_password="mypass",
        network="tcp",
        security="tls",
    )
    r = build_xray_config(cfg, socks_port=10800)
    assert r is not None and r["outbounds"][0]["protocol"] == "trojan"
    assert r["outbounds"][0]["settings"]["servers"][0]["password"] == "mypass"


def test_build_xray_config_vmess() -> None:
    cfg = _make_cfg(
        protocol="vmess",
        address="9.10.11.12",
        port=443,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
    )
    r = build_xray_config(cfg, socks_port=10800)
    assert r is not None and r["outbounds"][0]["protocol"] == "vmess"
    assert r["outbounds"][0]["settings"]["vnext"][0]["users"][0]["security"] == "auto"


def test_build_xray_config_vmess_alter_id() -> None:
    """alterId passes through for older cores; Xray >= 1.8.5 ignores it."""
    cfg = _make_cfg(
        protocol="vmess",
        address="9.10.11.12",
        port=443,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        alter_id=64,
    )
    r = build_xray_config(cfg, socks_port=10800)
    assert r is not None
    assert r["outbounds"][0]["settings"]["vnext"][0]["users"][0]["alterId"] == 64

    default = build_xray_config(
        _make_cfg(
            protocol="vmess",
            address="9.10.11.12",
            port=443,
            uuid_or_password="11111111-1111-4111-8111-111111111111",
        ),
        socks_port=10800,
    )
    assert default is not None
    users = default["outbounds"][0]["settings"]["vnext"][0]["users"]
    assert users[0]["alterId"] == 0


def test_build_xray_config_ss() -> None:
    cfg = _make_cfg(
        protocol="ss",
        address="1.2.3.4",
        port=8443,
        uuid_or_password="mypass",
        ss_method="aes-256-gcm",
    )
    r = build_xray_config(cfg, socks_port=10800)
    assert r is not None
    # Xray's outbound registry only knows "shadowsocks", never "ss".
    assert r["outbounds"][0]["protocol"] == "shadowsocks"
    assert r["outbounds"][0]["settings"]["servers"][0]["method"] == "aes-256-gcm"


def test_build_xray_config_ss_no_method() -> None:
    cfg = _make_cfg(
        protocol="ss",
        address="1.2.3.4",
        port=8443,
        uuid_or_password="mypass",
        ss_method=None,
    )
    assert build_xray_config(cfg, socks_port=10800) is None


def test_build_xray_config_unsupported_protocol(cfg_vless: Config) -> None:
    cfg_vless.protocol = "unknown"
    assert build_xray_config(cfg_vless, socks_port=10800) is None


def test_build_xray_config_no_stream(cfg_vless: Config) -> None:
    cfg_vless.network = "quic"
    assert build_xray_config(cfg_vless, socks_port=10800) is None


@pytest.mark.parametrize("port", [0, 70000, True, "bad", 443.5])
def test_build_xray_config_rejects_invalid_port(port: object) -> None:
    cfg = _make_cfg(port=port)
    assert build_xray_config(cfg, socks_port=10800) is None


def test_build_xray_config_with_dial_proxy(cfg_vless: Config) -> None:
    r = build_xray_config(
        cfg_vless, socks_port=10800, dial_proxy_url="socks5://10.0.0.1:1080"
    )
    assert r is not None and len(r["outbounds"]) == 2
    vpn, proxy = r["outbounds"]
    assert "proxySettings" not in vpn
    assert vpn["streamSettings"]["sockopt"]["dialerProxy"] == proxy["tag"]


@pytest.mark.parametrize(
    ("network", "security"),
    [("ws", "tls"), ("tcp", "reality"), ("grpc", "tls"), ("xhttp", "reality")],
)
def test_dial_proxy_preserves_transport_and_pinned_address(
    network: str, security: str
) -> None:
    cfg = _make_cfg(
        address="vpn.example.com",
        network=network,
        security=security,
        sni="sni.example.com",
        pbk="public-key" if security == "reality" else None,
        path="/test",
    )
    direct = build_xray_config(cfg, 10800, pinned_address="93.184.216.34")
    chained = build_xray_config(
        cfg,
        10800,
        pinned_address="93.184.216.34",
        dial_proxy_url="socks5://proxy.example:1080",
    )
    assert direct is not None and chained is not None
    (plain,) = direct["outbounds"]
    vpn, proxy = chained["outbounds"]
    assert "proxySettings" not in vpn
    assert "sockopt" not in plain["streamSettings"]
    assert vpn["streamSettings"] == {
        **plain["streamSettings"],
        "sockopt": {"dialerProxy": proxy["tag"]},
    }
    assert vpn["settings"]["vnext"][0]["address"] == "93.184.216.34"
    assert vpn["streamSettings"][f"{security}Settings"]["serverName"] == cfg.sni


def test_build_xray_config_bad_proxy(cfg_vless: Config) -> None:
    assert (
        build_xray_config(cfg_vless, socks_port=10800, dial_proxy_url="https://bad")
        is None
    )


# ===================== is_xray_supported ======================


def test_is_xray_supported_true(cfg_vless: Config) -> None:
    assert is_xray_supported(cfg_vless) is True


def test_is_xray_supported_false() -> None:
    cfg = _make_cfg(protocol="unknown")
    assert is_xray_supported(cfg) is False


# ===================== find_xray_executable ======================


def test_child_env_is_minimal_and_excludes_secrets(monkeypatch) -> None:
    monkeypatch.setenv("PATH", "safe-path")
    monkeypatch.setenv("GITHUB_TOKEN", "github-secret")
    monkeypatch.setenv("LLM_API_KEY", "llm-secret")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "telegram-secret")
    monkeypatch.setenv("VALIDATOR_PROXY", "proxy-secret")
    monkeypatch.setenv("HTTPS_PROXY", "https://proxy-secret@example.com")
    env = xray_probe._child_env()
    assert env["PATH"] == "safe-path"
    assert set(env).issubset(set(xray_probe._CHILD_ENV_NAMES))
    assert not {
        "GITHUB_TOKEN",
        "LLM_API_KEY",
        "TELEGRAM_BOT_TOKEN",
        "VALIDATOR_PROXY",
        "HTTPS_PROXY",
    } & set(env)


def test_find_xray_explicit(tmp_path, monkeypatch) -> None:
    binary = tmp_path / "xray"
    binary.touch()
    monkeypatch.setenv("XRAY_EXECUTABLE", str(tmp_path / "other"))
    assert find_xray_executable(explicit_path=str(binary)) == str(binary)


def test_find_xray_from_env(tmp_path, monkeypatch) -> None:
    binary = tmp_path / "xray"
    binary.touch()
    monkeypatch.setenv("XRAY_EXECUTABLE", str(binary))
    assert find_xray_executable() == str(binary)


def test_find_xray_skips_configured_directory(tmp_path, monkeypatch) -> None:
    binary = tmp_path / "xray.exe"
    binary.touch()
    monkeypatch.setenv("XRAY_EXECUTABLE", str(binary))
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert find_xray_executable(str(tmp_path)) == str(binary)


def test_find_xray_from_path(monkeypatch) -> None:
    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.delenv("XRAY_EXECUTABLE", raising=False)
    monkeypatch.setattr(
        "shutil.which", lambda name: "/usr/bin/xray" if "xray" in str(name) else None
    )
    assert find_xray_executable() is not None


def test_find_xray_not_found(monkeypatch) -> None:
    monkeypatch.setattr(Path, "exists", lambda self: False)
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.delenv("XRAY_EXECUTABLE", raising=False)
    assert find_xray_executable() is None


def test_find_xray_abs_not_found(monkeypatch) -> None:
    # Both fallbacks have to be silenced, otherwise the result depends on the
    # developer's machine: a real xray on PATH (or XRAY_EXECUTABLE exported in
    # the shell) would be returned after the missing explicit path is rejected.
    monkeypatch.delenv("XRAY_EXECUTABLE", raising=False)
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.setattr(Path, "exists", lambda self: False)
    assert find_xray_executable(explicit_path="/nonexistent/xray") is None


def test_find_xray_abs_path_continue() -> None:
    """Absolute candidate that doesn't exist -> continue to next (line 58)."""
    with (
        patch("pathlib.Path.exists", return_value=False),
        patch(
            "src.validators.xray_probe.os.environ.get",
            return_value="C:\\nonexistent\\xray",
        ),
        patch("src.validators.xray_probe.shutil.which", return_value=None),
    ):
        assert find_xray_executable() is None


def test_find_xray_relative_path_resolved(monkeypatch) -> None:
    """A configured bare name is resolved through PATH, ahead of the defaults."""
    # Rooted means "not resolved against the CWD", which is spelled differently
    # per platform — hard-coding a Windows path made this test pass only there.
    rooted = "C:\\tools\\xray.exe" if os.name == "nt" else "/opt/bin/xray"
    monkeypatch.setenv("XRAY_EXECUTABLE", "xray-custom")
    monkeypatch.setattr(Path, "exists", lambda self: False)
    looked_up: list[str] = []

    def fake_which(name: str) -> str | None:
        looked_up.append(name)
        return rooted if name == "xray-custom" else None

    monkeypatch.setattr("shutil.which", fake_which)

    assert find_xray_executable() == rooted
    # The configured name wins over the built-in "xray"/"xray.exe" candidates.
    assert looked_up[0] == "xray-custom"


def test_find_xray_rejects_current_directory_hit(monkeypatch) -> None:
    """A stray ./xray.exe next to the CWD must never be executed."""
    monkeypatch.delenv("XRAY_EXECUTABLE", raising=False)
    monkeypatch.setattr(Path, "exists", lambda self: False)
    monkeypatch.setattr("shutil.which", lambda name: ".\\xray.exe")
    assert find_xray_executable() is None


def test_find_xray_rejects_relative_path_only_present_in_cwd(monkeypatch) -> None:
    """A relative candidate must not be resolved against the working directory."""
    monkeypatch.delenv("XRAY_EXECUTABLE", raising=False)
    # Path.exists() is True for everything, so a CWD-relative lookup would
    # "find" the binary; only the project-root anchor and PATH may be trusted.
    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.setattr("shutil.which", lambda name: None)
    assert find_xray_executable(explicit_path="xray.exe") is None


def test_find_xray_accepts_configured_path_relative_to_project_root(
    tmp_path,
    monkeypatch,
) -> None:
    """The shipped ``XRAY_EXECUTABLE=bin/xray/xray.exe`` layout must resolve.

    The lookup has to work from any working directory, so the result is the
    project-root-anchored absolute path rather than the relative input.
    """
    binary = tmp_path / "bin" / "xray" / "xray.exe"
    binary.parent.mkdir(parents=True)
    binary.write_text("", encoding="utf-8")
    monkeypatch.setattr(xray_probe, "project_root", lambda: tmp_path)
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.setenv("XRAY_EXECUTABLE", "bin/xray/xray.exe")
    monkeypatch.chdir(tmp_path.parent)

    assert find_xray_executable() == str(binary)


# ===================== _free_local_port ======================


def test_free_local_port(monkeypatch) -> None:
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    mock_sock = MagicMock()
    mock_sock.getsockname.return_value = ("127.0.0.1", 12345)
    monkeypatch.setattr(socket, "socket", lambda *a, **kw: mock_sock)
    assert _free_local_port() == 12345
    mock_sock.close.assert_called_once()


def test_free_local_port_skips_already_reserved(monkeypatch) -> None:
    """Two probes must never be handed the same port number."""
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    numbers = iter([5000, 5000, 5001])

    class _Sock:
        def bind(self, _addr: object) -> None:
            return None

        def getsockname(self) -> tuple[str, int]:
            return ("127.0.0.1", next(numbers))

        def close(self) -> None:
            return None

    monkeypatch.setattr(socket, "socket", lambda *a, **kw: _Sock())
    first = _free_local_port()
    second = _free_local_port()
    assert (first, second) == (5000, 5001)
    _release_local_port(first)
    assert first not in xray_probe._reserved_ports


def test_free_local_port_refuses_a_port_it_could_not_reserve(monkeypatch) -> None:
    """Exhausted attempts must fail, not hand out a running probe's port.

    Returning the colliding number left it unreserved, and the caller's
    ``finally: _release_local_port(...)`` then dropped the *other* probe's
    reservation — after which a third probe could legally take the same port
    and both Xray instances would fight over one SOCKS listener.
    """
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())

    class _Sock:
        def bind(self, _addr: object) -> None:
            return None

        def getsockname(self) -> tuple[str, int]:
            return ("127.0.0.1", 51000)

        def close(self) -> None:
            return None

    monkeypatch.setattr(socket, "socket", lambda *a, **kw: _Sock())
    reserved = _free_local_port()
    with pytest.raises(OSError, match="no unreserved loopback port"):
        _free_local_port(attempts=3)
    assert xray_probe._reserved_ports == {reserved}


def test_free_local_port_propagates_a_failing_bind(monkeypatch) -> None:
    """A failed bind must not turn into port 0, which Xray cannot listen on."""
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())

    class _Sock:
        def bind(self, _addr: object) -> None:
            raise OSError(10013, "permission denied")

        def getsockname(self) -> tuple[str, int]:  # pragma: no cover - unreachable
            return ("127.0.0.1", 0)

        def close(self) -> None:
            return None

    monkeypatch.setattr(socket, "socket", lambda *a, **kw: _Sock())
    with pytest.raises(OSError, match="permission denied"):
        _free_local_port()
    assert xray_probe._reserved_ports == set()


# ============ quarantined ports (unconfirmed probe termination) ============


def test_quarantine_keeps_the_number_out_of_circulation(monkeypatch) -> None:
    """A quarantined number stays reserved and is remembered for reclaiming."""
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    monkeypatch.setattr(xray_probe, "_quarantined_ports", {})

    xray_probe._quarantine_local_port(12345)
    xray_probe._quarantine_local_port(12345)

    assert xray_probe._reserved_ports == {12345}
    assert xray_probe._quarantined_ports == {12345: None}


def test_quarantine_does_not_survive_a_confirmed_release(monkeypatch) -> None:
    """The two states are mutually exclusive.

    A live reservation that kept a quarantine record would let the reaper
    retire the number under the probe that is about to bind it.
    """
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    monkeypatch.setattr(xray_probe, "_quarantined_ports", {})

    xray_probe._quarantine_local_port(12345)
    xray_probe._release_local_port(12345)

    assert xray_probe._reserved_ports == set()
    assert xray_probe._quarantined_ports == {}


def test_a_quarantined_port_that_is_still_live_is_never_handed_out(monkeypatch) -> None:
    """A live listener fails the exclusive bind, so the number stays out.

    A child that could not be confirmed dead may still be answering SOCKS on
    that number; a probe that bound it would read the old child's answers as
    its own.
    """
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    monkeypatch.setattr(xray_probe, "_quarantined_ports", {})
    xray_probe._quarantine_local_port(12345)
    monkeypatch.setattr(xray_probe, "_port_is_free", lambda port: False)

    class _Sock:
        def bind(self, _addr: object) -> None:
            return None

        def getsockname(self) -> tuple[str, int]:
            return ("127.0.0.1", 23456)

        def close(self) -> None:
            return None

    monkeypatch.setattr(socket, "socket", lambda *a, **kw: _Sock())
    assert xray_probe._free_local_port() == 23456
    assert 12345 in xray_probe._quarantined_ports
    assert xray_probe._reserved_ports == {23456, 12345}


def test_a_quarantined_port_is_reclaimed_once_it_is_free(monkeypatch) -> None:
    """A proven-free number comes back and is reused for the next probe."""
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    monkeypatch.setattr(xray_probe, "_quarantined_ports", {})
    xray_probe._quarantine_local_port(12345)
    xray_probe._quarantine_local_port(12346)
    monkeypatch.setattr(xray_probe, "_port_is_free", lambda port: port == 12345)

    assert xray_probe._free_local_port() == 12345
    # Oldest first: the re-provable number is taken, the live one stays put.
    assert xray_probe._quarantined_ports == {12346: None}
    assert xray_probe._reserved_ports == {12345, 12346}


def test_the_reaper_is_bounded_and_leaves_live_ports_quarantined(monkeypatch) -> None:
    """A reservation re-proves a bounded window, never the whole set.

    The window also ROTATES, so a number 199 entries deep is still re-proved
    within a bounded number of bounded sweeps. It used to sit behind a head the
    reaper kept re-proving, so nothing behind it was ever examined again.
    """
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    quarantined: dict[int, None] = dict.fromkeys(range(40000, 40200))
    monkeypatch.setattr(xray_probe, "_quarantined_ports", quarantined)
    xray_probe._reserved_ports.update(quarantined)
    # 40199 is free but sits 199 entries deep: a bounded reaper must not walk
    # the whole quarantine in one go to find it.
    free = {40199}
    seen: list[int] = []

    def _is_free(port: int) -> bool:
        seen.append(port)
        return port in free

    monkeypatch.setattr(xray_probe, "_port_is_free", _is_free)

    assert xray_probe._reclaim_quarantined_ports(budget=4) == []
    assert len(seen) == 4
    assert 40199 in quarantined
    assert xray_probe._reclaim_quarantined_ports(budget=0) == []
    assert len(seen) == 4

    reclaimed: list[int] = []
    for _ in range(30):
        seen.clear()
        reclaimed.extend(xray_probe._reclaim_quarantined_ports(budget=8))
        assert len(seen) <= 8
    assert reclaimed == [40199]
    assert 40199 not in quarantined
    assert 40199 not in xray_probe._reserved_ports
    assert len(quarantined) == 199


def test_a_live_quarantine_head_cannot_starve_the_numbers_behind_it(
    monkeypatch,
) -> None:
    """More permanently live numbers than the budget still let later ones go.

    The reaper re-proved the insertion-order head on every reservation, so the
    first ``_QUARANTINE_CHECK_BUDGET`` unkillable children consumed the entire
    window for the rest of the process: nothing behind them was ever examined,
    the quarantine only shrank at the global cap, and from there every
    reservation failed closed — a run in which every probe gets NO verdict.
    """
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    monkeypatch.setattr(xray_probe, "_quarantined_ports", {})
    budget = xray_probe._QUARANTINE_CHECK_BUDGET
    # Two more quarantines than the window is wide: a head-only reaper can
    # never reach either of them.
    numbers = list(range(45000, 45000 + budget + 2))
    live = numbers[:budget]
    released = set(numbers[budget:])
    monkeypatch.setattr(
        xray_probe,
        "_port_is_free",
        lambda port: port in released,
    )
    for port in numbers:
        xray_probe._quarantine_local_port(port)

    # The first sweep is all head: still live, still quarantined.
    assert xray_probe._reclaim_quarantined_ports() == []
    assert set(xray_probe._quarantined_ports) == set(numbers)
    # The second sweep reaches the tail because the head rotated to the back.
    assert xray_probe._reclaim_quarantined_ports() == numbers[budget:]
    assert set(xray_probe._quarantined_ports) == set(live)
    assert xray_probe._reserved_ports == set(live)
    # And a reservation now succeeds instead of failing closed at the cap.
    assert xray_probe._free_local_port() not in numbers
    assert set(xray_probe._quarantined_ports) == set(live)


def test_the_quarantine_cannot_grow_without_bound(monkeypatch) -> None:
    """A long --continuous process refuses a number instead of leaking one.

    Every ambiguous termination burns a number. Once the quarantine is full and
    nothing in it can be proved free, a probe gets NO verdict instead of a
    number whose owner is still unconfirmed — the alternative is that the
    reservation set grows until the ephemeral range is gone.
    """
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    monkeypatch.setattr(xray_probe, "_quarantined_ports", {})
    # Every unconfirmed child is still listening: nothing is ever reclaimable.
    monkeypatch.setattr(xray_probe, "_port_is_free", lambda port: False)
    counter = iter(range(41000, 41400))

    class _Sock:
        def bind(self, _addr: object) -> None:
            return None

        def getsockname(self) -> tuple[str, int]:
            return ("127.0.0.1", next(counter))

        def close(self) -> None:
            return None

    monkeypatch.setattr(socket, "socket", lambda *a, **kw: _Sock())
    cap = xray_probe._MAX_QUARANTINED_PORTS
    ambiguous_kills = 0
    for _ in range(cap + 5):
        try:
            xray_probe._quarantine_local_port(xray_probe._free_local_port())
        except OSError:
            break
        ambiguous_kills += 1

    assert ambiguous_kills == cap
    assert len(xray_probe._quarantined_ports) == cap
    assert xray_probe._reserved_ports == set(xray_probe._quarantined_ports)
    with pytest.raises(OSError, match="none of them provably free"):
        xray_probe._free_local_port()


def test_quarantine_is_bounded_by_reclaiming_instead_of_refusing(monkeypatch) -> None:
    """One proven-free number unblocks the reservation path again."""
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    monkeypatch.setattr(xray_probe, "_quarantined_ports", {})
    monkeypatch.setattr(xray_probe, "_port_is_free", lambda port: port == 40000)
    xray_probe._quarantine_local_port(40000)
    xray_probe._quarantine_local_port(40001)
    monkeypatch.setattr(xray_probe, "_MAX_QUARANTINED_PORTS", 2)

    assert xray_probe._free_local_port() == 40000
    assert xray_probe._quarantined_ports == {40001: None}


def test_a_quarantined_port_comes_back_after_the_listener_is_gone() -> None:
    """The reclamation proof against a real loopback listener.

    Nothing here touches the network: one socket bound to 127.0.0.1 stands in
    for the unconfirmed child, and the exclusive bind is the same one the
    allocator uses to hand out a number.
    """
    picker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        picker.bind(("127.0.0.1", 0))
        port = int(picker.getsockname()[1])
    finally:
        picker.close()
    xray_probe._reserved_ports.add(port)
    xray_probe._quarantined_ports[port] = None
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", port))
        listener.listen(1)
        assert xray_probe._port_is_free(port) is False
        assert xray_probe._free_local_port() != port
        assert port in xray_probe._quarantined_ports
    finally:
        listener.close()
    assert xray_probe._port_is_free(port) is True
    assert xray_probe._free_local_port() == port
    assert xray_probe._quarantined_ports == {}
    # The number the OS handed out while the listener was up is a live
    # reservation and stays put; the reclaimed one is reserved again.
    assert port in xray_probe._reserved_ports


@pytest.mark.asyncio
async def test_probe_check_fails_when_no_port_can_be_reserved(
    monkeypatch,
    caplog,
) -> None:
    caplog.set_level(logging.WARNING)

    def _no_port(**_kwargs: object) -> int:
        msg = "no unreserved loopback port after 20 attempt(s)"
        raise OSError(msg)

    monkeypatch.setattr(xray_probe, "_reserved_ports", {51000})
    monkeypatch.setattr(xray_probe, "_free_local_port", _no_port)
    cfg = _make_cfg(address="93.184.216.34", port=443)
    with pytest.raises(xray_probe._NoVerdictError):
        await xray_probe_check(cfg, xray_path="/usr/bin/xray")
    # The reservation of the probe that owns 51000 must survive.
    assert xray_probe._reserved_ports == {51000}
    assert "Cannot reserve a local SOCKS port" in caplog.text


# ===================== _wait_for_port ======================


@pytest.mark.asyncio
async def test_wait_for_port_success(monkeypatch) -> None:
    mock_writer = MagicMock()
    mock_writer.wait_closed = AsyncMock()

    async def _open(*args, **kwargs):
        return MagicMock(), mock_writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    assert await _wait_for_port(10800, 1.0) is True
    mock_writer.close.assert_called_once()
    mock_writer.wait_closed.assert_awaited_once()


@pytest.mark.asyncio
async def test_wait_for_port_timeout(monkeypatch) -> None:
    async def _open(*args, **kwargs):
        raise OSError("refused")

    monkeypatch.setattr(asyncio, "open_connection", _open)
    assert await _wait_for_port(10800, 0.01) is False


@pytest.mark.asyncio
async def test_wait_for_port_fails_when_process_died(monkeypatch) -> None:
    """A dead Xray must fail the wait instead of adopting a stranger's port."""
    connects = 0

    async def _open(*args, **kwargs):
        nonlocal connects
        connects += 1
        writer = MagicMock()
        writer.wait_closed = AsyncMock()
        return MagicMock(), writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    proc = MagicMock()
    proc.returncode = 23  # "address already in use"
    assert await _wait_for_port(10800, 1.0, proc=proc) is False
    assert connects == 0


# ===================== _http_status_code ======================


def test_http_status_code_ok() -> None:
    assert _http_status_code(b"HTTP/1.1 200 OK\r\n...") == 200
    assert _http_status_code(b"HTTP/1.1 404 Not Found") == 404


def test_http_status_code_no_prefix() -> None:
    assert _http_status_code(b"garbage") is None


def test_http_status_code_short() -> None:
    assert _http_status_code(b"HTTP/") is None
    assert _http_status_code(b"HTTP/1.1 ") is None


def test_http_status_code_bad_int() -> None:
    assert _http_status_code(b"HTTP/1.1 ABC") is None


# ===================== _extract_probe_ip ======================


def test_extract_ip_direct() -> None:
    assert _extract_probe_ip("1.2.3.4") == "1.2.3.4"


def test_extract_ip_kv() -> None:
    assert _extract_probe_ip("ip=5.6.7.8\nother=stuff") == "5.6.7.8"


def test_extract_ip_ip_addr() -> None:
    assert _extract_probe_ip("ip_addr=9.10.11.12") == "9.10.11.12"


def test_extract_ip_query() -> None:
    assert _extract_probe_ip("query=1.2.3.4") == "1.2.3.4"


def test_extract_ip_empty() -> None:
    assert _extract_probe_ip("") is None


def test_extract_ip_no_ip() -> None:
    assert _extract_probe_ip("hello world") is None


def test_extract_ip_cf_trace() -> None:
    body = "fl=123\nip=1.2.3.4\nts=456"
    assert _extract_probe_ip(body) == "1.2.3.4"


# ===================== _normalize_probe_urls ======================


def test_normalize_default() -> None:
    assert _normalize_probe_urls() == ["https://www.gstatic.com/generate_204"]


def test_normalize_with_url() -> None:
    urls = _normalize_probe_urls(probe_url="https://example.com/test")
    # When only probe_url is given, the result is just [probe_url]
    assert urls == ["https://example.com/test"]


def test_normalize_with_list() -> None:
    urls = _normalize_probe_urls(probe_urls=["https://a.com", "https://b.com"])
    assert urls == ["https://a.com", "https://b.com"]


def test_normalize_dedup() -> None:
    urls = _normalize_probe_urls(
        probe_url="https://a.com", probe_urls=["https://a.com"]
    )
    assert urls == ["https://a.com"]


def test_normalize_clean_empty() -> None:
    urls = _normalize_probe_urls(probe_url="https://a.com", probe_urls=["", "  "])
    assert urls == ["https://a.com"]


# ===================== _https_probe_response ======================


@pytest.mark.asyncio
async def test_https_probe_bad_scheme() -> None:
    with pytest.raises(ValueError, match="probe_url must be HTTPS"):
        await _https_probe_response(probe_url="http://example.com", timeout=1.0)


@pytest.mark.asyncio
async def test_https_probe_direct(monkeypatch) -> None:
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=[b"HTTP/1.1 200 OK\r\n\r\nbody", b""])
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    code, body = await _https_probe_response(
        probe_url="https://example.com/test?q=1", timeout=5.0
    )
    assert code == 200
    assert body == "body"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("probe_url", "expected_host"),
    [
        ("https://example.com:8443/generate_204", "example.com:8443"),
        ("https://[2606:4700:4700::1111]/", "[2606:4700:4700::1111]"),
        ("https://[2606:4700:4700::1111]:8443/", "[2606:4700:4700::1111]:8443"),
    ],
)
async def test_https_probe_host_header_includes_port_and_ipv6_brackets(
    monkeypatch, probe_url: str, expected_host: str
) -> None:
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"HTTP/1.1 204 No Content\r\n\r\n")
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    await _https_probe_response(probe_url=probe_url, timeout=1.0)
    request = writer.write.call_args.args[0].decode("ascii")
    assert f"Host: {expected_host}\r\n" in request


@pytest.mark.asyncio
async def test_https_probe_via_socks_port(monkeypatch) -> None:
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=[b"HTTP/1.1 204 No Content\r\n\r\n", b""])
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()
    mock_sock = MagicMock()

    async def _open_conn(sock=None, ssl=None, server_hostname=None):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open_conn)

    with patch("python_socks.async_.asyncio.Proxy") as MockProxy:
        inst = MagicMock()
        MockProxy.from_url.return_value = inst
        inst.connect = AsyncMock(return_value=mock_sock)
        code, body = await _https_probe_response(
            probe_url="https://example.com", timeout=5.0, socks_port=10800
        )
        assert code == 204
        assert body == ""


@pytest.mark.asyncio
async def test_https_probe_via_proxy_url(monkeypatch) -> None:
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=[b"HTTP/1.1 200 OK\r\n\r\nok", b""])
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()
    mock_sock = MagicMock()

    async def _open_conn(sock=None, ssl=None, server_hostname=None):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open_conn)
    with patch("python_socks.async_.asyncio.Proxy") as MockProxy:
        inst = MagicMock()
        MockProxy.from_url.return_value = inst
        inst.connect = AsyncMock(return_value=mock_sock)
        code, body = await _https_probe_response(
            probe_url="https://example.com",
            timeout=5.0,
            proxy_url="socks5://10.0.0.1:1080",
        )
        assert code == 200


@pytest.mark.asyncio
async def test_https_probe_exception(monkeypatch) -> None:
    async def _open(*args, **kwargs):
        raise ConnectionError("fail")

    monkeypatch.setattr(asyncio, "open_connection", _open)
    code, body = await _https_probe_response(
        probe_url="https://example.com", timeout=1.0
    )
    assert code is None and body == ""


@pytest.mark.asyncio
async def test_https_probe_cleanup(monkeypatch) -> None:
    """Writer.close is called even on exception."""
    writer = MagicMock()
    writer.close.side_effect = Exception("close_err")
    writer.wait_closed = AsyncMock()
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=ConnectionError("read_err"))

    async def _open(*args, **kwargs):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    code, _ = await _https_probe_response(probe_url="https://example.com", timeout=1.0)
    assert code is None
    writer.close.assert_called_once()


@pytest.mark.asyncio
async def test_https_probe_reads_body_arriving_in_second_chunk(monkeypatch) -> None:
    """Headers and body often arrive in separate TLS records."""
    reader = AsyncMock()
    reader.read = AsyncMock(
        side_effect=[
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
            b"ip=203.0.113.7\n",
            b"",
        ],
    )
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    code, body = await _https_probe_response(
        probe_url="https://api.ipify.org",
        timeout=5.0,
    )
    assert code == 200
    assert body == "ip=203.0.113.7\n"
    assert _extract_probe_ip(body) == "203.0.113.7"


@pytest.mark.asyncio
async def test_https_probe_stops_reading_at_size_cap(monkeypatch) -> None:
    """A server that never closes the stream cannot stall the probe."""
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"x" * 4096)
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    code, body = await _https_probe_response(
        probe_url="https://example.com",
        timeout=5.0,
    )
    assert code is None  # no HTTP/ prefix in the garbage stream
    assert len(body) <= xray_probe._MAX_PROBE_RESPONSE_BYTES


@pytest.mark.asyncio
async def test_https_probe_verifies_certificate_by_default(monkeypatch) -> None:
    """Probe traffic goes through the untrusted server — verify the endpoint."""
    captured: dict[str, object] = {}
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=[b"HTTP/1.1 204 No Content\r\n\r\n", b""])
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        captured["context"] = ssl
        captured["server_hostname"] = server_hostname
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    code, _body = await _https_probe_response(
        probe_url="https://www.gstatic.com/generate_204",
        timeout=5.0,
    )
    assert code == 204
    context = captured["context"]
    assert isinstance(context, ssl.SSLContext)
    assert context.check_hostname is True
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert captured["server_hostname"] == "www.gstatic.com"


@pytest.mark.asyncio
async def test_https_probe_verification_can_be_disabled(monkeypatch) -> None:
    captured: dict[str, object] = {}
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=[b"HTTP/1.1 204 No Content\r\n\r\n", b""])
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        captured["context"] = ssl
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    await _https_probe_response(
        probe_url="https://www.gstatic.com/generate_204",
        timeout=5.0,
        verify_tls=False,
    )
    context = captured["context"]
    assert isinstance(context, ssl.SSLContext)
    assert context.check_hostname is False
    assert context.verify_mode == ssl.CERT_NONE


# ===================== _https_probe_via_socks ======================


@pytest.mark.asyncio
async def test_https_probe_via_socks(monkeypatch) -> None:
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=[b"HTTP/1.1 200 OK\r\n\r\n", b""])
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()
    mock_sock = MagicMock()

    async def _open_conn(sock=None, ssl=None, server_hostname=None):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open_conn)
    with patch("python_socks.async_.asyncio.Proxy") as MockProxy:
        inst = MagicMock()
        MockProxy.from_url.return_value = inst
        inst.connect = AsyncMock(return_value=mock_sock)
        assert (
            await _https_probe_via_socks(
                10800, probe_url="https://example.com", timeout=5.0
            )
            == 200
        )


# ===================== discover_public_ip ======================


@pytest.mark.asyncio
async def test_discover_ip_found() -> None:
    with patch(
        "src.validators.xray_probe._https_probe_response", new_callable=AsyncMock
    ) as m:
        m.return_value = (200, "1.2.3.4")
        r = await discover_public_ip(probe_urls=["https://api.ipify.org"], timeout=5.0)
        assert r == "1.2.3.4"


@pytest.mark.asyncio
async def test_discover_ip_none() -> None:
    with patch(
        "src.validators.xray_probe._https_probe_response", new_callable=AsyncMock
    ) as m:
        m.return_value = (200, "no-ip")
        r = await discover_public_ip(probe_urls=["https://api.ipify.org"], timeout=5.0)
        assert r is None


@pytest.mark.asyncio
async def test_discover_ip_skip_non_accepted() -> None:
    calls = 0

    async def _probe(**kw: object) -> tuple[int, str]:
        nonlocal calls
        calls += 1
        return (500, "") if calls == 1 else (200, "5.6.7.8")

    with patch("src.validators.xray_probe._https_probe_response", side_effect=_probe):
        r = await discover_public_ip(
            probe_urls=["https://a.com", "https://b.com"], timeout=5.0
        )
        assert r == "5.6.7.8"


@pytest.mark.parametrize(
    ("proxy_url", "body", "expected"),
    [
        (None, "10.0.0.1", None),
        ("socks5://proxy.example:1080", "10.0.0.1", None),
        (None, "127.0.0.1", None),
        ("socks5://proxy.example:1080", "127.0.0.1", None),
        (None, "169.254.169.254", None),
        ("socks5://proxy.example:1080", "169.254.169.254", None),
        (None, "100.64.0.1", None),
        ("socks5://proxy.example:1080", "100.64.0.1", None),
        (None, "not-an-ip", None),
        ("socks5://proxy.example:1080", "not-an-ip", None),
        (None, "8.8.8.8", "8.8.8.8"),
        ("socks5://proxy.example:1080", "8.8.8.8", "8.8.8.8"),
    ],
)
@pytest.mark.asyncio
async def test_discover_ip_requires_public_parseable_answer(
    proxy_url: str | None,
    body: str,
    expected: str | None,
) -> None:
    with patch(
        "src.validators.xray_probe._https_probe_response",
        new_callable=AsyncMock,
    ) as probe:
        probe.return_value = (200, body)
        result = await discover_public_ip(
            probe_urls=["https://api.ipify.org"],
            proxy_url=proxy_url,
            timeout=5.0,
        )

    assert result == expected


@pytest.mark.asyncio
async def test_discover_ip_skips_local_answer_for_next_identity_url() -> None:
    calls: list[str] = []

    async def _probe(*, probe_url: str, **_kwargs: object) -> tuple[int, str]:
        calls.append(probe_url)
        return (200, "127.0.0.1") if len(calls) == 1 else (200, "1.1.1.1")

    with patch("src.validators.xray_probe._https_probe_response", side_effect=_probe):
        result = await discover_public_ip(
            probe_urls=["https://first.example", "https://second.example"],
            timeout=5.0,
        )

    assert result == "1.1.1.1"
    assert calls == ["https://first.example", "https://second.example"]


# ===================== _rotated_proxy_urls_for_config =====================


def test_rotated_proxy_urls_single() -> None:
    cfg = _make_cfg()
    assert _rotated_proxy_urls_for_config(cfg, ["socks5://a:1080"]) == [
        "socks5://a:1080"
    ]


def test_rotated_proxy_urls_empty() -> None:
    cfg = _make_cfg()
    assert _rotated_proxy_urls_for_config(cfg, []) == []


def test_rotated_proxy_urls_multiple() -> None:
    cfg = _make_cfg()
    urls = ["socks5://a:1080", "socks5://b:1080", "socks5://c:1080"]
    result = _rotated_proxy_urls_for_config(cfg, urls)
    assert len(result) == 3
    assert set(result) == set(urls)


# ===================== xray_probe_check ======================


@pytest.mark.asyncio
async def test_probe_check_success(cfg_vless: Config) -> None:
    """xray_probe_check returns True when everything succeeds."""
    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch("src.validators.xray_probe._free_local_port", return_value=12345),
            patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub,
            patch(
                "src.validators.xray_probe._wait_for_port", new_callable=AsyncMock
            ) as mock_wait,
            patch(
                "src.validators.xray_probe._https_probe_response",
                new_callable=AsyncMock,
            ) as mock_probe,
        ):
            proc = MagicMock()
            proc.returncode = None
            proc.terminate = MagicMock()
            proc.kill = MagicMock()
            proc.wait = AsyncMock(return_value=0)
            mock_sub.return_value = proc
            mock_wait.return_value = True
            mock_probe.return_value = (204, "")

            # Use the real tempfile context manager by passing tmpdir as the dir
            with patch("tempfile.TemporaryDirectory") as mock_tmp:
                mock_tmp.return_value.__enter__.return_value = tmpdir
                r = await xray_probe_check(
                    cfg_vless,
                    xray_path="/usr/bin/xray",
                    timeout=5.0,
                    startup_timeout=2.0,
                )
                assert r is not None
                spawn_kwargs = mock_sub.await_args.kwargs
                assert spawn_kwargs["env"] == xray_probe._child_env()
                assert Path(spawn_kwargs["cwd"]) == Path(tmpdir)


@pytest.mark.asyncio
async def test_probe_check_survives_a_failing_temp_dir_cleanup(
    cfg_vless: Config,
    monkeypatch,
) -> None:
    """A cleanup race must not turn a working config into a dead one.

    On Windows the killed Xray still holds the directory for a moment, so
    ``TemporaryDirectory.__exit__`` raised ERROR_DIR_NOT_EMPTY out of
    ``xray_probe_check`` — before ``cfg.is_alive`` was set, and after
    ``xray_was_checked`` was, so a config that had just passed its probe was
    recorded as a failure in the health history.
    """
    real_temporary_directory = tempfile.TemporaryDirectory

    class _RacingTempDir:
        def __init__(self, **kwargs: object) -> None:
            self._ignore = bool(kwargs.pop("ignore_cleanup_errors", False))
            self._inner = real_temporary_directory(**kwargs)  # type: ignore[arg-type]

        def __enter__(self) -> str:
            return self._inner.__enter__()

        def __exit__(self, *exc_info: object) -> bool:
            self._inner.cleanup()
            if not self._ignore:
                raise OSError(145, "The directory is not empty")
            return False

    monkeypatch.setattr(tempfile, "TemporaryDirectory", _RacingTempDir)
    with (
        patch("src.validators.xray_probe._free_local_port", return_value=12345),
        patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub,
        patch(
            "src.validators.xray_probe._wait_for_port", new_callable=AsyncMock
        ) as mock_wait,
        patch(
            "src.validators.xray_probe._https_probe_response",
            new_callable=AsyncMock,
        ) as mock_probe,
    ):
        mock_sub.return_value = _fake_xray_proc()
        mock_wait.return_value = True
        mock_probe.return_value = (204, "")
        assert (
            await xray_probe_check(
                cfg_vless,
                xray_path="/usr/bin/xray",
                timeout=5.0,
                startup_timeout=2.0,
            )
            is not None
        )
    assert xray_probe._reserved_ports == set()


@pytest.mark.asyncio
async def test_probe_check_config_none(cfg_vless: Config) -> None:
    with patch("src.validators.xray_probe.build_xray_config", return_value=None):
        with pytest.raises(xray_probe._NoVerdictError):
            await xray_probe_check(cfg_vless, xray_path="/usr/bin/xray", timeout=5.0)


@pytest.mark.asyncio
async def test_probe_check_startup_timeout(cfg_vless: Config) -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch("src.validators.xray_probe._free_local_port", return_value=12345),
            patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub,
            patch(
                "src.validators.xray_probe._wait_for_port", new_callable=AsyncMock
            ) as mock_wait,
        ):
            proc = MagicMock()
            proc.returncode = None
            proc.terminate = MagicMock()
            proc.wait = AsyncMock(return_value=0)
            mock_sub.return_value = proc
            mock_wait.return_value = False

            with patch("tempfile.TemporaryDirectory") as mock_tmp:
                mock_tmp.return_value.__enter__.return_value = tmpdir
                with pytest.raises(xray_probe._NoVerdictError):
                    await xray_probe_check(
                        cfg_vless,
                        xray_path="/usr/bin/xray",
                        startup_timeout=1.0,
                        timeout=5.0,
                    )


@pytest.mark.asyncio
async def test_xray_startup_failure_is_not_retried_per_address(
    monkeypatch,
    cfg_vless: Config,
) -> None:
    monkeypatch.setattr(
        xray_probe,
        "resolve_pinned_addresses",
        AsyncMock(return_value=["192.0.2.1", "192.0.2.2"]),
    )
    monkeypatch.setattr(xray_probe, "_free_local_port", lambda: 12345)
    monkeypatch.setattr(xray_probe, "_wait_for_port", AsyncMock(return_value=False))
    spawn = AsyncMock(return_value=_fake_xray_proc())
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    cfg_vless.address = "dual.example"
    with pytest.raises(xray_probe._NoVerdictError):
        await xray_probe_check(cfg_vless, xray_path="/x", startup_timeout=0.01)
    assert spawn.await_count == 1


@pytest.mark.asyncio
async def test_probe_check_too_many_failures(cfg_vless: Config) -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch("src.validators.xray_probe._free_local_port", return_value=12345),
            patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub,
            patch(
                "src.validators.xray_probe._wait_for_port", new_callable=AsyncMock
            ) as mock_wait,
            patch(
                "src.validators.xray_probe._https_probe_response",
                new_callable=AsyncMock,
            ) as mock_probe,
        ):
            proc = MagicMock()
            proc.returncode = None
            proc.terminate = MagicMock()
            proc.wait = AsyncMock(return_value=0)
            mock_sub.return_value = proc
            mock_wait.return_value = True
            mock_probe.return_value = (500, "")  # not accepted

            with patch("tempfile.TemporaryDirectory") as mock_tmp:
                mock_tmp.return_value.__enter__.return_value = tmpdir
                r = await xray_probe_check(
                    cfg_vless,
                    xray_path="/usr/bin/xray",
                    timeout=5.0,
                    startup_timeout=2.0,
                )
                assert r is None


@pytest.mark.asyncio
async def test_probe_check_reject_ip(cfg_vless: Config) -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch("src.validators.xray_probe._free_local_port", return_value=12345),
            patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub,
            patch(
                "src.validators.xray_probe._wait_for_port", new_callable=AsyncMock
            ) as mock_wait,
            patch(
                "src.validators.xray_probe._https_probe_response",
                new_callable=AsyncMock,
            ) as mock_probe,
        ):
            proc = MagicMock()
            proc.returncode = None
            proc.terminate = MagicMock()
            proc.wait = AsyncMock(return_value=0)
            mock_sub.return_value = proc
            mock_wait.return_value = True
            mock_probe.return_value = (204, "ip=1.2.3.4")

            with patch("tempfile.TemporaryDirectory") as mock_tmp:
                mock_tmp.return_value.__enter__.return_value = tmpdir
                r = await xray_probe_check(
                    cfg_vless,
                    xray_path="/usr/bin/xray",
                    timeout=5.0,
                    startup_timeout=2.0,
                    require_distinct_outbound_ip=True,
                    reject_outbound_ips={"1.2.3.4"},
                )
                assert r is None


@pytest.mark.asyncio
async def test_probe_check_final_return(cfg_vless: Config) -> None:
    """When loop ends naturally, the final return at line 536 is used."""
    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch("src.validators.xray_probe._free_local_port", return_value=12345),
            patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub,
            patch(
                "src.validators.xray_probe._wait_for_port", new_callable=AsyncMock
            ) as mock_wait,
            patch(
                "src.validators.xray_probe._https_probe_response",
                new_callable=AsyncMock,
            ) as mock_probe,
        ):
            proc = MagicMock()
            proc.returncode = None
            proc.terminate = MagicMock()
            proc.wait = AsyncMock(return_value=0)
            mock_sub.return_value = proc
            mock_wait.return_value = True
            # Multiple URLs: first succeeds but identity check fails; second succeeds with good IP
            mock_probe.side_effect = [(200, "no-ip"), (200, "ip=5.6.7.8")]

            with patch("tempfile.TemporaryDirectory") as mock_tmp:
                mock_tmp.return_value.__enter__.return_value = tmpdir
                r = await xray_probe_check(
                    cfg_vless,
                    xray_path="/usr/bin/xray",
                    timeout=5.0,
                    startup_timeout=2.0,
                    require_distinct_outbound_ip=True,
                    probe_urls=["https://a.com", "https://b.com"],
                )
                assert r is not None


@pytest.mark.asyncio
async def test_probe_check_timeout_then_kill(cfg_vless: Config) -> None:
    """TimeoutError on proc.wait() triggers proc.kill()."""
    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch("src.validators.xray_probe._free_local_port", return_value=12345),
            patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub,
            patch(
                "src.validators.xray_probe._wait_for_port", new_callable=AsyncMock
            ) as mock_wait,
            patch(
                "src.validators.xray_probe._https_probe_response",
                new_callable=AsyncMock,
            ) as mock_probe,
        ):
            proc = MagicMock()
            proc.returncode = None
            proc.terminate = MagicMock()
            proc.kill = MagicMock()
            proc.wait = AsyncMock(side_effect=[TimeoutError, 0])
            mock_sub.return_value = proc
            mock_wait.return_value = True
            mock_probe.return_value = (204, "")

            with patch("tempfile.TemporaryDirectory") as mock_tmp:
                mock_tmp.return_value.__enter__.return_value = tmpdir
                r = await xray_probe_check(
                    cfg_vless,
                    xray_path="/usr/bin/xray",
                    timeout=5.0,
                    startup_timeout=2.0,
                )
                assert r is not None
            proc.kill.assert_called_once()


# ===================== validate_configs_xray ======================


@pytest.mark.asyncio
async def test_validate_empty() -> None:
    assert await validate_configs_xray([], xray_path="/usr/bin/xray") == []


@pytest.mark.asyncio
async def test_validate_time_budget_skips_without_verdict(
    monkeypatch: pytest.MonkeyPatch,
    isolated_probe_tempdir: Path,
) -> None:
    """Candidates arriving after the deadline get no verdict at all.

    The budget is a runaway-stage safety net: a skipped config must look
    exactly like "never probed" (xray_was_checked False), so the health
    history records nothing and the next run retries it first.
    """
    cfg1 = _make_cfg(address="1.2.3.4", port=443)
    cfg2 = _make_cfg(address="5.6.7.8", port=443)
    # First call computes the deadline; later calls are already past it. Only
    # time.monotonic is faked: the stage-start sweep reads time.time() to age
    # the directories it finds, and a whole-module MagicMock had it compare a
    # mock clock with real mtimes — a TypeError that only fired on a machine
    # holding a leftover probe dir, which is what made this flake a one-off.
    # The sweep still runs for real, against the pinned empty temp root.
    monkeypatch.setattr(
        xray_probe, "time", ScriptedClock(monotonic=[100.0, 200.0, 200.0, 200.0])
    )
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as probe:
        result = await validate_configs_xray(
            [cfg1, cfg2],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            time_budget_seconds=50.0,
        )
    assert result == []
    probe.assert_not_awaited()
    assert cfg1.xray_was_checked is False
    assert cfg1.is_alive is None
    assert cfg2.xray_was_checked is False
    assert cfg2.is_alive is None


@pytest.mark.asyncio
async def test_validate_time_budget_zero_is_off(isolated_probe_tempdir: Path) -> None:
    """time_budget_seconds=0 (default) never skips anything."""
    cfg1 = _make_cfg(address="1.2.3.4", port=443)
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as probe:
        probe.return_value = 0.5
        result = await validate_configs_xray(
            [cfg1],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            time_budget_seconds=0.0,
        )
    assert result == [cfg1]
    assert cfg1.is_alive is True


@pytest.mark.asyncio
async def test_validate_all_pass() -> None:
    cfg1 = _make_cfg(address="1.2.3.4", port=443)
    cfg2 = _make_cfg(address="5.6.7.8", port=443)
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = True
        result = await validate_configs_xray(
            [cfg1, cfg2], xray_path="/usr/bin/xray", timeout=5.0
        )
        assert len(result) == 2
        assert cfg1.is_alive is True
        assert cfg1.xray_was_checked is True


@pytest.mark.asyncio
async def test_validate_some_fail() -> None:
    cfg1 = _make_cfg(address="1.2.3.4", port=443)
    cfg2 = _make_cfg(address="5.6.7.8", port=443)
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.side_effect = [0.5, None]
        result = await validate_configs_xray(
            [cfg1, cfg2], xray_path="/usr/bin/xray", timeout=5.0
        )
        assert len(result) == 1 and result[0] is cfg1


@pytest.mark.asyncio
async def test_validate_attempts_retry() -> None:
    cfg = _make_cfg()
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.side_effect = [None, 0.5]
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            attempts_per_config=2,
            min_attempt_successes=1,
        )
        assert len(result) == 1
        assert cfg.xray_attempt_successes == 1


@pytest.mark.asyncio
async def test_validate_attempts_exhausted() -> None:
    cfg = _make_cfg()
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = None
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            attempts_per_config=2,
            min_attempt_successes=2,
        )
        assert len(result) == 0


@pytest.mark.asyncio
async def test_validate_attempts_share_one_per_config_ceiling(
    monkeypatch: pytest.MonkeyPatch,
    isolated_probe_tempdir: Path,
) -> None:
    cfg = _make_cfg()
    clock = ManualClock()
    budgets: list[float] = []
    work = iter((3.0, 1.5, 0.25, 0.25))

    async def fake_check(_cfg: Config, **kwargs: object) -> None:
        budget = kwargs["per_config_timeout"]
        assert isinstance(budget, float)
        budgets.append(budget)
        clock.advance(next(work))

    monkeypatch.setattr(xray_probe, "time", clock)
    with patch("src.validators.xray_probe.xray_probe_check", fake_check):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/x",
            attempts_per_config=5,
            min_attempt_successes=1,
            per_config_timeout=5.0,
        )

    assert result == []
    assert budgets == pytest.approx([5.0, 2.0, 0.5, 0.25])
    assert clock.now == pytest.approx(5.0)
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_extra_proxy_checks_use_remaining_per_config_budget(
    monkeypatch: pytest.MonkeyPatch,
    isolated_probe_tempdir: Path,
) -> None:
    cfg = _make_cfg()
    clock = ManualClock()
    calls: list[tuple[str | None, float | None]] = []

    async def fake_check(_cfg: Config, **kwargs: object) -> float | None:
        dial_proxy = kwargs["dial_proxy_url"]
        budget = kwargs["per_config_timeout"]
        assert isinstance(dial_proxy, (str, type(None)))
        assert isinstance(budget, float)
        calls.append((dial_proxy, budget))
        clock.advance(4.0 if len(calls) == 1 else budget)
        return 0.5 if len(calls) == 1 else None

    monkeypatch.setattr(xray_probe, "time", clock)
    with patch("src.validators.xray_probe.xray_probe_check", fake_check):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/x",
            probe_proxy_urls=["socks5://p1:1080", "socks5://p2:1080"],
            min_proxy_successes=2,
            per_config_timeout=5.0,
        )

    assert result == []
    assert [dial for dial, _budget in calls] == [None, "socks5://p1:1080"]
    assert [budget for _dial, budget in calls] == pytest.approx([5.0, 1.0])
    assert clock.now == pytest.approx(5.0)
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_validate_with_proxies() -> None:
    cfg = _make_cfg()
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        # 1 direct call + 2 proxy calls; all succeed
        # min_proxy_successes=1 => breaks after first proxy success
        m.return_value = True
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            probe_proxy_urls=["socks5://p1:1080", "socks5://p2:1080"],
            min_proxy_successes=1,
        )
        assert len(result) == 1
        assert cfg.xray_proxy_successes == 1  # breaks after 1st proxy success
        assert cfg.xray_proxy_checks == 2


@pytest.mark.asyncio
async def test_validate_proxies_fail() -> None:
    cfg = _make_cfg()
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.side_effect = [0.5, None, None]  # direct ok, both proxies fail
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            probe_proxy_urls=["socks5://p1:1080", "socks5://p2:1080"],
            min_proxy_successes=1,
        )
        assert len(result) == 0


@pytest.mark.asyncio
async def test_validate_proxies_min_zero() -> None:
    cfg = _make_cfg()
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = True
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            probe_proxy_urls=["socks5://p1:1080"],
            min_proxy_successes=0,
        )
        assert len(result) == 1


@pytest.mark.asyncio
async def test_validate_via_proxies_rotates_dial_per_attempt() -> None:
    """Via-proxy mode dials the pool per attempt and rotates on retry."""
    cfg = _make_cfg()
    seen_dials: list[str | None] = []

    async def fake_check(_cfg, **kwargs):
        seen_dials.append(kwargs.get("dial_proxy_url"))
        return 0.25

    with patch("src.validators.xray_probe.xray_probe_check", fake_check):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            probe_proxy_urls=["socks5://p1:1080", "socks5://p2:1080"],
            probe_via_proxies=True,
            attempts_per_config=3,
            min_attempt_successes=3,
        )
    assert len(result) == 1
    # Every attempt went through a pool proxy, never direct; adjacent
    # attempts used different proxies and the rotation wraps around.
    assert len(seen_dials) == 3
    assert set(seen_dials) == {"socks5://p1:1080", "socks5://p2:1080"}
    assert seen_dials[0] == seen_dials[2]
    assert seen_dials[0] != seen_dials[1]
    # The recorded latency is the probe's own number, not wall time.
    assert cfg.latency_ms == 250.0


@pytest.mark.asyncio
async def test_validate_via_proxies_skips_extra_proxy_checks() -> None:
    cfg = _make_cfg()
    calls: list[str | None] = []

    async def fake_check(_cfg, **kwargs):
        calls.append(kwargs.get("dial_proxy_url"))
        return 0.1

    with patch("src.validators.xray_probe.xray_probe_check", fake_check):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            probe_proxy_urls=["socks5://p1:1080"],
            probe_via_proxies=True,
            min_proxy_successes=1,
        )
    assert len(result) == 1
    # Exactly one probe: the direct-mode extra proxy verification must not
    # run on top of an attempt that already used the proxy.
    assert calls == ["socks5://p1:1080"]
    assert cfg.xray_proxy_successes == 0


@pytest.mark.asyncio
async def test_validate_via_proxies_with_known_direct_identity_passes() -> None:
    """Known direct and proxy identities make the distinct-IP check pass."""
    cfg = _make_cfg()

    async def fake_discover(*, proxy_url=None, **_kwargs):
        return "198.51.100.1" if proxy_url is None else "198.51.100.2"

    seen_rejects: list[set[str]] = []

    async def fake_check(_cfg, **kwargs):
        seen_rejects.append(set(kwargs["reject_outbound_ips"]))
        return 0.5

    with (
        patch("src.validators.xray_probe.discover_public_ip", fake_discover),
        patch("src.validators.xray_probe.xray_probe_check", fake_check),
    ):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            probe_proxy_urls=["socks5://p1:1080"],
            probe_via_proxies=True,
            require_distinct_outbound_ip=True,
        )
    assert len(result) == 1
    assert seen_rejects == [{"198.51.100.1", "198.51.100.2"}]


@pytest.mark.asyncio
async def test_validate_direct_mode_keeps_known_direct_identity_usable() -> None:
    cfg = _make_cfg()
    calls: list[str | None] = []

    async def fake_discover(*, proxy_url: str | None = None, **_kwargs: object):
        return "198.51.100.1" if proxy_url is None else None

    async def fake_check(_cfg: Config, **kwargs: object) -> float:
        calls.append(kwargs["dial_proxy_url"])
        return 0.5

    with (
        patch("src.validators.xray_probe.discover_public_ip", fake_discover),
        patch("src.validators.xray_probe.xray_probe_check", fake_check),
    ):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/x",
            probe_proxy_urls=["socks5://unknown:1080"],
            require_distinct_outbound_ip=True,
        )

    assert result == [cfg]
    assert calls == [None]
    assert cfg.xray_was_checked is True
    assert cfg.is_alive is True


@pytest.mark.asyncio
async def test_validate_via_proxies_skips_unknown_identity_without_verdict() -> None:
    cfg = _make_cfg()

    async def fake_discover(*, proxy_url: str | None = None, **_kwargs: object):
        return "198.51.100.1" if proxy_url is None else None

    probe = AsyncMock(return_value=0.5)
    with (
        patch("src.validators.xray_probe.discover_public_ip", fake_discover),
        patch("src.validators.xray_probe.xray_probe_check", probe),
    ):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/x",
            probe_proxy_urls=["socks5://unknown:1080"],
            probe_via_proxies=True,
            require_distinct_outbound_ip=True,
        )

    assert result == []
    probe.assert_not_awaited()
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_validate_via_proxies_treats_identity_exception_as_unknown() -> None:
    cfg = _make_cfg()

    async def fake_discover(*, proxy_url: str | None = None, **_kwargs: object):
        if proxy_url is not None:
            raise RuntimeError("identity endpoint failed")
        return "198.51.100.1"

    probe = AsyncMock(return_value=0.5)
    with (
        patch("src.validators.xray_probe.discover_public_ip", fake_discover),
        patch("src.validators.xray_probe.xray_probe_check", probe),
    ):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/x",
            probe_proxy_urls=["socks5://broken:1080"],
            probe_via_proxies=True,
            require_distinct_outbound_ip=True,
        )

    assert result == []
    probe.assert_not_awaited()
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_validate_via_proxies_uses_known_positive_identity() -> None:
    cfg = _make_cfg()
    seen_rejects: list[set[str]] = []

    async def fake_discover(*, proxy_url: str | None = None, **_kwargs: object):
        return "198.51.100.1" if proxy_url is None else "198.51.100.2"

    async def fake_check(_cfg: Config, **kwargs: object) -> float:
        seen_rejects.append(set(kwargs["reject_outbound_ips"]))
        return 0.5

    with (
        patch("src.validators.xray_probe.discover_public_ip", fake_discover),
        patch("src.validators.xray_probe.xray_probe_check", fake_check),
    ):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/x",
            probe_proxy_urls=["socks5://known:1080"],
            probe_via_proxies=True,
            require_distinct_outbound_ip=True,
        )

    assert result == [cfg]
    assert seen_rejects == [{"198.51.100.1", "198.51.100.2"}]
    assert cfg.xray_was_checked is True
    assert cfg.is_alive is True


@pytest.mark.asyncio
async def test_validate_via_proxies_falls_back_to_known_proxy() -> None:
    cfg = _make_cfg()
    calls: list[str | None] = []

    async def fake_discover(*, proxy_url: str | None = None, **_kwargs: object):
        if proxy_url is None:
            return "198.51.100.1"
        if proxy_url == "socks5://unknown:1080":
            return None
        return "198.51.100.2"

    async def fake_check(_cfg: Config, **kwargs: object) -> float:
        calls.append(kwargs["dial_proxy_url"])
        return 0.5

    with (
        patch("src.validators.xray_probe.discover_public_ip", fake_discover),
        patch("src.validators.xray_probe.xray_probe_check", fake_check),
    ):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/x",
            probe_proxy_urls=[
                "socks5://unknown:1080",
                "socks5://known:1080",
            ],
            probe_via_proxies=True,
            require_distinct_outbound_ip=True,
        )

    assert result == [cfg]
    assert calls == ["socks5://known:1080"]
    assert cfg.xray_was_checked is True
    assert cfg.is_alive is True


@pytest.mark.asyncio
async def test_validate_via_proxies_fails_closed_when_direct_ip_unknown() -> None:
    cfg = _make_cfg()

    async def no_direct_ip(**_kwargs):
        return None

    probe = AsyncMock(return_value=0.5)
    with (
        patch("src.validators.xray_probe.discover_public_ip", no_direct_ip),
        patch("src.validators.xray_probe.xray_probe_check", probe),
    ):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            probe_proxy_urls=["socks5://p1:1080"],
            probe_via_proxies=True,
            require_distinct_outbound_ip=True,
        )
    assert result == []
    probe.assert_not_awaited()
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_validate_via_proxies_relaxed_without_distinct_identity() -> None:
    cfg = _make_cfg()
    discover = AsyncMock(return_value=None)
    probe = AsyncMock(return_value=0.5)
    with (
        patch("src.validators.xray_probe.discover_public_ip", discover),
        patch("src.validators.xray_probe.xray_probe_check", probe),
    ):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            probe_proxy_urls=["socks5://p1:1080"],
            probe_via_proxies=True,
            require_distinct_outbound_ip=False,
        )
    assert result == [cfg]
    discover.assert_not_awaited()
    probe.assert_awaited_once()


@pytest.mark.asyncio
async def test_validate_via_proxies_warns_min_proxy_successes(caplog) -> None:
    cfg = _make_cfg()
    with caplog.at_level(logging.WARNING):
        with patch(
            "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
        ) as m:
            m.return_value = 0.5
            result = await validate_configs_xray(
                [cfg],
                xray_path="/usr/bin/xray",
                timeout=5.0,
                probe_proxy_urls=["socks5://p1:1080"],
                probe_via_proxies=True,
                min_proxy_successes=2,
            )
    assert len(result) == 1
    assert "min_proxy_successes" in caplog.text


@pytest.mark.asyncio
async def test_validate_max_alive() -> None:
    cfgs = [_make_cfg(address=f"93.184.216.{i}", port=443) for i in range(1, 6)]
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = True
        result = await validate_configs_xray(
            cfgs, xray_path="/usr/bin/xray", timeout=5.0, max_alive=2
        )
        assert len(result) == 2


@pytest.mark.asyncio
async def test_validate_distinct_ip() -> None:
    cfg = _make_cfg()
    with (
        patch(
            "src.validators.xray_probe.discover_public_ip", new_callable=AsyncMock
        ) as md,
        patch(
            "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
        ) as mc,
    ):
        md.return_value = "1.1.1.1"
        mc.return_value = True
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            require_distinct_outbound_ip=True,
        )
        assert len(result) == 1


@pytest.mark.asyncio
async def test_validate_distinct_ip_with_proxies() -> None:
    cfg = _make_cfg()
    with (
        patch(
            "src.validators.xray_probe.discover_public_ip", new_callable=AsyncMock
        ) as md,
        patch(
            "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
        ) as mc,
    ):
        md.side_effect = ["1.1.1.1", "2.2.2.2"]
        mc.return_value = True
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            require_distinct_outbound_ip=True,
            probe_proxy_urls=["socks5://p1:1080"],
        )
        assert len(result) == 1


@pytest.mark.asyncio
async def test_validate_distinct_ip_no_direct() -> None:
    cfg = _make_cfg()
    with (
        patch(
            "src.validators.xray_probe.discover_public_ip", new_callable=AsyncMock
        ) as md,
        patch(
            "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
        ) as mc,
    ):
        md.return_value = None
        mc.return_value = True
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            require_distinct_outbound_ip=True,
        )
        # Fail-closed: require_distinct_outbound_ip=True + None direct IP = empty.
        assert len(result) == 0


@pytest.mark.asyncio
async def test_validate_done_event_stops_early() -> None:
    cfgs = [_make_cfg(address=f"93.184.216.{i}", port=443) for i in range(1, 4)]
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = True
        result = await validate_configs_xray(
            cfgs, xray_path="/usr/bin/xray", timeout=5.0, max_alive=1
        )
        assert len(result) == 1
        checked = sum(1 for c in cfgs if c.xray_was_checked)
        assert checked <= 2  # at most 2 started before max_alive stopped


@pytest.mark.asyncio
async def test_validate_max_alive_cancels_in_flight_probes() -> None:
    """Reaching max_alive must stop the stage, not wait for the slowest probe.

    Without cancelling the pending tasks the stage waited out one hung probe
    (up to attempts * (startup + probes) seconds per list) and the probes still
    in flight appended their results, so ``xray_alive`` could exceed
    ``xray_max_alive`` in run-summary.json.
    """
    cfgs = [_make_cfg(address=f"93.184.216.{i}", port=443) for i in range(1, 21)]
    slow_used = False

    async def _probe(_cfg: Config, **_kwargs: object) -> bool:
        nonlocal slow_used
        if not slow_used:
            slow_used = True
            await asyncio.sleep(30.0)
        else:
            await asyncio.sleep(0)
        return True

    with patch("src.validators.xray_probe.xray_probe_check", new=_probe):
        started = asyncio.get_running_loop().time()
        result = await validate_configs_xray(
            cfgs,
            xray_path="/usr/bin/xray",
            timeout=5.0,
            concurrency=5,
            max_alive=3,
        )
    assert len(result) == 3
    assert asyncio.get_running_loop().time() - started < 10.0
    # A probe the early stop cancelled reached no verdict, so it must not be
    # reported to the health history as an attempted-and-failed check: every
    # probe here succeeds, so "checked but not alive" can only be a phantom.
    phantom_failures = [c for c in cfgs if c.xray_was_checked and not c.is_alive]
    assert phantom_failures == []


@pytest.mark.asyncio
async def test_validate_stops_between_attempts_without_recording_a_failure() -> None:
    """A config the early stop interrupts must not be recorded as checked.

    Its attempt loop is abandoned halfway, so it has no verdict — reporting it
    as an attempted probe would feed the health history a failure it never
    earned and push the config towards a ban.
    """
    slow, fast = (_make_cfg(address=f"93.184.216.{i}", port=443) for i in (1, 2))

    async def _probe(cfg: Config, **_kwargs: object) -> bool:
        # The slow config needs two loop turns per attempt, the fast one needs
        # one, so the fast config reaches max_alive while the slow config sits
        # between two attempts.
        await asyncio.sleep(0)
        if cfg is slow:
            await asyncio.sleep(0)
        return True

    with patch("src.validators.xray_probe.xray_probe_check", new=_probe):
        result = await validate_configs_xray(
            [slow, fast],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            concurrency=2,
            attempts_per_config=4,
            min_attempt_successes=4,
            max_alive=1,
        )

    assert result == [fast]
    assert fast.xray_was_checked is True
    assert slow.xray_was_checked is False
    assert slow.is_alive is None


@pytest.mark.asyncio
async def test_validate_max_alive_never_reached_cleans_up_its_watcher() -> None:
    """All probes may finish before max_alive; the watcher must not leak."""
    cfgs = [_make_cfg(address=f"93.184.216.{i}", port=443) for i in range(1, 3)]
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = True
        result = await validate_configs_xray(
            cfgs,
            xray_path="/usr/bin/xray",
            timeout=5.0,
            max_alive=10,
        )
    assert len(result) == 2
    assert all(task.done() for task in asyncio.all_tasks() - {asyncio.current_task()})


@pytest.mark.asyncio
async def test_validate_done_event_inside_semaphore() -> None:
    """When done_event fires while waiting on semaphore with concurrency=1 (line 618)."""
    cfgs = [_make_cfg(address=f"93.184.216.{i}", port=443) for i in range(1, 3)]
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:

        async def _side_effect(*args: object, **kwargs: object) -> bool:
            await asyncio.sleep(0.05)
            return True

        m.side_effect = _side_effect
        result = await validate_configs_xray(
            cfgs,
            xray_path="/usr/bin/xray",
            timeout=5.0,
            concurrency=1,
            max_alive=1,
        )
        assert len(result) == 1


@pytest.mark.asyncio
async def test_validate_attempt_continue_insufficient_successes() -> None:
    """Continue when ok but attempt_successes < required_attempts (line 644)."""
    cfg = _make_cfg()
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = True
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            attempts_per_config=3,
            min_attempt_successes=2,
        )
        assert len(result) == 1
        assert cfg.xray_attempt_successes == 2


@pytest.mark.asyncio
async def test_validate_cancelled_error_handled() -> None:
    cfg = _make_cfg()
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.side_effect = asyncio.CancelledError()
        result = await validate_configs_xray(
            [cfg], xray_path="/usr/bin/xray", timeout=5.0
        )
        # CancelledError propagates, but gather returns exceptions
        assert len(result) == 0


# ============ SSRF guard / identity probe / failure reporting ============


@pytest.mark.asyncio
async def test_probe_check_refuses_private_literal() -> None:
    """A private literal must not reach Xray at all (no DNS, no subprocess)."""
    cfg = _make_cfg(address="10.0.0.5", port=22)
    with patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub:
        assert (
            await xray_probe_check(cfg, xray_path="/usr/bin/xray", timeout=1.0) is None
        )
    mock_sub.assert_not_called()


@pytest.mark.asyncio
async def test_validate_drops_non_public_addresses() -> None:
    private_cfg = _make_cfg(address="127.0.0.1", port=5432)
    metadata_cfg = _make_cfg(address="169.254.169.254", port=80)
    public_cfg = _make_cfg(address="93.184.216.34", port=443)
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = True
        result = await validate_configs_xray(
            [private_cfg, metadata_cfg, public_cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
        )
    assert result == [public_cfg]
    assert m.await_count == 1


@pytest.mark.asyncio
async def test_validate_distinct_ip_probes_identity_endpoint() -> None:
    """The default probe URL has no body, so identity URLs must be probed too."""
    cfg = _make_cfg()
    probed: list[str] = []

    async def _probe(**kwargs: object) -> tuple[int, str]:
        url = str(kwargs["probe_url"])
        probed.append(url)
        if "ipify" in url or "cdn-cgi/trace" in url:
            return (200, "ip=9.9.9.9")
        return (204, "")

    with (
        patch("src.validators.xray_probe._free_local_port", return_value=12345),
        patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub,
        patch(
            "src.validators.xray_probe._wait_for_port", new_callable=AsyncMock
        ) as mock_wait,
        patch("src.validators.xray_probe._https_probe_response", side_effect=_probe),
        patch(
            "src.validators.xray_probe.discover_public_ip", new_callable=AsyncMock
        ) as mock_direct,
    ):
        mock_sub.return_value = _fake_xray_proc()
        mock_wait.return_value = True
        mock_direct.return_value = "1.1.1.1"
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            require_distinct_outbound_ip=True,
        )
    assert len(result) == 1
    assert any("ipify" in url or "cdn-cgi/trace" in url for url in probed)


@pytest.mark.asyncio
async def test_probe_check_reports_process_start_failure(caplog) -> None:
    """A missing/locked binary must be reported as no verdict, not dead."""
    caplog.set_level(logging.WARNING)
    cfg = _make_cfg()
    with patch(
        "asyncio.create_subprocess_exec",
        side_effect=FileNotFoundError("xray is gone"),
    ):
        with pytest.raises(xray_probe._NoVerdictError):
            await xray_probe_check(cfg, xray_path="/usr/bin/xray", timeout=1.0)
    assert "Cannot start Xray" in caplog.text
    assert "xray is gone" in caplog.text


@pytest.mark.asyncio
async def test_validate_logs_task_exceptions(caplog) -> None:
    caplog.set_level(logging.WARNING)
    cfg = _make_cfg()
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.side_effect = PermissionError("access denied")
        result = await validate_configs_xray(
            [cfg], xray_path="/usr/bin/xray", timeout=5.0
        )
    assert result == []
    assert "access denied" in caplog.text


@pytest.mark.asyncio
async def test_validate_skips_proxy_probes_when_none_required() -> None:
    """min_proxy_successes=0 is satisfied before the loop — do not probe."""
    cfg = _make_cfg()
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = True
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            probe_proxy_urls=["socks5://p1:1080", "socks5://p2:1080"],
            min_proxy_successes=0,
        )
    assert len(result) == 1
    assert m.await_count == 1
    assert cfg.xray_proxy_successes == 0
    assert cfg.xray_proxy_checks == 2


# ============ response framing / probe-URL hygiene / port bookkeeping ============


def _reader_returning_once(payload: bytes) -> AsyncMock:
    """Reader that yields *payload* once, then fails if read again."""
    reader = AsyncMock()
    reader.read = AsyncMock(
        side_effect=[payload, AssertionError("response was already complete")],
    )
    return reader


@pytest.mark.asyncio
async def test_https_probe_stops_at_content_length(monkeypatch) -> None:
    """A keep-alive server must not hold the probe until the timeout."""
    reader = _reader_returning_once(
        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n1.2.3.4",
    )
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    code, body = await _https_probe_response(
        probe_url="https://api.ipify.org",
        timeout=5.0,
    )
    assert (code, body) == (200, "1.2.3.4")
    assert reader.read.await_count == 1


@pytest.mark.asyncio
async def test_https_probe_stops_on_bodiless_status(monkeypatch) -> None:
    """204 carries no body, so the headers already are the whole response."""
    reader = _reader_returning_once(b"HTTP/1.1 204 No Content\r\n\r\n")
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    code, body = await _https_probe_response(
        probe_url="https://www.gstatic.com/generate_204",
        timeout=5.0,
    )
    assert (code, body) == (204, "")
    assert reader.read.await_count == 1


def test_probe_response_completeness_needs_a_usable_content_length() -> None:
    """Without a trustworthy length the reader must keep going until EOF."""
    complete = xray_probe._probe_response_is_complete
    assert complete(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n") is False
    assert complete(b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nx") is False
    assert complete(b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nx") is False
    assert complete(b"HTTP/1.1 200 OK\r\n\r\nx") is False
    assert complete(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx") is True


def test_probe_response_completeness_understands_chunked_bodies() -> None:
    """A chunked body ends at its terminating chunk, not at the timeout."""
    complete = xray_probe._probe_response_is_complete
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    assert complete(head + b"7\r\n1.2.3.4\r\n") is False
    assert complete(head + b"7\r\n1.2.3.4\r\n0\r\n\r\n") is True


def test_probe_response_unframed_only_when_nothing_bounds_the_body() -> None:
    unframed = xray_probe._probe_response_is_unframed
    assert unframed(b"HTTP/1.1 200 OK\r\n") is False  # headers still incomplete
    assert unframed(b"HTTP/1.1 204 No Content\r\n\r\n") is False  # bodiless
    assert unframed(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx") is False
    assert (
        unframed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        is False
    )
    assert unframed(b"HTTP/1.1 200 OK\r\n\r\n1.2.3.4") is True


@pytest.mark.asyncio
async def test_https_probe_does_not_burn_the_timeout_on_an_unframed_body(
    monkeypatch,
) -> None:
    """A body with neither length nor chunking may only cost the idle window.

    Such a response ends at EOF, which a server ignoring ``Connection: close``
    never sends — one such probe URL used to multiply the stage time by the
    full probe timeout for every config.
    """
    monkeypatch.setattr(xray_probe, "_UNFRAMED_BODY_IDLE_SECONDS", 0.05)
    reads = iter([b"HTTP/1.1 200 OK\r\n\r\n1.2.3.4"])

    class _Reader:
        async def read(self, _size: int) -> bytes:
            try:
                return next(reads)
            except StopIteration:
                await asyncio.sleep(30.0)
                return b""

    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        return _Reader(), writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    started = asyncio.get_running_loop().time()
    code, body = await _https_probe_response(
        probe_url="https://api.ipify.org",
        timeout=30.0,
    )
    assert (code, body) == (200, "1.2.3.4")
    assert asyncio.get_running_loop().time() - started < 5.0


@pytest.mark.asyncio
async def test_https_probe_stops_at_the_last_chunk(monkeypatch) -> None:
    reader = _reader_returning_once(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"7\r\n1.2.3.4\r\n0\r\n\r\n",
    )
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    code, _body = await _https_probe_response(
        probe_url="https://api.ipify.org",
        timeout=5.0,
    )
    assert code == 200
    assert reader.read.await_count == 1


def test_probe_ssl_context_is_reused(monkeypatch) -> None:
    """Rebuilding the verifying context blocks the loop for ~15ms each time."""
    builds = 0
    real_create = ssl.create_default_context

    def _counting_create(*args: object, **kwargs: object) -> ssl.SSLContext:
        nonlocal builds
        builds += 1
        return real_create(*args, **kwargs)

    xray_probe._probe_ssl_context.cache_clear()
    monkeypatch.setattr(ssl, "create_default_context", _counting_create)
    try:
        first = xray_probe._probe_ssl_context(True)
        second = xray_probe._probe_ssl_context(True)
    finally:
        xray_probe._probe_ssl_context.cache_clear()
    assert first is second
    assert builds == 1


@pytest.mark.asyncio
async def test_https_probe_gives_up_when_a_read_times_out(monkeypatch) -> None:
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=TimeoutError)
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    code, body = await _https_probe_response(
        probe_url="https://example.com",
        timeout=1.0,
    )
    assert (code, body) == (None, "")


def test_normalize_probe_urls_dedupes_and_skips_blanks() -> None:
    urls = _normalize_probe_urls(
        probe_urls=["https://a.example", "  ", "https://a.example"],
    )
    assert urls == ["https://a.example"]


def test_normalize_probe_urls_drops_unparsable_url() -> None:
    assert _normalize_probe_urls(probe_urls=["https://[oops"]) == [
        "https://www.gstatic.com/generate_204",
    ]


def test_normalize_probe_urls_drops_non_https(caplog) -> None:
    caplog.set_level(logging.WARNING)
    urls = _normalize_probe_urls(
        probe_urls=["http://a.example", "https://b.example", "https://"],
    )
    assert urls == ["https://b.example"]
    # The warning names every rejection reason (bad scheme, no host, unusable
    # port, non-ASCII) rather than only "not an HTTPS URL", which was wrong for
    # a URL that IS https but unusable.
    assert "not a usable HTTPS probe target" in caplog.text


def test_normalize_probe_urls_falls_back_when_all_invalid() -> None:
    assert _normalize_probe_urls(probe_urls=["http://a.example"]) == [
        "https://www.gstatic.com/generate_204",
    ]


def test_normalize_probe_urls_configured_list_wins_over_single_url() -> None:
    """The operator's list is authoritative: no built-in target is appended."""
    assert _normalize_probe_urls(
        probe_url="https://www.gstatic.com/generate_204",
        probe_urls=["https://cp.cloudflare.com/generate_204"],
    ) == ["https://cp.cloudflare.com/generate_204"]


@pytest.mark.asyncio
async def test_discover_public_ip_ignores_non_https_url(monkeypatch) -> None:
    """A typo in the settings must not raise out of the identity probe."""
    probed: list[str] = []

    async def _probe(*, probe_url: str, **_kwargs: object) -> tuple[int, str]:
        probed.append(probe_url)
        return (200, "no-ip")

    monkeypatch.setattr(xray_probe, "_https_probe_response", _probe)
    assert await discover_public_ip(probe_urls=["http://api.ipify.org"]) is None
    assert all(url.startswith("https://") for url in probed)


@pytest.mark.asyncio
async def test_validate_configs_xray_survives_non_https_probe_url(monkeypatch) -> None:
    """One bad probe URL must be skipped, not abort the whole liveness stage.

    ``discover_public_ip`` runs for real here — that is where the ValueError
    used to escape — while the socket layer is stubbed out so nothing dials.
    """

    async def _offline(*_args: object, **_kwargs: object) -> tuple[object, object]:
        raise ConnectionError("offline")

    monkeypatch.setattr(asyncio, "open_connection", _offline)
    cfg = _make_cfg(address="93.184.216.34", port=443)
    result = await validate_configs_xray(
        [cfg],
        xray_path="/usr/bin/xray",
        probe_urls=["http://api.ipify.org"],
        require_distinct_outbound_ip=True,
    )
    assert result == []


@pytest.mark.asyncio
async def test_validate_configs_xray_uses_only_configured_probe_urls() -> None:
    cfg = _make_cfg(address="93.184.216.34", port=443)
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = True
        await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            probe_urls=["https://cp.cloudflare.com/generate_204"],
        )
    assert m.await_args is not None
    assert m.await_args.kwargs["probe_urls"] == [
        "https://cp.cloudflare.com/generate_204",
    ]


@pytest.mark.asyncio
async def test_probe_check_releases_port_when_config_cannot_be_written(
    monkeypatch,
) -> None:
    """A failure before the subprocess starts must not burn the port number."""
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    monkeypatch.setattr(xray_probe, "_free_local_port", lambda: 12345)

    def _boom(*_args: object, **_kwargs: object) -> int:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "write_text", _boom)
    cfg = _make_cfg(address="93.184.216.34", port=443)
    with pytest.raises(OSError, match="No space left"):
        await xray_probe_check(cfg, xray_path="/usr/bin/xray", timeout=1.0)
    assert xray_probe._reserved_ports == set()


@pytest.mark.asyncio
async def test_probe_check_releases_port_for_unsupported_config(monkeypatch) -> None:
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    monkeypatch.setattr(xray_probe, "_free_local_port", lambda: 12345)
    cfg = _make_cfg(address="93.184.216.34", port=443)
    cfg.protocol = "unknown"
    with pytest.raises(xray_probe._NoVerdictError):
        await xray_probe_check(cfg, xray_path="/usr/bin/xray")
    assert xray_probe._reserved_ports == set()


# --- early break after consecutive full timeouts -----------------------------


@pytest.mark.asyncio
async def test_probe_check_breaks_after_two_full_timeouts() -> None:
    """A dead tunnel costs two probe timeouts, not the whole URL list."""
    cfg = _make_cfg()

    async def slow_dead_probe(**_kwargs):
        await asyncio.sleep(0.25)
        return (None, "")

    slow_dead_probe_calls = [0]

    async def slow_dead_probe_counted(**_kwargs):
        slow_dead_probe_calls[0] += 1
        return await slow_dead_probe()

    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch("src.validators.xray_probe._free_local_port", return_value=12345),
            patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub,
            patch(
                "src.validators.xray_probe._wait_for_port",
                new_callable=AsyncMock,
                return_value=True,
            ),
            patch(
                "src.validators.xray_probe._https_probe_response",
                slow_dead_probe_counted,
            ),
            patch("tempfile.TemporaryDirectory") as mock_tmp,
        ):
            proc = MagicMock()
            proc.returncode = None
            proc.terminate = MagicMock()
            proc.wait = AsyncMock(return_value=0)
            mock_sub.return_value = proc
            mock_tmp.return_value.__enter__.return_value = tmpdir
            # Nothing ever answered, so the attempt has no verdict at all
            # (see _raise_if_timeout_only) instead of marking the config dead.
            with pytest.raises(xray_probe._NoVerdictError):
                await xray_probe_check(
                    cfg,
                    xray_path="/usr/bin/xray",
                    probe_urls=[
                        "https://a.example/1",
                        "https://b.example/2",
                        "https://c.example/3",
                    ],
                    timeout=0.2,
                    startup_timeout=1.0,
                )
            # The third URL is never probed: two full timeouts already
            # proved the tunnel is not answering.
            assert slow_dead_probe_calls[0] == 2


@pytest.mark.asyncio
async def test_validate_via_proxies_latency_compensated() -> None:
    """The proxy's own dial hop is subtracted from the recorded latency."""
    cfg = _make_cfg()

    async def fake_check(_cfg, **_kwargs):
        return 0.5

    with patch("src.validators.xray_probe.xray_probe_check", fake_check):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            probe_proxy_urls=["socks5://p1:1080"],
            probe_via_proxies=True,
            proxy_latency_ms={"socks5://p1:1080": 200.0},
        )
    assert len(result) == 1
    assert cfg.latency_ms == 300.0


# ===================== _proxy_outbound invalid ports ======================


def test_proxy_outbound_invalid_port_is_skipped(caplog) -> None:
    """One operator proxy URL with a garbage port must not crash the probe."""
    caplog.set_level(logging.WARNING)
    assert _proxy_outbound("socks5://1.2.3.4:notaport") is None
    assert _proxy_outbound("http://1.2.3.4:99999") is None
    assert "Skipping invalid proxy url (bad port)" in caplog.text


# ===================== _sweep_stale_probe_dirs ======================


def test_sweep_stale_probe_dirs_reclaims_leftover_dirs(
    isolated_probe_tempdir: Path,
    caplog,
) -> None:
    """Probe temp dirs left behind by killed runs are swept at stage start."""
    tmp_path = isolated_probe_tempdir
    stale = tmp_path / "vpnparser-xray-old"
    stale.mkdir()
    (stale / "config.json").write_text("{}", encoding="utf-8")
    # A fresh dir mimics another live pipeline process's probe: skipping it
    # is the point of the age guard.
    fresh = tmp_path / "vpnparser-xray-live"
    fresh.mkdir()
    old_time = time.time() - 3600
    os.utime(stale, (old_time, old_time))
    other = tmp_path / "keep-me"
    other.mkdir()
    caplog.set_level(logging.INFO)

    assert xray_probe._sweep_stale_probe_dirs() == 1
    assert not stale.exists()
    assert fresh.exists(), "a live probe dir must not be swept"
    assert other.exists()
    assert "Reclaimed 1 leftover probe temp director" in caplog.text


def test_sweep_stale_probe_dirs_survives_locked_entry(
    isolated_probe_tempdir: Path,
    monkeypatch,
) -> None:
    """One unremovable dir costs nothing: the sweep continues without it."""
    stuck = isolated_probe_tempdir / "vpnparser-singbox-stuck"
    stuck.mkdir()
    real_rmtree = shutil.rmtree

    def _locked(path, *args, **kwargs):
        if "vpnparser" in str(path):
            raise OSError(5, "access denied")
        return real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", _locked)
    assert xray_probe._sweep_stale_probe_dirs() == 0
    assert stuck.exists()


@pytest.mark.asyncio
async def test_sweep_never_reclaims_a_dir_outside_the_pinned_temp_root(
    isolated_probe_tempdir: Path,
    nested_probe_tempdir: Callable[[str], AbstractContextManager[Path]],
) -> None:
    """A leftover probe dir in the developer's ``%TEMP%`` survives a test sweep.

    ``_sweep_stale_probe_dirs`` really does enumerate ``tempfile.gettempdir()``
    and ``rmtree`` every ``vpnparser-*`` directory older than ten minutes, and
    it really runs on a worker thread at the start of every probe stage. That
    makes "which temp root does a test see?" a safety property rather than a
    convenience: while the pin was opt-in, every fake-clock test and every
    ``validate_configs_*`` test without one swept the machine's real temp dir.

    The first half makes the sentinel a genuine victim — pinned at the
    stand-in, an unpinned sweep finds and reclaims it — so the second half is
    not vacuous. The stand-in is created *under this test's own temp tree* by
    ``nested_probe_tempdir``, so nothing is ever planted in the real
    ``%TEMP%``, and no other test can sweep the sentinel: it lives outside
    every pinned root.
    """
    stale = time.time() - 3600

    def _plant(sentinel: Path) -> None:
        sentinel.mkdir(exist_ok=True)
        (sentinel / "config.json").write_text("{}", encoding="utf-8")
        os.utime(sentinel, (stale, stale))

    with nested_probe_tempdir("system_temp") as system_temp:
        sentinel = system_temp / "vpnparser-xray-sentinel"
        _plant(sentinel)
        # Pinned at the stand-in, this is exactly what an unpinned run reclaims.
        assert xray_probe._sweep_stale_probe_dirs() == 1
        assert not sentinel.exists()

    # Back under the suite-wide pin: the sentinel is re-planted and must stay.
    _plant(sentinel)

    assert xray_probe._sweep_stale_probe_dirs() == 0
    # And through a representative stage entry point, which runs the sweep for
    # real on its worker thread before it skips the budget-past candidate.
    cfg = _make_cfg(address="93.184.216.34", port=443)
    assert await validate_configs_xray([cfg], xray_path="/x", deadline=0.0) == []
    assert sentinel.exists(), "a test run deleted a probe dir outside its temp root"

    # The pin is the whole reason: production must never see the real %TEMP%.
    assert Path(tempfile.gettempdir()) == isolated_probe_tempdir
    assert Path(tempfile.gettempdir()) != real_system_tempdir()


def test_pin_probe_temp_root_refuses_any_root_outside_the_sandbox(
    isolated_probe_tempdir: Path, probe_temp_sandbox: Path
) -> None:
    """The pin is fail-closed: it names the real temp dir and never falls back."""
    # The real system temp dir, refused by name — not merely as "outside".
    with pytest.raises(AssertionError, match="real system temp dir"):
        pin_probe_temp_root(real_system_tempdir())

    # Anything else outside the session sandbox is refused too. tmp_path is the
    # sandbox's own child, so its grandparent is one level above the sandbox.
    outside = isolated_probe_tempdir.parents[1]
    with pytest.raises(AssertionError, match="outside the session temp sandbox"):
        pin_probe_temp_root(outside)

    # The root this test is pinned at is accepted (it was, to run the above).
    pinned = pin_probe_temp_root(isolated_probe_tempdir)
    assert pinned() == str(isolated_probe_tempdir)


def test_probe_temp_root_is_isolated_session_wide(
    isolated_probe_tempdir: Path, probe_temp_sandbox: Path
) -> None:
    """The root production code is handed is inside a sandbox that is not %TEMP%.

    This is the chain the no-real-sweep guarantee rests on. A higher-scoped
    fixture (the module-scoped end-to-end pipeline run) is instantiated before
    any function-scoped one, so the session pin is what protects it — and a
    per-test root only counts because it sits under the session's sandbox.
    """
    assert probe_temp_sandbox.is_dir()
    assert probe_temp_sandbox != real_system_tempdir()
    assert isolated_probe_tempdir.is_relative_to(probe_temp_sandbox)
    assert Path(tempfile.gettempdir()) == isolated_probe_tempdir


async def test_probe_temp_root_is_isolated_without_asking_for_the_fixture(
    tmp_path: Path, probe_temp_sandbox: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The per-test pin is autouse: a test that asks for nothing is still safe.

    Every other isolation test here *requests* ``isolated_probe_tempdir``, so
    none of them would notice if the fixture lost ``autouse=True`` — the state
    this suite was actually in, where a ``validate_configs_*`` test that did not
    happen to name the fixture enumerated and swept the developer's real
    ``%TEMP%``. This one names nothing.

    The sentinel is planted in the session sandbox instead of the real
    ``%TEMP%``: same role (the root a higher-scoped fixture is pinned at, and a
    stand-in for the machine's temp dir), but nothing outside the test session's
    own temp tree is ever written to or deleted from.
    """
    stale = time.time() - 3600
    sentinel = probe_temp_sandbox / "vpnparser-xray-autouse-sentinel"

    def _plant() -> None:
        sentinel.mkdir(exist_ok=True)
        (sentinel / "config.json").write_text("{}", encoding="utf-8")
        os.utime(sentinel, (stale, stale))

    # A genuine victim first: pinned at the sandbox, the sweep reclaims it, so
    # the survival assertion below is not vacuous. The count is not asserted —
    # the sandbox is shared with the higher-scoped fixtures, so other leftovers
    # are not this test's business, only the sentinel's fate is.
    try:
        _plant()
        with monkeypatch.context() as scoped:
            scoped.setattr(
                tempfile, "gettempdir", pin_probe_temp_root(probe_temp_sandbox)
            )
            xray_probe._sweep_stale_probe_dirs()
        assert not sentinel.exists()

        # Re-planted, it must now be invisible to the sweep the test actually
        # gets, and to the representative stage entry point that runs it.
        _plant()
        assert Path(tempfile.gettempdir()) == tmp_path
        assert Path(tempfile.gettempdir()) != real_system_tempdir()
        cfg = _make_cfg(address="93.184.216.34", port=443)
        assert await validate_configs_xray([cfg], xray_path="/x", deadline=0.0) == []
        assert sentinel.exists(), "a test run swept outside its own temp root"
    finally:
        # Leaving a stale dir in the shared sandbox would hand the next test a
        # wider enumeration set than it expects — the hazard this file is about.
        shutil.rmtree(sentinel, ignore_errors=True)


async def test_sweep_cannot_reach_a_sibling_tests_probe_temp_root(
    tmp_path: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """A test's sweep reclaims its own leftovers and no other test's.

    pytest hands every test a distinct ``tmp_path`` under the session sandbox,
    and the autouse pin points the sweep at exactly that one directory, so the
    enumeration set is this test's own. The neighbour root below is what another
    test's temp dir looks like from here, with a stale probe dir planted in it —
    the directory pair whose confusion started this: a shared root hands every
    test the right to delete every other test's sentinel.
    """
    stale = time.time() - 3600
    neighbour = tmp_path_factory.mktemp("neighbour_test")
    foreign = neighbour / "vpnparser-singbox-foreign"
    mine = tmp_path / "vpnparser-xray-mine"
    for directory in (foreign, mine):
        directory.mkdir(parents=True)
        (directory / "config.json").write_text("{}", encoding="utf-8")
        os.utime(directory, (stale, stale))

    cfg = _make_cfg(address="93.184.216.34", port=443)
    assert await validate_configs_xray([cfg], xray_path="/x", deadline=0.0) == []

    # Not vacuous: the very same sweep did reclaim this test's own stale dir.
    assert not mine.exists(), "a test's own leftover must still be reclaimed"
    assert foreign.exists(), "a test removed a probe dir from another test's root"
    assert neighbour.is_dir()


# ===================== _is_local_outbound_ip ======================


def test_is_local_outbound_ip_rejects_rfc1918_loopback_linklocal() -> None:
    assert _is_local_outbound_ip("10.1.2.3") is True
    assert _is_local_outbound_ip("192.168.1.1") is True
    assert _is_local_outbound_ip("172.16.0.9") is True
    assert _is_local_outbound_ip("127.0.0.1") is True
    assert _is_local_outbound_ip("169.254.169.254") is True
    assert _is_local_outbound_ip("100.64.0.1") is True


def test_is_local_outbound_ip_unwraps_ipv4_mapped_ipv6() -> None:
    assert _is_local_outbound_ip("::ffff:10.0.0.1") is True
    assert _is_local_outbound_ip("::ffff:203.0.113.7") is False


def test_is_local_outbound_ip_judges_pure_ipv6() -> None:
    assert _is_local_outbound_ip("::1") is True
    assert _is_local_outbound_ip("fe80::1") is True
    assert _is_local_outbound_ip("fd12::1") is True


def test_is_local_outbound_ip_accepts_public_and_test_net() -> None:
    assert _is_local_outbound_ip("203.0.113.7") is False
    assert _is_local_outbound_ip("198.51.100.5") is False
    assert _is_local_outbound_ip("8.8.8.8") is False
    assert _is_local_outbound_ip("2001:db8::1") is False


def test_is_local_outbound_ip_unparsable_is_not_local() -> None:
    assert _is_local_outbound_ip("not-an-ip") is False


# ===================== malformed probe URL ports ======================


def test_is_https_probe_url_rejects_malformed_ports() -> None:
    """A port that makes ``.port`` raise counts as unusable, never crashes."""
    assert _is_https_probe_url("https://example.com:443") is True
    assert _is_https_probe_url("https://example.com:99999") is False
    assert _is_https_probe_url("https://example.com:abc") is False


def test_normalize_probe_urls_drops_malformed_ports() -> None:
    """One typo'd port in probe_urls falls back to the built-in target."""
    assert _normalize_probe_urls(
        probe_urls=["https://h.example:99999", "https://h.example:abc"]
    ) == ["https://www.gstatic.com/generate_204"]


@pytest.mark.asyncio
async def test_https_probe_invalid_port_fails_closed() -> None:
    """_https_probe_response returns the fail-closed tuple instead of raising."""
    assert await _https_probe_response(
        probe_url="https://example.com:abc", timeout=1.0
    ) == (None, "")
    assert await _https_probe_response(
        probe_url="https://example.com:99999", timeout=1.0
    ) == (None, "")


# ===================== SSRF guard / probe-host checks ======================


@pytest.mark.asyncio
async def test_safe_probe_host_blocks_obfuscated_loopback_literals() -> None:
    """Non-canonical loopback spellings are IP literals, not hostnames."""
    address_guard.clear_verdict_cache()
    assert await xray_probe._safe_probe_host("2130706433") is False
    assert await xray_probe._safe_probe_host("0x7f000001") is False
    assert await xray_probe._safe_probe_host("127.1") is False
    assert await xray_probe._safe_probe_host("169.254.169.254") is False
    assert await xray_probe._safe_probe_host("example.com") is True


@pytest.mark.asyncio
async def test_https_probe_refuses_non_public_host(monkeypatch, caplog) -> None:
    """The SSRF guard fail-closes the probe before any socket is opened."""
    caplog.set_level(logging.WARNING)
    address_guard.clear_verdict_cache()
    assert await _https_probe_response(
        probe_url="https://2130706433/", timeout=1.0
    ) == (None, "")
    assert "SSRF guard" in caplog.text


@pytest.mark.asyncio
async def test_probe_hostname_must_resolve_only_to_public_addresses(
    monkeypatch,
) -> None:
    async def _private(_host: str, *, timeout: float = 5.0) -> list[str]:
        return ["10.0.0.1"]

    monkeypatch.setattr(address_guard, "resolve_host_addresses", _private)
    address_guard.clear_verdict_cache()
    opener = AsyncMock()
    monkeypatch.setattr(asyncio, "open_connection", opener)
    assert await xray_probe._safe_probe_host("internal.example") is False
    assert await _https_probe_response(
        probe_url="https://internal.example/", timeout=1.0
    ) == (None, "")
    opener.assert_not_awaited()


@pytest.mark.asyncio
async def test_probe_connects_to_validated_address_with_logical_host(
    monkeypatch,
) -> None:
    async def _public(_host: str, *, timeout: float = 5.0) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(address_guard, "resolve_host_addresses", _public)
    address_guard.clear_verdict_cache()
    captured: dict[str, object] = {}
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"HTTP/1.1 204 No Content\r\n\r\n")
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(host=None, port=None, ssl=None, server_hostname=None):
        captured["host"] = host
        captured["server_hostname"] = server_hostname
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    await _https_probe_response(probe_url="https://example.com/", timeout=1.0)
    assert captured == {"host": "93.184.216.34", "server_hostname": "example.com"}
    assert b"Host: example.com\r\n" in writer.write.call_args.args[0]


@pytest.mark.asyncio
async def test_probe_tries_every_validated_address(monkeypatch) -> None:
    async def _public(_host: str, *, timeout: float = 5.0) -> list[str]:
        return ["8.8.8.8", "1.1.1.1"]

    monkeypatch.setattr(address_guard, "resolve_host_addresses", _public)
    address_guard.clear_verdict_cache()
    attempts: list[str] = []

    async def _open(*args, **_kwargs):
        host = args[0] if args else _kwargs.get("host")
        attempts.append(str(host))
        if len(attempts) == 1:
            raise OSError("first address unavailable")
        reader = AsyncMock()
        reader.read = AsyncMock(return_value=b"HTTP/1.1 204 No Content\r\n\r\n")
        writer = MagicMock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    assert await _https_probe_response(
        probe_url="https://dual.example/", timeout=1.0
    ) == (204, "")
    assert attempts == ["8.8.8.8", "1.1.1.1"]


# ===================== build_xray_config pinned_address ======================


def test_build_xray_config_pinned_address_replaces_connect_keeps_sni() -> None:
    """The connect address is pinned; SNI stays the hostname (TLS intact)."""
    cfg = _make_cfg(address="vpn.example.com", sni="sni.example.com", security="tls")

    pinned = build_xray_config(cfg, socks_port=10800, pinned_address="93.184.216.34")
    assert pinned is not None
    vnext = pinned["outbounds"][0]["settings"]["vnext"][0]
    assert vnext["address"] == "93.184.216.34"
    assert (
        pinned["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"]
        == "sni.example.com"
    )

    unpinned = build_xray_config(cfg, socks_port=10800)
    assert unpinned is not None
    assert (
        unpinned["outbounds"][0]["settings"]["vnext"][0]["address"] == "vpn.example.com"
    )


def test_build_xray_config_pinned_address_trojan() -> None:
    cfg = _make_cfg(
        protocol="trojan",
        address="vpn.example.com",
        uuid_or_password="pw",
        security="tls",
        sni="sni.example.com",
    )
    r = build_xray_config(cfg, socks_port=10800, pinned_address="203.0.113.9")
    assert r is not None
    assert r["outbounds"][0]["settings"]["servers"][0]["address"] == "203.0.113.9"


# ===================== xray_probe_check DNS pinning ======================


@pytest.mark.asyncio
async def test_probe_check_tries_every_pinned_address(monkeypatch) -> None:
    cfg = _make_cfg(address="dual.example", port=443)
    monkeypatch.setattr(
        xray_probe,
        "resolve_pinned_addresses",
        AsyncMock(return_value=["192.0.2.1", "192.0.2.2"]),
    )
    monkeypatch.setattr(xray_probe, "_free_local_port", lambda: 12345)
    captured: list[str | None] = []

    def _build(_cfg, _port, *, pinned_address=None, **_kwargs):
        captured.append(pinned_address)
        return {"outbounds": []}

    monkeypatch.setattr(xray_probe, "build_xray_config", _build)
    monkeypatch.setattr(xray_probe, "_wait_for_port", AsyncMock(return_value=True))
    monkeypatch.setattr(
        asyncio,
        "create_subprocess_exec",
        AsyncMock(side_effect=lambda *_args, **_kwargs: _fake_xray_proc()),
    )
    probe = AsyncMock(side_effect=[(503, ""), (204, "")])
    monkeypatch.setattr(xray_probe, "_https_probe_response", probe)
    result = await xray_probe_check(
        cfg,
        xray_path="/x",
        per_config_timeout=1.0,
    )
    assert result is not None
    assert captured == ["192.0.2.1", "192.0.2.2"]
    assert probe.await_count == 2


@pytest.mark.asyncio
async def test_probe_check_skipped_when_dns_pin_fails(
    monkeypatch,
    caplog,
) -> None:
    """No validated public address -> no verdict, not run blind."""
    caplog.set_level(logging.WARNING)

    async def _no_pin(host, *, timeout=5.0):
        return []

    monkeypatch.setattr(xray_probe, "resolve_pinned_addresses", _no_pin)
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    cfg = _make_cfg(address="server.example.com", port=443)
    with patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub:
        with pytest.raises(xray_probe._NoVerdictError):
            await xray_probe_check(cfg, xray_path="/usr/bin/xray", timeout=5.0)
    mock_sub.assert_not_called()
    assert "DNS pin failed" in caplog.text


@pytest.mark.asyncio
async def test_probe_check_cancellation_during_grace_wait_kills_xray(
    cfg_vless: Config,
) -> None:
    """A second cancellation during the grace wait must not spare Xray."""
    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch("src.validators.xray_probe._free_local_port", return_value=12345),
            patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_sub,
            patch(
                "src.validators.xray_probe._wait_for_port",
                new_callable=AsyncMock,
                return_value=True,
            ),
            patch(
                "src.validators.xray_probe._https_probe_response",
                new_callable=AsyncMock,
                return_value=(204, ""),
            ),
            patch("tempfile.TemporaryDirectory") as mock_tmp,
        ):
            proc = _fake_xray_proc()
            proc.wait = AsyncMock(side_effect=[asyncio.CancelledError(), 0])
            mock_sub.return_value = proc
            mock_tmp.return_value.__enter__.return_value = tmpdir
            with pytest.raises(asyncio.CancelledError):
                await xray_probe_check(
                    cfg_vless,
                    xray_path="/usr/bin/xray",
                    timeout=5.0,
                    startup_timeout=2.0,
                )
            proc.kill.assert_called_once()
    assert xray_probe._reserved_ports == set()


@pytest.mark.asyncio
async def test_validate_returns_empty_when_all_addresses_are_blocked() -> None:
    """A list emptied by the address guard returns [] instead of crashing."""
    cfgs = [
        _make_cfg(address="127.0.0.1", port=443),
        _make_cfg(address="10.0.0.9", port=443),
    ]
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        result = await validate_configs_xray(
            cfgs, xray_path="/usr/bin/xray", timeout=5.0
        )
    assert result == []
    m.assert_not_awaited()


@pytest.mark.asyncio
async def test_validate_via_proxies_with_empty_pool_probes_directly(caplog) -> None:
    """via-proxy mode with an empty pool logs and probes directly."""
    cfg = _make_cfg(address="93.184.216.34", port=443)
    caplog.set_level(logging.INFO)
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = 0.5
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            probe_via_proxies=True,
            probe_proxy_urls=None,
        )
    assert len(result) == 1
    assert "probing directly" in caplog.text


@pytest.mark.asyncio
async def test_validate_reports_progress_heartbeat(monkeypatch, caplog) -> None:
    """Long probe runs log a heartbeat so operators see the stage is alive."""
    monkeypatch.setattr(xray_probe, "_PROBE_HEARTBEAT_SECONDS", 0.01)
    cfgs = [_make_cfg(address=f"93.184.216.{i}", port=443) for i in range(1, 52)]

    async def _probe(_cfg: Config, **_kwargs: object) -> float:
        await asyncio.sleep(0.05)
        return 0.5

    caplog.set_level(logging.INFO)
    with patch("src.validators.xray_probe.xray_probe_check", new=_probe):
        result = await validate_configs_xray(
            cfgs,
            xray_path="/usr/bin/xray",
            timeout=5.0,
            concurrency=25,
            progress_label="Test Xray",
        )
    assert len(result) == 51
    assert "progress:" in caplog.text


@pytest.mark.asyncio
async def test_validate_reaps_done_watcher_that_finishes_first(monkeypatch) -> None:
    """A done-watcher completing before the gather must be reaped, not leak."""
    real_event = asyncio.Event

    class _InstantEvent(real_event):
        async def wait(self):
            return True

    monkeypatch.setattr(asyncio, "Event", _InstantEvent)
    cfg = _make_cfg(address="93.184.216.1", port=443)
    with patch(
        "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
    ) as m:
        m.return_value = 0.5
        result = await validate_configs_xray(
            [cfg], xray_path="/usr/bin/xray", timeout=5.0, max_alive=5
        )
    assert result == [cfg]
    assert all(task.done() for task in asyncio.all_tasks() - {asyncio.current_task()})


@pytest.mark.asyncio
async def test_https_probe_closes_orphan_socks_socket(monkeypatch) -> None:
    """A SOCKS socket the TLS layer never adopted must be closed in finally."""
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"HTTP/1.1 200 OK\r\n\r\n")
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()
    mock_sock = MagicMock()

    async def _open_conn(sock=None, ssl=None, server_hostname=None):
        return reader, None

    monkeypatch.setattr(asyncio, "open_connection", _open_conn)
    with patch("python_socks.async_.asyncio.Proxy") as MockProxy:
        inst = MagicMock()
        MockProxy.from_url.return_value = inst
        inst.connect = AsyncMock(return_value=mock_sock)
        code, body = await _https_probe_response(
            probe_url="https://example.com", timeout=5.0, socks_port=10800
        )
    assert (code, body) == (None, "")
    mock_sock.close.assert_called_once()
    writer.close.assert_not_called()


@pytest.mark.asyncio
async def test_https_probe_breaks_when_deadline_already_passed(monkeypatch) -> None:
    """remaining <= 0 at the top of the read loop must break immediately."""

    async def _passthrough(coro, timeout=None):
        return await coro

    monkeypatch.setattr(asyncio, "wait_for", _passthrough)
    reader = AsyncMock()
    reader.read = AsyncMock(side_effect=AssertionError("must not be read"))
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(*args, **kwargs):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    code, body = await _https_probe_response(
        probe_url="https://example.com", timeout=-5.0
    )
    assert (code, body) == (None, "")
    reader.read.assert_not_awaited()


@pytest.mark.asyncio
async def test_https_probe_moves_on_when_drain_spends_address_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A slow write must leave the second address its share of the timeout."""
    loop = asyncio.get_running_loop()
    clock = ManualClock(loop.time())
    monkeypatch.setattr(loop, "time", clock.monotonic)
    addresses = ["93.184.216.34", "93.184.216.35"]
    monkeypatch.setattr(
        xray_probe, "_validated_probe_addresses", AsyncMock(return_value=addresses)
    )
    slow_reader, slow_writer = AsyncMock(), MagicMock()
    slow_writer.drain = AsyncMock(side_effect=lambda: clock.advance(5.1))
    slow_writer.wait_closed = AsyncMock()
    reader = _reader_returning_once(b"HTTP/1.1 204 No Content\r\n\r\n")
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()
    connect = AsyncMock(side_effect=[(slow_reader, slow_writer), (reader, writer)])
    monkeypatch.setattr(asyncio, "open_connection", connect)

    assert await _https_probe_response(
        probe_url="https://example.com", timeout=10.0
    ) == (204, "")
    assert [call.args[0] for call in connect.await_args_list] == addresses
    slow_reader.read.assert_not_awaited()
    slow_writer.wait_closed.assert_awaited_once()
    writer.wait_closed.assert_awaited_once()


def test_stream_settings_rejects_tls_options_on_non_tls_security() -> None:
    pin = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    assert _stream_settings(_make_cfg(security="none", tls_insecure=True)) is None
    assert _stream_settings(_make_cfg(security="none", certificate_pin=pin)) is None
    assert _stream_settings(_make_cfg(security="tls", tls_insecure="false")) is None


@pytest.mark.asyncio
async def test_https_probe_wrapper_timeout_returns_empty_result(monkeypatch) -> None:
    async def _slow_body(**_kwargs: object) -> tuple[int, str]:
        await asyncio.sleep(1)
        return 200, "late"

    monkeypatch.setattr(xray_probe, "_https_probe_response_body", _slow_body)
    assert await _https_probe_response(
        probe_url="https://example.com", timeout=0.001
    ) == (None, "")


def test_log_probe_stderr_reports_xray_output(caplog) -> None:
    class _File:
        def seek(self, _offset: int) -> None:
            return None

        def read(self, _size: int) -> bytes:
            return b"bad xray config\n"

    with caplog.at_level(logging.WARNING):
        xray_probe._log_probe_stderr(_File(), tool="Xray")
    assert "bad xray config" in caplog.text


@pytest.mark.asyncio
async def test_xray_probe_retries_next_pinned_address(monkeypatch) -> None:
    cfg = _make_cfg(address="dual.example", port=443)
    pinned = AsyncMock(return_value=["192.0.2.1", "93.184.216.34"])
    probe = AsyncMock(side_effect=[None, 0.25])
    monkeypatch.setattr(xray_probe, "resolve_pinned_addresses", pinned)
    monkeypatch.setattr(xray_probe, "_xray_probe_pinned", probe)
    assert await xray_probe_check(cfg, xray_path="/x") == 0.25
    assert [call.kwargs["pinned_address"] for call in probe.await_args_list] == [
        "192.0.2.1",
        "93.184.216.34",
    ]


@pytest.mark.asyncio
async def test_xray_probe_pin_address_false_skips_dns(monkeypatch) -> None:
    cfg = _make_cfg(address="host.example", port=443)
    probe = AsyncMock(return_value=0.25)
    monkeypatch.setattr(
        xray_probe,
        "resolve_pinned_addresses",
        AsyncMock(side_effect=AssertionError("DNS must not run")),
    )
    monkeypatch.setattr(xray_probe, "_xray_probe_pinned", probe)
    assert await xray_probe_check(cfg, xray_path="/x", pin_address=False) == 0.25
    assert probe.await_args.kwargs["pinned_address"] is None


@pytest.mark.asyncio
async def test_xray_probe_detects_process_exit_during_probe(monkeypatch) -> None:
    proc = _fake_xray_proc()
    proc.returncode = 1
    monkeypatch.setattr(
        xray_probe,
        "resolve_pinned_addresses",
        AsyncMock(return_value=["93.184.216.34"]),
    )
    monkeypatch.setattr(xray_probe, "_free_local_port", lambda: 12345)
    monkeypatch.setattr(xray_probe, "_wait_for_port", AsyncMock(return_value=True))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=proc))
    monkeypatch.setattr(
        xray_probe, "_https_probe_response", AsyncMock(return_value=(204, ""))
    )
    cfg = _make_cfg(address="93.184.216.34", port=443)
    with pytest.raises(xray_probe._NoVerdictError):
        await xray_probe_check(cfg, xray_path="/x")


@pytest.mark.asyncio
async def test_xray_probe_per_config_timeout_is_no_verdict(monkeypatch) -> None:
    async def _slow_body(*_args: object, **_kwargs: object) -> float:
        await asyncio.sleep(1)
        return 0.1

    monkeypatch.setattr(xray_probe, "_xray_probe_check_body", _slow_body)
    cfg = _make_cfg(address="93.184.216.34", port=443)
    with pytest.raises(xray_probe._NoVerdictError):
        await xray_probe_check(cfg, xray_path="/x", per_config_timeout=0.001)


@pytest.mark.asyncio
async def test_xray_host_header_omits_default_https_port(monkeypatch) -> None:
    reader = AsyncMock()
    reader.read = AsyncMock(return_value=b"HTTP/1.1 204 No Content\r\n\r\n")
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()

    async def _open(*args: object, **kwargs: object):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", _open)
    await _https_probe_response(probe_url="https://example.com/", timeout=1.0)
    assert b"Host: example.com\r\n" in writer.write.call_args.args[0]
    assert b"Host: example.com:443\r\n" not in writer.write.call_args.args[0]


@pytest.mark.asyncio
async def test_validate_xray_no_verdict_resets_primary_probe(monkeypatch) -> None:
    cfg = _make_cfg(address="93.184.216.34", port=443)
    probe = AsyncMock(side_effect=xray_probe._NoVerdictError("no verdict"))
    monkeypatch.setattr(xray_probe, "xray_probe_check", probe)
    assert await validate_configs_xray([cfg], xray_path="/x") == []
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_validate_xray_proxy_no_verdict_resets_primary_probe(monkeypatch) -> None:
    cfg = _make_cfg(address="93.184.216.34", port=443)
    probe = AsyncMock(side_effect=[0.5, xray_probe._NoVerdictError("proxy timeout")])
    monkeypatch.setattr(xray_probe, "xray_probe_check", probe)
    assert (
        await validate_configs_xray(
            [cfg],
            xray_path="/x",
            probe_proxy_urls=["socks5://p1:1080"],
            min_proxy_successes=1,
        )
        == []
    )
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_validate_xray_explicit_deadline_skips_candidate(
    monkeypatch, isolated_probe_tempdir: Path
) -> None:
    cfg = _make_cfg(address="93.184.216.34", port=443)
    probe = AsyncMock(return_value=0.5)
    monkeypatch.setattr(xray_probe, "xray_probe_check", probe)
    assert await validate_configs_xray([cfg], xray_path="/x", deadline=0.0) == []
    probe.assert_not_awaited()
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


# ===========================================================================
# Probe hardening regressions
# ===========================================================================


class _ZombieProc:
    """A child that ignores terminate and never records an exit code.

    Its ``wait()`` failure is what makes the termination ambiguous: nothing
    proves the process is gone, so it may still hold the SOCKS port.
    """

    def __init__(self) -> None:
        self.returncode: int | None = None
        self.killed = False

    def terminate(self) -> None:
        pass

    def kill(self) -> None:
        self.killed = True

    async def wait(self) -> None:
        raise OSError("transport closed")


class _ConfirmedDeadProc(_ZombieProc):
    """A child that records its exit code when killed: termination is known."""

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9


def _patch_probe_spawn(monkeypatch, proc: object) -> None:
    """Wire a fake child, an instant SOCKS port and a fresh reservation set."""

    def _reserve() -> int:
        # Mirrors the real _free_local_port, which records the number it hands
        # out so a second probe cannot pick the same one.
        xray_probe._reserved_ports.add(12345)
        return 12345

    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    monkeypatch.setattr(xray_probe, "_quarantined_ports", {})
    monkeypatch.setattr(xray_probe, "_free_local_port", _reserve)
    monkeypatch.setattr(xray_probe, "_wait_for_port", AsyncMock(return_value=True))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=proc))


@pytest.mark.asyncio
async def test_probe_keeps_the_port_reserved_when_the_kill_is_unconfirmed(
    monkeypatch,
    caplog,
) -> None:
    """An unconfirmed exit must not hand the port number back.

    Releasing it would let the next probe bind the same number and read the
    still-listening child's answers as its own, so the reservation stays, the
    number is quarantined for later reclaiming, and the verdict is discarded as
    a no-verdict.
    """
    proc = _ZombieProc()
    _patch_probe_spawn(monkeypatch, proc)
    monkeypatch.setattr(
        xray_probe, "_https_probe_response", AsyncMock(return_value=(204, ""))
    )
    cfg = _make_cfg(address="93.184.216.34", port=443)
    with caplog.at_level(logging.WARNING):
        with pytest.raises(xray_probe._NoVerdictError):
            await xray_probe_check(cfg, xray_path="/x", timeout=1.0)
    assert proc.killed is True
    assert xray_probe._reserved_ports == {12345}
    # Quarantined, not simply forgotten: a later reservation re-proves the
    # number instead of handing it out blind (see the quarantine tests above).
    assert xray_probe._quarantined_ports == {12345: None}
    assert "could not be confirmed dead" in caplog.text


@pytest.mark.asyncio
async def test_probe_does_not_quarantine_a_confirmed_termination(
    monkeypatch,
) -> None:
    """A recorded exit code is proof: nothing is quarantined."""
    proc = _ConfirmedDeadProc()
    _patch_probe_spawn(monkeypatch, proc)
    monkeypatch.setattr(
        xray_probe, "_https_probe_response", AsyncMock(return_value=(204, ""))
    )
    cfg = _make_cfg(address="93.184.216.34", port=443)
    assert await xray_probe_check(cfg, xray_path="/x", timeout=1.0) is not None
    assert xray_probe._reserved_ports == set()
    assert xray_probe._quarantined_ports == {}


@pytest.mark.asyncio
async def test_probe_releases_the_port_once_the_child_is_confirmed_gone(
    monkeypatch,
) -> None:
    """A kill that records the exit code keeps the verdict and frees the port."""
    proc = _ConfirmedDeadProc()
    _patch_probe_spawn(monkeypatch, proc)
    monkeypatch.setattr(
        xray_probe, "_https_probe_response", AsyncMock(return_value=(204, ""))
    )
    cfg = _make_cfg(address="93.184.216.34", port=443)
    assert await xray_probe_check(cfg, xray_path="/x", timeout=1.0) is not None
    assert xray_probe._reserved_ports == set()


@pytest.mark.asyncio
async def test_probe_startup_failure_logs_both_captured_streams(
    monkeypatch,
    caplog,
) -> None:
    """Xray reports config errors on stdout at loglevel warning."""
    _patch_probe_spawn(monkeypatch, _fake_xray_proc())
    stderr_spy = MagicMock()
    stdout_spy = MagicMock()
    monkeypatch.setattr(xray_probe, "_log_probe_stderr", stderr_spy)
    monkeypatch.setattr(xray_probe, "_log_probe_stdout", stdout_spy)
    monkeypatch.setattr(xray_probe, "_wait_for_port", AsyncMock(return_value=False))
    cfg = _make_cfg(address="93.184.216.34", port=443)
    with caplog.at_level(logging.WARNING):
        with pytest.raises(xray_probe._NoVerdictError):
            await xray_probe_check(cfg, xray_path="/x", startup_timeout=0.1)
    assert stderr_spy.call_count == 1
    assert stdout_spy.call_count == 1
    assert xray_probe._reserved_ports == set()


@pytest.mark.asyncio
async def test_child_streams_are_captured_readable_files(monkeypatch) -> None:
    """Both streams reach real read-back files instead of DEVNULL.

    ``mode == "rb+"`` is the whole point: a write-only handle makes
    ``read()`` raise ``io.UnsupportedOperation`` (an ``OSError``), which the
    diagnostic reader used to swallow, losing every startup error.
    """
    _patch_probe_spawn(monkeypatch, _fake_xray_proc())
    monkeypatch.setattr(
        xray_probe, "_https_probe_response", AsyncMock(return_value=(204, ""))
    )
    cfg = _make_cfg(address="93.184.216.34", port=443)
    assert await xray_probe_check(cfg, xray_path="/x", timeout=1.0) is not None
    spawn = asyncio.create_subprocess_exec
    assert isinstance(spawn, AsyncMock)
    kwargs = spawn.await_args.kwargs
    assert kwargs["stdout"] is not kwargs["stderr"]
    for stream in ("stdout", "stderr"):
        assert kwargs[stream].mode == "rb+"
        assert kwargs[stream].name.endswith(".log")


@pytest.mark.asyncio
async def test_probe_logs_diagnostics_when_the_child_dies_mid_request(
    monkeypatch,
) -> None:
    """A crash between two probe requests is logged before the temp dir goes."""
    proc = _fake_xray_proc()
    _patch_probe_spawn(monkeypatch, proc)
    stderr_spy = MagicMock()
    stdout_spy = MagicMock()
    monkeypatch.setattr(xray_probe, "_log_probe_stderr", stderr_spy)
    monkeypatch.setattr(xray_probe, "_log_probe_stdout", stdout_spy)

    async def _crash(**_kwargs: object) -> tuple[int, str]:
        proc.returncode = 1
        return (204, "")

    monkeypatch.setattr(xray_probe, "_https_probe_response", _crash)
    cfg = _make_cfg(address="93.184.216.34", port=443)
    with pytest.raises(xray_probe._NoVerdictError):
        await xray_probe_check(cfg, xray_path="/x", timeout=1.0)
    assert stderr_spy.call_count == 1
    assert stdout_spy.call_count == 1
    assert xray_probe._reserved_ports == set()


def test_log_probe_output_reads_the_handle_back_and_redacts(caplog, tmp_path) -> None:
    """The capture is read through the same handle, with credentials masked."""
    handle = (tmp_path / "stderr.log").open("w+b")
    handle.write(b"config rejected: socks5://user:sup3rsecret@1.2.3.4:1080\n")
    with caplog.at_level(logging.WARNING):
        xray_probe._log_probe_stderr(
            handle, tool="Xray", secrets=["sup3rsecret", "vpn-password-9"]
        )
    handle.close()
    assert "config rejected" in caplog.text
    assert "sup3rsecret" not in caplog.text
    assert "//***@1.2.3.4:1080" in caplog.text


def test_log_probe_output_is_bounded_and_tolerates_a_broken_handle(
    caplog,
    tmp_path,
) -> None:
    """A chatty child is truncated; an unreadable handle is not an error."""

    class _Broken:
        def seek(self, _offset: int) -> None:
            raise io.UnsupportedOperation("not seekable")

    handle = (tmp_path / "stdout.log").open("w+b")
    handle.write(b"Z" * 9000)
    with caplog.at_level(logging.WARNING):
        xray_probe._log_probe_stdout(handle, tool="Xray")
    handle.close()
    assert caplog.text.count("Z") == xray_probe._PROBE_LOG_TAIL_CHARS

    caplog.clear()
    with caplog.at_level(logging.WARNING):
        xray_probe._log_probe_stdout(None, tool="Xray")
        xray_probe._log_probe_stdout(_Broken(), tool="Xray")
    assert caplog.text == ""


@pytest.mark.asyncio
async def test_probe_timeout_only_failure_is_no_verdict(monkeypatch) -> None:
    """Stalled probe URLs prove nothing about the server, so nothing is recorded."""
    monkeypatch.setattr(
        xray_probe, "time", ScriptedClock(monotonic=[0.0, 100.0, 100.0, 200.0])
    )
    _patch_probe_spawn(monkeypatch, _fake_xray_proc())
    monkeypatch.setattr(
        xray_probe, "_https_probe_response", AsyncMock(return_value=(None, ""))
    )
    cfg = _make_cfg(address="93.184.216.34", port=443)
    with pytest.raises(xray_probe._NoVerdictError):
        await xray_probe_check(
            cfg,
            xray_path="/x",
            probe_urls=["https://a.example/1", "https://b.example/2", "https://c/3"],
        )
    assert xray_probe._reserved_ports == set()


@pytest.mark.asyncio
async def test_probe_definitive_failure_stays_dead(monkeypatch) -> None:
    """A refusal that arrives fast is real evidence: dead still means dead."""
    # A fast 503 first, then two URLs that burn the whole budget.
    monkeypatch.setattr(
        xray_probe,
        "time",
        ScriptedClock(monotonic=[0.0, 0.1, 0.2, 100.0, 100.1, 200.1]),
    )
    _patch_probe_spawn(monkeypatch, _fake_xray_proc())
    monkeypatch.setattr(
        xray_probe,
        "_https_probe_response",
        AsyncMock(side_effect=[(503, ""), (None, ""), (None, "")]),
    )
    cfg = _make_cfg(address="93.184.216.34", port=443)
    assert (
        await xray_probe_check(
            cfg,
            xray_path="/x",
            probe_urls=[
                "https://a.example/1",
                "https://b.example/2",
                "https://c.example/3",
            ],
        )
        is None
    )
    assert xray_probe._reserved_ports == set()


@pytest.mark.asyncio
async def test_validate_xray_skips_a_malformed_pool_entry(monkeypatch, caplog) -> None:
    """One unusable pool entry must not cost the config its other proxies."""
    bad = "socks5://1.2.3.4:notaport"
    good = "socks5://5.6.7.8:1080"
    cfg = _make_cfg(address="93.184.216.34", port=443)
    used: list[str | None] = []

    async def _probe(_cfg, **kwargs):
        used.append(kwargs["dial_proxy_url"])
        if kwargs["dial_proxy_url"] == bad:
            raise xray_probe._MalformedDialProxyError(bad, "bad port")
        return 0.25

    monkeypatch.setattr(xray_probe, "xray_probe_check", _probe)
    # Fixed order so the malformed entry is the one under test (the rotation
    # itself has its own coverage).
    monkeypatch.setattr(
        xray_probe, "_rotated_proxy_urls_for_config", lambda _cfg, _urls: [bad, good]
    )
    xray_probe._malformed_proxies_reported.clear()
    with caplog.at_level(logging.WARNING):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/x",
            probe_proxy_urls=[bad, good],
            probe_via_proxies=True,
            attempts_per_config=2,
        )
    assert result == [cfg]
    assert cfg.is_alive is True
    assert used == [bad, good]
    assert "Skipping unusable probe proxy" not in caplog.text
    # Nothing was left unprobed, so the aggregate no-verdict line stays quiet.
    assert "got no verdict because every probe proxy" not in caplog.text


@pytest.mark.asyncio
async def test_validate_xray_only_malformed_proxy_is_a_logged_no_verdict(
    monkeypatch,
    caplog,
) -> None:
    """A config whose only proxy is malformed is unjudged, not dead."""
    bad = "socks5://1.2.3.4:notaport"
    cfg = _make_cfg(address="93.184.216.34", port=443)

    async def _probe(_cfg, **_kwargs):
        raise xray_probe._MalformedDialProxyError(bad, "bad port")

    monkeypatch.setattr(xray_probe, "xray_probe_check", _probe)
    with caplog.at_level(logging.WARNING):
        assert (
            await validate_configs_xray(
                [cfg],
                xray_path="/x",
                probe_proxy_urls=[bad],
                probe_via_proxies=True,
                attempts_per_config=2,
            )
            == []
        )
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None
    assert "got no verdict because every probe proxy" in caplog.text


@pytest.mark.asyncio
async def test_validate_xray_every_attempt_malformed_is_a_no_verdict(
    monkeypatch,
) -> None:
    """As many malformed entries as attempts: still no verdict, never dead."""
    bad = ["socks5://1.2.3.4:notaport", "socks5://5.6.7.8:badscheme"]
    cfg = _make_cfg(address="93.184.216.34", port=443)
    tried: list[str | None] = []

    async def _probe(_cfg, **kwargs):
        tried.append(kwargs["dial_proxy_url"])
        raise xray_probe._MalformedDialProxyError(
            str(kwargs["dial_proxy_url"]), "unusable"
        )

    monkeypatch.setattr(xray_probe, "xray_probe_check", _probe)
    monkeypatch.setattr(
        xray_probe, "_rotated_proxy_urls_for_config", lambda _cfg, _urls: list(bad)
    )
    assert (
        await validate_configs_xray(
            [cfg],
            xray_path="/x",
            probe_proxy_urls=bad,
            probe_via_proxies=True,
            attempts_per_config=2,
        )
        == []
    )
    assert tried == bad
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_validate_xray_direct_proxy_check_skips_malformed_entries(
    monkeypatch,
) -> None:
    """The extra direct-mode proxy search also moves past a bad entry."""
    bad = "socks5://1.2.3.4:notaport"
    good = "socks5://5.6.7.8:1080"
    cfg = _make_cfg(address="93.184.216.34", port=443)
    used: list[str | None] = []

    async def _probe(_cfg, **kwargs):
        used.append(kwargs["dial_proxy_url"])
        if kwargs["dial_proxy_url"] == bad:
            raise xray_probe._MalformedDialProxyError(bad, "bad port")
        return 0.25

    monkeypatch.setattr(xray_probe, "xray_probe_check", _probe)
    monkeypatch.setattr(
        xray_probe, "_rotated_proxy_urls_for_config", lambda _cfg, _urls: [bad, good]
    )
    assert await validate_configs_xray(
        [cfg],
        xray_path="/x",
        probe_proxy_urls=[bad, good],
        min_proxy_successes=1,
    ) == [cfg]
    assert used == [None, bad, good]
    assert cfg.is_alive is True


@pytest.mark.asyncio
async def test_validate_xray_direct_proxy_check_all_malformed_is_a_no_verdict(
    monkeypatch,
) -> None:
    """A primary success plus an unusable pool is not a dead config."""
    bad = "socks5://1.2.3.4:notaport"
    cfg = _make_cfg(address="93.184.216.34", port=443)

    async def _probe(_cfg, **kwargs):
        if kwargs["dial_proxy_url"] is None:
            return 0.25
        raise xray_probe._MalformedDialProxyError(bad, "bad port")

    monkeypatch.setattr(xray_probe, "xray_probe_check", _probe)
    monkeypatch.setattr(
        xray_probe, "_rotated_proxy_urls_for_config", lambda _cfg, _urls: [bad]
    )
    assert (
        await validate_configs_xray(
            [cfg],
            xray_path="/x",
            probe_proxy_urls=[bad],
            min_proxy_successes=1,
        )
        == []
    )
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_probe_rejects_a_malformed_dial_proxy_before_spawning(
    monkeypatch,
) -> None:
    """A bad dial proxy costs no subprocess and no port reservation."""
    spawn = AsyncMock()
    monkeypatch.setattr(xray_probe, "_free_local_port", lambda: 12345)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setattr(xray_probe, "_reserved_ports", set())
    cfg = _make_cfg(address="93.184.216.34", port=443)
    with pytest.raises(xray_probe._MalformedDialProxyError):
        await xray_probe_check(
            cfg, xray_path="/x", dial_proxy_url="socks5://1.2.3.4:notaport"
        )
    spawn.assert_not_awaited()
    assert xray_probe._reserved_ports == set()


def test_proxy_outbound_logs_an_unusable_scheme(caplog) -> None:
    """An unsupported scheme is reported, not silently dropped."""
    with caplog.at_level(logging.WARNING):
        assert _proxy_outbound("ftp://1.2.3.4:21") is None
    assert "Skipping unusable proxy url" in caplog.text


def test_probe_output_secrets_cover_credentials_and_proxy_userinfo() -> None:
    """Both credential halves and the dial-proxy userinfo are masked."""
    cfg = _make_cfg(protocol="trojan", uuid_or_password="vpn-password-9")
    secrets = xray_probe._probe_output_secrets(
        cfg, "socks5://puser:ppass-7@1.2.3.4:1080"
    )
    assert "vpn-password-9" in secrets
    assert "puser" in secrets
    assert "ppass-7" in secrets
    assert "puser:ppass-7" not in secrets
    redacted = xray_probe._redact_probe_output(
        "socks5://puser:ppass-7@1.2.3.4:1080 with vpn-password-9", secrets
    )
    assert "puser" not in redacted
    assert "ppass-7" not in redacted
    assert "vpn-password-9" not in redacted
    # A very short secret is left alone: masking it would shred every word.
    assert xray_probe._redact_probe_output("abc def", ["ab"]) == "abc def"
    assert xray_probe._probe_output_secrets(cfg, None) == ("vpn-password-9",)
    # An unparsable proxy URL contributes no secret and does not raise.
    assert xray_probe._probe_output_secrets(cfg, "socks5://[bad:1080") == (
        "vpn-password-9",
    )


def test_probe_output_masks_singbox_obfuscation_password() -> None:
    cfg = _make_cfg(
        protocol="hysteria2",
        uuid_or_password="auth-test-value",
        obfs="salamander",
        obfs_password="obfs-test-value",
    )
    secrets = xray_probe._probe_output_secrets(cfg, None)
    redacted = xray_probe._redact_probe_output(
        "salamander failed: obfs-test-value, user auth-test-value", secrets
    )
    assert "obfs-test-value" not in redacted
    assert "auth-test-value" not in redacted
    assert "salamander failed" in redacted


def test_malformed_proxy_is_reported_once_per_url(caplog) -> None:
    """One operator typo must not print the same WARNING per candidate."""
    xray_probe._malformed_proxies_reported.clear()
    with caplog.at_level(logging.DEBUG):
        for _ in range(3):
            xray_probe._note_malformed_dial_proxy(
                "socks5://user:secret@1.2.3.4:notaport", "bad port"
            )
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert sum("Skipping unusable probe proxy" in r.message for r in warnings) == 1
    assert "secret" not in caplog.text
    xray_probe._malformed_proxies_reported.clear()


@pytest.mark.asyncio
async def test_corrupt_proxy_baseline_does_not_crash_stage() -> None:
    """A non-numeric proxy latency baseline must not abort the Xray stage.

    Reproduction: proxy_latency_ms={"socks5://p1:1080": "bad"} raised
    ValueError inside the success path, which the stage recorded as a
    per-config exception (no verdict) instead of a 500 ms pass. Fail-closed
    to zero so the raw measurement stands.
    """
    from src.validators.xray_probe import validate_configs_xray

    cfg = _make_cfg()

    async def fake_check(_cfg, **_kwargs):
        return 0.5

    with patch("src.validators.xray_probe.xray_probe_check", fake_check):
        result = await validate_configs_xray(
            [cfg],
            xray_path="/usr/bin/xray",
            timeout=5.0,
            probe_proxy_urls=["socks5://p1:1080"],
            probe_via_proxies=True,
            proxy_latency_ms={"socks5://p1:1080": "bad"},  # type: ignore[dict-item]
        )
    assert len(result) == 1
    assert cfg.latency_ms == 500.0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reason",
    ["timeout", "dns", "port", "startup", "process_exited", "process_cleanup"],
)
async def test_validate_xray_retries_retryable_no_verdict_on_next_proxy(
    monkeypatch, reason
) -> None:
    """One transient no-verdict spends the next attempt through the next proxy."""
    cfg = _make_cfg(address="93.184.216.34", port=443)
    proxies = ["socks5://p1:1080", "socks5://p2:1080"]
    used: list[str | None] = []
    offsets: list[int] = []

    async def _probe(_cfg, **kwargs):
        used.append(kwargs["dial_proxy_url"])
        offsets.append(kwargs["pinned_offset"])
        if len(used) == 1:
            if reason == "timeout":
                raise xray_probe._ProbeTimeoutError("stalled")
            raise xray_probe._NoVerdictError("transient", reason=reason)
        return 0.4

    monkeypatch.setattr(xray_probe, "xray_probe_check", _probe)
    monkeypatch.setattr(
        xray_probe,
        "_rotated_proxy_urls_for_config",
        lambda _cfg, _urls: list(proxies),
    )
    stats: dict[str, object] = {}
    result = await validate_configs_xray(
        [cfg],
        xray_path="/x",
        attempts_per_config=2,
        min_attempt_successes=1,
        probe_proxy_urls=proxies,
        probe_via_proxies=True,
        stats=stats,
    )
    assert result == [cfg]
    assert used == proxies
    assert offsets == ([0, 1] if reason == "timeout" else [0, 0])
    assert cfg.is_alive is True
    assert cfg.xray_no_verdict_reason is None
    assert stats["attempts"] == 2
    assert stats["attempt_results"] == {"no_verdict": 1, "success": 1}
    assert stats["recovered_after_inconclusive"] == 1
    assert stats["no_verdict_reasons"] == {}


@pytest.mark.asyncio
async def test_validate_xray_exhausted_retryable_no_verdict_sets_reason(
    monkeypatch,
) -> None:
    """All transient attempts exhausted: no verdict with the last cause."""
    cfg = _make_cfg(address="93.184.216.34", port=443)
    probe = AsyncMock(side_effect=xray_probe._NoVerdictError("dns", reason="dns"))
    monkeypatch.setattr(xray_probe, "xray_probe_check", probe)
    stats: dict[str, object] = {}
    assert (
        await validate_configs_xray(
            [cfg],
            xray_path="/x",
            attempts_per_config=3,
            min_attempt_successes=2,
            stats=stats,
        )
        == []
    )
    assert probe.await_count == 3
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None
    assert cfg.xray_no_verdict_reason == "dns"
    assert stats["attempts"] == 3
    assert stats["attempt_results"] == {"no_verdict": 3}
    assert stats["no_verdict_reasons"] == {"dns": 1}
    assert "recovered_after_inconclusive" not in stats


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reason",
    ["budget", "unsupported", "malformed_proxy", "proxy_identity", "unknown"],
)
async def test_validate_xray_non_retryable_no_verdict_stops_immediately(
    monkeypatch, reason
) -> None:
    """Broken links and exhausted budgets keep their immediate no-verdict."""
    cfg = _make_cfg(address="93.184.216.34", port=443)
    probe = AsyncMock(side_effect=xray_probe._NoVerdictError("stop", reason=reason))
    monkeypatch.setattr(xray_probe, "xray_probe_check", probe)
    stats: dict[str, object] = {}
    assert (
        await validate_configs_xray(
            [cfg],
            xray_path="/x",
            attempts_per_config=3,
            min_attempt_successes=1,
            stats=stats,
        )
        == []
    )
    assert probe.await_count == 1
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None
    assert cfg.xray_no_verdict_reason == reason
    assert stats["no_verdict_reasons"] == {reason: 1}
    assert "recovered_after_inconclusive" not in stats


@pytest.mark.asyncio
async def test_validate_xray_stops_retries_at_stage_deadline(monkeypatch) -> None:
    """The shared stage deadline stops retry loops between attempts."""
    cfg = _make_cfg(address="93.184.216.34", port=443)
    clock = ManualClock(start=0.0)
    monkeypatch.setattr(xray_probe, "time", clock)
    calls = 0

    async def _probe(_cfg, **_kwargs):
        nonlocal calls
        calls += 1
        clock.advance(2.0)
        raise xray_probe._NoVerdictError("dns", reason="dns")

    monkeypatch.setattr(xray_probe, "xray_probe_check", _probe)
    stats: dict[str, object] = {}
    result = await validate_configs_xray(
        [cfg],
        xray_path="/x",
        attempts_per_config=3,
        deadline=1.0,
        stats=stats,
    )
    assert result == []
    assert calls == 1
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None
    assert cfg.xray_no_verdict_reason == "budget"
    assert stats["attempts"] == 1
    assert stats["no_verdict_reasons"] == {"budget": 1}


@pytest.mark.asyncio
async def test_validate_xray_direct_proxy_check_retries_transient_error(
    monkeypatch,
) -> None:
    """Direct-mode pool checks move to the next proxy after a transient error."""
    cfg = _make_cfg(address="93.184.216.34", port=443)
    p1 = "socks5://p1:1080"
    p2 = "socks5://p2:1080"
    used: list[str | None] = []

    async def _probe(_cfg, **kwargs):
        url = kwargs["dial_proxy_url"]
        used.append(url)
        if url is None:
            return 0.25
        if url == p1:
            raise xray_probe._NoVerdictError("dns", reason="dns")
        return 0.4

    monkeypatch.setattr(xray_probe, "xray_probe_check", _probe)
    monkeypatch.setattr(
        xray_probe,
        "_rotated_proxy_urls_for_config",
        lambda _cfg, _urls: [p1, p2],
    )
    stats: dict[str, object] = {}
    result = await validate_configs_xray(
        [cfg],
        xray_path="/x",
        probe_proxy_urls=[p1, p2],
        min_proxy_successes=1,
        stats=stats,
    )
    assert result == [cfg]
    assert used == [None, p1, p2]
    assert cfg.is_alive is True
    assert cfg.xray_proxy_successes == 1
    assert stats["attempts"] == 3
    assert stats["attempt_results"] == {"success": 2, "no_verdict": 1}
    assert stats["recovered_after_inconclusive"] == 1


@pytest.mark.asyncio
async def test_validate_xray_direct_proxy_check_exhausted_transient_error(
    monkeypatch,
) -> None:
    """Only transient failures in pool checks: no verdict, never dead."""
    cfg = _make_cfg(address="93.184.216.34", port=443)
    proxies = ["socks5://p1:1080", "socks5://p2:1080"]

    async def _probe(_cfg, **kwargs):
        if kwargs["dial_proxy_url"] is None:
            return 0.25
        raise xray_probe._ProbeTimeoutError("stalled")

    monkeypatch.setattr(xray_probe, "xray_probe_check", _probe)
    monkeypatch.setattr(
        xray_probe,
        "_rotated_proxy_urls_for_config",
        lambda _cfg, _urls: list(proxies),
    )
    stats: dict[str, object] = {}
    result = await validate_configs_xray(
        [cfg],
        xray_path="/x",
        probe_proxy_urls=proxies,
        min_proxy_successes=1,
        stats=stats,
    )
    assert result == []
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None
    assert cfg.xray_no_verdict_reason == "timeout"
    assert stats["attempt_results"] == {"success": 1, "no_verdict": 2}
    assert "recovered_after_inconclusive" not in stats


@pytest.mark.asyncio
async def test_validate_xray_direct_proxy_check_stops_at_stage_deadline(
    monkeypatch,
) -> None:
    cfg = _make_cfg(address="93.184.216.34", port=443)
    p1 = "socks5://p1:1080"
    p2 = "socks5://p2:1080"
    clock = ManualClock(start=0.0)
    monkeypatch.setattr(xray_probe, "time", clock)
    used: list[str | None] = []

    async def _probe(_cfg, **kwargs):
        used.append(kwargs["dial_proxy_url"])
        if kwargs["dial_proxy_url"] is None:
            return 0.25
        clock.advance(2.0)
        raise xray_probe._NoVerdictError("dns", reason="dns")

    monkeypatch.setattr(xray_probe, "xray_probe_check", _probe)
    monkeypatch.setattr(
        xray_probe,
        "_rotated_proxy_urls_for_config",
        lambda _cfg, _urls: [p1, p2],
    )
    result = await validate_configs_xray(
        [cfg],
        xray_path="/x",
        probe_proxy_urls=[p1, p2],
        min_proxy_successes=1,
        deadline=1.0,
    )
    assert result == []
    assert used == [None, p1]
    assert cfg.xray_no_verdict_reason == "budget"


def test_collect_no_verdict_stats_accumulates_across_passes() -> None:
    cfg = _make_cfg(address="93.184.216.34", port=443)
    cfg.xray_was_checked = False
    cfg.xray_no_verdict_reason = "dns"
    stats: dict[str, object] = {"no_verdict_reasons": {"timeout": 2}}
    xray_probe._collect_no_verdict_stats(stats, [cfg])
    assert stats["no_verdict_reasons"] == {"dns": 1, "timeout": 2}
    stats["no_verdict_reasons"] = "corrupt"  # type: ignore[assignment]
    xray_probe._collect_no_verdict_stats(stats, [cfg])
    assert stats["no_verdict_reasons"] == {"dns": 1}
