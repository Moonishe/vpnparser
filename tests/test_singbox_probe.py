"""Tests for src/validators/singbox_probe.py pure helpers (no subprocess)."""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import tempfile
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from conftest import ManualClock, ScriptedClock, real_system_tempdir

from src.parsers.base import Config
from src.validators import singbox_probe as sb

#: The port reservation set lives in the Xray module — sing-box borrows its
#: allocator (see sb._free_local_port), so that is where the state is.
from src.validators import xray_probe as xp


def _cfg(
    protocol: str,
    password: str = "secret",  # noqa: S107 - dummy test password, not a secret
    sni: str | None = None,
    alpn: str | None = None,
) -> Config:
    return Config(protocol, "203.0.113.10", 443, password, sni=sni, alpn=alpn)


def test_is_singbox_supported_protocols() -> None:
    assert sb.is_singbox_supported(_cfg("hysteria2"))
    assert sb.is_singbox_supported(
        _cfg("tuic", "11111111-1111-4111-8111-111111111111:password")
    )
    assert sb.is_singbox_supported(_cfg("anytls"))
    assert sb.is_singbox_supported(
        Config("shadowtls", "203.0.113.10", 443, "password", shadowtls_version=3)
    )
    assert not sb.is_singbox_supported(_cfg("tuic", "no-colon-token"))
    assert not sb.is_singbox_supported(_cfg("vless"))
    assert not sb.is_singbox_supported(_cfg("vmess"))


def test_build_singbox_config_anytls_and_shadowtls() -> None:
    anytls = sb.build_singbox_config(_cfg("anytls"), 18080)
    assert anytls is not None
    assert anytls["outbounds"][0]["type"] == "anytls"
    assert anytls["outbounds"][0]["password"] == "secret"
    shadowtls = sb.build_singbox_config(
        Config(
            "shadowtls",
            "203.0.113.10",
            443,
            "password",
            shadowtls_version=2,
        ),
        18080,
    )
    assert shadowtls is not None
    assert shadowtls["outbounds"][0]["version"] == 2
    assert shadowtls["outbounds"][0]["password"] == "password"
    shadowtls_v1 = sb.build_singbox_config(
        Config(
            "shadowtls",
            "203.0.113.10",
            443,
            "",
            shadowtls_version=1,
        ),
        18080,
    )
    assert shadowtls_v1 is not None
    assert shadowtls_v1["outbounds"][0]["version"] == 1
    assert "password" not in shadowtls_v1["outbounds"][0]
    assert sb.build_singbox_config(_cfg("anytls", ""), 18080) is None
    assert (
        sb.build_singbox_config(
            Config("shadowtls", "203.0.113.10", 443, "", shadowtls_version=2),
            18080,
        )
        is None
    )


def test_huge_hopping_port_is_unsupported_not_an_exception() -> None:
    """Malformed hand-built input must fail closed before int() overflows."""
    cfg = _cfg("hysteria2")
    cfg.hopping_port_range = "1-" + "9" * 5000
    assert sb._hysteria_server_ports(cfg.hopping_port_range) is None
    assert sb.is_singbox_supported(cfg) is False


def test_build_singbox_config_hysteria2() -> None:
    out = sb.build_singbox_config(_cfg("hysteria2"), 18080)
    assert out is not None
    vpn = out["outbounds"][0]
    assert vpn["type"] == "hysteria2"
    assert vpn["password"] == "secret"
    assert out["inbounds"][0]["listen_port"] == 18080


def test_build_singbox_config_tuic_valid_and_invalid() -> None:
    good = sb.build_singbox_config(
        _cfg("tuic", "11111111-1111-4111-8111-111111111111:password"), 18080
    )
    assert good is not None
    vpn = good["outbounds"][0]
    assert vpn["uuid"] == "11111111-1111-4111-8111-111111111111"
    assert vpn["password"] == "password"
    assert vpn["congestion_control"] == "cubic"
    invalid_tls = _cfg("hysteria2")
    invalid_tls.tls_insecure = "false"
    assert sb.build_singbox_config(invalid_tls, 18080) is None
    empty_pin = _cfg("hysteria2")
    empty_pin.certificate_pin = ""
    assert sb.build_singbox_config(empty_pin, 18080) is None

    bad = sb.build_singbox_config(_cfg("tuic", "no-colon-token"), 18080)
    assert bad is None
    # A v4 opaque token containing ':' but no UUID head is not expressible.
    opaque = sb.build_singbox_config(_cfg("tuic", "deadbeef:password"), 18080)
    assert opaque is None
    invalid_cc = _cfg("tuic", "11111111-1111-4111-8111-111111111111:password")
    invalid_cc.congestion_control = "invalid"
    assert sb.build_singbox_config(invalid_cc, 18080) is None
    invalid_urm = _cfg("tuic", "11111111-1111-4111-8111-111111111111:password")
    invalid_urm.udp_relay_mode = "invalid"
    assert sb.build_singbox_config(invalid_urm, 18080) is None


#: A real-shaped v4 UUID; a v5 credential is ``<uuid>:<password>``.
_TUIC_UUID = "11111111-1111-4111-8111-111111111111"


@pytest.mark.parametrize(
    "userinfo",
    [
        f"{_TUIC_UUID}:%20pass",  # leading space in the password half
        f"{_TUIC_UUID}:pa%20ss",  # interior space
        f"{_TUIC_UUID}:pa%09ss",  # interior tab
        f"{_TUIC_UUID}:a:b",  # a colon inside the password half
        f"{_TUIC_UUID}:%2Dpass",  # percent-encoded dash
        f"{_TUIC_UUID}:p%40ss%2Fword",  # percent-encoded @ and /
    ],
)
def test_tuic_probe_dials_the_parsed_credential_verbatim(userinfo: str) -> None:
    """The probe must send the credential the parser stored, untouched.

    ``TuicParser`` percent-decodes and strips the credential ONCE; every
    consumer then uses that value verbatim. The probe used to strip the
    password half a second time, which rewrote a real credential (a password
    whose first character is a space authenticates as something else) while the
    Clash twin — and the base64 link subscribers receive — carried the correct
    one. Same parsed value, same rule, all three: the rule itself lives in
    :func:`src.parsers.base.parse_tuic_credential`.
    """
    from src.parsers.tuic import TuicParser

    cfg = TuicParser().parse(f"tuic://{userinfo}@real-server.net:443")
    assert cfg is not None
    stored_uuid, _, stored_password = cfg.uuid_or_password.partition(":")
    assert stored_password  # non-empty: the parser rejects a blank one

    out = sb.build_singbox_config(cfg, 18080)
    assert out is not None, "a v5 credential must be expressible as a v5 pair"
    vpn = out["outbounds"][0]
    assert vpn["uuid"] == stored_uuid
    assert vpn["password"] == stored_password

    # Same parsed credential, same values in the Clash twin.
    from src.aggregator.clash import config_to_clash_proxy

    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["uuid"] == vpn["uuid"]
    assert proxy["password"] == vpn["password"]


@pytest.mark.parametrize(
    "credential",
    [
        "opaque-token",  # plain v4 token
        "deadbeef:password",  # v4 token that contains ':'
        "not-a-uuid:password",  # a non-UUID head is not a v5 pair
        f"{_TUIC_UUID}:",  # blank password half
    ],
)
def test_tuic_probe_refuses_a_credential_it_cannot_express(credential: str) -> None:
    """A v4 token is not expressible in a sing-box v5 outbound — fail closed.

    sing-box has no v4 TUIC outbound here, and re-splitting the token on ``:``
    would invent a uuid/password pair the server never issued. The config is
    reported unsupported instead of probed with a credential the Clash twin
    never publishes.
    """
    cfg = _cfg("tuic", credential)
    assert sb.build_singbox_config(cfg, 18080) is None
    assert not sb.is_singbox_supported(cfg)

    from src.parsers.base import parse_tuic_credential

    parsed = parse_tuic_credential(credential)
    if parsed is not None and not parsed.is_v5:
        # The Clash twin can still express it — as one opaque token, verbatim.
        from src.aggregator.clash import config_to_clash_proxy

        proxy = config_to_clash_proxy(cfg, set())
        assert proxy is not None
        assert proxy["token"] == parsed.secret
        assert "password" not in proxy


def test_build_singbox_config_unsupported() -> None:
    assert sb.build_singbox_config(_cfg("vless"), 18080) is None


@pytest.mark.parametrize("port", [0, 70000, True, "bad", 443.5])
def test_build_singbox_config_rejects_invalid_port(port: object) -> None:
    cfg = _cfg("hysteria2")
    cfg.port = port
    assert sb.build_singbox_config(cfg, 18080) is None


def test_build_singbox_config_sni_and_alpn() -> None:
    out = sb.build_singbox_config(
        _cfg("hysteria2", sni="example.com", alpn="h3"), 18080
    )
    assert out is not None
    tls = out["outbounds"][0]["tls"]
    assert tls["server_name"] == "example.com"
    assert tls["alpn"] == ["h3"]


def test_build_singbox_config_preserves_tls_and_hopping_semantics() -> None:
    pin = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    pinned = Config(
        "hysteria2",
        "203.0.113.10",
        443,
        "secret",
        tls_insecure=False,
        certificate_pin=pin,
        hopping_port_range="443-500,8443",
    )
    assert sb.build_singbox_config(pinned, 18080) is None
    secure = Config(
        "hysteria2",
        "203.0.113.10",
        443,
        "secret",
        tls_insecure=False,
        hopping_port_range="443-500,8443",
    )
    out = sb.build_singbox_config(secure, 18080)
    assert out is not None
    vpn = out["outbounds"][0]
    assert "server_port" not in vpn
    assert vpn["server_ports"] == ["443:500", "8443:8443"]
    assert vpn["tls"]["insecure"] is False
    # An explicit verification bypass is unsupported here, exactly as in the
    # Xray probe (INSECURE_L3_POLICY): a config that asks not to check the
    # certificate is not one this pipeline will dial, let alone mark alive.
    insecure = Config(
        "hysteria2",
        "203.0.113.10",
        443,
        "secret",
        tls_insecure=True,
    )
    assert sb.build_singbox_config(insecure, 18080) is None
    # No config this builder emits can turn verification off.
    for probe_cfg in (secure, Config("hysteria2", "203.0.113.10", 443, "s")):
        built = sb.build_singbox_config(probe_cfg, 18080)
        assert built is not None
        assert built["outbounds"][0]["tls"]["insecure"] is False
    assert sb._hysteria_server_ports("443,500-600") == ["443:443", "500:600"]
    assert sb._hysteria_server_ports("600-500") is None
    assert sb._hysteria_server_ports("443,,500") is None
    assert sb._hysteria_server_ports("0443-00443") == ["443:443"]
    assert sb._hysteria_server_ports(443) is None


def test_build_singbox_config_pinned_address_keeps_sni() -> None:
    """pinned_address replaces the connect address; the hostname stays in SNI."""
    cfg = _cfg("hysteria2", sni="example.com")
    out = sb.build_singbox_config(cfg, 18080, pinned_address="203.0.113.9")
    assert out is not None
    vpn = out["outbounds"][0]
    assert vpn["server"] == "203.0.113.9"
    assert vpn["tls"]["server_name"] == "example.com"
    # Without a pin the config address is used as-is.
    direct = sb.build_singbox_config(cfg, 18080)
    assert direct is not None
    assert direct["outbounds"][0]["server"] == "203.0.113.10"


def test_build_singbox_config_forwards_obfs() -> None:
    """Salamander obfuscation must reach the sing-box outbound."""
    cfg = Config(
        "hysteria2",
        "203.0.113.10",
        443,
        "secret",
        obfs="salamander",
        obfs_password="obfs-secret",
    )
    out = sb.build_singbox_config(cfg, 18080)
    assert out is not None
    vpn = out["outbounds"][0]
    assert vpn["obfs"] == {
        "type": "salamander",
        "password": "obfs-secret",
    }
    assert "obfs_password" not in vpn
    missing_password = Config(
        "hysteria2",
        "203.0.113.10",
        443,
        "secret",
        obfs="salamander",
    )
    assert sb.build_singbox_config(missing_password, 18080) is None


def test_build_singbox_config_dial_proxy() -> None:
    out = sb.build_singbox_config(
        _cfg("hysteria2"), 18080, dial_proxy_url="socks5://1.2.3.4:1080"
    )
    assert out is not None
    tags = {o["tag"] for o in out["outbounds"]}
    assert {"vpn", "dial-proxy"} <= tags
    assert out["outbounds"][0]["detour"] == "dial-proxy"


def test_build_singbox_config_dial_proxy_invalid() -> None:
    assert (
        sb.build_singbox_config(
            _cfg("hysteria2"), 18080, dial_proxy_url="ftp://1.2.3.4:1080"
        )
        is None
    )
    assert (
        sb.build_singbox_config(
            _cfg("hysteria2"), 18080, dial_proxy_url="socks5://bad:port"
        )
        is None
    )


def test_socks_dial_proxy_valid_and_invalid() -> None:
    assert sb._socks_dial_proxy("socks5://1.2.3.4:1080") == {
        "tag": "dial-proxy",
        "type": "socks",
        "version": "5",
        "server": "1.2.3.4",
        "server_port": 1080,
    }
    # http proxies are dialled too (parity with xray_probe._proxy_outbound):
    # rejecting them made every QUIC probe behind an http proxy fail.
    assert sb._socks_dial_proxy("http://1.2.3.4:8080") == {
        "tag": "dial-proxy",
        "type": "http",
        "server": "1.2.3.4",
        "server_port": 8080,
    }
    assert sb._socks_dial_proxy("socks5://bad:port") is None
    assert sb._socks_dial_proxy("ftp://1.2.3.4:21") is None


def test_socks_dial_proxy_forwards_credentials() -> None:
    # Credentials used to be dropped: an authenticated pool entry was dialled
    # anonymously, so every hysteria2/tuic config behind it recorded dead.
    assert sb._socks_dial_proxy("socks5://user:p%40ss@1.2.3.4:1080") == {
        "tag": "dial-proxy",
        "type": "socks",
        "version": "5",
        "server": "1.2.3.4",
        "server_port": 1080,
        "username": "user",
        "password": "p@ss",
    }


def test_find_singbox_executable_none(monkeypatch) -> None:
    monkeypatch.delenv("SINGBOX_EXECUTABLE", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert sb.find_singbox_executable() is None
    assert sb.find_singbox_executable("C:\\nonexistent\\sing-box.exe") is None


def test_find_singbox_executable_explicit(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("SINGBOX_EXECUTABLE", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    fake = tmp_path / "sing-box.exe"
    fake.write_text("")
    assert sb.find_singbox_executable(str(fake)) == str(fake)


def test_find_singbox_executable_rejects_directory(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SINGBOX_EXECUTABLE", str(tmp_path))
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert sb.find_singbox_executable() is None


def test_find_singbox_executable_env(tmp_path, monkeypatch) -> None:
    fake = tmp_path / "sing-box.exe"
    fake.write_text("")
    monkeypatch.setenv("SINGBOX_EXECUTABLE", str(fake))
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert sb.find_singbox_executable() == str(fake)


def test_find_singbox_executable_from_path(tmp_path, monkeypatch) -> None:
    """A sing-box discovered via shutil.which is returned."""
    monkeypatch.delenv("SINGBOX_EXECUTABLE", raising=False)
    found = tmp_path / "sing-box.exe"
    monkeypatch.setattr(shutil, "which", lambda name: str(found))
    assert sb.find_singbox_executable() == str(found)


def test_find_singbox_executable_rejects_drive_relative(monkeypatch) -> None:
    """``C:sing-box.exe`` resolves against the current directory — the same
    rooted-path guard the Xray lookup uses must reject it."""
    monkeypatch.delenv("SINGBOX_EXECUTABLE", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: "C:sing-box.exe")
    assert sb.find_singbox_executable() is None


class _DummySingboxProc:
    returncode = None

    def terminate(self) -> None:
        self.returncode = 0

    async def wait(self) -> None:
        return None

    def kill(self) -> None:
        self.returncode = -9


def _patch_singbox_subprocess(
    monkeypatch, status: int = 204, body: str = "ip=203.0.113.10\n"
) -> AsyncMock:
    monkeypatch.setattr(sb, "_free_local_port", lambda *a, **k: 18080)
    monkeypatch.setattr(sb, "_wait_for_port", AsyncMock(return_value=True))
    spawn = AsyncMock(return_value=_DummySingboxProc())
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)

    async def _probe(*, socks_port: int, probe_url: str, timeout: float, **_kw):
        return (status, body)

    monkeypatch.setattr(sb, "_https_probe_response", _probe)
    return spawn


async def test_singbox_probe_check_success(monkeypatch) -> None:
    spawn = _patch_singbox_subprocess(monkeypatch, status=204, body="ip=203.0.113.10\n")
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    result = await sb.singbox_probe_check(
        cfg, singbox_path="/usr/bin/sing-box", min_probe_successes=1
    )
    assert result is not None
    assert isinstance(result, float)
    assert result >= 0
    spawn_kwargs = spawn.await_args.kwargs
    assert spawn_kwargs["env"] == sb._child_env()
    assert Path(spawn_kwargs["cwd"]).name.startswith("vpnparser-singbox-")


async def test_singbox_child_env_excludes_secrets(monkeypatch) -> None:
    from src.validators.xray_probe import _CHILD_ENV_NAMES

    for name in ("GITHUB_TOKEN", "LLM_API_KEY", "VALIDATOR_PROXY"):
        monkeypatch.setenv(name, "secret")
    spawn = _patch_singbox_subprocess(monkeypatch)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    assert await sb.singbox_probe_check(cfg, singbox_path="/x") is not None
    env = spawn.await_args.kwargs["env"]
    assert set(env).issubset(set(_CHILD_ENV_NAMES))
    assert not {"GITHUB_TOKEN", "LLM_API_KEY", "VALIDATOR_PROXY"} & set(env)


async def test_singbox_probe_check_failure(monkeypatch) -> None:
    _patch_singbox_subprocess(monkeypatch, status=503, body="")
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    result = await sb.singbox_probe_check(
        cfg, singbox_path="/usr/bin/sing-box", min_probe_successes=1
    )
    assert result is None


async def test_singbox_probe_check_blocked_literal() -> None:
    cfg = Config("hysteria2", "127.0.0.1", 443, "secret")
    assert await sb.singbox_probe_check(cfg, singbox_path="/x") is None


async def test_validate_configs_singbox_empty() -> None:
    assert await sb.validate_configs_singbox([], singbox_path="/x") == []


async def test_validate_configs_singbox_marks_alive(monkeypatch) -> None:
    monkeypatch.setattr(
        sb,
        "filter_public_configs",
        AsyncMock(side_effect=lambda configs, **kw: configs),
    )
    monkeypatch.setattr(sb, "singbox_probe_check", AsyncMock(return_value=0.5))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    out = await sb.validate_configs_singbox(
        [cfg], singbox_path="/x", probe_urls=["https://www.gstatic.com/generate_204"]
    )
    assert out == [cfg]
    assert cfg.is_alive is True
    assert cfg.xray_was_checked is True
    assert cfg.latency_ms is not None


async def test_validate_configs_singbox_forwards_verify_probe_tls(monkeypatch) -> None:
    """validate_configs_singbox must pass verify_probe_tls down to the probe."""
    monkeypatch.setattr(
        sb,
        "filter_public_configs",
        AsyncMock(side_effect=lambda configs, **kw: configs),
    )
    mock_check = AsyncMock(return_value=0.5)
    monkeypatch.setattr(sb, "singbox_probe_check", mock_check)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    await sb.validate_configs_singbox(
        [cfg],
        singbox_path="/x",
        probe_urls=["https://www.gstatic.com/generate_204"],
        verify_probe_tls=False,
    )
    assert mock_check.await_args.kwargs.get("verify_probe_tls") is False


async def test_validate_configs_singbox_dead(monkeypatch) -> None:
    monkeypatch.setattr(
        sb,
        "filter_public_configs",
        AsyncMock(side_effect=lambda configs, **kw: configs),
    )
    monkeypatch.setattr(sb, "singbox_probe_check", AsyncMock(return_value=None))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    out = await sb.validate_configs_singbox(
        [cfg], singbox_path="/x", probe_urls=["https://www.gstatic.com/generate_204"]
    )
    assert out == []
    assert cfg.is_alive is False


async def test_validate_configs_singbox_reports_proxy_pool_stats(monkeypatch) -> None:
    """The QUIC stage must fill the same proxy bookkeeping the Xray stage
    writes — reports showed nothing for every hysteria2/tuic config otherwise."""
    monkeypatch.setattr(
        sb,
        "filter_public_configs",
        AsyncMock(side_effect=lambda configs, **kw: configs),
    )
    monkeypatch.setattr(sb, "singbox_probe_check", AsyncMock(return_value=0.5))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    await sb.validate_configs_singbox(
        [cfg],
        singbox_path="/x",
        probe_urls=["https://www.gstatic.com/generate_204"],
        probe_proxy_urls=["socks5://p1:1080", "socks5://p2:1080"],
    )
    # Same numbers xray_probe writes in via-proxy mode: the pool is dialled
    # inside the attempt loop, so there is no separate proxy-success count.
    assert cfg.xray_proxy_successes == 0
    assert cfg.xray_proxy_checks == 2


async def test_validate_configs_singbox_ignores_pool_when_opted_out(
    monkeypatch,
) -> None:
    """probe_via_proxies=False must probe directly, pool URLs notwithstanding.

    The stage resolves ``xray_probe_via_proxies`` plus its per-list override
    and passes the decision down. A list that opted out of foreign-SOCKS
    probing (the whitelist case) would otherwise have every QUIC candidate
    routed through a foreign exit — a false negative by construction — even
    though URLs were still handed over.
    """
    monkeypatch.setattr(
        sb,
        "filter_public_configs",
        AsyncMock(side_effect=lambda configs, **kw: configs),
    )
    mock_check = AsyncMock(return_value=0.5)
    monkeypatch.setattr(sb, "singbox_probe_check", mock_check)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    out = await sb.validate_configs_singbox(
        [cfg],
        singbox_path="/x",
        probe_urls=["https://www.gstatic.com/generate_204"],
        probe_proxy_urls=["socks5://p1:1080", "socks5://p2:1080"],
        probe_via_proxies=False,
    )
    assert out == [cfg]
    assert mock_check.await_args.kwargs.get("dial_proxy_url") is None
    assert cfg.xray_proxy_checks == 0


async def test_validate_configs_singbox_max_alive(monkeypatch) -> None:
    monkeypatch.setattr(
        sb,
        "filter_public_configs",
        AsyncMock(side_effect=lambda configs, **kw: configs),
    )
    monkeypatch.setattr(sb, "singbox_probe_check", AsyncMock(return_value=0.5))
    cfgs = [Config("hysteria2", "93.184.216.34", 443, f"secret{i}") for i in range(3)]
    out = await sb.validate_configs_singbox(
        cfgs,
        singbox_path="/x",
        probe_urls=["https://www.gstatic.com/generate_204"],
        max_alive=2,
    )
    assert len(out) == 2


# ===========================================================================
# singbox_probe_check — guard paths before and around the subprocess
# ===========================================================================


def _patch_probe_prelude(monkeypatch) -> None:
    """Pin the DNS guard and port reservation so no real network is touched."""
    monkeypatch.setattr(
        sb, "resolve_pinned_addresses", AsyncMock(return_value=["93.184.216.34"])
    )
    monkeypatch.setattr(sb, "_free_local_port", lambda *a, **k: 18080)


async def test_singbox_probe_check_skipped_when_dns_pin_fails(monkeypatch) -> None:
    """No validated public address -> no verdict (not dead server)."""
    monkeypatch.setattr(sb, "resolve_pinned_addresses", AsyncMock(return_value=[]))
    spawn = AsyncMock()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(cfg, singbox_path="/x")
    spawn.assert_not_awaited()


async def test_singbox_probe_check_tries_every_pinned_address(monkeypatch) -> None:
    cfg = Config("hysteria2", "dual.example", 443, "secret")
    monkeypatch.setattr(
        sb,
        "resolve_pinned_addresses",
        AsyncMock(return_value=["192.0.2.1", "192.0.2.2"]),
    )
    monkeypatch.setattr(sb, "_free_local_port", lambda *a, **k: 18080)
    captured: list[str | None] = []

    def _build(_cfg, _port, *, pinned_address=None, **_kwargs):
        captured.append(pinned_address)
        return {"outbounds": []}

    monkeypatch.setattr(sb, "build_singbox_config", _build)
    monkeypatch.setattr(sb, "_wait_for_port", AsyncMock(return_value=True))
    monkeypatch.setattr(
        asyncio,
        "create_subprocess_exec",
        AsyncMock(side_effect=lambda *_args, **_kwargs: _DummySingboxProc()),
    )
    probe = AsyncMock(side_effect=[(503, ""), (204, "")])
    monkeypatch.setattr(sb, "_https_probe_response", probe)
    result = await sb.singbox_probe_check(
        cfg,
        singbox_path="/x",
        per_config_timeout=1.0,
    )
    assert result is not None
    assert captured == ["192.0.2.1", "192.0.2.2"]
    assert probe.await_count == 2


async def test_singbox_probe_check_port_reservation_os_error(monkeypatch) -> None:
    """OSError while reserving the local SOCKS port -> no verdict."""

    def _raise(*_a, **_k):
        raise OSError("no free ports")

    monkeypatch.setattr(
        sb, "resolve_pinned_addresses", AsyncMock(return_value=["93.184.216.34"])
    )
    monkeypatch.setattr(sb, "_free_local_port", _raise)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(cfg, singbox_path="/x")


async def test_singbox_probe_check_unsupported_protocol(monkeypatch) -> None:
    """A config sing-box cannot express is no verdict (not dead)."""
    _patch_probe_prelude(monkeypatch)
    spawn = AsyncMock()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    cfg = Config("vless", "93.184.216.34", 443, "uuid")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(cfg, singbox_path="/x", pin_address=False)
    spawn.assert_not_awaited()


async def test_singbox_probe_check_subprocess_os_error(monkeypatch) -> None:
    """A missing sing-box binary is no verdict, not a crash."""
    _patch_probe_prelude(monkeypatch)
    monkeypatch.setattr(
        asyncio,
        "create_subprocess_exec",
        AsyncMock(side_effect=OSError("binary missing")),
    )
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(cfg, singbox_path="/x")


async def test_singbox_probe_check_startup_port_never_ready(monkeypatch) -> None:
    """_wait_for_port False -> no verdict; the process is still torn down."""
    _patch_probe_prelude(monkeypatch)
    proc = _DummySingboxProc()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=proc))
    monkeypatch.setattr(sb, "_wait_for_port", AsyncMock(return_value=False))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(cfg, singbox_path="/x")
    assert proc.returncode == 0


async def test_singbox_startup_failure_is_not_retried_per_address(monkeypatch) -> None:
    monkeypatch.setattr(
        sb,
        "resolve_pinned_addresses",
        AsyncMock(return_value=["192.0.2.1", "192.0.2.2"]),
    )
    monkeypatch.setattr(sb, "_free_local_port", lambda *a, **k: 18080)
    monkeypatch.setattr(sb, "_wait_for_port", AsyncMock(return_value=False))
    spawn = AsyncMock(return_value=_DummySingboxProc())
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    cfg = Config("hysteria2", "dual.example", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(cfg, singbox_path="/x")
    assert spawn.await_count == 1


async def test_singbox_probe_check_second_success_reaches_required(monkeypatch) -> None:
    """min_probe_successes=2: the first success must not short-circuit."""
    _patch_singbox_subprocess(monkeypatch, status=204, body="ip=93.184.216.34\n")
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    result = await sb.singbox_probe_check(
        cfg,
        singbox_path="/usr/bin/sing-box",
        probe_urls=["https://a.example/204", "https://b.example/204"],
        min_probe_successes=2,
    )
    assert result is not None


async def test_singbox_probe_check_consecutive_full_timeouts_bail(monkeypatch) -> None:
    """Two probes that burn the whole timeout in a row abort the probe.

    They also leave the config unjudged: no URL ever answered, so a dead mark
    would be a verdict the exchange never supported.
    """
    _patch_singbox_subprocess(monkeypatch, status=503, body="")
    # probe_started/elapsed pairs: 100s elapsed on both probes >= 0.9 * 12s.
    monkeypatch.setattr(sb, "time", ScriptedClock(monotonic=[0.0, 100.0, 100.0, 200.0]))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(
            cfg,
            singbox_path="/usr/bin/sing-box",
            probe_urls=["https://a.example/204", "https://b.example/204"],
        )


async def test_singbox_probe_check_without_probe_urls(monkeypatch) -> None:
    """No usable probe targets -> nothing to probe, None verdict."""
    _patch_probe_prelude(monkeypatch)
    monkeypatch.setattr(sb, "_normalize_probe_urls", lambda *a, **k: [])
    monkeypatch.setattr(
        asyncio,
        "create_subprocess_exec",
        AsyncMock(return_value=_DummySingboxProc()),
    )
    monkeypatch.setattr(sb, "_wait_for_port", AsyncMock(return_value=True))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    assert await sb.singbox_probe_check(cfg, singbox_path="/x") is None


class _GraceTimeoutProc:
    """wait() raises TimeoutError: the grace wait expires, kill must follow."""

    def __init__(self) -> None:
        self.returncode: int | None = None

    def terminate(self) -> None:
        pass

    def kill(self) -> None:
        self.returncode = -9

    async def wait(self) -> None:
        raise TimeoutError


class _CancelledGraceProc:
    """wait() raises CancelledError, then wait() succeeds: the stage-shutdown
    cancellation must not skip the kill, and the kill is awaited before the
    original cancellation is re-raised."""

    def __init__(self) -> None:
        self.returncode: int | None = None
        self._waits = 0

    def terminate(self) -> None:
        pass

    def kill(self) -> None:
        self.returncode = -9

    async def wait(self) -> None:
        self._waits += 1
        if self._waits == 1:
            raise asyncio.CancelledError


async def test_singbox_probe_check_kills_after_grace_timeout(monkeypatch) -> None:
    """A process surviving the 2s terminate grace window is killed."""
    _patch_probe_prelude(monkeypatch)
    proc = _GraceTimeoutProc()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=proc))
    monkeypatch.setattr(sb, "_wait_for_port", AsyncMock(return_value=True))
    monkeypatch.setattr(sb, "_https_probe_response", AsyncMock(return_value=(204, "")))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    result = await sb.singbox_probe_check(cfg, singbox_path="/usr/bin/sing-box")
    assert result is not None
    assert proc.returncode == -9


async def test_singbox_probe_check_kills_on_cancelled_grace_wait(monkeypatch) -> None:
    """A second cancellation during the grace wait still kills the process."""
    _patch_probe_prelude(monkeypatch)
    proc = _CancelledGraceProc()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=proc))
    monkeypatch.setattr(sb, "_wait_for_port", AsyncMock(return_value=True))
    monkeypatch.setattr(sb, "_https_probe_response", AsyncMock(return_value=(204, "")))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(asyncio.CancelledError):
        await sb.singbox_probe_check(cfg, singbox_path="/usr/bin/sing-box")
    assert proc.returncode == -9


# ===========================================================================
# validate_configs_singbox — early-stop race, cancellation bookkeeping
# ===========================================================================


def _patch_validate_prelude(monkeypatch) -> None:
    """Skip the network-facing public-address filter, pass configs through."""
    monkeypatch.setattr(
        sb,
        "filter_public_configs",
        AsyncMock(side_effect=lambda configs, **kw: configs),
    )


async def test_validate_configs_singbox_all_filtered_out(monkeypatch) -> None:
    """A batch the guard rejects entirely -> no probes, empty result."""
    monkeypatch.setattr(sb, "filter_public_configs", AsyncMock(return_value=[]))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    assert await sb.validate_configs_singbox([cfg], singbox_path="/x") == []


async def test_validate_configs_singbox_stop_event_after_semaphore(monkeypatch) -> None:
    """A task queued on the semaphore exits at its post-acquire event check."""
    _patch_validate_prelude(monkeypatch)

    async def fake_probe(_cfg, **_kw):
        await asyncio.sleep(0.01)
        return 0.5

    monkeypatch.setattr(sb, "singbox_probe_check", fake_probe)
    cfgs = [Config("hysteria2", "93.184.216.34", 443, f"secret{i}") for i in range(3)]
    out = await sb.validate_configs_singbox(
        cfgs, singbox_path="/x", concurrency=1, max_alive=1
    )
    assert out == [cfgs[0]]
    # It observed the stop event before recording any bookkeeping.
    assert cfgs[1].xray_was_checked is False
    assert cfgs[1].is_alive is None


async def test_validate_configs_singbox_cancels_pending_tasks(monkeypatch) -> None:
    """max_alive stop cancels the still-probing task and resets its flags.

    The first config's probe finishes quickly; the second is still sleeping
    when the stop event fires, so the stage must cancel it (its port and
    subprocess with it) instead of waiting.
    """
    _patch_validate_prelude(monkeypatch)

    async def fake_probe(cfg, **_kw):
        if cfg.address == "slow.example":
            await asyncio.sleep(0.05)
        else:
            await asyncio.sleep(0.01)
        return 0.5

    monkeypatch.setattr(sb, "singbox_probe_check", fake_probe)
    fast = Config("hysteria2", "fast.example", 443, "secret")
    slow = Config("hysteria2", "slow.example", 443, "secret")
    queued = Config("hysteria2", "queued.example", 443, "secret")
    out = await sb.validate_configs_singbox(
        [fast, slow, queued], singbox_path="/x", concurrency=2, max_alive=1
    )
    assert out == [fast]
    # Cancelled mid-probe: the bookkeeping flag is reset via the result scan.
    assert slow.xray_was_checked is False
    assert slow.is_alive is None
    # The queued task observed the stop event at the semaphore check instead.
    assert queued.xray_was_checked is False
    assert queued.is_alive is None


async def test_validate_configs_singbox_exception_results_logged(
    monkeypatch, caplog
) -> None:
    """A probe that raises must reset the config's bookkeeping and log."""
    _patch_validate_prelude(monkeypatch)

    async def fake_probe(cfg, **_kw):
        if cfg.address == "boom.example":
            raise RuntimeError("probe exploded")
        return 0.5

    monkeypatch.setattr(sb, "singbox_probe_check", fake_probe)
    bad = Config("hysteria2", "boom.example", 443, "secret")
    good = Config("hysteria2", "93.184.216.34", 443, "secret")
    out = await sb.validate_configs_singbox([bad, good], singbox_path="/x")
    assert out == [good]
    assert bad.is_alive is None
    assert bad.xray_was_checked is False
    assert "raised RuntimeError" in caplog.text


async def _racy_wait(fs, *, return_when=None):
    """Simulate the watcher finishing without the stop event (the race the
    post-wait guard covers): await the gather, then cancel the watcher."""
    gather_task, done_task = fs
    await gather_task
    done_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await done_task
    return ({done_task}, set())


async def test_validate_configs_singbox_done_watcher_race(monkeypatch) -> None:
    """A completed watcher with the event unset still sets the event."""
    _patch_validate_prelude(monkeypatch)
    monkeypatch.setattr(sb, "singbox_probe_check", AsyncMock(return_value=0.5))
    monkeypatch.setattr(asyncio, "wait", _racy_wait)
    cfgs = [Config("hysteria2", "93.184.216.34", 443, f"secret{i}") for i in range(3)]
    out = await sb.validate_configs_singbox(cfgs, singbox_path="/x", max_alive=5)
    assert out == cfgs


async def test_validate_configs_singbox_attempt_loop_stops_on_event(
    monkeypatch,
) -> None:
    """A first success below min_attempt_successes continues the attempt loop;
    the next iteration bails once the stop event fires mid-attempts."""
    _patch_validate_prelude(monkeypatch)
    gate = asyncio.Event()
    calls: dict[str, int] = {}

    async def fake_probe(cfg, **_kw):
        n = calls.get(cfg.address, 0) + 1
        calls[cfg.address] = n
        if cfg.address == "fast.example":
            if n == 1:
                await asyncio.sleep(0)  # let the slow task enter its attempt
                return 0.5
            gate.set()  # unblock slow; the stop event lands right after
            return 0.5
        await gate.wait()  # slow sits inside its first attempt until then
        return 0.5

    monkeypatch.setattr(sb, "singbox_probe_check", fake_probe)
    fast = Config("hysteria2", "fast.example", 443, "secret")
    slow = Config("hysteria2", "slow.example", 443, "secret")
    out = await sb.validate_configs_singbox(
        [fast, slow],
        singbox_path="/x",
        attempts_per_config=2,
        min_attempt_successes=2,
        concurrency=2,
        max_alive=1,
    )
    assert out == [fast]
    assert slow.is_alive is None
    assert slow.xray_was_checked is False


async def test_validate_configs_singbox_trims_alive_overshoot(monkeypatch) -> None:
    """Tasks past the stop check can overshoot the cap; the list is trimmed."""
    _patch_validate_prelude(monkeypatch)

    async def fake_probe(_cfg, **_kw):
        await asyncio.sleep(0)
        return 0.5

    monkeypatch.setattr(sb, "singbox_probe_check", fake_probe)
    cfgs = [Config("hysteria2", "93.184.216.34", 443, f"secret{i}") for i in range(2)]
    out = await sb.validate_configs_singbox(
        cfgs, singbox_path="/x", concurrency=2, max_alive=1
    )
    assert len(out) == 1
    assert out[0] is cfgs[0]


class TestTuicCongestionControl:
    """tuic links carry their own congestion control; the probe must honour it."""

    def test_stored_cc_is_used(self) -> None:
        from src.parsers.tuic import TuicParser

        cfg = TuicParser().parse(
            "tuic://11111111-1111-4111-8111-111111111111:pw@a.com:443?sni=s&congestion_control=cubic#T",
        )
        assert cfg is not None and cfg.congestion_control == "cubic"
        config = sb.build_singbox_config(cfg, 18080)
        assert config["outbounds"][0]["congestion_control"] == "cubic"

    def test_missing_cc_defaults_to_cubic(self) -> None:
        from src.parsers.tuic import TuicParser

        cfg = TuicParser().parse(
            "tuic://11111111-1111-4111-8111-111111111111:pw@a.com:443?sni=s#T"
        )
        assert cfg is not None and cfg.congestion_control is None
        config = sb.build_singbox_config(cfg, 18080)
        assert config["outbounds"][0]["congestion_control"] == "cubic"


def test_socks_dial_proxy_http_uses_its_default_port() -> None:
    assert sb._socks_dial_proxy("http://1.2.3.4") == {
        "tag": "dial-proxy",
        "type": "http",
        "server": "1.2.3.4",
        "server_port": 8080,
    }


def test_build_singbox_config_protocol_specific_fields() -> None:
    anytls = sb.build_singbox_config(
        Config(
            "anytls",
            "203.0.113.10",
            443,
            "password",
            sni="any.example",
            alpn="h2;h3",
        ),
        18080,
    )
    assert anytls is not None
    assert anytls["outbounds"][0]["password"] == "password"
    assert anytls["outbounds"][0]["tls"]["server_name"] == "any.example"
    assert anytls["outbounds"][0]["tls"]["alpn"] == ["h2", "h3"]
    assert anytls["outbounds"][0]["tls"]["insecure"] is False
    # The same AnyTLS link with an explicit bypass is unsupported, not dialed
    # with verification off (see INSECURE_L3_POLICY).
    assert (
        sb.build_singbox_config(
            Config(
                "anytls",
                "203.0.113.10",
                443,
                "password",
                tls_insecure=True,
            ),
            18080,
        )
        is None
    )

    shadowtls_v1 = sb.build_singbox_config(
        Config("shadowtls", "203.0.113.10", 443, "", shadowtls_version=1),
        18080,
    )
    shadowtls_v2 = sb.build_singbox_config(
        Config(
            "shadowtls",
            "203.0.113.10",
            443,
            "password",
            shadowtls_version=2,
        ),
        18080,
    )
    assert shadowtls_v1 is not None
    assert shadowtls_v2 is not None
    assert shadowtls_v1["outbounds"][0]["version"] == 1
    assert shadowtls_v2["outbounds"][0]["password"] == "password"

    tuic = sb.build_singbox_config(
        Config(
            "tuic",
            "203.0.113.10",
            443,
            "11111111-1111-4111-8111-111111111111:password",
            congestion_control="new_reno",
            udp_relay_mode="quic",
        ),
        18080,
    )
    assert tuic is not None
    assert tuic["outbounds"][0]["uuid"] == ("11111111-1111-4111-8111-111111111111")
    assert tuic["outbounds"][0]["congestion_control"] == "new_reno"
    assert tuic["outbounds"][0]["udp_relay_mode"] == "quic"


def test_build_singbox_config_rejects_invalid_protocol_extensions() -> None:
    bad_hopping = _cfg("hysteria2")
    bad_hopping.hopping_port_range = "443-500-600"
    assert sb.build_singbox_config(bad_hopping, 18080) is None

    bad_obfs = _cfg("hysteria2")
    bad_obfs.obfs = "unknown"
    bad_obfs.obfs_password = "secret"
    assert sb.build_singbox_config(bad_obfs, 18080) is None

    bad_shadowtls = Config(
        "shadowtls", "203.0.113.10", 443, "password", shadowtls_version=4
    )
    assert sb.build_singbox_config(bad_shadowtls, 18080) is None

    empty_shadowtls = Config("shadowtls", "203.0.113.10", 443, "", shadowtls_version=2)
    assert sb.build_singbox_config(empty_shadowtls, 18080) is None


def test_find_singbox_executable_uses_project_root_for_relative_path(
    tmp_path, monkeypatch
) -> None:
    binary = tmp_path / "bin" / "sing-box.exe"
    binary.parent.mkdir()
    binary.write_text("", encoding="utf-8")
    monkeypatch.setenv("VPNPARSER_PROJECT_ROOT", str(tmp_path))
    monkeypatch.setenv("SINGBOX_EXECUTABLE", "bin/sing-box.exe")
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    assert sb.find_singbox_executable() == str(binary)


async def test_singbox_probe_check_returns_none_after_all_pinned_addresses(
    monkeypatch,
) -> None:
    cfg = Config("hysteria2", "dual.example", 443, "secret")
    pinned = AsyncMock(return_value=["192.0.2.1", "192.0.2.2"])
    probe = AsyncMock(side_effect=[None, None])
    monkeypatch.setattr(sb, "resolve_pinned_addresses", pinned)
    monkeypatch.setattr(sb, "_singbox_probe_pinned", probe)
    assert await sb.singbox_probe_check(cfg, singbox_path="/x") is None
    assert pinned.await_count == 1
    assert [call.kwargs["pinned_address"] for call in probe.await_args_list] == [
        "192.0.2.1",
        "192.0.2.2",
    ]


async def test_singbox_probe_check_per_config_timeout_is_no_verdict(
    monkeypatch,
) -> None:
    async def _slow_body(*_args: object, **_kwargs: object) -> None:
        await asyncio.sleep(1)

    monkeypatch.setattr(sb, "_singbox_probe_check_body", _slow_body)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(cfg, singbox_path="/x", per_config_timeout=0.001)


async def test_validate_configs_singbox_attempts_share_one_ceiling(
    monkeypatch, isolated_probe_tempdir: Path
) -> None:
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    clock = ManualClock()
    budgets: list[float] = []
    work = iter((3.0, 1.5, 0.25, 0.25))

    async def fake_check(_cfg: Config, **kwargs: object) -> None:
        budget = kwargs["per_config_timeout"]
        assert isinstance(budget, float)
        budgets.append(budget)
        clock.advance(next(work))

    _patch_validate_prelude(monkeypatch)
    monkeypatch.setattr(sb, "time", clock)
    monkeypatch.setattr(sb, "singbox_probe_check", fake_check)

    result = await sb.validate_configs_singbox(
        [cfg],
        singbox_path="/x",
        attempts_per_config=5,
        min_attempt_successes=1,
        per_config_timeout=5.0,
    )

    assert result == []
    assert budgets == pytest.approx([5.0, 2.0, 0.5, 0.25])
    assert clock.now == pytest.approx(5.0)
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


def test_log_probe_stderr_reports_startup_output(caplog) -> None:
    class _File:
        def seek(self, _offset: int) -> None:
            return None

        def read(self, _size: int) -> bytes:
            return b"invalid config\n"

    with caplog.at_level("WARNING"):
        sb._log_probe_stderr(_File(), tool="sing-box")
    assert "invalid config" in caplog.text


async def test_singbox_probe_detects_process_exit_during_probe(monkeypatch) -> None:
    proc = _DummySingboxProc()
    proc.returncode = 1
    monkeypatch.setattr(
        sb,
        "resolve_pinned_addresses",
        AsyncMock(return_value=["93.184.216.34"]),
    )
    monkeypatch.setattr(sb, "_free_local_port", lambda: 18080)
    monkeypatch.setattr(sb, "_wait_for_port", AsyncMock(return_value=True))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=proc))
    monkeypatch.setattr(sb, "_https_probe_response", AsyncMock(return_value=(204, "")))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(cfg, singbox_path="/x")


async def test_validate_configs_singbox_records_no_verdict_from_probe(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        sb,
        "filter_public_configs",
        AsyncMock(side_effect=lambda configs, **_kwargs: configs),
    )

    async def _probe(*_args: object, **_kwargs: object) -> None:
        raise sb._NoVerdictError("dns unavailable")

    monkeypatch.setattr(sb, "singbox_probe_check", _probe)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    assert await sb.validate_configs_singbox([cfg], singbox_path="/x") == []
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


async def test_validate_configs_singbox_budget_skips_candidate(
    monkeypatch, isolated_probe_tempdir: Path
) -> None:
    monkeypatch.setattr(
        sb,
        "filter_public_configs",
        AsyncMock(side_effect=lambda configs, **_kwargs: configs),
    )
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    assert (
        await sb.validate_configs_singbox([cfg], singbox_path="/x", deadline=0.0) == []
    )
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


# ===========================================================================
# Probe temp isolation — this stage runs the same stale-dir sweep
# ===========================================================================


async def test_validate_configs_singbox_sweep_stays_inside_the_autouse_root(
    monkeypatch,
    tmp_path: Path,
    probe_temp_sandbox: Path,
) -> None:
    """The sing-box stage gets the autouse temp root without being asked for it.

    ``validate_configs_singbox`` runs the same ``_sweep_stale_probe_dirs`` as
    the Xray stage on its worker thread, so it carries the same risk: while the
    pin was opt-in, a ``validate_configs_*`` test that did not name the fixture
    swept the machine's real ``%TEMP%``. This test names no isolation fixture.

    The sentinel is planted in the session sandbox — the root a higher-scoped
    fixture is pinned at, standing in for the real ``%TEMP%`` — so nothing
    outside the test session's own temp tree is ever written to or deleted from.
    """
    _patch_validate_prelude(monkeypatch)
    stale = time.time() - 3600
    sentinel = probe_temp_sandbox / "vpnparser-singbox-autouse-sentinel"
    mine = tmp_path / "vpnparser-singbox-mine"
    try:
        for directory in (sentinel, mine):
            directory.mkdir(exist_ok=True)
            (directory / "config.json").write_text("{}", encoding="utf-8")
            os.utime(directory, (stale, stale))

        assert Path(tempfile.gettempdir()) == tmp_path
        assert Path(tempfile.gettempdir()) != real_system_tempdir()
        cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
        assert (
            await sb.validate_configs_singbox([cfg], singbox_path="/x", deadline=0.0)
            == []
        )

        # The sweep did run for real — this test's own stale dir is gone and the
        # one in the shared sandbox root is untouched.
        assert not mine.exists(), "a test's own leftover must still be reclaimed"
        assert sentinel.exists(), "a test run swept outside its own temp root"
    finally:
        # The sandbox is shared with the higher-scoped fixtures: leaving a stale
        # dir there would widen the next test's enumeration set.
        shutil.rmtree(sentinel, ignore_errors=True)


# ===========================================================================
# Probe hardening regressions (mirrors the Xray probe's own suite)
# ===========================================================================


class _ZombieSingboxProc:
    """A child that never records an exit code: termination stays ambiguous."""

    def __init__(self) -> None:
        self.returncode: int | None = None
        self.killed = False

    def terminate(self) -> None:
        pass

    def kill(self) -> None:
        self.killed = True

    async def wait(self) -> None:
        raise OSError("transport closed")


def _patch_singbox_probe_spawn(monkeypatch, proc: object) -> None:
    """Fake child + a port reservation that mirrors the real allocator."""

    def _reserve() -> int:
        xp._reserved_ports.add(18080)
        return 18080

    monkeypatch.setattr(xp, "_reserved_ports", set())
    monkeypatch.setattr(xp, "_quarantined_ports", {})
    monkeypatch.setattr(sb, "_free_local_port", _reserve)
    monkeypatch.setattr(sb, "_wait_for_port", AsyncMock(return_value=True))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=proc))


async def test_singbox_keeps_the_port_reserved_when_the_kill_is_unconfirmed(
    monkeypatch,
) -> None:
    """The QUIC stage must not hand out a port its child may still hold."""
    proc = _ZombieSingboxProc()
    _patch_singbox_probe_spawn(monkeypatch, proc)
    monkeypatch.setattr(sb, "_https_probe_response", AsyncMock(return_value=(204, "")))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(cfg, singbox_path="/x")
    assert proc.killed is True
    assert xp._reserved_ports == {18080}
    # Quarantined for reclaiming, not leaked: a later reservation re-proves the
    # number before it is handed out again.
    assert xp._quarantined_ports == {18080: None}


async def test_singbox_releases_the_port_when_the_child_is_gone(monkeypatch) -> None:
    """A child that reports its exit code frees the number again."""
    _patch_singbox_probe_spawn(monkeypatch, _DummySingboxProc())
    monkeypatch.setattr(sb, "_https_probe_response", AsyncMock(return_value=(204, "")))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    assert await sb.singbox_probe_check(cfg, singbox_path="/x") is not None
    assert xp._reserved_ports == set()
    assert xp._quarantined_ports == {}


async def test_singbox_logs_both_captured_streams_on_startup_failure(
    monkeypatch,
) -> None:
    """Both streams are read back when the child refuses to come up."""
    _patch_singbox_probe_spawn(monkeypatch, _DummySingboxProc())
    stderr_spy = MagicMock()
    stdout_spy = MagicMock()
    monkeypatch.setattr(sb, "_log_probe_stderr", stderr_spy)
    monkeypatch.setattr(sb, "_log_probe_stdout", stdout_spy)
    monkeypatch.setattr(sb, "_wait_for_port", AsyncMock(return_value=False))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(cfg, singbox_path="/x", startup_timeout=0.1)
    assert stderr_spy.call_count == 1
    assert stdout_spy.call_count == 1
    assert xp._reserved_ports == set()


async def test_singbox_child_streams_are_captured_readable_files(monkeypatch) -> None:
    """The capture handles are read-back files, not DEVNULL."""
    _patch_singbox_probe_spawn(monkeypatch, _DummySingboxProc())
    monkeypatch.setattr(sb, "_https_probe_response", AsyncMock(return_value=(204, "")))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    assert await sb.singbox_probe_check(cfg, singbox_path="/x") is not None
    spawn = asyncio.create_subprocess_exec
    kwargs = spawn.await_args.kwargs
    assert kwargs["stdout"] is not kwargs["stderr"]
    for stream in ("stdout", "stderr"):
        assert kwargs[stream].mode == "rb+"


async def test_singbox_logs_diagnostics_when_the_child_dies_mid_request(
    monkeypatch,
) -> None:
    """A crash between two probe requests is logged before the temp dir goes."""
    proc = _DummySingboxProc()
    _patch_singbox_probe_spawn(monkeypatch, proc)
    stderr_spy = MagicMock()
    stdout_spy = MagicMock()
    monkeypatch.setattr(sb, "_log_probe_stderr", stderr_spy)
    monkeypatch.setattr(sb, "_log_probe_stdout", stdout_spy)

    async def _crash(**_kwargs: object) -> tuple[int, str]:
        proc.returncode = 1
        return (204, "")

    monkeypatch.setattr(sb, "_https_probe_response", _crash)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(cfg, singbox_path="/x")
    assert stderr_spy.call_count == 1
    assert stdout_spy.call_count == 1
    assert xp._reserved_ports == set()


async def test_singbox_timeout_only_failure_is_no_verdict(monkeypatch) -> None:
    """Stalled probe URLs leave the config unjudged, not dead."""
    _patch_singbox_probe_spawn(monkeypatch, _DummySingboxProc())
    monkeypatch.setattr(sb, "_https_probe_response", AsyncMock(return_value=(None, "")))
    # probe_started/elapsed pairs: each URL burns the whole 12s budget.
    monkeypatch.setattr(sb, "time", ScriptedClock(monotonic=[0.0, 100.0, 100.0, 200.0]))
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._NoVerdictError):
        await sb.singbox_probe_check(
            cfg,
            singbox_path="/x",
            probe_urls=["https://a.example/204", "https://b.example/204"],
        )
    assert xp._reserved_ports == set()


async def test_singbox_definitive_failure_stays_dead(monkeypatch) -> None:
    """A fast 503 is evidence, so the config is still marked dead."""
    _patch_singbox_probe_spawn(monkeypatch, _DummySingboxProc())
    monkeypatch.setattr(
        sb,
        "_https_probe_response",
        AsyncMock(side_effect=[(503, ""), (None, ""), (None, "")]),
    )
    # A fast refusal, then two URLs that each burn the whole 12s budget.
    monkeypatch.setattr(
        sb,
        "time",
        ScriptedClock(monotonic=[0.0, 0.1, 0.2, 100.0, 100.1, 200.1]),
    )
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    assert (
        await sb.singbox_probe_check(
            cfg,
            singbox_path="/x",
            probe_urls=[
                "https://a.example/204",
                "https://b.example/204",
                "https://c.example/204",
            ],
        )
        is None
    )
    assert xp._reserved_ports == set()


async def test_validate_singbox_skips_a_malformed_pool_entry(monkeypatch) -> None:
    """A bad pool entry is skipped and the next proxy still gets probed."""
    bad = "socks5://1.2.3.4:notaport"
    good = "socks5://5.6.7.8:1080"
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    used: list[str | None] = []

    async def _probe(_cfg, **kwargs):
        used.append(kwargs["dial_proxy_url"])
        if kwargs["dial_proxy_url"] == bad:
            raise sb._MalformedDialProxyError(bad, "bad port")
        return 0.25

    monkeypatch.setattr(sb, "singbox_probe_check", _probe)
    monkeypatch.setattr(
        sb, "_rotated_proxy_urls_for_config", lambda _cfg, _urls: [bad, good]
    )
    assert await sb.validate_configs_singbox(
        [cfg],
        singbox_path="/x",
        probe_proxy_urls=[bad, good],
        attempts_per_config=2,
    ) == [cfg]
    assert cfg.is_alive is True
    assert used == [bad, good]


async def test_validate_singbox_only_malformed_proxy_is_a_logged_no_verdict(
    monkeypatch,
    caplog,
) -> None:
    """Explicit-only malformed config: a logged no-verdict, not a dead mark."""
    bad = "socks5://1.2.3.4:notaport"
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")

    async def _probe(_cfg, **_kwargs):
        raise sb._MalformedDialProxyError(bad, "bad port")

    monkeypatch.setattr(sb, "singbox_probe_check", _probe)
    with caplog.at_level("WARNING"):
        assert (
            await sb.validate_configs_singbox(
                [cfg],
                singbox_path="/x",
                probe_proxy_urls=[bad],
                attempts_per_config=2,
            )
            == []
        )
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None
    assert "every probe proxy they could use was malformed" in caplog.text


async def test_validate_singbox_every_attempt_malformed_is_a_no_verdict(
    monkeypatch,
) -> None:
    """As many malformed entries as attempts: no verdict, and no dead mark."""
    bad = ["socks5://1.2.3.4:notaport", "socks5://5.6.7.8:badscheme"]
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    tried: list[str | None] = []

    async def _probe(_cfg, **kwargs):
        tried.append(kwargs["dial_proxy_url"])
        raise sb._MalformedDialProxyError(str(kwargs["dial_proxy_url"]), "unusable")

    monkeypatch.setattr(sb, "singbox_probe_check", _probe)
    monkeypatch.setattr(
        sb, "_rotated_proxy_urls_for_config", lambda _cfg, _urls: list(bad)
    )
    assert (
        await sb.validate_configs_singbox(
            [cfg],
            singbox_path="/x",
            probe_proxy_urls=bad,
            attempts_per_config=2,
        )
        == []
    )
    assert tried == bad
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None


async def test_singbox_rejects_a_malformed_dial_proxy_before_spawning(
    monkeypatch,
) -> None:
    """The check happens before a port is reserved and a child is spawned."""
    spawn = AsyncMock()
    monkeypatch.setattr(sb, "_free_local_port", lambda: 18080)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setattr(xp, "_reserved_ports", set())
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    with pytest.raises(sb._MalformedDialProxyError):
        await sb.singbox_probe_check(
            cfg, singbox_path="/x", dial_proxy_url="socks5://1.2.3.4:notaport"
        )
    spawn.assert_not_awaited()
    assert xp._reserved_ports == set()


async def test_singbox_corrupt_proxy_baseline_does_not_crash_stage(monkeypatch) -> None:
    """A non-numeric proxy latency baseline must not abort the sing-box stage.

    Same contract as the Xray/TCP stages: fail closed to zero so the raw
    measurement stands instead of recording no verdict.
    """
    from unittest.mock import patch

    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")

    async def fake_check(_cfg, **_kwargs):
        return 0.4

    with patch("src.validators.singbox_probe.singbox_probe_check", fake_check):
        result = await sb.validate_configs_singbox(
            [cfg],
            singbox_path="/usr/bin/sing-box",
            probe_proxy_urls=["socks5://p1:1080"],
            probe_via_proxies=True,
            proxy_latency_ms={"socks5://p1:1080": "bad"},  # type: ignore[dict-item]
        )
    assert len(result) == 1
    assert cfg.latency_ms == 400.0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reason",
    ["timeout", "dns", "port", "startup", "process_exited", "process_cleanup"],
)
async def test_validate_singbox_retries_retryable_no_verdict_on_next_proxy(
    monkeypatch, reason
) -> None:
    _patch_validate_prelude(monkeypatch)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    proxies = ["socks5://p1:1080", "socks5://p2:1080"]
    used: list[str | None] = []
    offsets: list[int] = []

    async def _probe(_cfg, **kwargs):
        used.append(kwargs["dial_proxy_url"])
        offsets.append(kwargs["pinned_offset"])
        if len(used) == 1:
            if reason == "timeout":
                raise sb._NoVerdictError("stalled", reason="timeout")
            raise sb._NoVerdictError("transient", reason=reason)
        return 0.4

    monkeypatch.setattr(sb, "singbox_probe_check", _probe)
    monkeypatch.setattr(
        sb,
        "_rotated_proxy_urls_for_config",
        lambda _cfg, _urls: list(proxies),
    )
    stats: dict[str, object] = {}
    result = await sb.validate_configs_singbox(
        [cfg],
        singbox_path="/x",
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
async def test_validate_singbox_exhausted_retryable_no_verdict_sets_reason(
    monkeypatch,
) -> None:
    _patch_validate_prelude(monkeypatch)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    probe = AsyncMock(side_effect=sb._NoVerdictError("dns", reason="dns"))
    monkeypatch.setattr(sb, "singbox_probe_check", probe)
    stats: dict[str, object] = {}
    assert (
        await sb.validate_configs_singbox(
            [cfg],
            singbox_path="/x",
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
async def test_validate_singbox_non_retryable_no_verdict_stops_immediately(
    monkeypatch,
) -> None:
    _patch_validate_prelude(monkeypatch)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    probe = AsyncMock(
        side_effect=sb._NoVerdictError("unsupported", reason="unsupported")
    )
    monkeypatch.setattr(sb, "singbox_probe_check", probe)
    stats: dict[str, object] = {}
    assert (
        await sb.validate_configs_singbox(
            [cfg],
            singbox_path="/x",
            attempts_per_config=3,
            stats=stats,
        )
        == []
    )
    assert probe.await_count == 1
    assert cfg.xray_no_verdict_reason == "unsupported"
    assert stats["no_verdict_reasons"] == {"unsupported": 1}


@pytest.mark.asyncio
async def test_validate_singbox_stops_retries_at_stage_deadline(monkeypatch) -> None:
    _patch_validate_prelude(monkeypatch)
    cfg = Config("hysteria2", "93.184.216.34", 443, "secret")
    clock = ManualClock(start=0.0)
    monkeypatch.setattr(sb, "time", clock)
    calls = 0

    async def _probe(_cfg, **_kwargs):
        nonlocal calls
        calls += 1
        clock.advance(2.0)
        raise sb._NoVerdictError("dns", reason="dns")

    monkeypatch.setattr(sb, "singbox_probe_check", _probe)
    stats: dict[str, object] = {}
    result = await sb.validate_configs_singbox(
        [cfg],
        singbox_path="/x",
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
