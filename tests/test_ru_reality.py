"""Exercise the REALITY handoff with real stage orchestration and offline probes."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from src.parsers.base import Config
from src.scheduler.context import PipelineContext
from src.scheduler.settings import Settings
from src.scheduler.stages.liveness import LivenessValidator
from src.validators import ru_network, tcp_check, tls_check, xray_probe
from src.validators.transfer_probe import TRANSFER_PROBE_URL

_TARGETS = [TRANSFER_PROBE_URL, "https://www.gstatic.com/generate_204"]


def _cfg(name: str, security: str = "reality") -> Config:
    return Config(
        "vless",
        f"{name}.example",
        443,
        "11111111-1111-4111-8111-111111111111",
        security=security,
        sni="sni.example",
        pbk="test-key" if security.lower() == "reality" else None,
    )


@pytest.fixture
def calls() -> list[tuple[str, list[Config]]]:
    return []


@pytest.fixture
def stage(
    monkeypatch: pytest.MonkeyPatch, calls: list[tuple[str, list[Config]]]
) -> LivenessValidator:
    monkeypatch.delenv("VALIDATOR_PROXY", raising=False)
    monkeypatch.delenv("XRAY_LOCATION_ASSET", raising=False)
    monkeypatch.setattr(ru_network, "verify_ru_network", AsyncMock(return_value=None))
    monkeypatch.setattr(xray_probe, "find_xray_executable", lambda _: "/xray")

    async def tcp(batch: list[Config], **_: object) -> list[Config]:
        calls.append(("tcp", list(batch)))
        for cfg in batch:
            cfg.is_alive = cfg.address != "tcp-fail.example"
        return [cfg for cfg in batch if cfg.is_alive]

    async def tls(batch: list[Config], **_: object) -> list[Config]:
        calls.append(("tls", list(batch)))
        for cfg in batch:
            cfg.is_alive = cfg.security == "tls" and cfg.address != "tls-fail.example"
        return [cfg for cfg in batch if cfg.is_alive]

    async def xray(batch: list[Config], **options: object) -> list[Config]:
        calls.append(("xray", list(batch)))
        assert options["probe_urls"] == _TARGETS
        assert options["min_probe_successes"] == options["min_attempt_successes"] == 2
        assert options["probe_via_proxies"] is False
        for cfg in batch:
            if cfg.security.lower() == "reality":
                assert cfg.is_alive is None
                assert cfg.xray_was_checked is False
                assert cfg.xray_attempt_successes == 0
            cfg.xray_was_checked = True
            cfg.is_alive = cfg.address != "transfer-fail.example"
            cfg.xray_attempt_successes = 2 if cfg.is_alive else 1
        return [cfg for cfg in batch if cfg.is_alive]

    monkeypatch.setattr(tcp_check, "validate_configs_tcp", tcp)
    monkeypatch.setattr(tls_check, "validate_configs_tls", tls)
    monkeypatch.setattr(xray_probe, "validate_configs_xray", xray)
    settings = Settings(
        {
            "validator": {
                "tcp_enabled": True,
                "tls_enabled": True,
                "ru_transfer_check": True,
                "xray_enabled": True,
                "xray_required": True,
                "xray_probe_urls": list(_TARGETS),
                "xray_min_probe_successes": 2,
                "xray_attempts_per_config": 3,
                "xray_min_attempt_successes": 2,
            },
            "quality": {"health_history_enabled": False},
        }
    )
    return LivenessValidator(
        PipelineContext(
            settings=settings, github_token=None, sources_path="unused.json"
        )
    )


async def test_mixed_list_sends_only_regular_tls_to_python(
    stage: LivenessValidator, calls: list[tuple[str, list[Config]]]
) -> None:
    reality, tls = _cfg("reality", "REALITY"), _cfg("tls", "tls")
    tcp_fail, tls_fail = _cfg("tcp-fail"), _cfg("tls-fail", "tls")
    transfer_fail = _cfg("transfer-fail")
    batch = [tcp_fail, reality, tls_fail, tls, transfer_fail]
    result = await stage.validate_by_list({"whitelist": batch})
    assert calls == [
        ("tcp", batch),
        ("tls", [tls_fail, tls]),
        ("xray", [reality, tls, transfer_fail]),
    ]
    assert result == {"whitelist": [reality, tls]}
    stats = stage.context.liveness_stats["lists"]["whitelist"]
    assert stats["tcp_alive"] == 4
    assert stats["tls_reality_deferred_to_xray"] == 2
    assert stats["tls_candidates"] == stats["tls_checked"] == 2
    assert stats["tls_alive"] == 1
    assert stats["tls_unchecked_passthrough"] == 0
    assert stats["output_after_tls"] == stats["xray_checked"] == 3
    assert stats["xray_alive"] == 2


@pytest.mark.parametrize("drop", [False, True])
async def test_without_regular_tls_reality_still_needs_a_transfer(
    stage: LivenessValidator, calls: list[tuple[str, list[Config]]], drop: bool
) -> None:
    stage.settings.section("validator")["drop_unchecked_after_tls"] = drop
    reality, plain = _cfg("transfer-fail"), _cfg("plain", "none")
    batch = [reality, plain]
    result = await stage.validate_by_list({"blacklist": batch})
    expected = [reality] if drop else batch
    assert calls == [("tcp", batch), ("xray", expected)]
    assert result == ({} if drop else {"blacklist": [plain]})
    stats = stage.context.liveness_stats["lists"]["blacklist"]
    assert stats["tls_candidates"] == stats["tls_checked"] == stats["tls_alive"] == 0
    assert stats["tls_reality_deferred_to_xray"] == 1
    assert stats["tls_unchecked_passthrough"] == 1
    assert stats["output_after_tls"] == len(expected)


@pytest.mark.parametrize("missing_core", [False, True])
async def test_tcp_success_cannot_replace_unavailable_reality_verdict(
    stage: LivenessValidator,
    calls: list[tuple[str, list[Config]]],
    monkeypatch: pytest.MonkeyPatch,
    missing_core: bool,
) -> None:
    cfg = _cfg("server")
    cfg.xray_was_checked = True
    cfg.xray_attempt_successes = 3
    if missing_core:
        monkeypatch.setattr(xray_probe, "find_xray_executable", lambda _: None)
    else:
        cfg.pbk = None
    assert await stage.validate_by_list({"whitelist": [cfg]}) == {}
    assert calls == [("tcp", [cfg])]
    assert cfg.is_alive is None
    assert cfg.xray_was_checked is False
    assert cfg.xray_attempt_successes == 0
    assert stage.context.liveness_stats["lists"]["whitelist"]["xray_checked"] == 0


async def test_other_profiles_still_use_python_tls_for_reality(
    stage: LivenessValidator, calls: list[tuple[str, list[Config]]]
) -> None:
    stage.settings.section("validator").pop("ru_transfer_check")
    batch = [_cfg("reality")]
    assert await stage.validate_by_list({"blacklist": batch}) == {}
    assert calls == [("tcp", batch), ("tls", batch)]
    stats = stage.context.liveness_stats["lists"]["blacklist"]
    assert "tls_reality_deferred_to_xray" not in stats
    assert stats["tls_candidates"] == stats["tls_checked"] == 1
    assert stats["tls_alive"] == 0
