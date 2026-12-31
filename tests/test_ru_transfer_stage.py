"""Offline checks for the RU transfer gate around per-list validation."""

from __future__ import annotations

from unittest.mock import AsyncMock, call

import pytest

from src.parsers.base import Config
from src.scheduler.context import PipelineContext
from src.scheduler.settings import Settings, SettingsValidationError
from src.scheduler.stages.liveness import LivenessValidator
from src.validators import ru_network, singbox_probe, xray_probe
from src.validators.transfer_probe import TRANSFER_BYTES, TRANSFER_PROBE_URL

_TARGETS = [TRANSFER_PROBE_URL, "https://www.gstatic.com/generate_204"]


@pytest.fixture
def stage(monkeypatch: pytest.MonkeyPatch) -> LivenessValidator:
    monkeypatch.delenv("VALIDATOR_PROXY", raising=False)
    monkeypatch.delenv("XRAY_LOCATION_ASSET", raising=False)
    monkeypatch.delenv("SINGBOX_LOCATION_ASSET", raising=False)
    validator = {
        "ru_transfer_check": True,
        "xray_enabled": True,
        "xray_required": True,
        "singbox_enabled": True,
        "xray_probe_urls": list(_TARGETS),
        "xray_min_probe_successes": 2,
        "xray_attempts_per_config": 3,
        "xray_min_attempt_successes": 2,
    }
    settings = Settings(
        {"validator": validator, "quality": {"health_history_enabled": False}}
    )
    return LivenessValidator(
        PipelineContext(
            settings=settings, github_token=None, sources_path="unused.json"
        )
    )


@pytest.fixture
def origin(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    verify = AsyncMock(return_value=None)
    monkeypatch.setattr(ru_network, "verify_ru_network", verify)
    return verify


def _candidate(protocol: str = "vless") -> Config:
    return Config(protocol, "vpn.example", 443, "11111111-1111-4111-8111-111111111111")


async def test_transfer_brackets_both_engines_and_counts_empty_lists(
    stage: LivenessValidator, origin: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    origin.side_effect = lambda _: events.append("origin")

    async def probe(batch: list[Config], **options: object) -> list[Config]:
        assert options["probe_urls"] == _TARGETS
        assert options["min_probe_successes"] == 2
        assert options["attempts_per_config"] == 3
        assert options["min_attempt_successes"] == 2
        assert options["probe_via_proxies"] is False
        assert options["probe_proxy_urls"] == []
        (cfg,) = batch
        events.append(cfg.protocol)
        cfg.xray_was_checked = True
        cfg.is_alive = True
        cfg.xray_attempt_successes = 2
        return batch

    monkeypatch.setattr(xray_probe, "find_xray_executable", lambda _: "/xray")
    monkeypatch.setattr(singbox_probe, "find_singbox_executable", lambda _: "/sing-box")
    monkeypatch.setattr(xray_probe, "validate_configs_xray", probe)
    monkeypatch.setattr(singbox_probe, "validate_configs_singbox", probe)
    batch = [_candidate(), _candidate("hysteria2")]
    result = await stage.validate_by_list({"whitelist": batch, "blacklist": []})

    assert result == {"whitelist": batch}
    assert events == ["origin", "vless", "hysteria2", "origin"]
    vcfg = stage.settings.section("validator")
    assert origin.await_args_list == [call(vcfg), call(vcfg)]
    assert stage.context.liveness_stats["ru_transfer_check"] == {
        "origin_country": "RU",
        "bytes_per_download": TRANSFER_BYTES,
        "reconnect_required": True,
        "min_attempt_successes": 2,
        "passed_by_list": {"whitelist": 2, "blacklist": 0},
    }


async def test_no_verdict_is_separate_from_a_failed_transfer(
    stage: LivenessValidator, origin: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def probe(batch: list[Config], **options: object) -> list[Config]:
        failed, inconclusive = batch
        failed.xray_was_checked = True
        failed.is_alive = False
        inconclusive.xray_was_checked = False
        inconclusive.is_alive = None
        return []

    monkeypatch.setattr(xray_probe, "find_xray_executable", lambda _: "/xray")
    monkeypatch.setattr(singbox_probe, "find_singbox_executable", lambda _: "/sing-box")
    monkeypatch.setattr(xray_probe, "validate_configs_xray", probe)
    monkeypatch.setattr(singbox_probe, "validate_configs_singbox", probe)
    batch = [
        _candidate(),
        _candidate(),
        _candidate("hysteria2"),
        _candidate("hysteria2"),
    ]
    for index, cfg in enumerate(batch):
        cfg.address = f"node{index}.example"
    assert await stage.validate_by_list({"whitelist": batch}) == {}
    assert origin.await_count == 2
    stats = stage.context.liveness_stats["lists"]["whitelist"]
    for engine in ("xray", "singbox"):
        assert stats[f"{engine}_checked"] == 1
        assert stats[f"{engine}_no_verdict"] == 1
        assert stats[f"{engine}_alive"] == 0


@pytest.mark.parametrize("after_probes", [False, True], ids=["before", "after"])
async def test_transfer_aborts_if_origin_not_confirmed(
    stage: LivenessValidator,
    origin: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
    after_probes: bool,
) -> None:
    failure = RuntimeError("RU origin unavailable")
    origin.side_effect = [None, failure] if after_probes else [failure]
    cfg = _candidate()
    cfg.xray_was_checked = cfg.is_alive = True
    cfg.xray_attempt_successes = 2
    validate = AsyncMock(return_value=[cfg])
    monkeypatch.setattr(stage, "validate_configs", validate)
    with pytest.raises(RuntimeError, match="RU origin unavailable"):
        await stage.validate_by_list({"whitelist": [cfg]})
    assert validate.await_count == (1 if after_probes else 0)
    assert origin.await_count == (2 if after_probes else 1)
    assert "ru_transfer_check" not in stage.context.liveness_stats


@pytest.mark.parametrize(
    ("checked", "alive", "successes", "minimum"),
    [
        (False, True, 2, 2),
        (True, False, 2, 2),
        (True, True, None, 2),
        (True, True, 1, 2),
        (True, True, 2, 3),
    ],
)
async def test_transfer_rejects_unverified_result_even_after_another_list_passed(
    stage: LivenessValidator,
    origin: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
    checked: bool,
    alive: bool,
    successes: int | None,
    minimum: int,
) -> None:
    stage.settings.section("validator")["xray_min_attempt_successes"] = minimum
    good, bad = _candidate(), _candidate("hysteria2")
    good.xray_was_checked = good.is_alive = True
    good.xray_attempt_successes = minimum
    bad.xray_was_checked = checked
    bad.is_alive = alive
    bad.xray_attempt_successes = successes
    monkeypatch.setattr(
        stage, "validate_configs", AsyncMock(side_effect=[[good], [bad]])
    )
    with pytest.raises(RuntimeError, match="unverified config"):
        await stage.validate_by_list({"blacklist": [good], "whitelist": [bad]})
    assert origin.await_count == 2
    assert "ru_transfer_check" not in stage.context.liveness_stats


async def test_transfer_rejects_impossible_threshold_before_network_access(
    stage: LivenessValidator, origin: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage.settings.section("validator")["xray_min_attempt_successes"] = 4
    validate = AsyncMock(return_value=[])
    monkeypatch.setattr(stage, "validate_configs", validate)
    with pytest.raises(SettingsValidationError, match="ru_transfer_check"):
        await stage.validate_by_list({"whitelist": [_candidate()]})
    origin.assert_not_awaited()
    validate.assert_not_awaited()


async def test_regular_profile_does_not_require_ru_origin(
    stage: LivenessValidator, origin: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    stage.settings.section("validator").pop("ru_transfer_check")
    cfg = _candidate()
    cfg.xray_was_checked = cfg.is_alive = True
    cfg.xray_attempt_successes = 1
    monkeypatch.setattr(stage, "validate_configs", AsyncMock(return_value=[cfg]))
    batch = {"whitelist": [cfg]}
    assert await stage.validate_by_list(batch) == batch
    origin.assert_not_awaited()
    assert "ru_transfer_check" not in stage.context.liveness_stats
