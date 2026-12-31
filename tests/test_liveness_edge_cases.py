"""Regression tests for capped validation, proxy recovery and deferred health."""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest

from src.parsers.base import Config
from src.scheduler.context import PipelineContext
from src.scheduler.settings import Settings
from src.scheduler.stages.liveness import LivenessValidator, _watchdog_checked_count


def _config(index: int) -> Config:
    return Config(
        protocol="vless",
        address=f"test-{index}.example",
        port=443,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        source_name="feed",
    )


@pytest.fixture(autouse=True)
def _no_environment_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VALIDATOR_PROXY", raising=False)


def _validator(**options: Any) -> LivenessValidator:
    pool = {"health": {"health_enabled": False}, **options.pop("proxy_pool", {})}
    settings = Settings(
        {
            "validator": {"proxy_pool": pool, **options},
            "quality": {"health_history_file": None},
        }
    )
    return LivenessValidator(
        PipelineContext(
            settings=settings, github_token=None, sources_path="unused.json"
        )
    )


def test_empty_and_unjudged_batches_never_update_source_health() -> None:
    validator = _validator()
    update = Mock()
    validator._update_source_health_callback = update
    validator._queue_source_health([], {})
    assert validator._source_health_pending == []
    stats: dict[str, Any] = {}
    validator._queue_source_health([_config(0)], stats)
    validator._flush_source_health()
    update.assert_not_called()
    assert validator._source_health_pending == []
    assert "sources" not in stats


def test_fallback_stats_ignore_published_and_withdrawn_verdicts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    validator = _validator()
    published, kept, disputed = map(_config, range(3))
    published.source_name = "published-whitelist"
    published.is_alive = kept.is_alive = True
    disputed.is_alive = False
    stats: dict[str, Any] = {}
    recorded: dict[str, Any] = {}

    def update(batch: list[Config], run_stats: dict[str, Any]) -> None:
        assert batch == [published, kept, disputed]
        disputed.is_alive = None
        recorded["run"] = run_stats

    validator._defer_source_health = True
    validator._update_source_health_callback = update
    monkeypatch.setattr(validator.health, "source_run_stats", None)
    validator._queue_source_health([published, kept, disputed], stats)
    validator._flush_source_health()
    expected = {"feed": {"checked": 1, "alive": 1}}
    assert stats["sources"] == recorded["run"]["sources"] == expected


@pytest.mark.parametrize(
    ("stats", "expected"),
    [
        ({"checked": 4, "tcp_checked": 12}, 4),
        (
            {
                "checked": True,
                "xray_checked": 3,
                "singbox_checked": 4,
                "tcp_checked": 12,
            },
            7,
        ),
        ({"checked": True, "xray_checked": 0, "tls_checked": 6, "tcp_checked": 12}, 6),
        ({"checked": False, "tcp_checked": -1}, 20),
    ],
)
def test_watchdog_uses_latest_measured_stage_without_double_counting(
    stats: dict[str, Any],
    expected: int,
) -> None:
    assert _watchdog_checked_count(stats, 20) == expected


@pytest.mark.parametrize("limit", [1, 8])
async def test_watchdog_counts_actual_tcp_checks_with_a_candidate_limit(
    monkeypatch: pytest.MonkeyPatch,
    limit: int,
) -> None:
    validator = _validator(
        tcp_enabled=True, tcp_candidate_limit=limit, tcp_search_rounds=1
    )
    watchdog = AsyncMock()
    monkeypatch.setattr(validator, "_pool_died_after_empty_list", watchdog)

    async def tcp(batch: list[Config], **kwargs: Any) -> list[Config]:
        assert len(batch) == limit
        for i, cfg in enumerate(batch):
            cfg.is_alive = i == 0
        return batch[:1]

    monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", tcp)
    configs = [_config(i) for i in range(20)]
    assert await validator.validate_by_list({"whitelist": configs}) == {
        "whitelist": configs[:1]
    }
    assert (
        validator.context.liveness_stats["lists"]["whitelist"]["tcp_checked"] == limit
    )
    if limit == 1:
        watchdog.assert_not_awaited()
    else:
        watchdog.assert_awaited_once_with(
            "whitelist", alive_count=1, checked_count=limit
        )


async def test_bad_explicit_proxy_is_never_an_initial_or_recovery_fallback() -> None:
    invalid = "https://invalid.example:1080"
    validator = _validator(proxy_url=invalid)
    assert await validator._validator_proxy_urls() == []
    assert validator.context.liveness_stats["proxy_urls"] == []
    assert await validator._rebuild_validator_proxy_pool() == []
    assert validator._validator_proxy_urls_cache is None


async def test_failed_rebuild_discards_old_cache_and_can_retry() -> None:
    proxy = "socks5://proxy.example:1080"
    validator = _validator()
    validator._validator_proxy_urls_cache = ["socks5://old.example:1080"]
    validator._proxy_url_getter = AsyncMock(side_effect=[OSError("offline"), [proxy]])
    assert await validator._rebuild_validator_proxy_pool() == []
    assert validator._validator_proxy_urls_cache is None
    assert await validator._rebuild_validator_proxy_pool() == [proxy]
    assert validator._validator_proxy_urls_cache == [proxy]


async def test_disabled_pool_returns_an_independent_copy() -> None:
    validator = _validator(proxy_pool={"enabled": False})
    urls = ["socks5://proxy.example:1080"]
    copy, died = await validator._ensure_proxy_pool_available("blacklist", urls)
    assert not died
    assert copy == urls and copy is not urls


async def test_optional_pool_loss_still_records_direct_probe_health(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    validator = _validator(
        tcp_enabled=True, proxy_pool={"enabled": True, "required": False}
    )
    validator._proxy_url_getter = AsyncMock(
        side_effect=[["socks5://proxy.example:1080"], []]
    )
    monkeypatch.setattr(
        "src.validators.proxy_pool.proxy_connects", AsyncMock(return_value=False)
    )

    async def tcp(batch: list[Config], **kwargs: Any) -> list[Config]:
        assert kwargs["proxy_urls"] == []
        batch[0].is_alive = True
        return batch

    monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", tcp)
    cfg = _config(0)
    result = await validator.validate_by_list({"whitelist": [cfg]})
    assert result == {"whitelist": [cfg]}
    stats = validator.context.liveness_stats["lists"]["whitelist"]
    assert stats["proxy_pool_recheck_required"] and stats["proxy_pool_empty"]
    assert stats["sources"]["feed"] == {"checked": 1, "alive": 1}


async def test_required_pool_is_enforced_by_engine_before_binary_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    validator = _validator(proxy_pool={"enabled": True, "required": True})
    lookup = Mock()
    monkeypatch.setattr("src.validators.xray_probe.find_xray_executable", lookup)
    stats: dict[str, Any] = {}
    result = await validator._run_xray_stage(
        [_config(0)],
        label="whitelist",
        list_key="whitelist",
        vcfg=validator.settings.section("validator"),
        proxy_urls=[],
        check_hostnames=True,
        resolve_timeout=1,
        list_stats=stats,
    )
    assert result == []
    assert stats["reason"] == "no_proxies" and stats["proxy_pool_empty"]
    lookup.assert_not_called()


async def test_per_list_direct_probe_preserves_stale_share_of_alive_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    validator = _validator(
        proxy_pool={"enabled": True, "required": True},
        xray_probe_via_proxies=True,
        xray_probe_via_proxies_by_list={"whitelist": False},
        verification_ttl_minutes=5,
        xray_enabled=True,
        xray_max_alive=2,
    )
    validator._proxy_url_getter = AsyncMock(return_value=[])
    fresh, failed, stale = map(_config, range(3))
    now = time.time()
    monkeypatch.setattr(
        validator.health, "last_pass_ts", lambda cfg: None if cfg is stale else now
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.find_xray_executable", lambda path: "mock-xray"
    )
    calls: list[list[Config]] = []

    async def xray(batch: list[Config], **kwargs: Any) -> list[Config]:
        assert not kwargs["probe_via_proxies"]
        assert kwargs["max_alive"] == 1
        calls.append(list(batch))
        for cfg in batch:
            cfg.xray_was_checked = True
            cfg.is_alive = cfg is not failed
        return [cfg for cfg in batch if cfg.is_alive]

    monkeypatch.setattr("src.validators.xray_probe.validate_configs_xray", xray)
    result = await validator.validate_by_list({"whitelist": [fresh, failed, stale]})
    assert result == {"whitelist": [fresh, stale]}
    assert calls == [[fresh, failed], [stale]]
    assert not failed.xray_was_checked and failed.is_alive is None
    stats = validator.context.liveness_stats["lists"]["whitelist"]
    assert stats["xray_fresh_retry_skipped"] == "budget_full"
    assert stats["xray_fresh_retried"] == stats["xray_fresh_retried_alive"] == 0
    assert stats["sources"]["feed"] == {"checked": 2, "alive": 2}
