"""Regression tests for quality/health stage being too aggressive.

Task 0001: ensure the pipeline does not drop the last alive configs as "slow",
relax health history bans when few Xray configs survive, and still publishes
configs when Xray proves any of them work.
"""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.parsers.base import Config
from src.scheduler.runner import PipelineRunner


def _vless(addr: str, latency_ms: float | None = None, is_alive: bool = True) -> Config:
    return Config(
        protocol="vless",
        address=addr,
        port=443,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        country="DE",
        security="tls",
        raw_link=f"vless://11111111-1111-4111-8111-111111111111@{addr}:443#DE-01",
        latency_ms=latency_ms,
        is_alive=is_alive,
    )


def test_quality_preserves_last_slow_configs(tmp_path) -> None:
    """If all surviving configs exceed max_latency, the last ones are kept."""
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        """
quality:
  health_history_enabled: true
  max_latency_ms: 10000
  drop_slow_configs: true
  min_alive_to_skip_slow_drop: 1
""",
        encoding="utf-8",
    )
    runner = PipelineRunner(
        settings_path=str(settings),
        sources_path=str(tmp_path / "missing.json"),
    )
    slow1 = _vless("slow1.example", latency_ms=20000)
    slow2 = _vless("slow2.example", latency_ms=30000)

    filtered = runner._apply_quality_filters({"whitelist": [slow1, slow2]})

    assert "whitelist" in filtered
    assert len(filtered["whitelist"]) == 2
    assert runner._liveness_stats["quality"]["whitelist"]["slow_dropped"] == 0
    assert runner._liveness_stats["quality"]["slow_preserved"]["whitelist"] == 2


def test_quality_still_drops_slow_when_fast_configs_exist(tmp_path) -> None:
    """Slow configs are still dropped when fast configs keep the list alive."""
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        """
quality:
  health_history_enabled: true
  max_latency_ms: 10000
  drop_slow_configs: true
  min_alive_to_skip_slow_drop: 1
""",
        encoding="utf-8",
    )
    runner = PipelineRunner(
        settings_path=str(settings),
        sources_path=str(tmp_path / "missing.json"),
    )
    fast = _vless("fast.example", latency_ms=1000)
    slow = _vless("slow.example", latency_ms=20000)

    filtered = runner._apply_quality_filters({"blacklist": [slow, fast]})

    assert filtered == {"blacklist": [fast]}
    assert runner._liveness_stats["quality"]["blacklist"]["slow_dropped"] == 1


def _setup_banned_config(runner, cfg) -> None:
    """Seed a health-history ban on cfg and freeze it for the Xray stage."""
    cfg.is_alive = False
    runner._update_health_history([cfg])
    runner._update_health_history([cfg])
    assert runner._quality.is_banned(cfg) is True


def test_health_ban_skipped_when_few_xray_alive(tmp_path, monkeypatch) -> None:
    """Health/source bans are not applied when Xray finds few alive configs."""
    settings = tmp_path / "settings.yaml"
    health_file = tmp_path / "health-history.json"
    settings.write_text(
        f"""
quality:
  health_history_enabled: true
  health_history_file: {health_file}
  ban_after_consecutive_failures: 2
  ban_cooldown_hours: 12
  health_ban_min_alive: 3
validator:
  allowed_countries: []
  xray_enabled: true
  xray_executable: /usr/bin/xray
  proxy_pool:
    enabled: false
""",
        encoding="utf-8",
    )
    runner = PipelineRunner(
        settings_path=str(settings),
        sources_path=str(tmp_path / "missing.json"),
    )
    cfg = _vless("banned.example")
    _setup_banned_config(runner, cfg)
    # Preserve the pre-existing ban during the Xray stage (a real prior run
    # would have written this to disk and the current run would load it).
    monkeypatch.setattr(runner, "_update_health_history", lambda _configs: None)
    monkeypatch.setattr(runner, "_update_source_health", lambda _c, _s: None)

    async def fake_validate_configs_xray(configs, **kwargs):
        for item in configs:
            item.xray_was_checked = True
            item.is_alive = True
        return list(configs)

    monkeypatch.setattr(
        "src.validators.xray_probe.find_xray_executable",
        lambda explicit_path=None: "/usr/bin/xray",
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.is_xray_supported", lambda cfg, **_kwargs: True
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.validate_configs_xray",
        fake_validate_configs_xray,
    )

    result = asyncio.run(
        runner._liveness.validate_configs(
            [cfg],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
    )

    stats = runner._liveness.context.liveness_stats["lists"]["blacklist"]
    assert result == [cfg]
    assert stats["xray_alive"] == 1
    assert stats["output_after_health"] == 1


def test_health_ban_overridden_by_fresh_xray_pass(tmp_path, monkeypatch) -> None:
    """A banned-source config that passes Xray right now is not erased.

    Config-level bans are pre-filtered BEFORE probing (the 2026-08-30 run
    burned its whole Xray budget re-probing the known-dead tail), so this
    scenario exercises the remaining fresh-evidence path: a source-level ban,
    where a passing probe must outrank the stale source verdict.
    """
    settings = tmp_path / "settings.yaml"
    health_file = tmp_path / "health-history.json"
    settings.write_text(
        f"""
quality:
  health_history_enabled: true
  health_history_file: {health_file}
  ban_after_consecutive_failures: 2
  ban_cooldown_hours: 12
  health_ban_min_alive: 3
  source_health_enabled: true
  source_health_history_file: {health_file}
validator:
  allowed_countries: []
  xray_enabled: true
  xray_executable: /usr/bin/xray
  proxy_pool:
    enabled: false
""",
        encoding="utf-8",
    )
    runner = PipelineRunner(
        settings_path=str(settings),
        sources_path=str(tmp_path / "missing.json"),
    )
    cfg = _vless("banned.example")
    cfg.source_name = "dead_src"
    # A SOURCE ban, not a config ban: config bans are pre-filtered away
    # before any probe and can never carry fresh evidence by design.
    runner._quality.health.load()["sources"]["dead_src"] = {
        "banned_until": int(time.time()) + 3600,
    }
    assert runner._quality.is_banned(cfg) is True
    monkeypatch.setattr(runner, "_update_health_history", lambda _configs: None)
    monkeypatch.setattr(runner, "_update_source_health", lambda _c, _s: None)

    others = [_vless(f"other{i}.example") for i in range(3)]
    all_configs = [cfg, *others]

    async def fake_validate_configs_xray(configs, **kwargs):
        for item in configs:
            item.xray_was_checked = True
            item.is_alive = True
        return list(configs)

    monkeypatch.setattr(
        "src.validators.xray_probe.find_xray_executable",
        lambda explicit_path=None: "/usr/bin/xray",
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.is_xray_supported", lambda cfg, **_kwargs: True
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.validate_configs_xray",
        fake_validate_configs_xray,
    )

    result = asyncio.run(
        runner._liveness.validate_configs(
            all_configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
    )

    # 4 alive configs > health_ban_min_alive=3, but the banned one carries a
    # fresh probe pass: stale history must not erase living configs.
    assert len(result) == 4
    assert cfg in result


def test_quality_tolerates_a_non_numeric_latency(tmp_path) -> None:
    """A junk latency must not abort the stage after every probe has run.

    ``cfg.latency_ms > max_latency`` raised TypeError on a string and took the
    whole quality stage down — after hours of probing. merger._numeric_value is
    the same tolerance the sort keys already apply.
    """
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        """
quality:
  health_history_enabled: false
  max_latency_ms: 10000
  drop_slow_configs: true
""",
        encoding="utf-8",
    )
    runner = PipelineRunner(
        settings_path=str(settings),
        sources_path=str(tmp_path / "missing.json"),
    )
    junk = _vless("junk.example")
    junk.latency_ms = "not-a-number"  # type: ignore[assignment]
    nan = _vless("nan.example", latency_ms=float("nan"))

    filtered = runner._apply_quality_filters({"blacklist": [junk, nan]})

    # Neither is a usable number, so neither is classified as slow.
    assert len(filtered["blacklist"]) == 2

    # A giant int IS a real measurement above the cap, so it is slow — the
    # point is that it no longer raises OverflowError on the way.
    huge = _vless("huge.example")
    huge.latency_ms = 10**400  # type: ignore[assignment]
    filtered = runner._apply_quality_filters({"blacklist": [huge]})
    assert "blacklist" not in filtered or len(filtered["blacklist"]) == 1


if __name__ == "__main__":
    import pytest

    pytest.main([__file__, "-v", "-s"])
