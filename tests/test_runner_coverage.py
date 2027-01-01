"""Coverage-completion tests for PipelineRunner — every uncovered line."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.aggregator.output import _watermark_link
from src.parsers.base import Config
from src.publisher.github import GitHubPublishError, PublishOutcome
from src.scheduler.context import RuSourceContribution
from src.scheduler.runner import (
    PipelineRunner,
    _canonical_output_path,
    _PublishPlan,
)
from src.scheduler.settings import load_settings
from src.scheduler.stages.aggregate import Aggregator
from src.scheduler.stages.filter import GarbageFilter
from src.scheduler.stages.write import OutputWriter
from src.sources.manager import SourceResult
from src.utils.paths import resolve_safe_output_path

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _mk(addr: str, country: str = "DE", **kw: object) -> Config:
    return Config(
        protocol=kw.get("protocol", "vless"),  # type: ignore[arg-type]
        address=addr,
        port=int(kw.get("port", 443)),  # type: ignore[arg-type]
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        remark=f"{country}-01",
        raw_link=f"vless://11111111-1111-4111-8111-111111111111@{addr}:443#{country}-01",
        country=country,
    )


def _make_runner(
    tmp_path: Path,
    extra_settings: str = "",
    sources: str = "",
    github_token: str | None = None,
) -> PipelineRunner:
    settings = tmp_path / "settings.yaml"
    text = "validator:\n  allowed_countries: []\n"
    if extra_settings:
        text += extra_settings
    settings.write_text(text, encoding="utf-8")
    src = tmp_path / "sources.json"
    src.write_text(sources or '{"sources": []}', encoding="utf-8")
    return PipelineRunner(
        settings_path=str(settings),
        sources_path=str(src),
        github_token=github_token,
    )


def _use_tmp_project_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "src.utils.paths._find_project_root",
        lambda anchor="pyproject.toml": tmp_path,
    )
    monkeypatch.setattr("src.scheduler.runner._PUBLISH_PATH_PREFIX", "")


def test_publish_plan_rejects_path_outside_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    monkeypatch.setattr("src.scheduler.runner._PUBLISH_PATH_PREFIX", "output/")
    output_dir = tmp_path / "output"
    output_dir.mkdir()
    subscription = output_dir / "subscription.txt"
    subscription.write_text(
        base64.b64encode(b"vless://x\n").decode("ascii"),
        encoding="utf-8",
    )
    outside = tmp_path / "notes.txt"
    outside.write_text("metadata", encoding="utf-8")
    runner = _make_runner(tmp_path, "publisher:\n  min_publish_configs: 0\n")
    runner._record_output_stats("combined", str(subscription), [_mk("a.de")])

    plan = runner._make_publish_plan(
        [str(subscription), str(outside)],
        str(subscription),
        combined_count=1,
    )

    assert str(subscription) not in plan.invalid
    assert str(outside) in plan.invalid
    assert plan.paths == []


def test_publish_plan_normalizes_dot_output_path_before_allowlist(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    monkeypatch.setattr("src.scheduler.runner._PUBLISH_PATH_PREFIX", "output/")
    output_dir = tmp_path / "output"
    output_dir.mkdir()
    config = _mk("a.de")
    output = output_dir / "subscription.txt"
    output.write_text(
        base64.b64encode(f"{_watermark_link()}\n{config.raw_link}".encode()).decode(
            "ascii"
        ),
        encoding="utf-8",
    )
    runner = _make_runner(tmp_path, "publisher:\n  min_publish_configs: 0\n")
    runner._record_output_stats("combined", str(output), [config])

    plan = runner._make_publish_plan(
        ["./output/subscription.txt"],
        "./output/subscription.txt",
        combined_count=1,
    )

    assert plan.invalid == []
    assert plan.paths == ["./output/subscription.txt"]
    assert runner._repo_path_for("output/../secret.txt") is None
    assert runner._repo_path_for("notes.txt") == "notes.txt"


# ===================================================================
# load_settings (src/scheduler/settings.py)
# ===================================================================


def test_load_settings_static(tmp_path: Path) -> None:
    """load_settings parses a YAML file into a mapping."""
    f = tmp_path / "s.yaml"
    f.write_text("key: value\n", encoding="utf-8")
    result = load_settings(str(f))
    assert result == {"key": "value"}


# ===================================================================
# _max_configs  (lines 124-125)
# ===================================================================


def test_max_configs_invalid_value(tmp_path: Path) -> None:
    """_max_configs returns default 500 when value is not int-convertible."""
    r = _make_runner(tmp_path, "aggregator:\n  max_configs_in_output: invalid\n")
    assert r._max_configs() == 500


def test_max_configs_none_value(tmp_path: Path) -> None:
    """_max_configs returns default 500 when value is None."""
    r = _make_runner(tmp_path)
    assert r._max_configs() == 500


# ===================================================================
# GarbageFilter.filter_garbage (src/scheduler/stages/filter.py)
# ===================================================================


def test_filter_garbage_static() -> None:
    """filter_garbage removes placeholder configs."""
    c = _mk("1.2.3.4")
    clean, removed = GarbageFilter.filter_garbage([c])
    assert len(clean) == 1
    assert removed == 0


# ===================================================================
# Xray candidate preselect (whitelist vs. blacklist balancing)
# ===================================================================


def test_xray_candidate_preselect_whitelist(tmp_path: Path) -> None:
    """The whitelist preselect honours ``whitelist_ru_ratio``, not just the cap.

    The old assertion was ``len(result) <= 10`` on two input configs, which
    holds for any implementation that returns at most the cap — including one
    that returns everything, or nothing. What makes this stage the whitelist
    path is the RU/EU split, so that is what is asserted.
    """
    r = _make_runner(
        tmp_path,
        "validator:\n"
        "  allowed_countries: []\n"
        "  whitelist_ru_ratio: 0.75\n"
        "  whitelist_eu_countries: [DE]\n",
    )
    cfgs = [_mk(f"ru{i}.example", "RU") for i in range(8)]
    cfgs += [_mk(f"de{i}.example", "DE") for i in range(8)]
    result = r._whitelist_balance(cfgs, 8)
    assert len(result) == 8
    ru = [c for c in result if c.country == "RU"]
    de = [c for c in result if c.country == "DE"]
    assert len(ru) == 6, f"ru_ratio 0.75 of 8 must round to 6 RU, got {len(ru)}"
    assert len(de) == 2
    # The same input through the combined-output preselect is country-balanced
    # one-per-country-per-round instead: DE and RU must interleave.
    combined = r._country_balanced_limit(cfgs, 4)
    assert len(combined) == 4
    assert [c.country for c in combined].count("RU") == 2


def test_xray_candidate_preselect_blacklist(tmp_path: Path) -> None:
    """The combined preselect is round-robin across countries.

    ``len(result) <= 10`` was true of every implementation, including one that
    ignores the cap. The cap and the round-robin order are the contract.
    """
    r = _make_runner(tmp_path)
    cfgs = [_mk("a.ru", "RU"), _mk("b.de", "DE"), _mk("c.ru", "RU"), _mk("d.fr", "FR")]
    result = r._country_balanced_limit(cfgs, 3)
    assert len(result) == 3
    # One server per country per round: the cap of 3 must take DE, FR and RU
    # (each country appears once) and never two RU plus one other.
    assert sorted(c.country for c in result) == ["DE", "FR", "RU"]
    # A cap larger than the input keeps everything, still one-per-country.
    assert len(r._country_balanced_limit(cfgs, 100)) == 4
    assert r._country_balanced_limit([], 10) == []


# ===================================================================
# quality collaborators (QualityFilter / HealthHistory)
# ===================================================================


def test_quality_cfg(tmp_path: Path) -> None:
    """``quality.settings.section('quality')`` returns the quality section.

    Asserted on content, not on ``isinstance(result, dict)``, which is a restate
    of the return annotation and passed even if the section were empty.
    """
    r = _make_runner(
        tmp_path,
        "quality:\n  health_history_enabled: true\n  min_consecutive_passes: 2\n",
    )
    result = r._quality.settings.section("quality")
    assert result["health_history_enabled"] is True
    assert result["min_consecutive_passes"] == 2


def test_health_history_file(tmp_path: Path) -> None:
    """``health._file()`` resolves the configured path against the project root.

    ``result is None or isinstance(result, str)`` accepted any string, so the
    resolution was never pinned. Both the configured path and the "operator
    turned the history off" state (empty string -> no file) are asserted.
    """
    default_file = tmp_path / "output" / "health-history.json"
    r = _make_runner(
        tmp_path,
        f"quality:\n  health_history_file: {default_file}\n",
    )
    path = r._quality.health._file()
    assert path == str(default_file), (
        "the configured health file must resolve under the project root so the "
        "history never lands in the developer's real output/ directory"
    )

    disabled = _make_runner(tmp_path, "quality:\n  health_history_file: ''\n")
    assert disabled._quality.health._file() is None


def test_load_health_history(tmp_path: Path) -> None:
    """A missing or corrupt history file loads empty instead of raising."""
    missing = tmp_path / "absent.json"
    empty = _make_runner(
        tmp_path,
        f"quality:\n  health_history_file: {missing}\n",
    )
    assert empty._quality.health.load() == {"configs": {}, "sources": {}}

    health_file = tmp_path / "health.json"
    health_file.write_text(
        json.dumps(
            {
                "configs": {
                    "1.2.3.4:443": {
                        "recent": [True, False],
                        "consecutive": 1,
                        "last_seen": "2026-09-01T00:00:00",
                    },
                },
                "sources": {},
            },
        ),
        encoding="utf-8",
    )
    loaded = _make_runner(
        tmp_path,
        f"quality:\n  health_history_file: {health_file}\n",
    )._quality.health.load()
    assert set(loaded["configs"]) == {"1.2.3.4:443"}
    assert loaded["configs"]["1.2.3.4:443"]["consecutive"] == 1
    assert loaded["configs"]["1.2.3.4:443"]["recent"] == [True, False]

    health_file.write_text("not-json", encoding="utf-8")
    corrupt = _make_runner(
        tmp_path,
        f"quality:\n  health_history_file: {health_file}\n",
    )
    assert corrupt._quality.health.load() == {"configs": {}, "sources": {}}, (
        "a corrupt health history must fail closed to an empty record set"
    )


def test_source_run_stats(tmp_path: Path) -> None:
    """health.source_run_stats() returns per-source stats."""
    r = _make_runner(tmp_path)
    c = _mk("1.2.3.4")
    c.is_alive = True
    result = r._quality.health.source_run_stats([c])
    assert isinstance(result, dict)


def test_quality_score(tmp_path: Path) -> None:
    """health.score() returns a float score."""
    r = _make_runner(tmp_path)
    c = _mk("1.2.3.4")
    score = r._quality.health.score(c)
    assert isinstance(score, float)


# ===================================================================
# Aggregator._take_unique_configs
# ===================================================================


def test_take_unique_configs_static(tmp_path: Path) -> None:
    """_take_unique_configs takes up to target unique configs."""
    cfgs = [_mk("a.de", "DE"), _mk("b.de", "DE")]
    result = Aggregator._take_unique_configs(cfgs, 1, set())
    assert len(result) == 1


# ===================================================================
# OutputWriter._write_plain_fallback
# ===================================================================


def test_write_plain_fallback_static(tmp_path: Path) -> None:
    """_write_plain_fallback writes raw links."""
    out = tmp_path / "out.txt"
    c = _mk("1.2.3.4", "DE")
    count = OutputWriter._write_plain_fallback([c], str(out))
    assert count == 1
    assert out.read_text(encoding="utf-8").strip() == c.raw_link


# ===================================================================
# _split_output_files  (lines 557, 567)
# ===================================================================


def test_split_output_files_non_dict(tmp_path: Path) -> None:
    """_split_output_files returns {} when raw value is not a dict."""
    r = _make_runner(tmp_path, 'publisher:\n  split_output_files: "not-a-dict"\n')
    result = r._split_output_files("combined.txt")
    assert result == {}


def test_split_output_files_skip_combined_path(tmp_path: Path) -> None:
    """_split_output_files skips entries pointing to combined output file."""
    combined = str(tmp_path / "combined.txt")
    r = _make_runner(
        tmp_path,
        f"publisher:\n  split_output_files:\n    blacklist: {combined}\n",
    )
    result = r._split_output_files(combined)
    assert "blacklist" not in result


def test_split_output_files_normal(tmp_path: Path) -> None:
    """_split_output_files returns valid split files."""
    r = _make_runner(
        tmp_path,
        "publisher:\n  split_output_files:\n    blacklist: bl.txt\n    whitelist: wl.txt\n",
    )
    result = r._split_output_files("combined.txt")
    assert result.get("blacklist") == "bl.txt"
    assert result.get("whitelist") == "wl.txt"


# ===================================================================
# _mix_output_file  (lines 607-611, 615-620)
# ===================================================================


def test_mix_output_file_none(tmp_path: Path) -> None:
    """_mix_output_file returns None when not configured."""
    r = _make_runner(tmp_path)
    assert r._mix_output_file("out.txt") is None


def test_mix_output_file_conflict_combined(tmp_path: Path) -> None:
    """_mix_output_file returns None when path == combined_output_file."""
    r = _make_runner(
        tmp_path,
        "publisher:\n  mix_output_file: out.txt\n",
    )
    assert r._mix_output_file("out.txt") is None


def test_mix_output_file_conflict_split(tmp_path: Path) -> None:
    """_mix_output_file returns None when path collides with split path."""
    r = _make_runner(
        tmp_path,
        "publisher:\n"
        "  mix_output_file: mix.txt\n"
        "  split_output_files:\n"
        "    blacklist: mix.txt\n",
    )
    splits = r._split_output_files("combined.txt")
    assert r._mix_output_file("combined.txt", splits) is None


def test_mix_output_file_ok(tmp_path: Path) -> None:
    """_mix_output_file returns path when no conflicts."""
    r = _make_runner(
        tmp_path,
        "publisher:\n"
        "  mix_output_file: mix.txt\n"
        "  split_output_files:\n"
        "    blacklist: bl.txt\n",
    )
    splits = r._split_output_files("combined.txt")
    result = r._mix_output_file("combined.txt", splits)
    assert result == "mix.txt"


# ===================================================================
# OutputWriter._location_output_config
# ===================================================================


def test_location_output_config(tmp_path: Path) -> None:
    """_location_output_config reads the publisher location settings."""
    r = _make_runner(tmp_path)
    enabled, out_dir, limit = r._writer._location_output_config()
    assert isinstance(enabled, bool)
    assert isinstance(out_dir, str)
    assert isinstance(limit, int)


# ===================================================================
# OutputWriter._build_location_outputs
# ===================================================================


def test_build_location_outputs(tmp_path: Path) -> None:
    """_build_location_outputs groups by country, skipping unusable entries.

    ``"DE" in result or "FR" in result or not result`` could not fail: the last
    disjunct accepts the empty dict, and the first two do not say anything about
    *how* the configs were grouped. The grouping, the skip rules and the
    per-location cap are the contract.
    """
    r = _make_runner(tmp_path)
    cfgs = [_mk("a.de", "DE"), _mk("b.fr", "FR"), _mk("c.de", "DE")]
    # A config with no country or no raw link cannot be published anywhere, so
    # it must not create a bucket.
    orphan = _mk("d.de", "DE")
    orphan.raw_link = ""
    unknown = _mk("e.example", "XX")
    unknown.country = None

    result = r._writer._build_location_outputs(
        [*cfgs, orphan, unknown],
        50,
    )
    assert sorted(result) == ["DE", "FR"], "buckets are upper-cased country codes"
    assert [c.address for c in result["DE"]] == ["a.de", "c.de"]
    assert [c.address for c in result["FR"]] == ["b.fr"]
    assert r._writer._build_location_outputs([], 50) == {}

    # The per-location limit is applied inside each bucket, not across buckets.
    capped = r._writer._build_location_outputs(cfgs, 1)
    assert [c.address for c in capped["DE"]] == ["a.de"]
    assert [c.address for c in capped["FR"]] == ["b.fr"]


# ===================================================================
# _save_proxy_health_history  (lines 728, 736-737)
# ===================================================================


def test_save_proxy_health_history_noop(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """_save_proxy_health_history returns early when history is None."""
    r = _make_runner(tmp_path)
    r._proxy_health_history = None
    r._proxy_health_file = None
    r._save_proxy_health_history()
    # No exception = success


def test_save_proxy_health_history_exception(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """_save_proxy_health_history logs warning on save failure."""
    caplog.set_level(logging.WARNING)
    r = _make_runner(tmp_path)
    mock_history = MagicMock()
    mock_history.save = MagicMock(side_effect=RuntimeError("save failed"))
    r._proxy_health_history = mock_history
    r._proxy_health_file = str(tmp_path / "proxy-health.json")
    r._save_proxy_health_history()
    assert "Failed to save proxy health history" in caplog.text


def test_save_proxy_health_history_success(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """_save_proxy_health_history saves successfully."""
    caplog.set_level(logging.INFO)
    r = _make_runner(tmp_path)
    mock_history = MagicMock()
    mock_history.records = []
    mock_history.save = MagicMock()
    r._proxy_health_history = mock_history
    r._proxy_health_file = str(tmp_path / "proxy-health.json")
    r._save_proxy_health_history()
    assert "Saved proxy health history" in caplog.text


# ===================================================================
# _write_run_summary  (lines 782-784, 791-793)
# ===================================================================


def test_write_run_summary_unsafe_path(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """_write_run_summary returns None when resolve_safe_output_path raises."""
    caplog.set_level(logging.ERROR)
    r = _make_runner(
        tmp_path,
        'publisher:\n  status_output_file: "../escape.txt"\n',
    )
    result = r._write_run_summary("ok")
    assert result is None
    assert "Unsafe run summary path" in caplog.text


def test_write_run_summary_write_error(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_write_run_summary handles write exceptions."""
    caplog.set_level(logging.WARNING)
    r = _make_runner(
        tmp_path,
        "publisher:\n  status_output_file: summary.json\n",
    )

    def bad_write(_path: object, _content: str) -> None:
        raise OSError("disk full")

    # The summary is written atomically via write_text_atomic; a failing
    # writer must surface as a logged warning, never as a crash.
    monkeypatch.setattr("src.scheduler.runner.write_text_atomic", bad_write)
    result = r._write_run_summary("ok")
    assert result is None
    assert "Could not write run summary" in caplog.text


def test_write_run_summary_success(tmp_path: Path) -> None:
    """_write_run_summary writes and returns path."""
    r = _make_runner(
        tmp_path,
        "publisher:\n  status_output_file: summary.json\n",
    )
    result = r._write_run_summary("ok")
    assert result is not None
    # settings hold a project-relative path, so the file lands under the
    # project root — not the current directory. Asserting on Path(result)
    # directly passed only when a stray summary.json sat in the CWD.
    assert resolve_safe_output_path(result).exists()


def test_degraded_reasons_flags_zero_alive_sweep(tmp_path: Path) -> None:
    """A full Xray sweep with zero survivors is reported as degraded, and so
    is a near-zero rate: 1/1668 alive has the same probe-infrastructure
    signature (the pool died under the sweep)."""
    r = _make_runner(tmp_path)
    r._liveness_stats = {
        "lists": {
            "blacklist": {"xray_checked": 4343, "xray_alive": 0},
            "whitelist": {"xray_checked": 1668, "xray_alive": 1},
        },
    }
    reasons = r._degraded_reasons()
    assert reasons == [
        "blacklist: 0 alive from 4343 Xray-checked configs",
        "whitelist: alive rate 1/1668 (0.1%) below 2% — suspected "
        "probe-infrastructure failure",
    ]


def test_degraded_reasons_ignores_small_checked(tmp_path: Path) -> None:
    """Below 50 checked configs a zero-alive list is not worth alarming."""
    r = _make_runner(tmp_path)
    r._liveness_stats = {
        "lists": {"blacklist": {"xray_checked": 10, "xray_alive": 0}},
    }
    assert r._degraded_reasons() == []


def test_run_summary_includes_generated_at_and_degraded(tmp_path: Path) -> None:
    """The summary carries a timestamp and the degraded block when set."""
    r = _make_runner(
        tmp_path,
        "publisher:\n  status_output_file: summary.json\n",
    )
    r._liveness_stats = {
        "lists": {"whitelist": {"xray_checked": 100, "xray_alive": 0}},
    }
    path = r._write_run_summary("ok")
    assert path is not None
    payload = json.loads(resolve_safe_output_path(path).read_text(encoding="utf-8"))
    assert payload.get("generated_at")
    assert payload["degraded"] is True
    assert payload["degraded_reasons"] == [
        "whitelist: 0 alive from 100 Xray-checked configs",
    ]


def test_run_summary_healthy_run_has_no_degraded_block(tmp_path: Path) -> None:
    """A normal run must not carry degraded fields (readers skip empty)."""
    r = _make_runner(
        tmp_path,
        "publisher:\n  status_output_file: summary.json\n",
    )
    r._liveness_stats = {
        "lists": {"whitelist": {"xray_checked": 100, "xray_alive": 20}},
    }
    path = r._write_run_summary("ok")
    assert path is not None
    payload = json.loads(resolve_safe_output_path(path).read_text(encoding="utf-8"))
    assert "degraded" not in payload
    assert "degraded_reasons" not in payload


def test_degraded_reasons_uses_tcp_tls_counts(tmp_path: Path) -> None:
    r = _make_runner(tmp_path)
    r._liveness_stats = {
        "status": "enabled",
        "xray_enabled": False,
        "tcp_enabled": True,
        "tls_enabled": True,
        "lists": {
            "blacklist": {
                "xray_checked": 0,
                "xray_alive": 0,
                "tcp_checked": 100,
                "tcp_alive": 0,
                "tls_checked": 80,
                "tls_alive": 0,
            }
        },
    }
    reasons = r._degraded_reasons()
    assert reasons == ["blacklist: 0 alive from 80 checked configs"]


def test_degraded_reasons_does_not_flag_healthy_tcp_tls_run(tmp_path: Path) -> None:
    r = _make_runner(tmp_path)
    r._liveness_stats = {
        "status": "enabled",
        "xray_enabled": False,
        "tcp_enabled": True,
        "tls_enabled": True,
        "lists": {
            "blacklist": {
                "tcp_checked": 100,
                "tcp_alive": 20,
                "tls_checked": 80,
                "tls_alive": 12,
            }
        },
    }
    assert r._degraded_reasons() == []


def test_run_summary_persists_tcp_tls_canonical_counts(tmp_path: Path) -> None:
    r = _make_runner(
        tmp_path,
        "publisher:\n  status_output_file: summary.json\n",
    )
    r._liveness_stats = {
        "status": "enabled",
        "xray_enabled": False,
        "tcp_enabled": True,
        "tls_enabled": True,
        "lists": {
            "blacklist": {
                "tcp_checked": 100,
                "tcp_alive": 20,
                "tls_checked": 80,
                "tls_alive": 12,
            }
        },
    }
    path = r._write_run_summary("ok")
    assert path is not None
    payload = json.loads(resolve_safe_output_path(path).read_text(encoding="utf-8"))
    item = payload["validation"]["lists"]["blacklist"]
    assert item["alive"] == 12
    assert item["checked"] == 80


def test_run_summary_persists_mixed_xray_singbox_canonical_counts(
    tmp_path: Path,
) -> None:
    r = _make_runner(
        tmp_path,
        "publisher:\n  status_output_file: summary.json\n",
    )
    r._liveness_stats = {
        "status": "enabled",
        "xray_enabled": True,
        "singbox_enabled": True,
        "lists": {
            "blacklist": {
                "xray_alive": 2,
                "xray_checked": 2,
                "singbox_alive": 3,
                "singbox_checked": 3,
            }
        },
    }

    path = r._write_run_summary("ok")
    assert path is not None
    payload = json.loads(resolve_safe_output_path(path).read_text(encoding="utf-8"))
    item = payload["validation"]["lists"]["blacklist"]
    # External source paths must not expose the operator's local directories.
    assert payload["sources_file"] == "sources.json"
    assert item["alive"] == 5
    assert item["checked"] == 5


def test_degraded_reasons_mixed_xray_singbox_uses_generic_label(
    tmp_path: Path,
) -> None:
    r = _make_runner(tmp_path)
    r._liveness_stats = {
        "status": "enabled",
        "xray_enabled": True,
        "singbox_enabled": True,
        "lists": {
            "blacklist": {
                "xray_alive": 0,
                "xray_checked": 60,
                "singbox_alive": 0,
                "singbox_checked": 40,
            }
        },
    }

    assert r._degraded_reasons() == ["blacklist: 0 alive from 100 checked configs"]


def test_degraded_reasons_respects_disabled_validation(tmp_path: Path) -> None:
    r = _make_runner(tmp_path)
    r._liveness_stats = {
        "status": "disabled",
        "tcp_enabled": False,
        "tls_enabled": False,
        "xray_enabled": False,
        "singbox_enabled": False,
        "lists": {
            "blacklist": {
                "xray_checked": 100,
                "xray_alive": 0,
            }
        },
    }
    assert r._degraded_reasons() == []


# ===================================================================
# _finish_empty_run + publish  (line 690)
# ===================================================================


def test_finish_empty_run_with_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_finish_empty_run with publish=True calls _publish_files (line 690)."""
    _use_tmp_project_root(tmp_path, monkeypatch)
    # Configure both status_output_file and health_history_file so
    # _write_run_summary and _write_health_history return paths.
    hh = str(tmp_path / "health-history.json")
    r = _make_runner(
        tmp_path,
        "publisher:\n"
        "  status_output_file: status.json\n"
        "  split_output_files:\n"
        "    blacklist: bl.txt\n"
        f"quality:\n"
        f"  health_history_file: {hh}\n"
        f"  health_history_enabled: true\n",
    )
    # Load health history first so save() has a cache to persist.
    r._quality.health.load()

    calls: list[str] = []

    async def fake_publish(paths: list[str], **kwargs: object) -> None:
        calls.append("publish_called")
        # Check that the publish paths include summary and health
        assert any("status.json" in p for p in paths), f"no status in {paths}"
        # health-history.json stays local-only: at 69k records the single
        # Contents API PUT exceeded the practical body size and failed on
        # every run, taking the whole publish batch (exit 3) with it.
        assert not any("health-history.json" in p for p in paths), (
            f"health must not be published: {paths}"
        )

    monkeypatch.setattr(r, "_publish_files", fake_publish)

    result = asyncio.run(
        r._finish_empty_run(
            str(tmp_path / "combined.txt"),
            status="no_sources",
            publish=True,
        )
    )
    assert result == 0
    assert "publish_called" in calls


# ===================================================================
# _publish_files  (line 827: calls _publish with repo_path)
# ===================================================================


def test_publish_files_calls_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_publish_files calls _publish for each file."""
    r = _make_runner(tmp_path)
    published: list[tuple[str, str | None]] = []

    async def fake_publish(output_file: str, repo_path: str | None = None) -> None:
        published.append((output_file, repo_path))

    monkeypatch.setattr(r, "_publish", fake_publish)

    asyncio.run(r._publish_files(["a.txt", "b.txt"], combined_output_file="a.txt"))
    assert len(published) == 2
    # First file (combined) gets configured repo_path
    assert published[0][0] == "a.txt"


# ===================================================================
# _publish  (lines 832-891)
# ===================================================================


def test_publish_no_token(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """_publish skips when github_token is not set (line 832-833)."""
    caplog.set_level(logging.WARNING)
    r = _make_runner(tmp_path)
    r.github_token = None
    asyncio.run(r._publish("dummy.txt"))
    assert "GITHUB_TOKEN is not set" in caplog.text


def test_publish_no_owner_repo(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_publish skips when owner/repo not configured (lines 843-847)."""
    caplog.set_level(logging.WARNING)
    # Hermetic target resolution: Actions runners always export
    # GITHUB_REPOSITORY, which _publish_owner_repo accepts as a fallback —
    # without this the "not configured" branch never fires in CI and the
    # test walks into the network-guarded publisher instead.
    monkeypatch.delenv("GITHUB_OWNER", raising=False)
    monkeypatch.delenv("GITHUB_REPO", raising=False)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    r = _make_runner(tmp_path, github_token="gh_test")
    # The output file must EXIST for _publish to reach the owner/repo check:
    # a missing file is rejected earlier ("does not exist") and the
    # owner/repo branch would never fire (a checkout has no stray dummy.txt).
    out = resolve_safe_output_path("dummy.txt")
    out.write_text("x", encoding="utf-8")
    asyncio.run(r._publish("dummy.txt"))
    assert "owner/repo not configured" in caplog.text


def test_publish_unsafe_path(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_publish handles unsafe path ValueError (line 851-853)."""
    caplog.set_level(logging.ERROR)
    r = _make_runner(
        tmp_path,
        github_token="gh_test",
        extra_settings="publisher:\n  owner: test\n  repo: test\n",
    )
    asyncio.run(r._publish("../unsafe.txt"))
    assert "Unsafe output path for publish" in caplog.text


def test_publish_file_not_found(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_publish handles FileNotFoundError (line 857-861)."""
    caplog.set_level(logging.ERROR)
    r = _make_runner(
        tmp_path,
        github_token="gh_test",
        extra_settings="publisher:\n  owner: test\n  repo: test\n",
    )
    missing = tmp_path / "nonexistent.txt"
    monkeypatch.chdir(tmp_path)
    asyncio.run(r._publish("nonexistent.txt"))
    assert "does not exist" in caplog.text


def test_publish_read_error(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_publish handles generic read error (lines 862-864)."""
    caplog.set_level(logging.ERROR)
    r = _make_runner(
        tmp_path,
        github_token="gh_test",
        extra_settings="publisher:\n  owner: test\n  repo: test\n",
    )
    out_file = resolve_safe_output_path("out.txt")
    out_file.write_text("content", encoding="utf-8")

    # Mock read_text to raise an exception
    def bad_read(*args: object, **kwargs: object) -> str:
        raise PermissionError("access denied")

    monkeypatch.setattr(Path, "read_text", bad_read)
    asyncio.run(r._publish("out.txt"))
    assert "Cannot read output file" in caplog.text


def test_publish_import_error(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_publish handles ImportError for GitHubPublisher (lines 873-875)."""
    caplog.set_level(logging.ERROR)
    r = _make_runner(
        tmp_path,
        github_token="gh_test",
        extra_settings="publisher:\n  owner: test\n  repo: test\n",
    )
    out_file = resolve_safe_output_path("out.txt")
    out_file.write_text("content", encoding="utf-8")

    # Trigger ImportError by removing the module from cache and patching __import__
    import builtins

    original_import = builtins.__import__

    def mock_import(name: str, *args: object, **kwargs: object) -> object:
        if name == "src.publisher.github":
            raise ImportError("Simulated import error")
        return original_import(name, *args, **kwargs)

    try:
        builtins.__import__ = mock_import  # type: ignore[assignment]
        asyncio.run(r._publish("out.txt"))
    finally:
        builtins.__import__ = original_import  # type: ignore[assignment]

    assert "Cannot import GitHubPublisher" in caplog.text


def test_publish_publish_fails(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_publish handles publish_file returning not-ok (lines 886-889)."""
    caplog.set_level(logging.ERROR)
    r = _make_runner(
        tmp_path,
        github_token="gh_test",
        extra_settings="publisher:\n  owner: test\n  repo: test\n",
    )
    out_file = resolve_safe_output_path("out.txt")
    out_file.write_text("content", encoding="utf-8")

    # Mock GitHubPublisher to return failure
    mock_publisher = AsyncMock()
    mock_publisher.publish_file = AsyncMock(return_value=False)
    mock_publisher.__aenter__ = AsyncMock(return_value=mock_publisher)
    mock_publisher.__aexit__ = AsyncMock(return_value=None)

    with patch("src.publisher.github.GitHubPublisher", return_value=mock_publisher):
        asyncio.run(r._publish("out.txt"))

    assert "reported failure" in caplog.text


def test_publish_exception(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_publish handles generic exception during publish (lines 890-891)."""
    caplog.set_level(logging.ERROR)
    r = _make_runner(
        tmp_path,
        github_token="gh_test",
        extra_settings="publisher:\n  owner: test\n  repo: test\n",
    )
    out_file = resolve_safe_output_path("out.txt")
    out_file.write_text("content", encoding="utf-8")

    mock_publisher = AsyncMock()
    mock_publisher.publish_file = AsyncMock(side_effect=RuntimeError("publish crash"))
    mock_publisher.__aenter__ = AsyncMock(return_value=mock_publisher)
    mock_publisher.__aexit__ = AsyncMock(return_value=None)

    with patch("src.publisher.github.GitHubPublisher", return_value=mock_publisher):
        asyncio.run(r._publish("out.txt"))

    assert "Publish failed" in caplog.text


# ===================================================================
# run() — early exit paths
# ===================================================================


@pytest.mark.asyncio
async def test_run_no_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """run() returns 0 when no sources are fetched (lines 148-154)."""

    async def no_sources() -> list[object]:
        return []

    r = _make_runner(tmp_path)
    monkeypatch.setattr(r, "_fetch_sources", no_sources)
    count = await r.run(output_file=str(tmp_path / "out.txt"), publish=False)
    assert count == 0


@pytest.mark.asyncio
async def test_run_no_configs_parsed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run() returns 0 when no configs parsed (lines 164-172)."""

    async def fake_fetch() -> list[str]:
        return ["data"]

    async def fake_parse(results: object) -> dict[str, list[Config]]:
        return {}

    r = _make_runner(tmp_path)
    monkeypatch.setattr(r, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(r, "_parse_all_by_list", fake_parse)
    count = await r.run(output_file=str(tmp_path / "out.txt"), publish=False)
    assert count == 0


@pytest.mark.asyncio
async def test_run_no_allowed_countries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run() returns 0 when all configs filtered by country (lines 186-191)."""

    async def fake_fetch() -> list[str]:
        return ["data"]

    async def fake_parse(results: object) -> dict[str, list[Config]]:
        return {"mixed": [_mk("a.de")]}

    r = _make_runner(tmp_path)
    monkeypatch.setattr(r, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(r, "_parse_all_by_list", fake_parse)
    monkeypatch.setattr(r, "_preprocess_configs", lambda configs, **kw: [])
    count = await r.run(output_file=str(tmp_path / "out.txt"), publish=False)
    assert count == 0


@pytest.mark.asyncio
async def test_run_no_live_configs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run() returns 0 when no configs survive liveness (lines 196-202)."""

    async def fake_fetch() -> list[str]:
        return ["data"]

    async def fake_parse(results: object) -> dict[str, list[Config]]:
        return {"mixed": [_mk("a.de")]}

    async def fake_validate(data: dict[str, list[Config]]) -> dict[str, list[Config]]:
        return {}

    r = _make_runner(tmp_path)
    monkeypatch.setattr(r, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(r, "_parse_all_by_list", fake_parse)
    monkeypatch.setattr(r, "_preprocess_configs", lambda configs, **kw: [_mk("a.de")])
    monkeypatch.setattr(r, "_validate_liveness_by_list", fake_validate)
    count = await r.run(output_file=str(tmp_path / "out.txt"), publish=False)
    assert count == 0


@pytest.mark.asyncio
async def test_run_no_quality_configs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run() returns 0 when quality filter removes all configs (lines 204-210)."""

    async def fake_fetch() -> list[str]:
        return ["data"]

    async def fake_parse(results: object) -> dict[str, list[Config]]:
        return {"mixed": [_mk("a.de")]}

    r = _make_runner(tmp_path)
    monkeypatch.setattr(r, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(r, "_parse_all_by_list", fake_parse)
    monkeypatch.setattr(r, "_preprocess_configs", lambda configs, **kw: [_mk("a.de")])

    async def fake_validate(data: dict[str, list[Config]]) -> dict[str, list[Config]]:
        return data

    monkeypatch.setattr(r, "_validate_liveness_by_list", fake_validate)
    # Quality returns empty
    monkeypatch.setattr(r, "_apply_quality_filters", lambda data: {})
    count = await r.run(output_file=str(tmp_path / "out.txt"), publish=False)
    assert count == 0


# ===================================================================
# run() — full successful run with mix + split + publish
# ===================================================================


def _make_success_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    publish: bool = False,
) -> PipelineRunner:
    """Create a runner pre-configured for a successful pipeline run."""
    bl = str(tmp_path / "bl.txt")
    wl = str(tmp_path / "wl.txt")
    mix = str(tmp_path / "mix.txt")
    combined = str(tmp_path / "combined.txt")
    status = str(tmp_path / "status.json")
    extra = (
        f"aggregator:\n  max_configs_in_output: 100\n"
        f"publisher:\n"
        f"  output_file: {combined}\n"
        f"  mix_output_file: {mix}\n"
        f"  split_output_files:\n"
        f"    blacklist: {bl}\n"
        f"    whitelist: {wl}\n"
        f"  status_output_file: {status}\n"
        f"  owner: test_owner\n"
        f"  repo: test_repo\n"
    )
    _use_tmp_project_root(tmp_path, monkeypatch)
    r = _make_runner(tmp_path, extra_settings=extra)

    async def fake_fetch() -> list[str]:
        return ["data"]

    async def fake_parse(results: object) -> dict[str, list[Config]]:
        return {
            "blacklist": [_mk("bl1.de", "DE"), _mk("bl2.fr", "FR")],
            "whitelist": [_mk("wl1.ru", "RU"), _mk("wl2.de", "DE")],
        }

    async def fake_publish(output_file: str, repo_path: str | None = None) -> None:
        pass

    async def fake_publish_files(output_files: list[str], **kwargs: object) -> None:
        pass

    async def fake_validate_by_list(
        data: dict[str, list[Config]],
    ) -> dict[str, list[Config]]:
        return data

    monkeypatch.setattr(r, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(r, "_parse_all_by_list", fake_parse)
    monkeypatch.setattr(
        r,
        "_preprocess_configs",
        lambda configs, **kw: list(configs),
    )
    monkeypatch.setattr(r, "_validate_liveness_by_list", fake_validate_by_list)
    monkeypatch.setattr(
        r,
        "_apply_quality_filters",
        lambda data: data,
    )
    if publish:
        monkeypatch.setattr(r, "_publish", fake_publish)
        monkeypatch.setattr(r, "_publish_files", fake_publish_files)

    return r


@pytest.mark.asyncio
async def test_ru_source_contribution_before_dedup_and_after_quality(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    report = tmp_path / "status.json"
    runner = _make_runner(tmp_path, f"publisher:\n  status_output_file: {report}\n")
    runner.settings["validator"].update(
        ru_transfer_check=True, allowed_countries=["DE"]
    )
    sources = [
        SourceResult(source_name=source, list_type=group)
        for source, group in (
            ("one", "blacklist"),
            ("two", "blacklist"),
            ("three", "whitelist"),
            ("empty", "whitelist"),
        )
    ]

    def candidate(name: str, source: str, country: str = "DE") -> Config:
        cfg = _mk(f"{name}.example.net", country)
        cfg.source_name = source
        return cfg

    parsed = {
        "blacklist": [
            candidate("common", "one"),
            candidate("common", "one"),
            candidate("common", "two"),
            candidate("slow", "one"),
            candidate("failed", "one"),
            candidate("unique", "two"),
        ],
        "whitelist": [candidate("common", "three"), candidate("geo", "empty", "JP")],
    }
    monkeypatch.setattr(runner, "_parse_all_by_list", AsyncMock(return_value=parsed))

    def exclude(data: dict[str, list[Config]], name: str) -> dict[str, list[Config]]:
        return {
            label: [cfg for cfg in rows if not cfg.address.startswith(name)]
            for label, rows in data.items()
        }

    async def validate(data: dict[str, list[Config]]) -> dict[str, list[Config]]:
        assert len(data["blacklist"]) == 4
        return exclude(data, "failed")

    monkeypatch.setattr(runner, "_validate_liveness_by_list", validate)
    monkeypatch.setattr(
        runner, "_apply_quality_filters", lambda data: exclude(data, "slow")
    )
    path = str(tmp_path / "subscription.txt")
    await runner._pipeline(sources, path, publish=False)
    payload = json.loads(report.read_text(encoding="utf-8"))
    scores = payload["sources"]["by_source"]
    assert scores["one"]["blacklist"] == {
        "eligible": 3,
        "exclusive": 2,
        "shared": 1,
        "passed": 2,
        "combined": 1,
        "combined_exclusive": 0,
    }
    assert scores["two"]["blacklist"] == {
        "eligible": 2,
        "exclusive": 1,
        "shared": 1,
        "passed": 2,
        "combined": 2,
        "combined_exclusive": 1,
    }
    assert scores["three"]["whitelist"]["shared"] == 1
    assert scores["three"]["whitelist"]["combined_exclusive"] == 0
    assert not any(scores["empty"]["whitelist"].values())
    assert "example.net" not in json.dumps(scores)
    assert runner._context.ru_contribution is None

    # A fresh run must report zeros, even if it stops before validation.
    monkeypatch.setattr(runner, "_parse_all_by_list", AsyncMock(return_value={}))
    await runner._pipeline(sources[:1], path, publish=False)
    scores = json.loads(report.read_text(encoding="utf-8"))["sources"]["by_source"]
    assert set(scores) == {"one"}
    assert not any(scores["one"]["blacklist"].values())
    runner.settings["validator"]["ru_transfer_check"] = False
    await runner._pipeline(sources[:1], path, publish=False)
    assert "by_source" not in json.loads(report.read_text(encoding="utf-8"))["sources"]


@pytest.mark.asyncio
async def test_clear_ru_contribution_when_history_flush_is_cancelled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    runner = _make_runner(tmp_path)
    runner._context.ru_contribution = RuSourceContribution()
    monkeypatch.setattr(runner, "_pipeline_body", AsyncMock(return_value=1))
    save = MagicMock(side_effect=OSError("output unavailable"))
    save_proxy = MagicMock(side_effect=asyncio.CancelledError)
    monkeypatch.setattr(runner, "_write_health_history", save)
    monkeypatch.setattr(runner, "_save_proxy_health_history", save_proxy)

    with pytest.raises(asyncio.CancelledError):
        await runner._pipeline([], str(tmp_path / "out.txt"), publish=False)

    assert runner._context.ru_contribution is None
    save.assert_called_once_with()
    save_proxy.assert_called_once_with()
    assert "Could not persist health history after the run" in caplog.text


@pytest.mark.asyncio
async def test_run_full_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run() completes full pipeline with mix + split outputs (lines 238-278)."""
    r = _make_success_runner(tmp_path, monkeypatch, publish=False)
    combined = str(tmp_path / "combined.txt")
    count = await r.run(output_file=combined, publish=False)
    assert count > 0
    # Combined output was written
    assert Path(combined).exists()
    # Split outputs were written
    assert Path(tmp_path / "bl.txt").exists()
    assert Path(tmp_path / "wl.txt").exists()
    # Mix output was written
    assert Path(tmp_path / "mix.txt").exists()


@pytest.mark.asyncio
async def test_run_full_success_with_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run() completes full pipeline with publish (line 287)."""
    r = _make_success_runner(tmp_path, monkeypatch, publish=True)
    combined = str(tmp_path / "combined.txt")
    count = await r.run(output_file=combined, publish=True)
    assert count > 0


def _runner_with_min_publish(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    min_publish: int,
    *,
    extra_publisher: str = "",
) -> tuple[PipelineRunner, list[list[str]]]:
    """Runner whose publish step records the files it was asked to publish."""
    bl = str(tmp_path / "bl.txt")
    wl = str(tmp_path / "wl.txt")
    mix = str(tmp_path / "mix.txt")
    combined = str(tmp_path / "combined.txt")
    status = str(tmp_path / "status.json")
    extra = (
        f"aggregator:\n  max_configs_in_output: 100\n"
        f"publisher:\n"
        f"  output_file: {combined}\n"
        f"  mix_output_file: {mix}\n"
        f"  split_output_files:\n"
        f"    blacklist: {bl}\n"
        f"    whitelist: {wl}\n"
        f"  status_output_file: {status}\n"
        f"  owner: test_owner\n"
        f"  repo: test_repo\n"
        f"  min_publish_configs: {min_publish}\n"
        f"{extra_publisher}"
    )
    _use_tmp_project_root(tmp_path, monkeypatch)
    r = _make_runner(tmp_path, extra_settings=extra)

    async def fake_fetch() -> list[str]:
        return ["data"]

    async def fake_parse(results: object) -> dict[str, list[Config]]:
        return {
            "blacklist": [_mk("bl1.de", "DE"), _mk("bl2.fr", "FR")],
            "whitelist": [_mk("wl1.ru", "RU"), _mk("wl2.de", "DE")],
        }

    async def fake_validate(data: dict[str, list[Config]]) -> dict[str, list[Config]]:
        return data

    monkeypatch.setattr(r, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(r, "_parse_all_by_list", fake_parse)
    monkeypatch.setattr(r, "_preprocess_configs", lambda configs, **kw: list(configs))
    monkeypatch.setattr(r, "_validate_liveness_by_list", fake_validate)
    monkeypatch.setattr(r, "_apply_quality_filters", lambda data: data)

    published: list[list[str]] = []

    async def record_publish_files(output_files: list[str], **kwargs: object) -> bool:
        published.append(list(output_files))
        return True

    monkeypatch.setattr(r, "_publish_files", record_publish_files)
    return r, published


@pytest.mark.asyncio
async def test_run_publish_floor_skips_subscription_below_min(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Below min_publish_configs the subscription is not published (floor)."""
    combined = str(tmp_path / "combined.txt")
    status = str(tmp_path / "status.json")
    r, published = _runner_with_min_publish(tmp_path, monkeypatch, min_publish=100)
    count = await r.run(output_file=combined, publish=True)
    assert count > 0  # 4 configs survive locally
    assert published, "publish was not invoked"
    sent = published[0]
    # The near-empty combined subscription must NOT be published: publishing it
    # would overwrite a working subscription with only 4 configs (< min 100).
    assert combined not in sent
    # Metadata (run summary) is still published so tooling sees the status.
    assert status in sent


@pytest.mark.asyncio
async def test_run_publish_floor_disabled_when_min_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With min_publish_configs=0 the subscription is published normally."""
    combined = str(tmp_path / "combined.txt")
    r, published = _runner_with_min_publish(tmp_path, monkeypatch, min_publish=0)
    count = await r.run(output_file=combined, publish=True)
    assert count > 0
    assert published, "publish was not invoked"
    assert combined in published[0]


def test_filter_empty_subscription_slices_skips_empty(
    tmp_path: Path,
) -> None:
    """An empty split/mix slice is not published over a working file.

    The combined floor already drops every subscription file when the whole
    run is too small; this per-file floor stops a single empty slice (while
    the combined output is fine) from wiping a previously published slice.
    """
    runner = _make_runner(tmp_path)
    combined = tmp_path / "subscription.txt"
    combined.write_text("vless://x@1.2.3.4:443#c\n", encoding="utf-8")
    blacklist = tmp_path / "subscription-blacklist.txt"
    blacklist.write_text("", encoding="utf-8")  # empty slice
    whitelist = tmp_path / "subscription-whitelist.txt"
    whitelist.write_text("vless://y@5.6.7.8:443#w\n", encoding="utf-8")
    # Drive the helper with an explicit set of subscription slices so the test
    # does not depend on the operator's split configuration.
    runner._configured_subscription_output_paths = lambda _: [  # type: ignore[method-assign]
        str(combined),
        str(blacklist),
        str(whitelist),
    ]
    out = runner._filter_empty_subscription_slices(
        [str(combined), str(blacklist), str(whitelist)],
        str(combined),
    )
    assert str(blacklist) not in out
    assert str(combined) in out
    assert str(whitelist) in out


@pytest.mark.asyncio
async def test_run_no_mix_configs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run() handles empty mix output gracefully (line 244-246)."""
    extra = (
        "aggregator:\n  max_configs_in_output: 100\n"
        "publisher:\n"
        "  output_file: combined.txt\n"
        "  mix_output_file: mix.txt\n"
    )
    _use_tmp_project_root(tmp_path, monkeypatch)
    r = _make_runner(tmp_path, extra_settings=extra)

    async def fake_fetch() -> list[str]:
        return ["data"]

    async def fake_parse(results: object) -> dict[str, list[Config]]:
        return {"blacklist": [_mk("bl.de", "DE")]}

    monkeypatch.setattr(r, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(r, "_parse_all_by_list", fake_parse)
    monkeypatch.setattr(r, "_preprocess_configs", lambda configs, **kw: list(configs))

    async def fake_validate(data: dict[str, list[Config]]) -> dict[str, list[Config]]:
        return data

    monkeypatch.setattr(r, "_validate_liveness_by_list", fake_validate)
    monkeypatch.setattr(r, "_apply_quality_filters", lambda data: data)
    # No whitelist configs -> mix output is empty
    monkeypatch.setattr(r, "_build_mixed_output", lambda a, b: [])

    combined = str(tmp_path / "combined.txt")
    count = await r.run(output_file=combined, publish=False)
    assert count > 0


@pytest.mark.asyncio
async def test_run_empty_split_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run() handles empty split output (lines 268-270)."""
    bl = str(tmp_path / "bl.txt")
    wl = str(tmp_path / "wl.txt")
    extra = (
        f"aggregator:\n  max_configs_in_output: 100\n"
        f"publisher:\n"
        f"  output_file: combined.txt\n"
        f"  split_output_files:\n"
        f"    blacklist: {bl}\n"
        f"    whitelist: {wl}\n"
    )
    _use_tmp_project_root(tmp_path, monkeypatch)
    r = _make_runner(tmp_path, extra_settings=extra)

    async def fake_fetch() -> list[str]:
        return ["data"]

    async def fake_parse(results: object) -> dict[str, list[Config]]:
        # Only blacklist, no whitelist
        return {"blacklist": [_mk("bl.de", "DE")]}

    monkeypatch.setattr(r, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(r, "_parse_all_by_list", fake_parse)
    monkeypatch.setattr(r, "_preprocess_configs", lambda configs, **kw: list(configs))

    async def fake_validate(data: dict[str, list[Config]]) -> dict[str, list[Config]]:
        return data

    monkeypatch.setattr(r, "_validate_liveness_by_list", fake_validate)
    monkeypatch.setattr(r, "_apply_quality_filters", lambda data: data)

    combined = str(tmp_path / "combined.txt")
    count = await r.run(output_file=combined, publish=False)
    assert count > 0
    # Both split files should exist (whitelist written empty)
    assert Path(tmp_path / "bl.txt").exists()
    assert Path(tmp_path / "wl.txt").exists()


@pytest.mark.asyncio
async def test_run_summary_drops_location_stats_of_previous_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second run() must not report location outputs from the first run."""
    extra = (
        "aggregator:\n  max_configs_in_output: 100\n"
        "publisher:\n"
        "  output_file: output/combined.txt\n"
        "  location_output_dir: output/locations\n"
        "  location_output_limit: 5\n"
        "  location_outputs_enabled: true\n"
        "  status_output_file: output/status.json\n"
    )
    r = _make_runner(tmp_path, extra_settings=extra)
    parsed: dict[str, list[Config]] = {"blacklist": [_mk("de.example", "DE")]}

    async def fake_fetch() -> list[str]:
        return ["data"]

    async def fake_parse(results: object) -> dict[str, list[Config]]:
        return {key: list(value) for key, value in parsed.items()}

    async def fake_validate(data: dict[str, list[Config]]) -> dict[str, list[Config]]:
        return data

    monkeypatch.setattr(r, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(r, "_parse_all_by_list", fake_parse)
    monkeypatch.setattr(r, "_preprocess_configs", lambda configs, **kw: list(configs))
    monkeypatch.setattr(r, "_validate_liveness_by_list", fake_validate)
    monkeypatch.setattr(r, "_apply_quality_filters", lambda data: data)

    summary_path = resolve_safe_output_path("output/status.json")

    await r.run(output_file="output/combined.txt", publish=False)
    first = json.loads(summary_path.read_text(encoding="utf-8"))
    assert "location_de" in first["outputs"]

    parsed["blacklist"] = [_mk("ru.example", "RU")]
    await r.run(output_file="output/combined.txt", publish=False)
    second = json.loads(summary_path.read_text(encoding="utf-8"))

    assert "location_ru" in second["outputs"]
    # The vanished country is reported with the count it now has (0), never
    # with the first run's numbers — the file is rewritten and republished.
    assert second["outputs"]["location_de"]["count"] == 0
    # The vanished country keeps an *empty* file: it is republished so the copy
    # already served from the repo stops handing out the first run's configs.
    stale = resolve_safe_output_path("output/locations/subscription-DE.txt")
    assert stale.exists()
    decoded = base64.b64decode(stale.read_text(encoding="utf-8")).decode("utf-8")
    assert "de.example" not in decoded


# ===================================================================
# _notify_error — related to error notification
# ===================================================================


def test_record_output_stats(tmp_path: Path) -> None:
    """_record_output_stats stores structured output stats."""
    r = _make_runner(tmp_path)
    cfgs = [_mk("a.de", "DE"), _mk("b.fr", "FR")]
    r._record_output_stats("combined", "out.txt", cfgs)
    stats = r._output_stats["combined"]
    assert stats["count"] == 2
    assert "DE" in stats["countries"]


# ===================================================================
# _process_and_write_configs  (lines 533-540)
# ===================================================================


def test_process_and_write_configs_empty(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_process_and_write_configs returns 0 when no configs survive."""
    caplog.set_level(logging.WARNING)
    r = _make_runner(tmp_path)
    monkeypatch.setattr(r, "_process_configs", lambda configs, **kw: [])
    result = r._process_and_write_configs([], str(tmp_path / "out.txt"), label="test")
    assert result == 0
    assert "No configs for" in caplog.text


def test_process_and_write_configs_success(tmp_path: Path) -> None:
    """_process_and_write_configs writes output and returns count."""
    r = _make_runner(tmp_path)
    cfgs = [_mk("a.de", "DE")]
    result = r._process_and_write_configs(cfgs, str(tmp_path / "out.txt"), label="test")
    assert result > 0


# ===================================================================
# _write_empty_secondary_outputs
# ===================================================================


def test_write_empty_secondary_outputs(tmp_path: Path) -> None:
    """_write_empty_secondary_outputs creates empty split/mix files."""
    mix_file = str(tmp_path / "mix.txt")
    bl_file = str(tmp_path / "bl.txt")
    combined = str(tmp_path / "combined.txt")
    r = _make_runner(
        tmp_path,
        f"publisher:\n"
        f"  output_file: {combined}\n"
        f"  mix_output_file: {mix_file}\n"
        f"  split_output_files:\n"
        f"    blacklist: {bl_file}\n",
    )
    r._write_empty_secondary_outputs(combined)
    assert Path(mix_file).exists()
    assert Path(bl_file).exists()


@pytest.mark.asyncio
async def test_finish_empty_run_publishes_emptied_location_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A retired LOCATION file is the one placeholder that still publishes.

    This used to be titled "opt-out restores full-set placeholder publishing" and
    asserted that ``min_publish_configs: 0`` put the combined subscription back
    into the publish set. That is the exact contract that was removed: the
    setting now disables the numeric count floor and nothing else, so an empty
    run's combined/split/mix stay unpublished. Location files keep their
    exception, because a per-country file is emptied precisely to retire a
    country that disappeared REMOTELY and nothing else replaces it.
    """
    r = _make_runner(
        tmp_path,
        "publisher:\n"
        "  output_file: output/combined.txt\n"
        "  min_publish_configs: 0\n"
        "  location_output_dir: output/locations\n"
        "  location_output_limit: 5\n"
        "  location_outputs_enabled: true\n",
    )
    loc_dir = resolve_safe_output_path("output/locations")
    loc_dir.mkdir(parents=True)
    stale = loc_dir / "subscription-DE.txt"
    stale.write_text("stale-live-list", encoding="utf-8")

    published: list[str] = []

    async def fake_publish(paths: list[str], **_kwargs: object) -> bool:
        published.extend(paths)
        return True

    monkeypatch.setattr(r, "_publish_files", fake_publish)

    count = await r._finish_empty_run(
        "output/combined.txt",
        status="no_sources",
        publish=True,
    )

    assert count == 0
    # The vanished country is retired...
    assert any("subscription-DE.txt" in path for path in published)
    assert stale.exists()
    assert stale.read_text(encoding="utf-8") != "stale-live-list"
    # ...while the live subscription is NOT replaced by its placeholder, even
    # though the operator asked for the count floor to be switched off.
    assert not any("combined.txt" in path for path in published)


@pytest.mark.asyncio
async def test_finish_empty_run_keeps_remote_subscription_by_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default empty-run floor keeps the previous remote subscription intact.

    The old behavior published watermark-only placeholders for every file,
    wiping the live subscription on what is usually an infrastructure
    failure; the workflow's "<10" check ran only after that publication.
    """
    r = _make_runner(
        tmp_path,
        "publisher:\n"
        "  output_file: output/combined.txt\n"
        "  status_output_file: output/status.json\n"
        "  location_output_dir: output/locations\n"
        "  location_output_limit: 5\n"
        "  location_outputs_enabled: true\n",
    )
    loc_dir = resolve_safe_output_path("output/locations")
    loc_dir.mkdir(parents=True)
    stale = loc_dir / "subscription-DE.txt"
    stale.write_text("stale-live-list", encoding="utf-8")

    published: list[str] = []

    async def fake_publish(paths: list[str], **_kwargs: object) -> bool:
        published.extend(paths)
        return True

    monkeypatch.setattr(r, "_publish_files", fake_publish)

    count = await r._finish_empty_run(
        "output/combined.txt",
        status="no_sources",
        publish=True,
    )

    assert count == 0
    # Subscription artifacts stay unpublished...
    assert not any("combined.txt" in path for path in published)
    assert not any("subscription-DE.txt" in path for path in published)
    # ...but metadata still goes out so tooling sees the empty status.
    assert any(path.endswith("status.json") for path in published)
    # The local placeholders were still written (workflow verify step reads them).
    assert stale.exists()
    assert stale.read_text(encoding="utf-8") != "stale-live-list"


@pytest.mark.asyncio
async def test_finish_empty_run_with_floor_disabled_stays_truthful(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``min_publish_configs: 0`` publishes metadata only, and says so.

    The opt-out disables the count floor, not the empty-slice guard: a fully
    empty run has nothing publishable, so the live subscription must survive.
    Withholding is a normal outcome (the exit code stays 0) and the plan names
    every artifact it held back.
    """
    r = _make_runner(
        tmp_path,
        "publisher:\n"
        "  output_file: output/combined.txt\n"
        "  status_output_file: output/status.json\n"
        "  min_publish_configs: 0\n"
        "  mix_output_file: output/mix.txt\n"
        "  split_output_files:\n"
        "    blacklist: output/bl.txt\n",
    )
    published: list[str] = []
    plans: list[Any] = []

    async def fake_publish(
        paths: list[str],
        *,
        plan: Any = None,
        **_kwargs: object,
    ) -> bool:
        published.extend(paths)
        plans.append(plan)
        return True

    monkeypatch.setattr(r, "_publish_files", fake_publish)

    assert (
        await r._finish_empty_run(
            "output/combined.txt", status="no_sources", publish=True
        )
        == 0
    )

    # The local placeholders are still written for the workflow's verify step.
    for name in ("combined.txt", "mix.txt", "bl.txt"):
        assert resolve_safe_output_path(f"output/{name}").exists()
        assert not any(name in path for path in published)
    assert any(path.endswith("status.json") for path in published)
    # The plan itself carries metadata only, and names what it withheld.
    plan = plans[0]
    assert [Path(path).name for path in plan.paths] == ["status.json"]
    assert {Path(path).name for path in plan.withheld} == {
        "combined.txt",
        "mix.txt",
        "bl.txt",
    }
    assert plan.invalid == []
    # Withholding is a normal outcome, not a failure: the exit code stays 0.
    assert r._publish_ok is True
    assert r._publish_outcome.failed is False
    # ...and the summary still describes the run truthfully.
    summary = json.loads(
        resolve_safe_output_path("output/status.json").read_text(encoding="utf-8"),
    )
    assert summary["status"] == "no_sources"
    assert summary["outputs"]["combined"]["count"] == 0
    assert summary["outputs"]["mix"]["count"] == 0


@pytest.mark.asyncio
async def test_finish_empty_run_keeps_location_stats_in_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty run still reports every emptied location file in run-summary.

    The stats reset used to happen AFTER ``_write_empty_secondary_outputs``
    recorded the location_* entries, so they vanished from the summary of
    every empty run while the emptied files were still written and published.
    """
    r = _make_runner(
        tmp_path,
        "publisher:\n"
        "  status_output_file: output/status.json\n"
        "  location_output_dir: output/locations\n"
        "  location_output_limit: 5\n"
        "  location_outputs_enabled: true\n",
    )
    loc_dir = resolve_safe_output_path("output/locations")
    loc_dir.mkdir(parents=True)
    (loc_dir / "subscription-DE.txt").write_text("stale", encoding="utf-8")

    await r._finish_empty_run(
        "output/combined.txt",
        status="no_sources",
        publish=False,
    )
    summary = json.loads(
        resolve_safe_output_path("output/status.json").read_text(encoding="utf-8"),
    )
    assert "location_de" in summary["outputs"]
    assert summary["outputs"]["location_de"]["count"] == 0


# ===================================================================
# _configured_subscription_output_paths
# ===================================================================


def test_configured_subscription_output_paths(tmp_path: Path) -> None:
    """Returns all subscription paths including mix and splits."""
    r = _make_runner(
        tmp_path,
        "publisher:\n"
        "  output_file: combined.txt\n"
        "  mix_output_file: mix.txt\n"
        "  split_output_files:\n"
        "    blacklist: bl.txt\n",
    )
    paths = r._configured_subscription_output_paths("combined.txt")
    assert "combined.txt" in paths
    assert "mix.txt" in paths
    assert "bl.txt" in paths


# ===================================================================
# regressions: publish bookkeeping, settings guard, fetch reporting
# ===================================================================


@pytest.mark.asyncio
@pytest.mark.usefixtures("no_publish_target")
async def test_finish_empty_run_records_publish_outcome(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty run must report whether its artifacts really were published.

    ``_finish_empty_run`` threw the ``_publish_files`` result away, so an empty
    run always looked like a failed publish and the CLI had to treat every
    ``count == 0`` run as successful — hiding the one case that matters: empty
    local files that never reached the repository, leaving the previous, dead
    subscription live.
    """
    r = _make_runner(
        tmp_path,
        "publisher:\n  status_output_file: output/status.json\n",
        github_token="t",
    )
    outcome = True

    async def fake_publish(output_file: str, repo_path: str | None = None) -> bool:
        return outcome

    monkeypatch.setattr(r, "_publish", fake_publish)
    r._publish_ok = False

    await r._finish_empty_run("output/combined.txt", status="no_sources", publish=True)
    assert r._publish_ok is True

    outcome = False
    await r._finish_empty_run("output/combined.txt", status="no_sources", publish=True)
    assert r._publish_ok is False


@pytest.mark.asyncio
@pytest.mark.usefixtures("github_api_dns")
async def test_publish_files_dedups_separator_variants(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The same file spelled with both separators is published once.

    Location files are built with ``pathlib`` (``output\\x.txt`` on Windows)
    while configured outputs keep the ``output/x.txt`` spelling, so a plain
    string dedup let one repo path be committed twice per run.
    """
    r = _make_runner(tmp_path, github_token="t")
    published: list[str] = []

    async def fake_publish(output_file: str, repo_path: str | None = None) -> bool:
        published.append(output_file)
        return True

    monkeypatch.setattr(r, "_publish", fake_publish)
    ok = await r._publish_files(
        ["output/subscription-mix.txt", "output\\subscription-mix.txt"],
    )
    assert ok is True
    # Separator-normalised: the spelling that survives the dedup depends on
    # the platform's path semantics, but it is one publish, not two.
    assert [p.replace("\\", "/") for p in published] == ["output/subscription-mix.txt"]


@pytest.mark.asyncio
async def test_publish_files_reuses_one_publisher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All files of one batch go through a single GitHubPublisher.

    A publisher per file meant a fresh ``httpx.AsyncClient`` (CA bundle parse
    plus TLS handshake) for every output — tens of seconds of blocked event
    loop on a run with per-country files.
    """
    r = _make_runner(
        tmp_path,
        "publisher:\n  owner: o\n  repo: rp\n",
        github_token="t",
    )
    created: list[MagicMock] = []
    # Repo paths must be project-relative: an absolute path outside the
    # project root is refused (_repo_path_for) rather than committed as a
    # garbage path like C:/Users/... The isolated project root (conftest)
    # is where relative outputs resolve.
    root = Path(resolve_safe_output_path("."))
    (root / "output").mkdir(exist_ok=True)
    first = root / "output" / "first.txt"
    first.write_text("data", encoding="utf-8")
    second = root / "output" / "second.txt"
    second.write_text("data", encoding="utf-8")

    def _factory(**_kwargs: object) -> MagicMock:
        publisher = MagicMock()
        publisher.publish_file = AsyncMock(return_value=True)
        publisher.__aenter__ = AsyncMock(return_value=publisher)
        publisher.__aexit__ = AsyncMock(return_value=False)
        created.append(publisher)
        return publisher

    module = MagicMock()
    module.GitHubPublisher = _factory
    monkeypatch.setitem(sys.modules, "src.publisher.github", module)

    ok = await r._publish_files([str(first), str(second)])
    assert ok is True
    assert len(created) == 1
    assert created[0].publish_file.await_count == 2


@pytest.mark.asyncio
async def test_publish_files_warns_when_repo_path_differs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """publisher.output_file only renames the repo copy — say so.

    The key is documented as "combined output path", but the local file always
    follows ``--output``; without the warning the repo keeps two combined
    files, one of which is never refreshed again.
    """
    r = _make_runner(
        tmp_path,
        "publisher:\n  output_file: output/all-configs.txt\n",
        github_token="t",
    )

    async def fake_publish(output_file: str, repo_path: str | None = None) -> bool:
        return True

    monkeypatch.setattr(r, "_publish", fake_publish)
    caplog.set_level(logging.WARNING)
    await r._publish_files(
        ["output/subscription.txt"],
        combined_output_file="output/subscription.txt",
    )
    assert "only renames the combined subscription" in caplog.text


@pytest.mark.asyncio
async def test_run_refuses_missing_settings_file(tmp_path: Path) -> None:
    """A mistyped --settings path must stop the run, not silently use defaults.

    On defaults ``tcp/tls/xray_enabled`` are false and ``allowed_countries`` is
    empty, so the run published unvalidated configs and still exited 0.
    """
    r = PipelineRunner(
        settings_path=str(tmp_path / "typo.yaml"),
        sources_path=str(tmp_path / "sources.json"),
    )
    with pytest.raises(FileNotFoundError, match="Settings file not found"):
        await r.run(output_file=str(tmp_path / "out.txt"))


def test_write_run_summary_warns_without_status_file(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """No status_output_file means no run summary at all — warn about it."""
    r = _make_runner(tmp_path)
    caplog.set_level(logging.WARNING)
    assert r._write_run_summary("ok") is None
    assert "status_output_file is not configured" in caplog.text


def test_source_fetcher_reports_failed_sources(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A source that returned an error is logged and counted.

    ``SourceResult.error`` was read nowhere: a 404 counted as a fetched result,
    its subscription silently became empty and the run still reported "ok".
    """
    from src.scheduler.stages.fetch import SourceFetcher
    from src.sources.manager import SourceResult

    caplog.set_level(logging.WARNING)
    stats = SourceFetcher._report_failures(
        [
            SourceResult(source_name="good", files=[("a.txt", "x")]),
            SourceResult(source_name="dead", error="url source is empty or not found"),
        ],
    )
    assert stats == {
        "total": 2,
        "ok": 1,
        "failed": 1,
        "errors": [
            {"source": "dead", "error": "url source is empty or not found"},
        ],
    }
    assert "dead" in caplog.text


@pytest.mark.asyncio
async def test_run_summary_reports_source_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """run-summary.json carries the fetch outcome, not only the outputs."""
    r = _make_runner(
        tmp_path,
        "publisher:\n  status_output_file: output/status.json\n",
    )
    # The summary reads the per-run snapshot captured by _fetch_sources (the
    # context attribute is cleared mid-run); set the snapshot directly here.
    r._run_source_stats = {
        "total": 2,
        "ok": 1,
        "failed": 1,
        "errors": [{"source": "dead", "error": "404"}],
    }
    monkeypatch.setattr(r._writer, "_write_location_outputs", lambda *a, **k: [])
    summary_file = r._write_run_summary("ok")
    assert summary_file is not None
    payload = json.loads(
        resolve_safe_output_path(summary_file).read_text(encoding="utf-8"),
    )
    assert payload["sources"]["failed"] == 1
    assert payload["sources"]["errors"][0]["source"] == "dead"


@pytest.mark.asyncio
async def test_publish_files_without_paths_opens_nothing(tmp_path: Path) -> None:
    """An empty batch must not open a GitHub client just to close it."""
    r = _make_runner(tmp_path, "publisher:\n  owner: o\n  repo: rp\n", github_token="t")
    assert await r._publish_files([]) is True


@pytest.mark.asyncio
async def test_publish_files_falls_back_when_publisher_cannot_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A publisher that cannot be built must not stop the per-file path."""
    r = _make_runner(tmp_path, "publisher:\n  owner: o\n  repo: rp\n", github_token="t")
    published: list[str] = []

    async def fake_publish(output_file: str, repo_path: str | None = None) -> bool:
        published.append(output_file)
        return True

    def _boom(**_kwargs: object) -> object:
        msg = "no client"
        raise RuntimeError(msg)

    module = MagicMock()
    module.GitHubPublisher = _boom
    monkeypatch.setitem(sys.modules, "src.publisher.github", module)
    monkeypatch.setattr(r, "_publish", fake_publish)
    caplog.set_level(logging.ERROR)

    assert await r._publish_files(["output/x.txt"]) is True
    assert published == ["output/x.txt"]
    assert "shared GitHub publisher" in caplog.text


def test_runner_publish_helpers_cover_validation_and_outcome(tmp_path: Path) -> None:
    r = _make_runner(
        tmp_path,
        "publisher:\n"
        "  min_publish_configs: 0\n"
        "  status_output_file: output/summary.json\n"
        "  clash_output_file: output/clash.yaml\n",
    )
    root = resolve_safe_output_path(".", strict=True)
    output = root / "output"
    output.mkdir()
    valid_link = "vless://11111111-1111-4111-8111-111111111111@example.com:443"
    encoded = base64.b64encode((valid_link + "\n").encode()).decode()
    subscription = output / "subscription.txt"
    subscription.write_text(encoded, encoding="utf-8")
    empty = output / "empty.txt"
    empty.write_text("", encoding="utf-8")
    plain = output / "plain.txt"
    plain.write_text(valid_link, encoding="utf-8")
    invalid = output / "invalid.txt"
    invalid.write_text("not-base64!", encoding="utf-8")
    non_link = output / "non-link.txt"
    non_link.write_text(base64.b64encode(b"text\n").decode(), encoding="utf-8")
    clash = output / "clash.yaml"
    clash.write_text("proxies: []\n", encoding="utf-8")
    summary = output / "summary.json"
    summary.write_text("[]", encoding="utf-8")
    r._output_stats = {
        "combined": {"file": str(subscription), "count": 1},
        "clash": {"file": str(clash), "count": 0},
    }
    assert r._validate_base64_output(str(subscription), 1) is None
    assert r._validate_base64_output(str(empty), None) is not None
    assert r._validate_base64_output(str(plain), None) is not None
    assert r._validate_base64_output(str(invalid), None) is not None
    assert r._validate_base64_output(str(non_link), None) is not None
    assert r._validate_base64_output(str(subscription), 2) is not None
    assert r._validate_clash_output(str(clash), None) is None
    clash.write_text("proxies: [bad]\n", encoding="utf-8")
    assert r._validate_clash_output(str(clash), None) is not None
    clash.write_text("proxies: []\n", encoding="utf-8")
    assert r._validate_clash_output(str(clash), 1) is not None
    summary.write_text("not-json", encoding="utf-8")
    plan = r._make_publish_plan(
        [str(subscription), str(summary), str(clash)],
        str(subscription),
        combined_count=1,
    )
    assert plan.invalid
    r._rewrite_summary_status(str(summary), "failed")
    r._rewrite_summary_publish(
        str(summary),
        PublishOutcome(requested=True, succeeded=False, failed_paths=["x"]),
    )
    # The four calls above used to be the only statements in this test, with no
    # assertion of any kind: they ran for coverage and checked nothing. The
    # summary rewrite is what stops a local run-summary from claiming success
    # after a failed publish, so its effect is now pinned.
    summary.write_text("[]", encoding="utf-8")
    r._rewrite_summary_status(str(summary), "failed")
    # A list is not a dict: the rewrite must leave a non-object payload alone
    # instead of raising or turning it into one.
    assert json.loads(summary.read_text(encoding="utf-8")) == []

    summary.write_text(json.dumps({"status": "ok"}), encoding="utf-8")
    r._rewrite_summary_status(str(summary), "publish_failed")
    assert json.loads(summary.read_text(encoding="utf-8"))["status"] == "publish_failed"

    summary.write_text(json.dumps({"status": "ok"}), encoding="utf-8")
    failed = r._rewrite_summary_publish(
        str(summary),
        PublishOutcome(requested=True, succeeded=False, failed_paths=["x"]),
    )
    payload = json.loads(summary.read_text(encoding="utf-8"))
    assert failed is True
    assert payload["status"] == "publish_failed", (
        "a failed publish must not leave the summary claiming ok"
    )
    assert payload["publish"]["failed_paths"] == ["x"]
    assert payload["publish_outcome"] == payload["publish"]

    summary.write_text(json.dumps({"status": "ok"}), encoding="utf-8")
    ok = r._rewrite_summary_publish(
        str(summary),
        PublishOutcome(requested=True, succeeded=True, changed=["x"]),
    )
    payload = json.loads(summary.read_text(encoding="utf-8"))
    assert ok is True
    # A successful publish leaves the pipeline verdict alone: only the publish
    # section is rewritten.
    assert payload["status"] == "ok"
    assert payload["publish"]["changed"] == ["x"]


def test_runner_publish_helpers_cover_plan_fallback_and_result(tmp_path: Path) -> None:
    r = _make_runner(tmp_path, "publisher:\n  min_publish_configs: 0\n")
    root = resolve_safe_output_path(".", strict=True)
    path = root / "output" / "subscription.txt"
    path.parent.mkdir()
    path.write_text(base64.b64encode(b"vless://x\n").decode(), encoding="utf-8")
    r._writer.context.output_stats["_fallback_paths"] = [str(path)]
    plan = r._make_publish_plan([str(path)], str(path), combined_count=100)
    assert plan.paths == []
    assert plan.withheld == [str(path)]
    r._record_publish_result(True)
    assert r.publish_outcome.requested is True
    r._record_publish_result(False)
    assert r.publish_outcome.failed is True
    r._record_publish_result(
        PublishOutcome(requested=True, succeeded=True, changed=["x"])
    )
    assert r.last_publish_outcome.changed == ["x"]


@pytest.mark.asyncio
async def test_runner_publish_files_batch_and_fallback_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    r = _make_runner(
        tmp_path,
        "publisher:\n  owner: o\n  repo: r\n",
        github_token="t",
    )
    root = resolve_safe_output_path(".", strict=True)
    path = root / "output" / "batch.txt"
    path.parent.mkdir()
    path.write_text(base64.b64encode(b"vless://x\n").decode(), encoding="utf-8")

    class _Publisher:
        def __init__(self) -> None:
            self.calls: list[dict[str, object]] = []

        async def publish_files(
            self, files: object, message: str, **kwargs: object
        ) -> PublishOutcome:
            self.calls.append({"files": files, "message": message, **kwargs})
            return PublishOutcome(
                requested=True,
                succeeded=True,
                changed=["output/batch.txt"],
                published=["output/batch.txt"],
            )

    publisher = _Publisher()

    async def enter(_stack: object) -> _Publisher:
        return publisher

    monkeypatch.setattr(r, "_enter_shared_publisher", enter)
    assert await r._publish_files(["output/batch.txt"]) is True
    assert publisher.calls

    async def fail_enter(_stack: object) -> _Publisher:
        return publisher

    async def failed_publish(
        files: object,
        message: str,
        **kwargs: object,
    ) -> PublishOutcome:
        raise GitHubPublishError("failed")

    monkeypatch.setattr(r, "_enter_shared_publisher", fail_enter)
    monkeypatch.setattr(publisher, "publish_files", failed_publish)
    assert await r._publish_files(["output/batch.txt"]) is False

    async def old_publish(files: object, message: str) -> None:
        return None

    monkeypatch.setattr(publisher, "publish_files", old_publish)
    calls: list[str] = []

    async def fake_publish(local_path: str, repo_path: str | None = None) -> bool:
        calls.append(local_path)
        return True

    monkeypatch.setattr(r, "_publish", fake_publish)
    assert await r._publish_files(["output/batch.txt"]) is True
    assert calls == ["output/batch.txt"]

    async def no_publisher(_stack: object) -> None:
        return None

    monkeypatch.setattr(r, "_enter_shared_publisher", no_publisher)
    monkeypatch.setattr(r, "_publish", lambda local_path, repo_path=None: _async_true())
    assert await r._publish_files(["output/batch.txt"]) is True


async def _async_true() -> bool:
    return True


async def test_runner_publish_failure_and_bool_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    r = _make_runner(
        tmp_path,
        "publisher:\n  owner: o\n  repo: r\n  min_publish_configs: 0\n",
        github_token="t",
    )
    root = resolve_safe_output_path(".", strict=True)
    path = root / "output" / "batch.txt"
    path.parent.mkdir()
    path.write_text(base64.b64encode(b"vless://x\n").decode(), encoding="utf-8")
    valid_plan = r._make_publish_plan(["output/batch.txt"], "output/batch.txt")

    class _EmptyPublisher:
        pass

    async def empty_enter(_stack: object) -> _EmptyPublisher:
        return _EmptyPublisher()

    async def failed_legacy(local_path: str, repo_path: str | None = None) -> bool:
        return False

    original_publish = r._publish
    monkeypatch.setattr(r, "_enter_shared_publisher", empty_enter)
    monkeypatch.setattr(r, "_publish", failed_legacy)
    assert await r._publish_files(["output/batch.txt"], plan=valid_plan) is False

    async def none_enter(_stack: object) -> None:
        return None

    monkeypatch.setattr(r, "_enter_shared_publisher", none_enter)
    monkeypatch.setattr(r, "_publish", original_publish)
    assert await r._publish_files(["output/batch.txt"], plan=valid_plan) is False

    async def raising_publish(local_path: str, repo_path: str | None = None) -> bool:
        raise GitHubPublishError("stop")

    monkeypatch.setattr(r, "_publish", raising_publish)
    assert await r._publish_files(["output/batch.txt"], plan=valid_plan) is False

    async def generic_enter(_stack: object) -> _EmptyPublisher:
        return _EmptyPublisher()

    class _Batch:
        async def publish_files(
            self, files: object, message: str, **kwargs: object
        ) -> PublishOutcome:
            raise RuntimeError("batch")

    batch = _Batch()
    monkeypatch.setattr(r, "_enter_shared_publisher", lambda stack: _async_value(batch))
    monkeypatch.setattr(r, "_publish", original_publish)
    assert await r._publish_files(["output/batch.txt"], plan=valid_plan) is False

    async def bool_publish(files: object, message: str, **kwargs: object) -> bool:
        return True

    monkeypatch.setattr(batch, "publish_files", bool_publish)
    assert await r._publish_files(["output/batch.txt"], plan=valid_plan) is True

    invalid = root / "output" / "invalid.txt"
    invalid.write_text("plain", encoding="utf-8")
    plan = r._make_publish_plan(["output/invalid.txt"], "output/invalid.txt")
    assert await r._publish_files(["output/invalid.txt"], plan=plan) is False

    plan.paths = []
    plan.invalid = []
    plan.withheld = ["output/withheld.txt"]
    assert await r._publish_files([], plan=plan) is True


async def _async_value(value: object):
    return value


def test_runner_resolves_all_entry_paths_from_one_project_root() -> None:
    root = Path(resolve_safe_output_path("."))
    settings = root / "config" / "settings.yaml"
    sources = root / "config" / "sources.json"
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(
        "publisher:\n  output_file: output/from-settings.txt\n",
        encoding="utf-8",
    )
    sources.write_text("{}", encoding="utf-8")

    runner = PipelineRunner("config/settings.yaml", "config/sources.json")

    assert Path(runner.settings_path).is_absolute()
    assert Path(runner.sources_path).is_absolute()
    assert Path(runner.output_file).is_absolute()
    assert Path(runner.settings_path).parent == settings.parent
    assert Path(runner.sources_path).parent == sources.parent
    assert Path(runner.output_file) == (root / "output" / "from-settings.txt").resolve()


def test_publish_plan_validates_base64_and_count(tmp_path: Path) -> None:
    runner = _make_runner(
        tmp_path,
        "publisher:\n  min_publish_configs: 0\n",
    )
    output = resolve_safe_output_path("output/subscription.txt")
    output.parent.mkdir(parents=True, exist_ok=True)
    cfg = _mk("one.example", "DE")
    payload = "\n".join((_watermark_link(), cfg.raw_link)).encode("utf-8")
    output.write_bytes(base64.b64encode(payload))
    runner._record_output_stats("combined", str(output), [cfg])
    plan = runner._make_publish_plan([str(output)], str(output), combined_count=1)
    assert plan.invalid == []

    output.write_text("not base64", encoding="utf-8")
    invalid = runner._make_publish_plan([str(output)], str(output), combined_count=1)
    assert str(output) in invalid.invalid


# ===================================================================
# rerun_published() — fast-track revalidation mode
# ===================================================================


def _ss_link(host: str, remark: str) -> str:
    import base64

    # A literal "password" credential is filtered as a placeholder by
    # is_garbage_config, so the fixture uses a realistic one.
    userinfo = base64.b64encode(b"aes-256-gcm:S3cure-Credential-9x7").decode("ascii")
    return f"ss://{userinfo}@{host}:443#{remark}"


def _write_b64_subscription(path: Path, links: list[str]) -> None:
    path.write_text(
        base64.b64encode("\n".join(links).encode("utf-8")).decode("ascii"),
        encoding="utf-8",
    )


@pytest.mark.asyncio
async def test_rerun_published_raises_without_split_files(tmp_path: Path) -> None:
    """Nothing published yet -> refuse instead of wiping the subscription."""
    r = _make_runner(tmp_path)
    with pytest.raises(FileNotFoundError):
        await r.rerun_published(output_file=str(tmp_path / "out.txt"))


@pytest.mark.asyncio
async def test_rerun_published_revalidates_and_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Published split files are re-parsed, re-validated and rewritten."""
    bl = tmp_path / "bl-published.txt"
    wl = tmp_path / "wl-published.txt"
    _write_b64_subscription(
        bl,
        [
            _watermark_link(),  # display-only marker must be dropped
            _ss_link("1.2.3.4", "DE-01"),
            _ss_link("5.6.7.8", "NL-02"),
        ],
    )
    _write_b64_subscription(wl, [_ss_link("9.9.9.9", "RU-03")])

    settings = tmp_path / "settings.yaml"
    settings.write_text(
        "validator:\n"
        "  allowed_countries: []\n"
        "aggregator:\n"
        "  max_configs_in_output: 100\n"
        "publisher:\n"
        f"  split_output_files:\n    blacklist: {bl}\n    whitelist: {wl}\n",
        encoding="utf-8",
    )
    src = tmp_path / "sources.json"
    src.write_text('{"sources": []}', encoding="utf-8")
    _use_tmp_project_root(tmp_path, monkeypatch)
    r = PipelineRunner(settings_path=str(settings), sources_path=str(src))

    seen_lists: dict[str, list[Config]] = {}

    async def fake_validate(
        data: dict[str, list[Config]],
    ) -> dict[str, list[Config]]:
        seen_lists.update(data)
        return data

    monkeypatch.setattr(r, "_validate_liveness_by_list", fake_validate)
    monkeypatch.setattr(r, "_apply_quality_filters", lambda data: data)

    out = tmp_path / "out.txt"
    count = await r.rerun_published(output_file=str(out), publish=False)

    assert count == 3
    assert set(seen_lists) == {"blacklist", "whitelist"}
    # The synthetic sources carry the published list types, so per-list
    # country rules and stats stay intact.
    assert all(c.source_name == "published-blacklist" for c in seen_lists["blacklist"])
    assert all(c.source_name == "published-whitelist" for c in seen_lists["whitelist"])
    # count == 3 already proves the input watermark was dropped as a config;
    # the writer legitimately prepends its own fresh watermark to the output.


@pytest.mark.asyncio
async def test_published_source_results_skips_unusable_splits(tmp_path: Path) -> None:
    """An UNREADABLE split is FATAL: partial republish wipes half the subscription.

    The old behavior skipped unusable splits with a warning, so one dead file
    let rerun_published revalidate just the other list and overwrite the
    healthy subscription with half of it. A merely LINK-LESS split (present
    and valid, zero configs — the steady state of a list that yields nothing
    alive) proceeds with the rest instead: refusing would fail every hourly
    fast-track while the repo itself holds the same partial set. See
    test_published_source_results_proceeds_without_linkless_split.
    Non-list entries (mix) are still skipped — only blacklist+whitelist
    participate in fast-track.
    """
    import base64 as _b64

    linkless = tmp_path / "bl.txt"
    linkless.write_text(
        _b64.b64encode(b"no proxy links in this blob").decode("ascii"),
        encoding="utf-8",
    )
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        "validator:\n"
        "  allowed_countries: []\n"
        "publisher:\n"
        f"  split_output_files:\n    blacklist: {linkless}\n"
        f"    whitelist: {tmp_path / 'missing.txt'}\n"
        f"    mix: {tmp_path / 'mix.txt'}\n",
        encoding="utf-8",
    )
    src = tmp_path / "sources.json"
    src.write_text('{"sources": []}', encoding="utf-8")
    r = PipelineRunner(settings_path=str(settings), sources_path=str(src))

    with pytest.raises(FileNotFoundError, match="unreadable or link-less"):
        r._published_source_results(str(tmp_path / "out.txt"))


def _write_split_settings(tmp_path: Path, bl: Path, wl: Path) -> tuple[str, str]:
    """Settings + sources wiring two published split files; returns their paths."""
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        "validator:\n"
        "  allowed_countries: []\n"
        "publisher:\n"
        f"  split_output_files:\n    blacklist: {bl}\n    whitelist: {wl}\n",
        encoding="utf-8",
    )
    src = tmp_path / "sources.json"
    src.write_text('{"sources": []}', encoding="utf-8")
    return str(settings), str(src)


def test_published_source_results_proceeds_without_linkless_split(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A link-less (but present) split is skipped, the rest is revalidated.

    The repo's whitelist holds only the display watermark, so every hourly
    fast-track crashed here instead of refreshing the live blacklist. The
    skip is recorded for the run summary (degraded) rather than failing.
    """
    bl = tmp_path / "bl.txt"
    _write_b64_subscription(bl, [_watermark_link(), _ss_link("1.2.3.4", "DE-01")])
    wl = tmp_path / "wl.txt"
    _write_b64_subscription(wl, [_watermark_link()])
    settings, src = _write_split_settings(tmp_path, bl, wl)
    r = PipelineRunner(settings_path=settings, sources_path=src)

    caplog.set_level(logging.WARNING, logger="src.scheduler.runner")
    results = r._published_source_results(str(tmp_path / "out.txt"))

    assert [str(res.list_type) for res in results] == ["blacklist"]
    assert r._partial_rerun_skipped == ["whitelist"]
    assert "proceeding without link-less" in caplog.text


def test_published_source_results_all_linkless_raises(tmp_path: Path) -> None:
    """Nothing usable at all still refuses — there is nothing to revalidate."""
    bl = tmp_path / "bl.txt"
    _write_b64_subscription(bl, [_watermark_link()])
    wl = tmp_path / "wl.txt"
    _write_b64_subscription(wl, [_watermark_link()])
    settings, src = _write_split_settings(tmp_path, bl, wl)
    r = PipelineRunner(settings_path=settings, sources_path=src)

    with pytest.raises(FileNotFoundError, match="unreadable or link-less"):
        r._published_source_results(str(tmp_path / "out.txt"))


def test_degraded_reasons_report_skipped_splits(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A partial fast-track input shows up in the summary degraded reasons."""
    bl = tmp_path / "bl.txt"
    _write_b64_subscription(bl, [_ss_link("1.2.3.4", "DE-01")])
    wl = tmp_path / "wl.txt"
    _write_b64_subscription(wl, [_watermark_link()])
    settings, src = _write_split_settings(tmp_path, bl, wl)
    r = PipelineRunner(settings_path=settings, sources_path=src)

    caplog.set_level(logging.WARNING, logger="src.scheduler.runner")
    r._published_source_results(str(tmp_path / "out.txt"))
    reasons = r._degraded_reasons()

    assert any("whitelist" in reason for reason in reasons)
    assert any("no links" in reason for reason in reasons)


# ===================================================================
# recent src/ changes: run-summary predicate, clash stats, publish floor
# ===================================================================


def test_record_output_stats_matches_writer_predicate(tmp_path: Path) -> None:
    """The run summary counts exactly what the writer would write.

    The writer skips dead configs (``is_alive is False``) and raw links
    carrying control characters; counting them made a fail-open run report
    more configs than the published file holds.
    """
    r = _make_runner(tmp_path)
    alive = _mk("a.de", "DE")
    dead = _mk("b.de", "DE")
    dead.is_alive = False
    injected = _mk("c.de", "DE")
    injected.raw_link = "vless://x@5.6.7.8:443#bad\nvless://y@6.6.6.6:443#injected"
    r._record_output_stats("combined", "out.txt", [alive, dead, injected])
    assert r._output_stats["combined"]["count"] == 1


def test_rerun_published_raises_when_nothing_to_revalidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Revalidating "nothing" must refuse, not publish an empty run."""
    r = _make_runner(tmp_path)
    monkeypatch.setattr(r, "_published_source_results", lambda _out: [])
    with pytest.raises(FileNotFoundError, match="nothing to revalidate"):
        asyncio.run(r.rerun_published(output_file=str(tmp_path / "out.txt")))


@pytest.mark.asyncio
async def test_run_records_clash_output_stats_on_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A successful run records the clash output like every other output.

    Only _finish_empty_run used to record a clash entry, so the two summary
    shapes were not comparable.
    """
    clash = str(tmp_path / "clash.yaml")
    r, published = _runner_with_min_publish(
        tmp_path,
        monkeypatch,
        min_publish=0,
        extra_publisher=f"  clash_output_file: {clash}\n",
    )
    combined = str(tmp_path / "combined.txt")
    count = await r.run(output_file=combined, publish=True)
    assert count > 0
    assert Path(clash).exists()
    assert r._output_stats["clash"]["count"] == r._output_stats["combined"]["count"]
    assert clash in published[0]


@pytest.mark.asyncio
async def test_run_publish_floor_drops_clash_below_min(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Below the publish floor the clash twin is not published either."""
    clash = str(tmp_path / "clash.yaml")
    status = str(tmp_path / "status.json")
    r, published = _runner_with_min_publish(
        tmp_path,
        monkeypatch,
        min_publish=100,
        extra_publisher=f"  clash_output_file: {clash}\n",
    )
    combined = str(tmp_path / "combined.txt")
    count = await r.run(output_file=combined, publish=True)
    assert count > 0
    assert published, "publish was not invoked"
    sent = published[0]
    assert clash not in sent
    assert combined not in sent
    assert status in sent


def test_published_source_results_skips_non_split_lists(tmp_path: Path) -> None:
    """Only blacklist/whitelist feed the fast-track revalidation."""
    bl = tmp_path / "bl.txt"
    wl = tmp_path / "wl.txt"
    _write_b64_subscription(bl, [_ss_link("1.2.3.4", "DE-01")])
    _write_b64_subscription(wl, [_ss_link("9.9.9.9", "RU-03")])
    mix = tmp_path / "mix.txt"
    mix.write_text("https://not-a-proxy.example/sub", encoding="utf-8")
    r = _make_runner(tmp_path)
    r._split_output_files = lambda _out: {  # type: ignore[method-assign]
        "blacklist": str(bl),
        "whitelist": str(wl),
        "mix": str(mix),
    }
    results = r._published_source_results(str(tmp_path / "out.txt"))
    assert {str(res.list_type) for res in results} == {"blacklist", "whitelist"}


@pytest.mark.asyncio
async def test_validate_liveness_by_list_binds_context_stats(tmp_path: Path) -> None:
    """The runner's stats snapshot aliases the shared context dict."""
    r = _make_runner(tmp_path)
    configs = [_mk("a.de", "DE")]
    result = await r._validate_liveness_by_list({"blacklist": configs})
    # tcp/tls/xray are all off: fail-closed, nothing marked alive.
    assert result["blacklist"] is configs
    assert all(cfg.is_alive is False for cfg in configs)
    assert r._liveness_stats is r._context.liveness_stats
    assert r._liveness_stats["status"] == "disabled"


def test_min_publish_configs_invalid_value(tmp_path: Path) -> None:
    """_min_publish_configs falls back to the default 10 on a bad value."""
    r = _make_runner(tmp_path, "publisher:\n  min_publish_configs: invalid\n")
    assert r._min_publish_configs() == 10


@pytest.mark.asyncio
async def test_finish_empty_run_records_empty_clash_and_mix_stats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Empty runs mirror the successful run's summary shape (clash + mix).

    The clash twin is emptied locally, recorded in the summary, and — like
    every subscription artifact — kept off the remote by the publish floor.
    """
    _use_tmp_project_root(tmp_path, monkeypatch)
    clash = str(tmp_path / "clash.yaml")
    mix = str(tmp_path / "mix.txt")
    status = str(tmp_path / "status.json")
    r = _make_runner(
        tmp_path,
        "publisher:\n"
        f"  status_output_file: {status}\n"
        f"  clash_output_file: {clash}\n"
        f"  mix_output_file: {mix}\n"
        # Invalid value exercises the fallback to the default floor (10).
        "  min_publish_configs: invalid\n",
    )
    published: list[str] = []

    async def fake_publish(paths: list[str], **_kwargs: object) -> bool:
        published.extend(paths)
        return True

    monkeypatch.setattr(r, "_publish_files", fake_publish)
    count = await r._finish_empty_run(
        str(tmp_path / "combined.txt"),
        status="no_sources",
        publish=True,
    )
    assert count == 0
    # The empty Clash payload is the header note plus an empty `proxies:`
    # list. The assertion used to be an exact string compare against
    # "proxies: []\n", which broke the moment the note was added and said
    # nothing useful about the document: what matters is that it parses and
    # carries no proxies.
    clash_text = Path(clash).read_text(encoding="utf-8")
    assert clash_text.startswith("# vpnparser"), (
        "the Clash payload must carry the note explaining that it is a "
        "provider document, not a standalone profile"
    )
    assert yaml.safe_load(clash_text) == {"proxies": []}
    summary = json.loads(Path(status).read_text(encoding="utf-8"))
    assert summary["outputs"]["clash"]["count"] == 0
    assert summary["outputs"]["mix"]["count"] == 0
    assert clash not in published
    assert mix not in published
    assert status in published


def test_degraded_reasons_skips_non_dict_list_stats(tmp_path: Path) -> None:
    """A malformed list entry is skipped instead of crashing the summary."""
    r = _make_runner(tmp_path)
    r._liveness_stats = {
        "lists": {
            "garbage": "not-a-dict",
            "blacklist": {"xray_checked": 100, "xray_alive": 0},
        },
    }
    assert r._degraded_reasons() == [
        "blacklist: 0 alive from 100 Xray-checked configs",
    ]


def test_write_stats_history_writes_next_to_status_file(tmp_path: Path) -> None:
    """Trend files live next to the run summary, not in default output/."""
    r = _make_runner(
        tmp_path,
        "publisher:\n  status_output_file: output/status.json\n",
    )
    r._liveness_stats = {
        "lists": {"blacklist": {"xray_alive": 3, "xray_checked": 5}},
    }
    files = r._write_stats_history("ok")
    # str(Path("output") / name) uses the platform separator on Windows.
    assert [f.replace("\\", "/") for f in files] == [
        "output/stats-history.json",
        "output/alive-trend.svg",
    ]
    assert resolve_safe_output_path("output/stats-history.json").exists()
    assert resolve_safe_output_path("output/alive-trend.svg").exists()


def test_write_stats_history_survives_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A failing trend write is a warning, never a crash."""
    caplog.set_level(logging.WARNING)
    r = _make_runner(tmp_path)
    r._liveness_stats = {
        "lists": {"blacklist": {"xray_alive": 1, "xray_checked": 2}},
    }

    def boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("disk gone")

    monkeypatch.setattr("src.scheduler.stats_history.append_run_stats", boom)
    assert r._write_stats_history("ok") == []
    assert "Stats history write failed" in caplog.text


def test_rewrite_summary_status_unsafe_path(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """An unsafe summary path is rejected with an error log, no crash."""
    caplog.set_level(logging.ERROR)
    r = _make_runner(tmp_path)
    r._rewrite_summary_status("../escape.json", "publish_failed")
    assert "Unsafe run summary path" in caplog.text


def test_rewrite_summary_status_survives_read_error(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A corrupt summary file is left alone with a warning, no crash."""
    caplog.set_level(logging.WARNING)
    summary = resolve_safe_output_path("summary.json")
    summary.write_text("{not json", encoding="utf-8")
    r = _make_runner(tmp_path)
    r._rewrite_summary_status("summary.json", "publish_failed")
    assert "Could not rewrite run summary" in caplog.text


def test_is_empty_output_file_handles_stat_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stat failure reads as "not empty" instead of crashing the filter."""
    r = _make_runner(tmp_path)
    monkeypatch.setattr(Path, "exists", lambda self: True)

    def boom(self: Path) -> object:
        raise OSError("stat failed")

    monkeypatch.setattr(Path, "stat", boom)
    assert r._is_empty_output_file("whatever.txt") is False


@pytest.mark.asyncio
async def test_publish_propagates_githubpublisherror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A deliberate publisher abort must not be swallowed per file.

    Swallowing the exception made every remaining file of the batch issue
    GET+PUT pairs against an already exhausted rate limit; the exception IS
    the batch abort.
    """
    r = _make_runner(tmp_path, "publisher:\n  owner: o\n  repo: r\n", github_token="t")
    out_file = resolve_safe_output_path("out.txt")
    out_file.write_text("content", encoding="utf-8")

    mock_publisher = MagicMock()
    mock_publisher.publish_file = AsyncMock(
        side_effect=GitHubPublishError("rate limit exhausted; aborting publish"),
    )
    mock_publisher.__aenter__ = AsyncMock(return_value=mock_publisher)
    mock_publisher.__aexit__ = AsyncMock(return_value=None)

    with patch("src.publisher.github.GitHubPublisher", return_value=mock_publisher):
        with pytest.raises(GitHubPublishError):
            await r._publish(str(out_file))


class TestRepoPathFor:
    """Publish paths must be repo-relative; absolute local paths are mapped
    or refused — committing C:/Users/... garbage used to replace the real
    subscription."""

    def _make(self, tmp_path: Path) -> PipelineRunner:
        return _make_runner(tmp_path, "publisher:\n  owner: o\n  repo: r\n")

    def test_relative_passthrough(self, tmp_path: Path) -> None:
        r = self._make(tmp_path)
        assert r._repo_path_for("output/subscription.txt") == "output/subscription.txt"

    def test_absolute_inside_root_is_mapped(self, tmp_path: Path) -> None:
        r = self._make(tmp_path)
        root = Path(resolve_safe_output_path("."))
        target = root / "output" / "subscription-DE.txt"
        result = r._repo_path_for(str(target))
        assert result is not None
        assert result.replace("\\", "/") == "output/subscription-DE.txt"

    def test_absolute_outside_root_is_refused(self, tmp_path: Path) -> None:
        r = self._make(tmp_path)
        assert r._repo_path_for("C:/Windows/system32/evil.txt") is None

    def test_traversal_is_refused(self, tmp_path: Path) -> None:
        r = self._make(tmp_path)
        assert r._repo_path_for("../evil.txt") is None

    def test_backslashes_normalised(self, tmp_path: Path) -> None:
        r = self._make(tmp_path)
        assert r._repo_path_for("output\\subscription.txt") == (
            "output/subscription.txt"
        )


async def test_runner_publish_remaining_helper_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    r = _make_runner(
        tmp_path,
        "publisher:\n  owner: o\n  repo: r\n  min_publish_configs: 0\n",
        github_token="t",
    )
    root = resolve_safe_output_path(".", strict=True)
    valid = root / "output" / "valid.txt"
    valid.parent.mkdir()
    valid.write_text(base64.b64encode(b"vless://x\n").decode(), encoding="utf-8")
    plan = r._make_publish_plan(["output/valid.txt"], "output/valid.txt")

    async def no_publish(local_path: str, repo_path: str | None = None) -> bool:
        raise GitHubPublishError("stop")

    monkeypatch.setattr(r, "_publish", no_publish)
    assert await r._publish_files_legacy(["../bad.txt"], None) is False
    plan.paths = ["../bad.txt"]
    plan.invalid = []
    assert await r._publish_files(["../bad.txt"], plan=plan) is False
    plan.paths = ["output/missing.txt"]
    assert await r._publish_files(["output/missing.txt"], plan=plan) is False

    class _NoBatch:
        pass

    async def enter(_stack: object) -> _NoBatch:
        return _NoBatch()

    monkeypatch.setattr(r, "_enter_shared_publisher", enter)
    plan.paths = ["output/valid.txt"]
    assert await r._publish_files(["output/valid.txt"], plan=plan) is False

    r._output_stats = {"combined": {"file": "output/valid.txt", "count": "bad"}}
    assert r._filter_below_floor_subscription_slices(
        ["output/valid.txt"],
        "output/valid.txt",
    ) == ["output/valid.txt"]


@pytest.mark.asyncio
async def test_pipeline_blocks_batch_when_summary_fails_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_success_runner(tmp_path, monkeypatch)
    status = tmp_path / "status.json"

    def malformed_summary(_status: str, _plan: _PublishPlan | None = None) -> str:
        status.write_text("[]", encoding="utf-8")
        return str(status)

    monkeypatch.setattr(runner, "_write_run_summary", malformed_summary)
    count = await runner.run(
        output_file=str(tmp_path / "combined.txt"),
        publish=False,
    )

    assert count > 0
    assert runner.publish_outcome.state == "no_publish"


@pytest.mark.asyncio
async def test_empty_run_blocks_batch_when_summary_fails_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_runner(
        tmp_path,
        "publisher:\n  min_publish_configs: 0\n  status_output_file: status.json\n",
    )
    status = tmp_path / "status.json"

    def malformed_summary(_run_status: str, _plan: _PublishPlan | None = None) -> str:
        status.write_text("[]", encoding="utf-8")
        return str(status)

    monkeypatch.setattr(runner, "_write_run_summary", malformed_summary)
    count = await runner._finish_empty_run(
        str(tmp_path / "combined.txt"),
        status="no_sources",
        publish=False,
    )

    assert count == 0
    assert runner.publish_outcome.state == "no_publish"


@pytest.mark.asyncio
async def test_empty_run_drops_paths_when_plan_was_already_invalid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_runner(
        tmp_path,
        "publisher:\n  min_publish_configs: 0\n  status_output_file: status.json\n",
    )
    original_make_plan = runner._make_publish_plan

    def invalid_plan(
        output_files: list[str],
        combined_output_file: str,
        *,
        combined_count: int | None = None,
        extra_subscription_paths: object = (),
        requested: bool = True,
    ) -> _PublishPlan:
        plan = original_make_plan(
            output_files,
            combined_output_file,
            combined_count=combined_count,
            extra_subscription_paths=extra_subscription_paths,
            requested=requested,
        )
        plan.invalid.append("forced-invalid-output")
        return plan

    monkeypatch.setattr(runner, "_make_publish_plan", invalid_plan)
    count = await runner._finish_empty_run(
        str(tmp_path / "combined.txt"),
        status="no_sources",
        publish=False,
    )

    assert count == 0
    assert runner.publish_outcome.state == "no_publish"


def test_canonical_output_path_uses_cwd_fallback_after_root_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_root(anchor: str = "pyproject.toml") -> Path:
        raise OSError("root unavailable")

    monkeypatch.setattr("src.utils.paths._find_project_root", fail_root)
    expected = os.path.normcase(os.path.normpath(str(Path("output/sub.txt").resolve())))
    assert _canonical_output_path("output/sub.txt") == expected


def test_publish_plan_validity_and_subscription_path_dedup(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path)
    empty = _PublishPlan()
    assert empty.valid is True
    empty.invalid.append("bad.txt")
    assert empty.valid is False

    runner._split_output_files = lambda _path: {
        "blacklist": "output\\slice.txt",
        "whitelist": "output/slice.txt",
    }
    runner._mix_output_file = lambda _path, _splits=None: None
    paths = runner._configured_subscription_output_paths("output/subscription.txt")

    assert [path.replace("\\", "/") for path in paths] == [
        "output/subscription.txt",
        "output/slice.txt",
    ]


def test_negative_publish_limits_use_safe_defaults(tmp_path: Path) -> None:
    """A negative output cap falls back to the documented default.

    Clamping it to 0 made ``-1`` mean "unlimited", the opposite of what a typo
    means: one character turned the per-file cap off. ``0`` stays the single
    documented unlimited spelling.
    """
    runner = _make_runner(
        tmp_path,
        "aggregator:\n"
        "  max_configs_in_output: -1\n"
        "publisher:\n"
        "  min_publish_configs: -7\n",
    )
    assert runner._max_configs() == 500
    assert runner._min_publish_configs() == 10


def test_split_outputs_reject_duplicate_types_and_paths(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    runner = _make_runner(
        tmp_path,
        "publisher:\n"
        "  split_output_files:\n"
        "    blacklist: output/bl.txt\n"
        "    bl: output/other.txt\n"
        "    whitelist: output/bl.txt\n",
    )

    caplog.set_level(logging.WARNING)
    result = runner._split_output_files("output/combined.txt")

    assert result == {"blacklist": "output/bl.txt"}
    assert "normalizes to 'blacklist'" in caplog.text
    assert "already used by" in caplog.text


def test_publish_plan_rejects_invalid_subscription_and_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        "publisher:\n"
        "  min_publish_configs: 0\n"
        "  status_output_file: summary.json\n"
        "  clash_output_file: clash.yaml\n",
    )
    subscription = tmp_path / "subscription.txt"
    subscription.write_text(
        base64.b64encode(b"vless://x\n").decode("ascii"),
        encoding="utf-8",
    )
    summary = tmp_path / "summary.json"
    summary.write_text("[]", encoding="utf-8")
    clash = tmp_path / "clash.yaml"
    clash.write_text("proxies: []\n", encoding="utf-8")
    notes = tmp_path / "notes.txt"
    notes.write_text("metadata", encoding="utf-8")
    runner._record_output_stats("combined", str(subscription), [])
    runner._record_output_stats("clash", str(clash), [])

    plan = runner._make_publish_plan(
        [str(subscription), str(summary), str(clash), str(notes)],
        str(subscription),
        combined_count=0,
    )

    assert plan.paths == []
    assert str(summary) in plan.invalid
    assert str(notes) not in plan.invalid


def test_clash_validator_rejects_malformed_yaml(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path)
    clash = tmp_path / "clash.yaml"
    clash.write_text("[", encoding="utf-8")
    assert runner._validate_clash_output(str(clash), None) is not None
    clash.write_text("other: []\n", encoding="utf-8")
    assert runner._validate_clash_output(str(clash), None) == (
        "Clash YAML has no proxies list"
    )


def test_expected_output_count_ignores_malformed_stats(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path)
    output = tmp_path / "subscription.txt"
    runner._output_stats = {
        "bad_entry": "not-a-mapping",
        "missing_file": {"count": 3},
        "bad_count": {"file": str(output), "count": "many"},
    }
    assert runner._expected_output_count(str(output)) is None


def test_summary_preserves_non_mapping_stats_and_rewrites_status(
    tmp_path: Path,
) -> None:
    runner = _make_runner(
        tmp_path,
        "publisher:\n  status_output_file: summary.json\n",
    )
    runner._output_stats = {
        "counter": "kept-as-is",
        "combined": {"file": "output/subscription.txt", "count": 2},
    }
    summary = runner._write_run_summary("ok")
    assert summary is not None
    runner._rewrite_summary_status(summary, "publish_failed")
    payload = json.loads(resolve_safe_output_path(summary).read_text(encoding="utf-8"))
    assert payload["status"] == "publish_failed"
    assert payload["outputs"]["counter"] == "kept-as-is"


def test_stats_history_ignores_unresolved_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_runner(tmp_path)
    runner._liveness_stats = {"lists": {"blacklist": {"xray_alive": 2}}}
    monkeypatch.setattr(
        "src.scheduler.stats_history.append_run_stats",
        lambda _entry, _path: (None, ""),
    )
    assert runner._write_stats_history("ok") == []


def test_process_configs_returns_empty_after_preprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_runner(tmp_path)
    monkeypatch.setattr(runner, "_preprocess_configs", lambda *_args, **_kwargs: [])
    assert runner._process_configs([_mk("a.de")], label="blacklist") == []


@pytest.mark.asyncio
async def test_pipeline_rejects_plan_invalidated_while_summary_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_success_runner(tmp_path, monkeypatch)
    original_write = runner._write_run_summary

    def invalidate_during_summary(
        status: str,
        plan: _PublishPlan | None = None,
    ) -> str | None:
        if plan is not None:
            plan.invalid.append("late-validation-failure")
        return original_write(status, plan)

    monkeypatch.setattr(runner, "_write_run_summary", invalidate_during_summary)
    count = await runner.run(
        output_file=str(tmp_path / "combined.txt"),
        publish=False,
    )

    assert count > 0
    assert runner.publish_outcome.state == "no_publish"


@pytest.mark.asyncio
async def test_pipeline_records_clash_stats_when_writer_omits_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_success_runner(tmp_path, monkeypatch)
    clash = tmp_path / "subscription-clash.yaml"
    clash.write_text(
        "proxies:\n"
        + "".join(f"  - {{name: node-{index}, type: vless}}\n" for index in range(4)),
        encoding="utf-8",
    )
    publisher = runner._settings._data.setdefault("publisher", {})
    publisher["clash_output_file"] = str(clash)
    runner._writer.context.output_stats.pop("clash", None)
    monkeypatch.setattr(
        runner._writer,
        "_write_clash_output",
        lambda _configs: str(clash),
    )

    count = await runner.run(
        output_file=str(tmp_path / "combined.txt"),
        publish=False,
    )

    assert count > 0
    assert runner._output_stats["clash"]["count"] == count


@pytest.mark.asyncio
async def test_public_publish_files_builds_plan_and_returns_outcome(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        "publisher:\n  min_publish_configs: 0\n",
    )
    output = tmp_path / "subscription.txt"
    output.write_text(
        base64.b64encode(b"vless://x\n").decode("ascii"),
        encoding="utf-8",
    )
    runner._record_output_stats("combined", str(output), [_mk("a.de")])
    captured: dict[str, object] = {}

    async def fake_publish(
        paths: list[str],
        *,
        combined_output_file: str | None = None,
        plan: _PublishPlan | None = None,
    ) -> bool:
        captured["paths"] = paths
        captured["combined"] = combined_output_file
        captured["plan"] = plan
        runner._publish_outcome = PublishOutcome(
            requested=True,
            succeeded=True,
            unchanged=["subscription.txt"],
        )
        return True

    monkeypatch.setattr(runner, "_publish_files", fake_publish)
    outcome = await runner.publish_files(
        [str(output)],
        combined_output_file=str(output),
    )

    assert isinstance(captured["plan"], _PublishPlan)
    assert captured["paths"] == [str(output)]
    assert captured["combined"] == str(output)
    assert outcome.state == "unchanged"


@pytest.mark.asyncio
async def test_legacy_publish_empty_batch_has_atomic_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_runner(
        tmp_path,
        "publisher:\n  owner: owner\n  repo: repo\n",
        github_token="token",
    )

    async def unused_publish(*_args: object, **_kwargs: object) -> bool:
        return True

    monkeypatch.setattr(runner, "_publish", unused_publish)
    assert await runner._publish_files([]) is True
    assert runner.publish_outcome.state == "unchanged"


@pytest.mark.asyncio
async def test_legacy_publish_records_partial_failure_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_runner(
        tmp_path,
        "publisher:\n"
        "  owner: owner\n"
        "  repo: repo\n"
        "  output_file: output/configured.txt\n",
        github_token="token",
    )
    calls: list[str] = []

    async def publish_one(
        output_file: str,
        repo_path: str | None = None,
    ) -> bool:
        calls.append(output_file)
        if len(calls) == 1:
            raise GitHubPublishError("abort this file")
        return True

    monkeypatch.setattr(runner, "_publish", publish_one)

    async def no_shared_publisher(_stack: object) -> None:
        # Bypass the shared-publisher setup (whose SSRF preflight needs real
        # DNS): this test pins the legacy per-file loop's partial-failure
        # accounting, not publisher entry.
        return None

    monkeypatch.setattr(runner, "_enter_shared_publisher", no_shared_publisher)
    ok = await runner._publish_files(
        ["output/one.txt", "output/two.txt"],
        combined_output_file="output/combined.txt",
    )

    assert ok is False
    assert calls == ["output/one.txt", "output/two.txt"]
    assert runner.publish_outcome.changed == ["output/two.txt"]
    assert runner.publish_outcome.failed_paths == ["output/one.txt"]


@pytest.mark.asyncio
async def test_all_targets_filtered_with_withheld_paths_is_metadata_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_runner(tmp_path)
    plan = _PublishPlan(
        paths=["output/metadata.json"],
        requested=True,
        withheld=["output/subscription.txt"],
    )
    monkeypatch.setattr(runner, "_unique_publish_paths", lambda _paths: [])

    assert await runner._publish_files([], plan=plan) is True
    assert runner.publish_outcome.state == "metadata_only"
    assert runner.publish_outcome.withheld == ["output/subscription.txt"]


@pytest.mark.asyncio
async def test_empty_prepared_plan_is_a_successful_noop(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path)
    plan = _PublishPlan(paths=[], requested=True)
    assert await runner._publish_files([], plan=plan) is True
    assert runner.publish_outcome.state == "no_publish"
    assert runner.publish_outcome.no_publish is True


@pytest.mark.asyncio
async def test_missing_shared_publisher_fails_whole_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        "publisher:\n  owner: owner\n  repo: repo\n  min_publish_configs: 0\n",
        github_token="token",
    )
    output = tmp_path / "subscription.txt"
    output.write_text(
        base64.b64encode(b"vless://x\n").decode("ascii"),
        encoding="utf-8",
    )
    runner._record_output_stats("combined", str(output), [_mk("a.de")])
    plan = runner._make_publish_plan([str(output)], str(output))

    async def no_publisher(_stack: object) -> None:
        return None

    monkeypatch.setattr(runner, "_enter_shared_publisher", no_publisher)
    assert await runner._publish_files([str(output)], plan=plan) is False
    assert runner.publish_outcome.failed_paths == ["subscription.txt"]


@pytest.mark.asyncio
async def test_publisher_without_batch_method_uses_successful_legacy_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        "publisher:\n  owner: owner\n  repo: repo\n  min_publish_configs: 0\n",
        github_token="token",
    )
    output = tmp_path / "subscription.txt"
    output.write_text(
        base64.b64encode(b"vless://x\n").decode("ascii"),
        encoding="utf-8",
    )
    runner._record_output_stats("combined", str(output), [_mk("a.de")])
    plan = runner._make_publish_plan([str(output)], str(output))

    class Publisher:
        pass

    async def enter(_stack: object) -> Publisher:
        return Publisher()

    async def publish_one(*_args: object, **_kwargs: object) -> bool:
        return True

    monkeypatch.setattr(runner, "_enter_shared_publisher", enter)
    monkeypatch.setattr(runner, "_publish", publish_one)

    assert await runner._publish_files([str(output)], plan=plan) is True
    assert runner.publish_outcome.changed == ["subscription.txt"]


@pytest.mark.asyncio
async def test_batch_signature_error_falls_back_per_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        "publisher:\n  owner: owner\n  repo: repo\n  min_publish_configs: 0\n",
        github_token="token",
    )
    output = tmp_path / "subscription.txt"
    output.write_text(
        base64.b64encode(b"vless://x\n").decode("ascii"),
        encoding="utf-8",
    )
    runner._record_output_stats("combined", str(output), [_mk("a.de")])
    plan = runner._make_publish_plan([str(output)], str(output))

    class Publisher:
        async def publish_files(
            self,
            _files: object,
            _message: str,
            **_kwargs: object,
        ) -> None:
            return None

    async def enter(_stack: object) -> Publisher:
        return Publisher()

    async def publish_one(*_args: object, **_kwargs: object) -> bool:
        raise GitHubPublishError("file aborted")

    def broken_signature(*_args: object, **_kwargs: object) -> object:
        raise ValueError("opaque signature")

    monkeypatch.setattr(runner, "_enter_shared_publisher", enter)
    monkeypatch.setattr(runner, "_publish", publish_one)
    monkeypatch.setattr("src.scheduler.runner.inspect.signature", broken_signature)

    assert await runner._publish_files([str(output)], plan=plan) is False
    assert runner.publish_outcome.failed_paths == ["subscription.txt"]


@pytest.mark.asyncio
async def test_legacy_batch_adapter_failure_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        "publisher:\n  owner: owner\n  repo: repo\n  min_publish_configs: 0\n",
        github_token="token",
    )
    output = tmp_path / "subscription.txt"
    output.write_text(
        base64.b64encode(b"vless://x\n").decode("ascii"),
        encoding="utf-8",
    )
    runner._record_output_stats("combined", str(output), [_mk("a.de")])
    plan = runner._make_publish_plan([str(output)], str(output))

    class Publisher:
        async def publish_files(self, _files: object, _message: str) -> None:
            return None

    async def enter(_stack: object) -> Publisher:
        return Publisher()

    async def failed_publish(*_args: object, **_kwargs: object) -> bool:
        return False

    monkeypatch.setattr(runner, "_enter_shared_publisher", enter)
    monkeypatch.setattr(runner, "_publish", failed_publish)

    assert await runner._publish_files([str(output)], plan=plan) is False
    assert runner.publish_outcome.failed_paths == ["subscription.txt"]


@pytest.mark.asyncio
async def test_sync_batch_adapter_falls_back_per_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        "publisher:\n  owner: owner\n  repo: repo\n  min_publish_configs: 0\n",
        github_token="token",
    )
    output = tmp_path / "subscription.txt"
    output.write_text(
        base64.b64encode(b"vless://x\n").decode("ascii"),
        encoding="utf-8",
    )
    runner._record_output_stats("combined", str(output), [_mk("a.de")])
    plan = runner._make_publish_plan([str(output)], str(output))

    class Publisher:
        def publish_files(self, _files: object, _message: str) -> bool:
            return True

    async def enter(_stack: object) -> Publisher:
        return Publisher()

    async def publish_one(*_args: object, **_kwargs: object) -> bool:
        return True

    monkeypatch.setattr(runner, "_enter_shared_publisher", enter)
    monkeypatch.setattr(runner, "_publish", publish_one)

    assert await runner._publish_files([str(output)], plan=plan) is True
    assert runner.publish_outcome.changed == ["subscription.txt"]


@pytest.mark.asyncio
async def test_unchanged_batch_outcome_is_logged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        "publisher:\n  owner: owner\n  repo: repo\n  min_publish_configs: 0\n",
        github_token="token",
    )
    output = tmp_path / "subscription.txt"
    output.write_text(
        base64.b64encode(b"vless://x\n").decode("ascii"),
        encoding="utf-8",
    )
    runner._record_output_stats("combined", str(output), [_mk("a.de")])
    plan = runner._make_publish_plan([str(output)], str(output))

    class Publisher:
        async def publish_files(
            self,
            _files: object,
            _message: str,
            **_kwargs: object,
        ) -> PublishOutcome:
            return PublishOutcome(
                requested=True,
                succeeded=True,
                unchanged=["subscription.txt"],
            )

    async def enter(_stack: object) -> Publisher:
        return Publisher()

    monkeypatch.setattr(runner, "_enter_shared_publisher", enter)
    caplog.set_level(logging.INFO)
    assert await runner._publish_files([str(output)], plan=plan) is True
    assert "all requested files were unchanged" in caplog.text


def test_empty_file_check_falls_back_to_literal_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    outside = tmp_path.parent / "outside-empty.txt"
    outside.write_text("", encoding="utf-8")
    runner = _make_runner(tmp_path)
    assert runner._is_empty_output_file("../outside-empty.txt") is True
    outside.unlink()


def test_floor_ignores_malformed_stats_and_floors_clash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_runner(
        tmp_path,
        "publisher:\n  min_publish_configs: 10\n",
    )
    runner._output_stats = {
        "garbage": "bad",
        "missing_count": {"file": "output/no-count.txt"},
        "bad_count": {"file": "output/bad-count.txt", "count": "many"},
        "blacklist": {
            "file": "output/subscription-blacklist.txt",
            "count": 1,
        },
        "clash": {"file": "output/subscription-clash.yaml", "count": 1},
    }
    runner._configured_subscription_output_paths = lambda _path: [
        "output/subscription.txt",
        "output/subscription-blacklist.txt",
    ]

    result = runner._filter_below_floor_subscription_slices(
        [
            "output/subscription-blacklist.txt",
            "output/subscription-clash.yaml",
        ],
        "output/subscription.txt",
    )

    assert result == []
    assert runner._publish_floor_applied == {
        "output/subscription-blacklist.txt": 1,
        "output/subscription-clash.yaml": 1,
    }


def test_publish_owner_repo_uses_repository_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GITHUB_OWNER", raising=False)
    monkeypatch.delenv("GITHUB_REPO", raising=False)
    monkeypatch.setenv("GITHUB_REPOSITORY", "env-owner/env-repo")
    assert PipelineRunner._publish_owner_repo({}) == ("env-owner", "env-repo")


@pytest.mark.asyncio
async def test_shared_publisher_propagates_security_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _make_runner(
        tmp_path,
        "publisher:\n  owner: owner\n  repo: repo\n",
        github_token="token",
    )
    module = MagicMock()
    module.GitHubPublisher.side_effect = ValueError("unsafe api base")
    monkeypatch.setitem(sys.modules, "src.publisher.github", module)

    async def invoke() -> object:
        async with contextlib.AsyncExitStack() as stack:
            return await runner._enter_shared_publisher(stack)

    with pytest.raises(ValueError, match="unsafe api base"):
        await invoke()


@pytest.mark.asyncio
async def test_single_publish_rejects_unmappable_configured_repo_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    outside = tmp_path.parent / "configured-outside.txt"
    runner = _make_runner(
        tmp_path,
        f"publisher:\n  owner: owner\n  repo: repo\n  output_file: {outside}\n",
        github_token="token",
    )
    local = tmp_path / "local.txt"
    local.write_text("content", encoding="utf-8")

    assert await runner._publish(str(local)) is False
    assert runner.project_root == tmp_path


@pytest.mark.asyncio
async def test_single_publish_propagates_value_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        "publisher:\n  owner: owner\n  repo: repo\n",
        github_token="token",
    )
    local = tmp_path / "local.txt"
    local.write_text("content", encoding="utf-8")

    class RejectingPublisher:
        async def __aenter__(self) -> RejectingPublisher:
            raise ValueError("unsafe api base")

        async def __aexit__(
            self,
            *_args: object,
        ) -> None:
            return None

    module = MagicMock()
    module.GitHubPublisher.return_value = RejectingPublisher()
    monkeypatch.setitem(sys.modules, "src.publisher.github", module)

    with pytest.raises(ValueError, match="unsafe api base"):
        await runner._publish(str(local))


def test_relative_settings_path_uses_project_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    settings = tmp_path / "settings.yaml"
    settings.write_text("publisher:\n  min_publish_configs: 0\n", encoding="utf-8")
    runner = _make_runner(tmp_path)
    runner.settings_path = "settings.yaml"
    runner._require_settings_file()
    assert runner._resolve_settings_path("config/settings.yaml") == str(
        (tmp_path / "config" / "settings.yaml").resolve()
    )


# ===================================================================
# --output vs the files the run itself keeps writing
# ===================================================================


@pytest.mark.parametrize(
    ("setting_block", "location"),
    [
        (
            "quality:\n  health_history_file: output/quality-health.json\n",
            "quality.health_history_file",
        ),
        (
            "validator:\n  proxy_pool:\n    health:\n"
            "      health_history_file: output/proxy-health-history.json\n",
            "validator.proxy_pool.health.health_history_file",
        ),
    ],
)
def test_output_aliasing_a_health_history_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    setting_block: str,
    location: str,
) -> None:
    """``--output`` aimed at a health history overwrote a file the run appends to.

    The collision guard covered only the publisher's own outputs, so a
    ``--output`` naming a health-history path silently replaced it and the run
    still exited 0.
    """
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(tmp_path, extra_settings=setting_block)
    target = setting_block.split(": ", 1)[1].strip()
    with pytest.raises(ValueError, match=location):
        runner._select_output_file(target)


def test_output_aliasing_run_summary_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        extra_settings="publisher:\n  status_output_file: output/run-summary.json\n",
    )
    with pytest.raises(ValueError, match="status_output_file"):
        runner._select_output_file("output/run-summary.json")


def test_a_plain_output_target_is_still_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The new rivals must not reject an ordinary subscription target."""
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        extra_settings="quality:\n  health_history_file: output/quality-health.json\n",
    )
    selected = runner._select_output_file("output/subscription.txt")
    assert selected.endswith("subscription.txt")


# ===================================================================
# benchmark: run all existing + new tests
# ===================================================================


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s", "--tb=short"])
