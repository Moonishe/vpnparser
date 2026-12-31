"""Regression tests for history accounting and output path validation."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from src.scheduler import settings
from src.scheduler.health_history import HealthHistory
from src.scheduler.settings import (
    Settings,
    SettingsValidationError,
    validate_settings_paths,
    validate_settings_schema,
)
from src.scheduler.stats_history import append_run_stats, canonical_liveness_counts


@pytest.mark.parametrize(
    ("section", "key", "value"),
    [
        ("validator", "allowed_countries_by_list", ["DE"]),
        ("publisher", "split_output_files", "output/mixed.txt"),
    ],
)
def test_empty_list_key_cannot_override_mixed(
    section: str, key: str, value: object
) -> None:
    with pytest.raises(
        SettingsValidationError, match="list-type keys must not be empty"
    ):
        validate_settings_schema({section: {key: {"   ": value}}})


@pytest.mark.parametrize("value", [None, "", "   ", 123])
def test_split_path_is_required_even_though_output_file_is_optional(
    tmp_path: Path, value: object
) -> None:
    publisher = {"output_file": None, "split_output_files": {"mixed": value}}
    with pytest.raises(SettingsValidationError, match=r"split_output_files\.mixed"):
        validate_settings_paths({"publisher": publisher}, base_dir=tmp_path)


def test_invalid_split_path_reports_the_setting(tmp_path: Path) -> None:
    publisher = {"split_output_files": {"blacklist": "../bad.txt"}}
    with pytest.raises(SettingsValidationError, match=r"split_output_files\.blacklist"):
        validate_settings_paths({"publisher": publisher}, base_dir=tmp_path)


@pytest.mark.parametrize("location", [None, "published/places"])
def test_location_directory_cannot_also_be_a_published_file(
    tmp_path: Path, location: str | None
) -> None:
    publisher = {
        "location_output_dir": location,
        "output_file": location or "output/locations",
    }
    with pytest.raises(SettingsValidationError, match="same path"):
        validate_settings_paths({"publisher": publisher}, base_dir=tmp_path)


def test_split_file_must_stay_outside_location_cleanup(tmp_path: Path) -> None:
    publisher = {"split_output_files": {"blacklist": "output/locations/nested/a.txt"}}
    with pytest.raises(
        SettingsValidationError, match=r"inside publisher\.location_output_dir"
    ):
        validate_settings_paths({"publisher": publisher}, base_dir=tmp_path)


def test_unresolvable_reservation_does_not_hide_another_collision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        settings,
        "_RESERVED_RUN_FILES",
        (("stale reservation", "../old.json"), ("stats history", "output/stats.json")),
    )
    publisher = {"output_file": "output/stats.json"}
    with pytest.raises(SettingsValidationError, match="same path as stats history"):
        validate_settings_paths({"publisher": publisher}, base_dir=tmp_path)


def test_first_health_save_discards_malformed_records(tmp_path: Path) -> None:
    path = tmp_path / "health.json"
    history = HealthHistory(Settings({"quality": {"health_history_file": str(path)}}))
    now = int(time.time())
    cache = history.load()
    cache["configs"] = {"good": {"last_seen": now}, "bad": 42}
    cache["sources"] = {
        "feed": {"updated_at": now, "last_alive_rate": "0.625"},
        "broken": None,
    }
    assert history.save() == str(path)
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored["configs"] == {"good": {"last_seen": now}}
    assert set(stored["sources"]) == {"feed"}
    assert history.load() == stored
    reloaded = HealthHistory(history.settings).load()
    assert reloaded["sources"]["feed"]["last_alive_rate"] == 0.625


def test_unresolvable_stats_path_cannot_produce_a_trend(
    caplog: pytest.LogCaptureFixture,
) -> None:
    assert append_run_stats({"ts": 1}, "../stats.json") == (None, None)
    assert "Cannot write stats history" in caplog.text


@pytest.mark.parametrize("backend", ["xray", "singbox", "tls"])
def test_zero_alive_after_real_checks_does_not_resurrect_tcp_successes(
    backend: str,
) -> None:
    flags = {"tcp_enabled": True, "tls_enabled": True, f"{backend}_enabled": True}
    item = {
        "tcp_checked": 30,
        "tcp_alive": 22,
        "tls_checked": 22,
        "tls_alive": 20,
        f"{backend}_checked": 4,
        f"{backend}_alive": 0,
    }
    assert canonical_liveness_counts(flags, item) == (0, 4)
    # Legacy snapshots do not carry the enabled flags.
    assert canonical_liveness_counts({}, item) == (0, 4)


def test_explicitly_disabled_engines_ignore_stale_counts_without_status() -> None:
    flags = {"xray_enabled": False, "tcp_enabled": False}
    assert canonical_liveness_counts(flags, {"alive": 4, "checked": 4}) == (0, 0)


def test_enabled_engine_with_no_measurements_reports_no_checks() -> None:
    assert canonical_liveness_counts({"xray_enabled": True}, {}) == (0, 0)


def test_parallel_engines_keep_zero_alive_despite_successful_tls() -> None:
    flags = {"xray_enabled": True, "singbox_enabled": True, "tls_enabled": True}
    item = {
        "xray_alive": 0,
        "xray_checked": 4,
        "singbox_alive": 0,
        "singbox_checked": 5,
        "tls_alive": 9,
        "tls_checked": 10,
    }
    assert canonical_liveness_counts(flags, item) == (0, 9)
    assert canonical_liveness_counts({}, item) == (0, 9)


def test_absent_engine_uses_tls_zero_verdict_and_its_matching_denominator() -> None:
    flags = {"tcp_enabled": True, "tls_enabled": True, "xray_enabled": True}
    item = {
        "xray_checked": 0,
        "xray_alive": 0,
        "tls_checked": 4,
        "tls_alive": 0,
        "tcp_checked": 10,
        "tcp_alive": 7,
    }
    assert canonical_liveness_counts(flags, item) == (0, 4)
