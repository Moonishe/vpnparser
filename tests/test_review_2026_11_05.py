"""Regressions from the 2026-11-05 uncovered-code audit and Kimi k3.1 pro review."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

BASE_SETTINGS = {
    "sources": {"max_concurrent_fetches": 2},
    "validator": {
        "allowed_countries": [],
        "tcp_enabled": False,
        "tls_enabled": False,
        "xray_enabled": False,
        "max_configs_to_validate": 0,
    },
    "quality": {"health_history_file": "output/health-history.json"},
    "publisher": {
        "output_file": "output/subscription.txt",
        "clash_output_file": "output/subscription-clash.yaml",
        "status_output_file": "output/run-summary.json",
        "split_output_files": {},
        "min_publish_configs": 0,
    },
}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("status_output_file", "output/stats-history.json"),
        ("status_output_file", "output/alive-trend.svg"),
        ("status_output_file", "output/proxy-health-history.json"),
        ("output_file", "output/health-history.json"),
        ("output_file", "output/stats-history.json"),
        ("mix_output_file", "output/stats-history.json"),
        ("clash_output_file", "output/alive-trend.svg"),
    ],
)
def test_publisher_path_cannot_alias_a_run_history_artifact(
    key: str, value: str, tmp_path: Path
) -> None:
    """Kimi k3.1 pro's missed finding: hardcoded history/SVG paths and the
    configured health-history file were absent from the collision set, so a
    subscription or run-summary silently overwrote them (or vice versa).
    """
    from src.scheduler.settings import SettingsValidationError, validate_settings_paths

    data = copy.deepcopy(BASE_SETTINGS)
    data["publisher"][key] = value
    with pytest.raises(SettingsValidationError, match="same path"):
        validate_settings_paths(data, base_dir=tmp_path)


def test_distinct_publisher_paths_still_pass(tmp_path: Path) -> None:
    """The new reserved-path set must not reject a normal configuration."""
    from src.scheduler.settings import validate_settings_paths

    assert validate_settings_paths(copy.deepcopy(BASE_SETTINGS), base_dir=tmp_path)
