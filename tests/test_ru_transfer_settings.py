"""The RF profile must require real transfers on two separate direct attempts."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
import yaml

from src.scheduler.settings import (
    SettingsValidationError,
    load_settings_strict,
    validate_ru_transfer_settings,
    validate_settings_schema,
)
from src.validators.transfer_probe import TRANSFER_PROBE_URL

_CONFIG = Path(__file__).resolve().parents[1] / "config"
_SHORT = "https://www.gstatic.com/generate_204"
_PROFILE_ERROR = r"settings\.validator\.ru_transfer_check:"


@pytest.fixture(scope="module")
def profile() -> dict[str, Any]:
    return load_settings_strict(
        str(_CONFIG / "rf" / "settings.yaml"), validate_paths=True
    )


@pytest.fixture
def validator(profile: dict[str, Any]) -> dict[str, Any]:
    return deepcopy(profile["validator"])


def test_shipped_rf_settings_require_transfer_and_reconnect(
    profile: dict[str, Any], validator: dict[str, Any]
) -> None:
    assert validator["ru_transfer_check"] is True
    assert validator["xray_probe_urls"] == [TRANSFER_PROBE_URL, _SHORT]
    assert validator["xray_min_probe_successes"] == 2
    assert validator["verification_ttl_minutes"] == 0
    assert validator["xray_attempts_per_config"] == 4
    assert validator["xray_min_attempt_successes"] == 2
    assert validator["xray_per_config_timeout_seconds"] == 160
    assert validator["geoip_mmdb_file"]
    assert len(validator["geoip_mmdb_sha256"]) == 64
    assert validator["proxy_pool"]["enabled"] is False
    assert validator["xray_probe_via_proxies"] is False
    validate_ru_transfer_settings(validator)

    ordinary = load_settings_strict(str(_CONFIG / "settings.yaml"), validate_paths=True)
    assert not ordinary["validator"].get("ru_transfer_check")
    assert profile["telegram"]["enabled"] is False
    for key in (
        "output_file",
        "status_output_file",
        "mix_output_file",
        "clash_output_file",
    ):
        assert profile["publisher"][key] != ordinary["publisher"][key]
    assert (
        profile["quality"]["health_history_file"]
        != ordinary["quality"]["health_history_file"]
    )


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("proxy_pool", {"enabled": True, "required": False}),
        ("proxy_url", "socks5://example.invalid:1080"),
        ("xray_probe_via_proxies", True),
        ("xray_probe_via_proxies_by_list", {"blacklist": True, "whitelist": False}),
        ("xray_probe_via_proxies_by_list", {"blacklist": False, "whitelist": True}),
        ("xray_proxy_probe_count", 1),
        ("xray_min_proxy_successes", 1),
        ("xray_enabled", False),
        ("xray_required", False),
        ("xray_drop_unsupported", False),
        ("fail_open_on_low_alive", True),
        ("allow_insecure_tls", True),
        ("check_hostnames", False),
        ("xray_require_distinct_outbound_ip", True),
        ("xray_probe_urls", []),
        ("xray_probe_urls", [_SHORT, _SHORT]),
        ("xray_probe_urls", [TRANSFER_PROBE_URL]),
        ("xray_probe_urls", [_SHORT, TRANSFER_PROBE_URL]),
        ("xray_probe_urls", [TRANSFER_PROBE_URL, _SHORT, _SHORT]),
        ("xray_probe_urls", ["https://speed.cloudflare.com/__down?bytes=1", _SHORT]),
        (
            "xray_probe_urls",
            [TRANSFER_PROBE_URL, "https://example.invalid/generate_204"],
        ),
        ("xray_min_probe_successes", 1),
        ("xray_min_probe_successes", 3),
        ("verification_ttl_minutes", 0.01),
        ("xray_attempts_per_config", 1),
        ("xray_min_attempt_successes", 1),
    ],
)
def test_no_profile_bypass_in_runtime_or_schema(
    validator: dict[str, Any], key: str, value: Any
) -> None:
    validator[key] = value
    with pytest.raises(SettingsValidationError, match=_PROFILE_ERROR):
        validate_ru_transfer_settings(validator)
    with pytest.raises(SettingsValidationError, match=_PROFILE_ERROR):
        validate_settings_schema({"validator": validator})


@pytest.mark.parametrize(
    "key",
    [
        "xray_enabled",
        "xray_required",
        "xray_probe_urls",
        "xray_min_probe_successes",
        "xray_attempts_per_config",
        "xray_min_attempt_successes",
    ],
)
def test_missing_required_setting_is_not_a_shortcut(
    validator: dict[str, Any], key: str
) -> None:
    del validator[key]
    with pytest.raises(SettingsValidationError, match=_PROFILE_ERROR):
        validate_settings_schema({"validator": validator})


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("ru_transfer_check", "false"),
        ("ru_transfer_check", 1),
        ("ru_transfer_check", None),
        ("xray_required", "true"),
        ("proxy_pool", None),
        ("xray_probe_via_proxies_by_list", {"blacklist": "false"}),
        ("verification_ttl_minutes", False),
        ("xray_attempts_per_config", 2.5),
        ("xray_min_attempt_successes", "2"),
        ("xray_min_probe_successes", True),
    ],
)
def test_strict_yaml_loader_rejects_invalid_types(
    tmp_path: Path, validator: dict[str, Any], key: str, value: Any
) -> None:
    validator[key] = value
    path = tmp_path / "bad.yaml"
    path.write_text(yaml.safe_dump({"validator": validator}), encoding="utf-8")
    with pytest.raises(SettingsValidationError, match=rf"settings\.validator\.{key}"):
        load_settings_strict(str(path))


def test_two_attempt_boundary_and_direct_overrides(validator: dict[str, Any]) -> None:
    validator.update(
        xray_attempts_per_config=2,
        xray_min_attempt_successes=2,
        xray_probe_via_proxies_by_list={"blacklist": False, "whitelist": False},
    )
    validate_settings_schema({"validator": validator})


def test_ordinary_config_cannot_claim_transfer_by_toggling_one_flag() -> None:
    ordinary = load_settings_strict(str(_CONFIG / "settings.yaml"))
    ordinary["validator"]["ru_transfer_check"] = True
    with pytest.raises(SettingsValidationError, match=_PROFILE_ERROR):
        validate_settings_schema(ordinary)
