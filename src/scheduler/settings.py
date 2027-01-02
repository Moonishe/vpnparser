"""Settings loading and typed accessor helpers.

Centralises YAML settings parsing and the various ``_as_*`` coercion helpers so
that stage classes do not need to duplicate the fallback logic.
"""

from __future__ import annotations

import logging
import math
import os
from pathlib import Path
from typing import Any

import yaml

from src.sources.list_types import normalize_config_list_type
from src.utils.paths import _ntfs_canonical, resolve_safe_config_path

logger = logging.getLogger(__name__)


class SettingsParseError(RuntimeError):
    """An existing settings file exists but does not yield a usable mapping.

    Raised only on the strict path (:meth:`Settings.load_strict`) used before a
    full pipeline run: silently falling back to defaults there would publish
    unvalidated configs with every validator disabled.
    """


class SettingsValidationError(SettingsParseError):
    """The settings mapping violates the deterministic configuration schema."""


_ALLOWED_SECTIONS = frozenset(
    {"sources", "validator", "quality", "aggregator", "publisher", "telegram", "llm"}
)

_ALLOWED_KEYS: dict[str, frozenset[str]] = {
    "sources": frozenset(
        {
            "max_concurrent_fetches",
            "github_api_base",
            "max_links_per_file",
            "max_link_chars",
            "max_total_links",
            "max_total_link_bytes",
            "max_bytes_per_source",
            "max_links_per_source",
            "max_files_per_source",
            "max_bytes_per_run",
            "max_links_per_run",
            "max_files_per_run",
        }
    ),
    "validator": frozenset(
        {
            "allowed_countries",
            "allowed_countries_by_list",
            "whitelist_ru_ratio",
            "whitelist_eu_countries",
            "max_configs_to_validate",
            "check_hostnames",
            "resolve_timeout",
            "tcp_enabled",
            "tls_enabled",
            "tcp_timeout_seconds",
            "tcp_concurrency",
            "tcp_candidate_limit",
            "tcp_search_rounds",
            "tcp_max_alive",
            "tcp_max_alive_by_list",
            "min_alive_to_filter",
            "fail_open_on_low_alive",
            "drop_unchecked_after_tls",
            "proxy_attempts_per_config",
            "tls_proxy_attempts_per_config",
            "tls_timeout_seconds",
            "tls_concurrency",
            "tls_verify_certificates",
            "allow_insecure_tls",
            "tls_candidate_limit",
            "tls_per_config_timeout_seconds",
            "xray_enabled",
            "xray_required",
            "ru_transfer_check",
            "xray_drop_unsupported",
            "xray_candidate_limit",
            "xray_candidate_limit_by_list",
            "xray_max_alive",
            "xray_max_alive_by_list",
            "xray_timeout_seconds",
            "xray_startup_timeout_seconds",
            "xray_per_config_timeout_seconds",
            "xray_stage_budget_minutes",
            "xray_concurrency",
            "verification_ttl_minutes",
            "xray_attempts_per_config",
            "xray_min_attempt_successes",
            "xray_min_probe_successes",
            "xray_probe_via_proxies",
            "xray_probe_via_proxies_by_list",
            "xray_proxy_probe_count",
            "xray_min_proxy_successes",
            "xray_require_distinct_outbound_ip",
            "xray_probe_urls",
            "proxy_url",
            "xray_executable",
            "xray_probe_url",
            "xray_location_asset",
            "singbox_enabled",
            "singbox_timeout_seconds",
            "singbox_startup_timeout_seconds",
            "singbox_per_config_timeout_seconds",
            "singbox_concurrency",
            "singbox_executable",
            "singbox_location_asset",
            "proxy_pool",
            "geoip_enabled",
            "geoip_mmdb_file",
            "geoip_mmdb_url",
            "geoip_mmdb_sha256",
            "geoip_api_url",
            "geoip_requests_per_minute",
            "geoip_max_lookups",
        }
    ),
    "quality": frozenset(
        {
            "health_history_enabled",
            "health_history_file",
            "health_history_retention_days",
            "health_history_max_records",
            "health_recent_window",
            "ban_after_consecutive_failures",
            "ban_cooldown_hours",
            "max_latency_ms",
            "drop_slow_configs",
            "min_alive_to_skip_slow_drop",
            "min_consecutive_passes",
            "stability_min_alive",
            "stability_enforce_fraction",
            "stability_exempt_first_pass",
            "health_ban_min_alive",
            "source_health_enabled",
            "source_min_checked",
            "source_bad_alive_rate",
            "source_good_alive_rate",
            "source_bad_runs_to_ban",
            "source_bad_runs_to_disable",
            "source_ban_cooldown_hours",
        }
    ),
    "aggregator": frozenset({"max_configs_in_output", "sort_by", "max_per_country"}),
    "publisher": frozenset(
        {
            "owner",
            "repo",
            "branch",
            "output_file",
            "mix_output_file",
            "clash_output_file",
            "location_outputs_enabled",
            "location_output_dir",
            "location_output_limit",
            "status_output_file",
            "split_output_files",
            "mix_blacklist_count",
            "mix_whitelist_count",
            "commit_message",
            "min_publish_configs",
            "history_hours",
            "stale_after_hours",
        }
    ),
    "telegram": frozenset({"alert_min_alive", "enabled"}),
    "llm": frozenset(
        {
            "enabled",
            "provider",
            "model",
            "api_key_env",
            "min_text_length",
            "max_calls_per_run",
            "max_calls_per_source",
        }
    ),
}

_PROXY_POOL_KEYS = frozenset(
    {
        "enabled",
        "required",
        "validate",
        "health",
        "sources",
        "max_candidates",
        "max_candidates_per_source",
        "min_proxies",
        "max_proxies",
        "search_rounds",
        "candidate_growth_factor",
        "retry_delay_seconds",
        "fetch_timeout_seconds",
        "validation_timeout_seconds",
        "validation_concurrency",
        "probe_host",
        "probe_port",
        "probe_extra_targets",
    }
)
_PROXY_HEALTH_KEYS = frozenset(
    {
        "health_enabled",
        "health_history_file",
        "ban_after_consecutive_failures",
        "ban_seconds",
        "latency_window",
        "max_latency_ms",
        "refresh_if_below_min",
    }
)
_BY_LIST_KEYS = frozenset(
    {
        "allowed_countries_by_list",
        "tcp_max_alive_by_list",
        "xray_candidate_limit_by_list",
        "xray_max_alive_by_list",
        "xray_probe_via_proxies_by_list",
    }
)
_FILE_SETTING_KEYS = (
    ("validator", "geoip_mmdb_file"),
    ("quality", "health_history_file"),
    ("publisher", "output_file"),
    ("publisher", "mix_output_file"),
    ("publisher", "clash_output_file"),
    ("publisher", "location_output_dir"),
    ("publisher", "status_output_file"),
)
#: Artifacts the runner writes outside the publisher settings. They are
#: hardcoded in stats_history / runner / health history, so `_FILE_SETTING_KEYS`
#: never sees them: a publisher path aliasing one of these silently overwrote
#: the run history (or was overwritten by it) on every publish.
_RESERVED_RUN_FILES = (
    ("stats history", "output/stats-history.json"),
    ("trend SVG", "output/alive-trend.svg"),
    ("proxy health history", "output/proxy-health-history.json"),
    ("config health history", "output/health-history.json"),
)
_NUMBER_KEYS = {
    ("sources", "max_concurrent_fetches"),
    ("sources", "max_links_per_file"),
    ("sources", "max_link_chars"),
    ("sources", "max_total_links"),
    ("sources", "max_total_link_bytes"),
    ("sources", "max_bytes_per_source"),
    ("sources", "max_links_per_source"),
    ("sources", "max_files_per_source"),
    ("sources", "max_bytes_per_run"),
    ("sources", "max_links_per_run"),
    ("sources", "max_files_per_run"),
    ("validator", "resolve_timeout"),
    ("validator", "tcp_timeout_seconds"),
    ("validator", "tcp_concurrency"),
    ("validator", "tcp_candidate_limit"),
    ("validator", "tcp_search_rounds"),
    ("validator", "tcp_max_alive"),
    ("validator", "max_configs_to_validate"),
    ("validator", "whitelist_ru_ratio"),
    ("validator", "min_alive_to_filter"),
    ("validator", "proxy_attempts_per_config"),
    ("validator", "tls_proxy_attempts_per_config"),
    ("validator", "tls_timeout_seconds"),
    ("validator", "tls_concurrency"),
    ("validator", "tls_candidate_limit"),
    ("validator", "tls_per_config_timeout_seconds"),
    ("validator", "xray_timeout_seconds"),
    ("validator", "xray_startup_timeout_seconds"),
    ("validator", "xray_per_config_timeout_seconds"),
    ("validator", "xray_stage_budget_minutes"),
    ("validator", "xray_concurrency"),
    ("validator", "verification_ttl_minutes"),
    ("validator", "xray_attempts_per_config"),
    ("validator", "xray_min_attempt_successes"),
    ("validator", "xray_min_probe_successes"),
    ("validator", "xray_proxy_probe_count"),
    ("validator", "xray_min_proxy_successes"),
    ("validator", "singbox_timeout_seconds"),
    ("validator", "singbox_startup_timeout_seconds"),
    ("validator", "singbox_per_config_timeout_seconds"),
    ("validator", "singbox_concurrency"),
    ("validator", "geoip_requests_per_minute"),
    ("validator", "geoip_max_lookups"),
    ("quality", "health_history_retention_days"),
    ("quality", "health_history_max_records"),
    ("quality", "health_recent_window"),
    ("quality", "ban_after_consecutive_failures"),
    ("quality", "ban_cooldown_hours"),
    ("quality", "max_latency_ms"),
    ("quality", "min_alive_to_skip_slow_drop"),
    ("quality", "min_consecutive_passes"),
    ("quality", "stability_min_alive"),
    ("quality", "stability_enforce_fraction"),
    ("quality", "health_ban_min_alive"),
    ("quality", "source_min_checked"),
    ("quality", "source_bad_alive_rate"),
    ("quality", "source_good_alive_rate"),
    ("quality", "source_bad_runs_to_ban"),
    ("quality", "source_bad_runs_to_disable"),
    ("quality", "source_ban_cooldown_hours"),
    ("aggregator", "max_configs_in_output"),
    ("aggregator", "max_per_country"),
    ("publisher", "location_output_limit"),
    ("publisher", "mix_blacklist_count"),
    ("publisher", "mix_whitelist_count"),
    ("publisher", "min_publish_configs"),
    ("publisher", "history_hours"),
    ("publisher", "stale_after_hours"),
    ("telegram", "alert_min_alive"),
    ("llm", "min_text_length"),
    ("llm", "max_calls_per_run"),
    ("llm", "max_calls_per_source"),
}
_POSITIVE_INTEGER_KEYS = frozenset(
    {
        ("sources", "max_link_chars"),
        ("sources", "max_total_links"),
        ("sources", "max_total_link_bytes"),
        ("sources", "max_bytes_per_source"),
        ("sources", "max_links_per_source"),
        ("sources", "max_files_per_source"),
        ("sources", "max_bytes_per_run"),
        ("sources", "max_links_per_run"),
        ("sources", "max_files_per_run"),
    }
)
#: Number keys that every reader coerces with :meth:`Settings.as_int` (or a bare
#: ``int()``). They must therefore be written as whole numbers: ``1.5`` used to
#: pass :func:`_validate_number` (a float is a number) and then be silently
#: truncated by the reader, so a fractional cap or concurrency came out as a
#: different number than the file states, with nothing logged. Reject it at the
#: schema boundary instead; :meth:`Settings.as_int` falls back to the default
#: for callers that bypass the schema. Keys read with ``as_float`` (timeouts,
#: rates, ratios) are deliberately absent — a fractional timeout is meaningful.
_INTEGER_NUMBER_KEYS = frozenset(
    {
        ("aggregator", "max_configs_in_output"),
        ("aggregator", "max_per_country"),
        ("llm", "max_calls_per_run"),
        ("llm", "max_calls_per_source"),
        ("llm", "min_text_length"),
        ("publisher", "location_output_limit"),
        ("publisher", "min_publish_configs"),
        ("publisher", "history_hours"),
        ("publisher", "stale_after_hours"),
        ("publisher", "mix_blacklist_count"),
        ("publisher", "mix_whitelist_count"),
        ("quality", "ban_after_consecutive_failures"),
        ("quality", "health_ban_min_alive"),
        ("quality", "health_history_max_records"),
        ("quality", "health_history_retention_days"),
        ("quality", "health_recent_window"),
        ("quality", "min_alive_to_skip_slow_drop"),
        ("quality", "min_consecutive_passes"),
        ("quality", "source_bad_runs_to_ban"),
        ("quality", "source_bad_runs_to_disable"),
        ("quality", "source_min_checked"),
        ("quality", "stability_min_alive"),
        ("sources", "max_concurrent_fetches"),
        ("sources", "max_links_per_file"),
        ("telegram", "alert_min_alive"),
        ("validator", "geoip_max_lookups"),
        ("validator", "max_configs_to_validate"),
        ("validator", "min_alive_to_filter"),
        ("validator", "proxy_attempts_per_config"),
        ("validator", "singbox_concurrency"),
        ("validator", "tcp_candidate_limit"),
        ("validator", "tcp_concurrency"),
        ("validator", "tcp_max_alive"),
        ("validator", "tcp_search_rounds"),
        ("validator", "tls_candidate_limit"),
        ("validator", "tls_concurrency"),
        ("validator", "tls_proxy_attempts_per_config"),
        ("validator", "xray_attempts_per_config"),
        ("validator", "xray_concurrency"),
        ("validator", "xray_min_attempt_successes"),
        ("validator", "xray_min_probe_successes"),
        ("validator", "xray_min_proxy_successes"),
        ("validator", "xray_proxy_probe_count"),
    }
)
# ``validator.xray_candidate_limit`` / ``xray_max_alive`` are deliberately
# absent: they are the 0-means-unlimited knobs that also accept a QUOTED
# "500" (see the note in :meth:`Settings.as_int`), so they are not in
# ``_NUMBER_KEYS`` and must not be type-checked as numbers either.
#: Integer keys that may not be negative. ``0`` is the documented "unlimited" /
#: "disabled" spelling for these, so it stays legal; a negative value is
#: meaningless and used to be clamped to whatever the reader's ``minimum`` was —
#: for ``aggregator.max_configs_in_output`` that clamp was 0, i.e. the typo
#: ``-1`` silently turned the per-file cap off.
# (Both key sets are kept honest by
# ``tests/test_scheduler_telemetry_fixes.py::TestSettingsIntegerKeys``.)
_NON_NEGATIVE_INTEGER_KEYS = frozenset(
    {
        ("aggregator", "max_configs_in_output"),
        ("aggregator", "max_per_country"),
        ("llm", "max_calls_per_run"),
        ("llm", "max_calls_per_source"),
        ("llm", "min_text_length"),
        ("publisher", "location_output_limit"),
        ("publisher", "min_publish_configs"),
        ("publisher", "history_hours"),
        ("publisher", "stale_after_hours"),
        ("publisher", "mix_blacklist_count"),
        ("publisher", "mix_whitelist_count"),
        ("quality", "ban_after_consecutive_failures"),
        ("quality", "health_ban_min_alive"),
        ("quality", "health_history_max_records"),
        ("quality", "health_history_retention_days"),
        ("quality", "health_recent_window"),
        ("quality", "min_alive_to_skip_slow_drop"),
        ("quality", "min_consecutive_passes"),
        ("quality", "source_bad_runs_to_ban"),
        ("quality", "source_bad_runs_to_disable"),
        ("quality", "source_min_checked"),
        ("quality", "stability_min_alive"),
        ("sources", "max_concurrent_fetches"),
        ("sources", "max_links_per_file"),
        ("telegram", "alert_min_alive"),
        ("validator", "geoip_max_lookups"),
        ("validator", "max_configs_to_validate"),
        ("validator", "min_alive_to_filter"),
        ("validator", "proxy_attempts_per_config"),
        ("validator", "singbox_concurrency"),
        ("validator", "tcp_candidate_limit"),
        ("validator", "tcp_concurrency"),
        ("validator", "tcp_max_alive"),
        ("validator", "tcp_search_rounds"),
        ("validator", "tls_candidate_limit"),
        ("validator", "tls_concurrency"),
        ("validator", "tls_proxy_attempts_per_config"),
        ("validator", "xray_attempts_per_config"),
        ("validator", "xray_concurrency"),
        ("validator", "xray_min_attempt_successes"),
        ("validator", "xray_min_probe_successes"),
        ("validator", "xray_min_proxy_successes"),
        ("validator", "xray_proxy_probe_count"),
    }
)
_BOOL_KEYS = {
    ("validator", "check_hostnames"),
    ("validator", "tcp_enabled"),
    ("validator", "tls_enabled"),
    ("validator", "fail_open_on_low_alive"),
    ("validator", "drop_unchecked_after_tls"),
    ("validator", "tls_verify_certificates"),
    # The ONE opt-in that accepts a link asking to skip certificate
    # verification (INSECURE_L3_POLICY in src/parsers/base.py). False is the
    # shipped, fail-closed default; true makes the L3 probes dial such a peer
    # with the bypass and both output twins publish it, so it is a trust
    # downgrade for every subscriber and is never set in config/settings.yaml.
    ("validator", "allow_insecure_tls"),
    ("validator", "xray_enabled"),
    ("validator", "xray_required"),
    ("validator", "ru_transfer_check"),
    ("validator", "xray_drop_unsupported"),
    ("validator", "xray_probe_via_proxies"),
    ("validator", "xray_require_distinct_outbound_ip"),
    ("validator", "singbox_enabled"),
    ("validator", "geoip_enabled"),
    ("quality", "health_history_enabled"),
    ("quality", "drop_slow_configs"),
    ("quality", "stability_exempt_first_pass"),
    ("quality", "source_health_enabled"),
    ("publisher", "location_outputs_enabled"),
    ("telegram", "enabled"),
    ("llm", "enabled"),
}
_OPTIONAL_STRING_KEYS = {
    ("sources", "github_api_base"),
    ("validator", "proxy_url"),
    ("validator", "xray_executable"),
    ("validator", "xray_probe_url"),
    ("validator", "xray_location_asset"),
    ("validator", "singbox_executable"),
    ("validator", "singbox_location_asset"),
    ("validator", "geoip_mmdb_url"),
    ("validator", "geoip_api_url"),
    # Every reader below treats these as optional and falls back to a default
    # when they are absent or null (runner.py output_file/mix/clash/locations/
    # status, health_history.py, parse.py geoip_mmdb_file). Rejecting an
    # explicit `key:` with no value aborted the whole run with a
    # SettingsParseError while the very same key omitted entirely validated
    # fine — inconsistent, and the "null" spelling is the natural way to
    # comment a setting out in YAML.
    ("validator", "geoip_mmdb_file"),
    ("quality", "health_history_file"),
    ("publisher", "owner"),
    ("publisher", "repo"),
    ("publisher", "branch"),
    ("publisher", "output_file"),
    ("publisher", "mix_output_file"),
    ("publisher", "clash_output_file"),
    ("publisher", "location_output_dir"),
    ("publisher", "status_output_file"),
}
_STRING_KEYS = {
    ("validator", "geoip_mmdb_sha256"),
    ("aggregator", "sort_by"),
    ("publisher", "commit_message"),
    ("llm", "provider"),
    ("llm", "model"),
    ("llm", "api_key_env"),
}


def _schema_error(location: str, message: str) -> SettingsValidationError:
    return SettingsValidationError(f"settings.{location}: {message}")


def _validate_keys(
    value: dict[str, Any],
    allowed: frozenset[str],
    location: str,
) -> None:
    unknown = sorted(
        str(key) for key in value if not isinstance(key, str) or key not in allowed
    )
    if unknown:
        joined = ", ".join(unknown)
        expected = ", ".join(sorted(allowed))
        raise _schema_error(location, f"unknown key(s) {joined}; expected {expected}")


def _validate_mapping(value: Any, location: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _schema_error(location, f"expected mapping, got {type(value).__name__}")
    return value


def _validate_string(value: Any, location: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise _schema_error(location, "expected a non-empty string")


def _validate_optional_string(value: Any, location: str) -> None:
    # Both `null` and "" are accepted and both mean "not configured": the
    # shipped configs and existing deployments use either spelling for an
    # unset optional key (e.g. `geoip_api_url: ""`), and every reader
    # normalizes them to None. Rejecting "" would turn working configurations
    # into a hard startup abort for no gain.
    if value is None:
        return
    if not isinstance(value, str):
        raise _schema_error(
            location, f"expected string or null, got {type(value).__name__}"
        )


def _validate_number(value: Any, location: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _schema_error(location, f"expected number, got {type(value).__name__}")
    # YAML spells these `.inf` / `.nan` and PyYAML decodes them to real
    # non-finite floats, which pass the type check above and then explode
    # downstream: `int(float("inf"))` raises OverflowError inside
    # Settings.as_int, and `as_float` only rejects non-finite *results*, so an
    # int too large for a float (`10**400`) slipped past that guard too. (A
    # bare `1e999` is NOT this case — PyYAML leaves it the string "1e999".)
    # Reject at the schema boundary so a typo fails loudly at load time
    # instead of as an unhandled OverflowError mid-run.
    if isinstance(value, float) and not math.isfinite(value):
        raise _schema_error(location, "expected a finite number")
    if isinstance(value, int) and not -(2**63) < value < 2**63:
        raise _schema_error(location, "expected an integer within int64 range")


def _validate_integer(value: Any, location: str, *, non_negative: bool) -> None:
    _validate_number(value, location)
    if isinstance(value, float) and not value.is_integer():
        raise _schema_error(location, "expected a whole number")
    if non_negative and value < 0:
        raise _schema_error(
            location,
            "expected a non-negative number (0 is the 'unlimited'/'off' "
            "spelling; a negative value is never meaningful)",
        )


def _validate_positive_integer(value: Any, location: str) -> None:
    _validate_number(value, location)
    if isinstance(value, float) and not value.is_integer():
        raise _schema_error(location, "expected a positive integer")
    if value <= 0:
        raise _schema_error(location, "expected a positive integer")


def _validate_bool(value: Any, location: str) -> None:
    if not isinstance(value, bool):
        raise _schema_error(location, f"expected boolean, got {type(value).__name__}")


def _validate_list(value: Any, location: str, *, strings: bool = True) -> None:
    if not isinstance(value, list):
        raise _schema_error(location, f"expected list, got {type(value).__name__}")
    if strings:
        for index, item in enumerate(value):
            _validate_string(item, f"{location}[{index}]")


def _validate_list_map(value: Any, location: str, value_kind: str) -> None:
    mapping = _validate_mapping(value, location)
    normalized: set[str] = set()
    for key, item in mapping.items():
        if not isinstance(key, str):
            raise _schema_error(location, "list-type keys must be strings")
        if not key.strip():
            # An EMPTY key normalizes to the default list type, so a stray
            # ``"": [...]`` (a typo, or a YAML key that expanded to nothing)
            # silently became an override for "mixed" and changed which
            # countries that list published. Unknown NON-empty keys are
            # rejected below; an empty one is no more legitimate.
            raise _schema_error(location, "list-type keys must not be empty")
        try:
            list_type = normalize_config_list_type(key)
        except (TypeError, ValueError) as exc:
            raise _schema_error(location, str(exc)) from exc
        if list_type in normalized:
            raise _schema_error(location, f"duplicate list_type {key!r}")
        normalized.add(list_type)
        item_location = f"{location}.{key}"
        if value_kind == "countries":
            _validate_list(item, item_location)
        elif value_kind == "path":
            _validate_string(item, item_location)
        elif value_kind == "bool":
            _validate_bool(item, item_location)
        else:
            _validate_number(item, item_location)


def _validate_proxy_pool(value: Any, location: str) -> None:
    pool = _validate_mapping(value, location)
    _validate_keys(pool, _PROXY_POOL_KEYS, location)
    for key, item in pool.items():
        item_location = f"{location}.{key}"
        if key == "health":
            health = _validate_mapping(item, item_location)
            _validate_keys(health, _PROXY_HEALTH_KEYS, item_location)
            for health_key, health_value in health.items():
                health_location = f"{item_location}.{health_key}"
                if health_key == "health_history_file":
                    _validate_string(health_value, health_location)
                elif health_key in {"health_enabled", "refresh_if_below_min"}:
                    _validate_bool(health_value, health_location)
                elif health_key in {
                    "ban_after_consecutive_failures",
                    "latency_window",
                    "max_latency_ms",
                    "ban_seconds",
                }:
                    _validate_number(health_value, health_location)
        elif key == "sources":
            _validate_list(item, item_location)
        elif key == "probe_extra_targets":
            _validate_list(item, item_location, strings=False)
            for index, target in enumerate(item):
                target_location = f"{item_location}[{index}]"
                if not isinstance(target, (list, tuple)) or len(target) != 2:
                    raise _schema_error(
                        target_location,
                        "expected a two-item host/port pair",
                    )
                host, port = target
                if not isinstance(host, str) or not host.strip():
                    raise _schema_error(
                        f"{target_location}[0]", "expected a non-empty host string"
                    )
                # The self-check dials these pairs verbatim: a non-numeric or
                # out-of-range port raised int()/ValueError inside the pool
                # recheck, which aborted the whole recheck and made a
                # required pool look empty. Reject it at load time instead.
                _validate_positive_integer(port, f"{target_location}[1]")
                if port > 65535:
                    raise _schema_error(
                        f"{target_location}[1]", "port must be within 1..65535"
                    )
        elif key in {"enabled", "required", "validate"}:
            _validate_bool(item, item_location)
        elif key == "probe_port":
            # A port the self-check dials verbatim. The runtime clamps the low
            # end (as_int(minimum=1)) but nothing caps the high end, and
            # python-socks then does port.to_bytes(2) and raises OverflowError,
            # which the pool catches as "this proxy is dead" — every candidate
            # looked dead under settings.yaml's own schema. probe_extra_targets
            # above has always range-checked its ports; this one did not.
            _validate_positive_integer(item, item_location)
            if item > 65535:
                raise _schema_error(item_location, "port must be within 1..65535")
        elif key in {
            "max_candidates",
            "max_candidates_per_source",
            "min_proxies",
            "max_proxies",
            "search_rounds",
            "validation_concurrency",
            "candidate_growth_factor",
            "retry_delay_seconds",
            "fetch_timeout_seconds",
            "validation_timeout_seconds",
        }:
            _validate_number(item, item_location)
        elif key == "probe_host":
            _validate_string(item, item_location)


def validate_ru_transfer_settings(validator: dict[str, Any]) -> None:
    """Require direct routing and full downloads for the RU profile."""
    from src.validators.transfer_probe import RECONNECT_PROBE_URL, TRANSFER_PROBE_URL

    location = "validator.ru_transfer_check"
    if (
        validator.get("proxy_pool", {}).get("enabled")
        or validator.get("proxy_url")
        or validator.get("xray_probe_via_proxies")
        or any(validator.get("xray_probe_via_proxies_by_list", {}).values())
        or validator.get("xray_proxy_probe_count")
        or validator.get("xray_min_proxy_successes")
    ):
        raise _schema_error(location, "requires direct checks without proxies")
    if (
        not validator.get("xray_enabled")
        or not validator.get("xray_required")
        or not validator.get("xray_drop_unsupported", True)
        or validator.get("fail_open_on_low_alive")
        or validator.get("allow_insecure_tls")
        or not validator.get("check_hostnames", True)
    ):
        raise _schema_error(location, "requires fail-closed, pinned tunnel checks")
    attempts = validator.get("xray_attempts_per_config", 1)
    required = validator.get("xray_min_attempt_successes", 1)
    # Extra identity URLs would let another HTTP success replace the download.
    if (
        validator.get("xray_require_distinct_outbound_ip")
        or validator.get("xray_probe_urls") != [TRANSFER_PROBE_URL, RECONNECT_PROBE_URL]
        or validator.get("xray_min_probe_successes") != 2
        or validator.get("verification_ttl_minutes", 0) != 0
        or not 2 <= required <= attempts
    ):
        raise _schema_error(
            location,
            "requires a full download and reconnect in at least two attempts "
            "without the short TTL check (see config/rf/settings.yaml)",
        )


def validate_settings_schema(data: Any) -> dict[str, Any]:
    """Validate section and key names against the strict settings schema."""
    root = _validate_mapping(data, "<root>")
    _validate_keys(root, _ALLOWED_SECTIONS, "<root>")
    for section_name, section_value in root.items():
        if not isinstance(section_name, str):
            raise _schema_error("<root>", "section names must be strings")
        section = _validate_mapping(section_value, section_name)
        allowed = _ALLOWED_KEYS[section_name]
        _validate_keys(section, allowed, section_name)
        for key, value in section.items():
            location = f"{section_name}.{key}"
            if (section_name, key) in _STRING_KEYS:
                _validate_string(value, location)
            if (section_name, key) in _OPTIONAL_STRING_KEYS:
                _validate_optional_string(value, location)
            if (section_name, key) in _NUMBER_KEYS:
                _validate_number(value, location)
            if (section_name, key) in _INTEGER_NUMBER_KEYS:
                _validate_integer(
                    value,
                    location,
                    non_negative=(section_name, key) in _NON_NEGATIVE_INTEGER_KEYS,
                )
            if (section_name, key) in _POSITIVE_INTEGER_KEYS:
                _validate_positive_integer(value, location)
            if (section_name, key) in _BOOL_KEYS:
                _validate_bool(value, location)
            if key in _BY_LIST_KEYS:
                value_kind = (
                    "countries"
                    if key == "allowed_countries_by_list"
                    else "bool"
                    if key == "xray_probe_via_proxies_by_list"
                    else "number"
                )
                _validate_list_map(value, location, value_kind)
            if section_name == "validator" and key in {
                "allowed_countries",
                "whitelist_eu_countries",
                "xray_probe_urls",
            }:
                _validate_list(value, location)
            if section_name == "validator" and key == "proxy_pool":
                _validate_proxy_pool(value, location)
            if section_name == "publisher" and key == "split_output_files":
                _validate_list_map(value, location, "path")
    if root.get("validator", {}).get("ru_transfer_check"):
        validate_ru_transfer_settings(root["validator"])
    return root


def validate_settings(data: Any) -> dict[str, Any]:
    """Validate a settings mapping and return it unchanged."""
    return validate_settings_schema(data)


def _validate_setting_file(
    value: Any, location: str, base_dir: str | Path | None
) -> Path:
    try:
        return resolve_safe_config_path(value, base_dir=base_dir)
    except (TypeError, ValueError) as exc:
        raise _schema_error(location, str(exc)) from exc


def _reject_output_path_collisions(
    publisher: dict[str, Any],
    base_dir: str | Path | None,
    *,
    extra_reserved: tuple[tuple[str, str], ...] = (),
) -> None:
    """Reject a configuration where two published artifacts share one path.

    Each output key is validated on its own, so ``output_file`` and
    ``clash_output_file`` could resolve to the same file. The runner writes the
    base64 subscription first and the Clash YAML second, so the alias silently
    replaced a working subscription with a ``proxies:`` document — and the
    publish validator then classified the file as the Clash output, so it
    passed every local check. ``./output/subscription.txt`` and
    ``output/subscription.txt`` are the natural way to write this by accident.

    ``extra_reserved`` carries the configured health-history paths, which are
    validated elsewhere but must take part in the same collision set.
    """
    reserved = (*_RESERVED_RUN_FILES, *extra_reserved)
    candidates: list[tuple[str, str]] = []
    for key in _FILE_SETTING_KEYS[2:]:
        if key[1] == "location_output_dir":
            continue
        value = publisher.get(key[1])
        if isinstance(value, str) and value.strip():
            candidates.append((f"publisher.{key[1]}", value))
    splits = publisher.get("split_output_files")
    if isinstance(splits, dict):
        for key, value in splits.items():
            if isinstance(value, str) and value.strip():
                candidates.append((f"publisher.split_output_files.{key}", value))
    if publisher.get("location_outputs_enabled", True):
        location_dir = publisher.get("location_output_dir") or "output/locations"
        # Check the directory last so both exact aliases and files within
        # the cleanup tree can be compared with all published artifacts.
        candidates.append(("publisher.location_output_dir", location_dir))
    resolved: dict[str, str] = {}
    for label, value in reserved:
        try:
            canonical = _ntfs_canonical(
                resolve_safe_config_path(value, base_dir=base_dir).resolve()
            )
        except (TypeError, ValueError):
            continue
        # Reserved paths are the baseline: a publisher file colliding with one
        # is reported against the named artifact, not silently accepted.
        resolved[canonical] = label
    for location, value in candidates:
        canonical = _ntfs_canonical(_validate_setting_file(value, location, base_dir))
        if location == "publisher.location_output_dir":
            for other_path, other_location in resolved.items():
                if other_location.startswith("publisher.") and other_path.startswith(
                    canonical + os.sep
                ):
                    raise _schema_error(
                        other_location,
                        "resolves inside publisher.location_output_dir; location "
                        "cleanup would overwrite another published artifact at "
                        "the same path",
                    )
        previous = resolved.get(canonical)
        if previous is not None:
            raise _schema_error(
                location,
                f"resolves to the same path as {previous}; each published "
                "artifact needs its own file",
            )
        resolved[canonical] = location


def validate_settings_paths(
    data: Any,
    base_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Validate that configured file paths stay inside the project root."""
    root = validate_settings_schema(data)
    for section_name, key in _FILE_SETTING_KEYS:
        section = root.get(section_name)
        if isinstance(section, dict) and section.get(key) is not None:
            _validate_setting_file(section[key], f"{section_name}.{key}", base_dir)

    validator = root.get("validator")
    if isinstance(validator, dict):
        pool = validator.get("proxy_pool")
        health = pool.get("health") if isinstance(pool, dict) else None
        if isinstance(health, dict) and health.get("health_history_file") is not None:
            _validate_setting_file(
                health["health_history_file"],
                "validator.proxy_pool.health.health_history_file",
                base_dir,
            )

    publisher = root.get("publisher")
    if isinstance(publisher, dict):
        extra_reserved: list[tuple[str, str]] = []
        quality = root.get("quality")
        if isinstance(quality, dict):
            configured_health = quality.get("health_history_file")
            if isinstance(configured_health, str) and configured_health.strip():
                extra_reserved.append(
                    ("quality.health_history_file", configured_health)
                )
        pool = validator.get("proxy_pool") if isinstance(validator, dict) else None
        health = pool.get("health") if isinstance(pool, dict) else None
        if isinstance(health, dict):
            configured_proxy_health = health.get("health_history_file")
            if (
                isinstance(configured_proxy_health, str)
                and configured_proxy_health.strip()
            ):
                extra_reserved.append(
                    (
                        "validator.proxy_pool.health.health_history_file",
                        configured_proxy_health,
                    )
                )
        _reject_output_path_collisions(
            publisher, base_dir, extra_reserved=tuple(extra_reserved)
        )
    return root


def load_settings(
    path: str,
    *,
    strict: bool = False,
    validate_paths: bool = False,
) -> dict[str, Any]:
    """Load settings from a YAML file, optionally using strict validation."""
    if strict:
        return load_settings_strict(path, validate_paths=validate_paths)
    try:
        with open(path, encoding="utf-8-sig") as fh:
            data = yaml.safe_load(fh)
    except FileNotFoundError:
        logger.warning("Settings file not found: %s — using defaults.", path)
        return {}
    except yaml.YAMLError:
        logger.exception("Failed to parse settings %s — using defaults.", path)
        return {}
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("Cannot read settings %s (%s) — using defaults.", path, exc)
        return {}
    if data is None:
        return {}
    if not isinstance(data, dict):
        logger.warning(
            "Settings root is %s, expected dict — using defaults.",
            type(data).__name__,
        )
        return {}
    return data


def load_settings_strict(
    path: str,
    *,
    validate_paths: bool = False,
) -> dict[str, Any]:
    """Load an *existing* settings file, refusing broken YAML or a bad root.

    Unlike :func:`load_settings` this never falls back to ``{}``: a truncated
    commit, invalid YAML or a non-mapping root must abort the run instead of
    quietly disabling TCP/TLS/Xray validation and the country filter.
    """
    if not Path(path).is_file():
        msg = f"Settings file not found: {path}"
        raise FileNotFoundError(msg)
    try:
        # utf-8-sig like the lenient loader: a BOM must not fail strict
        # while passing lenient.
        with open(path, encoding="utf-8-sig") as fh:
            data = yaml.safe_load(fh)
    except FileNotFoundError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        msg = (
            f"Settings file {path} could not be read — refusing to run on "
            f"defaults that disable validation. Original error: {exc}"
        )
        raise SettingsParseError(msg) from exc
    except yaml.YAMLError as exc:
        msg = (
            f"Settings file {path} failed to parse — refusing to run on "
            f"defaults: they disable TCP/TLS/Xray validation and the country "
            f"filter. Original error: {exc}"
        )
        raise SettingsParseError(msg) from exc
    if data is None or not isinstance(data, dict) or not data:
        kind = type(data).__name__
        msg = (
            f"Settings file {path} did not yield a non-empty mapping (got "
            f"{kind}) — refusing to run on defaults."
        )
        raise SettingsParseError(msg)
    try:
        validated = validate_settings_schema(data)
        if validate_paths:
            validated = validate_settings_paths(validated)
        return validated
    except SettingsValidationError:
        raise
    except (TypeError, ValueError) as exc:
        msg = f"Settings file {path} failed schema validation: {exc}"
        raise SettingsParseError(msg) from exc


class Settings:
    """Thin wrapper around the raw settings dict with typed accessors."""

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def section(self, key: str) -> dict[str, Any]:
        """Return a settings section (empty dict if missing or not a dict)."""
        section = self._data.get(key, {})
        return section if isinstance(section, dict) else {}

    def get(self, key: str, default: Any = None) -> Any:
        """Return a top-level setting."""
        return self._data.get(key, default)

    @staticmethod
    def as_int(value: Any, default: int, *, minimum: int | None = None) -> int:
        """Coerce ``value`` to int, falling back to ``default`` and optional bound."""
        # None = the key is simply absent (absent-key readers pass their
        # .get() default through here): silence, not garbage. Warning on it
        # used to fire three times per quality-section read and drown the
        # real typos.
        if value is None:
            return int(default)
        # bool is an int subclass (True == 1): a `max_configs: true` typo must
        # not silently become 1 (mirrors source_options._int_source_value).
        # Warn, because for the 0-means-unlimited knobs (`xray_max_alive`,
        # `xray_candidate_limit`) the silent default is "no budget at all" —
        # the exact failure a typo should never produce quietly. These two keys
        # are deliberately NOT in _NUMBER_KEYS: a quoted "500" is a legitimate
        # YAML spelling that the strict loader used to accept and as_int
        # coerces, and type-checking them would turn working configs into a
        # hard startup abort.
        if isinstance(value, bool):
            logger.warning(
                "settings: boolean %r where a number is expected — using %d",
                value,
                int(default),
            )
            return int(default)
        try:
            result = int(value)
        except (TypeError, ValueError, OverflowError):
            # Garbage in the YAML must not pass silently: an operator typo
            # would otherwise read exactly like the default in the logs.
            # OverflowError is reachable for a non-finite float (`.inf`), which
            # the strict schema rejects but a caller-built Settings can still
            # carry; it used to escape as an unhandled crash mid-run instead of
            # degrading to the default.
            logger.warning(
                "settings: non-integer value %r — using default %d",
                value,
                int(default),
            )
            result = int(default)
        else:
            # A float with a fractional part is not an int and used to be
            # truncated silently (int(1.9) == 1), so the run used a number the
            # settings file never stated. The strict schema rejects it for every
            # key listed in _INTEGER_NUMBER_KEYS; this is the matching fallback
            # for callers that build Settings themselves.
            if isinstance(value, float) and not value.is_integer():
                logger.warning(
                    "settings: fractional value %r where a whole number is "
                    "expected — using default %d",
                    value,
                    int(default),
                )
                result = int(default)
        if minimum is not None and result < minimum:
            result = minimum
        return result

    @staticmethod
    def as_float(value: Any, default: float, *, minimum: float | None = None) -> float:
        """Coerce ``value`` to float, falling back to ``default`` and optional bound."""
        if value is None:
            return float(default)
        if isinstance(value, bool):
            return float(default)
        try:
            result = float(value)
        except (TypeError, ValueError, OverflowError):
            # OverflowError: an int too large for a float (10**400) raised
            # past the isfinite() guard below and aborted the run.
            logger.warning(
                "settings: non-numeric value %r — using default %s",
                value,
                float(default),
            )
            result = float(default)
        if not math.isfinite(result):
            result = float(default)
        if minimum is not None and result < minimum:
            result = minimum
        return result

    @staticmethod
    def as_bool(value: Any, default: bool) -> bool:
        """Coerce ``value`` to bool, falling back to ``default``."""
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            norm = value.strip().lower()
            if norm in {"true", "1", "yes", "on"}:
                return True
            if norm in {"false", "0", "no", "off", ""}:
                return False
            # Typo ("flase", "ture", "enabled") used to silently become
            # False and quietly disable validators (fail-open). Warn loudly.
            logger.warning(
                "Unrecognized boolean string %r — treating as False. "
                "Expected one of true/false/1/0/yes/no/on/off.",
                value,
            )
            return False
        if value is None:
            return default
        return bool(value)

    @staticmethod
    def as_list(value: Any) -> list[Any]:
        """Return a list or an empty list if the value is not a list."""
        if isinstance(value, list):
            return list(value)
        return []
