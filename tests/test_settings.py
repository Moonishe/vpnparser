"""Tests for src.scheduler.settings module — 100% coverage."""

from __future__ import annotations

import pytest

from src.scheduler.settings import (
    Settings,
    SettingsParseError,
    SettingsValidationError,
    load_settings,
    load_settings_strict,
    validate_settings_paths,
    validate_settings_schema,
)

# ---------------------------------------------------------------------------
# load_settings
# ---------------------------------------------------------------------------


def test_load_settings_success(tmp_path):
    """load_settings returns parsed YAML dict."""
    cfg = tmp_path / "settings.yaml"
    cfg.write_text("key: value\nnested:\n  inner: 42\n", encoding="utf-8")
    result = load_settings(str(cfg))
    assert result == {"key": "value", "nested": {"inner": 42}}


def test_load_settings_file_not_found(caplog):
    """load_settings returns {} on FileNotFoundError."""
    caplog.set_level("WARNING")
    result = load_settings("/nonexistent/path/settings.yaml")
    assert result == {}
    assert "Settings file not found" in caplog.text


def test_load_settings_yaml_error(tmp_path, caplog):
    """load_settings returns {} on YAML parse error (lines 25-27)."""
    caplog.set_level("WARNING")
    bad = tmp_path / "bad.yaml"
    bad.write_text("{invalid: yaml: broken\n", encoding="utf-8")
    result = load_settings(str(bad))
    assert result == {}


def test_load_settings_empty(tmp_path):
    """load_settings returns {} when YAML file is empty/None."""
    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    result = load_settings(str(empty))
    assert result == {}

    null_doc = tmp_path / "null.yaml"
    null_doc.write_text("null\n", encoding="utf-8")
    result2 = load_settings(str(null_doc))
    assert result2 == {}


def test_load_settings_list_root_returns_empty(tmp_path, caplog):
    """A YAML list at the root is rejected instead of being handed to Settings."""
    caplog.set_level("WARNING")
    cfg = tmp_path / "list.yaml"
    cfg.write_text("- one\n- two\n", encoding="utf-8")
    result = load_settings(str(cfg))
    assert result == {}
    assert "Settings root is list" in caplog.text
    # The result must be usable by Settings without blowing up mid-run.
    assert Settings(result).section("validator") == {}


def test_load_settings_scalar_root_returns_empty(tmp_path, caplog):
    """A YAML scalar at the root is rejected as well."""
    caplog.set_level("WARNING")
    cfg = tmp_path / "scalar.yaml"
    cfg.write_text("just-a-string\n", encoding="utf-8")
    assert load_settings(str(cfg)) == {}
    assert "Settings root is str" in caplog.text


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def test_settings_init():
    """Settings wraps a dict."""
    s = Settings({"a": 1})
    assert s._data == {"a": 1}


def test_settings_section_missing():
    """section() returns empty dict for missing key."""
    s = Settings({})
    assert s.section("nope") == {}


def test_settings_section_not_dict():
    """section() returns empty dict when value is not a dict."""
    s = Settings({"key": "string_value"})
    assert s.section("key") == {}


def test_settings_get_existing():
    """get() returns value for existing key (line 44)."""
    s = Settings({"a": 1, "b": None})
    assert s.get("a") == 1
    assert s.get("b") is None


def test_settings_get_default():
    """get() returns default for missing key."""
    s = Settings({})
    assert s.get("missing", "fallback") == "fallback"
    assert s.get("another") is None


def test_settings_as_int_valid():
    """as_int returns the integer value."""
    assert Settings.as_int("42", 0) == 42
    assert Settings.as_int(99, 0) == 99


def test_settings_as_int_invalid():
    """as_int returns default on invalid value."""
    assert Settings.as_int("not-a-number", 10) == 10
    assert Settings.as_int(None, 5) == 5


def test_settings_as_int_minimum():
    """as_int clamps to minimum."""
    assert Settings.as_int("3", 10, minimum=5) == 5
    assert Settings.as_int("10", 10, minimum=5) == 10


def test_settings_as_float_valid():
    """as_float returns the float value."""
    assert Settings.as_float("3.14", 0.0) == 3.14
    assert Settings.as_float(2.5, 0.0) == 2.5


def test_settings_as_float_invalid():
    """as_float returns default on invalid value."""
    assert Settings.as_float("not-a-float", 1.0) == 1.0
    assert Settings.as_float(None, 0.5) == 0.5


def test_settings_as_float_minimum():
    """as_float clamps to minimum (line 65)."""
    result = Settings.as_float(0.5, default=1.0, minimum=1.0)
    assert result == 1.0

    result2 = Settings.as_float(2.0, default=1.0, minimum=0.5)
    assert result2 == 2.0


def test_settings_as_bool_bool():
    """as_bool returns bool value unchanged."""
    assert Settings.as_bool(True, False) is True
    assert Settings.as_bool(False, True) is False


def test_settings_as_bool_str():
    """as_bool parses string truthy values."""
    assert Settings.as_bool("true", False) is True
    assert Settings.as_bool("True", False) is True
    assert Settings.as_bool("1", False) is True
    assert Settings.as_bool("yes", False) is True
    assert Settings.as_bool("on", False) is True
    assert Settings.as_bool("false", True) is False
    assert Settings.as_bool("no", True) is False
    assert Settings.as_bool("0", True) is False


def test_settings_as_bool_none():
    """as_bool returns default for None."""
    assert Settings.as_bool(None, True) is True
    assert Settings.as_bool(None, False) is False


def test_settings_as_bool_fallback():
    """as_bool with non-bool non-str non-None value -> bool(value) (line 77)."""
    # Non-empty list is truthy
    assert Settings.as_bool([1, 2, 3], default=False) is True
    # Empty list is falsy
    assert Settings.as_bool([], default=True) is False
    # Integer truthiness
    assert Settings.as_bool(1, default=False) is True
    assert Settings.as_bool(0, default=True) is False


def test_settings_as_list_valid():
    """as_list returns a copy of the list."""
    original = [1, 2, 3]
    result = Settings.as_list(original)
    assert result == [1, 2, 3]
    # Ensure it's a copy.
    result.append(4)
    assert original == [1, 2, 3]


def test_settings_as_list_non_list():
    """as_list returns [] for non-list value (line 82-84)."""
    assert Settings.as_list("not a list") == []
    assert Settings.as_list(42) == []
    assert Settings.as_list(None) == []
    assert Settings.as_list({"a": 1}) == []


def test_load_settings_strict_missing_file(tmp_path):
    """A missing file raises FileNotFoundError on the strict path."""
    with pytest.raises(FileNotFoundError):
        load_settings_strict(str(tmp_path / "nope.yaml"))


def test_load_settings_strict_broken_yaml(tmp_path):
    """Existing but unparseable YAML raises instead of falling back to {}."""
    broken = tmp_path / "settings.yaml"
    broken.write_text("validator: [unclosed", encoding="utf-8")
    with pytest.raises(SettingsParseError, match="failed to parse"):
        load_settings_strict(str(broken))


def test_load_settings_strict_non_mapping_root(tmp_path):
    """A YAML list root is refused: defaults would disable all validation."""
    root_list = tmp_path / "settings.yaml"
    root_list.write_text("- just\n- a\n- list\n", encoding="utf-8")
    with pytest.raises(SettingsParseError, match="non-empty mapping"):
        load_settings_strict(str(root_list))


def test_load_settings_strict_empty_mapping(tmp_path):
    empty = tmp_path / "settings.yaml"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(SettingsParseError, match="non-empty mapping"):
        load_settings_strict(empty)


def test_load_settings_strict_valid_file(tmp_path):
    ok = tmp_path / "settings.yaml"
    ok.write_text("validator:\n  tcp_enabled: true\n", encoding="utf-8")
    data = load_settings_strict(str(ok))
    assert data == {"validator": {"tcp_enabled": True}}


@pytest.mark.parametrize("value", [0, 12.5])
def test_singbox_per_config_timeout_is_in_strict_schema(tmp_path, value) -> None:
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        f"validator:\n  singbox_per_config_timeout_seconds: {value}\n",
        encoding="utf-8",
    )

    assert load_settings_strict(str(settings)) == {
        "validator": {"singbox_per_config_timeout_seconds": value}
    }


def test_singbox_startup_timeout_is_in_strict_schema(tmp_path) -> None:
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        "validator:\n  singbox_startup_timeout_seconds: 6.5\n",
        encoding="utf-8",
    )

    assert load_settings_strict(str(settings)) == {
        "validator": {"singbox_startup_timeout_seconds": 6.5}
    }


def test_source_budget_settings_are_in_strict_schema() -> None:
    data = {
        "sources": {
            "max_link_chars": 16384,
            "max_total_links": 100000,
            "max_total_link_bytes": 67108864,
            "max_bytes_per_source": 16777216,
            "max_links_per_source": 50000,
            "max_files_per_source": 200,
            "max_bytes_per_run": 134217728,
            "max_links_per_run": 200000,
            "max_files_per_run": 1000,
        }
    }

    assert validate_settings_schema(data) == data


@pytest.mark.parametrize("value", [0, -1, 1.5, "10", True])
def test_source_budget_settings_require_positive_integers(value) -> None:
    with pytest.raises(SettingsValidationError, match="expected"):
        validate_settings_schema({"sources": {"max_bytes_per_run": value}})


def test_load_settings_strict_rejects_unknown_section(tmp_path):
    cfg = tmp_path / "settings.yaml"
    cfg.write_text("mystery:\n  value: 1\n", encoding="utf-8")

    with pytest.raises(SettingsValidationError, match="unknown key"):
        load_settings_strict(str(cfg))


def test_load_settings_strict_rejects_unknown_key(tmp_path):
    cfg = tmp_path / "settings.yaml"
    cfg.write_text("validator:\n  tcp_enable: true\n", encoding="utf-8")

    with pytest.raises(SettingsValidationError, match="unknown key"):
        load_settings_strict(str(cfg))


def test_validate_settings_schema_rejects_non_mapping_section():
    with pytest.raises(SettingsValidationError, match="expected mapping"):
        validate_settings_schema({"validator": []})


def test_load_settings_strict_rejects_unknown_list_type(tmp_path):
    cfg = tmp_path / "settings.yaml"
    cfg.write_text(
        "validator:\n  allowed_countries_by_list:\n    surprise: [DE]\n",
        encoding="utf-8",
    )

    with pytest.raises(SettingsValidationError, match="unknown list_type"):
        load_settings_strict(str(cfg))


def test_validate_settings_paths_rejects_external_absolute(tmp_path):
    base = tmp_path / "base"
    base.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")

    with pytest.raises(SettingsValidationError, match="escapes base directory"):
        validate_settings_paths(
            {"publisher": {"output_file": str(outside)}},
            base_dir=base,
        )

    result = validate_settings_paths(
        {"publisher": {"output_file": "output/subscription.txt"}},
        base_dir=base,
    )
    assert result["publisher"]["output_file"] == "output/subscription.txt"


def test_load_settings_undecodable_file(tmp_path, caplog):
    """load_settings returns {} when the file is not valid UTF-8 (lines 38-40)."""
    caplog.set_level("WARNING")
    bad = tmp_path / "bad.yaml"
    bad.write_bytes(b"key: \xff\xfe not utf-8 \x00\n")
    assert load_settings(str(bad)) == {}
    assert "Cannot read settings" in caplog.text


def test_settings_as_int_bool_is_not_one():
    """as_int treats a bool as a typo, not as 0/1 (line 112)."""
    assert Settings.as_int(True, 5) == 5
    assert Settings.as_int(False, 5) == 5


def test_settings_as_float_bool_is_not_numeric():
    """as_float treats a bool as a typo, not as 0.0/1.0 (line 136)."""
    assert Settings.as_float(True, 2.5) == 2.5
    assert Settings.as_float(False, 2.5) == 2.5
