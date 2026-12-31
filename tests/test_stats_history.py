"""Tests for the run-over-run stats history and the trend SVG."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

import src.scheduler.stats_history as stats_history_module
from src.scheduler.stats_history import (
    append_run_stats,
    load_stats_history,
    render_trend_svg,
    run_stats_entry,
)


def test_run_stats_entry_shape(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    stats = {
        "proxy_count": 28,
        "proxy_networks": 7,
        "lists": {
            "blacklist": {"xray_alive": 190, "xray_checked": 624},
            "whitelist": {"xray_alive": 45, "xray_checked": 300},
            "garbage": "not-a-dict",
        },
    }
    entry = run_stats_entry(stats, "ok", now=1700000000)
    assert entry["ts"] == 1700000000
    assert entry["status"] == "ok"
    assert entry["proxy_count"] == 28
    assert entry["lists"]["blacklist"]["alive"] == 190
    assert entry["lists"]["blacklist"]["checked"] == 624
    # TCP/TLS counters ride along for non-Xray runs (see run_stats_entry).
    assert entry["lists"]["blacklist"]["tcp_alive"] == 0
    assert entry["lists"]["blacklist"]["tls_alive"] == 0
    assert "garbage" not in entry["lists"]


def test_run_stats_entry_uses_tcp_tls_validation_path() -> None:
    stats = {
        "status": "enabled",
        "tcp_enabled": True,
        "tls_enabled": True,
        "xray_enabled": False,
        "singbox_enabled": False,
        "lists": {
            "blacklist": {
                "xray_alive": 0,
                "xray_checked": 0,
                "tcp_alive": 7,
                "tcp_checked": 20,
                "tls_alive": 4,
                "tls_checked": 12,
            }
        },
    }
    final_configs = {
        "blacklist": [
            SimpleNamespace(is_alive=True),
            SimpleNamespace(is_alive=True),
            SimpleNamespace(is_alive=False),
        ]
    }

    entry = run_stats_entry(
        stats,
        "ok",
        now=1700000000,
        final_configs_by_list=final_configs,
    )

    assert entry["lists"]["blacklist"]["alive"] == 2
    assert entry["lists"]["blacklist"]["checked"] == 12
    assert entry["lists"]["blacklist"]["tcp_alive"] == 7
    assert entry["lists"]["blacklist"]["tls_checked"] == 12


def test_run_stats_entry_uses_singbox_path_when_xray_is_disabled() -> None:
    stats = {
        "status": "enabled",
        "xray_enabled": False,
        "singbox_enabled": True,
        "lists": {
            "blacklist": {
                "xray_alive": 0,
                "xray_checked": 0,
                "singbox_alive": 3,
                "singbox_checked": 5,
            }
        },
    }

    entry = run_stats_entry(stats, "ok", now=1700000000)

    assert entry["lists"]["blacklist"]["alive"] == 3
    assert entry["lists"]["blacklist"]["checked"] == 5


def test_run_stats_entry_sums_disjoint_mixed_protocol_counts() -> None:
    stats = {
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

    without_final_configs = run_stats_entry(stats, "ok", now=1700000000)
    with_final_configs = run_stats_entry(
        stats,
        "ok",
        now=1700000000,
        final_configs_by_list={
            "blacklist": [SimpleNamespace(is_alive=True) for _ in range(5)]
        },
    )

    assert without_final_configs["lists"]["blacklist"]["alive"] == 5
    assert without_final_configs["lists"]["blacklist"]["checked"] == 5
    assert with_final_configs["lists"]["blacklist"]["alive"] == 5
    assert with_final_configs["lists"]["blacklist"]["checked"] == 5


def test_run_stats_entry_prefers_explicit_alive_but_reaggregates_checked() -> None:
    stats = {
        "status": "enabled",
        "xray_enabled": True,
        "singbox_enabled": True,
        "lists": {
            "blacklist": {
                "alive": 7,
                "checked": 2,
                "xray_alive": 2,
                "xray_checked": 2,
                "singbox_alive": 3,
                "singbox_checked": 3,
            }
        },
    }

    entry = run_stats_entry(stats, "ok", now=1700000000)

    assert entry["lists"]["blacklist"]["alive"] == 7
    assert entry["lists"]["blacklist"]["checked"] == 5


def test_run_stats_entry_legacy_mixed_protocol_counts_sum() -> None:
    stats = {
        "lists": {
            "blacklist": {
                "xray_alive": 2,
                "xray_checked": 2,
                "singbox_alive": 3,
                "singbox_checked": 3,
            }
        }
    }

    entry = run_stats_entry(stats, "ok", now=1700000000)

    assert entry["lists"]["blacklist"]["alive"] == 5
    assert entry["lists"]["blacklist"]["checked"] == 5


def test_run_stats_entry_does_not_sum_sequential_filters() -> None:
    stats = {
        "status": "enabled",
        "tcp_enabled": True,
        "tls_enabled": True,
        "xray_enabled": True,
        "singbox_enabled": False,
        "lists": {
            "blacklist": {
                "tcp_alive": 20,
                "tcp_checked": 20,
                "tls_alive": 10,
                "tls_checked": 10,
                "xray_alive": 2,
                "xray_checked": 2,
            }
        },
    }

    entry = run_stats_entry(stats, "ok", now=1700000000)

    assert entry["lists"]["blacklist"]["alive"] == 2
    assert entry["lists"]["blacklist"]["checked"] == 2


def test_run_stats_entry_keeps_disabled_validation_empty() -> None:
    stats = {
        "status": "disabled",
        "tcp_enabled": False,
        "tls_enabled": False,
        "xray_enabled": False,
        "singbox_enabled": False,
        "lists": {
            "blacklist": {
                "xray_alive": 9,
                "xray_checked": 9,
            }
        },
    }

    entry = run_stats_entry(
        stats,
        "validation_disabled",
        now=1700000000,
        final_configs_by_list={
            "blacklist": [SimpleNamespace(is_alive=True)],
        },
    )

    assert entry["lists"]["blacklist"]["alive"] == 0
    assert entry["lists"]["blacklist"]["checked"] == 0


def test_append_loads_appends_and_caps(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    path = str(tmp_path / "stats.json")
    for index in range(5):
        history, written = append_run_stats(
            run_stats_entry({}, "ok", now=1700000000 + index),
            path,
            limit=3,
        )
    assert written == path
    stored = load_stats_history(path)
    assert len(stored) == 3
    assert len(history) == 3
    assert stored[-1]["ts"] == 1700000004


def test_append_run_stats_self_heals_corrupt_bytes(tmp_path, monkeypatch) -> None:
    """One undecodable byte must not kill the history forever.

    UnicodeDecodeError used to escape the loader: the corrupt file survived
    (and rode the Actions cache) while every later run silently stopped
    appending. The loader now treats it as no history and the next append
    overwrites it.
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    path = str(tmp_path / "stats.json")
    with open(path, "wb") as fh:
        fh.write(b'\xff\xfe{"truncated"')
    history, written = append_run_stats(run_stats_entry({}, "ok", now=1700000000), path)
    assert written == path
    assert history == [
        {
            "ts": 1700000000,
            "status": "ok",
            "proxy_count": 0,
            "proxy_networks": 0,
            "lists": {},
        }
    ]
    stored = load_stats_history(path)
    assert len(stored) == 1


def test_load_stats_history_garbage(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert load_stats_history(str(bad)) == []
    bad.write_text(json.dumps({"not": "a list"}), encoding="utf-8")
    assert load_stats_history(str(bad)) == []
    assert load_stats_history(str(tmp_path / "missing.json")) == []


def test_render_trend_svg_writes_file(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    history = [
        run_stats_entry(
            {
                "lists": {
                    "blacklist": {"xray_alive": 10},
                    "whitelist": {"xray_alive": 4},
                }
            },
            "ok",
            now=1700000000,
        ),
        run_stats_entry(
            {
                "lists": {
                    "blacklist": {"xray_alive": 20},
                    "whitelist": {"xray_alive": 6},
                }
            },
            "ok",
            now=1700003600,
        ),
    ]
    svg_path = str(tmp_path / "trend.svg")
    assert render_trend_svg(history, svg_path) == svg_path
    content = (tmp_path / "trend.svg").read_text(encoding="utf-8")
    assert "<svg" in content and "</svg>" in content
    assert "blacklist: 20" in content
    assert "whitelist: 6" in content
    assert "max 20" in content


def test_render_trend_svg_empty_history(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    assert render_trend_svg([], str(tmp_path / "trend.svg")) is None


def test_svg_is_well_formed_xml(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    history = [
        run_stats_entry({"lists": {"blacklist": {"xray_alive": i}}}, "ok")
        for i in range(1, 8)
    ]
    svg_path = str(tmp_path / "trend.svg")
    render_trend_svg(history, svg_path)
    import xml.etree.ElementTree as ET

    ET.parse(svg_path)  # noqa: S314


# ---------------------------------------------------------------------------
# Failure paths
# ---------------------------------------------------------------------------


def test_load_stats_history_unsafe_path(caplog) -> None:
    """A traversal path is refused loudly and counts as no history."""
    caplog.set_level("WARNING")
    assert load_stats_history("../../evil.json") == []
    assert "Unsafe stats history path" in caplog.text


def test_append_run_stats_write_failure(tmp_path, monkeypatch, caplog) -> None:
    """A failed write returns the in-memory history with a None path."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    caplog.set_level("WARNING")

    def _failing_write(_path: object, _content: str, **_kw: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(stats_history_module, "write_text_atomic", _failing_write)
    history, written = append_run_stats(
        run_stats_entry({}, "ok", now=1700000000),
        str(tmp_path / "stats.json"),
    )
    assert written is None
    assert [entry["ts"] for entry in history] == [1700000000]
    assert "Cannot write stats history" in caplog.text


def test_render_trend_svg_skips_series_without_points(tmp_path, monkeypatch) -> None:
    """A series with no drawable points is omitted from the SVG."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    real_points = stats_history_module._series_points

    def _no_whitelist(history, key, *, points):
        return real_points(history, key, points=points) if key == "blacklist" else []

    monkeypatch.setattr(stats_history_module, "_series_points", _no_whitelist)
    history = [
        run_stats_entry(
            {
                "lists": {
                    "blacklist": {"xray_alive": 12},
                    "whitelist": {"xray_alive": 3},
                }
            },
            "ok",
            now=1700000000,
        )
    ]
    svg_path = str(tmp_path / "trend.svg")
    assert render_trend_svg(history, svg_path) == svg_path
    content = (tmp_path / "trend.svg").read_text(encoding="utf-8")
    assert "blacklist: 12" in content
    assert "whitelist:" not in content


def test_render_trend_svg_write_failure(tmp_path, monkeypatch, caplog) -> None:
    """A failed SVG write logs a warning and returns None."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    caplog.set_level("WARNING")

    def _failing_write(_path: object, _content: str, **_kw: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(stats_history_module, "write_text_atomic", _failing_write)
    history = [run_stats_entry({"lists": {"blacklist": {"xray_alive": 1}}}, "ok")]
    assert render_trend_svg(history, str(tmp_path / "trend.svg")) is None
    assert "Cannot write trend SVG" in caplog.text


def test_canonical_counts_no_verdict_as_not_alive() -> None:
    """A config with is_alive=None carries no verdict and must not count.

    Reproduction: two TCP survivors plus one budget-skipped candidate (None)
    in the final list used to report alive=2 (None counted via
    ``is not False``); the summary then hid a dead pool behind a survivor
    that was never probed. Only explicit True is alive (fail-closed).
    """
    from src.scheduler.stats_history import canonical_liveness_counts

    stats = {
        "tcp_enabled": True,
        "tls_enabled": False,
        "xray_enabled": False,
        "singbox_enabled": False,
    }
    item = {"tcp_alive": 2, "tcp_checked": 5}
    final = [
        SimpleNamespace(is_alive=True),
        SimpleNamespace(is_alive=None),
        SimpleNamespace(is_alive=False),
    ]
    alive, checked = canonical_liveness_counts(stats, item, final)
    assert alive == 1
    assert checked == 5


def test_canonical_counts_treats_explicit_null_as_no_measurement() -> None:
    """An explicit JSON null is "not measured", not "zero alive".

    A bare ``"alive" in item`` read a null as a measured 0 and the trend file
    and badge recorded 0/50 for a list whose xray counters said 41/50 —
    the same defect already fixed in src.notify.report.
    """
    from src.scheduler.stats_history import canonical_liveness_counts

    stats = {
        "tcp_enabled": False,
        "tls_enabled": False,
        "xray_enabled": True,
        "singbox_enabled": False,
    }
    item = {"alive": None, "checked": None, "xray_alive": 41, "xray_checked": 50}
    assert canonical_liveness_counts(stats, item) == (41, 50)

    # A real measured zero still wins over the backend counters.
    assert canonical_liveness_counts(stats, {**item, "alive": 0}) == (0, 50)


def test_checked_falls_back_when_the_enabled_backend_never_ran() -> None:
    """``xray_enabled: true`` with no xray binary records ``xray_checked: 0``.

    The real measurements are then under ``tls_*``/``tcp_*``. Reading only the
    enabled-but-absent backend reported checked=0 for a fully measured list:
    alive_pct became uncomputable, and the degraded-reason check (which keys
    off ``checked``) let a completely dead list — 0 alive of 90 — be stored as
    "ok".
    """
    from src.scheduler.stats_history import canonical_liveness_counts

    stats = {
        "tcp_enabled": True,
        "tls_enabled": True,
        "xray_enabled": True,  # enabled, but the binary was missing
        "singbox_enabled": False,
    }
    item = {
        "tls_checked": 90,
        "tls_alive": 0,
        "xray_checked": 0,
        "xray_alive": 0,
    }
    alive, checked = canonical_liveness_counts(stats, item)
    assert (alive, checked) == (0, 90)

    # A backend that really did run and found nothing still wins: the fallback
    # is only for "this backend never measured anything".
    item["xray_checked"] = 40
    item["xray_alive"] = 12
    assert canonical_liveness_counts(stats, item) == (12, 40)


@pytest.mark.parametrize(
    "error",
    [
        ValueError("integer exceeds the conversion limit"),
        RecursionError("maximum JSON nesting exceeded"),
    ],
    ids=["integer conversion", "nesting"],
)
def test_a_syntax_valid_but_unusable_history_self_heals(
    tmp_path, caplog, monkeypatch, error
) -> None:
    """Both shapes escaped the loader and left the file corrupt forever.

    The caller swallowed the exception, the file survived in the Actions
    cache, and no later run appended to the history or drew the SVG again.
    """
    from src.scheduler.stats_history import load_stats_history

    caplog.set_level("WARNING")
    target = tmp_path / "stats-history.json"
    target.write_text("[]", encoding="utf-8")

    def fail_decode(*args, **kwargs):
        raise error

    monkeypatch.setattr(stats_history_module.json, "loads", fail_decode)
    assert load_stats_history(str(target)) == []
    assert "Cannot read stats history" in caplog.text
