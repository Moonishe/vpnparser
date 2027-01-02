"""Tests for health_history.py — 100% coverage."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from src.parsers.base import Config
from src.scheduler.health_history import HealthHistory
from src.scheduler.settings import Settings

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_config(
    address: str = "test.example",
    port: int = 443,
    *,
    is_alive: bool | None = None,
    source_name: str | None = None,
    country: str | None = None,
    latency_ms: float | None = None,
) -> Config:
    return Config(
        protocol="vless",
        address=address,
        port=port,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        is_alive=is_alive,
        source_name=source_name,
        country=country,
        latency_ms=latency_ms,
    )


def _make_settings(extra: dict | None = None) -> Settings:
    base = {
        "health_history_enabled": True,
        "health_history_file": "output/health-history.json",
        "source_health_enabled": True,
        "ban_after_consecutive_failures": 2,
        "ban_cooldown_hours": 12,
        "source_min_checked": 50,
        "source_bad_alive_rate": 0.02,
        "source_bad_runs_to_ban": 2,
        "source_ban_cooldown_hours": 12,
        "source_good_alive_rate": 0.2,
        "max_latency_ms": 10000.0,
        "health_recent_window": 5,
    }
    if extra:
        base.update(extra)
    return Settings({"quality": base})


# ---------------------------------------------------------------------------
# load()
# ---------------------------------------------------------------------------


class TestLoad:
    """Cover lines 42-43, 50."""

    def test_load_empty_path_returns_empty_cache(self) -> None:
        """load() with falsy path returns {"configs": {}, "sources": {}}."""
        h = HealthHistory(_make_settings({"health_history_file": None}))
        result = h.load()
        assert result == {"configs": {}, "sources": {}}
        assert h._cache == {"configs": {}, "sources": {}}

    async def test_load_async_runs_file_work_off_loop(self, monkeypatch) -> None:
        h = HealthHistory(_make_settings())
        started = threading.Event()
        release = threading.Event()

        def blocking_load() -> dict:
            started.set()
            release.wait(5)
            return {"configs": {}, "sources": {}}

        monkeypatch.setattr(h, "load", blocking_load)
        task = asyncio.create_task(h.load_async())
        try:
            assert await asyncio.to_thread(started.wait, 1) is True
            await asyncio.sleep(0)
            assert task.done() is False
        finally:
            release.set()
        assert await task == {"configs": {}, "sources": {}}

    async def test_load_async_returns_cached_data(self, monkeypatch) -> None:
        h = HealthHistory(_make_settings())
        h.load()

        def fail() -> dict:
            raise AssertionError("cache miss")

        monkeypatch.setattr(h, "load", fail)
        assert await h.load_async() == {"configs": {}, "sources": {}}

    def test_load_non_dict_data_coerces_to_empty(self, tmp_path: Path) -> None:
        """load() coerces non-dict JSON to empty dict before setdefault."""
        f = tmp_path / "health.json"
        f.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
        h = HealthHistory(_make_settings({"health_history_file": str(f)}))
        result = h.load()
        assert result == {"configs": {}, "sources": {}}

    def test_load_section_of_wrong_type_is_replaced(
        self,
        tmp_path: Path,
        caplog,
    ) -> None:
        """A list under "configs" is dropped so update() cannot crash on it."""
        caplog.set_level("WARNING")
        f = tmp_path / "health.json"
        f.write_text(json.dumps({"configs": [], "sources": []}), encoding="utf-8")
        h = HealthHistory(_make_settings({"health_history_file": str(f)}))
        assert h.load() == {"configs": {}, "sources": {}}
        assert "expected object" in caplog.text
        # The whole run used to die here with AttributeError.
        h.update([_make_config(is_alive=True)])
        assert not h.is_banned(_make_config(source_name="src"))

    def test_load_drops_malformed_records(self, tmp_path: Path, caplog) -> None:
        """Non-dict records inside a section are dropped with a warning."""
        caplog.set_level("WARNING")
        f = tmp_path / "health.json"
        f.write_text(
            json.dumps(
                {
                    "configs": {"key": "junk", "good": {"passes": 1}},
                    "sources": {"src": ["junk"]},
                },
            ),
            encoding="utf-8",
        )
        h = HealthHistory(_make_settings({"health_history_file": str(f)}))
        data = h.load()
        assert data["configs"] == {"good": {"passes": 1}}
        assert data["sources"] == {}
        assert "malformed record" in caplog.text
        cfg = _make_config(source_name="src", is_alive=False)
        assert h.is_banned(cfg) is False
        h.update([cfg])

    def test_load_zeroes_non_numeric_record_fields(
        self,
        tmp_path: Path,
        caplog,
    ) -> None:
        """A hand-edited numeric field must not abort every following run.

        Editing ``banned_until`` to a date (or any non-number) used to make
        ``is_banned()``/``score()``/``update_sources()`` raise inside the
        pipeline, so every hourly run died until the file was deleted.
        """
        caplog.set_level("WARNING")
        cfg = _make_config(source_name="src-a")
        f = tmp_path / "health.json"
        f.write_text(
            json.dumps(
                {
                    "configs": {
                        HealthHistory.config_key(cfg): {
                            "banned_until": "2026-01-01",
                            "passes": {"a": 1},
                            "recent": "yes",
                        },
                    },
                    "sources": {
                        "src-a": {
                            "banned_until": "later",
                            "runs": "x",
                            "last_alive_rate": "high",
                        },
                    },
                },
            ),
            encoding="utf-8",
        )
        h = HealthHistory(_make_settings({"health_history_file": str(f)}))

        assert h.is_banned(cfg) is False
        assert h.score(cfg) == 0.0
        h.update([cfg])
        h.update_sources([cfg], {})
        assert "non-numeric" in caplog.text

    def test_load_keeps_numeric_strings(self, tmp_path: Path) -> None:
        """Values ``int()`` accepts stay meaningful instead of being zeroed."""
        cfg = _make_config(source_name="src-a")
        f = tmp_path / "health.json"
        f.write_text(
            json.dumps(
                {
                    "configs": {
                        HealthHistory.config_key(cfg): {"banned_until": "9999999999"}
                    }
                },
            ),
            encoding="utf-8",
        )
        h = HealthHistory(_make_settings({"health_history_file": str(f)}))
        assert h.is_banned(cfg) is True

    def test_load_keeps_null_numeric_fields(self, tmp_path: Path) -> None:
        """``null`` stays ``null``: every reader already treats it as zero."""
        cfg = _make_config(source_name="src-a")
        f = tmp_path / "health.json"
        f.write_text(
            json.dumps(
                {
                    "configs": {
                        HealthHistory.config_key(cfg): {"banned_until": None},
                    },
                    "sources": {"src-a": {"last_alive_rate": None}},
                },
            ),
            encoding="utf-8",
        )
        h = HealthHistory(_make_settings({"health_history_file": str(f)}))
        data = h.load()
        assert data["configs"][HealthHistory.config_key(cfg)] == {"banned_until": None}
        assert data["sources"]["src-a"] == {"last_alive_rate": None}
        assert h.is_banned(cfg) is False
        assert h.score(cfg) == 0.0

    def test_load_sanitizes_recent_verdicts(self, tmp_path: Path) -> None:
        """Only strict booleans survive in ``recent``.

        A hand-edited ``"false"`` string is truthy and would count as a pass
        in ``consecutive_successes()`` — the stability gate would publish a
        config that never actually passed.
        """
        cfg = _make_config(source_name="src-a")
        f = tmp_path / "health.json"
        f.write_text(
            json.dumps(
                {
                    "configs": {
                        HealthHistory.config_key(cfg): {
                            "recent": [True, "false", 1, False],
                        },
                    },
                },
            ),
            encoding="utf-8",
        )
        h = HealthHistory(_make_settings({"health_history_file": str(f)}))
        record = h.load()["configs"][HealthHistory.config_key(cfg)]
        assert record["recent"] == [True, False]
        # The string would have faked a two-pass streak; strict booleans do not.
        assert h.consecutive_successes(cfg) == 0


# ---------------------------------------------------------------------------
# save()
# ---------------------------------------------------------------------------


class TestSave:
    """Cover lines 59, 69-71, 72."""

    def test_save_no_path_returns_none(self) -> None:
        """save() returns None when health_history_file is falsy."""
        h = HealthHistory(_make_settings({"health_history_file": None}))
        assert h.save() is None

    def test_save_no_cache_returns_none(self) -> None:
        """save() returns None when _cache is None (load not called)."""
        h = HealthHistory(_make_settings({"health_history_file": "output/h.json"}))
        # _cache is None because load() was never called
        assert h.save() is None

    def test_save_success(self, tmp_path: Path) -> None:
        """save() writes file and returns the path string."""
        f = tmp_path / "health-history.json"
        h = HealthHistory(_make_settings({"health_history_file": str(f)}))
        h.load()  # populate _cache
        result = h.save()
        assert result is not None
        assert Path(result).exists()

    def test_save_prunes_records_unseen_past_retention(self, tmp_path: Path) -> None:
        """Stale records are dropped so the published file stops growing."""
        now = int(time.time())
        f = tmp_path / "health-history.json"
        f.write_text(
            json.dumps(
                {
                    "configs": {
                        "fresh": {"last_seen": now - 3600, "banned_until": 0},
                        "stale": {"last_seen": now - 40 * 86400, "banned_until": 0},
                        # Still banned: the ban is why the config is skipped,
                        # so dropping it would silently unban it.
                        "stale_but_banned": {
                            "last_seen": now - 40 * 86400,
                            "banned_until": now + 3600,
                        },
                    },
                    "sources": {},
                },
            ),
            encoding="utf-8",
        )
        h = HealthHistory(
            _make_settings(
                {"health_history_file": str(f), "health_history_retention_days": 30},
            ),
        )
        h.load()

        assert h.save() is not None

        kept = json.loads(f.read_text(encoding="utf-8"))["configs"]
        assert set(kept) == {"fresh", "stale_but_banned"}

    def test_prune_drops_stale_source_records(self, tmp_path: Path) -> None:
        """Stale source records age out; recent and still-banned sources stay."""
        now = int(time.time())
        f = tmp_path / "health-history.json"
        h = HealthHistory(
            _make_settings(
                {"health_history_file": str(f), "health_history_retention_days": 30},
            ),
        )
        h.load()
        h._cache["configs"] = {
            "a": {"last_seen": now - 3600, "banned_until": 0},
        }
        h._cache["sources"] = {
            "fresh": {"updated_at": now - 3600, "banned_until": 0},
            "stale": {"updated_at": now - 40 * 86400, "banned_until": 0},
            # Still banned: the ban is why the source is skipped, so dropping it
            # would silently unban it.
            "stale_but_banned": {
                "updated_at": now - 40 * 86400,
                "banned_until": now + 3600,
            },
        }

        assert h.prune(now=now) == 1  # only the stale, unbanned source
        assert set(h._cache["sources"]) == {"fresh", "stale_but_banned"}

    def test_prune_keeps_everything_within_retention(self, tmp_path: Path) -> None:
        """A short-lived history is left untouched."""
        now = int(time.time())
        f = tmp_path / "health-history.json"
        f.write_text(
            json.dumps(
                {"configs": {"a": {"last_seen": now - 86400}}, "sources": {}},
            ),
            encoding="utf-8",
        )
        h = HealthHistory(_make_settings({"health_history_file": str(f)}))
        h.load()

        assert h.prune(now=now) == 0

    def test_save_exception_logs_warning(self, monkeypatch, caplog) -> None:
        """save() catches OSError, logs warning, returns None."""
        h = HealthHistory(_make_settings({"health_history_file": "output/h.json"}))
        h.load()  # populate _cache

        def _failing_write(_path: object, _content: str) -> None:
            raise OSError("mock write error")

        # Writing is delegated to write_text_atomic; a failing writer must
        # surface as a logged warning and a None return, never as a crash.
        monkeypatch.setattr(
            "src.scheduler.health_history.write_text_atomic",
            _failing_write,
        )

        result = h.save()
        assert result is None
        assert "Could not write health history" in caplog.text

    def test_save_writes_compact_json(self, tmp_path: Path) -> None:
        """Tens of thousands of records made indent=2 double the file per save."""
        f = tmp_path / "health-history.json"
        h = HealthHistory(_make_settings({"health_history_file": str(f)}))
        h.load()
        h._cache["configs"]["kept"] = {
            "last_seen": int(time.time()),
            "banned_until": 0,
            "passes": 3,
        }

        assert h.save() is not None

        content = f.read_text(encoding="utf-8")
        assert "\n" not in content  # compact: one line, no indentation
        assert json.loads(content)["configs"]["kept"]["passes"] == 3


# ---------------------------------------------------------------------------
# _prune_over_cap() — the hard record cap
# ---------------------------------------------------------------------------


class TestRecordCap:
    """health_history_max_records bounds the file; banned records are exempt.

    Age-based retention cannot bound a source that keeps rotating configs, so
    the cap evicts the least-recently-seen records. A still-banned record is
    never evicted: the ban is the reason the config is skipped, and dropping
    it would silently unban it.
    """

    def _history(self, tmp_path: Path, cap: int) -> HealthHistory:
        return HealthHistory(
            _make_settings(
                {
                    "health_history_file": str(tmp_path / "cap.json"),
                    "health_history_max_records": cap,
                }
            ),
        )

    def test_over_cap_evicts_oldest_non_banned(self, tmp_path: Path) -> None:
        now = int(time.time())
        h = self._history(tmp_path, cap=3)
        h.load()
        h._cache["configs"] = {
            "oldest": {"last_seen": now - 5000, "banned_until": 0},
            "older": {"last_seen": now - 4000, "banned_until": 0},
            "mid": {"last_seen": now - 3000, "banned_until": 0},
            # Oldest of all, but exempt: still banned.
            "banned": {"last_seen": now - 9000, "banned_until": now + 3600},
            "fresh": {"last_seen": now, "banned_until": 0},
        }

        # The return value counts only the age-based prunes; the cap eviction
        # is observable through the cache.
        assert h.prune(now=now) == 0
        assert set(h._cache["configs"]) == {"mid", "banned", "fresh"}

    def test_cap_zero_is_unlimited(self, tmp_path: Path) -> None:
        now = int(time.time())
        h = self._history(tmp_path, cap=0)
        h.load()
        h._cache["configs"] = {
            f"c{i}": {"last_seen": now - i, "banned_until": 0} for i in range(5)
        }

        assert h.prune(now=now) == 0
        assert len(h._cache["configs"]) == 5

    def test_cap_keeps_everything_when_all_banned(self, tmp_path: Path) -> None:
        now = int(time.time())
        h = self._history(tmp_path, cap=2)
        h.load()
        h._cache["configs"] = {
            f"b{i}": {"last_seen": now - i, "banned_until": now + 3600}
            for i in range(4)
        }

        assert h.prune(now=now) == 0
        assert len(h._cache["configs"]) == 4

    def test_prune_without_loaded_cache_is_noop(self) -> None:
        h = HealthHistory(_make_settings())
        assert h.prune() == 0

    def test_cap_prune_tolerates_a_non_dict_configs_section(self) -> None:
        """A hand-edited ``configs`` value must not break the cap pass."""
        h = HealthHistory(_make_settings({"health_history_max_records": 2}))
        h._cache = {"configs": [], "sources": {}}

        assert h._prune_over_cap(now=int(time.time())) == 0


# ---------------------------------------------------------------------------
# save() round-trips — the cap must hold in the FILE, not just in the cache
# ---------------------------------------------------------------------------


def _write_history(path: Path, configs: dict, sources: dict | None = None) -> None:
    path.write_text(
        json.dumps(
            {
                "updated_at": int(time.time()),
                "configs": configs,
                "sources": sources or {},
            },
        ),
        encoding="utf-8",
    )


def _read_configs(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))["configs"]


class TestRecordCapSurvivesDiskRoundTrips:
    """``save()`` merges the disk copy back in, so the cap has to be enforced
    there too.

    Cap evictions used to be recorded in the same set as the age prunes, whose
    merged copy is exempted when it looks fresh. Every evicted record therefore
    came straight back: a cap=5 history of 10 fresh records stayed at 10
    through every save, and the cap only ever trimmed the in-memory cache.
    """

    def _settings(self, path: Path, cap: int, **extra) -> Settings:
        return _make_settings(
            {
                "health_history_file": str(path),
                "health_history_max_records": cap,
                **extra,
            },
        )

    def test_save_enforces_cap_across_repeated_round_trips(
        self, tmp_path: Path
    ) -> None:
        now = int(time.time())
        f = tmp_path / "cap.json"
        _write_history(
            f,
            {f"c{i}": {"last_seen": now + i, "banned_until": 0} for i in range(10)},
        )

        for round_no in range(3):
            h = HealthHistory(self._settings(f, 5))
            loaded = h.load()["configs"]
            # The file is already capped after the first save: the point is
            # that it never grows back, whatever the next run loads.
            assert len(loaded) == (10 if round_no == 0 else 5)
            assert h.save() is not None
            assert len(_read_configs(f)) == 5

    def test_cap_evicted_record_is_not_resurrected_from_disk(
        self, tmp_path: Path
    ) -> None:
        now = int(time.time())
        f = tmp_path / "cap.json"
        # c0 is the least recently seen and the first eviction candidate.
        _write_history(
            f,
            {
                f"c{i}": {"last_seen": now - (10 - i) * 60, "banned_until": 0}
                for i in range(6)
            },
        )
        h = HealthHistory(self._settings(f, 5))
        h.load()
        h.save()

        assert "c0" not in _read_configs(f)
        assert set(_read_configs(f)) == {f"c{i}" for i in range(1, 6)}
        # The in-memory cache adopts what the file actually holds.
        assert set(h._cache["configs"]) == {f"c{i}" for i in range(1, 6)}

    def test_repeated_saves_keep_cap_and_never_evict_a_banned_record(
        self, tmp_path: Path
    ) -> None:
        now = int(time.time())
        banned_until = now + 6 * 3600
        f = tmp_path / "cap.json"
        _write_history(
            f,
            {
                # Oldest of all, but exempt: the ban is why it is skipped.
                "banned": {
                    "last_seen": now - 10 * 86400,
                    "banned_until": banned_until,
                },
                **{
                    f"c{i}": {"last_seen": now - i * 60, "banned_until": 0}
                    for i in range(4)
                },
            },
        )

        for _ in range(3):
            h = HealthHistory(self._settings(f, 3))
            h.load()
            h.save()
            kept = _read_configs(f)
            assert set(kept) == {"banned", "c0", "c1"}
            # The ban deadline survives the save untouched.
            assert kept["banned"]["banned_until"] == banned_until

    def test_cap_is_reapplied_to_records_merged_in_from_disk(
        self, tmp_path: Path
    ) -> None:
        """A concurrent run's records cannot push the file back over the cap.

        The bound is a property of the file, so it is re-applied to the merged
        result: records this instance never saw are merged in after the
        in-memory prune already ran.
        """
        now = int(time.time())
        f = tmp_path / "cap.json"
        mine = {f"mine{i}": {"last_seen": now, "banned_until": 0} for i in range(3)}
        _write_history(
            f,
            {
                **mine,
                "concurrent_a": {"last_seen": now - 120, "banned_until": 0},
                "concurrent_b": {"last_seen": now - 60, "banned_until": 0},
            },
        )
        h = HealthHistory(self._settings(f, 3))
        h.load()
        h.save()

        assert set(_read_configs(f)) == {"mine0", "mine1", "mine2"}

    def test_age_pruned_record_survives_a_fresher_concurrent_disk_copy(
        self, tmp_path: Path
    ) -> None:
        """The stale-snapshot protection for age pruning must survive the split.

        Our cache judged the record stale; a concurrent writer refreshed it, so
        the disk copy is fresher than the retention cutoff and wins.
        """
        now = int(time.time())
        f = tmp_path / "cap.json"
        _write_history(
            f,
            {"refreshed": {"last_seen": now - 60, "banned_until": 0, "passes": 7}},
        )
        h = HealthHistory(self._settings(f, 100))
        h.load()
        h._cache["configs"]["refreshed"]["last_seen"] = now - 40 * 86400

        assert h.save() is not None
        kept = _read_configs(f)
        assert kept["refreshed"]["passes"] == 7

    def test_age_pruned_record_stays_gone_when_disk_copy_is_also_stale(
        self, tmp_path: Path
    ) -> None:
        now = int(time.time())
        f = tmp_path / "cap.json"
        _write_history(
            f,
            {"dead": {"last_seen": now - 60 * 86400, "banned_until": 0}},
        )
        h = HealthHistory(self._settings(f, 100))
        h.load()
        h._cache["configs"]["dead"]["last_seen"] = now - 90 * 86400

        assert h.save() is not None
        assert "dead" not in _read_configs(f)


class TestSourcePruningIsIndependentOfConfigs:
    """The ``sources`` section is compacted even when ``configs`` is empty.

    ``prune()`` returned early on an empty config map, so a history holding
    only source records (or one whose configs were all aged out) never pruned
    its sources at all.
    """

    def test_prune_drops_stale_sources_with_no_config_records(self) -> None:
        now = int(time.time())
        h = HealthHistory(_make_settings())
        h.load()
        h._cache["configs"] = {}
        h._cache["sources"] = {
            "stale": {"updated_at": now - 40 * 86400, "banned_until": 0},
            "fresh": {"updated_at": now - 3600, "banned_until": 0},
            "banned": {"updated_at": now - 40 * 86400, "banned_until": now + 3600},
        }

        assert h.prune(now=now) == 1
        assert set(h._cache["sources"]) == {"fresh", "banned"}

    def test_save_drops_stale_sources_from_a_config_less_history(
        self, tmp_path: Path
    ) -> None:
        now = int(time.time())
        f = tmp_path / "sources.json"
        _write_history(
            f,
            {},
            {
                "stale": {"updated_at": now - 40 * 86400, "banned_until": 0},
                "banned": {
                    "updated_at": now - 40 * 86400,
                    "banned_until": now + 3600,
                },
            },
        )
        h = HealthHistory(
            _make_settings({"health_history_file": str(f)}),
        )
        h.load()
        h.save()

        sources = json.loads(f.read_text(encoding="utf-8"))["sources"]
        assert set(sources) == {"banned"}


# ---------------------------------------------------------------------------
# is_banned()
# ---------------------------------------------------------------------------


class TestIsBanned:
    """Cover lines 94, 104-105."""

    def test_is_banned_disabled(self) -> None:
        """is_banned returns False when health_history_enabled=False."""
        h = HealthHistory(_make_settings({"health_history_enabled": False}))
        cfg = _make_config()
        assert h.is_banned(cfg) is False

    def test_is_banned_source_ban(self) -> None:
        """is_banned returns True when source record has banned_until > now."""
        h = HealthHistory(_make_settings())
        cfg = _make_config(source_name="bad_source")
        h.load()["sources"]["bad_source"] = {"banned_until": 9_999_999_999}
        assert h.is_banned(cfg) is True
        assert cfg.quality_block_reason == "source_ban"

    def test_is_config_banned_ignores_source_bans(self) -> None:
        """The probe pre-filter must skip config bans only.

        A source ban is a stale source-level verdict; a passing probe outranks
        it (the post-Xray filter keeps fresh-alive configs from banned
        sources), so pre-filtering on it would erase that escape hatch.
        """
        h = HealthHistory(_make_settings())
        cfg = _make_config(source_name="bad_source")
        h.load()["sources"]["bad_source"] = {"banned_until": 9_999_999_999}
        assert h.is_config_banned(cfg) is False
        assert h.is_banned(cfg) is True

    def test_is_config_banned_sees_config_ban(self) -> None:
        """A time-boxed config ban is visible to the pre-filter."""
        h = HealthHistory(_make_settings())
        cfg = _make_config()
        h.load()["configs"][h.config_key(cfg)] = {"banned_until": 9_999_999_999}
        assert h.is_config_banned(cfg) is True
        assert cfg.quality_block_reason == "health_ban"

    def test_is_config_banned_disabled(self) -> None:
        """is_config_banned returns False when health history is disabled."""
        h = HealthHistory(_make_settings({"health_history_enabled": False}))
        assert h.is_config_banned(_make_config()) is False


# ---------------------------------------------------------------------------
# update()
# ---------------------------------------------------------------------------


class TestUpdate:
    """Cover lines 110, 153-155."""

    def test_update_disabled(self) -> None:
        """update returns early when health_history_enabled=False."""
        h = HealthHistory(_make_settings({"health_history_enabled": False}))
        h.update([_make_config(is_alive=True)])
        # No exception means success
        assert h._cache is None  # cache never populated

    def test_update_alive_config(self) -> None:
        """update increments passes, resets consecutive_failures and ban."""
        h = HealthHistory(
            _make_settings(
                {"ban_after_consecutive_failures": 2, "health_recent_window": 3}
            ),
        )
        cfg = _make_config(is_alive=True)
        h.update([cfg])
        record = cfg.health_record
        assert record is not None
        assert record["passes"] == 1
        assert record["consecutive_failures"] == 0
        assert record["banned_until"] == 0
        assert record["recent"] == [True]
        assert record["last_alive"] > 0

    def test_update_no_verdict_is_not_a_failure(self) -> None:
        """is_alive=None (budget skip, guard drop, infra failure) records nothing.

        A healthy config must not drift towards a ban just because it was
        never probed; bool(None) is False, which used to record a failure.
        """
        h = HealthHistory(
            _make_settings({"ban_after_consecutive_failures": 2}),
        )
        # An existing failure streak must survive a no-verdict run untouched.
        dead = _make_config(is_alive=False)
        h.update([dead])
        streak = dead.health_record["consecutive_failures"]
        assert streak == 1
        skipped = _make_config(is_alive=None, address="never-probed.example")
        h.update([skipped])
        assert skipped.health_record is None
        assert h.config_key(skipped) not in h.load()["configs"]
        h.update([dead])
        record = h.load()["configs"][h.config_key(dead)]
        # Two real verdicts (False, False) → ban; the None in between changed
        # nothing (recent window holds only actual verdicts).
        assert record["consecutive_failures"] == 2
        assert record["recent"] == [False, False]
        assert record["banned_until"] > 0

    def test_save_merges_concurrent_disk_records(self, tmp_path) -> None:
        """A full run and an hourly fast-track overlap; the last plain write
        used to discard the other run's records. save() now re-reads the disk
        file under the history lock and merges per-record winners."""
        import json as _json

        f = tmp_path / "hh.json"
        s = _make_settings({"health_history_file": str(f)})

        h1 = HealthHistory(s)
        cfg_a = _make_config("a.example", is_alive=False)
        h1.update([cfg_a])
        h1.save()

        # A second instance (the fast-track run) records a different config.
        h2 = HealthHistory(s)
        cfg_b = _make_config("b.example", is_alive=False)
        h2.update([cfg_b])
        h2.save()

        # h1's stale cache must not erase h2's record on h1's next save.
        cfg_a2 = _make_config("a2.example", is_alive=False)
        h1.update([cfg_a2])
        h1.save()

        data = _json.loads(f.read_text(encoding="utf-8"))
        keys = set(data["configs"])
        assert h1.config_key(cfg_a) in keys
        assert h1.config_key(cfg_b) in keys
        assert h1.config_key(cfg_a2) in keys

    def test_save_merge_tie_favors_later_observer(self, tmp_path) -> None:
        """Same-second recency tie: a disk file written AFTER this cache was
        loaded is the later observation, so its record wins over the stale
        in-memory copy (h1 must not erase h2's fresh verdict/ban)."""
        import json as _json

        f = tmp_path / "hh.json"
        s = _make_settings({"health_history_file": str(f)})

        h1 = HealthHistory(s)
        cfg = _make_config("tie.example", is_alive=True)
        h1.update([cfg])
        h1.save()

        # A concurrent run records the same config as DEAD and saves.
        h2 = HealthHistory(s)
        h2.load()
        cfg_dead = _make_config("tie.example", is_alive=False)
        h2.update([cfg_dead])
        h2.save()

        # Force the SAME-recency-second tie deterministically (wall-clock
        # seconds collide in a fast test): h1's snapshot predates h2's write,
        # and both copies carry the same last_seen.
        disk = _json.loads(f.read_text(encoding="utf-8"))
        key = h1.config_key(cfg)
        h1._cache_loaded_at = int(disk["updated_at"]) - 1
        h1._cache["configs"][key]["last_seen"] = disk["configs"][key]["last_seen"]

        # h1's stale cache saves: the tie must go to the disk (later observer).
        h1.save()

        record = _json.loads(f.read_text(encoding="utf-8"))["configs"][key]
        assert record["recent"][-1] is False
        assert record["consecutive_failures"] == 1

    def test_save_merge_tie_favors_own_newer_record(self, tmp_path) -> None:
        """A file this cache already reflects loses ties to the in-memory
        record — repeated saves in one run must not lose the newest verdict."""
        import json as _json

        f = tmp_path / "hh.json"
        s = _make_settings({"health_history_file": str(f)})
        h = HealthHistory(s)

        cfg = _make_config("own.example", is_alive=False)
        h.update([cfg])
        h.save()
        cfg_pass = _make_config("own.example", is_alive=True)
        h.update([cfg_pass])
        h.save()

        record = _json.loads(f.read_text(encoding="utf-8"))["configs"][
            h.config_key(cfg)
        ]
        assert record["recent"] == [False, True]
        assert record["consecutive_failures"] == 0


# ---------------------------------------------------------------------------
# update_sources()
# ---------------------------------------------------------------------------


class TestUpdateSources:
    """Cover lines 186, 226-228, 230-231."""

    def test_update_sources_ignores_published_fast_track_sources(self) -> None:
        """Synthetic fast-track sources never register source statistics.

        rerun_published revalidates the published file under the synthetic
        names "published-blacklist"/"published-whitelist". Accumulating stats
        for them source-banned the pseudo-source, and every fast-track run
        then wiped the whole freshly validated list.
        """
        h = HealthHistory(
            _make_settings(
                {
                    "source_min_checked": 1,
                    "source_bad_alive_rate": 0.02,
                    "source_bad_runs_to_ban": 1,
                }
            ),
        )
        cfg = _make_config(
            "h.example",
            443,
            is_alive=False,
            source_name="published-whitelist",
        )
        reserve = _make_config(
            "reserve.example",
            443,
            is_alive=False,
            source_name="published-history-blacklist",
        )
        list_stats: dict = {}
        h.update_sources([cfg, reserve], list_stats)
        # No record created, nothing annotated: a full no-op for source stats.
        assert h.load()["sources"] == {}
        assert list_stats["sources"] == {}

    def test_update_sources_disabled_returns_early(self) -> None:
        """update_sources returns early when source_health_enabled=False."""
        h = HealthHistory(
            _make_settings(
                {"source_health_enabled": False, "health_history_enabled": True}
            ),
        )
        cfg = _make_config(is_alive=True, source_name="test_src")
        list_stats: dict = {}
        h.update_sources([cfg], list_stats)
        # sources key IS set before the early return
        assert "sources" in list_stats

    def test_update_sources_bans_bad_source(self) -> None:
        """update_sources bans a source with consistently bad alive rate."""
        h = HealthHistory(
            _make_settings(
                {
                    "source_min_checked": 1,
                    "source_bad_alive_rate": 0.5,
                    "source_bad_runs_to_ban": 2,
                }
            ),
        )
        cfg = _make_config(is_alive=False, source_name="bad_src")

        # First run: bad_runs becomes 1
        h.update_sources([cfg], {})
        history = h.load()
        assert history["sources"]["bad_src"]["bad_runs"] == 1
        assert history["sources"]["bad_src"]["banned_until"] == 0

        # Second run: bad_runs becomes 2, source gets banned
        h.update_sources([cfg], {})
        history = h.load()
        assert history["sources"]["bad_src"]["bad_runs"] == 2
        assert history["sources"]["bad_src"]["banned_until"] > 0

    def test_update_sources_permanent_disable_after_threshold(self) -> None:
        """A source failing past source_bad_runs_to_disable is archived.

        The ban must be effectively permanent (far-future banned_until) so a
        trash source stops re-entering the pool every 12h cooldown.
        """
        h = HealthHistory(
            _make_settings(
                {
                    "source_min_checked": 1,
                    "source_bad_alive_rate": 0.5,
                    "source_bad_runs_to_ban": 2,
                    "source_bad_runs_to_disable": 3,
                }
            ),
        )
        cfg = _make_config(is_alive=False, source_name="trash_src")
        for _ in range(3):
            h.update_sources([cfg], {})
        record = h.load()["sources"]["trash_src"]
        assert record["bad_runs"] == 3
        # Far-future: more than 5 years out, versus the ~12h of a normal ban.
        assert record["banned_until"] > time.time() + 5 * 365 * 24 * 3600

    def test_update_sources_disable_threshold_zero_keeps_time_boxed_ban(
        self,
    ) -> None:
        """source_bad_runs_to_disable=0 (default) keeps the plain 12h ban."""
        h = HealthHistory(
            _make_settings(
                {
                    "source_min_checked": 1,
                    "source_bad_alive_rate": 0.5,
                    "source_bad_runs_to_ban": 2,
                    "source_bad_runs_to_disable": 0,
                }
            ),
        )
        cfg = _make_config(is_alive=False, source_name="bad_src")
        for _ in range(6):
            h.update_sources([cfg], {})
        record = h.load()["sources"]["bad_src"]
        assert record["bad_runs"] == 6
        # Time-boxed: within the 12h cooldown window, not a decade out.
        assert record["banned_until"] <= time.time() + 24 * 3600

    def test_update_sources_good_run_resets_disable_counter(self) -> None:
        """A good cumulative sample clears bad_runs below the disable floor."""
        h = HealthHistory(
            _make_settings(
                {
                    "source_min_checked": 1,
                    "source_bad_alive_rate": 0.5,
                    "source_bad_runs_to_ban": 2,
                    "source_bad_runs_to_disable": 2,
                }
            ),
        )
        dead = _make_config(is_alive=False, source_name="mixed_src")
        alive = _make_config(is_alive=True, source_name="mixed_src")
        h.update_sources([dead], {})
        h.update_sources([dead], {})
        h.update_sources([alive], {})
        record = h.load()["sources"]["mixed_src"]
        assert record["bad_runs"] == 0
        assert record["banned_until"] == 0

    def test_update_sources_good_source_resets_bad_runs(self) -> None:
        """update_sources resets bad_runs for a good source (covers else branch)."""
        h = HealthHistory(
            _make_settings(
                {
                    "source_min_checked": 1,
                    "source_bad_alive_rate": 0.5,
                    "source_bad_runs_to_ban": 2,
                }
            ),
        )
        cfg = _make_config(is_alive=True, source_name="good_src")

        # First run: good rate (1/1 = 1.0 > 0.5) → else branch
        h.update_sources([cfg], {})
        history = h.load()
        assert history["sources"]["good_src"]["bad_runs"] == 0
        assert history["sources"]["good_src"]["banned_until"] == 0

    def test_update_sources_small_sample_keeps_ban(self) -> None:
        """A run with too few checks neither lifts the ban nor clears bad_runs."""
        h = HealthHistory(
            _make_settings(
                {
                    "source_min_checked": 50,
                    "source_bad_alive_rate": 0.02,
                    "source_bad_runs_to_ban": 2,
                }
            ),
        )
        banned_until = 9_999_999_999
        h.load()["sources"]["banned_src"] = {
            "runs": 5,
            "bad_runs": 2,
            "banned_until": banned_until,
        }
        cfg = _make_config(is_alive=True, source_name="banned_src")

        h.update_sources([cfg], {})

        record = h.load()["sources"]["banned_src"]
        assert record["bad_runs"] == 2
        assert record["banned_until"] == banned_until
        assert record["runs"] == 6
        assert h.is_banned(_make_config(source_name="banned_src")) is True

    def test_update_sources_confirmed_good_run_lifts_ban(self) -> None:
        """A run with a sufficient sample and good rate clears the ban."""
        h = HealthHistory(
            _make_settings(
                {
                    "source_min_checked": 3,
                    "source_bad_alive_rate": 0.02,
                    "source_bad_runs_to_ban": 2,
                }
            ),
        )
        h.load()["sources"]["banned_src"] = {
            "runs": 5,
            "bad_runs": 2,
            "banned_until": 9_999_999_999,
        }
        configs = [
            _make_config(
                f"h{i}.example", 4000 + i, is_alive=True, source_name="banned_src"
            )
            for i in range(3)
        ]

        h.update_sources(configs, {})

        record = h.load()["sources"]["banned_src"]
        assert record["bad_runs"] == 0
        assert record["banned_until"] == 0

    def test_small_source_accumulates_sample_across_runs(self) -> None:
        """A 48-config source is judged once its cumulative sample hits the floor.

        Per-run counting meant a source publishing fewer than
        ``source_min_checked`` configs was never judged — nor re-banned after
        an old ban expired — so a fully dead small source lived forever.
        """
        h = HealthHistory(
            _make_settings(
                {
                    "source_min_checked": 50,
                    "source_bad_alive_rate": 0.02,
                    "source_bad_runs_to_ban": 1,
                },
            ),
        )
        configs = [
            _make_config(f"h{i}.example", 5000 + i, is_alive=False, source_name="small")
            for i in range(48)
        ]
        list_stats: dict = {}
        h.update_sources(configs, list_stats)
        record = h.load()["sources"]["small"]
        # Run 1: below the floor, only accumulated.
        assert record["bad_runs"] == 0
        assert record["sample_checked"] == 48

        h.update_sources(configs, list_stats)
        record = h.load()["sources"]["small"]
        # Run 2: cumulative 96 >= 50 → judged (0/96 alive) → banned.
        assert record["sample_checked"] == 0
        assert record["bad_runs"] == 1
        assert record["banned_until"] > 0


# ---------------------------------------------------------------------------
# config_key() — remark independence
# ---------------------------------------------------------------------------


class TestConfigKey:
    def test_key_ignores_rotating_remark(self) -> None:
        """Free lists rotate remarks ("US-01" → "5777"); keys must not rotate.

        sha256(raw_link) included the remark, so every run minted fresh keys:
        dead servers were never banned and stability streaks never built.
        """
        a = Config(
            protocol="vless",
            address="host.example.com",
            port=443,
            uuid_or_password="u",
            network="ws",
            security="tls",
            path="/p",
            remark="US-01",
            raw_link="vless://u@host.example.com:443?path=/p#US-01",
        )
        b = Config(
            protocol="vless",
            address="HOST.EXAMPLE.COM",
            port=443,
            uuid_or_password="u",
            network="ws",
            security="tls",
            path="/p",
            remark="5777",
            raw_link="vless://u@HOST.EXAMPLE.COM:443?path=%2Fp#5777",
        )
        assert HealthHistory.config_key(a) == HealthHistory.config_key(b)

    def test_key_uses_dedup_identity_including_tls_pin_and_hopping(self) -> None:
        def _cfg(**overrides: Any) -> Config:
            """A Hysteria2 config with a TLS pin and a hopping range.

            Built from explicit keyword arguments rather than by copying
            ``base.__dict__``: a snapshot of another instance's state depends on
            WHEN it was taken, so the variants silently inherited whatever the
            base had accumulated by that point — and would have picked up a
            cached ``dedup_key`` as a constructor argument the moment dedup_key
            stopped being recomputed per access.
            """
            kwargs: dict[str, Any] = {
                "protocol": "hysteria2",
                "address": "node.example",
                "port": 443,
                "uuid_or_password": "secret",
                "security": "tls",
                "certificate_pin": "sha256//one",
                "hopping_port_range": "443-500",
            }
            kwargs.update(overrides)
            return Config(**kwargs)

        base = _cfg()
        same = _cfg(address="NODE.EXAMPLE", remark="rotated")
        other_pin = _cfg(certificate_pin="sha256//two")
        other_hopping = _cfg(hopping_port_range="443-8443")

        assert base.dedup_key == same.dedup_key
        assert HealthHistory.config_key(base) == HealthHistory.config_key(same)
        assert base.dedup_key != other_pin.dedup_key
        assert base.dedup_key != other_hopping.dedup_key
        assert HealthHistory.config_key(base) != HealthHistory.config_key(other_pin)
        assert HealthHistory.config_key(base) != HealthHistory.config_key(other_hopping)

    def test_key_distinguishes_transport_params(self) -> None:
        base_kwargs = {
            "protocol": "vless",
            "address": "h.example",
            "port": 443,
            "uuid_or_password": "u",
        }
        plain = HealthHistory.config_key(Config(**base_kwargs))
        with_path = HealthHistory.config_key(Config(**base_kwargs, path="/ws"))
        assert plain != with_path


# ---------------------------------------------------------------------------
# score()
# ---------------------------------------------------------------------------


class TestScore:
    """Cover lines 239, 258, 262."""

    def test_score_recent_alive_bonus(self) -> None:
        """score adds 20 when >=2 of last 3 recent entries are alive."""
        h = HealthHistory(_make_settings())
        cfg = _make_config(is_alive=True)
        history = h.load()
        history["configs"][h.config_key(cfg)] = {"recent": [True, True, False]}
        s = h.score(cfg)
        # base 60 (alive) + 20 (recent bonus) = 80
        assert s == pytest.approx(80.0)

    def test_score_source_rate_bonus(self) -> None:
        """score adds 5 when source last_alive_rate >= 0.2."""
        h = HealthHistory(_make_settings())
        cfg = _make_config(is_alive=True, source_name="good_src", country="DE")
        history = h.load()
        history["sources"]["good_src"] = {"last_alive_rate": 0.5}
        s = h.score(cfg)
        # base 60 + 5 (country) + 5 (source_rate) = 70
        assert s == pytest.approx(70.0)

    def test_score_proxy_checks_bonus(self) -> None:
        """score adds up to 5 based on proxy success ratio."""
        h = HealthHistory(_make_settings())
        cfg = _make_config(is_alive=True)
        cfg.xray_proxy_checks = 10
        cfg.xray_proxy_successes = 5
        s = h.score(cfg)
        # base 60 + (5/10 * 5 = 2.5) = 62.5
        assert s == pytest.approx(62.5)

    # ---- Remaining uncovered lines ----

    def test_is_banned_config_ban(self, tmp_path) -> None:
        """is_banned returns True when config health_ban is active."""
        f = tmp_path / "ban" / "health.json"
        f.parent.mkdir(parents=True, exist_ok=True)
        cfg = _make_config(address="banned.example.com")
        key = HealthHistory.config_key(cfg)
        now = int(__import__("time").time())
        f.write_text(
            json.dumps(
                {
                    "configs": {
                        key: {
                            "banned_until": now + 3600,
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        hh = HealthHistory(Settings({"quality": {"health_history_file": str(f)}}))
        assert hh.is_banned(cfg)
        assert cfg.quality_block_reason == "health_ban"

    def test_is_banned_no_ban(self, tmp_path) -> None:
        """is_banned returns False when health enabled but no bans exist."""
        f = tmp_path / "noban" / "health.json"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({"configs": {}, "sources": {}}), encoding="utf-8")
        hh = HealthHistory(Settings({"quality": {"health_history_file": str(f)}}))
        cfg = _make_config(address="clean.example.com")
        assert not hh.is_banned(cfg)

    def test_update_dead_config_banned(self, tmp_path) -> None:
        """update with dead config increments failures and bans when threshold met."""
        f = tmp_path / "dead" / "health.json"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({"configs": {}, "sources": {}}), encoding="utf-8")
        settings = Settings(
            {
                "quality": {
                    "health_history_file": str(f),
                    "ban_after_consecutive_failures": 1,
                    "cooldown_seconds": 60,
                },
            }
        )
        hh = HealthHistory(settings)
        cfg = _make_config(address="dead.example.com")
        cfg.is_alive = False
        hh.update([cfg])
        key = HealthHistory.config_key(cfg)
        record = hh.load()["configs"][key]
        assert record["consecutive_failures"] == 1
        assert record["banned_until"] > 0

    def test_score_latency_bonus(self) -> None:
        """score adds latency bonus when latency_ms is below max_latency."""
        h = HealthHistory(_make_settings())
        cfg = _make_config(is_alive=True)
        cfg.latency_ms = 100.0
        s = h.score(cfg)
        # base 60 + latency: 10*(1 - 100/10000) = 10*0.99 = 9.9
        assert s == pytest.approx(69.9, rel=1e-3)

    def test_score_ignores_non_numeric_latency(self) -> None:
        """Junk latency must not abort scoring; it earns no bonus."""
        h = HealthHistory(_make_settings())
        cfg = _make_config(is_alive=True)
        cfg.latency_ms = "fast"  # type: ignore[assignment]
        assert h.score(cfg) == pytest.approx(60.0)


# ---------------------------------------------------------------------------
# load() — a broken history file must never vanish silently
# ---------------------------------------------------------------------------


class TestLoadReportsUnreadableFile:
    """A truncated file is overwritten by the next save(), so it must be logged."""

    def test_corrupt_json_is_reported(self, tmp_path: Path, caplog) -> None:
        """Every accumulated ban used to disappear without a single message."""
        caplog.set_level("WARNING")
        f = tmp_path / "health.json"
        f.write_text('{"configs": {"aaa": {"passes": 5, "conse', encoding="utf-8")
        h = HealthHistory(_make_settings({"health_history_file": str(f)}))

        assert h.load() == {"configs": {}, "sources": {}}
        assert "Failed to load health history" in caplog.text

    def test_unsafe_path_is_reported(self, caplog) -> None:
        """A traversal path is refused loudly instead of loading nothing."""
        caplog.set_level("WARNING")
        h = HealthHistory(_make_settings({"health_history_file": "../../evil.json"}))

        assert h.load() == {"configs": {}, "sources": {}}
        assert "Unsafe health history path" in caplog.text

    def test_missing_file_stays_silent(self, tmp_path: Path, caplog) -> None:
        """A first run has no history file — that is not a problem."""
        caplog.set_level("WARNING")
        h = HealthHistory(
            _make_settings({"health_history_file": str(tmp_path / "none.json")}),
        )

        assert h.load() == {"configs": {}, "sources": {}}
        assert "health history" not in caplog.text


# --- consecutive_successes / last_pass_ts ------------------------------------


def test_consecutive_successes_trailing_streak(tmp_path) -> None:
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        "quality:\n  health_history_file: placeholder\n", encoding="utf-8"
    )
    from src.parsers.base import Config
    from src.scheduler.runner import PipelineRunner

    runner = PipelineRunner(
        settings_path=str(settings),
        sources_path=str(tmp_path / "missing.json"),
    )
    health = runner._liveness.health if hasattr(runner, "_liveness") else None
    if health is None:
        from src.scheduler.health_history import HealthHistory
        from src.scheduler.settings import Settings

        health = HealthHistory(Settings(str(settings)))

    cfg = Config("vless", "a.example", 443, "u", is_alive=True)
    assert health.consecutive_successes(cfg) == 0
    assert health.last_pass_ts(cfg) == 0

    health.update([cfg])
    assert health.consecutive_successes(cfg) == 1
    first_pass = health.last_pass_ts(cfg)
    assert first_pass > 0

    dead = Config("vless", "a.example", 443, "u", is_alive=False)
    health.update([dead])
    assert health.consecutive_successes(cfg) == 0

    health.update([cfg])
    health.update([cfg])
    assert health.consecutive_successes(cfg) == 2
    assert health.last_pass_ts(cfg) >= first_pass


def test_update_keeps_source_for_published_fast_track_names() -> None:
    """Fast-track rides under synthetic published-* names (not real sources).

    Overwriting the record source would detach the config from the healthy
    source that found it and forfeit the source-health bonus.
    """
    import tempfile

    from src.scheduler.health_history import HealthHistory

    with tempfile.TemporaryDirectory() as tmp:
        settings = _make_settings({"health_history_file": f"{tmp}/health-history.json"})
        history = HealthHistory(settings)
        cfg = _make_config(is_alive=True, source_name="github-oak")
        history.update([cfg])
        record = history._config_record(cfg)
        assert record["source"] == "github-oak"
        cfg.source_name = "published-blacklist"
        history.update([cfg])
        assert history._config_record(cfg)["source"] == "github-oak"


class TestHealthMergeAndIdentity:
    def test_structural_key_ignores_remark_only_changes(self) -> None:
        first = Config(
            "vless",
            "NODE.EXAMPLE",
            443,
            "secret",
            network="ws",
            security="tls",
            path="/p",
            remark="US-01",
        )
        second = Config(
            "vless",
            "node.example",
            443,
            "secret",
            network="ws",
            security="tls",
            path="/p",
            remark="rotated",
        )
        assert first.dedup_key == second.dedup_key
        assert HealthHistory.config_key(first) == HealthHistory.config_key(second)

    def test_merge_returns_payload_for_unreadable_or_non_dict_disk(
        self, tmp_path: Path
    ) -> None:
        h = HealthHistory(_make_settings({"health_history_file": str(tmp_path / "h")}))
        target = tmp_path / "history.json"
        payload = {"configs": {"a": {"last_seen": 1}}, "sources": {}}
        target.write_text("not-json", encoding="utf-8")
        assert h._merged_with_disk(target, payload) is payload
        target.write_text("[]", encoding="utf-8")
        assert h._merged_with_disk(target, payload) is payload

    def test_merge_chooses_valid_section_when_other_side_is_wrong_type(
        self, tmp_path: Path
    ) -> None:
        h = HealthHistory(_make_settings({"health_history_file": str(tmp_path / "h")}))
        target = tmp_path / "history.json"
        target.write_text(
            json.dumps(
                {
                    "updated_at": 0,
                    "configs": {"disk": {"last_seen": 1}},
                    "sources": [],
                }
            ),
            encoding="utf-8",
        )
        payload = {"configs": [], "sources": {"memory": {"updated_at": 1}}}
        merged = h._merged_with_disk(target, payload)
        assert merged["configs"] == {"disk": {"last_seen": 1}}
        assert merged["sources"] == {"memory": {"updated_at": 1}}

    def test_merge_replaces_malformed_record_with_memory_record(
        self, tmp_path: Path
    ) -> None:
        h = HealthHistory(_make_settings({"health_history_file": str(tmp_path / "h")}))
        target = tmp_path / "history.json"
        target.write_text(
            json.dumps(
                {
                    "updated_at": 0,
                    "configs": {"same": "bad"},
                    "sources": {},
                }
            ),
            encoding="utf-8",
        )
        memory_record = {"last_seen": 2}
        merged = h._merged_with_disk(
            target,
            {"configs": {"same": memory_record}, "sources": {}},
        )
        assert merged["configs"]["same"] is memory_record

    def test_fresh_concurrently_refreshed_pruned_record_survives_merge(
        self, tmp_path: Path
    ) -> None:
        h = HealthHistory(_make_settings({"health_history_file": str(tmp_path / "h")}))
        target = tmp_path / "history.json"
        now = int(time.time())
        target.write_text(
            json.dumps(
                {
                    "updated_at": now,
                    "configs": {"refreshed": {"last_seen": now}},
                    "sources": {},
                }
            ),
            encoding="utf-8",
        )
        h._pruned_keys.add("refreshed")
        merged = h._merged_with_disk(
            target,
            {"configs": {"refreshed": {"last_seen": 0}}, "sources": {}},
        )
        assert "refreshed" in merged["configs"]

    def test_first_pass_distinguishes_empty_and_history(self) -> None:
        h = HealthHistory(_make_settings())
        cfg = _make_config("identity.example")
        key = h.config_key(cfg)
        h._cache = {"configs": {key: {}}, "sources": {}}
        assert h.is_first_pass(cfg) is True
        h._cache["configs"][key]["recent"] = [True]
        assert h.is_first_pass(cfg) is True
        h._cache["configs"][key]["recent"] = [True, False]
        assert h.is_first_pass(cfg) is False
        h._cache["configs"][key]["recent"] = "bad"
        assert h.is_first_pass(cfg) is True
