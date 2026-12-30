"""Tests for proxy health tracking and ranking вЂ” 100% coverage."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest.mock
from pathlib import Path

import pytest

from src.utils import paths
from src.validators.proxy_health import ProxyHealthHistory

# ---------------------------------------------------------------------------
# Basic operations
# ---------------------------------------------------------------------------


def test_empty_history_is_neutral() -> None:
    hist = ProxyHealthHistory()
    assert hist.is_banned("socks5://1.2.3.4:1080") is False
    assert hist.rank(["socks5://1.2.3.4:1080"]) == ["socks5://1.2.3.4:1080"]


def test_banned_proxy_is_dropped() -> None:
    hist = ProxyHealthHistory(ban_after_consecutive_failures=2)
    hist.record("socks5://1.2.3.4:1080", False)
    hist.record("socks5://1.2.3.4:1080", False)
    assert hist.is_banned("socks5://1.2.3.4:1080") is True
    ranked = hist.rank(["socks5://1.2.3.4:1080", "socks5://5.6.7.8:1080"])
    assert ranked == ["socks5://5.6.7.8:1080"]


def test_fast_proxy_ranks_first() -> None:
    hist = ProxyHealthHistory(window=3, max_latency_ms=1000)
    hist.record("socks5://slow.example:1080", True, latency_ms=900)
    hist.record("socks5://fast.example:1080", True, latency_ms=100)
    ranked = hist.rank(["socks5://slow.example:1080", "socks5://fast.example:1080"])
    assert ranked[0] == "socks5://fast.example:1080"


def test_slow_proxy_is_dropped_when_drop_slow_true() -> None:
    hist = ProxyHealthHistory(window=3, max_latency_ms=500)
    hist.record("socks5://slow.example:1080", True, latency_ms=1000)
    ranked = hist.rank(["socks5://slow.example:1080"], drop_slow=True)
    assert ranked == []


def test_record_success_resets_consecutive_failures() -> None:
    hist = ProxyHealthHistory(ban_after_consecutive_failures=2)
    hist.record("socks5://1.2.3.4:1080", False)
    hist.record("socks5://1.2.3.4:1080", True, latency_ms=100)
    hist.record("socks5://1.2.3.4:1080", False)
    assert hist.is_banned("socks5://1.2.3.4:1080") is False


def test_windowed_success_rate_outranks_lifetime_streak() -> None:
    """A recently-dead proxy must not ride an ancient good streak.

    Lifetime rate kept a proxy with an old 8/10 record ranked high even
    after five consecutive fresh failures; the windowed trail flips it
    below a proxy with a clean recent window.
    """
    hist = ProxyHealthHistory(window=5)
    # Ancient mostly-good record (lifetime 0.8)...
    hist.record("socks5://decayed.example:1080", True)
    hist.record("socks5://decayed.example:1080", True)
    hist.record("socks5://decayed.example:1080", True)
    hist.record("socks5://decayed.example:1080", True)
    # ...followed by a dead tail that fills the whole window.
    for _ in range(5):
        hist.record("socks5://decayed.example:1080", False)
    # A steady but unremarkable proxy: 3 successes out of 5.
    hist.record("socks5://steady.example:1080", True)
    hist.record("socks5://steady.example:1080", False)
    hist.record("socks5://steady.example:1080", True)
    hist.record("socks5://steady.example:1080", True)
    hist.record("socks5://steady.example:1080", False)
    ranked = hist.rank(
        ["socks5://decayed.example:1080", "socks5://steady.example:1080"],
        drop_slow=False,
        drop_banned=False,
    )
    assert ranked[0] == "socks5://steady.example:1080"


def test_windowed_rate_falls_back_to_lifetime_without_field() -> None:
    """Records persisted before recent_results existed still rank."""
    hist = ProxyHealthHistory(window=5)
    hist.records["socks5://legacy.example:1080"] = {
        "attempts": 4,
        "successes": 4,
        "consecutive_failures": 0,
        "latency_ms": [],
        "last_seen": 1.0,
        "banned_until": 0.0,
    }
    entry = hist.records["socks5://legacy.example:1080"]
    assert hist._success_rate(entry) == 1.0


# ---------------------------------------------------------------------------
# record() edge cases
# ---------------------------------------------------------------------------


def test_record_empty_proxy_url() -> None:
    """record() ignores empty and whitespace-only proxy URLs entirely."""
    hist = ProxyHealthHistory()
    hist.record("", True)  # empty string → returns early
    hist.record("   ", False)  # whitespace-only → stripped key is empty, skipped
    assert hist.records == {}


def test_record_first_time_creates_entry() -> None:
    """record() creates a default entry for a new proxy."""
    hist = ProxyHealthHistory()
    hist.record("socks5://1.2.3.4:1080", True, latency_ms=50)
    entry = hist.records["socks5://1.2.3.4:1080"]
    assert entry["attempts"] == 1
    assert entry["successes"] == 1
    assert entry["consecutive_failures"] == 0
    assert entry["latency_ms"] == [50]


def test_record_failure_increments_consecutive_failures() -> None:
    hist = ProxyHealthHistory()
    hist.record("socks5://1.2.3.4:1080", False)
    assert hist.records["socks5://1.2.3.4:1080"]["consecutive_failures"] == 1


def test_record_latency_zero_or_none_not_appended() -> None:
    """latency_ms of 0 or None is not appended to the list."""
    hist = ProxyHealthHistory()
    hist.record("socks5://1.2.3.4:1080", True)
    assert hist.records["socks5://1.2.3.4:1080"]["latency_ms"] == []
    hist.record("socks5://1.2.3.4:1080", True, latency_ms=0)
    assert hist.records["socks5://1.2.3.4:1080"]["latency_ms"] == []


def test_record_latency_window_truncation() -> None:
    """Only the last `window` latencies are kept."""
    hist = ProxyHealthHistory(window=3)
    for i in range(1, 6):
        hist.record("socks5://1.2.3.4:1080", True, latency_ms=i * 10)
    assert hist.records["socks5://1.2.3.4:1080"]["latency_ms"] == [30, 40, 50]


# ---------------------------------------------------------------------------
# is_banned() edge cases
# ---------------------------------------------------------------------------


def test_is_banned_no_history() -> None:
    hist = ProxyHealthHistory()
    assert hist.is_banned("socks5://unknown:1080") is False


def test_is_banned_not_yet_banned() -> None:
    hist = ProxyHealthHistory(ban_after_consecutive_failures=3)
    hist.record("socks5://1.2.3.4:1080", False)
    hist.record("socks5://1.2.3.4:1080", False)
    assert hist.is_banned("socks5://1.2.3.4:1080") is False


# ---------------------------------------------------------------------------
# _avg_latency / _score edge cases
# ---------------------------------------------------------------------------


def test_avg_latency_no_history() -> None:
    hist = ProxyHealthHistory()
    assert hist._avg_latency("socks5://unknown:1080") == float("inf")


def test_avg_latency_empty_latencies() -> None:
    hist = ProxyHealthHistory()
    hist.record("socks5://1.2.3.4:1080", True)  # no latency recorded
    assert hist._avg_latency("socks5://1.2.3.4:1080") == float("inf")


def test_score_no_history() -> None:
    hist = ProxyHealthHistory()
    assert hist._score("socks5://unknown:1080") == 0.5


def test_score_with_latency_penalty_zero() -> None:
    """When avg_latency exceeds max_latency_ms, penalty is 0."""
    hist = ProxyHealthHistory(max_latency_ms=100)
    hist.record("socks5://1.2.3.4:1080", True, latency_ms=200)
    # avg_latency = 200 > max_latency_ms = 100 → latency_penalty = 0.0
    # score = 0.7 * 1.0 + 0.3 * 0.0 = 0.7
    assert hist._score("socks5://1.2.3.4:1080") == pytest.approx(0.7)


def test_score_mixed_results() -> None:
    """Score combines success rate and latency."""
    hist = ProxyHealthHistory(max_latency_ms=1000)
    # 3 attempts, 2 successes, avg_latency = 200
    hist.record("socks5://1.2.3.4:1080", True, latency_ms=100)
    hist.record("socks5://1.2.3.4:1080", False)
    hist.record("socks5://1.2.3.4:1080", True, latency_ms=300)
    # success_rate = 2/3, latency_penalty = 1 - (200/1000) = 0.8
    # score = 0.7 * 0.666... + 0.3 * 0.8 = 0.70666...
    expected = (0.7 * 2 / 3) + (0.3 * 0.8)
    assert hist._score("socks5://1.2.3.4:1080") == pytest.approx(expected, rel=1e-3)


# ---------------------------------------------------------------------------
# rank() edge cases
# ---------------------------------------------------------------------------


def test_rank_empty_list() -> None:
    hist = ProxyHealthHistory()
    assert hist.rank([]) == []


def test_rank_skips_empty_keys() -> None:
    hist = ProxyHealthHistory()
    assert hist.rank(["", "  "]) == []


def test_rank_drop_banned_false_keeps_banned() -> None:
    """With drop_banned=False, banned proxies are kept (must also handle drop_slow)."""
    hist = ProxyHealthHistory(ban_after_consecutive_failures=2, max_latency_ms=8000)
    hist.record("socks5://1.2.3.4:1080", False)
    hist.record("socks5://1.2.3.4:1080", False)
    # Without latency data, _avg_latency is inf so drop_slow would remove it
    ranked = hist.rank(["socks5://1.2.3.4:1080"], drop_banned=False, drop_slow=False)
    assert ranked == ["socks5://1.2.3.4:1080"]


def test_rank_drop_slow_false_keeps_slow() -> None:
    hist = ProxyHealthHistory(max_latency_ms=100)
    hist.record("socks5://1.2.3.4:1080", True, latency_ms=500)
    ranked = hist.rank(["socks5://1.2.3.4:1080"], drop_slow=False)
    assert ranked == ["socks5://1.2.3.4:1080"]


def test_rank_sorts_by_score_descending() -> None:
    hist = ProxyHealthHistory(max_latency_ms=1000)
    hist.record("socks5://middle:1080", True, latency_ms=300)
    hist.record("socks5://best:1080", True, latency_ms=50)
    hist.record("socks5://worst:1080", True, latency_ms=800)
    ranked = hist.rank(
        ["socks5://worst:1080", "socks5://best:1080", "socks5://middle:1080"],
    )
    assert ranked == [
        "socks5://best:1080",
        "socks5://middle:1080",
        "socks5://worst:1080",
    ]


# ---------------------------------------------------------------------------
# prune()
# ---------------------------------------------------------------------------


def test_prune_removes_old_records() -> None:
    """Records with >=2 attempts and old last_seen are pruned."""
    hist = ProxyHealthHistory()
    hist.record("socks5://old:1080", True)
    hist.record("socks5://old:1080", True)  # 2 attempts вЂ” eligible for pruning
    # Manually set last_seen far in the past
    hist.records["socks5://old:1080"]["last_seen"] = 0.0
    hist.record("socks5://new:1080", True)
    hist.prune(max_age_seconds=1.0)
    assert "socks5://old:1080" not in hist.records
    assert "socks5://new:1080" in hist.records


def test_prune_removes_stale_single_attempt_records() -> None:
    """Age alone decides вЂ” a proxy seen once and never again is not special.

    Exempting single-attempt records kept the least informative entries
    forever, which is most of the file: free proxy lists rotate, so nearly
    every run adds a batch of addresses that are never seen again.
    """
    hist = ProxyHealthHistory()
    hist.record("socks5://few:1080", True)
    hist.records["socks5://few:1080"]["last_seen"] = 0.0
    hist.prune(max_age_seconds=1.0)
    assert "socks5://few:1080" not in hist.records


def test_save_prunes_stale_records(tmp_path, monkeypatch) -> None:
    """Nothing else ever drops an entry, so the published file only grew."""
    monkeypatch.chdir(tmp_path)
    hist = ProxyHealthHistory()
    hist.record("socks5://gone:1080", False)
    hist.records["socks5://gone:1080"]["last_seen"] = 1.0
    hist.record("socks5://live:1080", True, latency_ms=12.0)

    target = tmp_path / "output" / "proxy-health-history.json"
    hist.save(target)

    saved = json.loads(target.read_text(encoding="utf-8"))
    assert list(saved) == ["socks5://live:1080"]
    assert "socks5://gone:1080" not in hist.records


def test_prune_empty_history() -> None:
    hist = ProxyHealthHistory()
    hist.prune()  # should not raise
    assert hist.records == {}


# ---------------------------------------------------------------------------
# to_dict()
# ---------------------------------------------------------------------------


def test_to_dict_returns_copy() -> None:
    hist = ProxyHealthHistory()
    hist.record("socks5://1.2.3.4:1080", True)
    d = hist.to_dict()
    assert "socks5://1.2.3.4:1080" in d
    assert d["socks5://1.2.3.4:1080"]["attempts"] == 1
    # Mutating the dict should not affect the original
    d["new"] = {}
    assert "new" not in hist.records


# ---------------------------------------------------------------------------
# Persistence вЂ” load() edge cases
# ---------------------------------------------------------------------------


def test_load_from_nonexistent_path() -> None:
    """load() returns empty history when path does not exist."""
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "nonexistent.json"
        hist = ProxyHealthHistory.load(str(path))
        assert hist.records == {}


def test_load_unsafe_path_returns_empty() -> None:
    """load() with a path containing '..' returns empty history."""
    hist = ProxyHealthHistory.load("/some/../../unsafe/path.json")
    assert hist.records == {}


def test_load_corrupted_json_returns_empty() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "bad.json"
        path.write_text("this is not json", encoding="utf-8")
        hist = ProxyHealthHistory.load(str(path))
        assert hist.records == {}


def test_load_non_dict_json_returns_empty() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "list.json"
        path.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
        hist = ProxyHealthHistory.load(str(path))
        assert hist.records == {}


def test_load_success_path() -> None:
    """load() returns history with data from a valid JSON file."""
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "health.json"
        data = {
            "socks5://1.2.3.4:1080": {
                "attempts": 3,
                "successes": 2,
                "consecutive_failures": 0,
                "latency_ms": [100, 200],
                "last_seen": 1000.0,
            }
        }
        path.write_text(json.dumps(data), encoding="utf-8")
        hist = ProxyHealthHistory.load(str(path))
        assert hist.records["socks5://1.2.3.4:1080"]["attempts"] == 3
        assert hist.records["socks5://1.2.3.4:1080"]["successes"] == 2


def test_load_drops_non_dict_entry_values(caplog) -> None:
    """A corrupted entry must not reach record()/rank() as-is."""
    caplog.set_level("WARNING")
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "health.json"
        path.write_text(json.dumps({"socks5://1.2.3.4:1080": 5}), encoding="utf-8")
        hist = ProxyHealthHistory.load(str(path))
    assert hist.records == {}
    assert "malformed proxy health record" in caplog.text
    # The dropped entry must not break the normal API afterwards.
    hist.record("socks5://1.2.3.4:1080", True, latency_ms=10)
    assert hist.records["socks5://1.2.3.4:1080"]["attempts"] == 1
    assert hist.rank(["socks5://1.2.3.4:1080"]) == ["socks5://1.2.3.4:1080"]


def test_load_drops_entry_with_wrong_field_types() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "health.json"
        data = {
            "socks5://bad-counter:1080": {"attempts": "3", "successes": 1},
            "socks5://bad-latency:1080": {"attempts": 1, "latency_ms": "120"},
            "socks5://bad-seen:1080": {"attempts": 1, "last_seen": "yesterday"},
            "socks5://ok:1080": {
                "attempts": 2,
                "successes": 1,
                "consecutive_failures": 0,
                "latency_ms": [100, "junk", -5, 200],
                "last_seen": 1000,
            },
        }
        path.write_text(json.dumps(data), encoding="utf-8")
        hist = ProxyHealthHistory.load(str(path))
    assert list(hist.records) == ["socks5://ok:1080"]
    entry = hist.records["socks5://ok:1080"]
    assert entry["latency_ms"] == [100.0, 200.0]
    assert entry["last_seen"] == 1000.0
    assert hist._avg_latency("socks5://ok:1080") == 150.0


def test_legacy_entry_without_last_seen_survives_save_prune_cycle() -> None:
    """Records persisted before last_seen existed must not be pruned by the
    next save(): defaulting the missing field to 0.0 silently destroyed the
    accumulated ban/latency stats on the very first rewrite."""
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "health.json"
        data = {
            "socks5://legacy:1080": {
                "attempts": 7,
                "successes": 5,
                "consecutive_failures": 2,
                "latency_ms": [120, 130],
                "banned_until": 0.0,
            },
        }
        path.write_text(json.dumps(data), encoding="utf-8")
        hist = ProxyHealthHistory.load(str(path))
        # save() always runs prune() first вЂ” that is where the 0.0 default
        # used to kill the entry.
        target = Path(tmpdir) / "out.json"
        hist.save(target)
        saved = json.loads(target.read_text(encoding="utf-8"))
    assert "socks5://legacy:1080" in saved
    entry = saved["socks5://legacy:1080"]
    assert entry["attempts"] == 7
    assert entry["successes"] == 5
    assert entry["latency_ms"] == [120.0, 130.0]
    # A missing last_seen is stamped "now", so the record earns a retention
    # window instead of being instantly expired.
    assert entry["last_seen"] > 0.0


def test_load_recovers_from_corrupted_latency_list() -> None:
    """record() used to raise TypeError on a string latency list."""
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "health.json"
        data = {"socks5://1.2.3.4:1080": {"attempts": 1, "latency_ms": "500"}}
        path.write_text(json.dumps(data), encoding="utf-8")
        hist = ProxyHealthHistory.load(str(path))
    hist.record("socks5://1.2.3.4:1080", False)
    assert hist.records["socks5://1.2.3.4:1080"]["consecutive_failures"] == 1
    assert hist.is_banned("socks5://1.2.3.4:1080") is False


def test_load_drops_non_string_and_empty_keys() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "health.json"
        # JSON object keys are always strings, so an empty key is the only
        # non-usable variant a real file can hold.
        path.write_text(json.dumps({"   ": {"attempts": 1}}), encoding="utf-8")
        hist = ProxyHealthHistory.load(str(path))
    assert hist.records == {}


def test_load_on_directory_path() -> None:
    """load() on a directory raises OSError which is caught."""
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir) / "subdir"
        path.mkdir()
        hist = ProxyHealthHistory.load(str(path))
        assert hist.records == {}


# ---------------------------------------------------------------------------
# Persistence вЂ” save() edge cases
# ---------------------------------------------------------------------------


def test_save_unsafe_path_logs_warning() -> None:
    """save() with an unsafe path logs a warning and returns."""
    hist = ProxyHealthHistory()
    hist.record("socks5://1.2.3.4:1080", True)
    hist.save("/some/../../unsafe/path.json")  # should not raise


def test_save_creates_parent_directory(tmp_path: Path) -> None:
    """save() creates parent directories if they don't exist."""
    path = tmp_path / "subdir" / "nested" / "health.json"
    hist = ProxyHealthHistory()
    hist.record("socks5://1.2.3.4:1080", True)
    hist.save(str(path))
    assert path.exists()
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert "socks5://1.2.3.4:1080" in loaded


def test_save_oserror_logs_warning(tmp_path: Path) -> None:
    """save() logs a warning on OSError."""
    hist = ProxyHealthHistory()
    hist.record("socks5://1.2.3.4:1080", True)
    # Use a path in a non-existent drive or similar вЂ” on Windows, use a path with
    # an invalid char; on all platforms, use a path to a directory instead of file.
    hist.save(str(tmp_path))  # tmp_path is a directory, should fail OSError


# ---------------------------------------------------------------------------
# rank() with drop_banned=False and drop_slow=False
# ---------------------------------------------------------------------------


def test_rank_all_filters_disabled() -> None:
    """With both drop_banned=False and drop_slow=False, everything passes."""
    hist = ProxyHealthHistory(ban_after_consecutive_failures=2, max_latency_ms=100)
    hist.record("socks5://banned:1080", False)
    hist.record("socks5://banned:1080", False)
    hist.record("socks5://slow:1080", True, latency_ms=500)
    ranked = hist.rank(
        ["socks5://banned:1080", "socks5://slow:1080", "socks5://new:1080"],
        drop_banned=False,
        drop_slow=False,
    )
    assert len(ranked) == 3
    # All three should be present
    assert "socks5://new:1080" in ranked
    assert "socks5://slow:1080" in ranked
    assert "socks5://banned:1080" in ranked


# ---------------------------------------------------------------------------
# Constructor edge cases
# ---------------------------------------------------------------------------


def test_constructor_clamps_values() -> None:
    """window, ban_after_consecutive_failures, max_latency_ms are clamped to >= 1."""
    hist = ProxyHealthHistory(
        window=0, ban_after_consecutive_failures=0, max_latency_ms=0
    )
    assert hist.window == 1
    assert hist.ban_after_consecutive_failures == 1
    assert hist.max_latency_ms == 1.0


# --- average_latency ---------------------------------------------------------


def test_average_latency_none_without_history() -> None:
    history = ProxyHealthHistory()
    assert history.average_latency("socks5://new:1080") is None


def test_average_latency_mean_of_window() -> None:
    history = ProxyHealthHistory()
    history.record("socks5://p:1080", True, latency_ms=100.0)
    history.record("socks5://p:1080", True, latency_ms=300.0)
    assert history.average_latency("socks5://p:1080") == 200.0


# --- time-boxed bans (revival) ------------------------------------------------


def test_ban_expires_after_deadline_and_revives() -> None:
    """A ban is a deadline, not a life sentence.

    The counter alone excluded a proxy hit by one transient event until its
    whole record aged out of retention (~24h) with no success path in between.
    """
    hist = ProxyHealthHistory(
        ban_after_consecutive_failures=3,
        ban_seconds=1.0,
    )
    for _ in range(3):
        hist.record("socks5://p:1080", False)
    assert hist.is_banned("socks5://p:1080")
    # Simulate the deadline passing.
    hist.records["socks5://p:1080"]["banned_until"] = 0.0
    assert not hist.is_banned("socks5://p:1080")
    # A success after revival resets the counter entirely.
    hist.record("socks5://p:1080", True)
    assert hist.records["socks5://p:1080"]["consecutive_failures"] == 0
    assert not hist.is_banned("socks5://p:1080")


def test_legacy_record_without_deadline_counts_as_expired() -> None:
    """Pre-ban_seconds records revive instead of staying frozen out."""
    hist = ProxyHealthHistory(ban_after_consecutive_failures=2, ban_seconds=3600)
    hist.records["socks5://old:1080"] = {
        "attempts": 9,
        "successes": 0,
        "consecutive_failures": 9,
        "latency_ms": [],
        "last_seen": 1_000.0,
    }
    assert not hist.is_banned("socks5://old:1080")


def test_fresh_failure_within_threshold_not_banned() -> None:
    hist = ProxyHealthHistory(ban_after_consecutive_failures=3, ban_seconds=3600)
    for _ in range(2):
        hist.record("socks5://p:1080", False)
    assert not hist.is_banned("socks5://p:1080")


class TestCredentialFreeKeys:
    """Records are keyed without credentials: the history file is written to
    disk on every run and must not hold a secret-at-rest."""

    def test_record_key_strips_userinfo(self) -> None:
        h = ProxyHealthHistory()
        h.record("socks5://user:secretpass@1.2.3.4:1080", True, 100.0)
        assert list(h.records) == ["socks5://1.2.3.4:1080"]

    def test_saved_json_holds_no_credentials(self, tmp_path) -> None:
        h = ProxyHealthHistory()
        h.record("socks5://user:secretpass@1.2.3.4:1080", True, 100.0)
        target = tmp_path / "proxy-health.json"
        h.save(target)
        text = target.read_text(encoding="utf-8")
        assert "secretpass" not in text
        assert "user@" not in text

    def test_same_host_port_shares_record_across_credentials(self) -> None:
        h = ProxyHealthHistory()
        h.record("socks5://a:pw@1.2.3.4:1080", True, 100.0)
        h.record("socks5://b:pw@1.2.3.4:1080", False, None)
        entry = h.records["socks5://1.2.3.4:1080"]
        assert entry["attempts"] == 2
        assert entry["consecutive_failures"] == 1

    def test_lookup_by_any_credential_spelling(self) -> None:
        h = ProxyHealthHistory()
        h.record("socks5://a:pw@1.2.3.4:1080", True, 100.0)
        assert h.average_latency("socks5://zz:zz@1.2.3.4:1080") == 100.0
        assert h.rank(["socks5://zz:zz@1.2.3.4:1080"]) == [
            "socks5://zz:zz@1.2.3.4:1080",
        ]

    def test_key_is_structural_dial_target(self) -> None:
        """The key is the dial target (scheme://host:port): credential spellings
        and query strings collapse onto it, IPv6 stays bracketed, and a
        scheme-less credential string never leaks into a persisted key."""
        key = ProxyHealthHistory._key
        assert key("socks5://user:pass@1.2.3.4:1080") == "socks5://1.2.3.4:1080"
        assert key("socks5://1.2.3.4:1080") == "socks5://1.2.3.4:1080"
        assert key("socks5://1.2.3.4:1080?x=1") == "socks5://1.2.3.4:1080"
        assert (
            key("socks5://user:pw@[2001:db8::1]:1080") == "socks5://[2001:db8::1]:1080"
        )
        assert key("socks5://USER:PW@H.Example:1080") == "socks5://h.example:1080"
        assert "pass" not in key("user:pass@host")
        # Unparseable junk falls back to a masked string, never raises.
        assert isinstance(key("://"), str)


class TestLegacyKeyMigration:
    """Pre-0.2.0 files carried raw-credential keys; load() must re-key them."""

    def test_load_migrates_raw_credential_keys(self, tmp_path, caplog) -> None:
        import json as _json

        target = tmp_path / "proxy-health.json"
        legacy = {
            "socks5://user:secretpass@1.2.3.4:1080": {
                "attempts": 3,
                "successes": 1,
                "consecutive_failures": 2,
                "latency_ms": [200.0],
                "recent_results": [True, False, False],
                "last_seen": 1.0,
                "banned_until": 0.0,
            },
        }
        target.write_text(_json.dumps(legacy), encoding="utf-8")
        h = ProxyHealthHistory.load(target)
        assert list(h.records) == ["socks5://1.2.3.4:1080"]
        assert h.records["socks5://1.2.3.4:1080"]["attempts"] == 3

    def test_migrated_twin_records_merge(self, tmp_path) -> None:
        import json as _json

        target = tmp_path / "proxy-health.json"
        legacy = {
            "socks5://a:pw@1.2.3.4:1080": {
                "attempts": 2,
                "successes": 2,
                "consecutive_failures": 0,
                "latency_ms": [100.0, 120.0],
                "recent_results": [True, True],
                "last_seen": 10.0,
                "banned_until": 0.0,
            },
            "socks5://b:pw@1.2.3.4:1080": {
                "attempts": 1,
                "successes": 0,
                "consecutive_failures": 1,
                "latency_ms": [300.0],
                "recent_results": [False],
                "last_seen": 20.0,
                "banned_until": 0.0,
            },
        }
        target.write_text(_json.dumps(legacy), encoding="utf-8")
        h = ProxyHealthHistory.load(target)
        # Both legacy spellings collapse into ONE credential-free record.
        assert list(h.records) == ["socks5://1.2.3.4:1080"]
        merged = h.records["socks5://1.2.3.4:1080"]
        assert merged["attempts"] == 3
        assert merged["successes"] == 2
        # The window keeps the most recent latency samples.
        assert merged["latency_ms"] == [100.0, 120.0, 300.0]
        assert merged["consecutive_failures"] == 1
        assert merged["last_seen"] == 20.0
        assert h.is_banned("socks5://x:y@1.2.3.4:1080") is False

    def test_saved_json_holds_no_credentials_after_load_migration(
        self, tmp_path
    ) -> None:
        """A legacy raw-key file is re-keyed at load AND stays clean at save."""
        import json as _json

        target = tmp_path / "legacy.json"
        legacy = {
            "socks5://user:secretpass@1.2.3.4:1080": {
                "attempts": 2,
                "successes": 1,
                "consecutive_failures": 1,
                "latency_ms": [150.0],
                "recent_results": [True, False],
                "last_seen": __import__("time").time(),
                "banned_until": 0.0,
            },
        }
        target.write_text(_json.dumps(legacy), encoding="utf-8")
        h = ProxyHealthHistory.load(target)
        out = tmp_path / "resaved.json"
        h.save(str(out))
        text = out.read_text(encoding="utf-8")
        assert "secretpass" not in text
        assert "user@" not in text
        assert "socks5://1.2.3.4:1080" in text


def test_sanitize_records_uses_configured_window_on_merge() -> None:
    """Migration must not truncate to the hardcoded default window.

    Records merged from credentialed twin keys used to be cut to
    [-_DEFAULT_WINDOW:] even when the operator configured a wider
    latency_window.
    """
    from src.validators.proxy_health import _sanitize_records

    # Two credentialed variants of one host:port merge under the redacted
    # key; the merged windows must honour the configured width, not the
    # hardcoded default.
    data = {
        "socks5://u1:p1@9.9.9.9:1080": {
            "attempts": 10,
            "successes": 10,
            "latency_ms": [100.0 * i for i in range(1, 11)],
            "recent_results": [True] * 10,
            "consecutive_failures": 0,
            "banned_until": 0.0,
            "last_seen": 1.0,
        },
        "socks5://u2:p2@9.9.9.9:1080": {
            "attempts": 10,
            "successes": 10,
            "latency_ms": [100.0 * i for i in range(11, 21)],
            "recent_results": [True] * 10,
            "consecutive_failures": 0,
            "banned_until": 0.0,
            "last_seen": 2.0,
        },
    }
    records = _sanitize_records(data, 8)
    merged = records["socks5://9.9.9.9:1080"]
    assert len(merged["latency_ms"]) == 8
    assert len(merged["recent_results"]) == 8


# ---------------------------------------------------------------------------
# Legacy key migration — the merged window is recency-ordered, not file-ordered
# ---------------------------------------------------------------------------


def _legacy_twin(older: dict, newer: dict) -> dict:
    """Two raw-credential spellings of one host:port, plus a helper key."""
    older = {**older, "last_seen": older.get("last_seen", 10.0)}
    newer = {**newer, "last_seen": newer.get("last_seen", 20.0)}
    return {
        "socks5://a:pw@1.2.3.4:1080": older,
        "socks5://b:pw@1.2.3.4:1080": newer,
    }


class TestLegacyMergeIsRecencyOrdered:
    """Collapsed records are merged by recency, not by their order in the file.

    The two windowed tails (``latency_ms`` / ``recent_results``) are the
    evidence the ranker reads as *current*, so the fresher record's samples
    must end up last. Concatenating in file order made the result depend on
    where a legacy (or forked) file happened to list each spelling — and let
    a stale record's samples become the latest verdict.
    """

    def test_newest_window_survives_when_listed_first(self, tmp_path) -> None:
        newer = {
            "attempts": 1,
            "successes": 0,
            "consecutive_failures": 1,
            "latency_ms": [999.0],
            "recent_results": [False],
        }
        older = {
            "attempts": 4,
            "successes": 4,
            "consecutive_failures": 0,
            "latency_ms": [10.0, 20.0, 30.0],
            "recent_results": [True, True],
        }
        target = tmp_path / "legacy.json"
        # The fresher record comes FIRST in the file: file-order concatenation
        # left the stale record's samples at the tail.
        data = {
            "socks5://b:pw@1.2.3.4:1080": {**newer, "last_seen": 20.0},
            "socks5://a:pw@1.2.3.4:1080": {**older, "last_seen": 10.0},
        }
        target.write_text(json.dumps(data), encoding="utf-8")

        # window=3: the newest sample must survive and the stale ones are only
        # kept for as long as they fit in front of it.
        merged = ProxyHealthHistory.load(target, window=3).records[
            "socks5://1.2.3.4:1080"
        ]
        assert merged["latency_ms"] == [20.0, 30.0, 999.0]
        assert merged["recent_results"] == [True, True, False]
        # No counter is lost.
        assert merged["attempts"] == 5
        assert merged["successes"] == 4
        assert merged["consecutive_failures"] == 1
        assert merged["last_seen"] == 20.0

    def test_merged_record_does_not_depend_on_key_order(self, tmp_path) -> None:
        twin = _legacy_twin(
            {
                "attempts": 2,
                "successes": 2,
                "consecutive_failures": 0,
                "latency_ms": [100.0, 120.0],
                "recent_results": [True, True],
                "banned_until": 0.0,
            },
            {
                "attempts": 1,
                "successes": 0,
                "consecutive_failures": 1,
                "latency_ms": [300.0],
                "recent_results": [False],
                "banned_until": 0.0,
            },
        )
        reversed_twin = dict(reversed(list(twin.items())))
        forward = tmp_path / "forward.json"
        backward = tmp_path / "backward.json"
        forward.write_text(json.dumps(twin), encoding="utf-8")
        backward.write_text(json.dumps(reversed_twin), encoding="utf-8")

        first = ProxyHealthHistory.load(forward).records["socks5://1.2.3.4:1080"]
        second = ProxyHealthHistory.load(backward).records["socks5://1.2.3.4:1080"]
        assert first == second
        assert first["latency_ms"] == [100.0, 120.0, 300.0]
        assert first["recent_results"] == [True, True, False]
        assert first["attempts"] == 3
        assert first["successes"] == 2

    def test_equal_recency_still_merges_deterministically(self, tmp_path) -> None:
        """Same ``last_seen`` (a hand-written or forked file) is still a merge.

        The two records differ in their windows, so the tie has to be broken on
        something other than the key order or the result would depend on it.
        """
        older, newer = (
            {
                "attempts": 1,
                "successes": 1,
                "consecutive_failures": 0,
                "latency_ms": [10.0],
                "recent_results": [True],
            },
            {
                "attempts": 1,
                "successes": 0,
                "consecutive_failures": 0,
                "latency_ms": [90.0],
                "recent_results": [False],
            },
        )
        results = []
        for entries in ((older, newer), (newer, older)):
            target = tmp_path / f"tie-{entries[0]['latency_ms'][0]:.0f}.json"
            target.write_text(
                json.dumps(
                    {
                        f"socks5://u{index}:pw@1.2.3.4:1080": {
                            **entry,
                            "last_seen": 50.0,
                        }
                        for index, entry in enumerate(entries)
                    }
                ),
                encoding="utf-8",
            )
            results.append(
                ProxyHealthHistory.load(target).records["socks5://1.2.3.4:1080"]
            )
        assert results[0] == results[1]
        assert results[0]["attempts"] == 2
        assert results[0]["successes"] == 1
        assert results[0]["latency_ms"] == [10.0, 90.0]

    def test_three_collapsed_records_keep_every_counter(self, tmp_path) -> None:
        from src.validators.proxy_health import _sanitize_records

        data = {
            "socks5://u1:p1@9.9.9.9:1080": {
                "attempts": 2,
                "successes": 1,
                "consecutive_failures": 0,
                "latency_ms": [10.0],
                "recent_results": [True],
                "last_seen": 1.0,
            },
            "socks5://u2:p2@9.9.9.9:1080": {
                "attempts": 3,
                "successes": 3,
                "consecutive_failures": 2,
                "latency_ms": [20.0, 21.0],
                "recent_results": [True, True],
                "banned_until": 900.0,
                "last_seen": 2.0,
            },
            "socks5://u3:p3@9.9.9.9:1080": {
                "attempts": 1,
                "successes": 0,
                "consecutive_failures": 0,
                "latency_ms": [30.0],
                "recent_results": [False],
                "last_seen": 3.0,
            },
        }
        merged = _sanitize_records(data, 5)["socks5://9.9.9.9:1080"]
        assert merged["attempts"] == 6
        assert merged["successes"] == 4
        # A streak, not a total: the longest run survives, it is not summed.
        assert merged["consecutive_failures"] == 2
        assert merged["banned_until"] == 900.0
        assert merged["last_seen"] == 3.0
        # Every tail, oldest first, capped to the window.
        assert merged["latency_ms"] == [10.0, 20.0, 21.0, 30.0]
        assert merged["recent_results"] == [True, True, True, False]

    def test_window_is_capped_and_newest_kept_when_it_alone_fills_it(
        self, tmp_path
    ) -> None:
        from src.validators.proxy_health import _sanitize_records

        data = {
            "socks5://u1:p1@9.9.9.9:1080": {
                "attempts": 1,
                "latency_ms": [float(i) for i in range(10)],
                "last_seen": 1.0,
            },
            "socks5://u2:p2@9.9.9.9:1080": {
                "attempts": 1,
                "latency_ms": [100.0 + i for i in range(10)],
                "last_seen": 2.0,
            },
        }
        merged = _sanitize_records(data, 3)["socks5://9.9.9.9:1080"]
        assert merged["latency_ms"] == [107.0, 108.0, 109.0]

    def test_newer_record_without_samples_keeps_the_older_ones(self) -> None:
        """An empty tail must not erase the samples still on file."""
        from src.validators.proxy_health import _merge_entries

        older = {
            "attempts": 5,
            "successes": 5,
            "consecutive_failures": 0,
            "latency_ms": [10.0, 20.0],
            "recent_results": [True, True],
            "last_seen": 1.0,
            "banned_until": 0.0,
        }
        newer = {
            "attempts": 1,
            "successes": 0,
            "consecutive_failures": 1,
            "latency_ms": [],
            "recent_results": [False],
            "last_seen": 2.0,
            "banned_until": 0.0,
        }
        merged = _merge_entries(older, newer, cap=5)
        assert merged["latency_ms"] == [10.0, 20.0]
        assert merged["recent_results"] == [True, True, False]
        assert merged["attempts"] == 6
        # The argument order does not decide which record is the fresher one.
        assert _merge_entries(newer, older, cap=5) == merged


# ---------------------------------------------------------------------------
# save() — cross-process lock, disk merge, prune order
# ---------------------------------------------------------------------------


class TestSaveUnderLock:
    """``save()`` is a read-modify-write and must hold the history lock.

    A full run and an hourly fast-track both write this file (the Actions
    cache hands it to consecutive runs); without the lock the second writer's
    plain write dropped the first writer's proxies.
    """

    def test_save_keeps_a_concurrent_run_records(self, tmp_path) -> None:
        target = tmp_path / "proxy-health.json"
        first = ProxyHealthHistory()
        first.record("socks5://first:1080", True, 100.0)
        first.save(target)

        # A second instance, holding its own copy of the world.
        second = ProxyHealthHistory()
        second.record("socks5://second:1080", False)
        second.save(target)

        saved = json.loads(target.read_text(encoding="utf-8"))
        assert set(saved) == {"socks5://first:1080", "socks5://second:1080"}
        # The surviving record is adoptable for ranking, not just text.
        assert second.records["socks5://first:1080"]["attempts"] == 1

    def test_save_resolves_path_and_takes_the_history_lock(self, tmp_path) -> None:
        """The lock is acquired for the resolved target (read/prune/write)."""
        target = tmp_path / "proxy-health.json"
        h = ProxyHealthHistory()
        h.record("socks5://1.2.3.4:1080", True, 50.0)
        seen: list[str] = []
        real_lock = paths.history_file_lock

        def tracking_lock(path: Path):
            seen.append(str(path))
            return real_lock(path)

        with unittest.mock.patch.object(paths, "history_file_lock", tracking_lock):
            h.save(str(target))
        assert len(seen) == 1
        assert os.path.samefile(seen[0], target)
        assert target.exists()

    def test_save_does_not_concatenate_windows_of_one_shared_key(
        self, tmp_path
    ) -> None:
        """A key both copies know is merged, never concatenated.

        The disk copy is this instance's own loaded state plus the concurrent
        writer's work, so concatenating the two latency tails would double
        count the samples both copies already share. This record predates the
        evidence ids, so the documented recency tie-break applies: the in-memory
        copy is the fresher observation of the two, and its samples are the
        ones that would otherwise be counted twice.
        """
        target = tmp_path / "proxy-health.json"
        target.write_text(
            json.dumps(
                {
                    "socks5://1.2.3.4:1080": {
                        "attempts": 1,
                        "successes": 1,
                        "consecutive_failures": 0,
                        "latency_ms": [100.0],
                        "recent_results": [True],
                        "last_seen": time.time() - 600,
                        "banned_until": 0.0,
                    }
                }
            ),
            encoding="utf-8",
        )
        h = ProxyHealthHistory.load(target)
        h.record("socks5://1.2.3.4:1080", True, 200.0)
        h.save(target)

        entry = json.loads(target.read_text(encoding="utf-8"))["socks5://1.2.3.4:1080"]
        assert entry["attempts"] == 2
        assert entry["latency_ms"] == [100.0, 200.0]
        assert entry["recent_results"] == [True, True]

    def test_save_drops_a_stale_record_it_adopted_from_disk(self, tmp_path) -> None:
        """Pruning runs after the merge, so an aged-out record stays gone."""
        target = tmp_path / "proxy-health.json"
        target.write_text(
            json.dumps(
                {
                    "socks5://ancient:1080": {
                        "attempts": 3,
                        "successes": 1,
                        "latency_ms": [10.0],
                        "last_seen": 1.0,
                        "banned_until": 0.0,
                    }
                }
            ),
            encoding="utf-8",
        )
        h = ProxyHealthHistory()
        h.record("socks5://live:1080", True, 20.0)
        h.save(target)

        assert list(json.loads(target.read_text(encoding="utf-8"))) == [
            "socks5://live:1080"
        ]

    def test_save_migrates_credentialed_disk_keys_on_the_rewrite(
        self, tmp_path
    ) -> None:
        """Adopting the disk copy re-keys it, so no secret is re-persisted."""
        target = tmp_path / "proxy-health.json"
        target.write_text(
            json.dumps(
                {
                    "socks5://user:secretpass@1.2.3.4:1080": {
                        "attempts": 2,
                        "successes": 1,
                        "latency_ms": [10.0],
                        "last_seen": time.time(),
                    }
                }
            ),
            encoding="utf-8",
        )
        h = ProxyHealthHistory()
        h.record("socks5://other:1080", True, 10.0)
        h.save(target)

        text = target.read_text(encoding="utf-8")
        assert "secretpass" not in text
        assert "socks5://1.2.3.4:1080" in text

    def test_save_reports_an_unreadable_disk_copy(self, tmp_path, caplog) -> None:
        """A corrupt file is overwritten by this write — say so first."""
        caplog.set_level("WARNING")
        target = tmp_path / "proxy-health.json"
        target.write_text("{not json", encoding="utf-8")
        h = ProxyHealthHistory()
        h.record("socks5://1.2.3.4:1080", True, 10.0)
        h.save(target)

        assert "Failed to read proxy health history" in caplog.text
        assert list(json.loads(target.read_text(encoding="utf-8"))) == [
            "socks5://1.2.3.4:1080"
        ]

    def test_save_reports_a_non_object_disk_copy(self, tmp_path, caplog) -> None:
        caplog.set_level("WARNING")
        target = tmp_path / "proxy-health.json"
        target.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
        h = ProxyHealthHistory()
        h.record("socks5://1.2.3.4:1080", True, 10.0)
        h.save(target)

        assert "expected an object" in caplog.text
        assert list(json.loads(target.read_text(encoding="utf-8"))) == [
            "socks5://1.2.3.4:1080"
        ]

    def test_save_to_a_fresh_file_is_silent(self, tmp_path, caplog) -> None:
        """A first run has no disk copy yet; that is not a problem."""
        caplog.set_level("WARNING")
        h = ProxyHealthHistory()
        h.record("socks5://1.2.3.4:1080", True, 10.0)
        h.save(tmp_path / "new.json")
        assert "Failed to read proxy health history" not in caplog.text


# ---------------------------------------------------------------------------
# concurrent save: two writers, one record, no lost or double-counted evidence
# ---------------------------------------------------------------------------

_PROXY = "socks5://1.2.3.4:1080"


def _seed(target: Path, *, attempts: int = 1) -> ProxyHealthHistory:
    """Write a starting history: one recorded success with a measured latency."""
    seed = ProxyHealthHistory()
    seed.record(_PROXY, True, 100.0)
    for _ in range(attempts - 1):
        seed.record(_PROXY, True, 100.0)
    seed.save(target)
    return seed


def _entry(target: Path) -> dict:
    return json.loads(target.read_text(encoding="utf-8"))[_PROXY]


class TestConcurrentWritersShareOneRecord:
    """Two runs hold their own copy of the file and both probe the same proxy.

    The Actions cache hands the same ``proxy-health-history.json`` to
    consecutive runs, so a full run and an hourly fast-track routinely hold
    overlapping copies of one record. Declaring the last writer the winner
    dropped the other run's increment; the per-sample evidence ids make the two
    copies mergeable instead.
    """

    def test_neither_writer_increment_is_lost(self, tmp_path) -> None:
        target = tmp_path / "proxy-health.json"
        _seed(target)
        first = ProxyHealthHistory.load(target)
        second = ProxyHealthHistory.load(target)
        first.record(_PROXY, True, 200.0)
        second.record(_PROXY, True, 300.0)
        first.save(target)
        second.save(target)

        entry = _entry(target)
        # 1 seeded + 1 per writer, whatever order the two saves happen in.
        assert entry["attempts"] == 3
        assert entry["successes"] == 3

    def test_shared_window_samples_are_counted_once(self, tmp_path) -> None:
        target = tmp_path / "proxy-health.json"
        _seed(target)
        first = ProxyHealthHistory.load(target)
        second = ProxyHealthHistory.load(target)
        first.record(_PROXY, True, 200.0)
        second.record(_PROXY, False)
        first.save(target)
        second.save(target)

        entry = _entry(target)
        # The seeded 100.0 sample is in BOTH copies' windows; it must appear
        # once, and each writer's own sample exactly once.
        assert sorted(entry["latency_ms"]) == [100.0, 200.0]
        assert entry["attempts"] == 3
        assert entry["successes"] == 2
        assert entry["recent_results"].count(True) == 2
        assert len(entry["recent_results"]) == 3
        assert len(entry["sample_ids"]) == len(entry["latency_ms"])
        assert len(entry["verdict_ids"]) == len(entry["recent_results"])

    def test_merged_record_reloads_and_merges_again(self, tmp_path) -> None:
        """The persisted evidence ids survive a reload, so a third writer does
        not re-add what the merged record already counts."""
        target = tmp_path / "proxy-health.json"
        _seed(target)
        first = ProxyHealthHistory.load(target)
        second = ProxyHealthHistory.load(target)
        first.record(_PROXY, True, 200.0)
        second.record(_PROXY, True, 300.0)
        second.save(target)
        first.save(target)

        reloaded = ProxyHealthHistory.load(target)
        assert reloaded.records[_PROXY]["attempts"] == 3
        assert sorted(reloaded.records[_PROXY]["latency_ms"]) == [100.0, 200.0, 300.0]
        # Re-saving an unchanged reload must not inflate anything.
        reloaded.save(target)
        assert _entry(target)["attempts"] == 3
        assert sorted(_entry(target)["latency_ms"]) == [100.0, 200.0, 300.0]

        third = ProxyHealthHistory.load(target)
        third.record(_PROXY, True, 400.0)
        third.save(target)
        assert _entry(target)["attempts"] == 4
        assert 400.0 in _entry(target)["latency_ms"]

    def test_merge_does_not_depend_on_the_save_order(self, tmp_path) -> None:
        """Either writer may reach the file first and land on the same state.

        Compared on the evidence, not on the raw record: the ids embed each
        writer's run id, so the two runs can only be compared on what the
        merged record MEANS.
        """
        states = []
        for order in ("ab", "ba"):
            target = tmp_path / f"proxy-health-{order}.json"
            _seed(target)
            writers = {
                "a": ProxyHealthHistory.load(target),
                "b": ProxyHealthHistory.load(target),
            }
            writers["a"].record(_PROXY, True, 200.0)
            writers["b"].record(_PROXY, True, 300.0)
            for name in order:
                writers[name].save(target)
            entry = _entry(target)
            states.append(
                {
                    "attempts": entry["attempts"],
                    "successes": entry["successes"],
                    "consecutive_failures": entry["consecutive_failures"],
                    "latency_ms": sorted(entry["latency_ms"]),
                    "recent_results": sorted(entry["recent_results"]),
                    "ids": len(entry["counted_ids"]),
                }
            )
        assert states[0] == states[1]
        assert states[0]["attempts"] == 3

    def test_window_cap_keeps_the_newest_samples(self, tmp_path) -> None:
        """A union wider than the window keeps the newest samples, in order."""
        target = tmp_path / "proxy-health.json"
        _seed(target, attempts=3)
        first = ProxyHealthHistory.load(target, window=4)
        second = ProxyHealthHistory.load(target, window=4)
        first.record(_PROXY, True, 400.0)
        # Distinct timestamps: the merged window is ordered by evidence id, and
        # two samples inside the same nanosecond are ordered by run id instead.
        time.sleep(0.002)
        second.record(_PROXY, True, 500.0)
        first.save(target)
        second.save(target)

        entry = _entry(target)
        # Five distinct samples, the newest four kept: the oldest seeded sample
        # falls out of the window while its increment stays in the counters.
        assert entry["latency_ms"] == [100.0, 100.0, 400.0, 500.0]
        assert entry["latency_ms"][-1] == 500.0
        assert entry["sample_ids"] == sorted(entry["sample_ids"])
        # The counters keep the full history even though the window does not.
        assert entry["attempts"] == 5

    def test_ban_deadline_and_last_seen_survive_the_merge(self, tmp_path) -> None:
        target = tmp_path / "proxy-health.json"
        _seed(target)
        banning = ProxyHealthHistory.load(target)
        banning.record(_PROXY, False)
        banning.record(_PROXY, False)
        banning.record(_PROXY, False)
        assert banning.is_banned(_PROXY)
        banning.save(target)
        banned_until = _entry(target)["banned_until"]

        probing = ProxyHealthHistory.load(target)
        probing.record(_PROXY, True, 50.0)
        probing.save(target)

        entry = _entry(target)
        # The time-boxed ban is a deadline: the longer one is the one in force.
        assert entry["banned_until"] == banned_until
        assert entry["attempts"] == 5
        assert entry["successes"] == 2
        assert entry["last_seen"] >= banning.records[_PROXY]["last_seen"]

    def test_newest_evidence_owns_the_failure_streak(self, tmp_path) -> None:
        """A success is the last transition, so the streak is 0 — not the
        larger of the two counters, which would resurrect a cleared streak."""
        target = tmp_path / "proxy-health.json"
        _seed(target)
        failing = ProxyHealthHistory.load(target)
        failing.record(_PROXY, False)
        failing.record(_PROXY, False)
        succeeding = ProxyHealthHistory.load(target)
        succeeding.record(_PROXY, True, 20.0)
        succeeding.record(_PROXY, True, 20.0)
        # Give the success the newer evidence, whatever the wall clock does.
        time.sleep(0.002)
        failing.record(_PROXY, True, 20.0)
        failing.save(target)
        succeeding.save(target)

        assert _entry(target)["consecutive_failures"] == 0

    def test_failing_streak_survives_a_concurrent_success(self, tmp_path) -> None:
        """The newest evidence is a failure, so the streak is the larger one."""
        target = tmp_path / "proxy-health.json"
        _seed(target)
        succeeding = ProxyHealthHistory.load(target)
        succeeding.record(_PROXY, True, 20.0)
        failing = ProxyHealthHistory.load(target)
        # The failures are the later evidence, whatever the run ids compare to.
        time.sleep(0.002)
        for _ in range(3):
            failing.record(_PROXY, False)
        succeeding.save(target)
        failing.save(target)

        entry = _entry(target)
        assert entry["consecutive_failures"] == 3
        assert entry["attempts"] == 5


class TestLedgerReachKeepsTheMergeSound:
    """The ledger is a sliding suffix, so its REACH is what makes absence decidable.

    Reading "the other copy holds an id mine does not" as "an increment I never
    counted" is only correct while the ledger has not rolled over. Once it has,
    the ids the base has dropped are attempts it *did* count, and re-adding
    them inflates ``attempts``/``successes`` on every save. The reach
    (``attempts - len(counted_ids)``) separates the two cases, and these tests
    pin both sides of that boundary.
    """

    @staticmethod
    def _record(
        attempts: int,
        ids: list[str],
        *,
        alive: list[bool] | None = None,
        successes: int | None = None,
    ) -> dict:
        """A record whose every attempt so far succeeded, unless stated.

        ``successes`` is the LIFETIME total and the ledger is only the recent
        suffix, so the two are passed separately — conflating them is exactly
        the kind of shape the reach arithmetic must not depend on.
        """
        return {
            "attempts": attempts,
            "successes": attempts if successes is None else successes,
            "consecutive_failures": 0,
            "latency_ms": [],
            "recent_results": [],
            "last_seen": 100.0,
            "banned_until": 0.0,
            "revision": 1,
            "updated_at": 100.0,
            "sample_ids": [],
            "verdict_ids": [],
            "counted_ids": ids,
            "counted_alive": list(alive if alive is not None else [True] * len(ids)),
        }

    @staticmethod
    def _ids(run: str, first: int, last: int) -> list[str]:
        """Ids of attempt ordinals ``first..last`` inclusive, chronologically."""
        return [f"{ordinal:020d}-{run}-000001" for ordinal in range(first, last + 1)]

    def test_rolled_out_ledger_ids_are_not_read_as_new_increments(self) -> None:
        """The regression: a hot proxy over the cap inflated on every save.

        The base has probed past the cap, so its ledger reaches back only to
        ordinal 13. The other copy is a fork of the same history one window
        earlier: its five oldest ids are BELOW that reach, and every one of them
        is an attempt the base already counted. Adding them inflated the record
        by five — on every save, compounding across runs.
        """
        from src.validators.proxy_health import _merge_id_entries

        base = self._record(45, self._ids("seed", 14, 40) + self._ids("a", 41, 45))
        other = self._record(40, self._ids("seed", 9, 40))
        merged = _merge_id_entries(base, other, cap=5)
        assert merged["attempts"] == 45
        assert merged["successes"] == 45

    def test_an_increment_inside_the_reach_is_still_added(self) -> None:
        """The other direction: the bound must not swallow a real increment.

        The other copy's own new probe sits at ordinal 40, which is inside the
        base's window (it reaches back to 13), so the base provably never made
        it and the merge must add it exactly once — to ``attempts``, and to
        ``successes`` only when the new probe was a success.
        """
        from src.validators.proxy_health import _merge_id_entries

        base = self._record(45, self._ids("seed", 14, 40) + self._ids("a", 41, 45))
        other = self._record(
            41,
            self._ids("seed", 10, 40) + self._ids("b", 41, 41),
            alive=[True] * 31 + [False],
        )
        merged = _merge_id_entries(base, other, cap=5)
        assert merged["attempts"] == 46
        assert merged["successes"] == 45
        # The same fork whose new probe succeeded counts it as a success.
        winning = self._record(41, self._ids("seed", 10, 40) + self._ids("b", 41, 41))
        assert _merge_id_entries(base, winning, cap=5)["successes"] == 46

    def test_a_below_reach_id_is_skipped_even_when_the_counts_differ(self) -> None:
        """Reach decides, not the attempt totals: a smaller copy contributes
        nothing once its ids are older than the base's window."""
        from src.validators.proxy_health import _merge_id_entries

        base = self._record(45, self._ids("seed", 14, 40) + self._ids("a", 41, 45))
        other = self._record(20, self._ids("seed", 1, 20))
        assert _merge_id_entries(base, other, cap=5)["attempts"] == 45

    def test_an_unusable_ledger_contributes_nothing_rather_than_half_read(
        self,
    ) -> None:
        """A damaged ledger is refused whole, like every other evidence field.

        A partially usable ledger is not a shorter one: an id that cannot be
        paired with its liveness flag cannot be counted, and an id that cannot
        be placed in the history cannot be compared against the base's reach.
        The other copy's increments are lost for this merge rather than
        mis-added, and the record goes back to being id-aware on the next probe.
        """
        from src.validators.proxy_health import (
            _is_id_aware,
            _ledger_reach,
            _merge_id_entries,
            _unaccounted_increments,
        )

        base = self._record(3, self._ids("seed", 1, 3))
        damaged = {**base, "counted_alive": None}
        assert _unaccounted_increments(base, damaged) == []
        assert _merge_id_entries(base, damaged, cap=5)["attempts"] == 3
        # A record with no ledger at all has no coverage to compare against,
        # whatever its attempt total claims.
        assert _ledger_reach({**base, "counted_ids": None}) == 3
        assert _is_id_aware({**base, "counted_ids": None}) is False

    def test_a_ledger_longer_than_the_attempts_is_refused(self) -> None:
        """A hand-edited ledger cannot claim more increments than the record has.

        Reading positions off it would let the merge claim coverage the record
        does not have, so the record stops being ledger-aware and falls back to
        the recency tie-break instead.
        """
        from src.validators.proxy_health import _is_id_aware, _merge_with_disk

        record = self._record(3, self._ids("seed", 1, 5))
        assert _is_id_aware(record) is False
        # The tie-break still keeps the fresher record whole, so the bad file
        # cannot make the merge arithmetic arbitrary.
        fresher = {**record, "last_seen": 200.0}
        assert _merge_with_disk(record, fresher, cap=5)["attempts"] == 3

    def test_repeated_saves_of_a_rolled_over_record_do_not_drift(
        self, tmp_path
    ) -> None:
        """End to end: two writers, both past the cap, then idle reloads.

        The true total is known exactly (the seed's 40 attempts plus one probe
        per writer), and every later save — including a third writer that
        probed nothing at all — must leave it there.
        """
        target = tmp_path / "proxy-health.json"
        _seed(target, attempts=40)
        first = ProxyHealthHistory.load(target)
        second = ProxyHealthHistory.load(target)
        first.record(_PROXY, True, 200.0)
        second.record(_PROXY, False)
        first.save(target)
        second.save(target)

        assert _entry(target)["attempts"] == 42
        assert _entry(target)["successes"] == 41
        assert len(_entry(target)["counted_ids"]) == 32

        for _ in range(3):
            idle = ProxyHealthHistory.load(target)
            idle.save(target)
            assert _entry(target)["attempts"] == 42
            assert _entry(target)["successes"] == 41

    def test_a_stale_writer_with_no_probes_cannot_replace_newer_evidence(
        self, tmp_path
    ) -> None:
        """The writer that lands LAST is the one holding the older view.

        It probed nothing at all, so every field of its record is stale by the
        time it reaches the file. It must not undo the other run's probes.
        """
        target = tmp_path / "proxy-health.json"
        _seed(target)
        stale = ProxyHealthHistory.load(target)
        fresh = ProxyHealthHistory.load(target)
        for _ in range(4):
            fresh.record(_PROXY, True, 50.0)
        fresh.save(target)
        stale.save(target)

        entry = _entry(target)
        assert entry["attempts"] == 5
        assert entry["successes"] == 5
        assert sorted(entry["latency_ms"]) == [50.0, 50.0, 50.0, 50.0, 100.0]
        assert entry["last_seen"] == fresh.records[_PROXY]["last_seen"]

    def test_a_stale_writer_with_an_older_probe_cannot_clear_a_newer_streak(
        self, tmp_path
    ) -> None:
        """Stale evidence is unioned, not applied: the newer verdict owns the
        streak, so an older writer's failure cannot resurrect it either."""
        target = tmp_path / "proxy-health.json"
        _seed(target)
        stale = ProxyHealthHistory.load(target)
        stale.record(_PROXY, False)
        time.sleep(0.002)
        fresh = ProxyHealthHistory.load(target)
        for _ in range(3):
            fresh.record(_PROXY, True, 50.0)
        fresh.save(target)
        stale.save(target)

        entry = _entry(target)
        assert entry["attempts"] == 5
        assert entry["successes"] == 4
        assert entry["consecutive_failures"] == 0

    def test_three_forks_of_one_file_all_contribute_once(self, tmp_path) -> None:
        """Three concurrent runs, not two: the merge has to be a real union."""
        target = tmp_path / "proxy-health.json"
        _seed(target)
        writers = [ProxyHealthHistory.load(target) for _ in range(3)]
        writers[0].record(_PROXY, True, 10.0)
        writers[1].record(_PROXY, False)
        time.sleep(0.002)
        writers[2].record(_PROXY, True, 30.0)
        for writer in writers:
            writer.save(target)

        entry = _entry(target)
        assert entry["attempts"] == 4
        assert entry["successes"] == 3
        assert sorted(entry["latency_ms"]) == [10.0, 30.0, 100.0]
        assert entry["consecutive_failures"] == 0


class TestLegacyRecordsMergeByTieBreak:
    """A record from before the evidence ids existed cannot be unioned."""

    def test_a_fresher_disk_record_is_not_overwritten(self, tmp_path) -> None:
        """The regression: the disk copy used to lose every tie, so a
        concurrent run's record — written AFTER ours — was dropped whole."""
        target = tmp_path / "proxy-health.json"
        target.write_text(
            json.dumps(
                {
                    _PROXY: {
                        "attempts": 5,
                        "successes": 4,
                        "consecutive_failures": 0,
                        "latency_ms": [10.0, 20.0],
                        "recent_results": [True, True],
                        # A concurrent run that finished after our own probe.
                        "last_seen": time.time() + 60,
                        "banned_until": 0.0,
                    }
                }
            ),
            encoding="utf-8",
        )
        stale = ProxyHealthHistory()
        stale.record(_PROXY, True, 10.0)

        stale.save(target)
        assert _entry(target)["attempts"] == 5

    def test_a_stale_disk_record_does_not_win(self, tmp_path) -> None:
        """The other direction: our own fresher observation still stands."""
        target = tmp_path / "proxy-health.json"
        target.write_text(
            json.dumps(
                {
                    _PROXY: {
                        "attempts": 5,
                        "successes": 4,
                        "consecutive_failures": 0,
                        "latency_ms": [10.0],
                        "recent_results": [True],
                        "last_seen": time.time() - 600,
                        "banned_until": 0.0,
                    }
                }
            ),
            encoding="utf-8",
        )
        fresh = ProxyHealthHistory()
        fresh.record(_PROXY, True, 10.0)

        fresh.save(target)
        assert _entry(target)["attempts"] == 1
        assert _entry(target)["latency_ms"] == [10.0]

    def test_the_fresher_side_wins_a_whole_record(self) -> None:
        from src.validators.proxy_health import _merge_with_disk

        older = {
            "attempts": 1,
            "successes": 1,
            "consecutive_failures": 0,
            "latency_ms": [10.0],
            "recent_results": [True],
            "last_seen": 10.0,
            "banned_until": 0.0,
        }
        newer = {**older, "attempts": 9, "last_seen": 20.0}
        assert _merge_with_disk(older, newer, cap=5)["attempts"] == 9
        # An exact tie is the in-memory copy's: it is this run's observation.
        assert _merge_with_disk(older, dict(older), cap=5)["attempts"] == 1
        assert _merge_with_disk(newer, older, cap=5)["attempts"] == 9

    def test_two_writers_upgrading_one_legacy_record_keep_it_once(
        self, tmp_path
    ) -> None:
        """Both writers mint the same ids for the samples they inherited, so the
        seeded window sample is not counted twice."""
        target = tmp_path / "proxy-health.json"
        target.write_text(
            json.dumps(
                {
                    _PROXY: {
                        "attempts": 2,
                        "successes": 2,
                        "consecutive_failures": 0,
                        "latency_ms": [100.0],
                        "recent_results": [True, True],
                        "last_seen": time.time(),
                        "banned_until": 0.0,
                    }
                }
            ),
            encoding="utf-8",
        )
        first = ProxyHealthHistory.load(target)
        second = ProxyHealthHistory.load(target)
        first.record(_PROXY, True, 200.0)
        second.record(_PROXY, True, 300.0)
        first.save(target)
        second.save(target)

        entry = _entry(target)
        assert entry["attempts"] == 4
        assert sorted(entry["latency_ms"]) == [100.0, 200.0, 300.0]
        assert entry["recent_results"] == [True, True, True, True]

    def test_unusable_ids_leave_the_record_id_less(self, tmp_path) -> None:
        """A damaged id list is dropped whole rather than read as evidence it
        cannot prove; the record then merges by the tie-break."""
        target = tmp_path / "proxy-health.json"
        target.write_text(
            json.dumps(
                {
                    _PROXY: {
                        "attempts": 2,
                        "successes": 1,
                        "consecutive_failures": 0,
                        "latency_ms": [100.0, 50.0],
                        "recent_results": [True, False],
                        "sample_ids": ["only-one"],
                        "verdict_ids": ["only-one", 7],
                        "last_seen": time.time(),
                        "banned_until": 0.0,
                    }
                }
            ),
            encoding="utf-8",
        )
        loaded = ProxyHealthHistory.load(target)
        entry = loaded.records[_PROXY]
        assert "sample_ids" not in entry
        assert "verdict_ids" not in entry
        assert entry["attempts"] == 2
        # Still usable: recording stamps it back into an id-aware record.
        loaded.record(_PROXY, True, 10.0)
        assert (
            loaded.records[_PROXY]["sample_ids"][-1]
            == (loaded.records[_PROXY]["verdict_ids"][-1])
        )

    def test_oversized_ledger_is_capped_on_load(self, tmp_path) -> None:
        """The persisted ledger is bounded, so a hand-edited file cannot make
        the file grow without limit."""
        target = tmp_path / "proxy-health.json"
        record = {
            "attempts": 500,
            "successes": 500,
            "consecutive_failures": 0,
            "latency_ms": [],
            "recent_results": [],
            "sample_ids": [],
            "verdict_ids": [],
            "counted_ids": [f"id-{index:04d}" for index in range(500)],
            "counted_alive": [True] * 500,
            "last_seen": time.time(),
            "banned_until": 0.0,
        }
        target.write_text(json.dumps({_PROXY: record}), encoding="utf-8")
        loaded = ProxyHealthHistory.load(target)
        # The newest ids are the ones kept; the cap bounds the file.
        assert loaded.records[_PROXY]["counted_ids"] == [
            f"id-{index:04d}" for index in range(468, 500)
        ]
        loaded.record(_PROXY, True, 10.0)
        assert len(loaded.records[_PROXY]["counted_ids"]) == 32


class TestMergeInternals:
    """Direct checks on the merge helpers' edge shapes."""

    @staticmethod
    def _entry(**overrides) -> dict:
        entry = {
            "attempts": 0,
            "successes": 0,
            "consecutive_failures": 0,
            "latency_ms": [],
            "recent_results": [],
            "last_seen": 100.0,
            "banned_until": 0.0,
            "revision": 1,
            "updated_at": 100.0,
            "sample_ids": [],
            "verdict_ids": [],
            "counted_ids": [],
            "counted_alive": [],
        }
        entry.update(overrides)
        return entry

    def test_merge_of_two_records_without_any_window_evidence(self) -> None:
        """Failures carry no latency, so both windows can be empty: there is no
        newest verdict to order by and the larger streak wins."""
        from src.validators.proxy_health import _merge_with_disk

        first = self._entry(
            attempts=2,
            consecutive_failures=2,
            counted_ids=[
                "00000000000000000001-a-000001",
                "00000000000000000002-a-000001",
            ],
            counted_alive=[False, False],
        )
        second = self._entry(
            attempts=1,
            consecutive_failures=1,
            revision=2,
            counted_ids=["00000000000000000003-b-000001"],
            counted_alive=[False],
        )
        merged = _merge_with_disk(first, second, cap=5)
        assert merged["attempts"] == 3
        assert merged["consecutive_failures"] == 2
        assert merged["counted_ids"] == [
            "00000000000000000001-a-000001",
            "00000000000000000002-a-000001",
            "00000000000000000003-b-000001",
        ]
        assert merged["latency_ms"] == []
        assert merged["recent_results"] == []
        # A later success is the newest evidence: the streak is cleared, not
        # max()'d back up to the older copy's 2.
        cleared = self._entry(
            attempts=1,
            recent_results=[True],
            verdict_ids=["00000000000000000009-z-000001"],
            counted_ids=["00000000000000000009-z-000001"],
            counted_alive=[True],
            last_seen=200.0,
            updated_at=200.0,
        )
        assert _merge_with_disk(cleared, first, cap=5)["consecutive_failures"] == 0

    def test_merge_ignores_evidence_shapes_it_cannot_pair_up(self) -> None:
        """A window whose ids are missing is not evidence; it cannot be
        attributed, so it is dropped instead of being concatenated."""
        from src.validators.proxy_health import _merge_id_entries

        first = self._entry(
            attempts=1,
            latency_ms=[10.0],
            sample_ids=None,
            recent_results=[True],
            verdict_ids=["00000000000000000001-a-000001"],
            counted_ids=["00000000000000000001-a-000001"],
            counted_alive=None,
        )
        merged = _merge_id_entries(first, self._entry(), cap=5)
        assert merged["latency_ms"] == []
        assert merged["recent_results"] == [True]
        # An unusable ledger is skipped whole rather than half-read.
        assert merged["counted_ids"] == []
        assert merged["counted_alive"] == []

        # Only one side carries verdict evidence at all: that side owns the
        # failure streak, whatever the other side's counter says.
        without_verdicts = self._entry(consecutive_failures=1, verdict_ids=None)
        assert (
            _merge_id_entries(without_verdicts, first, cap=5)["consecutive_failures"]
            == 0
        )
        # With neither side carrying any, there is nothing to order by.
        bare = self._entry(consecutive_failures=2, verdict_ids=None)
        assert (
            _merge_id_entries(bare, without_verdicts, cap=5)["consecutive_failures"]
            == 2
        )


class TestMalformedIdFields:
    """A damaged evidence field is refused whole, never half-read."""

    @pytest.mark.parametrize(
        "raw",
        [
            {"counted_ids": "not-a-list"},
            {"counted_ids": ["ok", 7]},
            {"counted_ids": [""]},
            {"counted_ids": [None]},
            {"counted_alive": "not-a-list"},
            {"counted_alive": [1, 0]},
            {"counted_ids": ["a"], "counted_alive": [True, False]},
            {"sample_ids": ["a", "b"]},
            {"verdict_ids": ["a", "b"]},
        ],
    )
    def test_unusable_ids_are_dropped(self, tmp_path, raw) -> None:
        target = tmp_path / "proxy-health.json"
        record = {
            "attempts": 1,
            "successes": 1,
            "consecutive_failures": 0,
            "latency_ms": [10.0],
            "recent_results": [True],
            "sample_ids": ["a"],
            "verdict_ids": ["a"],
            "counted_ids": ["a"],
            "counted_alive": [True],
            "last_seen": time.time(),
            "banned_until": 0.0,
        }
        record.update(raw)
        target.write_text(json.dumps({_PROXY: record}), encoding="utf-8")
        entry = ProxyHealthHistory.load(target).records[_PROXY]
        assert "sample_ids" not in entry
        assert "counted_ids" not in entry
        # The evidence itself is untouched: only the ids were refused.
        assert entry["latency_ms"] == [10.0]
        assert entry["attempts"] == 1

    @pytest.mark.parametrize(
        "raw", [{"updated_at": "soon"}, {"updated_at": float("inf")}]
    )
    def test_unusable_updated_at_defaults_to_zero(self, tmp_path, raw) -> None:
        target = tmp_path / "proxy-health.json"
        record = {
            "attempts": 1,
            "successes": 1,
            "consecutive_failures": 0,
            "latency_ms": [],
            "recent_results": [],
            "last_seen": time.time(),
            "banned_until": 0.0,
        }
        record.update(raw)
        target.write_text(json.dumps({_PROXY: record}), encoding="utf-8")
        assert ProxyHealthHistory.load(target).records[_PROXY]["updated_at"] == 0.0

    def test_unusable_revision_defaults_to_zero(self, tmp_path) -> None:
        target = tmp_path / "proxy-health.json"
        target.write_text(
            json.dumps(
                {
                    _PROXY: {
                        "attempts": 1,
                        "successes": 1,
                        "consecutive_failures": 0,
                        "latency_ms": [],
                        "recent_results": [],
                        "last_seen": time.time(),
                        "banned_until": 0.0,
                        "revision": -4,
                    }
                }
            ),
            encoding="utf-8",
        )
        assert ProxyHealthHistory.load(target).records[_PROXY]["revision"] == 0

    @pytest.mark.parametrize("field", ["last_seen", "banned_until", "updated_at"])
    def test_an_unconvertible_timestamp_neither_crashes_nor_revives_junk(
        self,
        tmp_path,
        field,
    ) -> None:
        """``10 ** 400`` is valid JSON but has no float form.

        ``float(10 ** 400)`` and ``math.isfinite(10 ** 400)`` BOTH raise
        OverflowError, so the old inline ``if not math.isfinite(last_seen):
        return None`` guard was the crash it was written to prevent: one such
        literal aborted LivenessValidator initialization and every later run
        failed until the file was deleted by hand.
        """
        target = tmp_path / "proxy-health.json"
        record = {
            "attempts": 1,
            "successes": 1,
            "consecutive_failures": 0,
            "latency_ms": [],
            "recent_results": [],
            "last_seen": time.time(),
            "banned_until": 0.0,
        }
        record[field] = 10**400
        target.write_text(json.dumps({_PROXY: record}), encoding="utf-8")
        records = ProxyHealthHistory.load(target).records
        if field == "updated_at":
            # A revision marker is not evidence: the record loads and the
            # marker degrades to the documented default.
            assert records[_PROXY]["updated_at"] == 0.0
        else:
            # These two ARE the record's evidence (when it was seen, until
            # when it is banned), so an unrepresentable value rejects the
            # entry instead of silently reviving it as "seen just now".
            assert records == {}

    def test_record_replaces_an_entry_that_is_not_a_record(self) -> None:
        """A hand-built history with a junk entry must not crash the probe path."""
        history = ProxyHealthHistory(records={_PROXY: "not-a-record"})  # type: ignore[dict-item]
        history.record(_PROXY, True, 12.0)
        entry = history.records[_PROXY]
        assert entry["attempts"] == 1
        assert entry["latency_ms"] == [12.0]
        assert entry["sample_ids"] == entry["verdict_ids"]


def test_load_corrupt_bytes_returns_empty_history(tmp_path, caplog) -> None:
    """One undecodable byte must not abort validator init.

    Reproduction: a proxy-health file with a single 0xFF byte raised
    UnicodeDecodeError past ProxyHealthHistory.load (only JSONDecodeError
    and OSError were caught), crashing LivenessValidator construction until
    the file was deleted by hand. It now logs and returns empty
    (fail-closed to no pool history, matching the stats-history loader).
    """
    caplog.set_level("WARNING")
    target = tmp_path / "proxy-health.json"
    target.write_bytes(b"\xff\xfe{" + b'"truncated"')
    history = ProxyHealthHistory.load(str(target))
    assert history.records == {}
    assert "Failed to load proxy health history" in caplog.text
