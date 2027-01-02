"""Offline regression cases for recent publications and conservative refreshes."""

from __future__ import annotations

import base64
import json
import subprocess
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

from src.notify import report, telegram
from src.parsers.base import Config
from src.publisher.github import PublishOutcome
from src.scheduler import publication_history as history
from src.scheduler.publication_history import PublicationHistory
from src.scheduler.runner import PipelineRunner
from src.scheduler.stages.liveness_stages import _no_verdict_reasons, _store_probe_stats
from src.utils.paths import resolve_safe_output_path

BLACK = "output/subscription-blacklist.txt"
MAIN = "output/subscription.txt"
SUMMARY = "output/run-summary.json"
OK = {"lists": {"blacklist": {"xray_checked": 20}}}
BAD = {"lists": {"blacklist": {"xray_checked": 12, "xray_no_verdict": 66}}}


def _file(*links: str) -> bytes:
    return base64.b64encode("\n".join(links).encode())


def _history(tmp_path, monkeypatch, *, shallow=False, age=5):
    (tmp_path / ".git").mkdir(exist_ok=True)
    now = int(time.time())

    def git(root, *args):
        assert root == tmp_path
        if args[0] == "rev-parse":
            return (
                (b"true" if shallow else b"false")
                if args[1].startswith("--")
                else b"abcdef"
            )
        if args[0] == "log":
            return f"abcd {now - age} aaaa\naaaa {now - 100} bbbb\nbbbb {now - 49 * 3600} cccc".encode()
        if args[1] == "-s":
            return b"100"
        if args[-1].endswith(SUMMARY):
            return json.dumps(
                {
                    "continuity": {
                        "blacklist": {"file": BLACK, "recent_counts": [10, 30]}
                    }
                }
            ).encode()
        if args[-1].startswith("aaaa:"):
            return _file("vless://second", "vless://old")
        return _file("vless://first", "vless://second", "bad line")

    monkeypatch.setattr(history, "_git", git)
    return PublicationHistory.load(
        tmp_path,
        {"blacklist": BLACK, "combined": MAIN, "other": "../secret"},
        SUMMARY,
        reserve_hours=48,
        stale_hours=6,
    )


def test_reserve_is_bounded_deduplicated_and_private(tmp_path, monkeypatch):
    h = _history(tmp_path, monkeypatch)
    assert list(h.files) == ["blacklist", "combined"]
    assert h.files["blacklist"]["previous_count"] == 2
    assert len(h.sources) == 1
    assert h.sources[0].files == [(BLACK, "vless://first\nvless://second\nvless://old")]
    assert h.sources[0].name == "published-history-blacklist"
    assert "://" not in json.dumps(h.files)
    assert h.evaluate({"blacklist": {"count": 12}}, OK, 10) == set()
    assert h.files["blacklist"]["recent_counts"] == [10, 30, 12]
    monkeypatch.setattr(history, "_MAX_LINKS", 1)
    assert _history(tmp_path, monkeypatch).sources[0].files == [
        (BLACK, "vless://first")
    ]
    assert not _history(tmp_path, monkeypatch, age=49 * 3600).sources
    assert not _history(tmp_path, monkeypatch, age=-3600).sources


def test_shallow_or_invalid_history_never_revives_links(tmp_path, monkeypatch):
    assert not PublicationHistory.load(
        tmp_path, {}, SUMMARY, reserve_hours=48, stale_hours=6
    ).files
    (tmp_path / ".git").mkdir()

    def load():
        return PublicationHistory.load(
            tmp_path, {"blacklist": BLACK}, SUMMARY, reserve_hours=48, stale_hours=6
        )

    monkeypatch.setattr(history, "_git", lambda *a: (_ for _ in ()).throw(OSError()))
    assert not load().files

    def git(root, *args):
        if args[0] == "rev-parse":
            return b"true"
        if args[0] == "log":
            return b"abcd 123456"
        if args[1] == "-s":
            return b"4"
        return _file("vless://placeholder")

    monkeypatch.setattr(history, "_git", git)
    h = load()
    assert h.files["blacklist"]["previous_count"] == 1
    assert not h.sources and "previous_at" not in h.files["blacklist"]
    monkeypatch.setattr(history, "_MAX_BYTES", 2)
    assert not load().files


def _run(n, validation, previous=None):
    h = PublicationHistory(
        files={"blacklist": {"file": BLACK, "previous_count": 50, "previous_at": 33}},
        _previous=previous or {},
    )
    return h, h.evaluate({"blacklist": {"count": n}}, validation, 10)


def test_drop_requires_two_reliable_runs_against_same_file():
    first, held = _run(15, OK)
    assert held == {BLACK}
    second, held = _run(16, OK, first.files)
    assert not held and second.files["blacklist"]["drop_confirmed"]
    retry, held = _run(16, BAD, first.files)
    assert held and not retry.files["blacklist"]["confirmable"]
    assert _run(16, OK, retry.files)[1] == {BLACK}
    assert not _run(25, OK)[1]
    assert not _run(43, OK)[1]
    assert not _run(65, OK)[1]
    assert not _run(3, OK)[1]  # handled by the existing absolute floor
    first.files["blacklist"]["previous_at"] = 45
    assert _run(16, OK, first.files)[1] == {BLACK}


def test_guard_runs_before_publish_keeps_metadata(tmp_path, monkeypatch):
    runner = PipelineRunner()
    runner.project_root = tmp_path
    runner._history = PublicationHistory(
        files={"combined": {"file": MAIN, "previous_count": 50}}
    )
    runner._output_stats = {"combined": {"file": MAIN, "count": 15}}
    runner._liveness_stats = OK
    monkeypatch.setattr(runner, "_validate_publish_plan", lambda plan: None)
    monkeypatch.setattr(
        runner, "_filter_empty_subscription_slices", lambda files, _: files
    )
    monkeypatch.setattr(
        runner, "_filter_below_floor_subscription_slices", lambda files, _: files
    )
    plan = runner._make_publish_plan([MAIN, BLACK, SUMMARY], MAIN, combined_count=15)
    assert plan.paths == [SUMMARY]
    assert plan.withheld == [MAIN, BLACK]
    assert runner._history.files["combined"]["drop_held"]


async def test_full_reserve_always_flows_into_pipeline(monkeypatch, tmp_path):
    runner = PipelineRunner()
    h = _history(tmp_path, monkeypatch)
    monkeypatch.setattr(runner, "_read_history", lambda path, full: h)
    monkeypatch.setattr(runner, "_fetch_sources", AsyncMock(return_value=[]))
    pipeline = AsyncMock(return_value=1)
    monkeypatch.setattr(runner, "_pipeline", pipeline)
    assert await runner.run() == 1
    assert pipeline.await_args.args[0] == h.sources
    assert not pipeline.await_args.args[2]


def test_history_obeys_strict_validation_and_fast_mode(monkeypatch):
    runner = PipelineRunner()
    seen = []

    def capture(root, paths, summary_path, *, reserve_hours, stale_hours):
        seen.append(reserve_hours)
        assert stale_hours == 6
        assert paths["blacklist"] == BLACK
        return PublicationHistory()

    monkeypatch.setattr(PublicationHistory, "load", capture)
    runner._read_history(MAIN, True)
    runner._read_history(MAIN, False)
    runner.settings["validator"]["xray_required"] = False
    runner._read_history(MAIN, True)
    assert seen == [48, 0, 0]


def test_report_1827_withheld_and_unknown(monkeypatch):
    now = int(time.time())
    summary = {
        "outputs": {
            "blacklist": {"file": BLACK, "count": 0},
            "whitelist": {"count": 48},
            "mix": {"count": 48},
        },
        "publish": {"state": "published", "withheld": [BLACK]},
        "validation": {"status": "ok", "xray_enabled": True, **BAD},
        "continuity": {
            "blacklist": {
                "file": BLACK,
                "previous_count": 15,
                "previous_at": now - 7 * 3600,
                "stale_hours": 6,
            }
        },
    }
    text = telegram._format_subscriptions_section(summary, MAIN)
    assert "в прежнем файле: 15" in text and "⚠️ возраст файла: 7 ч" in text
    assert "актуальность не подтверждена" in text
    assert "без результата 66" in report._format_validation_section(summary)
    summary["publish"]["withheld"].append("output/subscription-mix.txt")
    assert report._mix_label(summary) == "Mix"
    summary["continuity"]["blacklist"] = {"file": BLACK, "drop_held": True}
    assert "нужна повторная проверка" in telegram._format_subscriptions_section(
        summary, MAIN
    )
    summary["validation"]["lists"] = {"blacklist": {"xray_no_verdict": 5}}
    assert "без результата 5" in report._format_validation_section(summary)
    summary["publish"]["no_publish"] = True
    assert not telegram._held(summary, "blacklist")


def test_git_reader_on_real_local_repository(tmp_path):
    def command(*args):
        subprocess.run(
            ["git", *args], cwd=tmp_path, check=True, capture_output=True, timeout=15
        )

    command("init")
    (tmp_path / "output").mkdir()
    (tmp_path / BLACK).write_bytes(_file("vless://demo"))
    command("add", "--", BLACK)
    command(
        "-c",
        "user.name=test",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "fixture",
    )
    (tmp_path / BLACK).write_text("not the released version", encoding="utf8")
    h = PublicationHistory.load(
        tmp_path, {"blacklist": BLACK}, SUMMARY, reserve_hours=48, stale_hours=6
    )
    assert h.files["blacklist"]["previous_count"] == 1
    assert h.sources[0].files == [(BLACK, "vless://demo")]


def test_corrupt_summary_and_empty_reserve_batch_are_ignored(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    now = int(time.time())

    def git(root, *args):
        if args[0] == "rev-parse":
            return b"false" if args[1].startswith("--") else b"abcdef"
        if args[0] == "log":
            return f"abcd {now - 60} 0000\nbbbb {now - 120} 1111".encode()
        if args[1] == "-s":
            return b"100"
        if args[-1].endswith(SUMMARY):
            return b"{not-json"
        if args[-1].startswith("abcdef:"):
            return _file("vless://current")
        if args[-1].startswith("bbbb:"):
            return _file()
        raise AssertionError(args)

    monkeypatch.setattr(history, "_git", git)
    h = PublicationHistory.load(
        tmp_path, {"blacklist": BLACK}, SUMMARY, reserve_hours=48, stale_hours=6
    )
    assert h.files["blacklist"]["previous_count"] == 1
    assert h.files["blacklist"]["reserve_candidates"] == 1
    assert len(h.sources) == 1
    assert h.sources[0].files == [(BLACK, "vless://current")]


def test_finalize_tracks_refreshed_files_and_ages(monkeypatch):
    now = 1_800_000_000
    h = PublicationHistory(
        files={
            "combined": {"file": MAIN, "previous_at": now - 3600, "stale_hours": 2},
            "blacklist": {
                "file": BLACK,
                "previous_at": now - 3 * 3600,
                "stale_hours": 2,
            },
            "whitelist": {
                "file": "output/subscription-whitelist.txt",
                "previous_at": None,
            },
            "mix": {
                "file": "output/subscription-mix.txt",
                "previous_at": now - 7 * 3600,
            },
        }
    )
    h.finalize(
        SimpleNamespace(changed=["output\\subscription.txt", "output/locations/x"]),
        now=now,
    )
    combined = h.files["combined"]
    assert combined["updated_this_run"] is True
    assert combined["published_at"] == now
    assert combined["age_minutes"] == 0
    assert combined["stale"] is False
    assert combined["age_known"] is True
    blacklist = h.files["blacklist"]
    assert blacklist["updated_this_run"] is False
    assert "published_at" not in blacklist
    assert blacklist["age_minutes"] == 180
    assert blacklist["stale"] is True
    assert blacklist["age_known"] is True
    whitelist = h.files["whitelist"]
    assert whitelist["age_minutes"] is None
    assert whitelist["stale"] is False
    assert whitelist["age_known"] is False
    mix = h.files["mix"]
    assert mix["age_minutes"] == 420
    assert mix["stale"] is True

    h.finalize(SimpleNamespace(changed="not-a-list"), now=now + 60)
    combined = h.files["combined"]
    assert combined["updated_this_run"] is False
    assert "published_at" not in combined
    assert combined["age_minutes"] == 61
    assert combined["stale"] is False
    assert combined["age_known"] is True


def test_summary_continuity_and_finalize_after_publish():
    runner = PipelineRunner()
    now = int(time.time())
    runner._history = PublicationHistory(
        files={
            "combined": {
                "file": MAIN,
                "previous_count": 48,
                "previous_at": now - 3600,
                "stale_hours": 6,
            },
            "blacklist": {
                "file": BLACK,
                "previous_count": 15,
                "previous_at": now - 8 * 3600,
                "stale_hours": 6,
            },
        }
    )
    summary = runner._write_run_summary("ok")
    assert summary is not None
    path = resolve_safe_output_path(summary)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["continuity"]["blacklist"]["previous_count"] == 15
    outcome = PublishOutcome(
        requested=True,
        succeeded=True,
        published=[MAIN],
        changed=[MAIN],
    )
    assert runner._rewrite_summary_publish(summary, outcome) is True
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["continuity"]["combined"]["updated_this_run"] is True
    assert payload["continuity"]["combined"]["age_minutes"] == 0
    assert payload["continuity"]["blacklist"]["stale"] is True
    assert "previous_at" in payload["continuity"]["blacklist"]


def test_report_lists_no_verdict_reasons():
    summary = {
        "validation": {
            "status": "ok",
            "xray_enabled": True,
            "lists": {
                "blacklist": {
                    "xray_checked": 5,
                    "xray_no_verdict": 3,
                    "xray_no_verdict_reasons": {
                        "timeout": 2,
                        "dns": "1",
                        "": 3,
                        "zero": 0,
                        "neg": -1,
                        "bad": "x",
                    },
                    "singbox_no_verdict": 2,
                    "singbox_no_verdict_reasons": "not-a-dict",
                },
            },
        }
    }
    text = report._format_validation_section(summary)
    assert "без результата 5" in text
    assert "причины: timeout 2, dns 1" in text
    summary["validation"]["lists"]["blacklist"]["singbox_no_verdict_reasons"] = {
        "timeout": 1,
        "startup": 1,
        "budget": 1,
        "port": 1,
    }
    text = report._format_validation_section(summary)
    assert "причины: timeout 3, budget 1, dns 1, port 1" in text


def test_telegram_continuity_age_and_stale_notice():
    now = 1_800_000_000
    assert (
        telegram._continuity_age_minutes(
            {"updated_this_run": True, "age_minutes": 5}, now
        )
        == 5
    )
    assert (
        telegram._continuity_age_minutes(
            {"previous_at": "bad", "age_minutes": "bad"}, now
        )
        is None
    )
    assert (
        telegram._continuity_age_minutes(
            {"updated_this_run": True, "published_at": "bad", "age_minutes": 5},
            now,
        )
        is None
    )
    assert (
        telegram._continuity_age_minutes(
            {"updated_this_run": True, "published_at": now - 600}, now
        )
        == 10
    )
    assert telegram._continuity_age_minutes({"published_at": now - 600}, now) is None
    summary = {
        "outputs": {"whitelist": {"file": "output/subscription-whitelist.txt"}},
        "publish": {"state": "published", "withheld": []},
        "continuity": {
            "whitelist": {
                "file": "output/subscription-whitelist.txt",
                "stale_hours": 2,
                "age_minutes": 30,
            }
        },
    }
    assert telegram._stale_file_notice(summary, "whitelist", "Whitelist") == ""
    summary["continuity"]["whitelist"]["age_minutes"] = 180
    notice = telegram._stale_file_notice(summary, "whitelist", "Whitelist")
    assert "Whitelist" in notice and "3 ч 0 мин" in notice
    summary["outputs"]["whitelist"] = {
        "file": "output/subscription-whitelist.txt",
        "count": 5,
        "countries": {"DE": 5},
    }
    text = telegram._format_subscriptions_section(summary, MAIN)
    assert "<b>Whitelist</b>: 5" in text
    assert "опубликованный файл не обновлялся 3 ч 0 мин" in text


def test_telegram_headline_for_held_subscriptions(tmp_path, monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123456789:ABCDEFGHIJKLMNOPQRST")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "-100123")
    sent: list[str] = []

    def fake_send(_token, _chat_id, text):
        sent.append(text)
        return True

    monkeypatch.setattr(telegram, "_send_report", fake_send)
    summary_path = tmp_path / "summary.json"
    base = {
        "outputs": {
            "combined": {"file": MAIN, "count": 15, "countries": {"DE": 15}},
            "blacklist": {"file": BLACK, "count": 15, "countries": {"DE": 15}},
        },
        "publish": {
            "requested": True,
            "succeeded": True,
            "state": "published",
            "changed": [MAIN],
            "published": [MAIN],
            "withheld": [BLACK],
        },
    }
    summary_path.write_text(json.dumps(base), encoding="utf-8")
    assert (
        telegram._send_notification(
            15,
            "DE",
            MAIN,
            str(summary_path),
            publish_state=None,
            settings_path=None,
        )
        is True
    )
    assert "Подписка обновлена частично" in sent[-1]
    assert "Конфигураций в общей подписке" in sent[-1]
    base["publish"]["state"] = "metadata_only"
    base["publish"]["metadata_only"] = True
    summary_path.write_text(json.dumps(base), encoding="utf-8")
    assert (
        telegram._send_notification(
            15,
            "DE",
            MAIN,
            str(summary_path),
            publish_state=None,
            settings_path=None,
        )
        is True
    )
    assert "Подписка удержана, обновлены только метаданные" in sent[-1]


def test_probe_stats_helpers():
    target = {}
    _store_probe_stats(target, "xray", {})
    assert target == {}
    stats = {
        "attempts": 2,
        "attempt_results": {"dead": 1},
        "recovered_after_inconclusive": 1,
        "no_verdict_reasons": {"dns": 1},
        "ignored": 5,
    }
    _store_probe_stats(target, "xray", stats)
    assert target == {
        "xray_attempts": 2,
        "xray_attempt_results": {"dead": 1},
        "xray_recovered_after_inconclusive": 1,
        "xray_no_verdict_reasons": {"dns": 1},
    }
    configs = [
        Config("vless", "93.184.216.34", 443, "x", xray_was_checked=True),
        Config("vless", "93.184.216.35", 443, "x", xray_no_verdict_reason="dns"),
        Config("vless", "93.184.216.36", 443, "x", xray_no_verdict_reason=""),
        Config("vless", "93.184.216.37", 443, "x"),
    ]
    assert _no_verdict_reasons(configs) == {"dns": 1, "unknown": 2}
