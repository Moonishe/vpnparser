"""Telegram Bot API calls for a persistent subscription report."""

import io
import json
from urllib.error import HTTPError

import pytest

from src.notify import report, telegram

_TOKEN = "123456789:ABCDEFGHIJKLMNOPQRST"
_CHAT = "-100123"


@pytest.fixture
def api(monkeypatch):
    calls = []
    answers = []
    monkeypatch.setenv("TELEGRAM_EDIT_REPORT", "1")
    monkeypatch.delenv("TELEGRAM_REPORT_MESSAGE_ID", raising=False)

    def request(req, timeout):
        calls.append((req.full_url.rsplit("/", 1)[-1], json.loads(req.data)))
        answer = answers.pop(0)
        if isinstance(answer, str):
            raise HTTPError(
                req.full_url,
                400,
                "Bad Request",
                {},
                io.BytesIO(json.dumps({"description": answer}).encode()),
            )
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(json.dumps({"ok": True, "result": answer}).encode())

    monkeypatch.setattr(telegram, "_open_url", request)
    return calls, answers


def test_verified_updates_send_new_messages_without_replacing_report(
    api, monkeypatch, caplog
):
    calls, answers = api
    caplog.set_level("INFO")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", _TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", _CHAT)
    monkeypatch.setenv("TELEGRAM_REPORT_MESSAGE_ID", "51")
    monkeypatch.setenv("TELEGRAM_EDIT_REPORT", "0")
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/project")
    monkeypatch.setattr(telegram, "_previous_published_lines", lambda _: set())
    monkeypatch.setattr(
        telegram,
        "_load_run_summary",
        lambda _: {"generated_at": "2027-01-01T13:20:00+03:00"},
    )
    answers.extend([{"message_id": 52}, {"message_id": 53}])
    for count in (24, 25):
        assert telegram.send_notification(count, publish_state="published")
        method, payload = calls[-1]
        assert method == "sendMessage"
        assert "message_id" not in payload
        assert "01.01 10:20 UTC" in payload["text"]
        assert f"Конфигураций в общей подписке: <b>{count}</b>" in payload["text"]
        for suffix in ("", "-blacklist", "-whitelist", "-mix"):
            assert f"/output/subscription{suffix}.txt" in payload["text"]
    assert len(calls) == 2
    assert "action=send message_id=53" in caplog.text
    assert not telegram.resolve_safe_output_path(telegram._REPORT_STATE_FILE).exists()


@pytest.mark.parametrize("combined_published", [False, True])
def test_report_delta_follows_published_combined_file(
    api, monkeypatch: pytest.MonkeyPatch, combined_published: bool
) -> None:
    calls, answers = api
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", _TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", _CHAT)
    monkeypatch.setenv("TELEGRAM_REPORT_MESSAGE_ID", "51")
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/project")
    monkeypatch.setattr("sys.argv", ["telegram.py", "--configs", "1"])
    monkeypatch.setattr(telegram, "_previous_published_lines", lambda _: {"a://old"})
    combined = "output/subscription.txt"
    metadata = "output/run-summary.json"
    summary = {
        "outputs": {"combined": {"file": combined, "count": 1}},
        "publish": {
            "requested": True,
            "succeeded": True,
            "state": "published" if combined_published else "metadata_only",
            "metadata_only": not combined_published,
            "published": [metadata, combined] if combined_published else [metadata],
            "withheld": [] if combined_published else [combined],
        },
    }
    path = telegram.resolve_safe_output_path(metadata)
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(summary), encoding="utf-8")
    telegram.resolve_safe_output_path(combined).write_text("a://new", encoding="utf-8")
    answers.append({"message_id": 51})

    assert telegram.main() == 0
    [(method, payload)] = calls
    assert method == "editMessageText"
    assert payload["message_id"] == 51
    assert ("новых 1" in payload["text"]) is combined_published
    assert ("убрано 1" in payload["text"]) is combined_published


def test_report_sends_once_and_edits_same_message(api, caplog):
    calls, answers = api
    caplog.set_level("INFO")
    answers.extend([{"message_id": 34}, {"message_id": 34}])
    assert telegram._send_report(_TOKEN, _CHAT, "<b>First</b>")
    assert telegram._send_report(_TOKEN, _CHAT, "<b>Second</b>")
    assert [method for method, _ in calls] == ["sendMessage", "editMessageText"]
    assert calls[1][1]["message_id"] == 34
    assert calls[1][1]["link_preview_options"] == {"is_disabled": True}
    assert "action=send message_id=34" in caplog.text
    assert "action=edit message_id=34" in caplog.text
    state = telegram.resolve_safe_output_path(telegram._REPORT_STATE_FILE)
    assert _CHAT not in state.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("answer", "expected_success", "methods"),
    [
        ("Bad Request: message is not modified", True, ["editMessageText"]),
        (
            "Bad Request: message to edit not found",
            True,
            ["editMessageText", "sendMessage"],
        ),
        ("Bad Request: message can't be edited", False, ["editMessageText"]),
        (TimeoutError(), False, ["editMessageText"]),
    ],
)
def test_seeded_report_only_replaces_a_missing_message(
    api, monkeypatch, answer, expected_success, methods
):
    calls, answers = api
    monkeypatch.setenv("TELEGRAM_REPORT_MESSAGE_ID", "51")
    answers.extend([answer, {"message_id": 52}])
    assert telegram._send_report(_TOKEN, _CHAT, "Update") is expected_success
    assert [method for method, _ in calls] == methods
    assert calls[0][1]["message_id"] == 51


def test_saved_id_is_scoped_to_chat(api):
    calls, answers = api
    answers.extend([{"message_id": 34}, {"message_id": 99}])
    assert telegram._send_report(_TOKEN, _CHAT, "First")
    assert telegram._send_report(_TOKEN, "-100321", "Second")
    assert [method for method, _ in calls] == ["sendMessage", "sendMessage"]


def test_report_rejects_invalid_state_or_seed(api, monkeypatch):
    calls, _ = api
    path = telegram.resolve_safe_output_path(telegram._REPORT_STATE_FILE)
    path.write_text("{", encoding="utf-8")
    assert not telegram._send_report(_TOKEN, _CHAT, "First")
    path.unlink()
    monkeypatch.setenv("TELEGRAM_REPORT_MESSAGE_ID", "0")
    assert not telegram._send_report(_TOKEN, _CHAT, "First")
    assert not calls


def test_new_report_requires_api_message_id_and_writable_state(api, monkeypatch):
    calls, answers = api
    answers.extend([{}, {"message_id": 34}])
    assert not telegram._send_report(_TOKEN, _CHAT, "First")

    def fail(*args):
        raise OSError

    monkeypatch.setattr(telegram, "write_text_atomic", fail)
    assert not telegram._send_report(_TOKEN, _CHAT, "First")
    assert [method for method, _ in calls] == ["sendMessage", "sendMessage"]


def test_report_rejects_unsuccessful_api_response(api, monkeypatch):
    monkeypatch.setattr(
        telegram, "_open_url", lambda req, timeout: io.BytesIO(b'{"ok": false}')
    )
    assert not telegram._send_report(_TOKEN, _CHAT, "Report")
    assert not telegram.resolve_safe_output_path(telegram._REPORT_STATE_FILE).exists()


def test_manual_import_reports_scope(monkeypatch):
    for invalid in (None, {}, {"validated_count": True}, {"validated_count": 0}):
        assert report._format_manual_import_check({"manual_import": invalid}) == ""
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", _TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", _CHAT)
    monkeypatch.delenv("TELEGRAM_EDIT_REPORT", raising=False)
    monkeypatch.setattr(
        telegram,
        "_load_run_summary",
        lambda _: {
            "generated_at": "2026-12-31T17:42:01+07:00",
            "manual_import": {"validated_count": 7},
        },
    )
    monkeypatch.setattr(telegram, "_previous_published_lines", lambda _: set())
    replies = []
    monkeypatch.setattr(
        telegram, "_send_telegram", lambda *args: not replies.append(args)
    )
    assert telegram.send_notification(24, publish_state="published")
    assert "добавлено <b>7</b> проверенных" in replies[0][-1]
    assert "в этот прогон не входили" in replies[0][-1]
    assert "31.12 10:42 UTC" in replies[0][-1]
