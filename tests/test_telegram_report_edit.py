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
