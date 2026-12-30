"""Tests for src.main — _setup_logging and the encoding-safe log handler.

We patch ``setLevel`` on the specific ``httpx`` and ``httpcore`` loggers rather
than replacing ``logging.getLogger`` globally, so pytest's logging
infrastructure (which calls ``logging.getLogger()`` for the root logger during
session teardown) is not disrupted.
"""

from __future__ import annotations

import codecs
import io
import logging
import re
import time

from src.main import (
    _EncodingSafeStreamHandler,
    _setup_logging,
    _status_summary_file,
)
from src.scheduler.runner import _UTC_SUMMARY_TIME_FORMAT


def test_setup_logging_verbose(monkeypatch) -> None:
    """_setup_logging(True): httpx/httpcore at INFO level (lines 31-44)."""
    levels: list[int] = []

    monkeypatch.setattr(logging, "basicConfig", lambda **kw: None)

    httpx_logger = logging.getLogger("httpx")
    httpcore_logger = logging.getLogger("httpcore")

    monkeypatch.setattr(httpx_logger, "setLevel", lambda level: levels.append(level))
    monkeypatch.setattr(httpcore_logger, "setLevel", lambda level: levels.append(level))

    _setup_logging(True)
    assert len(levels) == 2, f"expected 2 setLevel calls, got {len(levels)}"
    assert levels[0] == logging.INFO
    assert levels[1] == logging.INFO


def test_setup_logging_not_verbose(monkeypatch) -> None:
    """_setup_logging(False): httpx/httpcore at WARNING level (lines 31-44)."""
    levels: list[int] = []

    monkeypatch.setattr(logging, "basicConfig", lambda **kw: None)

    httpx_logger = logging.getLogger("httpx")
    httpcore_logger = logging.getLogger("httpcore")

    monkeypatch.setattr(httpx_logger, "setLevel", lambda level: levels.append(level))
    monkeypatch.setattr(httpcore_logger, "setLevel", lambda level: levels.append(level))

    _setup_logging(False)
    assert len(levels) == 2, f"expected 2 setLevel calls, got {len(levels)}"
    assert levels[0] == logging.WARNING
    assert levels[1] == logging.WARNING


# --- log timestamps share the run's clock ----------------------------------


def test_log_timestamps_are_utc_and_share_the_summary_format(monkeypatch) -> None:
    """A log line must be comparable with the summary of the same run.

    The run summary's ``generated_at`` and the publish commit message already
    carry an explicit UTC stamp — the summary used ``gmtime`` and the commit
    message local time, so a runner in UTC-5 committed a timestamp five hours
    ahead of its own summary. The log lines were left on the host's local clock,
    which put the same split back: an operator reading a log next to the summary
    it describes saw two different times for one run, and had no way to tell a
    five-hour-old run from a five-hour-future one. The format is the summary's
    own, so there is exactly one spelling of it.
    """
    monkeypatch.setattr(logging, "basicConfig", lambda **kw: None)
    _setup_logging(False)
    root = logging.getLogger()
    try:
        assert root.handlers, "_setup_logging installed no handler"
        formatter = root.handlers[0].formatter
        assert formatter is not None
        # The clock is a class attribute, not a constructor argument: this is
        # the only way logging.Formatter takes one.
        assert formatter.converter is time.gmtime, (
            "log timestamps would be in the host's local timezone"
        )
        assert formatter.datefmt == _UTC_SUMMARY_TIME_FORMAT
        assert _UTC_SUMMARY_TIME_FORMAT.endswith("Z"), (
            "an unlabelled timestamp is ambiguous; the Z is the whole point"
        )
    finally:
        root.handlers = []


def test_formatted_log_line_carries_a_utc_stamp(monkeypatch) -> None:
    """The stamp is really UTC, and it is really the shape it claims to be."""
    monkeypatch.setattr(logging, "basicConfig", lambda **kw: None)
    _setup_logging(False)
    root = logging.getLogger()
    try:
        record = logging.LogRecord(
            "src.main",
            logging.INFO,
            "p",
            1,
            "hello",
            None,
            None,
        )
        record.created = 1750000000.0  # a fixed instant: no clock involved
        line = root.handlers[0].format(record)
    finally:
        root.handlers = []
    stamp = line.split(" ", 1)[0]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", stamp), line
    assert stamp == time.strftime(_UTC_SUMMARY_TIME_FORMAT, time.gmtime(1750000000.0))
    assert (
        stamp
        != time.strftime(
            _UTC_SUMMARY_TIME_FORMAT,
            time.localtime(1750000000.0),
        )
        or time.timezone == 0
    ), "the stamp is not actually converted to UTC"


# --- _EncodingSafeStreamHandler --------------------------------------------


class _LegacyConsoleStream:
    """Stream that accepts only what its code page can encode.

    This is how a Windows console behaves: writing a character the active code
    page cannot represent raises ``UnicodeEncodeError``. An unusable codec name
    degrades to ASCII, so a handler that guesses the wrong codec loses the
    record instead of writing a degraded one.
    """

    def __init__(self, encoding: str | None) -> None:
        self.encoding = encoding
        self.written: list[str] = []

    def _codec(self) -> str:
        try:
            codecs.lookup(self.encoding or "")
        except LookupError:
            return "ascii"
        assert self.encoding is not None
        return self.encoding

    def write(self, text: str) -> int:
        text.encode(self._codec())  # raises UnicodeEncodeError like the console
        self.written.append(text)
        return len(text)

    def flush(self) -> None:
        return None


def _emit(stream: _LegacyConsoleStream, message: str) -> None:
    handler = _EncodingSafeStreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.emit(logging.LogRecord("t", logging.INFO, "p", 1, message, None, None))


def test_handler_ascii_message_written_unchanged() -> None:
    """The happy path writes the formatted record as-is."""
    stream = _LegacyConsoleStream("cp437")
    _emit(stream, "plain ascii")
    assert stream.written == ["plain ascii\n"]


def test_handler_falls_back_to_stream_encoding() -> None:
    """On an English console (cp437) the record must still be written.

    Re-encoding through a hardcoded cp1251 kept the Cyrillic characters, so the
    second write raised again and the record disappeared from the log.
    """
    stream = _LegacyConsoleStream("cp437")
    _emit(stream, "Кириллица в логе")
    assert stream.written, "record was dropped instead of being downgraded"
    assert "?" in stream.written[0]


def test_handler_downgrades_chars_missing_from_cp1251() -> None:
    """Emoji on a cp1251 console are replaced, not dropped."""
    stream = _LegacyConsoleStream("cp1251")
    _emit(stream, "готово 🎉")
    assert stream.written
    assert "?" in stream.written[0]


def test_handler_survives_unknown_stream_encoding() -> None:
    """An unusable codec name on the stream falls back to ASCII."""
    stream = _LegacyConsoleStream("definitely-not-a-codec")
    _emit(stream, "Кириллица")
    assert stream.written == ["?" * len("Кириллица") + "\n"]


def test_handler_writes_to_stream_without_encoding_attribute() -> None:
    """A stream with no ``encoding`` attribute (e.g. StringIO) still works."""
    stream = io.StringIO()
    handler = _EncodingSafeStreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.emit(logging.LogRecord("t", logging.INFO, "p", 1, "Юникод", None, None))
    assert stream.getvalue() == "Юникод\n"


def test_handler_routes_write_failure_to_handle_error(monkeypatch) -> None:
    """A non-encoding stream failure surfaces via handleError (lines 78-79).

    Only ``UnicodeEncodeError`` gets the downgrade retry; any other write
    failure (a closed or broken console stream) must go through the standard
    handler-error path instead of killing the logging call.
    """

    class _BrokenStream:
        encoding = "utf-8"

        def write(self, text: str) -> int:
            raise OSError("console gone")

        def flush(self) -> None:
            return None

    handler = _EncodingSafeStreamHandler(_BrokenStream())  # type: ignore[arg-type]
    handler.setFormatter(logging.Formatter("%(message)s"))
    errors: list[logging.LogRecord] = []
    monkeypatch.setattr(handler, "handleError", errors.append)
    handler.emit(logging.LogRecord("t", logging.INFO, "p", 1, "msg", None, None))
    assert len(errors) == 1


def test_status_summary_file_prefers_written_path() -> None:
    """The notifier reads the path this run actually wrote (line 201)."""
    from types import SimpleNamespace

    runner = SimpleNamespace(_last_summary_path="output/run-summary.json")
    assert _status_summary_file(runner) == "output/run-summary.json"
