"""Tests for the CLI entry point in src/main.py.

Covers argparse parsing, the --run/--publish/--notify flags, and every exit
code path (2 no-action, 0 success/zero, 1 crash/import-error, 3 failed
publish, 130 interrupt), plus the --continuous backoff loop.
PipelineRunner is replaced with an inline fake so no real pipeline runs.
"""

from __future__ import annotations

import runpy
import sys

import pytest

import src.main as main_module
from src.main import EXIT_PUBLISH_FAILED, _build_parser, main
from src.publisher.github import PublishOutcome


def _parse(argv: list[str]):
    return _build_parser().parse_args(argv)


# --- argparse parsing ------------------------------------------------------


def test_build_parser_defaults() -> None:
    args = _parse(["--run"])
    assert args.run is True
    assert args.publish is False
    assert args.notify is False
    assert args.verbose is False
    assert args.settings == "config/settings.yaml"
    assert args.sources == "config/sources.json"
    assert args.output is None


def test_build_parser_all_flags() -> None:
    args = _parse(["--run", "--publish", "--notify", "-v", "--output", "out.txt"])
    assert args.run is True
    assert args.publish is True
    assert args.notify is True
    assert args.verbose is True
    assert args.output == "out.txt"


def test_build_parser_no_run_flag() -> None:
    args = _parse([])
    assert args.run is False
    assert args.publish is False


# --- main() exit-code paths ------------------------------------------------


class _FakeRunner:
    """Stand-in for PipelineRunner that records calls and returns a set count."""

    def __init__(self, settings_path="", sources_path="", github_token=None) -> None:
        self.settings_path = settings_path
        self.sources_path = sources_path
        self.github_token = github_token
        self.settings = {"publisher": {"status_output_file": "output/run-summary.json"}}
        self.run_calls: list[tuple[str, bool]] = []
        self.run_return: int = 5
        self.run_exc: BaseException | None = None
        # Mirrors PipelineRunner: False until a publish actually succeeds.
        self._publish_ok: bool = False
        # Mirrors PipelineRunner: a PublishOutcome once the publish ran.
        self._publish_outcome: object = None

    async def run(self, output_file, publish) -> int:
        self.run_calls.append((output_file, publish))
        if self.run_exc is not None:
            raise self.run_exc
        return self.run_return


def _stub_main(monkeypatch, argv: list[str], runner: _FakeRunner) -> _FakeRunner:
    """Wire up argv + a factory returning the fake runner + no-op logging/dotenv."""
    monkeypatch.setattr(sys, "argv", ["main.py", *argv])
    monkeypatch.setattr(main_module, "load_dotenv_if_available", lambda: True)
    monkeypatch.setattr(main_module, "_setup_logging", lambda verbose: None)

    # PipelineRunner is replaced with a callable that stores args on the
    # pre-configured fake instance, so main() gets the same object we set up.
    def _fake_runner(*a, **kw):
        runner.settings_path = kw.get("settings_path", "")
        runner.sources_path = kw.get("sources_path", "")
        runner.github_token = kw.get("github_token")
        return runner

    monkeypatch.setattr("src.scheduler.runner.PipelineRunner", _fake_runner)
    return runner


def test_main_no_action_returns_2(monkeypatch) -> None:
    monkeypatch.setattr(sys, "argv", ["main.py"])
    monkeypatch.setattr(main_module, "load_dotenv_if_available", lambda: True)
    monkeypatch.setattr(main_module, "_setup_logging", lambda verbose: None)
    assert main() == 2


def test_main_publish_without_run_returns_2(monkeypatch) -> None:
    monkeypatch.setattr(sys, "argv", ["main.py", "--publish"])
    monkeypatch.setattr(main_module, "load_dotenv_if_available", lambda: True)
    monkeypatch.setattr(main_module, "_setup_logging", lambda verbose: None)
    assert main() == 2


def test_main_run_success_returns_0(monkeypatch) -> None:
    runner = _stub_main(monkeypatch, ["--run"], _FakeRunner())
    runner.run_return = 7
    assert main() == 0
    assert runner.run_calls == [("output/subscription.txt", False)]


def test_main_run_zero_configs_returns_0(monkeypatch) -> None:
    runner = _stub_main(monkeypatch, ["--run"], _FakeRunner())
    runner.run_return = 0
    assert main() == 0


def test_main_run_crash_returns_1(monkeypatch) -> None:
    runner = _stub_main(monkeypatch, ["--run"], _FakeRunner())
    runner.run_exc = RuntimeError("boom")
    assert main() == 1


def test_main_run_keyboard_interrupt_returns_130(monkeypatch) -> None:
    runner = _stub_main(monkeypatch, ["--run"], _FakeRunner())
    runner.run_exc = KeyboardInterrupt()
    assert main() == 130


def test_main_publish_without_token_warns_but_runs(monkeypatch) -> None:
    """The pipeline still runs, but the skipped publish is not a green exit."""
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    runner = _stub_main(monkeypatch, ["--run", "--publish"], _FakeRunner())
    runner.run_return = 3
    assert main() == EXIT_PUBLISH_FAILED
    assert runner.run_calls == [("output/subscription.txt", True)]
    assert runner.github_token is None


def test_main_publish_with_token_passes_token(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret")
    runner = _stub_main(monkeypatch, ["--run", "--publish"], _FakeRunner())
    runner.run_return = 3
    runner._publish_ok = True
    assert main() == 0
    assert runner.github_token == "ghp_secret"


def test_main_publish_failure_returns_nonzero(monkeypatch) -> None:
    """A recoverable publish failure (401/409/network) must not exit 0."""
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_expired")
    runner = _stub_main(monkeypatch, ["--run", "--publish"], _FakeRunner())
    runner.run_return = 42
    runner._publish_ok = False
    assert main() == EXIT_PUBLISH_FAILED


@pytest.mark.parametrize("continuous", [False, True])
def test_main_reports_partial_publish_without_listing_paths(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, continuous: bool
) -> None:
    argv = ["--run", "--publish", "--notify"]
    if continuous:
        argv.append("--continuous")
    runner = _stub_main(monkeypatch, argv, _FakeRunner())
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_valid")
    monkeypatch.setattr(
        main_module.time, "sleep", lambda _: pytest.fail("unexpected retry")
    )
    states: list[object] = []

    def notify(**kwargs: object) -> bool:
        states.append(kwargs["publish_state"])
        return True

    monkeypatch.setattr("src.notify.telegram.send_notification", notify)
    runner._publish_outcome = PublishOutcome(
        requested=True,
        published=["private/list.txt", "private/summary.json"],
        failed_paths=["private/summary.json"],
    )
    assert main() == EXIT_PUBLISH_FAILED
    assert len(runner.run_calls) == 1
    assert states == ["failed"]
    assert "2 file(s) were already published" in caplog.text
    assert "final run-summary sync" in caplog.text
    assert "publish.published" in caplog.text
    assert "publish.failed_paths" in caplog.text
    assert "private/" not in caplog.text
    assert "stale" not in caplog.text
    assert "fix credentials" not in caplog.text


def test_main_publish_with_zero_configs_returns_0(monkeypatch) -> None:
    """An empty run with a successful publish must not fail.

    PipelineRunner._finish_empty_run() withholds empty subscriptions but can
    still publish metadata successfully.
    """
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_valid")
    runner = _stub_main(monkeypatch, ["--run", "--publish"], _FakeRunner())
    runner.run_return = 0
    runner._publish_ok = True
    assert main() == 0
    assert runner.run_calls == [("output/subscription.txt", True)]


def test_main_publish_with_zero_configs_failed_publish_returns_3(
    monkeypatch, caplog
) -> None:
    """An empty run whose publish failed must NOT exit 0.

    The previous, non-empty subscription stays live in the repository, so a
    green CI on top of a broken publish would mask the incident.
    """
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_valid")
    runner = _stub_main(monkeypatch, ["--run", "--publish"], _FakeRunner())
    caplog.set_level("INFO")
    runner.run_return = 0
    runner._publish_ok = False
    runner._publish_outcome = PublishOutcome(
        requested=True, failed_paths=["private/summary.json"], metadata_only=True
    )
    monkeypatch.setattr(runner, "_last_summary_path", None, raising=False)
    assert main() == EXIT_PUBLISH_FAILED
    assert "Publish or final run-summary sync failed" in caplog.text
    assert "already published" not in caplog.text
    assert "metadata" not in caplog.text
    assert "local run summary" not in caplog.text
    assert "private/" not in caplog.text
    assert "stale" not in caplog.text


def test_main_publish_with_zero_configs_logs_publish_note(monkeypatch, caplog) -> None:
    """The operator is told the publisher ran, instead of a silent exit."""
    caplog.set_level("INFO")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_valid")
    runner = _stub_main(monkeypatch, ["--run", "--publish"], _FakeRunner())
    runner.run_return = 0
    runner._publish_ok = True
    assert main() == 0
    assert "no subscription artifact was published" in caplog.text


def test_main_publish_with_zero_configs_reports_the_withheld_artifacts(
    monkeypatch, caplog
) -> None:
    """The note names what was withheld instead of claiming the run published.

    An empty run's placeholders are withheld unconditionally, so telling the
    operator the "artifacts were handed to the publisher" was untrue: the
    publish carries metadata only.
    """
    caplog.set_level("INFO")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_valid")
    runner = _stub_main(monkeypatch, ["--run", "--publish"], _FakeRunner())
    runner.run_return = 0
    runner._publish_ok = True
    runner._publish_outcome = PublishOutcome(
        requested=True,
        succeeded=True,
        withheld=["output/subscription.txt", "output/subscription-mix.txt"],
        metadata_only=True,
    )
    assert main() == 0
    assert "2 subscription artifact(s) withheld" in caplog.text
    assert "handed to the publisher" not in caplog.text


def test_main_success_without_publish_ignores_publish_flag_state(monkeypatch) -> None:
    """Without --publish the runner's publish state cannot affect the code."""
    runner = _stub_main(monkeypatch, ["--run"], _FakeRunner())
    runner.run_return = 4
    runner._publish_ok = False
    assert main() == 0


def test_main_notify_calls_send_notification(monkeypatch) -> None:
    runner = _stub_main(monkeypatch, ["--run", "--notify"], _FakeRunner())
    runner.run_return = 9
    captured: dict[str, object] = {}

    def fake_send(*, configs_count, subscription_file, status_file, **_kwargs) -> bool:
        captured["count"] = configs_count
        captured["sub"] = subscription_file
        captured["status"] = status_file
        return True

    monkeypatch.setattr("src.notify.telegram.send_notification", fake_send)
    assert main() == 0
    assert captured == {
        "count": 9,
        "sub": "output/subscription.txt",
        "status": "output/run-summary.json",
    }


def test_main_notify_runs_on_empty_pipeline(monkeypatch) -> None:
    """A run that produced nothing is exactly the run to be told about.

    The notification used to live inside ``if count > 0``, so a pipeline that
    zeroed every subscription (unreadable sources.json, every mirror down)
    stayed silent in Telegram while also exiting 0.
    """
    runner = _stub_main(monkeypatch, ["--run", "--notify"], _FakeRunner())
    runner.run_return = 0
    captured: dict[str, object] = {}

    def fake_send(*, configs_count, subscription_file, status_file, **_kwargs) -> bool:
        captured["count"] = configs_count
        return True

    monkeypatch.setattr("src.notify.telegram.send_notification", fake_send)
    assert main() == 0
    assert captured == {"count": 0}


def test_main_notify_without_status_setting_sends_no_status_file(monkeypatch) -> None:
    """No ``status_output_file`` means no summary was written by this run.

    Falling back to the literal ``output/run-summary.json`` made the notifier
    report the counts of whatever previous run had left that file behind.
    """
    runner = _stub_main(monkeypatch, ["--run", "--notify"], _FakeRunner())
    runner.run_return = 4
    runner.settings = {"publisher": {"output_file": "output/subscription.txt"}}
    captured: dict[str, object] = {}

    def fake_send(*, configs_count, subscription_file, status_file, **_kwargs) -> bool:
        captured["status"] = status_file
        return True

    monkeypatch.setattr("src.notify.telegram.send_notification", fake_send)
    assert main() == 0
    assert captured["status"] == ""


def test_main_notify_survives_settings_without_publisher_section(monkeypatch) -> None:
    """A settings file with no publisher section must not break notifying."""
    runner = _stub_main(monkeypatch, ["--run", "--notify"], _FakeRunner())
    runner.run_return = 4
    runner.settings = {"publisher": None}
    captured: dict[str, object] = {}

    def fake_send(*, configs_count, subscription_file, status_file, **_kwargs) -> bool:
        captured["status"] = status_file
        return True

    monkeypatch.setattr("src.notify.telegram.send_notification", fake_send)
    assert main() == 0
    assert captured["status"] == ""


def test_main_notify_failure_is_logged_not_fatal(monkeypatch, caplog) -> None:
    runner = _stub_main(monkeypatch, ["--run", "--notify"], _FakeRunner())
    runner.run_return = 9

    def fake_send(**_kwargs) -> bool:
        raise RuntimeError("telegram down")

    monkeypatch.setattr("src.notify.telegram.send_notification", fake_send)
    assert main() == 0
    assert "Telegram notification failed: RuntimeError" in caplog.text
    assert "telegram down" not in caplog.text


def test_main_notify_status_file_from_settings(monkeypatch) -> None:
    """The notifier gets the status path configured in settings."""
    runner = _stub_main(monkeypatch, ["--run", "--notify"], _FakeRunner())
    runner.run_return = 2
    runner.settings = {"publisher": {"status_output_file": "output/custom.json"}}
    captured: dict[str, object] = {}

    def fake_send(*, configs_count, subscription_file, status_file, **_kwargs) -> bool:
        captured["status"] = status_file
        return True

    monkeypatch.setattr("src.notify.telegram.send_notification", fake_send)
    assert main() == 0
    assert captured["status"] == "output/custom.json"


# --- crash notification -----------------------------------------------------


def test_main_crash_with_notify_sends_crash_notification(monkeypatch) -> None:
    """A --notify run that crashes mid-pipeline must still alert Telegram.

    A crash produces no run summary, so the regular notification cannot fire;
    without the crash alert every crash stayed invisible in --continuous mode.
    """
    monkeypatch.setattr(sys, "argv", ["main.py", "--run", "--notify"])
    monkeypatch.setattr(main_module, "load_dotenv_if_available", lambda: True)
    monkeypatch.setattr(main_module, "_setup_logging", lambda verbose: None)

    def crashing_run_once(args, github_token, logger):
        raise RuntimeError("pipeline exploded")

    monkeypatch.setattr(main_module, "_run_once", crashing_run_once)
    captured: dict[str, object] = {}

    def fake_crash(message: str, **_kwargs) -> bool:
        captured["message"] = message
        return True

    monkeypatch.setattr("src.notify.telegram.send_crash_notification", fake_crash)
    assert main() == 1
    assert "pipeline exploded" in str(captured["message"])


def test_main_crash_notification_failure_is_not_fatal(monkeypatch, caplog) -> None:
    """A broken Telegram must not change the crash exit code."""
    monkeypatch.setattr(sys, "argv", ["main.py", "--run", "--notify"])
    monkeypatch.setattr(main_module, "load_dotenv_if_available", lambda: True)
    monkeypatch.setattr(main_module, "_setup_logging", lambda verbose: None)

    def crashing_run_once(args, github_token, logger):
        raise RuntimeError("pipeline exploded")

    monkeypatch.setattr(main_module, "_run_once", crashing_run_once)

    def broken_crash(_message: str, **_kwargs: object) -> bool:
        raise RuntimeError("telegram down")

    monkeypatch.setattr("src.notify.telegram.send_crash_notification", broken_crash)
    assert main() == 1
    assert "Telegram crash notification failed: RuntimeError" in caplog.text
    assert "telegram down" not in caplog.text


# --- --revalidate-published -------------------------------------------------


def test_main_revalidate_published_uses_rerun(monkeypatch) -> None:
    """--revalidate-published drives rerun_published, not run()."""

    class _RevalRunner(_FakeRunner):
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(*args, **kwargs)  # type: ignore[arg-type]
            self.rerun_calls: list[tuple[str, bool]] = []
            self.rerun_return: int = 6

        async def rerun_published(self, output_file, publish) -> int:
            self.rerun_calls.append((output_file, publish))
            return self.rerun_return

    monkeypatch.setenv("GITHUB_TOKEN", "ghp_valid")
    runner = _stub_main(
        monkeypatch, ["--revalidate-published", "--publish"], _RevalRunner()
    )
    runner._publish_ok = True
    assert main() == 0
    assert runner.rerun_calls == [("output/subscription.txt", True)]
    assert runner.run_calls == []


# --- --continuous loop -----------------------------------------------------


def _stub_continuous(monkeypatch, behaviours: list[object]):
    """Wire main() for --continuous with a scripted _run_once and fake sleep.

    Each item in ``behaviours`` is either an exception to raise or the
    ``(count, publish_ok)`` tuple to return. Returns the call counter and the
    list of recorded sleep durations (no test ever really sleeps).
    """
    monkeypatch.setattr(sys, "argv", ["main.py", "--run", "--continuous"])
    monkeypatch.setattr(main_module, "load_dotenv_if_available", lambda: True)
    monkeypatch.setattr(main_module, "_setup_logging", lambda verbose: None)

    calls = {"n": 0}

    def fake_run_once(args, github_token, logger):
        calls["n"] += 1
        behaviour = behaviours.pop(0)
        if isinstance(behaviour, BaseException):
            raise behaviour
        return behaviour

    monkeypatch.setattr(main_module, "_run_once", fake_run_once)

    slept: list[float] = []
    monkeypatch.setattr(main_module.time, "sleep", lambda secs: slept.append(secs))
    return calls, slept


def test_continuous_backs_off_after_failed_runs(monkeypatch) -> None:
    """A crashing run must not restart instantly — the delay grows."""
    calls, slept = _stub_continuous(
        monkeypatch,
        [RuntimeError("boom"), RuntimeError("boom"), KeyboardInterrupt()],
    )
    assert main() == 130
    assert calls["n"] == 3
    assert slept == [5.0, 10.0]


def test_continuous_backoff_is_capped(monkeypatch) -> None:
    """The growing delay stops at _CONTINUOUS_BACKOFF_MAX."""
    monkeypatch.setattr(main_module, "_CONTINUOUS_BACKOFF_MAX", 6.0)
    _calls, slept = _stub_continuous(
        monkeypatch,
        [
            RuntimeError("boom"),
            RuntimeError("boom"),
            RuntimeError("boom"),
            KeyboardInterrupt(),
        ],
    )
    assert main() == 130
    assert slept == [5.0, 6.0, 6.0]


def test_continuous_successful_run_pauses_between_runs(monkeypatch) -> None:
    """Successful runs pause too: a fast mode restarting immediately
    busy-looped sources (and, with --publish, the GitHub API) at full
    speed. A full ~2h run barely notices the few seconds."""
    _calls, slept = _stub_continuous(
        monkeypatch,
        [(5, True), (7, True), KeyboardInterrupt()],
    )
    assert main() == 130
    assert slept == [5.0, 5.0]


def test_continuous_backoff_resets_after_success(monkeypatch) -> None:
    """A successful run clears the accumulated backoff (then pauses too)."""
    _calls, slept = _stub_continuous(
        monkeypatch,
        [
            RuntimeError("boom"),
            RuntimeError("boom"),
            (5, True),
            RuntimeError("boom"),
            KeyboardInterrupt(),
        ],
    )
    assert main() == 130
    assert slept == [5.0, 10.0, 5.0, 5.0]


def test_continuous_backs_off_after_empty_runs(monkeypatch) -> None:
    """A run that writes 0 configs must not restart at full speed.

    Regression: a broken/unreachable sources.json makes the pipeline exit 0
    with nothing written in milliseconds. The loop only backed off on a
    non-zero exit, so it span at dozens of complete runs per second — every one
    of them rewriting the whole output set, and with --publish hammering the
    GitHub API until abuse detection tripped.
    """
    calls, slept = _stub_continuous(
        monkeypatch,
        [(0, True), (0, True), KeyboardInterrupt()],
    )
    assert main() == 130
    assert calls["n"] == 3
    assert slept == [5.0, 10.0]


def test_continuous_backoff_resets_after_a_productive_run(monkeypatch) -> None:
    """Configs written again clears the backoff accumulated by empty runs."""
    _calls, slept = _stub_continuous(
        monkeypatch,
        [(0, True), (0, True), (9, True), (0, True), KeyboardInterrupt()],
    )
    assert main() == 130
    assert slept == [5.0, 10.0, 5.0, 5.0]


def test_continuous_interrupt_between_runs_exits_130(monkeypatch) -> None:
    """Ctrl-C while waiting between runs exits cleanly instead of a traceback."""

    def interrupting_sleep(_secs):
        raise KeyboardInterrupt

    calls, _slept = _stub_continuous(monkeypatch, [RuntimeError("boom")])
    monkeypatch.setattr(main_module.time, "sleep", interrupting_sleep)
    assert main() == 130
    assert calls["n"] == 1


def test_help_does_not_import_pipeline_dependencies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "argv", ["main.py", "--help"])
    monkeypatch.setitem(sys.modules, "src.scheduler.runner", None)
    monkeypatch.setitem(sys.modules, "src.sources.manager", None)
    monkeypatch.setattr("src.env.load_dotenv_if_available", lambda: True)
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(main_module.__file__, run_name="__main__")
    assert exc.value.code == 0


def test_main_runner_import_error_returns_1(monkeypatch) -> None:
    monkeypatch.setattr(sys, "argv", ["main.py", "--run"])
    monkeypatch.setattr(main_module, "load_dotenv_if_available", lambda: True)
    monkeypatch.setattr(main_module, "_setup_logging", lambda verbose: None)
    monkeypatch.delattr("src.scheduler.runner.PipelineRunner", raising=False)
    assert main() == 1


def test_run_modes_are_mutually_exclusive() -> None:
    with pytest.raises(SystemExit) as exc:
        _parse(["--run", "--revalidate-published"])
    assert exc.value.code == 2


def test_default_output_comes_from_publisher_settings(monkeypatch) -> None:
    runner = _stub_main(monkeypatch, ["--run"], _FakeRunner())
    runner.settings = {"publisher": {"output_file": "custom/subscription.txt"}}
    assert main() == 0
    assert runner.run_calls == [("custom/subscription.txt", False)]


def test_explicit_output_overrides_publisher_default(monkeypatch) -> None:
    runner = _stub_main(
        monkeypatch,
        ["--run", "--output", "explicit.txt"],
        _FakeRunner(),
    )
    runner.settings = {"publisher": {"output_file": "custom/subscription.txt"}}
    assert main() == 0
    assert runner.run_calls == [("explicit.txt", False)]


@pytest.mark.parametrize("blank", ["", " ", "\t", "\n  "])
def test_blank_output_is_rejected_before_the_pipeline_runs(
    monkeypatch, caplog, blank: str
) -> None:
    """``--output ""`` is a usage error, not a two-hour run ending in OSError.

    A shell variable that expanded to nothing (or a blank CI matrix value) used
    to travel the whole pipeline and only surfaced at the very end, as an
    OSError from the final file replace, after every source was fetched and
    probed.
    """
    caplog.set_level("ERROR")
    runner = _stub_main(monkeypatch, ["--run", "--output", blank], _FakeRunner())
    assert main() == 64
    assert runner.run_calls == []
    assert "--output requires a non-empty path" in caplog.text


def test_output_uses_the_same_path_as_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _stub_main(
        monkeypatch, ["--run", "--output", "  file.txt  "], _FakeRunner()
    )
    assert main() == 0
    assert runner.run_calls == [("file.txt", False)]


def test_output_stat_failure_is_a_usage_error(monkeypatch: pytest.MonkeyPatch) -> None:
    class InaccessiblePath:
        def is_dir(self) -> bool:
            raise PermissionError

    runner = _stub_main(monkeypatch, ["--run", "--output", "file.txt"], _FakeRunner())
    monkeypatch.setattr(
        main_module, "resolve_safe_output_path", lambda _: InaccessiblePath()
    )
    assert main() == main_module.EXIT_USAGE
    assert runner.run_calls == []


def test_blank_output_is_rejected_for_the_fast_track_run(monkeypatch) -> None:
    """The same guard covers --revalidate-published, which shares the entry."""

    class _RevalRunner(_FakeRunner):
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(*args, **kwargs)  # type: ignore[arg-type]
            self.rerun_calls: list[tuple[str, bool]] = []

        async def rerun_published(self, output_file, publish) -> int:
            self.rerun_calls.append((output_file, publish))
            return 0

    runner = _stub_main(
        monkeypatch, ["--revalidate-published", "--output", ""], _RevalRunner()
    )
    assert main() == 64
    assert runner.rerun_calls == []


def test_runner_rejects_a_blank_output_path(tmp_path) -> None:
    """The runner itself refuses it too, so no entry point can run on one."""
    from src.scheduler.runner import PipelineRunner

    runner = PipelineRunner.__new__(PipelineRunner)
    with pytest.raises(ValueError, match="output file path is empty"):
        PipelineRunner._select_output_file(runner, "   ")  # type: ignore[arg-type]


def test_main_logs_all_publish_states(monkeypatch) -> None:
    for state in ("unchanged", "metadata_only", "no_publish"):
        runner = _stub_main(monkeypatch, ["--run", "--publish"], _FakeRunner())
        runner.run_return = 1
        runner._publish_ok = True
        runner._publish_outcome = PublishOutcome(
            requested=True,
            succeeded=True,
            changed=["x"] if state == "published" else [],
            metadata_only=state == "metadata_only",
            no_publish=state == "no_publish",
        )
        if state == "unchanged":
            runner._publish_outcome = PublishOutcome(
                requested=True,
                succeeded=True,
                unchanged=["x"],
            )
        assert main() == 0


def test_main_parser_usage_and_verbose_crash_branches(monkeypatch) -> None:
    class _UsageParser:
        def parse_args(self):
            raise SystemExit(2)

    monkeypatch.setattr(main_module, "_build_parser", lambda: _UsageParser())
    monkeypatch.setattr(main_module, "load_dotenv_if_available", lambda: True)
    monkeypatch.setattr(main_module, "_setup_logging", lambda verbose: None)
    assert main() == 64

    monkeypatch.setattr(main_module, "_build_parser", _build_parser)
    runner = _stub_main(monkeypatch, ["--run", "-v"], _FakeRunner())
    runner.run_exc = RuntimeError("boom")
    assert main() == 1


def test_continuous_publish_failure_exits(monkeypatch) -> None:
    _calls, slept = _stub_continuous(monkeypatch, [(0, False)])
    assert main() == EXIT_PUBLISH_FAILED
    assert slept == []


def test_parser_accepts_fast_track_and_continuous_options() -> None:
    args = _parse(
        [
            "--revalidate-published",
            "--continuous",
            "--settings",
            "custom.yaml",
            "--sources",
            "custom.json",
        ]
    )
    assert args.revalidate_published is True
    assert args.continuous is True
    assert args.settings == "custom.yaml"
    assert args.sources == "custom.json"
    assert args.output_explicit is False


def test_help_exits_successfully_through_main(monkeypatch) -> None:
    monkeypatch.setattr(sys, "argv", ["main.py", "--help"])
    monkeypatch.setattr(main_module, "load_dotenv_if_available", lambda: True)
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0


def test_main_backfills_output_explicit_for_legacy_parser(monkeypatch) -> None:
    namespace = main_module.argparse.Namespace(
        run=True,
        revalidate_published=False,
        publish=False,
        notify=False,
        verbose=False,
        continuous=False,
        settings="config/settings.yaml",
        sources="config/sources.json",
        output=None,
    )

    class LegacyParser:
        def parse_args(self) -> object:
            return namespace

    monkeypatch.setattr(main_module, "_build_parser", lambda: LegacyParser())
    monkeypatch.setattr(main_module, "load_dotenv_if_available", lambda: True)
    monkeypatch.setattr(main_module, "_setup_logging", lambda _verbose: None)
    captured: dict[str, object] = {}

    def run_once(
        args: main_module.argparse.Namespace,
        _token: str | None,
        _logger: object,
    ) -> tuple[int, bool]:
        captured["output_explicit"] = args.output_explicit
        return 4, True

    monkeypatch.setattr(main_module, "_run_once", run_once)
    assert main() == 0
    assert captured == {"output_explicit": False}


def test_notify_passes_actual_summary_and_publish_state(monkeypatch) -> None:
    args = main_module.argparse.Namespace(output=None)
    runner = type(
        "Runner",
        (),
        {
            "_last_summary_path": "output/current-summary.json",
            "settings": {},
        },
    )()
    captured: dict[str, object] = {}

    def send(**kwargs: object) -> bool:
        captured.update(kwargs)
        return True

    monkeypatch.setattr("src.notify.telegram.send_notification", send)
    main_module._notify(
        args,
        runner,
        7,
        main_module.logging.getLogger("test"),
        output_file="output/custom.txt",
        publish_state="metadata_only",
    )

    assert captured == {
        "configs_count": 7,
        "subscription_file": "output/custom.txt",
        "status_file": "output/current-summary.json",
        "publish_state": "metadata_only",
        # The notifier reads telegram.enabled / alert_min_alive from THIS file.
        # Passing None here (no --settings on the namespace) means "use the
        # project default", which is what this test asserts.
        "settings_path": None,
    }


def test_status_summary_file_supports_legacy_runner(monkeypatch) -> None:
    legacy = type(
        "LegacyRunner",
        (),
        {"settings": {"publisher": {"status_output_file": "output/legacy.json"}}},
    )()
    current = type(
        "CurrentRunner",
        (),
        {
            "settings": {"publisher": {"status_output_file": "output/stale.json"}},
            "_last_summary_path": None,
        },
    )()
    assert main_module._status_summary_file(legacy) == "output/legacy.json"
    assert main_module._status_summary_file(current) == ""
