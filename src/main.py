"""CLI entry point for the VPN Config Parser.

Usage::

    python -m src.main --run
    python -m src.main --run --publish --output output/subscription.txt
    python -m src.main --run -v
    python -m src.main --run --continuous

Flags:
    --run        Run the full pipeline (fetch -> parse -> validate -> write).
    --revalidate-published   Fast-track: re-validate only the last published
                 configs (no source fetching).
    --publish    Also publish the result to a GitHub repo (needs GITHUB_TOKEN).
    --settings   Path to settings.yaml (default: config/settings.yaml).
    --sources    Path to sources.json (default: config/sources.json).
    --output     Path to the subscription file (default: publisher.output_file).
                 Must be non-empty; a blank value is rejected as a usage error.
    --verbose    Enable DEBUG-level logging (default: INFO).
    --continuous Keep running in a loop, backing off after a failed or empty run.

Exit codes:
    0   Pipeline ran (and, when --publish was given, publishing succeeded).
    1   Pipeline crashed, or PipelineRunner could not be imported.
    2   No action requested (missing --run).
    3   Pipeline wrote configs but --publish did not succeed (expired token,
        409/422, network error) — the published subscription is stale.
    64  Bad invocation (EX_USAGE): argparse rejected the arguments, or
        --output was empty/whitespace.
    130 Interrupted by the user (Ctrl-C).
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
import time
import traceback
from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING, Any, TextIO

from src.env import load_dotenv_if_available
from src.scheduler.runner import _UTC_SUMMARY_TIME_FORMAT
from src.sources.manager import _safe_error_message
from src.utils.paths import resolve_safe_output_path


class _RedactedTracebackError(Exception):
    """Carries an already-scrubbed message for traceback formatting.

    ``logging(..., exc_info=exc)`` re-renders the original exception, undoing
    the scrubbing the caller applied. Formatting the frames ourselves with this
    stand-in keeps the stack while the message stays masked.
    """

    def __init__(self, message: str, original: BaseException) -> None:
        super().__init__(message)
        self._original = original


#: Returned when the pipeline itself succeeded but the requested publish did
#: not — a stale subscription must not look like a green run in CI.
EXIT_PUBLISH_FAILED = 3

#: EX_USAGE (sysexits.h): argparse rejected the command line.
EXIT_USAGE = 64

#: Backoff bounds for --continuous. A run that fails in milliseconds (broken
#: sources.json, no network) would otherwise spin the loop at full speed.
_CONTINUOUS_BACKOFF_START = 5.0
_CONTINUOUS_BACKOFF_MAX = 300.0
_DEFAULT_OUTPUT = "output/subscription.txt"


class _OutputAction(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: str | Sequence[str] | None,
        option_string: str | None = None,
    ) -> None:
        namespace.output_explicit = True
        namespace.output = values


if TYPE_CHECKING:
    # StreamHandler is generic to type checkers only; subscripting it at
    # runtime is not supported on every interpreter we build against.
    _StreamHandlerBase = logging.StreamHandler[TextIO]  # pragma: no cover
else:
    _StreamHandlerBase = logging.StreamHandler


class _EncodingSafeStreamHandler(_StreamHandlerBase):
    """Stream handler that survives streams unable to encode the message.

    Windows consoles run on legacy code pages (cp1251, cp866, cp437 ...) and
    raise ``UnicodeEncodeError`` on characters they cannot represent. The retry
    re-encodes through the *stream's own* encoding, not a hardcoded one, so the
    record is never silently dropped on a console with a different code page.
    """

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            stream = self.stream
            try:
                stream.write(msg + self.terminator)
            except UnicodeEncodeError:
                stream.write(self._downgrade(msg) + self.terminator)
            self.flush()
        except Exception:
            self.handleError(record)

    def _downgrade(self, msg: str) -> str:
        """Return ``msg`` with every character the stream cannot encode replaced."""
        encoding = getattr(self.stream, "encoding", None) or "utf-8"
        try:
            return msg.encode(encoding, errors="replace").decode(
                encoding,
                errors="replace",
            )
        except LookupError:
            # Unknown codec name on the stream — ASCII always exists.
            return msg.encode("ascii", errors="replace").decode("ascii")


class _UtcFormatter(logging.Formatter):
    """Formatter whose ``asctime`` is UTC rather than the host's local time.

    ``logging.Formatter`` takes the clock as a class attribute, not a keyword
    argument, so this is the only way to stamp UTC. The widened parameter type
    is the stdlib's own signature: ``converter`` is called as ``converter(t)``
    where ``t`` is the record's creation time, which may be ``None``.
    """

    converter: Callable[[float | None], time.struct_time] = time.gmtime


def _setup_logging(verbose: bool) -> None:
    """Configure the root logger with an encoding-safe stream handler.

    Timestamps are UTC, deliberately and not incidentally. ``run-summary.json``'s
    ``generated_at``, the publish commit message and the Telegram "auto-update"
    footer already share one explicit UTC format (the summary used ``gmtime``
    and the commit message local time, so a runner in UTC-5 committed a
    timestamp five hours ahead of its own summary). The log lines were left on
    the host's local clock, which reintroduced exactly that split for anyone
    reading a log next to the summary it describes — and an operator on a
    developer machine had no way to tell a five-hour-old run from a
    five-hour-future one. UTC is the only clock that is the same in CI, on a
    server and on a laptop, and the value is printed with a ``Z`` suffix so a
    reader does not have to know that.
    """
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    # The run summary's own format, imported rather than re-spelled: the point
    # of the shared clock is that there is one spelling of it.
    formatter = _UtcFormatter(fmt, datefmt=_UTC_SUMMARY_TIME_FORMAT)
    logging.basicConfig(
        level=level,
        format=fmt,
        datefmt=_UTC_SUMMARY_TIME_FORMAT,
        stream=sys.stdout,
        force=True,
    )
    # Replace the default StreamHandler with our encoding-safe version.
    root = logging.getLogger()
    handler = _EncodingSafeStreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    root.handlers = [handler]
    root.setLevel(level)
    # Quiet overly-noisy third-party loggers a bit.
    logging.getLogger("httpx").setLevel(
        logging.WARNING if not verbose else logging.INFO,
    )
    logging.getLogger("httpcore").setLevel(
        logging.WARNING if not verbose else logging.INFO,
    )


def _build_parser() -> argparse.ArgumentParser:
    """Build the argparse CLI parser."""
    parser = argparse.ArgumentParser(
        description="VPN Config Parser - fetch, validate, and publish proxy configs.",
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--run",
        action="store_true",
        help=(
            "Run the full pipeline (fetch -> parse -> validate -> aggregate -> write)."
        ),
    )
    modes.add_argument(
        "--revalidate-published",
        action="store_true",
        help=(
            "Fast-track mode: re-validate only the last published configs "
            "(output/subscription-{blacklist,whitelist}.txt) instead of "
            "refetching every source. Refreshes the subscription in minutes."
        ),
    )
    parser.add_argument(
        "--publish",
        action="store_true",
        help="Publish the result to a GitHub repo (requires GITHUB_TOKEN).",
    )
    parser.add_argument(
        "--settings",
        default="config/settings.yaml",
        help="Path to settings.yaml (default: config/settings.yaml).",
    )
    parser.add_argument(
        "--sources",
        default="config/sources.json",
        help="Path to sources.json (default: config/sources.json).",
    )
    parser.add_argument(
        "--output",
        default=None,
        action=_OutputAction,
        help="Path to the output subscription file (default: publisher.output_file).",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable DEBUG-level logging.",
    )
    parser.add_argument(
        "--continuous",
        action="store_true",
        help="Keep running in a loop, backing off after a failed or empty run.",
    )
    parser.add_argument(
        "--notify",
        action="store_true",
        help="Send Telegram notification after run.",
    )
    parser.set_defaults(output_explicit=False)
    return parser


def _status_summary_file(runner: Any) -> str:
    """Return the run-summary path this run actually wrote, or ``""``.

    ``publisher.status_output_file`` is optional, and when it is missing the
    runner writes no summary at all (``PipelineRunner._status_output_file()``
    returns ``None``). Substituting the literal default path here made the
    notifier read whatever ``output/run-summary.json`` was left on disk — the
    counts and the ``status`` field of a *previous* run — and report it as the
    result of this one. The same trap exists when the file *is* configured but
    writing it failed, so the runner records the path it actually wrote in
    ``_last_summary_path`` and that is the only value trusted here.

    Args:
        runner: The :class:`~src.scheduler.runner.PipelineRunner` that ran.

    Returns:
        The path written by *this* run, or ``""`` when no summary was written.
    """
    written = getattr(runner, "_last_summary_path", None)
    if written:
        return str(written)
    # Fall back to the configured path only for runners predating
    # _last_summary_path (debug tooling), never for a fresh PipelineRunner.
    settings = getattr(runner, "settings", None)
    publisher = settings.get("publisher") if isinstance(settings, dict) else None
    raw = publisher.get("status_output_file") if isinstance(publisher, dict) else None
    if raw and not hasattr(runner, "_last_summary_path"):
        return str(raw)
    return ""


def _notify(
    args: argparse.Namespace,
    runner: Any,
    count: int,
    logger: logging.Logger,
    *,
    output_file: str | None = None,
    publish_state: str | None = None,
) -> None:
    """Send the Telegram notification for a finished run.

    Called for every run, including one that produced nothing: a pipeline that
    silently zeroed every subscription is exactly the run an operator must hear
    about, and skipping the message there left the failure invisible in both CI
    and Telegram.
    """
    try:
        from src.notify import telegram as tg

        notification_kwargs: dict[str, Any] = {
            "configs_count": count,
            "subscription_file": output_file or args.output or _DEFAULT_OUTPUT,
            "status_file": _status_summary_file(runner),
            # The SAME settings file the run used. Without it the notifier fell
            # back to <root>/config/settings.yaml, so `--settings other.yaml`
            # left telegram.enabled and alert_min_alive read from a file the
            # run was not using — the alert floor and even the on/off switch
            # came from the wrong configuration.
            "settings_path": getattr(args, "settings", None),
        }
        if publish_state is not None:
            notification_kwargs["publish_state"] = publish_state
        tg.send_notification(**notification_kwargs)
    except Exception as exc:
        logger.warning("Telegram notification failed: %s", exc)


def _notify_crash(
    exc: BaseException,
    logger: logging.Logger,
    settings_path: str | None = None,
) -> None:
    """Send the Telegram crash alert for a pipeline that died mid-run.

    A crash produces no run summary to report, so the regular notification
    cannot fire; without this, every crash was invisible in --continuous mode
    (the loop logs and retries, the chat hears nothing).
    """
    try:
        from src.notify import telegram as tg

        tg.send_crash_notification(
            _safe_error_message(exc),
            settings_path=settings_path,
        )
    except Exception as notify_exc:
        logger.warning("Telegram crash notification failed: %s", notify_exc)


def _run_once(
    args: argparse.Namespace,
    github_token: str | None,
    logger: logging.Logger,
) -> tuple[int, bool]:
    """Execute a single pipeline run.

    Returns:
        Tuple of ``(config count, publish_ok)``. ``publish_ok`` is ``True``
        when ``--publish`` was not requested, so callers can read it as
        "nothing was left undone". Raises whatever the pipeline raises.
    """
    from src.scheduler.runner import PipelineRunner

    runner = PipelineRunner(
        settings_path=args.settings,
        sources_path=args.sources,
        github_token=github_token,
    )
    configured_output = None
    runner_settings = getattr(runner, "settings", None)
    publisher_settings = (
        runner_settings.get("publisher") if isinstance(runner_settings, dict) else None
    )
    if isinstance(publisher_settings, dict):
        configured_output = publisher_settings.get("output_file")
    output_explicit = bool(getattr(args, "output_explicit", False)) or (
        args.output is not None
    )
    if output_explicit:
        output_file = str(args.output)
    elif configured_output:
        output_file = str(configured_output)
    else:
        output_file = str(getattr(runner, "output_file", _DEFAULT_OUTPUT))
    if getattr(args, "revalidate_published", False):
        count = asyncio.run(
            runner.rerun_published(output_file=output_file, publish=args.publish)
        )
    else:
        count = asyncio.run(runner.run(output_file=output_file, publish=args.publish))
    publish_ok = not args.publish or bool(getattr(runner, "_publish_ok", False))
    outcome = getattr(runner, "_publish_outcome", None)
    publish_state = getattr(outcome, "state", None)

    if count > 0:
        logger.info("Done. %d configs written to %s.", count, output_file)
        if args.publish and publish_ok:
            if publish_state == "unchanged":
                logger.info("Publish was a no-op; no remote commit was created.")
            elif publish_state == "metadata_only":
                logger.info("Publish completed with metadata only.")
            elif publish_state == "no_publish":
                logger.info(
                    "Publish produced no commit; there were no eligible outputs."
                )
            else:
                logger.info("Result published to GitHub.")
        elif args.publish:
            logger.warning(
                "Publish was requested but failed — check logs above for details."
            )
    else:
        logger.warning(
            "Pipeline completed but produced 0 configs; the last good "
            "subscription stays live (stale).",
        )
        if args.publish:
            # Report what the run actually did instead of assuming: the empty
            # run's placeholders are withheld unconditionally, so a
            # min_publish_configs: 0 run publishes metadata only — and a
            # metadata-only publish is a normal outcome, not a failure.
            withheld = list(getattr(outcome, "withheld", None) or [])
            if withheld:
                logger.info(
                    "Empty run: %d subscription artifact(s) withheld "
                    "(they hold no config), publishing metadata only.",
                    len(withheld),
                )
            else:
                logger.info(
                    "Empty run: no subscription artifact was published; only "
                    "metadata went out.",
                )

    if args.notify:
        _notify(
            args,
            runner,
            count,
            logger,
            output_file=output_file,
            publish_state=publish_state,
        )
    return count, publish_ok


def main() -> int:
    """CLI entry point. Returns a process exit code (0 = success)."""
    load_dotenv_if_available()

    try:
        args = _build_parser().parse_args()
    except SystemExit as exc:
        # argparse defaults usage errors to 2, colliding with EXIT_NO_ACTION
        # ("no --run"); remap to EX_USAGE (64). Help/version still exit 0.
        if exc.code == 2:
            return EXIT_USAGE
        raise
    _setup_logging(args.verbose)
    logger = logging.getLogger("src.main")
    if not hasattr(args, "output_explicit"):
        args.output_explicit = args.output is not None

    if not args.run and not args.revalidate_published:
        if args.publish:
            logger.error(
                "--publish requires --run (or --revalidate-published) — it only "
                "publishes the result of a pipeline run, it does not run the "
                "pipeline itself.",
            )
        else:
            logger.error("No action specified. Use --run or --revalidate-published.")
        logger.info(
            "Example: python -m src.main --run [--publish] [--output path] [-v]",
        )
        return 2

    # An empty or whitespace-only --output is a typo (a shell variable that
    # expanded to nothing, a CI matrix value left blank), and it is only
    # discovered at the very END of a multi-hour run — as an OSError from the
    # final file replace, after every source was fetched, probed and written to
    # the scratchpad. Refuse it up front with an EX_USAGE error instead.
    if args.output is not None and not str(args.output).strip():
        logger.error(
            "--output requires a non-empty path (got %r). Pass the target file, "
            "or omit the flag to use publisher.output_file from settings.yaml.",
            args.output,
        )
        return EXIT_USAGE
    if args.output is not None:
        # An EXISTING DIRECTORY used to be accepted: the run reported status=ok
        # with N configs "written" to that path, nothing was written, and the
        # exit code was 0. A ``..`` component is refused for the same reason
        # the settings paths are: the artifact would land outside the project
        # tree, where no publish step can reach it.
        # Resolve relative paths against the same project root as the writer.
        try:
            output_path = resolve_safe_output_path(str(args.output))
        except (OSError, RuntimeError, ValueError):
            logger.error(
                "--output must stay inside the project directory (got %r).",
                args.output,
            )
            return EXIT_USAGE
        if output_path.is_dir():
            logger.error(
                "--output must name a FILE, not a directory (got %r).",
                args.output,
            )
            return EXIT_USAGE

    github_token = os.environ.get("GITHUB_TOKEN")
    if args.publish and not github_token:
        logger.warning(
            "--publish was set but GITHUB_TOKEN is not in the environment. "
            "The pipeline will run but the publish step will be skipped.",
        )

    # Import lazily so that --help / argument errors do not require the full
    # dependency tree (and missing sibling modules) to be importable.
    try:
        from src.scheduler.runner import PipelineRunner  # noqa: F401
    except ImportError:
        logger.exception("Failed to import PipelineRunner")
        return 1

    def single_run() -> tuple[int, bool]:
        """Run the pipeline once. Returns ``(exit code, produced configs)``."""
        try:
            count, publish_ok = _run_once(args, github_token, logger)
        except KeyboardInterrupt:
            logger.warning("Interrupted by user.")
            return 130, False
        except Exception as exc:
            # Scrub tokens/URLs/PII from the exception before logging: this is
            # the top-level handler and the traceback would otherwise re-embed
            # source URLs with embedded credentials from lower-level failures.
            logger.error("Pipeline crashed: %s", _safe_error_message(exc))
            if args.verbose:
                # exc_info=exc re-prints the ORIGINAL exception object, whose
                # message and frames are exactly what _safe_error_message()
                # just scrubbed — so the verbose traceback reintroduced the
                # tokens and credential-bearing URLs the line above removed.
                # The frames stay; only the exception text is masked.
                logger.debug(
                    "Pipeline crash traceback: %s",
                    "".join(
                        traceback.format_exception(
                            type(exc),
                            _RedactedTracebackError(_safe_error_message(exc), exc),
                            exc.__traceback__,
                        )
                    ),
                )
            if args.notify:
                _notify_crash(exc, logger, getattr(args, "settings", None))
            return 1, False
        # _run_once returns the config count, but the process exit code must be
        # 0 on success - returning the count makes shells/CI mark runs failed.
        # A requested-but-failed publish is always a real failure: the published
        # subscription would be left stale (or, on an empty run, the publish step
        # itself errored and must not be hidden as success).
        if not publish_ok:
            return EXIT_PUBLISH_FAILED, True
        return 0, count > 0

    if not args.continuous:
        return single_run()[0]

    # --continuous mode: loop until interrupted.
    logger.info("Continuous mode enabled — looping until interrupted.")
    backoff = _CONTINUOUS_BACKOFF_START
    try:
        while True:
            exit_code, produced = single_run()
            if exit_code == 130:
                logger.warning("Exiting continuous loop due to KeyboardInterrupt.")
                return 130
            if exit_code == EXIT_PUBLISH_FAILED:
                logger.error(
                    "Exiting continuous loop: publish failed (exit=%d) — the "
                    "published subscription is stale; fix credentials/config "
                    "before restarting.",
                    exit_code,
                )
                return exit_code
            if exit_code == 0 and produced:
                backoff = _CONTINUOUS_BACKOFF_START
                # Successful runs pause too: a fast (minutes-long) mode that
                # restarts immediately busy-loops the loop — hammering sources
                # and, with --publish, the GitHub API — at full speed. A full
                # ~2h run barely notices the few seconds.
                logger.info(
                    "Run finished (exit=0). Waiting %.0fs before the next run.",
                    backoff,
                )
                time.sleep(backoff)
                continue
            if exit_code == 0:
                # A run that reaches no source at all (unreadable sources.json,
                # every mirror down) writes 0 configs and still exits 0.  Without
                # a backoff here that run restarts in milliseconds and spins the
                # loop at dozens of full pipelines per second, rewriting every
                # output file — and, with --publish, hammering the GitHub API
                # until abuse detection trips.
                logger.warning(
                    "Run produced 0 configs. Waiting %.0fs before the next run.",
                    backoff,
                )
            else:
                logger.warning(
                    "Run finished (exit=%d). Waiting %.0fs before the next run.",
                    exit_code,
                    backoff,
                )
            time.sleep(backoff)
            backoff = min(backoff * 2, _CONTINUOUS_BACKOFF_MAX)
    except KeyboardInterrupt:
        # Ctrl-C between runs (during logging or the backoff sleep) lands here.
        logger.warning("Interrupted by user.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
