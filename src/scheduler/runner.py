"""Pipeline orchestrator — fetch -> parse -> filter -> aggregate -> write -> publish.

``PipelineRunner`` ties together every stage of the VPN config pipeline:

1. **Fetch**    — ``SourceManager.fetch_all()`` pulls files from configured sources.
2. **Parse**    — ``_parse_all_by_list()`` extracts proxy links and turns them into
                   ``Config`` objects grouped by source ``list_type`` (list type).
3. **Filter**   — garbage/placeholder filter -> country filter -> dedup -> sample.
4. **Aggregate**— interleave blacklist+whitelist -> sort -> per-country limit.
5. **Write**    — ``write_subscription()`` emits combined, mix, and split files.
6. **Publish**  — (optional) commit one validated output batch to GitHub.

Each stage is wrapped so a failure is logged and, where possible, the pipeline
continues with whatever data survived the previous stage.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import inspect
import json
import logging
import os
import posixpath
import time
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import yaml

from src.aggregator.output import is_publishable, is_watermark_vmess
from src.parsers.base import Config
from src.publisher.github import GitHubPublishError, PublishOutcome
from src.scheduler.context import PipelineContext, PipelineState, RuSourceContribution
from src.scheduler.health_history import HealthHistory
from src.scheduler.publication_history import PublicationHistory
from src.scheduler.settings import Settings, load_settings, load_settings_strict
from src.scheduler.stages.aggregate import DEFAULT_MAX_CONFIGS_IN_OUTPUT, Aggregator
from src.scheduler.stages.fetch import SourceFetcher
from src.scheduler.stages.filter import (
    DedupFilter,
    PreprocessFilter,
)
from src.scheduler.stages.liveness import LivenessValidator
from src.scheduler.stages.parse import LinkParser, _result_name
from src.scheduler.stages.quality import QualityFilter
from src.scheduler.stages.write import OutputWriter
from src.scheduler.stats_history import canonical_liveness_counts
from src.sources.list_types import normalize_list_type
from src.utils.net import redact_proxy_url
from src.utils.paths import (
    project_root,
    resolve_safe_output_path,
    write_text_atomic,
)


def _canonical_output_path(p: str) -> str:
    """Normalise an output path to a comparable canonical form.

    Relative paths resolve against the project root (not CWD) so "output/x.txt"
    and its absolute counterpart produce the same key even when the process
    runs outside the repo (console `vpnparser` + VPNPARSER_PROJECT_ROOT).
    Backslashes are folded to "/" first: on POSIX "\\" is a valid filename
    character, so without this "output\\x.txt" (pathlib spelling on Windows)
    and "output/x.txt" (settings spelling) canonicalise to different keys
    and the same file is published twice. `pathlib` accepts "/" on every
    platform, so the fold is a no-op for genuinely Windows paths.
    Falls back to CWD resolution when the project root cannot be determined.
    Module-level (not async): ASYNC240 only fires inside async functions,
    and this is pure I/O on run-local paths with no concurrent hazard.
    """
    raw = str(p).replace("\\", "/")
    try:
        from src.utils.paths import _find_project_root

        root = Path(_find_project_root()).resolve()
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = root / candidate
        return os.path.normcase(os.path.normpath(str(candidate.resolve())))
    except Exception:
        return os.path.normcase(os.path.normpath(str(Path(raw).resolve())))


logger = logging.getLogger(__name__)

_PUBLISH_PATH_PREFIX = "output/"
_TCP_SKIP_PROTOCOLS = {"tuic", "hysteria2"}
_PUBLISH_SETUP_LOG_LIMIT = 300

#: Below this many checked configs a list is too small to call degraded: a
#: 10-config list with zero alive is a bad draw, not a dead probe pool.
#: Shared by the zero-alive and the near-zero-rate rule so the two cannot
#: disagree about which sample sizes are worth reporting.
_DEGRADED_MIN_CHECKED = 50

#: Alive rate at or below which a large sweep counts as a probe-infrastructure
#: collapse (mirrors ``quality.source_bad_alive_rate``). The boundary is
#: INCLUSIVE: 1 survivor out of 50 is exactly 2%, and reading that as healthy
#: is how a dead pool got reported as an "ok" run.
_DEGRADED_MAX_ALIVE_RATE = 0.02

#: Recorded outputs that aggregate several lists instead of being one list's
#: own slice. They cannot be "a list that stopped contributing", so they never
#: count as an empty contributor for the same-content rule below.
_NON_LIST_OUTPUT_NAMES = frozenset({"combined", "mix", "clash"})

#: The three primary outputs the same-content rule names: the combined
#: subscription, the mix and the blacklist split. Their collapse onto one file
#: is the visible symptom of a list that stopped contributing (docs:
#: "Degraded runs and same-content outputs").
_PRIMARY_OUTPUT_NAMES = frozenset({"combined", "blacklist", "mix"})

#: The one timestamp format both the run summary and the commit message use.
#: The summary already used ``gmtime``; the commit message used local time, so
#: the same run produced a UTC ``generated_at`` next to a commit stamped in the
#: runner's own timezone (a scheduled runner in UTC-5 was five hours "later"
#: than the summary of the very same files). Explicit UTC everywhere: operator
#: tooling and the git log must be able to line the two up.
_UTC_TIME_FORMAT = "%Y-%m-%d %H:%M:%S UTC"
_UTC_SUMMARY_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _utc_now() -> str:
    """Current UTC time in the shared run-summary format."""
    return time.strftime(_UTC_SUMMARY_TIME_FORMAT, time.gmtime())


def _utc_commit_timestamp() -> str:
    """Current UTC time in the shared commit-message format."""
    return time.strftime(_UTC_TIME_FORMAT, time.gmtime())


def _validation_totals(liveness_stats: Mapping[str, Any]) -> tuple[int, int]:
    """Run-level ``(alive, checked)`` over every list the stage verified.

    The lists are **disjoint** at this point: :meth:`_parse_all_by_list` keys them
    by the *source* list type, so a config belongs to exactly one of them and
    summing does not double-count. (The per-country location files are produced
    later, in the write stage, and never reach the liveness stage.)

    It is a count of configs, not of **servers**: deduplication runs *after*
    liveness, so the same server reached through two source lists is two Config
    objects and is counted twice. A total above the published config count is
    therefore possible and is not a bug in this arithmetic — it is two lists
    naming one server.

    Both numbers come from the canonical per-list counts, i.e. from the check
    that actually ran — xray, else singbox, else tls, else tcp — instead of
    being read out of one backend's counters. That is the whole point of a
    run-level total: a run with ``xray_enabled: false`` used to report
    ``alive=0`` forever because the only numbers available were the xray ones,
    which is how "everything is dead" and "nothing was checked" looked alike.
    """
    lists = liveness_stats.get("lists")
    if not isinstance(lists, dict):
        return 0, 0
    alive_total = 0
    checked_total = 0
    for item in lists.values():
        if not isinstance(item, dict):
            continue
        alive = item.get("alive")
        checked = item.get("checked")
        # Both numbers or neither: a half-populated entry would add to one total
        # and not the other, which can push ``alive_pct`` above 100 and turns a
        # malformed stats blob into a plausible-looking number. A bool is an int
        # subclass and is not a count.
        if (
            isinstance(alive, int)
            and not isinstance(alive, bool)
            and isinstance(checked, int)
            and not isinstance(checked, bool)
        ):
            alive_total += max(0, alive)
            checked_total += max(0, checked)
    return alive_total, checked_total


def _combined_output_is_empty(combined_count: int | None) -> bool:
    """Whether this run is known to have produced an empty combined output.

    ``None`` (the count was not passed, e.g. a direct :meth:`publish_files`
    call) counts as populated, so the operator is only warned when the run
    itself reported zero. The empty-slice guard does not consult this: it is
    unconditional and decides by reading the files.
    """
    return combined_count is not None and combined_count <= 0


def _bounded_error_detail(exc: BaseException) -> str:
    """Return a bounded, proxy-credential-scrubbed message for *exc*."""
    detail = redact_proxy_url(str(exc)).strip() or type(exc).__name__
    if len(detail) > _PUBLISH_SETUP_LOG_LIMIT:
        detail = f"{detail[: _PUBLISH_SETUP_LOG_LIMIT - 1]}…"
    return detail


@dataclass
class _PublishPlan:
    paths: list[str] = field(default_factory=list)
    subscription_paths: set[str] = field(default_factory=set)
    metadata_paths: set[str] = field(default_factory=set)
    withheld: list[str] = field(default_factory=list)
    invalid: list[str] = field(default_factory=list)
    requested: bool = False
    #: The subscription this run publishes. Kept so validation can tell an
    #: aliased Clash target from a real twin (they would otherwise share one
    #: canonical path and the Clash predicate would bless the clobbered file).
    combined_output_file: str = ""

    @property
    def valid(self) -> bool:
        return not self.invalid


class PipelineRunner:
    """Orchestrates the full pipeline: fetch -> parse -> validate -> aggregate -> publish."""  # noqa: E501

    def __init__(
        self,
        settings_path: str = "config/settings.yaml",
        sources_path: str = "config/sources.json",
        github_token: str | None = None,
        output_file: str | None = None,
    ) -> None:
        root = Path(project_root()).resolve()
        self.project_root = root
        self.settings_path = str(self._resolve_project_path(settings_path, root))
        self.sources_path = str(self._resolve_project_path(sources_path, root))
        self.github_token = github_token or os.environ.get("GITHUB_TOKEN")
        self._settings = Settings(load_settings(self.settings_path))
        self.settings: dict[str, Any] = self._settings._data
        configured_output = self._settings.section("publisher").get("output_file")
        raw_output = output_file or configured_output or "output/subscription.txt"
        self.output_file = str(self._resolve_project_path(str(raw_output), root))
        self._output_explicit = output_file is not None
        self._active_output_file = self.output_file
        self._context = PipelineContext(
            settings=self._settings,
            github_token=self.github_token,
            sources_path=self.sources_path,
            settings_path=self.settings_path,
        )
        self._validator_proxy_urls_cache: list[str] | None = None
        self._shared_publisher: Any | None = None
        self._liveness_stats: dict[str, Any] = {}
        self._output_stats: dict[str, Any] = {}
        self._run_source_stats: dict[str, Any] = {}
        self._publish_floor_applied: dict[str, int] = {}
        self._partial_rerun_skipped: list[str] = []
        self._history = PublicationHistory()
        self._empty_output_files: set[str] = set()
        self._health_history: HealthHistory | None = None
        self._proxy_health_history: Any | None = None
        self._proxy_health_file: str | None = None
        self._last_summary_path: str | None = None
        self._publish_outcome = PublishOutcome()
        self._publish_ok = False
        self._last_publish_call_completed = False
        self._fetcher = SourceFetcher()
        self._parser = LinkParser(self._context)
        self._preprocessor = PreprocessFilter(self._context)
        self._aggregator = Aggregator(self._context)
        self._writer = OutputWriter(self._context)
        self._health_history = HealthHistory(self._settings)
        self._liveness = LivenessValidator(
            self._context,
            health=self._health_history,
            proxy_url_getter=lambda: self._validator_proxy_urls(),
            update_health_callback=lambda configs: self._update_health_history(configs),
            update_source_health_callback=lambda configs, stats: (
                self._update_source_health(configs, stats)
            ),
        )
        self._quality = QualityFilter(self._context, health=self._health_history)
        self._state = PipelineState()
        self._proxy_health_history = self._liveness._proxy_health_history
        self._proxy_health_file = self._liveness._proxy_health_file

    @property
    def publish_outcome(self) -> PublishOutcome:
        return self._publish_outcome

    @property
    def last_publish_outcome(self) -> PublishOutcome:
        return self._publish_outcome

    # --- settings ---

    def _require_settings_file(self) -> None:
        """Refuse to run the pipeline on the built-in defaults.

        A mistyped ``--settings`` path used to leave the run on defaults, where
        ``tcp/tls/xray_enabled`` are false and ``allowed_countries`` is empty:
        unvalidated configs were written, published, and the process still
        exited 0. Building the runner stays tolerant — helpers and tools use it
        without a settings file — but a full run insists on a settings file
        that exists *and* parses: a truncated commit or invalid YAML would
        otherwise silently produce the same fail-open run via ``{}``.

        Relative paths resolve against the project root first (CWD fallback)
        so running the CLI from outside the repo still finds config/settings.yaml.

        Raises:
            FileNotFoundError: If the configured settings file does not exist.
            SettingsParseError: If the file exists but does not parse into a
                non-empty mapping.
        """
        path = self.settings_path
        if not Path(path).is_absolute():
            path = self._resolve_settings_path(path)
        # Strict load covers both "missing" and "exists but broken".
        load_settings_strict(path, validate_paths=True)

    def _section(self, key: str) -> dict[str, Any]:
        """Return a settings section (empty dict if missing)."""
        return self._settings.section(key)

    def _max_configs(self) -> int:
        """Canonical ``max_configs_in_output`` (single source of truth).

        Both ``run()`` (interleave cap) and ``_sort_and_limit`` (final cap)
        read ``aggregator.max_configs_in_output``.  Previously they used
        different defaults (75 vs 500), so when the setting was absent the
        interleave capped at 150 while the sort capped at 500 — producing
        ~150 configs instead of a consistent value.  This helper guarantees
        every call site agrees.  The default (500) matches
        :func:`src.aggregator.merger.merge_and_filter`.
        """
        # as_int, not bare int(): bool is an int subclass, so a YAML
        # ``max_configs_in_output: true`` typo used to become limit 1 and
        # ``false`` unlimited — exactly the fail-mode Settings.as_int guards
        # (the aggregate stage already uses it).
        raw = self._section("aggregator").get("max_configs_in_output")
        value = Settings.as_int(raw, DEFAULT_MAX_CONFIGS_IN_OUTPUT)
        if value < 0:
            # A negative cap is not a cap. It used to be clamped to 0, which is
            # this codebase's "unlimited" spelling — so one typo (``-1``) turned
            # the hard per-file cap off and let every config into every file.
            # 0 stays the one documented unlimited value; anything negative
            # falls back to the default, and the strict settings schema refuses
            # it outright before a run starts.
            logger.warning(
                "aggregator.max_configs_in_output=%r is negative; using the "
                "default %d (0 is the only 'unlimited' spelling).",
                raw,
                DEFAULT_MAX_CONFIGS_IN_OUTPUT,
            )
            return DEFAULT_MAX_CONFIGS_IN_OUTPUT
        return value

    # --- main entry point ---

    async def run(
        self,
        output_file: str | None = None,
        publish: bool = False,
    ) -> int:
        """Run the full pipeline. Returns the number of configs written to output.

        Args:
            output_file: Path to the output subscription file.
            publish: If True, commit the output to a GitHub repo (requires
                ``GITHUB_TOKEN`` and repo config).

        Raises:
            FileNotFoundError: If the configured settings file does not exist —
                running on the built-in defaults would publish unvalidated
                configs and still look successful.
        """
        self._require_settings_file()
        self._partial_rerun_skipped = []
        selected_output = self._select_output_file(output_file)
        results = await self._fetch_sources()
        self._history = await asyncio.to_thread(
            self._read_history, selected_output, True
        )
        if self._history.sources:
            results = [*results, *self._history.sources]
        return await self._pipeline(results, selected_output, publish)

    def _read_history(self, output: str, full: bool) -> PublicationHistory:
        publisher = self._section("publisher")
        if "history_hours" not in publisher and "stale_after_hours" not in publisher:
            return PublicationHistory()
        splits = self._split_output_files(output)
        paths = {"combined": output, **splits}
        mix = self._mix_output_file(output, splits)
        if mix:
            paths["mix"] = mix
        v = self._section("validator")
        strict = (
            full
            and v.get("xray_enabled") is True
            and v.get("xray_required") is True
            and v.get("xray_drop_unsupported") is True
            and v.get("fail_open_on_low_alive") is False
        )
        return PublicationHistory.load(
            self.project_root,
            {
                k: self._repo_path_for(p) or ""
                for k, p in paths.items()
                if k in {"combined", "blacklist", "whitelist", "mix"}
            },
            self._repo_path_for(self._status_output_file() or "") or "",
            reserve_hours=min(
                48, Settings.as_int(publisher.get("history_hours"), 0, minimum=0)
            )
            if strict
            else 0,
            stale_hours=Settings.as_int(
                publisher.get("stale_after_hours"), 6, minimum=1
            ),
        )

    async def rerun_published(
        self,
        output_file: str | None = None,
        publish: bool = False,
    ) -> int:
        """Re-validate the currently published set without refetching sources.

        A full run takes ~2h while published keys die within hours. This mode
        re-probes just the last published split files (committed to the repo),
        so an hourly fast-track job can refresh the subscription in minutes
        between full discovery runs.

        Raises:
            FileNotFoundError: Same contract as :meth:`run`, plus when no
                published split file is usable — revalidating "nothing" must
                not fall through to an empty-run publish that would wipe the
                live subscription. A MISSING/UNREADABLE split still refuses
                (local partial state); a present-but-LINK-LESS split is
                skipped with a warning and the rest is revalidated (see
                :meth:`_published_source_results`).
        """
        self._require_settings_file()
        self._partial_rerun_skipped = []
        # A fast-track run never fetches, so _fetch_sources() will not refresh
        # the snapshot. Clear it here and not in _prepare_run_state(), which on
        # the full-run path runs AFTER fetch: a reused runner would otherwise
        # report the previous run's per-source totals and error list as this
        # run's fetch outcome and fire phantom "source failed" alerts.
        self._run_source_stats = {}
        selected_output = self._select_output_file(output_file)
        # Blocking file IO off the event loop: published splits are read here.
        self._history = await asyncio.to_thread(
            self._read_history, selected_output, False
        )
        results = await asyncio.to_thread(
            self._published_source_results,
            selected_output,
        )
        if not results:
            # Revalidating "nothing" must not fall through to an empty-run
            # publish that would wipe the live subscription.
            msg = (
                "rerun_published found no readable published split files "
                f"next to {selected_output} — nothing to revalidate."
            )
            raise FileNotFoundError(msg)
        return await self._pipeline(results, selected_output, publish)

    def _prepare_run_state(self) -> float:
        """Reset per-run state shared by full and fast-track runs."""
        start = time.monotonic()
        self._liveness_stats = {}
        self._output_stats = {}
        self._empty_output_files = set()
        self._publish_floor_applied = {}
        # NOTE: _run_source_stats is deliberately NOT reset here. It is the
        # per-run snapshot _fetch_sources() captures, and fetch runs BEFORE
        # _prepare_run_state(); clearing it here threw away the current run's
        # source totals and error list. The fast-track path, which never
        # fetches, clears it in rerun_published() instead.
        # The stage context outlives a single run: stale ``location_*`` entries
        # would leak into this run's summary via _write_location_outputs(), and
        # stale liveness stats would leak the *previous* run's validation block
        # into an empty run's summary when the runner object is reused.
        self._context.output_stats.clear()
        self._context.liveness_stats.clear()
        self._context.source_stats.clear()
        # Same reason as the three above: the previous run's
        # certificate-verification/transport policy counts must not be
        # reported as this run's (continuous mode reuses the runner).
        self._context.tls_policy.clear()
        # PipelineState is equally reusable (continuous mode reuses the runner):
        # stale parsed/preprocessed/validated maps would leak the previous
        # run's configs into an empty run's summary and publish set.
        self._state.parsed.clear()
        self._state.preprocessed.clear()
        self._state.validated.clear()
        self._state.aggregated.clear()
        self._state.output_files.clear()
        self._publish_ok = False
        self._publish_outcome = PublishOutcome()
        self._last_publish_call_completed = False
        self._last_summary_path = None
        self._liveness.reset_proxy_cache()
        logger.info("Pipeline started.")
        return start

    @staticmethod
    def _resolve_project_path(path: str, root: Path) -> Path:
        raw = Path(path).expanduser()
        if not raw.is_absolute():
            raw = root / raw
        return raw.resolve()

    @classmethod
    def _same_output_path(cls, left: str, right: str) -> bool:
        """Whether two output paths name the same file after resolution.

        Compared on resolved paths, not strings: ``./output/subscription.txt``
        and ``output/subscription.txt`` are the same file and the alias is
        what makes one artifact silently overwrite another.
        """
        return cls._resolve_project_path(
            str(left), project_root()
        ) == cls._resolve_project_path(str(right), project_root())

    def _clash_output_target(self) -> str | None:
        """Configured Clash output path, or ``None`` when the twin is off."""
        configured = self._section("publisher").get("clash_output_file")
        text = str(configured or "").strip()
        return text or None

    def _select_output_file(self, output_file: str | None) -> str:
        raw = self.output_file if output_file is None else output_file
        # An empty / whitespace-only target is a caller mistake (a CLI flag
        # that expanded to nothing, a blank CI matrix value). It used to travel
        # the whole pipeline and only surface as an OSError from the final
        # atomic replace, after every source had been fetched and probed. Fail
        # before any of that work, with a message that names the cause.
        if not str(raw).strip():
            msg = (
                "output file path is empty — pass a target file or configure "
                "publisher.output_file in settings.yaml"
            )
            raise ValueError(msg)
        selected = str(self._resolve_project_path(str(raw), self.project_root))
        self._reject_run_file_collision(selected)
        self._active_output_file = selected
        return selected

    def _reject_run_file_collision(self, output_file: str) -> None:
        """Refuse an output target that aliases another file this run writes.

        Settings validation only sees the paths CONFIGURED there; a ``--output``
        override is invisible to it, and the runner's own guard covered the
        Clash twin alone. A ``--output`` pointing at ``run-summary.json`` or at
        the health history therefore either overwrote that file with the
        subscription or was overwritten by it, and the run still exited 0.
        Checked before anything is written, so the refusal costs no work.

        Raises:
            ValueError: naming the file the target would clobber.
        """
        publisher = self._section("publisher")
        # ``clash_output_file`` is deliberately NOT here: that alias is handled
        # in :meth:`_pipeline`, which skips the Clash write and lets the rest
        # of the run finish. Aborting the whole run over it would be a
        # regression for an operator who can still get a good base64
        # subscription out of that configuration.
        rivals: list[tuple[str, object]] = [
            ("publisher.mix_output_file", publisher.get("mix_output_file")),
            ("publisher.status_output_file", publisher.get("status_output_file")),
        ]
        splits = publisher.get("split_output_files")
        if isinstance(splits, dict):
            rivals.extend(
                (f"publisher.split_output_files.{key}", value)
                for key, value in splits.items()
            )
        # The two health histories live OUTSIDE the publisher section, so the
        # earlier guard never saw them: ``--output output/quality-health.json``
        # let the subscription overwrite a file the run keeps appending to, and
        # the run still exited 0. ``status_output_file`` above is the
        # run-summary, so that target is already covered.
        quality = self._section("quality")
        rivals.append(
            ("quality.health_history_file", quality.get("health_history_file"))
        )
        pool = self._section("validator").get("proxy_pool")
        health = pool.get("health") if isinstance(pool, dict) else None
        if isinstance(health, dict):
            rivals.append(
                (
                    "validator.proxy_pool.health.health_history_file",
                    health.get("health_history_file"),
                )
            )
        for location, value in rivals:
            text = str(value or "").strip()
            if text and self._same_output_path(text, output_file):
                msg = (
                    f"output file {output_file!r} resolves to the same file as "
                    f"{location} — one artifact would overwrite the other"
                )
                raise ValueError(msg)

    @staticmethod
    def _resolve_settings_path(settings_path: str) -> str:
        root = Path(project_root()).resolve()
        return str(PipelineRunner._resolve_project_path(settings_path, root))

    async def _pipeline(
        self,
        results: list[Any],
        output_file: str,
        publish: bool,
    ) -> int:
        """Shared body for full and fast-track runs, from parse to publish.

        The health histories are persisted in ``finally``: they are written at
        the end of the happy path only, so a crash or a cancellation after a
        long validation sweep discarded every verdict of that run — the ban
        streaks, the alive rates and the source health it had just measured.
        Saving twice is harmless (the second merge is a no-op).
        """
        try:
            return await self._pipeline_body(results, output_file, publish)
        finally:
            self._context.ru_contribution = None
            # A cancellation arriving during a save must not skip the other
            # one: the verdicts of this run are the only thing kept from it.
            # Both saves are attempted and a BaseException (CancelledError is
            # not an Exception) is re-raised only afterwards — a second Ctrl-C
            # used to abort the loop before the proxy-health file was written.
            pending: BaseException | None = None
            for name, save in (
                ("health history", self._write_health_history),
                ("proxy health history", self._save_proxy_health_history),
            ):
                try:
                    await asyncio.to_thread(save)
                except Exception:
                    logger.exception("Could not persist %s after the run.", name)
                except BaseException as exc:
                    pending = pending or exc
            if pending is not None:
                raise pending

    async def _pipeline_body(
        self,
        results: list[Any],
        output_file: str,
        publish: bool,
    ) -> int:
        start = self._prepare_run_state()
        if self._section("validator").get("ru_transfer_check") is True:
            contribution = RuSourceContribution()
            for result in results:
                source_list = normalize_list_type(getattr(result, "list_type", "mixed"))
                contribution.eligible[(_result_name(result), source_list)] = set()
            self._context.ru_contribution = contribution

        if not results:
            logger.warning("No source results fetched — pipeline produced nothing.")
            return await self._finish_empty_run(
                output_file,
                status="no_sources",
                publish=publish,
            )

        # 2. Parse all content into Config objects grouped by source list type.
        configs_by_list = await self._parse_all_by_list(results)
        total_count = sum(len(v) for v in configs_by_list.values())
        logger.info(
            "Parsed %d configs total across %d list group(s).",
            total_count,
            len(configs_by_list),
        )
        if total_count == 0:
            logger.warning(
                "No configs parsed from sources — pipeline produced nothing.",
            )
            return await self._finish_empty_run(
                output_file,
                status="no_configs_parsed",
                publish=publish,
            )

        # 3. Preprocess each list type: garbage -> country -> dedup -> sample.
        #    Sorting is deferred to step 4 (combined) and step 7 (splits) so
        #    each config is sorted exactly once, not twice.  This gives a fair
        #    share to each list in the combined output (blacklist + whitelist
        #    balanced 50/50 instead of blacklist dominating).
        preprocessed_by_list: dict[str, list[Config]] = {}
        for list_type, group in configs_by_list.items():
            preprocessed = self._preprocess_configs(list(group), label=list_type)
            if preprocessed:
                preprocessed_by_list[list_type] = preprocessed

        if not preprocessed_by_list:
            logger.warning("No configs matched allowed countries.")
            return await self._finish_empty_run(
                output_file,
                status="no_allowed_countries",
                publish=publish,
            )

        validated_by_list = await self._validate_liveness_by_list(
            preprocessed_by_list,
        )
        if self._context.ru_contribution is not None:
            self._context.ru_contribution.passed = {
                cfg.dedup_key for group in validated_by_list.values() for cfg in group
            }
        preprocessed_by_list = validated_by_list
        if not preprocessed_by_list:
            logger.warning("No configs survived liveness validation.")
            return await self._finish_empty_run(
                output_file,
                status="no_live_configs",
                publish=publish,
            )
        preprocessed_by_list = self._apply_quality_filters(preprocessed_by_list)
        if not preprocessed_by_list:
            logger.warning("No configs survived quality/history filters.")
            return await self._finish_empty_run(
                output_file,
                status="no_quality_configs",
                publish=publish,
            )

        # 4. Build combined output from all live configs, then round-robin by
        #    country so no single country dominates while alternatives exist.
        max_total = self._max_configs()

        combined: list[Config] = []
        for configs in preprocessed_by_list.values():
            combined.extend(configs)

        # Dedup (same server in both lists).
        all_live_configs = self._dedup_only(combined)

        combined = self._country_balanced_limit(all_live_configs, max_total)
        logger.info(
            "Combined after dedup+country-balance: %d configs.",
            len(combined),
        )
        # Certificate-verification / transport policy outcome for this pool,
        # counted and logged ONCE before anything is written (the writers apply
        # the same gate per config). The run summary carries the numbers, so
        # "how many configs were published with a verification bypass" is a
        # number an operator can read rather than a log line to grep.
        self._writer.record_tls_policy(combined)

        # 5. Write combined output (blocking file IO off the event loop).
        count = await asyncio.to_thread(self._write_output, combined, output_file)
        self._record_output_stats("combined", output_file, combined)
        logger.info("Wrote %d configs to %s.", count, output_file)
        output_files = [output_file]
        split_output_files = self._split_output_files(output_file)

        # An output-path alias is refused BEFORE anything is written. Settings
        # validation rejects a collision between two CONFIGURED paths, but the
        # runner's own default (publisher.output_file absent) and a --output
        # override are invisible to it — and checking after the write (as this
        # did) still let the Clash document land on top of the base64
        # subscription, because the publish validator then classified the
        # clobbered file as the Clash output and accepted the YAML.
        clash_target = self._clash_output_target()
        clash_aliases_output = clash_target is not None and self._same_output_path(
            clash_target,
            output_file,
        )
        if clash_aliases_output:
            logger.error(
                "Refusing to write the Clash output: it resolves to the same "
                "file as the main subscription (%s). The base64 subscription "
                "would be overwritten with a YAML document.",
                output_file,
            )
        else:
            # Blocking file IO off the event loop (see _write_output above).
            clash_file = await asyncio.to_thread(
                self._writer._write_clash_output,
                combined,
            )
            if clash_file:
                output_files.append(clash_file)
                # Copied (not recomputed): the writer counted exactly the set the
                # YAML keeps (alive + expressible). Recomputing here with the
                # base64 predicate would count inexpressible configs the file
                # does not hold. _finish_empty_run already records it the same
                # way, so both summary shapes stay comparable.
                clash_stats = self._writer.context.output_stats.get("clash")
                if isinstance(clash_stats, dict):
                    self._output_stats["clash"] = clash_stats
                else:
                    self._record_output_stats("clash", clash_file, combined)

        mix_output_file = self._mix_output_file(output_file, split_output_files)
        if mix_output_file:
            mix_configs = self._build_mixed_output(preprocessed_by_list, max_total)
            if mix_configs:
                mix_count = await asyncio.to_thread(
                    self._write_output, mix_configs, mix_output_file
                )
                self._record_output_stats("mix", mix_output_file, mix_configs)
                logger.info("Wrote %d mix configs to %s.", mix_count, mix_output_file)
            else:
                await asyncio.to_thread(self._write_empty_output, mix_output_file)
                self._record_output_stats("mix", mix_output_file, [])
                logger.warning("No configs for mix output.")
            output_files.append(mix_output_file)

        # 6. Write split outputs — sort+limit each preprocessed list now
        #    (deferred from step 3 so the combined path sorts only once).
        #    A non-empty input can still sort to zero configs (whitelist
        #    balance with no RU servers, max_configs_in_output <= 0); such a
        #    slice must go through _write_empty_output so it is registered as
        #    empty and skipped by the per-file publish floor — a watermark
        #    written via _write_output is non-zero on disk and would
        #    overwrite the working published file.
        for list_type, split_file in split_output_files.items():
            split_pre = preprocessed_by_list.get(list_type, [])
            if list_type == "whitelist":
                # Whitelist: 80% RU servers, 20% EU countries by default.
                split_configs = (
                    self._whitelist_balance(split_pre, max_total) if split_pre else []
                )
            else:
                split_configs = self._sort_and_limit(split_pre) if split_pre else []
            if split_configs:
                split_count = await asyncio.to_thread(
                    self._write_output, split_configs, split_file
                )
                self._record_output_stats(list_type, split_file, split_configs)
                logger.info(
                    "Wrote %d %s configs to %s.",
                    split_count,
                    list_type,
                    split_file,
                )
            else:
                await asyncio.to_thread(self._write_empty_output, split_file)
                self._record_output_stats(list_type, split_file, [])
                logger.warning("No configs for %s output.", list_type)
            output_files.append(split_file)

        # The subscription paths are reserved: location_output_dir may point at
        # the directory that holds them, and the cleanup mask would delete the
        # split/mix files written a few lines above.
        location_output_files = await asyncio.to_thread(
            self._write_location_outputs,
            all_live_configs,
            self._configured_subscription_output_paths(output_file),
        )
        output_files.extend(location_output_files)

        run_status = (
            "validation_disabled"
            if self._liveness_stats.get("status") == "disabled"
            else "ok"
        )
        await asyncio.to_thread(self._write_health_history)
        output_files.extend(
            await asyncio.to_thread(
                self._write_stats_history,
                run_status,
                validated_by_list,
            )
        )
        await asyncio.to_thread(self._save_proxy_health_history)
        # Blocking file IO off the event loop, like every other file-touching
        # step in this method: _make_publish_plan resolves paths and stats
        # them, and _validate_publish_plan re-reads and fully decodes the
        # subscription (base64) and parses the Clash twin (YAML). With an
        # unlimited output that stalls the loop long enough to delay every
        # other coroutine — probe timeouts and heartbeats included.
        plan = await asyncio.to_thread(
            self._make_publish_plan,
            output_files,
            output_file,
            combined_count=count,
            extra_subscription_paths=location_output_files,
            requested=publish,
        )
        summary_file = await asyncio.to_thread(
            self._write_run_summary,
            run_status,
            plan,
        )
        if summary_file and not plan.invalid:
            plan.paths.append(summary_file)
            plan.metadata_paths.add(_canonical_output_path(summary_file))
            await asyncio.to_thread(self._validate_publish_plan, plan)
            if plan.invalid:
                plan.paths = []
        elif summary_file:
            plan.paths = []

        if publish:
            self._record_publish_result(
                await self._publish_files(
                    plan.paths,
                    combined_output_file=output_file,
                    plan=plan,
                )
            )
            if summary_file:
                await self._finalize_publish_summary(summary_file, plan)
        else:
            self._publish_outcome = PublishOutcome(
                requested=False,
                succeeded=True,
                no_publish=True,
            )
            if summary_file:
                await asyncio.to_thread(
                    self._rewrite_summary_publish,
                    summary_file,
                    self._publish_outcome,
                )

        elapsed = time.monotonic() - start
        logger.info("Pipeline finished in %.2fs with %d configs.", elapsed, count)
        return count

    # --- stage 1: fetch ---

    def _published_source_results(self, output_file: str) -> list[Any]:
        """Build parse-stage inputs from the last published split files.

        Each split file becomes one synthetic source result, so the regular
        parse stage (link extraction, per-link parsing) runs unchanged. The
        watermark vmess line is dropped: it is display-only and would otherwise
        be re-validated and republished as a fake config.
        """
        import base64

        splits = self._split_output_files(output_file)
        results: list[Any] = []
        unreadable: list[str] = []
        linkless: list[str] = []
        for list_type, path in splits.items():
            if list_type not in ("blacklist", "whitelist"):
                continue
            try:
                raw = resolve_safe_output_path(
                    path,
                    base_dir=self.project_root,
                ).read_text(encoding="utf-8")
            except Exception as exc:
                logger.warning("Published %s file unreadable: %s", list_type, exc)
                unreadable.append(list_type)
                continue
            text = raw.strip()
            # validate=True (unlike the default decoder, which silently drops
            # non-alphabet characters) + a URL-scheme check first: a plain-text
            # fallback file must not decode into garbage instead of failing
            # the decode and keeping its raw lines.
            if "://" not in text:
                with contextlib.suppress(Exception):
                    text = base64.b64decode(text, validate=True).decode("utf-8")
            links = [
                line.strip()
                for line in text.splitlines()
                if "://" in line.strip() and not is_watermark_vmess(line.strip())
            ]
            if not links:
                logger.warning("Published %s file has no links: %s", list_type, path)
                linkless.append(list_type)
                continue
            results.append(
                SimpleNamespace(
                    name=f"published-{list_type}",
                    list_type=list_type,
                    files=[(path, "\n".join(links))],
                    default_country=None,
                )
            )
        # Every CONFIGURED split must be revalidated, or not at all — with one
        # distinction: UNREADABLE (missing/corrupt file) refuses, LINK-LESS
        # (present and valid, zero configs) proceeds with the rest. A missing
        # file is a local/partial state: publishing the rest would overwrite
        # the healthy subscription with part of it. A link-less file is a
        # persisted repo state instead (the fast-track reads the checkout, so
        # a link-less split means the repo itself holds no configs for that
        # list — a steady state when a list yields nothing alive): refusing
        # would fail every hourly run and let the live lists go stale too.
        # The empty-slice publish guard withholds the empty slices, and the
        # skip is recorded in the run summary as degraded. The required
        # set derives from the configured splits instead of a hardcoded pair:
        # a deployment with only one split made the fast-track permanently
        # unusable.
        configured_types = {
            list_type for list_type in splits if list_type in ("blacklist", "whitelist")
        }
        found_types = {str(getattr(result, "list_type", "")) for result in results}
        missing = sorted(configured_types - found_types)
        if configured_types and missing:
            unreadable_missing = sorted(set(missing) & set(unreadable))
            if unreadable_missing or not results:
                msg = (
                    "rerun_published requires every published split file to be "
                    f"readable next to {output_file}; unreadable or link-less: "
                    f"{', '.join(missing)}. Revalidating a partial set would "
                    "overwrite the healthy subscription with part of it."
                )
                raise FileNotFoundError(msg)
            skipped = sorted(set(missing) - set(unreadable))
            logger.warning(
                "rerun_published proceeding without link-less published "
                "splits: %s. Combined/mix outputs are rebuilt from the "
                "remaining lists; the skipped slices stay as published.",
                ", ".join(skipped),
            )
            self._partial_rerun_skipped = skipped
        return results

    async def _fetch_sources(self) -> list[Any]:
        """Fetch all sources via the SourceFetcher stage."""
        # Reset first: this is the per-run boundary for the fetch outcome (a
        # rerun_published path never gets here and reports {}), and
        # _prepare_run_state runs AFTER fetch, where a reset would erase the
        # stats this very run just captured.
        self._run_source_stats = {}
        self._state = await self._fetcher.run(self._state, self._context)
        # Snapshot the fetch outcome for this run's summary; see
        # _run_source_stats for why the context attribute alone is not enough.
        self._run_source_stats = dict(self._context.source_stats)
        return self._state.sources

    # --- stage 2: parse ---

    async def _parse_all_by_list(
        self,
        results: list[Any],
    ) -> dict[str, list[Config]]:
        """Parse all source results grouped by normalized list type."""
        self._state.sources = list(results)
        try:
            self._state = await self._parser.run(self._state, self._context)
        finally:
            # The parse stage owns one shared LLM client; its run is over, so
            # the connection must not outlive the stage (and in --continuous
            # mode, accumulate one open client per run).
            await self._parser.aclose()
        return self._state.parsed

    # --- stage 3: country filter ---

    # --- optional network liveness validation ---

    async def _validator_proxy_urls(self) -> list[str]:
        """Return configured validator proxies, including optional free pool."""
        return await self._liveness._validator_proxy_urls()

    async def _validate_liveness_by_list(
        self,
        configs_by_list: dict[str, list[Config]],
    ) -> dict[str, list[Config]]:
        """Optionally run TCP/TLS/Xray liveness checks for each list type."""
        result = await self._liveness.validate_by_list(configs_by_list)
        self._liveness_stats = self._context.liveness_stats
        self._set_canonical_liveness_stats(result)
        return result

    def _set_canonical_liveness_stats(
        self,
        final_configs_by_list: Mapping[str, list[Config]] | None = None,
    ) -> None:
        lists = self._liveness_stats.get("lists")
        if not isinstance(lists, dict):
            return
        for list_name, item in lists.items():
            if not isinstance(item, dict):
                continue
            final_configs = None
            if final_configs_by_list is not None:
                final_configs = final_configs_by_list.get(str(list_name), [])
            alive, checked = canonical_liveness_counts(
                self._liveness_stats,
                item,
                final_configs,
            )
            item["alive"] = alive
            item["checked"] = checked

    # --- stage 3+5: aggregate (split into dedup + sort/limit) ---

    def _dedup_only(self, configs: list[Config]) -> list[Config]:
        """Deduplicate configs by (address, port). Delegates to DedupFilter."""
        return DedupFilter.dedup_only(configs)

    def _sort_and_limit(self, configs: list[Config]) -> list[Config]:
        """Sort and limit configs (dedup already done). Delegates to Aggregator."""
        return self._aggregator._sort_and_limit(configs)

    def _country_balanced_limit(
        self,
        configs: list[Config],
        max_total: int,
    ) -> list[Config]:
        """Limit configs by taking one server per country in repeated rounds."""
        return self._aggregator._country_balanced_limit(configs, max_total)

    def _write_health_history(self) -> str | None:
        """Persist health history. Kept for compatibility."""
        return self._quality.health.save()

    def _update_health_history(self, checked_configs: list[Config]) -> None:
        """Update per-config health history. Kept for compatibility."""
        self._quality.health.update(checked_configs)

    def _update_source_health(
        self,
        checked_configs: list[Config],
        list_stats: dict[str, Any],
    ) -> None:
        """Update per-source health history. Kept for compatibility."""
        self._quality.health.update_sources(checked_configs, list_stats)

    def _apply_quality_filters(
        self,
        configs_by_list: dict[str, list[Config]],
    ) -> dict[str, list[Config]]:
        """Apply quality filters. Delegates to QualityFilter."""
        result = self._quality.apply(configs_by_list)
        # Quality writes its stats onto the shared context. The runner's
        # snapshot is only re-bound to that same dict after the liveness
        # stage, so mirror the key for direct pre-liveness calls — and skip
        # the write entirely when the two names already alias one dict
        # (the old unconditional line was a silent self-assignment there).
        if self._liveness_stats is not self._context.liveness_stats:
            quality_stats = self._context.liveness_stats.get("quality")
            if quality_stats is not None:
                self._liveness_stats["quality"] = quality_stats
        return result

    def _preprocess_configs(
        self,
        configs: list[Config],
        *,
        label: str,
    ) -> list[Config]:
        """Preprocess configs: garbage -> country -> dedup -> sample (see filter.py)."""
        return self._preprocessor.preprocess(configs, label=label)

    def _whitelist_balance(self, configs: list[Config], max_total: int) -> list[Config]:
        """Build whitelist output: mostly RU servers plus EU fallback servers."""
        return self._aggregator._whitelist_balance(configs, max_total)

    def _build_mixed_output(
        self,
        preprocessed_by_list: dict[str, list[Config]],
        max_total: int,
    ) -> list[Config]:
        """Build a strict 50/50 blacklist + whitelist mix from live configs."""
        return self._aggregator._build_mixed_output(preprocessed_by_list, max_total)

    def _process_configs(
        self,
        configs: list[Config],
        *,
        label: str,
    ) -> list[Config]:
        """Run configs through the full pipeline: preprocess -> sort -> limit.

        This is the *standalone* path used by :meth:`_process_and_write_configs`
        (and tests) when a single list is processed and written directly,
        without interleaving.  The combined path in :meth:`run` calls
        :meth:`_preprocess_configs` instead and defers sort/limit to avoid
        double-sorting.

        Returns processed, sorted, limited configs (or empty list if nothing
        survived).  Does NOT write to disk — caller handles output.
        """
        configs = self._preprocess_configs(configs, label=label)
        if not configs:
            return []
        configs = self._sort_and_limit(configs)
        logger.info("%s after aggregation: %d configs.", label, len(configs))
        return configs

    def _process_and_write_configs(
        self,
        configs: list[Config],
        output_file: str,
        *,
        label: str,
    ) -> int:
        """Filter, aggregate, and write a single output file."""
        configs = self._process_configs(configs, label=label)
        if not configs:
            logger.warning("No configs for %s output.", label)
            self._write_empty_output(output_file)
            return 0

        count = self._write_output(configs, output_file)
        logger.info("Wrote %d %s configs to %s.", count, label, output_file)
        return count

    def _split_output_files(self, combined_output_file: str) -> dict[str, str]:
        """Return configured split output files keyed by normalized list type.

        Two collision types are detected — in both the **first** entry wins
        and the duplicate is skipped with a warning (no silent data loss):

        - **Same list_type**: two keys normalize to the same list type
          (e.g. ``blacklist`` and ``bl`` both -> ``blacklist``).
        - **Same path**: two different list_types point to the same file
          path — without this check ``run()`` would write the file twice
          and the second write would silently clobber the first.
        """
        pcfg = self._section("publisher")
        raw = pcfg.get("split_output_files", {})
        if not isinstance(raw, dict):
            return {}

        result: dict[str, str] = {}
        seen_paths: set[str] = set()
        combined_canon = _canonical_output_path(combined_output_file)
        for key, path in raw.items():
            list_type = normalize_list_type(key)
            if list_type == "mixed":
                # The schema accepts this key (mixed is a valid list type), so
                # an operator who wrote it got no error and no output: a
                # "mixed" split is the combined file, configured separately via
                # mix_output_file. Say so instead of dropping it silently.
                logger.warning(
                    "split_output_files: ignoring key %r — 'mixed' is the "
                    "combined subscription, not a split; use "
                    "publisher.mix_output_file for the mixed output.",
                    key,
                )
                continue
            if not path:
                # The other four collision cases here all warn; this one used to
                # be the only silent one, so `split_output_files: {blacklist: }`
                # produced no file and no message. The strict schema rejects an
                # empty value, so this is only reachable through the lenient
                # constructor every tool/helper uses — still worth saying.
                logger.warning(
                    "split_output_files: ignoring key '%s' — it has no path.",
                    key,
                )
                continue
            path_str = str(path)
            if _canonical_output_path(path_str) == combined_canon:
                # A split that aliases the combined output would be written
                # twice and the second write would clobber the first. The
                # same-list-type and same-path collisions below both warn,
                # so this one must as well — silently dropping it left the
                # operator with no output and no reason.
                logger.warning(
                    "split_output_files: key '%s' points to the combined "
                    "output '%s' — ignoring to prevent overwriting. Fix: use "
                    "a distinct output path.",
                    key,
                    path_str,
                )
                continue
            if list_type in result:
                logger.warning(
                    "split_output_files: key '%s' normalizes to '%s' which is "
                    "already mapped to '%s' — ignoring path '%s'. "
                    "Fix: remove the duplicate key or use a distinct list_type.",
                    key,
                    list_type,
                    result[list_type],
                    path_str,
                )
                continue
            canon = _canonical_output_path(path_str)
            if canon in seen_paths:
                owner = next(
                    (
                        lt
                        for lt, p in result.items()
                        if _canonical_output_path(p) == canon
                    ),
                    "?",
                )
                logger.warning(
                    "split_output_files: path '%s' is already used by "
                    "list_type '%s' — ignoring duplicate for '%s' to "
                    "prevent overwriting. Fix: use a distinct output path.",
                    path_str,
                    owner,
                    list_type,
                )
                continue
            seen_paths.add(canon)
            result[list_type] = path_str
        return result

    def _mix_output_file(
        self,
        combined_output_file: str,
        split_output_files: dict[str, str] | None = None,
    ) -> str | None:
        """Return configured 50/50 mix output path, if enabled and non-conflicting."""
        pcfg = self._section("publisher")
        path = pcfg.get("mix_output_file")
        if not path:
            return None

        path_str = str(path)
        if _canonical_output_path(path_str) == _canonical_output_path(
            combined_output_file
        ):
            logger.warning(
                "mix_output_file points to the combined output '%s' — ignoring.",
                combined_output_file,
            )
            return None

        split_paths = {
            _canonical_output_path(p) for p in (split_output_files or {}).values()
        }
        if _canonical_output_path(path_str) in split_paths:
            logger.warning(
                "mix_output_file path '%s' is already used by a split output — "
                "ignoring to prevent overwriting.",
                path_str,
            )
            return None

        return path_str

    def _write_empty_secondary_outputs(self, combined_output_file: str) -> list[str]:
        """Clear configured split and mix outputs on empty runs.

        Returns:
            Paths of the emptied location files, which the caller must publish
            too — they are not part of the statically configured output set.
        """
        split_output_files = self._split_output_files(combined_output_file)
        self._write_empty_split_outputs(combined_output_file)
        mix_output_file = self._mix_output_file(
            combined_output_file,
            split_output_files,
        )
        if mix_output_file:
            self._write_empty_output(mix_output_file)
        # Writing no countries empties every existing location file instead of
        # deleting it, so the published per-country lists are replaced as well.
        return self._write_location_outputs(
            [],
            self._configured_subscription_output_paths(combined_output_file),
        )

    def _configured_subscription_output_paths(
        self,
        combined_output_file: str,
    ) -> list[str]:
        """Return all subscription paths that should stay in sync on every run.

        Includes combined, mix, and split outputs. Location files are omitted
        here because they are not statically configured — the writer reports
        the ones it emptied.
        """
        paths: list[str] = [combined_output_file]
        split_output_files = self._split_output_files(combined_output_file)
        paths.extend(split_output_files.values())
        mix_output_file = self._mix_output_file(
            combined_output_file,
            split_output_files,
        )
        if mix_output_file:
            paths.append(mix_output_file)
        # Dedup by canonical path so "./output/x.txt" and "output/x.txt"
        # do not produce two publish targets for one file.
        seen: set[str] = set()
        unique: list[str] = []
        for p in paths:
            canon = _canonical_output_path(p)
            if canon in seen:
                continue
            seen.add(canon)
            unique.append(p)
        return unique

    def _min_publish_configs(self) -> int:
        """Floor on the number of configs that must survive before the run's

        subscription files are republished. Below this many, publishing would
        overwrite a working subscription with a near-empty one (typically after
        an infrastructure/validation failure), so the previously published
        subscription is kept instead. Mirrors the floor in ``_finish_empty_run``.
        """
        raw = self._section("publisher").get("min_publish_configs")
        value = Settings.as_int(raw, 10)
        if value < 0:
            logger.warning(
                "publisher.min_publish_configs=%r is negative; using default 10 "
                "instead of publishing empty subscriptions.",
                raw,
            )
            return 10
        return value

    async def _finish_empty_run(
        self,
        output_file: str,
        *,
        status: str,
        publish: bool,
    ) -> int:
        """Write empty subscription artifacts and optionally publish.

        Subscription artifacts become watermark-only placeholders on an empty
        run — they are still written LOCALLY, because the workflow's verify
        step and any local tooling read them, and because a stale file from the
        previous run must not be left behind. None of them is PUBLISHED, and
        that no longer depends on ``publisher.min_publish_configs``: the
        empty-slice guard is unconditional, so an empty or watermark-only
        subscription, split, mix or combined output is never published over a
        file that holds working configs (see
        :meth:`_filter_empty_subscription_slices`). The floor used to have to
        live in code as well, because the workflow's "<10" check runs in a
        later step, after publication — a network-failure run used to wipe the
        live subscription while CI could only mourn it.

        Metadata (run summary, stats history, health history) still goes out so
        tooling sees the empty status, and the retired per-country location
        files are still published: a location file is emptied precisely to
        retire a country that disappeared remotely, which no other artifact
        does. The previously published subscription stays untouched until a run
        with real content replaces it.
        """
        # Blocking file IO off the event loop (see _pipeline).
        await asyncio.to_thread(self._write_empty_output, output_file)
        # Reset the run stats BEFORE the location outputs are recorded: the
        # secondary-output writer reports every emptied location file into
        # _output_stats, and a reset after that (as it used to be) wiped the
        # location_* entries from the run summary of every empty run.
        self._output_stats = {}
        self._empty_output_files = set()
        location_files = await asyncio.to_thread(
            self._write_empty_secondary_outputs, output_file
        )

        # Keep run-summary outputs in sync with the empty files we just wrote.
        self._record_output_stats("combined", output_file, [])
        clash_output_file = self._writer._clash_output_file()
        # Same alias guard as the populated path: emptying the Clash output
        # would put `proxies: []` on top of the subscription just written
        # above, and the publish validator would then accept the YAML.
        if clash_output_file and not self._same_output_path(
            clash_output_file,
            output_file,
        ):
            await asyncio.to_thread(self._writer._write_empty_clash_output)
            self._record_output_stats("clash", clash_output_file, [])
        elif clash_output_file:
            logger.error(
                "Skipping the empty Clash output: it resolves to the main "
                "subscription (%s).",
                output_file,
            )
        split_output_files = self._split_output_files(output_file)
        for list_type, split_file in split_output_files.items():
            self._record_output_stats(list_type, split_file, [])
        mix_output_file = self._mix_output_file(output_file, split_output_files)
        if mix_output_file:
            self._record_output_stats("mix", mix_output_file, [])

        await asyncio.to_thread(self._write_health_history)
        await asyncio.to_thread(self._save_proxy_health_history)
        stats_files = await asyncio.to_thread(self._write_stats_history, status)
        publish_paths = [
            *self._subscription_paths_for_plan(output_file, location_files),
        ]
        publish_paths.extend(stats_files)
        plan = await asyncio.to_thread(
            self._make_publish_plan,
            publish_paths,
            output_file,
            combined_count=0,
            extra_subscription_paths=location_files,
            requested=publish,
        )
        summary_file = await asyncio.to_thread(
            self._write_run_summary,
            status,
            plan,
        )
        if summary_file and not plan.invalid:
            plan.paths.append(summary_file)
            plan.metadata_paths.add(_canonical_output_path(summary_file))
            await asyncio.to_thread(self._validate_publish_plan, plan)
            if plan.invalid:
                plan.paths = []
        elif summary_file:
            plan.paths = []
        if publish:
            self._record_publish_result(
                await self._publish_files(
                    plan.paths,
                    combined_output_file=output_file,
                    plan=plan,
                )
            )
            if summary_file:
                await self._finalize_publish_summary(summary_file, plan)
        else:
            self._publish_outcome = PublishOutcome(
                requested=False,
                succeeded=True,
                no_publish=True,
            )
            if summary_file:
                await asyncio.to_thread(
                    self._rewrite_summary_publish,
                    summary_file,
                    self._publish_outcome,
                )
        return 0

    def _write_empty_split_outputs(self, combined_output_file: str) -> None:
        """Clear configured split outputs on empty runs."""
        for split_file in self._split_output_files(combined_output_file).values():
            self._write_empty_output(split_file)

    def _write_location_outputs(
        self,
        configs: list[Config],
        reserved_paths: Iterable[str] | None = None,
    ) -> list[str]:
        result = self._writer._write_location_outputs(configs, reserved_paths)
        for key, value in self._writer.context.output_stats.items():
            if key.startswith("location_"):
                self._output_stats[key] = value
        return result

    def _save_proxy_health_history(self) -> None:
        if self._proxy_health_history is None or not self._proxy_health_file:
            return
        try:
            self._proxy_health_history.save(self._proxy_health_file)
            logger.info(
                "Saved proxy health history (%d entries) to %s.",
                len(self._proxy_health_history.records),
                self._proxy_health_file,
            )
        except Exception as exc:
            logger.warning("Failed to save proxy health history: %s", exc)

    def _status_output_file(self) -> str | None:
        """Return run-summary output path, if configured."""
        pcfg = self._section("publisher")
        raw = pcfg.get("status_output_file")
        if not raw:
            return None
        return str(raw)

    def _record_output_stats(
        self,
        name: str,
        output_file: str,
        configs: list[Config],
    ) -> None:
        """Store exact output counts/countries before raw links lose metadata.

        Membership is :func:`~src.aggregator.output.is_publishable` — the very
        predicate the writer used to fill the file — and the operator's
        ``allow_insecure_tls`` decision is read from the writer rather than
        defaulted. That matters because :meth:`_validate_base64_output`
        compares the decoded line count of the file against this number and
        rejects the whole batch on a mismatch: a summary that disagreed with the
        writer did not merely mis-report, it emptied ``plan.paths`` and
        invalidated the run summary too. The two ways it used to disagree were
        an unapplied :func:`~src.parsers.base.publish_gate` (a config the twins
        withhold was still counted) and a control-character check run on the
        bare ``raw_link`` while the writer had already capped and country-stamped
        it (a link published with the injected character chopped off was counted
        as dropped).

        The predicate is called directly, with the operator's
        ``allow_insecure_tls`` read from the writer, rather than through a local
        wrapper: there is exactly one membership rule in the codebase
        (:func:`~src.aggregator.output.published_link`, reached through
        :func:`~src.aggregator.output.is_publishable`) and every call site that
        reports on a written file spells it out, so no second spelling can drift.
        """
        allow_insecure_tls = self._writer.allow_insecure_tls
        if name == "combined" and self._context.ru_contribution is not None:
            self._context.ru_contribution.combined = {
                cfg.dedup_key
                for cfg in configs
                if is_publishable(cfg, allow_insecure_tls=allow_insecure_tls)
            }
        country_counts = Counter(
            str(cfg.country).upper()
            for cfg in configs
            if is_publishable(cfg, allow_insecure_tls=allow_insecure_tls)
            and getattr(cfg, "country", None)
        )
        self._output_stats[name] = {
            "file": self._repo_path_for(output_file) or output_file,
            "count": sum(
                1
                for cfg in configs
                if is_publishable(cfg, allow_insecure_tls=allow_insecure_tls)
            ),
            "countries": dict(country_counts.most_common()),
        }

    def _degraded_reasons(
        self,
        same_content: list[list[str]] | None = None,
    ) -> list[str]:
        """One-line reasons a run's alive pool collapsed in some list.

        A full Xray sweep that leaves every candidate dead is almost always a
        probe-infrastructure failure (dead SOCKS proxies), not input that is
        100% dead — surface it in run-summary.json and Telegram instead of
        reporting a healthy "ok" run with an empty subscription. Fast-track
        runs also report configured splits skipped as link-less, so a partial
        revalidation never looks like a full one.

        Both collapse rules share one sample-size floor
        (:data:`_DEGRADED_MIN_CHECKED`) and one rate boundary
        (:data:`_DEGRADED_MAX_ALIVE_RATE`, inclusive). They used to disagree:
        the zero-alive rule fired from 50 checked configs while the rate rule
        needed 100, so 1-2 survivors out of 50-99 configs — the exact shape of
        a dead pool — was reported as a healthy run.

        A mixed ``xray_enabled`` + ``singbox_enabled`` run keeps the generic
        "checked" label: the canonical counts are the SUM of both backends, so
        calling that number "Xray-checked" would name the wrong probe.

        Args:
            same_content: Groups from :meth:`_identical_output_groups`, already
                computed by the summary writer on the same pass.
        """
        reasons: list[str] = []
        for skipped in self._partial_rerun_skipped:
            reasons.append(
                f"{skipped}: published split has no links, skipped from "
                "fast-track revalidation",
            )
        lists = (self._liveness_stats or {}).get("lists") or {}
        if isinstance(lists, dict):
            for list_name, stats in lists.items():
                if not isinstance(stats, dict):
                    continue
                alive, checked = canonical_liveness_counts(
                    self._liveness_stats,
                    stats,
                )
                singbox_enabled = bool(self._liveness_stats.get("singbox_enabled"))
                uses_xray = (
                    bool(self._liveness_stats.get("xray_enabled"))
                    and not singbox_enabled
                ) or (not singbox_enabled and bool(stats.get("xray_checked")))
                checked_label = "Xray-checked" if uses_xray else "checked"
                if checked < _DEGRADED_MIN_CHECKED:
                    continue
                if alive == 0:
                    reasons.append(
                        f"{list_name}: 0 alive from {checked} {checked_label} configs",
                    )
                elif alive / checked <= _DEGRADED_MAX_ALIVE_RATE:
                    # A collapse to near-zero is the same probe-infrastructure
                    # signature as a collapse to zero. The 2% floor mirrors
                    # source_bad_alive_rate and is inclusive, so 1/50 counts.
                    reasons.append(
                        f"{list_name}: alive rate {alive}/{checked} "
                        f"({alive / checked:.1%}) below "
                        f"{_DEGRADED_MAX_ALIVE_RATE:.0%} — suspected "
                        "probe-infrastructure failure",
                    )
        reasons.extend(self._degeneration_reasons(same_content))
        return reasons

    def _output_content_digests(self) -> dict[str, str]:
        """Digest the bytes of every recorded output file, keyed by canonical path.

        Reads the files that are already on disk; a missing/unreadable file is
        skipped rather than treated as "identical to everything else". Blocking
        IO — callers run it via ``asyncio.to_thread``.
        """
        digests: dict[str, str] = {}
        for entry in self._output_stats.values():
            if not isinstance(entry, dict):
                continue
            raw_file = entry.get("file")
            if not isinstance(raw_file, str) or not raw_file:
                continue
            try:
                path = resolve_safe_output_path(raw_file, base_dir=self.project_root)
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
            except (OSError, ValueError):
                continue
            digests[_canonical_output_path(raw_file)] = digest
        return digests

    def _identical_output_groups(self) -> list[list[str]]:
        """Return groups of two or more byte-identical subscription outputs.

        Identity is a starting point, not a verdict: once one list stops
        contributing the combined file, the surviving split and the mix can all
        end up byte-identical while every count in the summary still looks
        healthy — but two outputs can also legitimately hold the same configs
        (one alive config reaching both a split and its country file). Every
        group is therefore reported; :meth:`_same_content_degradation` decides
        which ones are degeneration and which are informational.
        """
        by_digest: dict[str, list[str]] = {}
        repo_by_canonical: dict[str, str] = {}
        for entry in self._output_stats.values():
            if not isinstance(entry, dict):
                continue
            raw_file = entry.get("file")
            if isinstance(raw_file, str) and raw_file:
                repo_by_canonical.setdefault(
                    _canonical_output_path(raw_file),
                    self._repo_path_for(raw_file) or raw_file,
                )
        for canonical, digest in self._output_content_digests().items():
            by_digest.setdefault(digest, []).append(canonical)
        return [
            sorted(repo_by_canonical.get(path, path) for path in group)
            for group in by_digest.values()
            if len(group) > 1
        ]

    def _recorded_outputs_by_path(self) -> dict[str, tuple[str, int | None]]:
        """Map every canonical output path to its recorded name and count.

        The count is ``None`` when the entry carries no numeric one — an
        unreadable count is NOT zero configs (see
        :meth:`_recorded_output_count`), and the same-content rule must not
        read it as an empty contributor.
        """
        recorded: dict[str, tuple[str, int | None]] = {}
        for name, entry in self._output_stats.items():
            if not isinstance(entry, dict):
                continue
            raw_file = entry.get("file")
            if not isinstance(raw_file, str) or not raw_file:
                continue
            recorded.setdefault(
                _canonical_output_path(raw_file),
                (name, self._recorded_output_count(name)),
            )
        return recorded

    def _empty_list_contributors(self) -> list[str]:
        """Recorded list slices (configured splits) that produced nothing.

        Per-country location outputs are deliberately NOT contributors: an
        empty ``subscription-FI.txt`` means that country yielded no config, not
        that a list stopped contributing, and treating it as one would flag
        every run that has a country with no survivors.
        """
        empty: list[str] = []
        for name, entry in sorted(self._output_stats.items()):
            if not isinstance(entry, dict):
                continue
            if name in _NON_LIST_OUTPUT_NAMES or name.startswith("location_"):
                continue
            if self._recorded_output_count(name) == 0:
                empty.append(name)
        return empty

    def _describe_same_content(self, group: list[str]) -> str:
        """Render a byte-identical group as ``path (N configs)`` entries.

        Counts travel with the paths because they are what separates a
        one-config coincidence from a whole list duplicated onto another file.
        """
        recorded = self._recorded_outputs_by_path()
        parts: list[str] = []
        for path in group:
            _, count = recorded.get(_canonical_output_path(path), ("", None))
            if count is None:
                parts.append(f"{path} (count unknown)")
                continue
            parts.append(f"{path} ({count} {'config' if count == 1 else 'configs'})")
        return ", ".join(parts)

    def _same_content_counts(self, groups: list[list[str]]) -> dict[str, int]:
        """Recorded config count per path of every byte-identical group.

        ``same_content_outputs`` answers WHICH files are identical; this
        answers how big they are. A path without a recorded count is omitted
        rather than reported as zero — an unreadable count is not an empty
        output.
        """
        recorded = self._recorded_outputs_by_path()
        counts: dict[str, int] = {}
        for group in groups:
            for path in group:
                count = recorded.get(_canonical_output_path(path), ("", None))[1]
                if count is not None:
                    counts[path] = count
        return dict(sorted(counts.items()))

    def _same_content_degradation(self, group: list[str]) -> str | None:
        """Return why a byte-identical output group is degeneration, or ``None``.

        ``None`` means identity alone proves nothing: every member recorded at
        least one config, so the group is informational (see
        :meth:`_degeneration_reasons` for the rules and the reasoning).

        Args:
            group: Repo-relative paths from :meth:`_identical_output_groups`,
                two or more byte-identical outputs.
        """
        recorded = self._recorded_outputs_by_path()
        members: list[tuple[str, str, int | None]] = []
        for path in group:
            name, count = recorded.get(_canonical_output_path(path), ("?", None))
            members.append((path, name, count))
        joined = ", ".join(path for path, _, _ in members)
        empty = [member for member in members if member[2] == 0]
        if empty and len(empty) != len(members):
            names = ", ".join(sorted({name for _, name, _ in empty}))
            return (
                f"outputs are byte-identical: {joined} — {names} recorded 0 "
                "configs, yet its file carries the same bytes as a populated "
                "output: an empty slice was duplicated onto populated output"
            )
        empty_lists = self._empty_list_contributors()
        if {name for _, name, _ in members} >= _PRIMARY_OUTPUT_NAMES and empty_lists:
            return (
                f"outputs are byte-identical: {joined} — combined, blacklist "
                "and mix collapsed onto one file while "
                f"{', '.join(empty_lists)} produced nothing: a list has stopped "
                "contributing to these files"
            )
        return None

    def _degeneration_reasons(
        self,
        same_content: list[list[str]] | None = None,
    ) -> list[str]:
        """Report an output degeneration and an empty whitelist slice.

        Byte identity is a SIGNAL, not a verdict. A group of byte-identical
        outputs only proves that a list stopped contributing when an output
        that contributed NOTHING is one of the files: a run whose blacklist
        split and whose ``subscription-US.txt`` each hold the same single alive
        config is healthy, and calling that degeneration put ``degraded: true``
        and "a list has stopped contributing" on a good run. The rules, applied
        to each group in the order below:

        1. An output recorded with 0 configs shares its bytes with an output
           that has some — impossible unless the empty file was never emptied
           (a failed write, a stale copy, one path written twice). Degraded:
           an empty contributor duplicated onto populated output.
        2. ``combined``, ``blacklist`` and ``mix`` all hold the same bytes
           while a list slice recorded 0 configs — the primary outputs
           collapsed onto the surviving list. Degraded.
        3. Otherwise every member recorded at least one config, so the identity
           is INFORMATIONAL: two slices legitimately holding the same configs
           (a one-country run, a run with a single alive config, one list
           duplicated by the mix). Logged with the counts, reported in
           ``same_content_outputs`` / ``same_content_counts``, never degraded.

        Withholding is never evidence on its own: ``min_publish_configs``
        withholds every small slice as a matter of course, which is most of
        what the old blanket rule fired on.

        Args:
            same_content: Groups from :meth:`_identical_output_groups`. The
                caller that already computed them (the summary writer) passes
                them in, because grouping hashes every output file and this runs
                on the same pass.

        Scoped to populated runs on purpose: on an empty run every file is a
        watermark-only placeholder, so they are all byte-identical by
        construction and the run ``status`` already says the pipeline produced
        nothing. Reporting it as degeneration too would drown that signal.
        """
        if self._recorded_output_count("combined") == 0:
            return []
        reasons: list[str] = []
        groups = (
            same_content
            if same_content is not None
            else self._identical_output_groups()
        )
        informational: list[str] = []
        for group in groups:
            reason = self._same_content_degradation(group)
            if reason is None:
                informational.append(self._describe_same_content(group))
                continue
            reasons.append(reason)
        if informational:
            logger.info(
                "Byte-identical outputs, informational only — every output in "
                "the group holds at least one config, so no list stopped "
                "contributing: %s.",
                "; ".join(informational),
            )
        if self._recorded_output_count("whitelist") == 0:
            reasons.append(
                "whitelist: output slice is empty (0 configs) — the whitelist "
                "list produced nothing this run",
            )
        return reasons

    def _recorded_output_count(self, name: str) -> int | None:
        """Config count recorded for one output, or ``None`` when not recorded.

        A MISSING count is unknown, not zero: every recorded entry gets its
        count from :meth:`_record_output_stats`, so an entry without one was
        never measured, and reading it as "0 configs" made the same-content
        rule call a perfectly populated output an empty contributor.
        """
        entry = self._output_stats.get(name)
        if not isinstance(entry, dict):
            return None
        raw = entry.get("count")
        if raw is None:
            return None
        try:
            return int(raw)
        except (TypeError, ValueError):
            return None

    def _write_run_summary(
        self,
        status: str,
        publish_plan: _PublishPlan | None = None,
    ) -> str | None:
        """Write machine-readable run metadata for Telegram and debugging.

        On success the path is also recorded in ``self._last_summary_path`` so
        callers can distinguish "this run wrote its summary" from "an older
        summary file happens to exist on disk".
        """
        self._last_summary_path = None
        output_file = self._status_output_file()
        if not output_file:
            logger.warning(
                "publisher.status_output_file is not configured — this run "
                "leaves no run summary, so the Telegram report and any "
                "operational tooling see nothing about it.",
            )
            return None

        self._set_canonical_liveness_stats()
        # Never publish working SOCKS5 proxy URLs in the summary output.
        # Internal liveness stats keep the raw URLs for debugging only.
        validation = dict(self._liveness_stats)
        validation.pop("proxy_urls", None)
        # Run-level alive/checked/alive%, summed over the disjoint source lists
        # and taken from whichever check actually ran (see _validation_totals).
        # A dashboard or a CI gate can read one number instead of re-deriving the
        # backend logic from `lists`. Added ONLY when the liveness stage produced
        # something: an empty `validation` is how "this run never reached
        # validation" is spelled, and the Telegram formatter reports exactly that
        # — filling the block in unconditionally turned every early-exit run into
        # "проверка выключена" (the operator disabled validation), which is the
        # opposite of what happened. `alive_pct` is None rather than 0 when
        # nothing was checked, so a validation-disabled run cannot be read as
        # "0% alive" either.
        if validation:
            alive_total, checked_total = _validation_totals(validation)
            validation["alive_total"] = alive_total
            validation["checked_total"] = checked_total
            # Clamped: the two totals come from independent per-list numbers, and
            # a backend that reports survivors without incrementing its own
            # checked counter (a fail-open survivor is exactly that) can make the
            # sum exceed the denominator. A percentage above 100 is a bug report,
            # not a number an operator can act on; `min` keeps the field a
            # percentage and leaves the raw totals (which disagree) visible beside
            # it.
            validation["alive_pct"] = (
                min(100.0, round(100.0 * alive_total / checked_total, 1))
                if checked_total
                else None
            )
        # One hashing pass feeds both the degraded reasons and the summary
        # field; an empty run skips it entirely (see _degeneration_reasons).
        same_content = (
            self._identical_output_groups()
            if self._recorded_output_count("combined") != 0
            else []
        )
        degraded_reasons = self._degraded_reasons(same_content)
        summary_outputs: dict[str, Any] = {}
        for name, entry in self._output_stats.items():
            if isinstance(entry, dict):
                normalized = dict(entry)
                raw_file = normalized.get("file")
                if isinstance(raw_file, str):
                    normalized["file"] = self._repo_path_for(raw_file) or raw_file
                summary_outputs[name] = normalized
            else:
                summary_outputs[name] = entry
        payload: dict[str, Any] = {
            "status": status,
            "generated_at": _utc_now(),
            "outputs": summary_outputs,
            "sources": dict(self._run_source_stats),
            "publish_floor_applied": dict(self._publish_floor_applied),
            "validation": validation,
            "settings_file": self._repo_path_for(self.settings_path)
            or Path(self.settings_path).name,
            "sources_file": self._repo_path_for(self.sources_path)
            or Path(self.sources_path).name,
            "telegram": {
                key: value
                for key, value in self._section("telegram").items()
                if key in {"alert_min_alive", "enabled"}
            },
        }
        if self._history.files:
            payload["continuity"] = self._history.files
        if self._context.ru_contribution is not None:
            payload["sources"]["by_source"] = self._context.ru_contribution.summary()
        # Certificate-verification / transport policy outcome, recorded by the
        # write stage over the pool it published. Only present once a pool
        # existed to decide about, so an empty run's summary is unchanged.
        tls_policy = self._context.tls_policy
        if tls_policy:
            payload["tls_policy"] = dict(tls_policy)
        if publish_plan is not None:
            payload["publish"] = {
                "requested": publish_plan.requested,
                "succeeded": None,
                "failed": False,
                "state": "planned",
                "changed": [],
                "unchanged": [],
                "metadata_only": False,
                "withheld": [
                    self._repo_path_for(path) or path for path in publish_plan.withheld
                ],
                "published": [],
                "failed_paths": [
                    self._repo_path_for(path) or path for path in publish_plan.invalid
                ],
                "no_publish": not publish_plan.requested,
                "phase": "planned",
            }
        else:
            payload["publish"] = {
                "requested": False,
                "succeeded": None,
                "failed": False,
                "state": "planned",
                "changed": [],
                "unchanged": [],
                "metadata_only": False,
                "withheld": [],
                "published": [],
                "failed_paths": [],
                "no_publish": True,
                "phase": "planned",
            }
        # One-glance health: a run whose alive pool collapsed in one list
        # while the pipeline still "works" used to look identical to a good
        # run in every machine-readable artifact.
        if degraded_reasons:
            payload["degraded"] = True
            payload["degraded_reasons"] = degraded_reasons
        # Same-content groups make a combined/blacklist/mix degeneration
        # machine-readable instead of only a warning line: every file still
        # has plausible counts, they are simply the same bytes. The groups
        # themselves are informational — `degraded` above is what says one is
        # a degeneration — and the counts ship with them so an operator can
        # tell a one-config coincidence from a duplicated list.
        if same_content:
            payload["same_content_outputs"] = same_content
            payload["same_content_counts"] = self._same_content_counts(same_content)
        if "publish" in payload:
            payload["publish_outcome"] = payload["publish"]
        try:
            path = resolve_safe_output_path(
                output_file,
                base_dir=self.project_root,
            )
        except ValueError:
            logger.exception("Unsafe run summary path %r rejected", output_file)
            return None
        try:
            # Atomic write: a crash mid-write must not leave a truncated
            # run-summary.json for CI and the Telegram reporter to read.
            write_text_atomic(
                path,
                json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
            )
        except Exception as exc:
            logger.warning("Could not write run summary %s: %s", output_file, exc)
            return None
        self._last_summary_path = output_file
        return output_file

    # --- stage 5: write ---

    def _write_stats_history(
        self,
        status: str,
        final_configs_by_list: Mapping[str, list[Config]] | None = None,
    ) -> list[str]:
        """Append this run to the trend history and redraw the SVG badge.

        Both files are published with the subscriptions, so the badge in the
        README and the Telegram diff-alert survive run boundaries.

        The badge is rendered from the history only AFTER the JSON write is
        confirmed: ``append_run_stats`` returns ``(history, None)`` when the
        write failed, and publishing an SVG built from that in-memory list
        would put a badge in the README that disagrees with the persisted
        history until some later run happened to fix it. In that case nothing
        from the trend pair is published — no badge, no history.
        """
        if not self._liveness_stats:
            # Early-fail runs (no sources / no configs / no countries) never
            # reached liveness; a zeros entry would dip the badge for a
            # fetch hiccup without saying anything about the proxies.
            return []
        try:
            self._set_canonical_liveness_stats(final_configs_by_list)
            from src.scheduler.stats_history import (
                DEFAULT_STATS_HISTORY_FILE,
                DEFAULT_TREND_SVG_FILE,
                append_run_stats,
                render_trend_svg,
                run_stats_entry,
            )

            # Live next to the run summary: the Telegram diff-alert reads
            # stats-history.json from Path(status_file).parent, so a custom
            # output directory must not leave the trend files behind in the
            # default output/ while the summary (and the alert) look elsewhere.
            history_file = DEFAULT_STATS_HISTORY_FILE
            svg_file = DEFAULT_TREND_SVG_FILE
            status_output = self._status_output_file()
            if status_output:
                status_path = self._resolve_project_path(
                    str(status_output),
                    self.project_root,
                )
                parent = status_path.parent
                history_file = str(parent / "stats-history.json")
                svg_file = str(parent / "alive-trend.svg")
            entry = run_stats_entry(
                self._liveness_stats,
                status,
                final_configs_by_list=final_configs_by_list,
            )
            history, history_path = append_run_stats(entry, history_file)
            if history is None or history_path is None:
                # history is None: the path could not be resolved, so there is
                # no trend to render from a phantom list.
                # history_path is None: the JSON append FAILED but the history
                # was still returned. Rendering and publishing an SVG from it
                # shipped a badge that disagrees with the persisted history
                # until the next successful run.
                if history is not None:
                    logger.warning(
                        "Stats history was not persisted; skipping the trend "
                        "render so the published badge matches the history file."
                    )
                return []
            svg_path = render_trend_svg(history, svg_file)
            if svg_path is None:
                # The trend pair is published atomically: a README badge from
                # the previous run disagrees with a freshly published history.
                # render_trend_svg returns None on any render/write failure.
                logger.warning(
                    "Trend SVG was not rendered; withholding stats history so "
                    "the published badge matches the history file."
                )
                return []
            return [
                self._repo_path_for(path) or path
                for path in (history_path, svg_path)
                if path
            ]
        except Exception as exc:
            logger.warning("Stats history write failed: %s", exc)
            return []

    def _write_output(self, configs: list[Config], output_file: str) -> int:
        """Write the subscription file via ``write_subscription``."""
        return self._writer._write_output(configs, output_file)

    def _write_empty_output(self, output_file: str) -> None:
        """Ensure the output file exists as a valid base64 subscription."""
        self._writer._write_empty_output(output_file)
        # Record it so the per-file publish floor can skip this empty slice
        # instead of overwriting a previously working published file.
        # Canonical key: normpath alone never equated "output\\x" and
        # "output/x" across spellings.
        self._empty_output_files.add(_canonical_output_path(output_file))

    def _rewrite_summary_status(self, output_file: str, status: str) -> None:
        """Overwrite the ``status`` field of an existing run summary file.

        Used after a publish failure: the summary was written with ``"ok"``
        before the publish result was known, and the local copy should not
        keep claiming success the repo copy is not entitled to.

        Blocking file IO — async callers must run this via
        ``await asyncio.to_thread(...)``.
        """
        try:
            path = resolve_safe_output_path(
                output_file,
                base_dir=self.project_root,
            )
        except ValueError:
            logger.exception("Unsafe run summary path %r rejected", output_file)
            return

        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(payload, dict):
                payload["status"] = status
                write_text_atomic(
                    path,
                    json.dumps(
                        payload,
                        ensure_ascii=False,
                        indent=2,
                        sort_keys=True,
                    ),
                )
        except Exception as exc:
            logger.warning("Could not rewrite run summary %s: %s", output_file, exc)

    def _rewrite_summary_publish(
        self,
        output_file: str,
        outcome: PublishOutcome,
    ) -> bool:
        try:
            path = resolve_safe_output_path(
                output_file,
                base_dir=self.project_root,
            )
            payload = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(payload, dict):
                outcome_payload = outcome.as_dict()
                payload["publish"] = outcome_payload
                payload["publish_outcome"] = outcome_payload
                if self._history.files:
                    self._history.finalize(outcome)
                    payload["continuity"] = self._history.files
                    stale_files = [
                        str(info.get("file"))
                        for info in self._history.files.values()
                        if info.get("stale")
                    ]
                    if stale_files and outcome.requested:
                        logger.warning(
                            "Published subscription file(s) older than "
                            "publisher.stale_after_hours: %s",
                            ", ".join(stale_files),
                        )
                if outcome.failed:
                    payload["status"] = "publish_failed"
                write_text_atomic(
                    path,
                    json.dumps(
                        payload,
                        ensure_ascii=False,
                        indent=2,
                        sort_keys=True,
                    ),
                )
                return True
        except Exception as exc:
            logger.warning("Could not update run summary publish state: %s", exc)
        return False

    def _mark_summary_sync_failed(self, summary_file: str) -> None:
        previous = self._publish_outcome
        repo_path = self._repo_path_for(summary_file) or str(summary_file)
        failed_paths = list(dict.fromkeys([*previous.failed_paths, repo_path]))
        self._publish_outcome = PublishOutcome(
            requested=previous.requested,
            succeeded=False,
            failed=True,
            changed=list(previous.changed),
            unchanged=list(previous.unchanged),
            metadata_only=previous.metadata_only,
            withheld=list(previous.withheld),
            published=list(previous.published),
            failed_paths=failed_paths,
            no_publish=previous.no_publish,
        )
        self._publish_ok = False
        logger.error(
            "Final run-summary synchronization failed; subscription artifacts "
            "were not retried and the publish outcome remains failed."
        )

    async def _publish_final_summary(self, summary_file: str) -> PublishOutcome:
        repo_path = self._repo_path_for(summary_file)
        if repo_path is None:
            return PublishOutcome(
                requested=True,
                succeeded=False,
                failed=True,
                failed_paths=[summary_file],
            )
        try:
            path = resolve_safe_output_path(
                summary_file,
                base_dir=self.project_root,
            )
            content = await asyncio.to_thread(path.read_text, encoding="utf-8")
            payload = json.loads(content)
            publish_payload = (
                payload.get("publish") if isinstance(payload, dict) else None
            )
            publish_succeeded = (
                publish_payload.get("succeeded")
                if isinstance(publish_payload, dict)
                else None
            )
            publish_state = (
                publish_payload.get("state")
                if isinstance(publish_payload, dict)
                else None
            )
            if (
                not isinstance(publish_payload, dict)
                or not isinstance(publish_succeeded, bool)
                or not isinstance(publish_state, str)
                or publish_state == "planned"
                or (publish_succeeded is False and publish_state != "failed")
                or (publish_succeeded is True and publish_state == "failed")
            ):
                # Said out loud: a summary written by an older release has no
                # ``state`` key, and the follow-up then degrades to a silent
                # no-op — the one failure here an operator cannot explain from
                # the run log.
                logger.warning(
                    "Run summary %s has no settled publish state (%s) — "
                    "skipping the final follow-up publish.",
                    repo_path,
                    (
                        "missing"
                        if not isinstance(publish_payload, dict)
                        else f"state={publish_state!r}, succeeded={publish_succeeded!r}"
                    ),
                )
                return PublishOutcome(
                    requested=True,
                    succeeded=False,
                    failed=True,
                    failed_paths=[repo_path],
                )
        except (OSError, UnicodeError, ValueError) as exc:
            logger.error(
                "Could not prepare final run-summary follow-up (%s).",
                type(exc).__name__,
            )
            return PublishOutcome(
                requested=True,
                succeeded=False,
                failed=True,
                failed_paths=[repo_path],
            )

        try:
            async with contextlib.AsyncExitStack() as stack:
                publisher = await self._enter_shared_publisher(stack)
                if publisher is None:
                    ok = await self._publish(summary_file, repo_path=repo_path)
                    return PublishOutcome.from_bool(
                        bool(ok),
                        requested=True,
                        paths=[repo_path],
                    )

                batch_method = getattr(publisher, "publish_files", None)
                if callable(batch_method):
                    kwargs: dict[str, Any] = {}
                    try:
                        parameters: Mapping[str, inspect.Parameter] = inspect.signature(
                            batch_method
                        ).parameters
                    except (TypeError, ValueError):
                        parameters = {}
                    if "metadata_paths" in parameters or any(
                        parameter.kind is inspect.Parameter.VAR_KEYWORD
                        for parameter in parameters.values()
                    ):
                        kwargs = {
                            "metadata_paths": {repo_path},
                            "subscription_paths": set(),
                        }
                    raw_outcome = batch_method(
                        {repo_path: content},
                        "finalize run summary",
                        **kwargs,
                    )
                    if inspect.isawaitable(raw_outcome):
                        raw_outcome = await raw_outcome
                else:
                    file_method = getattr(publisher, "publish_file", None)
                    if not callable(file_method):
                        return PublishOutcome(
                            requested=True,
                            succeeded=False,
                            failed=True,
                            failed_paths=[repo_path],
                        )
                    raw_outcome = file_method(
                        repo_path,
                        content,
                        "finalize run summary",
                    )
                    if inspect.isawaitable(raw_outcome):
                        raw_outcome = await raw_outcome

                if isinstance(raw_outcome, PublishOutcome):
                    return raw_outcome
                if isinstance(raw_outcome, bool):
                    return PublishOutcome.from_bool(
                        raw_outcome,
                        requested=True,
                        paths=[repo_path],
                    )
                return PublishOutcome(
                    requested=True,
                    succeeded=False,
                    failed=True,
                    failed_paths=[repo_path],
                )
        except Exception as exc:
            logger.error(
                "Final run-summary follow-up publish failed (%s).",
                type(exc).__name__,
            )
            return PublishOutcome(
                requested=True,
                succeeded=False,
                failed=True,
                failed_paths=[repo_path],
            )

    async def _finalize_publish_summary(
        self,
        summary_file: str,
        plan: _PublishPlan | None,
    ) -> None:
        rewritten = await asyncio.to_thread(
            self._rewrite_summary_publish,
            summary_file,
            self._publish_outcome,
        )
        if not rewritten:
            if self._publish_outcome.succeeded:
                self._mark_summary_sync_failed(summary_file)
            return
        if (
            not self._last_publish_call_completed
            or not self._publish_outcome.requested
            or plan is None
            or plan.invalid
            or not plan.requested
        ):
            return
        summary_norm = _canonical_output_path(summary_file)
        if not any(_canonical_output_path(path) == summary_norm for path in plan.paths):
            return

        follow_up = await self._publish_final_summary(summary_file)
        if follow_up.succeeded:
            logger.info("Published finalized run summary in bounded follow-up.")
            return
        self._mark_summary_sync_failed(summary_file)
        await asyncio.to_thread(
            self._rewrite_summary_publish,
            summary_file,
            self._publish_outcome,
        )

    # --- stage 6: publish ---

    def _subscription_paths_for_plan(
        self,
        combined_output_file: str,
        extra: Iterable[str] = (),
    ) -> list[str]:
        paths = self._configured_subscription_output_paths(combined_output_file)
        paths.extend(extra)
        clash = self._writer._clash_output_file()
        if clash:
            paths.append(clash)
        return self._unique_publish_paths(paths)

    def _expected_output_count(self, path: str) -> int | None:
        target = _canonical_output_path(path)
        for entry in self._output_stats.values():
            if not isinstance(entry, dict):
                continue
            raw_file = entry.get("file")
            if not isinstance(raw_file, str):
                continue
            if _canonical_output_path(raw_file) != target:
                continue
            try:
                return int(entry.get("count", 0))
            except (TypeError, ValueError):
                return None
        return None

    def _validate_base64_output(self, path: str, expected: int | None) -> str | None:
        try:
            resolved = resolve_safe_output_path(path, base_dir=self.project_root)
            raw = resolved.read_text(encoding="utf-8").strip()
            if not raw:
                return "empty output file"
            if "://" in raw:
                return "plain-text fallback is not publishable"
            decoded = base64.b64decode("".join(raw.split()), validate=True).decode(
                "utf-8",
            )
        except (OSError, UnicodeError, ValueError, binascii.Error) as exc:
            return f"invalid base64 subscription: {exc}"
        count = 0
        for line in decoded.splitlines():
            value = line.strip()
            if not value or is_watermark_vmess(value):
                continue
            if "://" not in value:
                return "decoded subscription contains a non-link line"
            count += 1
        if expected is not None and count != expected:
            return f"decoded count {count} != recorded count {expected}"
        return None

    def _validate_clash_output(self, path: str, expected: int | None) -> str | None:
        try:
            resolved = resolve_safe_output_path(path, base_dir=self.project_root)
            data = yaml.safe_load(resolved.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            return f"invalid Clash YAML: {exc}"
        if not isinstance(data, dict) or not isinstance(data.get("proxies"), list):
            return "Clash YAML has no proxies list"
        if any(not isinstance(item, dict) for item in data["proxies"]):
            return "Clash YAML contains a non-mapping proxy"
        if expected is not None and len(data["proxies"]) != expected:
            return f"Clash count {len(data['proxies'])} != recorded count {expected}"
        return None

    def _validate_publish_plan(self, plan: _PublishPlan) -> None:
        if plan.requested:
            for path in plan.paths:
                repo_path = self._repo_path_for(path)
                if repo_path is None or not repo_path.lower().startswith(
                    _PUBLISH_PATH_PREFIX
                ):
                    if path not in plan.invalid:
                        plan.invalid.append(path)
                    logger.error(
                        "Publish path %s is outside the output/ allowlist.",
                        path,
                    )
        summary_path = self._status_output_file()
        summary_norm = _canonical_output_path(summary_path) if summary_path else ""
        for path in plan.paths:
            norm = _canonical_output_path(path)
            if norm in plan.subscription_paths:
                clash_norm = _canonical_output_path(
                    self._writer._clash_output_file() or "",
                )
                combined_norm = _canonical_output_path(plan.combined_output_file)
                if clash_norm and clash_norm == combined_norm:
                    # The Clash target and the subscription are the same file.
                    # Classifying the single path by the Clash predicate made a
                    # `proxies:` document sitting on top of the base64
                    # subscription validate as a perfectly good Clash twin, so
                    # the broken state published cleanly. Refuse instead.
                    if path not in plan.invalid:
                        plan.invalid.append(path)
                    logger.error(
                        "Clash output resolves to the main subscription (%s); "
                        "refusing to publish an aliased output path.",
                        path,
                    )
                    continue
                expected = self._expected_output_count(path)
                error = (
                    self._validate_clash_output(path, expected)
                    if norm == clash_norm
                    else self._validate_base64_output(path, expected)
                )
            elif norm == summary_norm:
                try:
                    payload = json.loads(
                        resolve_safe_output_path(
                            path,
                            base_dir=self.project_root,
                        ).read_text(encoding="utf-8"),
                    )
                    if not isinstance(payload, dict):
                        error = "run summary is not an object"
                    else:
                        error = None
                except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                    error = f"invalid run summary: {exc}"
            else:
                error = None
            if error:
                plan.invalid.append(path)
                logger.error("Output validation rejected %s: %s", path, error)

    def _make_publish_plan(
        self,
        output_files: list[str],
        combined_output_file: str,
        *,
        combined_count: int | None = None,
        extra_subscription_paths: Iterable[str] = (),
        requested: bool = True,
    ) -> _PublishPlan:
        original = self._unique_publish_paths(output_files)
        subscription = self._subscription_paths_for_plan(
            combined_output_file,
            extra_subscription_paths,
        )
        subscription_norms = {_canonical_output_path(path) for path in subscription}
        plan = _PublishPlan(
            paths=list(original),
            subscription_paths=subscription_norms,
            metadata_paths=set(),
            requested=requested,
            combined_output_file=str(combined_output_file),
        )
        plan.metadata_paths = {
            _canonical_output_path(path) for path in original
        } - subscription_norms
        if self._min_publish_configs() > 0:
            if (
                combined_count is not None
                and combined_count < self._min_publish_configs()
            ):
                plan.paths = [
                    path
                    for path in plan.paths
                    if _canonical_output_path(path) not in subscription_norms
                ]
                logger.warning(
                    "Only %d configs survived validation, below "
                    "publisher.min_publish_configs=%d; subscription outputs "
                    "are withheld.",
                    combined_count,
                    self._min_publish_configs(),
                )
            plan.paths = self._filter_below_floor_subscription_slices(
                plan.paths,
                combined_output_file,
            )
        # Empty-slice protection is NOT part of the count floor, and not
        # conditional on anything else either. It used to live inside the
        # `min_publish_configs > 0` branch, so the documented opt-out
        # (`min_publish_configs: 0` = "publish whatever this run produced") also
        # switched OFF the guard that keeps a watermark-only split/mix from
        # overwriting a working published file; and it was then exempted again
        # for a fully empty run, which is the case where EVERY artifact is a
        # placeholder. `min_publish_configs: 0` now disables the numeric count
        # floor and nothing else: an output holding no publishable config is
        # never published over a file that does hold some.
        if _combined_output_is_empty(combined_count):
            logger.warning(
                "This run produced no publishable config: every subscription "
                "artifact is an empty placeholder and NONE of them is "
                "published, whatever publisher.min_publish_configs says. Only "
                "metadata (run summary, stats/health history) is published, "
                "and the previously published subscription stays live.",
            )
        plan.paths = self._filter_empty_subscription_slices(
            plan.paths,
            combined_output_file,
        )
        fallback_paths = {
            _canonical_output_path(path)
            for path in self._writer.context.output_stats.get("_fallback_paths", [])
        }
        if fallback_paths:
            logger.warning(
                "%d output file(s) fell back to plain-text format; withheld "
                "from publish: %s",
                len(fallback_paths),
                sorted(fallback_paths),
            )
            plan.paths = [
                path
                for path in plan.paths
                if _canonical_output_path(path) not in fallback_paths
            ]
        if self._history.files:
            held = self._history.evaluate(
                self._output_stats, self._liveness_stats, self._min_publish_configs()
            )
            hold_all = self._repo_path_for(combined_output_file) in held
            plan.paths = [
                p
                for p in plan.paths
                if _canonical_output_path(p) not in subscription_norms
                or (not hold_all and self._repo_path_for(p) not in held)
            ]
        plan.withheld = [
            path
            for path in original
            if _canonical_output_path(path) in subscription_norms
            and _canonical_output_path(path)
            not in {_canonical_output_path(item) for item in plan.paths}
        ]
        self._validate_publish_plan(plan)
        if plan.invalid:
            plan.paths = []
        return plan

    def _outcome_with_plan(
        self,
        outcome: PublishOutcome,
        plan: _PublishPlan | None,
    ) -> PublishOutcome:
        if plan is not None:
            outcome.withheld = list(
                dict.fromkeys(
                    [
                        *(
                            self._repo_path_for(path) or path
                            for path in outcome.withheld
                        ),
                        *(self._repo_path_for(path) or path for path in plan.withheld),
                    ],
                ),
            )
            outcome.failed_paths = [
                self._repo_path_for(path) or path for path in outcome.failed_paths
            ]
        if outcome.failed:
            return outcome
        subscription_changed = (
            any(
                _canonical_output_path(path) in plan.subscription_paths
                for path in outcome.changed
            )
            if plan is not None
            else False
        )
        if outcome.changed and not subscription_changed:
            outcome.metadata_only = True
        return outcome

    def _record_publish_result(self, result: bool | PublishOutcome) -> bool:
        if isinstance(result, PublishOutcome):
            self._publish_outcome = result
        else:
            self._publish_ok = bool(result)
            if result and not self._publish_outcome.requested:
                self._publish_outcome = PublishOutcome(
                    requested=True,
                    succeeded=True,
                )
            elif not result and not self._publish_outcome.failed:
                self._publish_outcome = PublishOutcome(
                    requested=True,
                    succeeded=False,
                    failed=True,
                )
        self._publish_ok = self._publish_outcome.succeeded
        return self._publish_ok

    async def publish_files(
        self,
        output_files: list[str],
        *,
        combined_output_file: str | None = None,
        plan: _PublishPlan | None = None,
    ) -> PublishOutcome:
        selected_plan = plan
        if selected_plan is None and combined_output_file is not None:
            selected_plan = self._make_publish_plan(
                output_files,
                combined_output_file,
                requested=True,
            )
        await self._publish_files(
            output_files,
            combined_output_file=combined_output_file,
            plan=selected_plan,
        )
        return self._publish_outcome

    def _record_publish_setup_failure(
        self,
        exc: BaseException,
        paths: list[str],
        plan: _PublishPlan | None = None,
    ) -> bool:
        """Turn a publisher setup failure into a failed publish outcome.

        Opening the publisher is where the api_base validation and the SSRF
        preflight (a real DNS lookup) run. Letting their ``ValueError`` — or any
        other entry failure — escape the publish step crashed the whole run:
        ``main.py`` reported exit 1 ("pipeline crashed") and the run summary
        kept the optimistic pre-publish state even though every stage had
        already succeeded. A publisher we could not even open is a publish
        failure, not a pipeline crash: exit 3 plus truthful state. A deliberate
        security rejection stays a failure and never becomes a silent success.
        """
        logger.error(
            "GitHub publisher setup failed (%s): %s",
            type(exc).__name__,
            _bounded_error_detail(exc),
        )
        outcome = PublishOutcome(
            requested=True,
            succeeded=False,
            failed=True,
            failed_paths=list(paths),
            withheld=list(plan.withheld) if plan is not None else [],
        )
        self._publish_outcome = self._outcome_with_plan(outcome, plan)
        self._publish_ok = False
        self._last_publish_call_completed = False
        return False

    async def _publish_files_legacy(
        self,
        output_files: list[str],
        combined_output_file: str | None,
    ) -> bool:
        self._last_publish_call_completed = False
        pcfg = self._section("publisher")
        configured = pcfg.get("output_file")
        if (
            combined_output_file is not None
            and configured
            and str(configured) != combined_output_file
        ):
            logger.warning(
                "publisher.output_file %r only renames the combined "
                "subscription inside the repository — locally it is still "
                "written to %r (--output), and the repo copy of that path is "
                "never refreshed.",
                str(configured),
                combined_output_file,
            )
        targets = self._unique_publish_paths(output_files)
        if not targets:
            self._publish_outcome = PublishOutcome(requested=True, succeeded=True)
            self._publish_ok = True
            return True
        published: list[str] = []
        failed: list[str] = []
        async with contextlib.AsyncExitStack() as stack:
            try:
                self._shared_publisher = await self._enter_shared_publisher(stack)
            except Exception as exc:
                self._shared_publisher = None
                return self._record_publish_setup_failure(exc, targets)
            try:
                for output_file in targets:
                    repo_path = self._repo_path_for(output_file)
                    if repo_path is None:
                        failed.append(output_file)
                        continue
                    self._last_publish_call_completed = True
                    try:
                        ok = bool(await self._publish(output_file, repo_path=repo_path))
                    except (GitHubPublishError, ValueError):
                        ok = False
                    if ok:
                        published.append(repo_path)
                    else:
                        failed.append(repo_path)
            finally:
                self._shared_publisher = None
        outcome = PublishOutcome(
            requested=True,
            succeeded=not failed,
            failed=bool(failed),
            changed=published,
            published=published,
            failed_paths=failed,
        )
        self._publish_outcome = outcome
        self._publish_ok = outcome.succeeded
        return outcome.succeeded

    async def _publish_files(
        self,
        output_files: list[str],
        *,
        combined_output_file: str | None = None,
        plan: _PublishPlan | None = None,
    ) -> bool:
        """Publish a prepared batch and retain its typed outcome."""
        self._last_publish_call_completed = False
        if plan is None:
            pcfg = self._section("publisher")
            _owner, _repo = self._publish_owner_repo(pcfg)
            custom_publish = (
                getattr(self._publish, "__func__", None) is not PipelineRunner._publish
            )
            if not self.github_token or not _owner or not _repo or custom_publish:
                return await self._publish_files_legacy(
                    output_files,
                    combined_output_file,
                )
            plan = _PublishPlan(
                paths=self._unique_publish_paths(output_files),
                requested=True,
                combined_output_file=str(combined_output_file)
                if combined_output_file
                else "",
            )
        selected_plan = plan
        targets = self._unique_publish_paths(
            selected_plan.paths if selected_plan is not None else output_files,
        )
        if selected_plan is not None and selected_plan.invalid:
            outcome = PublishOutcome(
                requested=True,
                succeeded=False,
                failed=True,
                withheld=list(selected_plan.withheld),
                failed_paths=list(selected_plan.invalid),
            )
            self._publish_outcome = self._outcome_with_plan(outcome, selected_plan)
            self._publish_ok = False
            logger.error(
                "Publish blocked by local output validation: %s",
                ", ".join(selected_plan.invalid),
            )
            return False
        if not targets:
            outcome = self._outcome_with_plan(
                PublishOutcome(
                    requested=True,
                    succeeded=True,
                    withheld=selected_plan.withheld if selected_plan else [],
                    metadata_only=bool(
                        selected_plan and selected_plan.withheld and selected_plan.paths
                    ),
                    no_publish=not selected_plan.paths if selected_plan else True,
                ),
                selected_plan,
            )
            self._publish_outcome = outcome
            self._publish_ok = outcome.succeeded
            if outcome.metadata_only:
                logger.info(
                    "Publish withheld all subscription outputs; metadata-only outcome."
                )
            else:
                logger.info("Publish no-op: no output candidates.")
            return outcome.succeeded

        content_by_path: dict[str, str] = {}
        repo_paths: dict[str, str] = {}
        for output_file in targets:
            repo_path = self._repo_path_for(output_file)
            if repo_path is None or not repo_path.lower().startswith(
                _PUBLISH_PATH_PREFIX
            ):
                outcome = PublishOutcome(
                    requested=True,
                    succeeded=False,
                    failed=True,
                    failed_paths=[output_file],
                    withheld=selected_plan.withheld if selected_plan else [],
                )
                self._publish_outcome = self._outcome_with_plan(outcome, selected_plan)
                self._publish_ok = False
                return False
            try:
                safe_path = resolve_safe_output_path(
                    output_file,
                    base_dir=self.project_root,
                )
                content_by_path[repo_path] = await asyncio.to_thread(
                    safe_path.read_text,
                    encoding="utf-8",
                )
            except Exception:
                logger.exception("Cannot read output file %s for publish", output_file)
                outcome = PublishOutcome(
                    requested=True,
                    succeeded=False,
                    failed=True,
                    failed_paths=[output_file],
                    withheld=selected_plan.withheld if selected_plan else [],
                )
                self._publish_outcome = self._outcome_with_plan(outcome, selected_plan)
                self._publish_ok = False
                return False
            repo_paths[output_file] = repo_path

        pcfg = self._section("publisher")
        commit_message = str(
            pcfg.get("commit_message", "auto-update configs [{timestamp}]"),
        ).replace("{timestamp}", _utc_commit_timestamp())
        subscription_repo_paths = {
            self._repo_path_for(path) or path
            for path in (selected_plan.paths if selected_plan else targets)
            if _canonical_output_path(path)
            in (selected_plan.subscription_paths if selected_plan else set())
        }
        metadata_repo_paths = {
            self._repo_path_for(path) or path
            for path in (selected_plan.paths if selected_plan else targets)
            if _canonical_output_path(path)
            not in (selected_plan.subscription_paths if selected_plan else set())
        }
        outcome = PublishOutcome()
        async with contextlib.AsyncExitStack() as stack:
            try:
                self._shared_publisher = await self._enter_shared_publisher(stack)
            except Exception as exc:
                self._shared_publisher = None
                return self._record_publish_setup_failure(
                    exc,
                    list(content_by_path),
                    selected_plan,
                )
            publisher = self._shared_publisher
            try:
                if publisher is None:
                    custom_publish = (
                        getattr(self._publish, "__func__", None)
                        is not PipelineRunner._publish
                    )
                    if custom_publish:
                        legacy_published: list[str] = []
                        legacy_failed: list[str] = []
                        for local_path, repo_path in repo_paths.items():
                            self._last_publish_call_completed = True
                            try:
                                ok = bool(
                                    await self._publish(
                                        local_path,
                                        repo_path=repo_path,
                                    )
                                )

                            except (GitHubPublishError, ValueError):
                                ok = False
                            if ok:
                                legacy_published.append(repo_path)
                            else:
                                legacy_failed.append(repo_path)
                        outcome = PublishOutcome(
                            requested=True,
                            succeeded=not legacy_failed,
                            failed=bool(legacy_failed),
                            changed=legacy_published,
                            published=legacy_published,
                            failed_paths=legacy_failed,
                        )
                    else:
                        outcome = PublishOutcome(
                            requested=True,
                            succeeded=False,
                            failed=True,
                            failed_paths=list(content_by_path),
                            withheld=selected_plan.withheld if selected_plan else [],
                        )
                else:
                    batch_method = getattr(publisher, "publish_files", None)
                    raw_outcome: PublishOutcome | bool | None = None
                    if batch_method is None:
                        published: list[str] = []
                        failed: list[str] = []
                        for local_path, repo_path in repo_paths.items():
                            self._last_publish_call_completed = True
                            try:
                                ok = bool(
                                    await self._publish(
                                        local_path,
                                        repo_path=repo_path,
                                    )
                                )

                            except (GitHubPublishError, ValueError):
                                ok = False
                            if ok:
                                published.append(repo_path)
                            else:
                                failed.append(repo_path)
                        outcome = PublishOutcome(
                            requested=True,
                            succeeded=not failed,
                            failed=bool(failed),
                            changed=published,
                            published=published,
                            failed_paths=failed,
                        )
                        raw_outcome = outcome
                    elif not inspect.iscoroutinefunction(batch_method):
                        raw_outcome = None
                    else:
                        try:
                            parameters = dict(
                                inspect.signature(batch_method).parameters,
                            )
                        except (TypeError, ValueError):
                            parameters = {}
                        accepts_classification = "metadata_paths" in parameters or any(
                            parameter.kind is inspect.Parameter.VAR_KEYWORD
                            for parameter in parameters.values()
                        )
                        self._last_publish_call_completed = True
                        try:
                            if accepts_classification:
                                raw_outcome = await batch_method(
                                    content_by_path,
                                    commit_message,
                                    metadata_paths=metadata_repo_paths,
                                    subscription_paths=subscription_repo_paths,
                                )
                            else:
                                raw_outcome = await batch_method(
                                    content_by_path,
                                    commit_message,
                                )
                        except (GitHubPublishError, ValueError) as exc:
                            logger.error("GitHub batch publish failed: %s", exc)
                            outcome = PublishOutcome(
                                requested=True,
                                succeeded=False,
                                failed=True,
                                failed_paths=list(content_by_path),
                            )
                            raw_outcome = outcome
                        except Exception as exc:
                            logger.exception("GitHub batch publish failed: %s", exc)
                            outcome = PublishOutcome(
                                requested=True,
                                succeeded=False,
                                failed=True,
                                failed_paths=list(content_by_path),
                            )
                            raw_outcome = outcome
                    if isinstance(raw_outcome, PublishOutcome):
                        outcome = raw_outcome
                    elif raw_outcome is not None:
                        outcome = PublishOutcome.from_bool(
                            bool(raw_outcome),
                            paths=list(content_by_path),
                        )
                    else:
                        published = []
                        failed = []
                        for local_path, repo_path in repo_paths.items():
                            self._last_publish_call_completed = True
                            try:
                                ok = bool(
                                    await self._publish(
                                        local_path,
                                        repo_path=repo_path,
                                    )
                                )

                            except (GitHubPublishError, ValueError):
                                ok = False
                            if ok:
                                published.append(repo_path)
                            else:
                                failed.append(repo_path)
                        outcome = PublishOutcome(
                            requested=True,
                            succeeded=not failed,
                            failed=bool(failed),
                            changed=published,
                            published=published,
                            failed_paths=failed,
                        )
            finally:
                self._shared_publisher = None
        outcome = self._outcome_with_plan(outcome, selected_plan)
        self._publish_outcome = outcome
        self._publish_ok = outcome.succeeded
        if outcome.failed:
            logger.error(
                "Publish failed atomically; %d path(s) failed: %s",
                len(outcome.failed_paths),
                ", ".join(outcome.failed_paths),
            )
        elif outcome.metadata_only:
            logger.info(
                "Publish completed metadata-only; subscription files were withheld."
            )
        elif not outcome.changed:
            logger.info("Publish no-op; all requested files were unchanged.")
        else:
            logger.info(
                "Published %d changed file(s) in one commit.",
                len(outcome.published),
            )
        return outcome.succeeded

    def _repo_path_for(self, output_file: str) -> str | None:
        """Return the repository path for a local output file.

        The publisher commits under the same path the file was written to, so
        a relative ``--output``/settings path maps 1:1. An ABSOLUTE local path
        (``C:\\...\\subscription-DE.txt``) must never become the commit path —
        the old code took the local path verbatim and committed garbage like
        ``C:/Users/...`` while the real subscription went stale. Absolute
        paths are mapped back relative to the project root when possible and
        rejected otherwise.
        """
        candidate = output_file.replace("\\", "/")
        if candidate.startswith("/") or (len(candidate) > 1 and candidate[1] == ":"):
            try:
                candidate = str(
                    Path(output_file).resolve().relative_to(self.project_root),
                )
            except (ValueError, OSError):
                return None
        if (
            not candidate
            or candidate.startswith(("..", "/"))
            or any(part == ".." for part in candidate.split("/"))
            or Path(candidate).is_absolute()
        ):
            return None
        candidate = posixpath.normpath(candidate)
        if candidate in {"", "."} or candidate.startswith("../"):
            return None
        # The Contents API path is always forward-slashed.
        return candidate.replace("\\", "/")

    def _is_empty_output_file(self, path: str) -> bool:
        """Return True when *path* exists and holds no content (an empty slice)."""
        try:
            resolved: Path
            try:
                resolved = resolve_safe_output_path(path, base_dir=self.project_root)
            except ValueError:
                resolved = Path(path)
            return resolved.stat().st_size == 0
        except OSError:
            return False

    def _publishable_link_count(self, path: str) -> int | None:
        """Return how many publishable links an output file holds.

        Decodes the base64 subscription and counts the lines that carry a link
        (``://``) and are not the display-only watermark — the same set
        :meth:`_validate_base64_output` treats as configs. A body whose lines
        carry no link therefore counts as zero: withholding that one file keeps
        the metadata publishable, where failing the whole plan on it (what the
        validator does) would also block the run summary. The Clash twin is read
        as YAML and answered with the length of its ``proxies`` list.

        Returns:
            The number of publishable configs, or ``None`` when the file cannot
            be read or decoded at all. ``None`` is deliberately NOT zero: a
            broken file is the publish validator's business to reject, while
            zero means "readable and provably empty".
        """
        try:
            resolved: Path
            try:
                resolved = resolve_safe_output_path(path, base_dir=self.project_root)
            except ValueError:
                resolved = Path(path)
            raw = resolved.read_text(encoding="utf-8")
        except (OSError, UnicodeError, ValueError):
            return None
        stripped = raw.strip()
        if not stripped:
            return 0
        if _canonical_output_path(path) == _canonical_output_path(
            str(self._writer._clash_output_file() or ""),
        ):
            try:
                data = yaml.safe_load(stripped)
            except yaml.YAMLError:
                return None
            proxies = data.get("proxies") if isinstance(data, dict) else None
            return len(proxies) if isinstance(proxies, list) else None
        if "://" in stripped:
            # A plain-text fallback: not a publishable subscription, but the
            # format is the fallback filter's and the validator's business, not
            # evidence that the file is an empty placeholder.
            return None
        try:
            decoded = base64.b64decode("".join(stripped.split()), validate=True).decode(
                "utf-8",
            )
        except (binascii.Error, UnicodeError, ValueError):
            return None
        return sum(
            1
            for line in decoded.splitlines()
            if "://" in line and not is_watermark_vmess(line.strip())
        )

    def _holds_no_publishable_config(self, path: str) -> bool:
        """Whether *path* is readable and provably free of publishable configs.

        A watermark-only subscription is the placeholder shape every writer
        produces for an empty slice, and it is NOT empty on disk — the recorded
        empty-output set and a byte-size check both miss it. Reading the file is
        what lets the guard see a combined output that the fail-closed
        dedup/sort stages emptied on a run that did have configs.
        """
        return self._publishable_link_count(path) == 0

    def _filter_empty_subscription_slices(
        self,
        output_files: list[str],
        combined_output_file: str,
    ) -> list[str]:
        """Drop empty/watermark-only subscription outputs, unconditionally.

        The combined floor above drops every subscription file when the whole
        run is too small; this guards the opposite cases, where a file that was
        written anyway holds NOTHING publishable:

        * an individual slice (split/mix/location) came back empty — a
          transient gap;
        * the whole run was empty, so every artifact is a placeholder;
        * the fail-closed dedup / sort / country-balance stages returned nothing
          (or crashed) on a run that had configs, so the combined was written
          through the normal writer and holds only the watermark — it is
          non-empty on disk, which is exactly why the recorded-empty set and a
          byte-size check cannot see it.

        In every one of those cases the file must not replace a previously
        working published one, so the check reads the file itself. It is NOT
        part of the count floor and runs whatever ``publisher.min_publish_configs``
        says: a watermark-only subscription carries zero configs whatever the
        floor is, and publishing one over a working file is strictly worse than
        keeping the previous file. ``min_publish_configs: 0`` therefore opts
        out of the numeric count floor ONLY — it can no longer retire a list by
        publishing an empty placeholder for it.

        Location files stay exempt: a per-country file is deliberately emptied
        to retire a country that disappeared REMOTELY, and the published copy
        of a vanished country would otherwise keep serving the previous run's
        configs forever (a published location file is only replaced when the
        same path is written again).
        """
        sub_slices = {
            _canonical_output_path(p)
            for p in self._configured_subscription_output_paths(combined_output_file)
        }
        sub_slices.update(self._empty_output_files)
        clash_output_file = self._writer._clash_output_file()
        if clash_output_file:
            sub_slices.add(_canonical_output_path(str(clash_output_file)))
        location_norms = {
            _canonical_output_path(str(entry.get("file")))
            for key, entry in self._output_stats.items()
            if isinstance(entry, dict)
            and isinstance(entry.get("file"), str)
            and (
                str(key).startswith("location_")
                or "location" in str(entry["file"]).lower()
            )
        }
        filtered: list[str] = []
        for f in output_files:
            norm = _canonical_output_path(f)
            if norm not in sub_slices or norm in location_norms:
                filtered.append(f)
                continue
            # An empty slice was written as a watermark placeholder (non-zero
            # bytes), so key off the recorded empty set, with the file content
            # as the authority: 0 bytes, and a base64 body whose only links are
            # the display watermark, are both "nothing publishable".
            is_empty = (
                norm in self._empty_output_files
                or self._is_empty_output_file(f)
                or self._holds_no_publishable_config(f)
            )
            if is_empty:
                logger.warning(
                    "Withholding %s: it holds no publishable config, so "
                    "publishing it would replace a working file with an empty "
                    "placeholder.",
                    f,
                )
                continue
            filtered.append(f)
        return filtered

    def _filter_below_floor_subscription_slices(
        self,
        output_files: list[str],
        combined_output_file: str,
    ) -> list[str]:
        """Drop subscription slices holding fewer than min_publish_configs.

        The combined floor guards the whole run, and the empty-slice filter
        above guards transient zero-config gaps; this guards the remaining
        hole, where a slice came out with 1..N-1 configs (a near-dead list, a
        drained country) and still published over a previously working file.
        Every drop is recorded in ``_publish_floor_applied`` and surfaced in
        run-summary.json — the floor used to act invisibly.
        """
        min_publish = self._min_publish_configs()
        if min_publish <= 0:
            return output_files
        # Config counts per output path, as recorded by _record_output_stats:
        # configured slices live under their own names, per-country location
        # files under "location_<xx>".
        counts: dict[str, int] = {}
        floored_paths: set[str] = set()
        for stat_key, entry in (self._output_stats or {}).items():
            if not isinstance(entry, dict):
                continue
            stat_file = entry.get("file")
            if not stat_file or "count" not in entry:
                continue
            norm = _canonical_output_path(str(stat_file))
            try:
                counts[norm] = int(entry["count"])
            except (TypeError, ValueError):
                continue
            if stat_key.startswith("location_") or "location" in str(stat_file):
                floored_paths.add(norm)
            elif stat_key == "clash":
                # The YAML twin is a per-file floor subject too: configs
                # inexpressible in Mihomo shrink it below the base64 twin's
                # count, and a near-empty YAML must not overwrite a working
                # published one.
                floored_paths.add(norm)
        combined_norm = _canonical_output_path(combined_output_file)
        floored_paths.update(
            p
            for p in (
                _canonical_output_path(path)
                for path in self._configured_subscription_output_paths(
                    combined_output_file
                )
            )
            if p and p != combined_norm
        )
        location_norms = {
            norm
            for norm in floored_paths
            if any(
                str(key).startswith("location_")
                or "location" in str(entry.get("file", "")).lower()
                for key, entry in (self._output_stats or {}).items()
                if isinstance(entry, dict)
                and _canonical_output_path(str(entry.get("file", ""))) == norm
            )
        }
        if not floored_paths:
            return output_files
        filtered: list[str] = []
        for f in output_files:
            norm = _canonical_output_path(f)
            count = counts.get(norm)
            if (
                norm in floored_paths
                and count is not None
                and count < min_publish
                and (norm not in location_norms or count > 0)
            ):
                self._publish_floor_applied[str(f)] = count
                logger.warning(
                    "Skipping publish of %s: %d config(s) below the per-file "
                    "floor (min_publish_configs=%d); the last good file stays "
                    "published.",
                    f,
                    count,
                    min_publish,
                )
                continue
            filtered.append(f)
        return filtered

    @staticmethod
    def _unique_publish_paths(output_files: list[str]) -> list[str]:
        """Drop duplicate output paths, ignoring separator/case differences.

        Location files are built with :class:`pathlib.Path` (``output\\x.txt``
        on Windows) while configured outputs keep the ``output/x.txt`` spelling
        from settings, so plain string dedup let the same file be committed
        twice — two Contents API round trips racing on one repo path.
        Uses the same canonical form as the empty-slice and fallback filters.
        """
        seen: set[str] = set()
        unique: list[str] = []
        for output_file in output_files:
            key = _canonical_output_path(output_file)
            if key in seen:
                continue
            seen.add(key)
            unique.append(output_file)
        return unique

    @staticmethod
    def _publish_owner_repo(pcfg: dict[str, Any]) -> tuple[str, str]:
        """Resolve the ``(owner, repo)`` publish target.

        ``publisher.owner``/``publisher.repo`` win; the GITHUB_OWNER +
        GITHUB_REPO env pair comes next (that is what CI sets). The final
        fallback is ``GITHUB_REPOSITORY`` — always exported on Actions
        runners, unlike the ``github.event`` payload, which carries no
        ``repository`` on schedule (the main trigger) and used to leave
        every scheduled publish with an empty repo and exit 3. Deliberately
        NO hardcoded default slug here: publishing must never silently
        target a different repository than the one configured.
        """
        owner = str(pcfg.get("owner") or os.environ.get("GITHUB_OWNER") or "")
        repo = str(pcfg.get("repo") or os.environ.get("GITHUB_REPO") or "")
        if owner and repo:
            return owner, repo
        repository = (os.environ.get("GITHUB_REPOSITORY") or "").strip().strip("/")
        if "/" in repository:
            slug_owner, _, slug_repo = repository.partition("/")
            return owner or slug_owner, repo or slug_repo
        return owner, repo

    async def _enter_shared_publisher(
        self,
        stack: contextlib.AsyncExitStack,
    ) -> Any | None:
        """Open one ``GitHubPublisher`` for a whole publish batch, if possible.

        Args:
            stack: Exit stack that owns the publisher for the batch.

        Returns:
            The entered publisher, or ``None`` when publishing is not
            configured — :meth:`_publish` then reports the exact reason per
            file, exactly as it did before.
        """
        pcfg = self._section("publisher")
        owner, repo = self._publish_owner_repo(pcfg)
        if not self.github_token or not owner or not repo:
            return None
        branch = pcfg.get("branch") or os.environ.get("GITHUB_BRANCH") or "main"
        try:
            from src.publisher.github import GitHubPublisher

            return await stack.enter_async_context(
                GitHubPublisher(
                    token=self.github_token,
                    owner=str(owner),
                    repo=str(repo),
                    branch=str(branch),
                ),
            )
        except ValueError:
            # SSRF-guard rejection (bad api_base) is a config error, not a
            # transient publish failure — fail closed, do not downgrade to
            # per-file attempts.
            raise
        except Exception:
            logger.exception("Could not open a shared GitHub publisher")
            return None

    async def _publish(self, output_file: str, repo_path: str | None = None) -> bool:
        """Publish the output file to a GitHub repo via ``GitHubPublisher``.
        Returns True on success, False on failure/skip."""
        if not self.github_token:
            logger.warning("Publish requested but GITHUB_TOKEN is not set — skipping.")
            return False

        pcfg = self._section("publisher")
        owner, repo = self._publish_owner_repo(pcfg)
        branch = pcfg.get("branch") or os.environ.get("GITHUB_BRANCH") or "main"
        commit_tpl = pcfg.get("commit_message", "auto-update configs [{timestamp}]")

        if not owner or not repo:
            logger.warning(
                "Publish requested but GitHub owner/repo not configured "
                "(set publisher.owner/repo in settings or GITHUB_OWNER/GITHUB_REPO env) — skipping.",  # noqa: E501
            )
            return False

        try:
            safe_path = resolve_safe_output_path(output_file)
        except ValueError:
            logger.exception("Unsafe output path for publish %r", output_file)
            return False
        # Path-safety first, repo-path derivation second: an unsafe local
        # path must fail with the "unsafe path" error, not the derivation one.
        if repo_path is None:
            repo_path = self._repo_path_for(
                str(pcfg.get("output_file") or output_file),
            )
            if repo_path is None:
                logger.error(
                    "Cannot derive a repo-relative path for %r; refusing to "
                    "publish it as a garbage commit path.",
                    output_file,
                )
                return False
        try:
            content = await asyncio.to_thread(safe_path.read_text, encoding="utf-8")
        except FileNotFoundError:
            logger.exception(
                "Cannot publish: output file %s does not exist.",
                output_file,
            )
            return False
        except Exception:
            logger.exception("Cannot read output file %s for publish", output_file)
            return False

        commit_message = commit_tpl.replace(
            "{timestamp}",
            _utc_commit_timestamp(),
        )

        try:
            from src.publisher.github import GitHubPublisher
        except ImportError:
            logger.exception("Cannot import GitHubPublisher — skipping publish.")
            return False

        ok = False
        try:
            async with contextlib.AsyncExitStack() as stack:
                # _publish_files opens one publisher for the whole batch; a
                # standalone call still gets its own.
                publisher: Any = self._shared_publisher
                if publisher is None:
                    publisher = await stack.enter_async_context(
                        GitHubPublisher(
                            token=self.github_token,
                            owner=owner,
                            repo=repo,
                            branch=branch,
                        ),
                    )
                ok = bool(
                    await publisher.publish_file(repo_path, content, commit_message),
                )
        except GitHubPublishError:
            # The publisher raises this only when it deliberately aborts
            # (e.g. the rate-limit reset beyond the wait cap — "aborting
            # publish"). Swallowing it made every remaining file in the batch
            # issue GET+PUT pairs against an exhausted limit. Aborting the
            # batch is the point of the exception.
            raise
        except ValueError:
            # SSRF-guard / config error — fail closed, do not downgrade to
            # a plain publish failure.
            raise
        except Exception:
            logger.exception("Publish failed")
            return False
        if not ok:
            logger.error("Publish completed but reported failure for %s.", repo_path)
        return ok
