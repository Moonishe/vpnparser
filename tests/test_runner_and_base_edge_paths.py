"""Edge paths in the runner's publish bookkeeping and in the parser guards.

Every test here pins one branch the rest of the suite only reaches from the
happy side: an early ``return``, a ``continue``, a defensive ``except``. Those
are the branches an operator hits exactly when something has already gone wrong
-- a run summary that cannot be read, a publisher that cannot be opened, a
split output configured with no path -- and a silent wrong verdict there is what
turns a publish failure into a run that reports itself as fine. So each test
states the invariant in the voice the existing runner tests use ("why this must
not quietly do the wrong thing"), and pins BOTH sides of every boundary: the
value just inside the guard and the value just outside it.

Conventions follow ``test_runner_coverage.py`` / ``test_pipeline_helpers.py``:
the runner is built from a settings file inside ``tmp_path``, the project-root
anchor is repointed at ``tmp_path`` so no test can touch the real ``output/``
tree, publishers are local stubs entered through ``_enter_shared_publisher``,
and nothing here reaches the network or spawns a real binary.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.parsers.base import (
    Config,
    _authority_host,
    _coerce_port,
    is_garbage_config,
    is_valid_host,
    parse_bool_value,
    parse_certificate_pin,
    parse_tls_verification_params,
    parse_tuic_credential,
    split_host_port,
)
from src.publisher.github import PublishOutcome
from src.scheduler.runner import (
    _PUBLISH_SETUP_LOG_LIMIT,
    PipelineRunner,
    _bounded_error_detail,
    _canonical_output_path,
    _PublishPlan,
)
from src.utils.paths import resolve_safe_output_path

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

_GOOD_UUID = "11111111-1111-4111-8111-111111111111"


def _mk(addr: str, country: str = "DE", **kw: object) -> Config:
    return Config(
        protocol=str(kw.get("protocol", "vless")),
        address=addr,
        port=int(kw.get("port", 443)),  # type: ignore[arg-type]
        uuid_or_password=_GOOD_UUID,
        remark=f"{country}-01",
        raw_link=f"vless://{_GOOD_UUID}@{addr}:443#{country}-01",
        country=country,
    )


def _make_runner(
    tmp_path: Path,
    extra_settings: str = "",
    sources: str = "",
    github_token: str | None = None,
) -> PipelineRunner:
    settings = tmp_path / "settings.yaml"
    text = "validator:\n  allowed_countries: []\n"
    if extra_settings:
        text += extra_settings
    settings.write_text(text, encoding="utf-8")
    src = tmp_path / "sources.json"
    src.write_text(sources or '{"sources": []}', encoding="utf-8")
    return PipelineRunner(
        settings_path=str(settings),
        sources_path=str(src),
        github_token=github_token,
    )


def _use_tmp_project_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Repoint the project-root anchor at ``tmp_path``, allowlist untouched.

    Both halves matter: the anchor decides where a relative output path lands
    (so nothing resolves into the real ``output/`` tree), and
    ``_PUBLISH_PATH_PREFIX`` is left at its production value so the
    ``output/`` allowlist the publish validator enforces is the real one
    rather than a test-only "everything passes" switch.
    """
    monkeypatch.setattr(
        "src.utils.paths._find_project_root",
        lambda anchor="pyproject.toml": tmp_path,
    )
    monkeypatch.setattr("src.scheduler.runner._PUBLISH_PATH_PREFIX", "output/")


def _pipeline_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra_publisher: str = "",
) -> tuple[PipelineRunner, Path, Path]:
    """A runner whose fetch/parse/liveness stages are stubbed to succeed.

    The stubs are the ones ``test_runner_coverage._make_success_runner`` uses:
    the real stage bodies are not what these tests are about, but the real
    write -> validate-plan -> run-summary path is, because that is where the
    guarded branches live.
    """
    output_dir = tmp_path / "output"
    output_dir.mkdir(parents=True, exist_ok=True)
    combined = output_dir / "subscription.txt"
    extra = (
        "aggregator:\n  max_configs_in_output: 100\n"
        "publisher:\n"
        "  output_file: output/subscription.txt\n"
        "  status_output_file: output/run-summary.json\n"
        "  min_publish_configs: 0\n"
        f"{extra_publisher}"
    )
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(tmp_path, extra_settings=extra)

    async def fake_fetch() -> list[str]:
        return ["data"]

    async def fake_parse(_results: object) -> dict[str, list[Config]]:
        return {"blacklist": [_mk("bl1.de", "DE"), _mk("bl2.fr", "FR")]}

    async def fake_validate(
        data: dict[str, list[Config]],
    ) -> dict[str, list[Config]]:
        return data

    monkeypatch.setattr(runner, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(runner, "_parse_all_by_list", fake_parse)
    monkeypatch.setattr(
        runner,
        "_preprocess_configs",
        lambda configs, **_kw: list(configs),
    )
    monkeypatch.setattr(runner, "_validate_liveness_by_list", fake_validate)
    monkeypatch.setattr(runner, "_apply_quality_filters", lambda data: data)
    return runner, output_dir, combined


def _summary_runner(tmp_path: Path) -> tuple[PipelineRunner, Path]:
    """A publish-capable runner plus the run-summary path it publishes."""
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        "publisher:\n"
        "  status_output_file: output/run-summary.json\n"
        "  min_publish_configs: 0\n"
        "  owner: test-owner\n"
        "  repo: test-repo\n",
        encoding="utf-8",
    )
    sources = tmp_path / "sources.json"
    sources.write_text('{"sources": []}', encoding="utf-8")
    runner = PipelineRunner(
        settings_path=str(settings),
        sources_path=str(sources),
        github_token="test-token",
    )
    summary = resolve_safe_output_path("output/run-summary.json")
    summary.parent.mkdir(parents=True, exist_ok=True)
    return runner, summary


def _write_summary(path: Path, payload: object) -> None:
    path.write_text(
        json.dumps(payload) if not isinstance(payload, str) else payload,
        encoding="utf-8",
    )


def _enter(
    runner: PipelineRunner,
    monkeypatch: pytest.MonkeyPatch,
    publisher: object,
) -> list[object]:
    """Make the runner open *publisher* for a batch; record what it opened."""
    entered: list[object] = []

    async def enter(_stack: object) -> object:
        entered.append(publisher)
        return publisher

    monkeypatch.setattr(runner, "_enter_shared_publisher", enter)
    return entered


class _BatchPublisher:
    """A publisher with the modern ``publish_files`` batch method."""

    def __init__(self, outcome: object) -> None:
        self.outcome = outcome
        self.calls: list[dict[str, Any]] = []

    async def publish_files(
        self,
        files: dict[str, str],
        message: str,
        **kwargs: object,
    ) -> object:
        self.calls.append({"files": dict(files), "message": message, **kwargs})
        return self.outcome


def _subscription() -> Path:
    path = resolve_safe_output_path("output/subscription.txt")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        base64.b64encode(b"vless://example\n").decode("ascii"), encoding="utf-8"
    )
    return path


# ===================================================================
# src/scheduler/runner.py — error detail budget
# ===================================================================


def test_bounded_error_detail_truncates_only_above_the_log_limit() -> None:
    """The detail budget is inclusive: the limit is passed through verbatim.

    This string is the one log line that explains an exit 3 ("pipeline OK,
    publication failed"), so an unbounded detail (an httpx message echoing a
    whole response body, a proxy-URL list) would let one line dominate the log
    an operator reads after a failed run. Trimming one character too eagerly
    would silently swallow the tail of a message that actually fits, so the
    boundary is pinned from both sides: exactly the budget stays untouched, one
    character more becomes the budget minus a visible ellipsis.
    """
    at_limit = "d" * _PUBLISH_SETUP_LOG_LIMIT
    kept = _bounded_error_detail(RuntimeError(at_limit))
    assert kept == at_limit

    over = _bounded_error_detail(RuntimeError("e" * (_PUBLISH_SETUP_LOG_LIMIT + 1)))
    assert len(over) == _PUBLISH_SETUP_LOG_LIMIT
    assert over == "e" * (_PUBLISH_SETUP_LOG_LIMIT - 1) + "…"


# ===================================================================
# src/scheduler/runner.py — _pipeline: the Clash alias refusal
# ===================================================================


async def test_pipeline_refuses_a_clash_output_that_aliases_the_subscription(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A ``--output`` override aimed at the Clash twin must not be written.

    Settings validation rejects two CONFIGURED outputs resolving to one file,
    but a ``--output`` override is invisible to it, and the runner writes the
    base64 subscription first: without this refusal the Clash YAML lands on top
    of it, and the publish validator then classifies the clobbered file as the
    Clash twin and accepts the batch -- a run that publishes a broken
    subscription cleanly. The alias must be refused BEFORE the Clash write, and
    the other side of the boundary (a distinct target) must still be written and
    recorded, otherwise the guard would silently disable the Mihomo twin.
    """
    clash = "output/subscription.yaml"
    runner, _output_dir, _combined = _pipeline_runner(
        tmp_path,
        monkeypatch,
        extra_publisher=f"  clash_output_file: {clash}\n",
    )
    aliased = resolve_safe_output_path(clash)
    monkeypatch.setattr(
        runner._writer,
        "_write_clash_output",
        lambda _configs: pytest.fail("the Clash twin must not be written"),
    )

    count = await runner.run(output_file=str(aliased), publish=False)

    assert count > 0, "the subscription itself is still written"
    assert "Refusing to write the Clash output" in caplog.text
    raw = aliased.read_text(encoding="utf-8")
    assert "proxies:" not in raw, (
        "a proxies: document would have clobbered the base64 subscription"
    )
    base64.b64decode(raw, validate=True)
    assert "clash" not in runner._output_stats, (
        "no Clash output was written, so the run summary must not report one"
    )

    # The other side of the boundary: a distinct target is written and counted.
    distinct = resolve_safe_output_path("output/subscription.txt")
    runner, _output_dir, _combined = _pipeline_runner(
        tmp_path,
        monkeypatch,
        extra_publisher="  clash_output_file: output/clash.yaml\n",
    )
    assert await runner.run(output_file=str(distinct), publish=False) > 0
    clash_file = resolve_safe_output_path("output/clash.yaml")
    assert clash_file.exists()
    assert runner._output_stats["clash"]["file"] == "output/clash.yaml"


# ===================================================================
# src/scheduler/runner.py — _set_canonical_liveness_stats
# ===================================================================


def test_set_canonical_liveness_stats_skips_a_non_mapping_list_entry(
    tmp_path: Path,
) -> None:
    """A list-statistics entry that is not a mapping is skipped, not crashed on.

    ``canonical_liveness_counts`` reads the entry as a mapping, so anything
    else in ``liveness_stats["lists"]`` would raise out of the summary writer
    and take the whole run's metadata with it. The guard keeps the failure local
    to the one unreadable list, and the other end of the boundary matters just
    as much: a real mapping IS rewritten to the canonical alive/checked pair,
    counting only an explicit ``is_alive is True`` (a "no verdict" config is not
    a survivor, which is how a dead pool used to be reported as healthy).
    """
    runner = _make_runner(tmp_path)
    alive = _mk("alive.de")
    alive.is_alive = True
    no_verdict = _mk("unknown.de")
    runner._liveness_stats = {
        "lists": {
            "blacklist": "not-a-mapping",
            "whitelist": {"tcp_checked": 2, "tcp_alive": 9},
        },
    }

    runner._set_canonical_liveness_stats(
        {"whitelist": [alive, no_verdict]},
    )

    assert runner._liveness_stats["lists"]["blacklist"] == "not-a-mapping", (
        "an entry that carries no counts must be left exactly as it was found"
    )
    whitelist = runner._liveness_stats["lists"]["whitelist"]
    assert whitelist["alive"] == 1, "only an explicit True is a survivor"
    assert whitelist["checked"] == 2


# ===================================================================
# src/scheduler/runner.py — _split_output_files
# ===================================================================


def test_split_output_files_skips_a_key_configured_without_a_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A split key with no path is dropped, and the drop is announced.

    ``split_output_files: {blacklist: }`` is a typo, not an intent, and the
    alternative -- writing to the key -- would put a subscription artifact at a
    path the operator never named. The contract pinned here is that the drop is
    local (the remaining configured splits are still produced) AND visible: this
    used to be the only one of the five collision cases in
    ``_split_output_files`` that logged nothing, so the operator got no output
    and no message explaining where it went. The strict settings schema rejects
    an empty value, so this is only reachable through the lenient constructor
    every tool and helper uses.
    """
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(
        tmp_path,
        "publisher:\n"
        "  split_output_files:\n"
        "    blacklist:\n"
        "    whitelist: output/whitelist.txt\n",
    )

    splits = runner._split_output_files("output/combined.txt")

    assert splits == {"whitelist": "output/whitelist.txt"}
    assert "split_output_files" in caplog.text and "it has no path" in caplog.text


# ===================================================================
# src/scheduler/runner.py — _finish_empty_run
# ===================================================================


async def test_finish_empty_run_drops_the_batch_when_the_summary_fails_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The run summary is re-validated after it joins the plan, and wins.

    The summary is appended to the plan only after it was written, so nothing
    has read it yet at that point. If it turns out to be unparseable, keeping it
    in the batch would publish the one file every tool reads to decide whether
    the run was healthy -- the same broken bytes the local validator just
    rejected. The other side of the boundary is the contract that matters most:
    a summary that validates stays in the batch, so this path cannot degrade
    into "the summary is never published".
    """
    _use_tmp_project_root(tmp_path, monkeypatch)
    summary = tmp_path / "output" / "run-summary.json"
    runner = _make_runner(
        tmp_path,
        "publisher:\n"
        "  min_publish_configs: 0\n"
        "  status_output_file: output/run-summary.json\n",
    )
    plans: list[_PublishPlan] = []
    real_make_plan = runner._make_publish_plan

    def capture_plan(*args: object, **kwargs: object) -> _PublishPlan:
        plan = real_make_plan(*args, **kwargs)  # type: ignore[arg-type]
        plans.append(plan)
        return plan

    monkeypatch.setattr(runner, "_make_publish_plan", capture_plan)

    def corrupt_summary(
        _status: str,
        _plan: _PublishPlan | None = None,
    ) -> str:
        summary.parent.mkdir(parents=True, exist_ok=True)
        summary.write_text("{not json at all", encoding="utf-8")
        return str(summary)

    monkeypatch.setattr(runner, "_write_run_summary", corrupt_summary)

    assert (
        await runner._finish_empty_run(
            str(tmp_path / "output" / "combined.txt"),
            status="no_sources",
            publish=False,
        )
        == 0
    )

    assert len(plans) == 1
    assert plans[0].invalid == [str(summary)], (
        "the summary was appended to a valid plan, so it is the plan's own "
        "validation that has to reject it"
    )
    assert plans[0].paths == [], "a batch carrying a broken summary publishes nothing"
    assert runner.publish_outcome.state == "no_publish"

    # The other side of the boundary: a summary that validates stays published.
    plans.clear()

    def valid_summary(
        _status: str,
        _plan: _PublishPlan | None = None,
    ) -> str:
        summary.parent.mkdir(parents=True, exist_ok=True)
        _write_summary(
            summary, {"status": "no_sources", "publish": {"state": "planned"}}
        )
        return str(summary)

    monkeypatch.setattr(runner, "_write_run_summary", valid_summary)

    assert (
        await runner._finish_empty_run(
            str(tmp_path / "output" / "combined.txt"),
            status="no_sources",
            publish=False,
        )
        == 0
    )

    assert plans[0].invalid == []
    assert plans[0].paths == [str(summary)]


# ===================================================================
# src/scheduler/runner.py — _publish_final_summary
# ===================================================================


async def test_publish_final_summary_refuses_a_summary_outside_the_repository(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A summary with no repository path fails instead of committing garbage.

    Every other early return names the REPOSITORY path in ``failed_paths``; this
    one is reached before a repo path exists, so it must report the local path
    the operator configured. Publishing a path that does not resolve inside the
    repository is how an absolute ``--output`` used to end up as a commit path
    like ``C:/Users/...``; refusing is the only safe answer, and the other side
    of the boundary is that a summary inside ``output/`` does get published.
    """
    runner, summary = _summary_runner(tmp_path)
    _write_summary(
        summary,
        {"status": "ok", "publish": {"succeeded": True, "state": "published"}},
    )
    entered = _enter(runner, monkeypatch, _BatchPublisher(PublishOutcome()))

    outside = await runner._publish_final_summary(".")

    assert entered == [], "no publisher may be opened for a path with no repo path"
    assert outside.failed is True
    assert outside.succeeded is False
    assert outside.requested is True
    assert outside.failed_paths == ["."], (
        "the local path is all the operator has here; the repo path does not exist yet"
    )

    inside = await runner._publish_final_summary(str(summary))
    assert entered != [], "a summary inside output/ is still published"
    assert inside.succeeded is True


async def test_publish_final_summary_refuses_a_summary_the_batch_never_published(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A summary whose publish state is not a settled verdict is not re-sent.

    The follow-up exists to put the FINAL state on the remote summary. Sending
    it for a summary that is still ``planned`` (the batch never reached the
    publisher) or that contradicts itself (``succeeded: true`` with
    ``state: failed``) would commit a verdict the run never reached, which is
    exactly the file an operator reads to decide whether to roll back. The
    accepted end of the same boundary is pinned too, so the guard cannot pass by
    refusing everything.
    """
    runner, summary = _summary_runner(tmp_path)
    publisher = _BatchPublisher(
        PublishOutcome(
            requested=True,
            succeeded=True,
            changed=["output/run-summary.json"],
            published=["output/run-summary.json"],
        ),
    )
    entered = _enter(runner, monkeypatch, publisher)

    refused: list[tuple[str, object]] = [
        (
            "still planned",
            {"status": "ok", "publish": {"succeeded": None, "state": "planned"}},
        ),
        (
            "contradictory verdict",
            {"status": "ok", "publish": {"succeeded": True, "state": "failed"}},
        ),
        (
            "no publish state at all",
            {"status": "ok"},
        ),
        (
            "not an object",
            "[]",
        ),
    ]
    for label, payload in refused:
        _write_summary(summary, payload)
        outcome = await runner._publish_final_summary(str(summary))
        assert outcome.failed is True, label
        assert outcome.succeeded is False, label
        assert outcome.requested is True, label
        assert outcome.failed_paths == ["output/run-summary.json"], label

    assert entered == [], "a refused summary must not reach the publisher"

    # Both ACCEPTED shapes, not one: `succeeded: True` is the happy path, and
    # `succeeded: False` with `state: "failed"` is the verdict the whole
    # health-history path writes — refusing that one would mean a failed publish
    # never gets its own summary finalised.
    for label, payload in (
        ("published", {"succeeded": True, "state": "published"}),
        ("failed", {"succeeded": False, "state": "failed"}),
    ):
        _write_summary(summary, {"status": "ok", "publish": payload})
        before = len(entered)
        accepted = await runner._publish_final_summary(str(summary))
        assert accepted.succeeded is True, label
        assert len(entered) == before + 1, f"a settled verdict ({label}) is published"
        assert publisher.calls[-1]["files"] == {
            "output/run-summary.json": summary.read_text(encoding="utf-8")
        }


async def test_publish_final_summary_fails_when_the_summary_cannot_be_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An unreadable or unparseable summary fails the follow-up, loudly.

    The follow-up is a bounded retry of ONE file. A summary that vanished or
    turned to garbage between the batch and the follow-up has no content to
    send, and reporting success would leave the remote summary stuck on the
    pre-publish state forever -- the run would look published while its own
    status file says otherwise. The error is logged so the failure is visible
    even when the operator only has the log, and the readable end of the
    boundary is pinned so the guard cannot pass by failing everything.
    """
    runner, summary = _summary_runner(tmp_path)
    publisher = _BatchPublisher(PublishOutcome(requested=True, succeeded=True))
    entered = _enter(runner, monkeypatch, publisher)
    settled = {"status": "ok", "publish": {"succeeded": True, "state": "published"}}
    _write_summary(summary, settled)

    summary.unlink()
    missing = await runner._publish_final_summary(str(summary))
    assert missing.failed is True
    assert missing.failed_paths == ["output/run-summary.json"]
    assert "Could not prepare final run-summary follow-up" in caplog.text

    _write_summary(summary, "{not json at all")
    corrupt = await runner._publish_final_summary(str(summary))
    assert corrupt.failed is True
    assert corrupt.failed_paths == ["output/run-summary.json"]
    assert entered == [], "content that cannot be read must not be published"

    _write_summary(summary, settled)
    assert (await runner._publish_final_summary(str(summary))).succeeded is True
    assert len(entered) == 1


async def test_publish_final_summary_omits_metadata_paths_for_an_uninspectable_publisher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unsignaturable batch method is called without the metadata kwargs.

    The kwargs are decided from the publisher's own signature, and a publisher
    whose signature cannot be read (a C-level callable, a wrapped one) must
    still be usable: guessing the kwargs would raise ``TypeError`` and turn a
    healthy publish into a failed one. Dropping them is safe because a method
    that cannot advertise ``metadata_paths`` is also one that cannot rely on
    them -- and the ordinary publisher, which does advertise them, must still
    receive them, or the summary would be published as a subscription.
    """
    runner, summary = _summary_runner(tmp_path)
    _write_summary(
        summary,
        {"status": "ok", "publish": {"succeeded": True, "state": "published"}},
    )

    class _NoSignature:
        """A callable that refuses to be introspected, like a C extension."""

        def __init__(self, outcome: object) -> None:
            self.outcome = outcome
            self.calls: list[tuple[dict[str, str], str, dict[str, Any]]] = []

        @property
        def __signature__(self) -> object:
            raise ValueError("no signature available for builtin")

        def __call__(
            self,
            files: dict[str, str],
            message: str,
            **kwargs: object,
        ) -> object:
            self.calls.append((files, message, kwargs))
            return self.outcome

    class _UninspectablePublisher:
        def __init__(self, outcome: object) -> None:
            self.publish_files = _NoSignature(outcome)

    uninspectable = _UninspectablePublisher(
        PublishOutcome(requested=True, succeeded=True),
    )
    _enter(runner, monkeypatch, uninspectable)

    outcome = await runner._publish_final_summary(str(summary))

    assert outcome.succeeded is True
    batch = uninspectable.publish_files
    assert len(batch.calls) == 1
    files, message, kwargs = batch.calls[0]
    assert kwargs == {}, "an unreadable signature must not be guessed at"
    assert message == "finalize run summary"
    assert set(files) == {"output/run-summary.json"}

    publisher = _BatchPublisher(PublishOutcome(requested=True, succeeded=True))
    _enter(runner, monkeypatch, publisher)
    assert (await runner._publish_final_summary(str(summary))).succeeded is True
    assert publisher.calls[0]["metadata_paths"] == {"output/run-summary.json"}
    assert publisher.calls[0]["subscription_paths"] == set()


async def test_publish_final_summary_falls_back_to_a_publish_file_only_publisher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A publisher without ``publish_files`` is driven through ``publish_file``.

    The batch method is the optimisation, not the contract: a publisher that
    only has the single-file method must still get the finalized summary, and
    its own typed outcome must reach the caller unchanged -- re-deriving one
    would discard the paths it reported. The refused end of this boundary is
    pinned by the next test: a publisher with NEITHER method must fail rather
    than silently report success.
    """
    runner, summary = _summary_runner(tmp_path)
    _write_summary(
        summary,
        {"status": "ok", "publish": {"succeeded": True, "state": "published"}},
    )
    reported = PublishOutcome(
        requested=True,
        succeeded=True,
        changed=["output/run-summary.json"],
        published=["output/run-summary.json"],
        unchanged=[],
    )

    class _SingleFilePublisher:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str, str]] = []

        async def publish_file(
            self, repo_path: str, content: str, message: str
        ) -> object:
            self.calls.append((repo_path, content, message))
            return reported

    publisher = _SingleFilePublisher()
    _enter(runner, monkeypatch, publisher)

    outcome = await runner._publish_final_summary(str(summary))

    assert outcome is reported, "the publisher's own outcome must reach the caller"
    assert publisher.calls == [
        (
            "output/run-summary.json",
            summary.read_text(encoding="utf-8"),
            "finalize run summary",
        ),
    ]


async def test_publish_final_summary_rejects_a_publisher_with_no_way_to_publish(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A publisher that can publish nothing must fail the follow-up.

    Reporting success here would mark the finalized summary as published when
    no request was ever made: the run's own status file would then claim a
    state the repository does not have, and the operator's rollback decision
    rests on exactly that claim. The boundary is the publisher that HAS
    ``publish_file`` (covered by the previous test) -- the difference is the
    method, not the publisher's identity.
    """
    runner, summary = _summary_runner(tmp_path)
    _write_summary(
        summary,
        {"status": "ok", "publish": {"succeeded": True, "state": "published"}},
    )
    _enter(runner, monkeypatch, object())

    outcome = await runner._publish_final_summary(str(summary))

    assert outcome.failed is True
    assert outcome.succeeded is False
    assert outcome.requested is True
    assert outcome.failed_paths == ["output/run-summary.json"]


async def test_publish_final_summary_reads_a_boolean_or_foreign_publish_file_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A boolean is an outcome; anything else is not, and fails the follow-up.

    The single-file API returned a plain bool, so that spelling still has to
    work -- otherwise a legacy publisher turns a healthy follow-up into a
    reported failure. Anything else (a truthy string, a dict) is not an
    outcome this layer can read: guessing "truthy means published" would put a
    success on the record for a result nobody interpreted, so it fails with the
    summary named instead.
    """
    runner, summary = _summary_runner(tmp_path)
    _write_summary(
        summary,
        {"status": "ok", "publish": {"succeeded": True, "state": "published"}},
    )

    class _BoolPublisher:
        def __init__(self, result: object) -> None:
            self.result = result
            self.calls = 0

        async def publish_file(self, *_args: object) -> object:
            self.calls += 1
            return self.result

    succeeded = _BoolPublisher(True)
    _enter(runner, monkeypatch, succeeded)
    ok = await runner._publish_final_summary(str(summary))
    assert succeeded.calls == 1
    assert ok.succeeded is True
    assert ok.failed is False
    assert ok.changed == ["output/run-summary.json"]

    failed = _BoolPublisher(False)
    _enter(runner, monkeypatch, failed)
    not_ok = await runner._publish_final_summary(str(summary))
    assert not_ok.succeeded is False
    assert not_ok.failed is True
    assert not_ok.failed_paths == ["output/run-summary.json"]

    foreign = _BoolPublisher("published")
    _enter(runner, monkeypatch, foreign)
    unreadable = await runner._publish_final_summary(str(summary))
    assert unreadable.succeeded is False
    assert unreadable.failed is True
    assert unreadable.failed_paths == ["output/run-summary.json"]


async def test_publish_final_summary_reports_a_raising_publisher_as_a_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A publisher that raises fails the follow-up instead of the run.

    The follow-up is the last step of a publish that already committed the
    artifacts, so an exception escaping it would turn a finished run into a
    crashed one (exit 1, "pipeline crashed") after the subscription was already
    on the remote -- and the operator would be told the pipeline failed when
    only the bookkeeping step did. It is a publish failure with the summary
    named, and the exception type is logged so the real cause is visible. The
    other end of the boundary is the same publisher answering normally, which
    must still be reported as a success.
    """
    runner, summary = _summary_runner(tmp_path)
    _write_summary(
        summary,
        {"status": "ok", "publish": {"succeeded": True, "state": "published"}},
    )

    class _RaisingPublisher:
        async def publish_files(
            self,
            _files: dict[str, str],
            _message: str,
            **_kwargs: object,
        ) -> object:
            raise RuntimeError("contents api refused")

    _enter(runner, monkeypatch, _RaisingPublisher())

    outcome = await runner._publish_final_summary(str(summary))

    assert outcome.failed is True
    assert outcome.succeeded is False
    assert outcome.requested is True
    assert outcome.failed_paths == ["output/run-summary.json"]
    assert "Final run-summary follow-up publish failed" in caplog.text
    assert "RuntimeError" in caplog.text

    answering = _BatchPublisher(PublishOutcome(requested=True, succeeded=True))
    _enter(runner, monkeypatch, answering)
    assert (await runner._publish_final_summary(str(summary))).succeeded is True
    assert len(answering.calls) == 1


# ===================================================================
# src/scheduler/runner.py — _finalize_publish_summary
# ===================================================================


async def test_finalize_publish_summary_never_resends_a_summary_it_could_not_rewrite(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A local rewrite failure is a failed run, not a silent second attempt.

    The follow-up sends the bytes the local rewrite was supposed to produce, so
    a summary that cannot be rewritten locally has nothing coherent to send;
    re-publishing anyway would commit the pre-publish bytes. Worse, a run whose
    batch SUCCEEDED must not keep a green outcome while its own status file
    never reached the repository -- the operator's rollback decision reads that
    file, so the publish is downgraded to failed and the reason is logged. An
    already-failed publish is left exactly as it was.
    """
    runner, summary = _summary_runner(tmp_path)
    subscription = _subscription()
    plan = _PublishPlan(
        paths=[str(subscription), str(summary)],
        subscription_paths={_canonical_output_path(str(subscription))},
        metadata_paths={_canonical_output_path(str(summary))},
        requested=True,
    )
    _write_summary(
        summary,
        {"status": "ok", "publish": {"succeeded": True, "state": "published"}},
    )
    follow_ups: list[str] = []

    async def spy(summary_file: str) -> PublishOutcome:
        follow_ups.append(summary_file)
        return PublishOutcome(requested=True, succeeded=True)

    monkeypatch.setattr(runner, "_publish_final_summary", spy)
    monkeypatch.setattr(
        runner,
        "_rewrite_summary_publish",
        lambda *_args, **_kwargs: False,
    )
    runner._last_publish_call_completed = True
    runner._publish_outcome = PublishOutcome(
        requested=True,
        succeeded=True,
        changed=["output/subscription.txt"],
        published=["output/subscription.txt"],
    )

    await runner._finalize_publish_summary(str(summary), plan)

    assert follow_ups == [], "a publish that already succeeded must not be re-sent"
    assert runner.publish_outcome.succeeded is False
    assert runner.publish_outcome.failed is True
    assert runner.publish_outcome.failed_paths == ["output/run-summary.json"], (
        "the summary that never reached the repository is the named failure"
    )
    assert runner.publish_outcome.changed == ["output/subscription.txt"], (
        "the artifacts that did publish keep their place in the record"
    )
    assert runner._publish_ok is False

    already_failed = PublishOutcome(
        requested=True,
        succeeded=False,
        failed=True,
        failed_paths=["output/subscription.txt"],
    )
    runner._publish_outcome = already_failed
    await runner._finalize_publish_summary(str(summary), plan)

    assert follow_ups == []
    assert runner._publish_outcome is already_failed, (
        "a failed publish is already the truth; the rewrite failure adds nothing"
    )


async def test_finalize_publish_summary_follows_up_only_for_a_path_in_the_plan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The follow-up is bounded to a summary the plan actually published.

    A summary that is not in the plan was withheld, invalid or already dropped,
    so publishing it here would put a file on the remote that this run decided
    against -- the local validation verdict would be silently overridden. The
    membership test is on canonical paths, not strings, so a plan that spells
    the same file ``./output/run-summary.json`` still counts as published; both
    sides of that boundary are pinned.
    """
    runner, summary = _summary_runner(tmp_path)
    subscription = _subscription()
    _write_summary(
        summary,
        {"status": "ok", "publish": {"succeeded": True, "state": "published"}},
    )
    follow_ups: list[str] = []

    async def spy(summary_file: str) -> PublishOutcome:
        follow_ups.append(summary_file)
        return PublishOutcome(requested=True, succeeded=True)

    monkeypatch.setattr(runner, "_publish_final_summary", spy)
    runner._last_publish_call_completed = True
    runner._publish_outcome = PublishOutcome(
        requested=True,
        succeeded=True,
        changed=["output/subscription.txt"],
    )

    plan = _PublishPlan(
        paths=[str(subscription)],
        subscription_paths={_canonical_output_path(str(subscription))},
        requested=True,
    )
    await runner._finalize_publish_summary(str(summary), plan)
    assert follow_ups == [], "a summary outside the plan is not this run's to publish"

    plan.paths = [str(subscription), "./output/run-summary.json"]
    await runner._finalize_publish_summary(str(summary), plan)
    assert follow_ups == [str(summary)], (
        "the same file under a different spelling is still in the plan"
    )
    assert runner.publish_outcome.succeeded is True


# ===================================================================
# src/scheduler/runner.py — _validate_publish_plan
# ===================================================================


def test_validate_publish_plan_refuses_a_subscription_the_clash_output_aliases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One file cannot be both the base64 subscription and the Clash twin.

    The validator classifies a path by the Clash predicate first, so a file
    holding both would validate as a perfect Clash twin and the broken state
    would publish cleanly -- subscribers would fetch a ``proxies:`` document
    where a base64 subscription belongs. The aliased path is therefore recorded
    as invalid, which empties the whole plan, and the other side of the boundary
    is that a properly separated pair still validates (a guard that fired
    always would make every Clash twin unpublishable).
    """
    _use_tmp_project_root(tmp_path, monkeypatch)
    output_dir = tmp_path / "output"
    output_dir.mkdir(parents=True, exist_ok=True)
    combined = output_dir / "subscription.txt"
    # A CLASH document at the aliased path on purpose. The guard has to be the
    # only thing rejecting it: a base64 fixture would also be rejected (as a
    # Clash twin, for the unrelated reason "no proxies list"), so the test would
    # pass with the alias guard deleted and prove nothing. With `proxies:` here,
    # disabling the guard validates the file and the plan comes back empty --
    # which is the broken state the guard exists to stop.
    combined.write_text("proxies:\n  - name: DE-01\n", encoding="utf-8")
    settings = (
        "publisher:\n"
        f"  output_file: {combined}\n"
        f"  clash_output_file: {combined}\n"
        "  min_publish_configs: 0\n"
    )
    runner = _make_runner(tmp_path, settings)
    plan = _PublishPlan(
        paths=[str(combined)],
        subscription_paths={_canonical_output_path(str(combined))},
        requested=True,
        combined_output_file=str(combined),
    )

    runner._validate_publish_plan(plan)

    assert plan.invalid == [str(combined)]
    assert plan.valid is False

    # The other side of the boundary: a properly separated pair validates, and
    # each file is judged as the twin it actually is. The combined file is
    # restored to a base64 subscription first, so the pair differs from the
    # aliased case ONLY in the configuration.
    combined.write_text(
        base64.b64encode(b"vless://example\n").decode("ascii"),
        encoding="utf-8",
    )
    clash = output_dir / "clash.yaml"
    clash.write_text("proxies:\n  - name: DE-01\n", encoding="utf-8")
    runner = _make_runner(
        tmp_path,
        "publisher:\n"
        f"  output_file: {combined}\n"
        f"  clash_output_file: {clash}\n"
        "  min_publish_configs: 0\n",
    )
    ok_plan = _PublishPlan(
        paths=[str(combined), str(clash)],
        subscription_paths={
            _canonical_output_path(str(combined)),
            _canonical_output_path(str(clash)),
        },
        requested=True,
        combined_output_file=str(combined),
    )

    runner._validate_publish_plan(ok_plan)

    assert ok_plan.invalid == []
    # Validation only reads: the combined file still decodes as a base64
    # subscription and the Clash file is untouched, so a rejected plan cannot
    # have rewritten an artifact on its way out.
    assert (
        base64.b64decode(combined.read_text(encoding="utf-8"))
        .decode()
        .startswith("vless://")
    )
    assert clash.read_text(encoding="utf-8") == "proxies:\n  - name: DE-01\n"
    # And the rejected pair really was refused, not merely not-yet-rejected:
    # the same two paths, aliased, came back invalid above.
    assert plan.invalid == [str(combined)]


# ===================================================================
# src/scheduler/runner.py — _publish_files_legacy
# ===================================================================


async def test_publish_files_legacy_collects_a_file_with_no_repo_path_as_failed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A local path that maps to no repository path fails, it is not published.

    The legacy per-file path derives the commit path from the local file. A
    path that maps to nothing inside the repository (here the project root
    itself) used to be committed verbatim, so the real subscription went stale
    while the commit log showed a success for a file no subscriber can fetch.
    The failure must be attributed to the path the operator can act on, and the
    file next to it must still be published -- refusing the whole batch would
    take a working subscription down over one unusable path.
    """
    runner, _output_dir, _combined = _pipeline_runner(tmp_path, monkeypatch)
    runner.github_token = "test-token"
    published: list[str] = []

    async def enter(_stack: object) -> object:
        return object()

    async def record_publish(local_path: str, repo_path: str | None = None) -> bool:
        published.append(repo_path or local_path)
        return True

    monkeypatch.setattr(runner, "_enter_shared_publisher", enter)
    monkeypatch.setattr(runner, "_publish", record_publish)

    assert await runner._publish_files_legacy(["output/inside.txt", "."], None) is False
    assert published == ["output/inside.txt"], (
        "the file with a usable repository path is still published"
    )
    assert runner.publish_outcome.failed is True
    assert runner.publish_outcome.failed_paths == ["."]
    assert runner.publish_outcome.published == ["output/inside.txt"]


# ===================================================================
# src/scheduler/runner.py — _repo_path_for
# ===================================================================


def test_repo_path_for_refuses_the_project_root_itself(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The project root is not a publishable path, however it is spelled.

    ``.``, ``./`` and ``./.`` all normalise to the root directory, which names
    no file: the publisher would try to commit a directory and the run would
    report a path that cannot exist in the Contents API. They must be refused by
    the normalisation, not by a list of special cases -- and a real file spelled
    the same way (``.`` prefix, ``..`` segment spelled out nowhere) must still
    resolve, so the guard cannot grow into "reject anything containing a dot".
    """
    runner, _output_dir, _combined = _pipeline_runner(tmp_path, monkeypatch)

    for spelling in (".", "./", ".\\", "./."):
        assert runner._repo_path_for(spelling) is None, spelling

    assert runner._repo_path_for("output/subscription.txt") == "output/subscription.txt"
    assert runner._repo_path_for("./output/subscription.txt") == (
        "output/subscription.txt"
    )
    assert runner._repo_path_for("output/./subscription.txt") == (
        "output/subscription.txt"
    )


# ===================================================================
# src/parsers/base.py — dedup_key normalisation
# ===================================================================


def test_dedup_key_folds_the_chacha20_poly1305_spelling() -> None:
    """The two spellings of one shadowsocks cipher are one config.

    Xray accepts ``chacha20-poly1305`` and clients spell the same cipher
    ``chacha20-ietf-poly1305``. Without folding them, the same server arrived
    from two sources under two keys and was published twice -- and which copy
    survived depended on arrival order. A genuinely different cipher must keep
    its own key, or the fold would merge servers that cannot talk to each other.
    """
    plain = Config("ss", "h.example", 8388, "pw", ss_method="chacha20-poly1305")
    ietf = Config("ss", "h.example", 8388, "pw", ss_method="chacha20-ietf-poly1305")
    other = Config("ss", "h.example", 8388, "pw", ss_method="aes-256-gcm")

    assert plain.dedup_key == ietf.dedup_key
    assert plain.dedup_key != other.dedup_key


def test_dedup_key_defaults_a_missing_shadowtls_version_to_three() -> None:
    """A shadowtls link with no version is the version-3 endpoint.

    The wire format has no version negotiation, so a link that omits the field
    and one that spells out the default reach the same server. Leaving the
    omission in the key published that server twice under two names; but a link
    that DOES name a different version is a different endpoint and must keep
    its own key.
    """
    omitted = Config("shadowtls", "h.example", 443, "pw")
    explicit = Config("shadowtls", "h.example", 443, "pw", shadowtls_version=3)
    other = Config("shadowtls", "h.example", 443, "pw", shadowtls_version=4)

    assert omitted.dedup_key == explicit.dedup_key
    assert omitted.dedup_key != other.dedup_key


def test_dedup_key_hopping_ignores_the_path_of_the_authority() -> None:
    """A path on a hysteria2 link is not part of its port-hopping set.

    The port set is recovered from the raw link because older configs do not
    store it, so the authority has to be read textually. Without cutting the
    path off, the port reads as ``"443/extra/path"``, which the hop-entry regex
    rejects -- so the :443 endpoint silently drops out of the merged set and the
    two spellings of one link hash apart: the same server published twice, once
    with a port range a client cannot dial. A different hop range must still
    split the key, or the guard would merge two servers that answer on
    different ports.
    """
    plain = _hy2("hysteria2://p@h.example:443?mport=2000-3000")
    with_path = _hy2("hysteria2://p@h.example:443/extra/path?mport=2000-3000")
    other_range = _hy2("hysteria2://p@h.example:443?mport=4000-5000")

    assert plain.dedup_key == with_path.dedup_key
    assert plain.dedup_key != other_range.dedup_key


def test_dedup_key_hopping_reads_the_port_of_a_bracketed_ipv6_authority() -> None:
    """A bracketed IPv6 authority contributes its port to the hop set.

    ``[2001:db8::1]:443`` carries its port after the bracket, and the fallback
    for an unbracketed authority splits on the LAST colon -- which for a bare
    IPv6 literal reads the address, not the port. Missing the bracketed form
    would drop the :443 endpoint from the hop set, so the link published
    without the port a client dials. Dropping it because the port is absent (a
    different endpoint, ``mport`` alone) must keep a different key.
    """
    bracketed = _hy2("hysteria2://p@[2001:db8::1]:443?mport=2000-3000")
    no_port = _hy2("hysteria2://p@[2001:db8::1]?mport=2000-3000")
    stored = _hy2(
        "hysteria2://p@[2001:db8::1]:443?mport=2000-3000",
        hopping_port_range="443,2000-3000",
    )

    assert bracketed.dedup_key == stored.dedup_key, (
        "the bracket form must yield the same merged port set as a stored spec"
    )
    assert bracketed.dedup_key != no_port.dedup_key, (
        "without the :443 the hop set is {2000..3000} and not {443, 2000..3000}"
    )


def _hy2(raw_link: str, **kw: object) -> Config:
    return Config("hysteria2", "2001:db8::1", 443, "p", raw_link=raw_link, **kw)  # type: ignore[arg-type]


# ===================================================================
# src/parsers/base.py — parse_tls_verification_params / parse_bool_value
# ===================================================================


def test_parse_tls_verification_params_rejects_two_spellings_that_disagree() -> None:
    """Two spellings of one trust parameter that disagree fail closed.

    A link asking to skip certificate verification twice with different answers
    is a self-contradictory trust request, and guessing either way publishes a
    link nobody verified. Two spellings that AGREE are the same request spelled
    twice, which is what a proxy-rewriting source does, and must be accepted --
    otherwise the parser would drop working links.
    """
    with pytest.raises(ValueError):
        parse_tls_verification_params({"Insecure": "1", "INSECURE ": "0"})

    digest = base64.b64encode(bytes(range(32))).decode("ascii")
    assert parse_tls_verification_params({"Insecure": "1", "insecure": "1"}) == (
        True,
        None,
    )
    assert parse_tls_verification_params(
        {"PinSHA256": digest, "pin-sha256": digest},
    ) == (False, bytes(range(32)).hex()), (
        "one pin spelled twice is one request, not a contradiction"
    )


def test_parse_bool_value_reads_strings_only() -> None:
    """Only a string is a truth value; everything else is "not stated".

    A non-string arrives straight out of a vmess JSON payload, where ``insecure``
    is a real boolean. Reading it through the string table would map a genuine
    JSON ``false`` onto "unparseable" and drop the link instead of honouring the
    verified-chain default, so the value is rejected as UNSTATED (None) and the
    caller keeps its own default. The two ends of the string table itself are
    pinned here as well.
    """
    assert parse_bool_value(1) is None
    assert parse_bool_value(False) is None
    assert parse_bool_value(None) is None
    assert parse_bool_value("1") is True
    assert parse_bool_value("0") is False
    assert parse_bool_value("maybe") is None


# ===================================================================
# src/parsers/base.py — _coerce_port
# ===================================================================


def test_coerce_port_survives_a_digit_flood() -> None:
    """A port field with thousands of digits is rejected, not raised on.

    The port comes straight out of a remote link, and CPython refuses to
    convert a digit string beyond its integer-conversion limit -- so without the
    guard the ``ValueError`` escapes the parser and kills a whole parse stage.
    A rejected port (``None``) and an out-of-range port (``None``) are
    deliberately the same answer: both mean "this link has no usable port", and
    only the absence of an exception keeps the failure local to one link.
    """
    limit = sys.get_int_max_str_digits()
    if limit == 0:  # pragma: no cover - the limit is only disabled deliberately
        pytest.skip("interpreter has no integer-conversion limit")

    flood = "9" * (limit + 10)
    # Premise, not the assertion: CPython refuses to convert a digit string
    # beyond its integer-conversion limit, so `int(flood)` raises. What is under
    # test is the three `_coerce_port` calls below -- the guard has to contain
    # that ValueError instead of letting it escape into the parse stage.
    with pytest.raises(ValueError, match="integer string conversion"):
        int(flood)

    assert _coerce_port("443") == 443, "a normal port is unaffected"
    assert _coerce_port("9" * limit) is None, "in range check rejects the huge number"
    assert _coerce_port(flood) is None, "the conversion failure is contained"


# ===================================================================
# src/parsers/base.py — parse_certificate_pin
# ===================================================================


def test_parse_certificate_pin_refuses_input_that_is_not_a_pin_string() -> None:
    """Only a string can be a pin, and only a non-empty one is worth decoding.

    The pin reaches this function straight out of a query string, a JSON
    payload and a hand-built ``Config``, so a JSON ``null`` or a number lands
    here as a non-string. Treating that as an unpinned link is the safe answer
    -- the alternative (stringifying it) would invent a pin out of a field the
    source never wrote. A string that is empty, blank or simply not a digest is
    refused for the same reason, with no exception: a pin is optional, so
    "unusable" must always be ``None`` and never a crash.
    """
    assert parse_certificate_pin(None) is None
    assert parse_certificate_pin(1234) is None
    assert (
        parse_certificate_pin(b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=") is None
    )
    assert parse_certificate_pin("") is None
    assert parse_certificate_pin("   ") is None
    assert parse_certificate_pin("zz") is None


def test_parse_certificate_pin_rejects_a_malformed_colon_group() -> None:
    """A colon-separated pin must be exactly 32 two-hex-digit groups.

    The colon spelling is what ``openssl x509 -fingerprint`` prints, and the
    hex spelling is what a link carries; both name one SHA-256 digest. A short
    group list or a non-hex group is not that digest, and accepting it would
    pin the probe against bytes nobody published -- the config would be
    dropped as unsupported with a pin that never matched anything.
    """
    digest = bytes(range(32)).hex()
    colon = ":".join(f"{value:02x}" for value in range(32))

    assert parse_certificate_pin(colon) == digest
    assert parse_certificate_pin(colon.upper()) == digest
    assert parse_certificate_pin(":".join(["zz"] + ["00"] * 31)) is None
    assert parse_certificate_pin(":".join(["000"] + ["00"] * 31)) is None
    assert parse_certificate_pin(":".join(["00"] * 31)) is None


def test_parse_certificate_pin_rejects_a_padded_pin_of_the_wrong_length() -> None:
    """Padded base64 is a pin only at the one length a digest can have.

    A SHA-256 digest is 32 bytes, so its standard base64 is exactly 44
    characters including the single trailing ``=``. A string that carries that
    ``=`` and is any other length is a truncated or over-long payload, and
    ``b64decode`` would happily decode bytes from it anyway -- pinning the
    probe against a digest the source never published, which fails the probe
    as "unsupported" instead of reporting the malformed link.
    """
    standard = base64.b64encode(bytes(range(32))).decode("ascii")
    urlsafe = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii")
    digest = bytes(range(32)).hex()

    assert len(standard) == 44
    assert parse_certificate_pin(standard) == digest
    assert parse_certificate_pin(urlsafe) == digest
    # One padding character, wrong length: the only shape this rule judges.
    assert parse_certificate_pin("A" * 42 + "=") is None, "43 characters"
    assert parse_certificate_pin("A" * 45 + "=") is None, "46 characters"
    # A '=' that is not the last character, or a second one, is not a pin either.
    assert parse_certificate_pin(standard + "A") is None
    assert parse_certificate_pin(standard[:-1] + "==") is None


def test_parse_certificate_pin_rejects_a_body_that_needs_three_padding_chars() -> None:
    """A base64 body whose length leaves three padding characters is refused.

    ``len % 4 == 1`` is not a valid base64 length at all, so padding it with
    three ``=`` would decode bytes the source never wrote. Catching it here
    means the pin is refused for the reason it is invalid, instead of being
    truncated to a digest that no certificate can match. The unpadded 43-character
    body of the same digest -- one padding character -- is accepted.
    """
    standard = base64.b64encode(bytes(range(32))).decode("ascii")
    body = standard.rstrip("=")
    digest = bytes(range(32)).hex()

    assert len(body) == 43
    assert parse_certificate_pin(body) == digest
    assert parse_certificate_pin(body + "AA") is None, (
        "45 characters leave three padding characters: not a base64 length"
    )


# ===================================================================
# src/parsers/base.py — parse_tuic_credential
# ===================================================================


def test_parse_tuic_credential_refuses_a_whitespace_only_credential() -> None:
    """A credential that is only whitespace is missing, not a secret.

    ``%20`` reaches the parser as a real password elsewhere and is published
    verbatim; a credential that is NOTHING but whitespace is a stripped-empty
    field, and keeping it would produce a TUIC config that authenticates with
    nothing while looking configured. Trailing whitespace around a real secret
    must survive, or one twin would authenticate and the sibling would not.
    """
    assert parse_tuic_credential("   ") is None
    assert parse_tuic_credential("") is None

    kept = parse_tuic_credential("  pw  ")
    assert kept is not None
    assert kept.secret == "  pw  "
    assert kept.is_v5 is False


# ===================================================================
# src/parsers/base.py — is_valid_host / _authority_host
# ===================================================================


def test_is_valid_host_bounds_the_total_name_length() -> None:
    """A name longer than 253 characters can never resolve, so it is refused.

    The per-label 63-character rule is not enough: four 63-character labels are
    255 characters and no resolver will answer for them, so the name would burn
    a probe slot and, through the authority, a whole config. The limit is
    INCLUSIVE, and a single trailing root dot is a fully-qualified spelling
    that must not push a valid name over the edge.
    """
    at_limit = ".".join(["a" * 63] * 3 + ["a" * 61])
    over_limit = ".".join(["a" * 63] * 3 + ["a" * 62])

    assert len(at_limit) == 253
    assert len(over_limit) == 254
    assert is_valid_host(at_limit) is True
    assert is_valid_host(over_limit) is False
    assert is_valid_host(at_limit + ".") is True, (
        "the root dot is a spelling, not part of the name's budget"
    )


def test_authority_host_reads_a_bracketed_ipv6_authority() -> None:
    """A bracketed IPv6 authority keeps its address, losing only the port.

    The host of the link is what the reserved-name check judges, so a bracket
    left in place (or an address truncated at the first colon) would compare
    against nothing: the placeholder scan would miss a reserved host dressed as
    an IPv6 literal. The unbracketed spelling truncates at the first colon --
    that is documented and unchanged, and pinned here so the bracketed form
    cannot be "fixed" by making both wrong. A malformed authority is a
    best-effort probe, not a parse: ``is_garbage_config`` is reached with the
    raw link, so a truncated host only ever causes a MISS, never a wrong
    ``True``.
    """
    assert _authority_host("vless://u@[2001:db8::1]:443") == "2001:db8::1"
    assert _authority_host("vless://u@[2001:db8::1]") == "2001:db8::1"
    assert _authority_host("vless://u@h.example:443") == "h.example"
    assert _authority_host("vless://u@h.example") == "h.example"
    # Unbracketed: the port boundary is ambiguous, so the first label wins and
    # the rest is dropped rather than guessed.
    assert _authority_host("vless://u@2001:db8::1:443") == "2001"
    assert _authority_host("vless://2001:db8::1") == "2001"


# ===================================================================
# src/parsers/base.py — split_host_port
# ===================================================================


def test_split_host_port_refuses_a_padded_bracket_that_is_not_an_address() -> None:
    """Brackets mean an IP literal, so the inside must be one.

    ``[name:label]:443`` has the shape of a bracketed IPv6 endpoint but no
    address inside; accepting it would build a config whose address no client
    can dial, and the port boundary would be read off a name. A real bracketed
    literal must keep working -- the guard is the address, not the brackets.
    """
    assert split_host_port("[2001:db8::1]:443") == ("2001:db8::1", 443)
    assert split_host_port("[example:com]:443") is None
    assert split_host_port("[example.com]:443") is None
    assert split_host_port("[2001:db8::1]") is None, "no port after the bracket"


def test_split_host_port_refuses_a_whitespace_only_hostport() -> None:
    """Padded input is stripped first, and a hostport of only padding is none.

    The strip has to happen before the shape is judged, or a padded bracketed
    IPv6 falls through to the hostname branch and is rejected for the wrong
    reason. What the strip must not do is invent an endpoint: once the padding
    is gone there is nothing left to split, and the caller needs ``None`` rather
    than a host of "" with a port of 0.
    """
    assert split_host_port("   ") is None
    assert split_host_port("\t\n") is None
    assert split_host_port("  example.com:443  ") == ("example.com", 443)
    assert split_host_port("  [2001:db8::1]:443  ") == ("2001:db8::1", 443)


# ===================================================================
# src/parsers/base.py — is_garbage_config
# ===================================================================


def test_is_garbage_config_survives_a_vmess_payload_that_is_not_json(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A vmess payload that decodes to non-JSON is left alone, not dropped.

    The placeholder probe is a best-effort extra scan on top of the authority
    scan, and it runs on a base64 blob from a remote source. Treating a decode
    failure as "garbage" would silently delete every link whose payload is
    truncated or encrypted -- the pipeline would report a clean run with fewer
    configs and no explanation. The link is judged on the text that IS readable,
    so a broken payload on an otherwise real link is not garbage.
    """
    caplog.set_level("DEBUG", logger="src.parsers.base")
    broken = "vmess://" + base64.b64encode(b"not json at all").decode("ascii")
    good = "vmess://" + base64.b64encode(
        json.dumps(
            {
                "add": "real-server.net",
                "port": "443",
                "id": _GOOD_UUID,
                "ps": "DE-01",
            },
        ).encode(),
    ).decode("ascii")

    assert is_garbage_config(broken) is False
    assert "vmess placeholder JSON probe failed" in caplog.text
    assert is_garbage_config(good) is False
    # The scan still has teeth: a real placeholder payload is rejected.
    template = "vmess://" + base64.b64encode(
        json.dumps(
            {
                "add": "SERVER_IP",
                "port": "443",
                "id": _GOOD_UUID,
                "ps": "DE-01",
            },
        ).encode(),
    ).decode("ascii")
    assert is_garbage_config(template) is True
