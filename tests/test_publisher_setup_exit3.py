"""Publisher setup/entry failures must be a publish failure, not a crash.

Opening a ``GitHubPublisher`` runs the api_base validation and the SSRF
preflight (a real DNS lookup). When those raised inside the publish step the
exception escaped ``_pipeline`` and ``main.py`` reported exit 1 ("pipeline
crashed") even though every stage had already succeeded — the run summary also
kept the optimistic pre-publish state. The contract these tests pin down is
exit 3 ("pipeline ok, publish failed") plus truthful state, and a deliberate
security rejection stays a failure instead of becoming a silent success.
"""

from __future__ import annotations

import base64
import contextlib
import json
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

import src.main as main_module
from src.main import EXIT_PUBLISH_FAILED, main
from src.scheduler.runner import PipelineRunner, _canonical_output_path, _PublishPlan
from src.utils.paths import resolve_safe_output_path

_SETTINGS = (
    "publisher:\n"
    "  output_file: output/subscription.txt\n"
    "  status_output_file: output/run-summary.json\n"
    "  min_publish_configs: 0\n"
    "  owner: test-owner\n"
    "  repo: test-repo\n"
)


def _runner(tmp_path: Path) -> PipelineRunner:
    settings = tmp_path / "settings.yaml"
    settings.write_text(_SETTINGS, encoding="utf-8")
    sources = tmp_path / "sources.json"
    sources.write_text('{"sources": []}', encoding="utf-8")
    return PipelineRunner(
        settings_path=str(settings),
        sources_path=str(sources),
        github_token="test-token",
    )


def _subscription() -> Path:
    path = resolve_safe_output_path("output/subscription.txt")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        base64.b64encode(b"vless://example\n").decode("ascii"),
        encoding="utf-8",
    )
    return path


def _plan(paths: list[str]) -> _PublishPlan:
    return _PublishPlan(
        paths=list(paths),
        subscription_paths={_canonical_output_path("output/subscription.txt")},
        requested=True,
    )


async def test_setup_rejection_becomes_failed_publish_outcome(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ValueError from the SSRF guard is a failed publish, not a crash."""
    runner = _runner(tmp_path)
    _subscription()
    plan = _plan(["output/subscription.txt"])

    async def reject(_stack: object) -> Any:
        raise ValueError("Refusing to send GitHub credentials to non-public")

    monkeypatch.setattr(runner, "_enter_shared_publisher", reject)

    assert await runner._publish_files(plan.paths, plan=plan) is False
    assert runner._publish_ok is False
    assert runner.publish_outcome.failed is True
    assert runner.publish_outcome.state == "failed"
    assert runner.publish_outcome.published == []
    assert runner.publish_outcome.failed_paths == ["output/subscription.txt"]
    assert runner._last_publish_call_completed is False


async def test_dns_failure_becomes_failed_publish_outcome(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A resolver failure while opening the publisher fails the publish."""
    runner = _runner(tmp_path)
    _subscription()
    plan = _plan(["output/subscription.txt"])

    async def unresolvable(_stack: object) -> Any:
        raise OSError("[Errno -3] Temporary failure in name resolution")

    monkeypatch.setattr(runner, "_enter_shared_publisher", unresolvable)

    assert await runner._publish_files(plan.paths, plan=plan) is False
    assert runner._publish_ok is False
    assert runner.publish_outcome.state == "failed"


async def test_legacy_setup_rejection_becomes_failed_publish_outcome(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The per-file legacy publish path converts setup failures too."""
    runner = _runner(tmp_path)
    _subscription()

    async def reject(_stack: object) -> Any:
        raise ValueError("GitHub api_base must be exactly https://api.github.com.")

    monkeypatch.setattr(runner, "_enter_shared_publisher", reject)
    monkeypatch.delenv("GITHUB_OWNER", raising=False)
    monkeypatch.delenv("GITHUB_REPO", raising=False)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)

    ok = await runner._publish_files_legacy(["output/subscription.txt"], None)

    assert ok is False
    assert runner._publish_ok is False
    assert runner.publish_outcome.state == "failed"
    assert runner.publish_outcome.published == []


async def test_setup_failure_keeps_run_summary_truthful(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The run summary records the failure instead of the pre-publish plan."""
    runner = _runner(tmp_path)
    subscription = _subscription()
    summary = resolve_safe_output_path("output/run-summary.json")
    summary.write_text(
        json.dumps(
            {
                "status": "ok",
                "publish": {"requested": True, "succeeded": None, "state": "planned"},
            },
        ),
        encoding="utf-8",
    )
    plan = _PublishPlan(
        paths=[str(subscription), str(summary)],
        subscription_paths={_canonical_output_path(str(subscription))},
        metadata_paths={_canonical_output_path(str(summary))},
        requested=True,
    )

    async def reject(_stack: object) -> Any:
        raise ValueError("Refusing to send GitHub credentials to non-public")

    monkeypatch.setattr(runner, "_enter_shared_publisher", reject)

    assert await runner._publish_files(plan.paths, plan=plan) is False
    await runner._finalize_publish_summary(str(summary), plan)

    payload = json.loads(summary.read_text(encoding="utf-8"))
    assert payload["publish"]["state"] == "failed"
    assert payload["publish"]["succeeded"] is False
    assert payload["status"] == "publish_failed"
    assert runner.publish_outcome.state == "failed"


def _stub_cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[PipelineRunner]:
    """Point the CLI at the temp settings and capture the runner it builds."""
    created: list[PipelineRunner] = []

    class _Runner(PipelineRunner):
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(*args, **kwargs)  # type: ignore[arg-type]
            created.append(self)

    monkeypatch.setattr("src.scheduler.runner.PipelineRunner", _Runner)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "main.py",
            "--run",
            "--publish",
            "--settings",
            str(tmp_path / "settings.yaml"),
            "--sources",
            str(tmp_path / "sources.json"),
        ],
    )
    monkeypatch.setattr(main_module, "load_dotenv_if_available", lambda: True)
    monkeypatch.setattr(main_module, "_setup_logging", lambda verbose: None)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test")
    return created


def test_main_returns_publish_failed_when_setup_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rejected publisher is exit 3, not exit 1 and not exit 0.

    The full CLI path is exercised here: an empty run whose publisher could not
    be opened must still be reported as "pipeline ok, publish failed".
    """
    _runner(tmp_path)
    created = _stub_cli(monkeypatch, tmp_path)

    async def no_sources(_self: PipelineRunner) -> list[Any]:
        return []

    async def reject(_self: PipelineRunner, _stack: object) -> Any:
        raise ValueError("Refusing to send GitHub credentials to non-public")

    monkeypatch.setattr(PipelineRunner, "_fetch_sources", no_sources)
    monkeypatch.setattr(PipelineRunner, "_enter_shared_publisher", reject)

    assert main() == EXIT_PUBLISH_FAILED
    assert created
    runner = created[0]
    assert runner._publish_ok is False
    assert runner.publish_outcome.state == "failed"

    summary = resolve_safe_output_path("output/run-summary.json")
    payload = json.loads(summary.read_text(encoding="utf-8"))
    assert payload["publish"]["state"] == "failed"
    assert payload["publish"]["succeeded"] is False


def test_main_returns_publish_failed_on_dns_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A real publisher whose preflight cannot resolve stays exit 3.

    The publisher module itself is the real one; only ``GitHubPublisher`` is
    replaced by a context manager whose ``__aenter__`` fails the way a
    resolver hiccup would, so the failure travels the production entry path.
    """

    class _UnresolvablePublisher:
        async def __aenter__(self) -> Any:
            raise OSError("[Errno -3] Temporary failure in name resolution")

        async def __aexit__(self, *_args: object) -> None:
            return None

    module = MagicMock()
    module.GitHubPublisher.return_value = _UnresolvablePublisher()
    monkeypatch.setitem(sys.modules, "src.publisher.github", module)

    _runner(tmp_path)
    created = _stub_cli(monkeypatch, tmp_path)

    async def no_sources(_self: PipelineRunner) -> list[Any]:
        return []

    monkeypatch.setattr(PipelineRunner, "_fetch_sources", no_sources)

    assert main() == EXIT_PUBLISH_FAILED
    assert created
    runner = created[0]
    assert runner._publish_ok is False
    assert runner.publish_outcome.state == "failed"


async def test_shared_publisher_still_fails_closed_on_security_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The api_base/SSRF rejection itself is still raised, never swallowed.

    Converting it into a failed *outcome* must not turn the deliberate
    security check into a silent no-op: the publisher object is never entered.
    """
    runner = _runner(tmp_path)
    entered: list[object] = []
    module = MagicMock()
    module.GitHubPublisher.side_effect = ValueError("unsafe api base")
    monkeypatch.setitem(sys.modules, "src.publisher.github", module)

    async def invoke() -> object:
        async with contextlib.AsyncExitStack() as stack:
            return await runner._enter_shared_publisher(stack)

    with pytest.raises(ValueError, match="unsafe api base"):
        await invoke()
    assert entered == []
    assert module.GitHubPublisher.call_count == 1
