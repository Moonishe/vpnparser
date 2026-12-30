from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from src.publisher.github import PublishOutcome
from src.scheduler.runner import PipelineRunner, _canonical_output_path, _PublishPlan
from src.utils.paths import resolve_safe_output_path


def _runner(tmp_path: Path) -> tuple[PipelineRunner, Path]:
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
    summary.write_text(
        json.dumps(
            {
                "status": "ok",
                "publish": {
                    "requested": True,
                    "succeeded": None,
                    "state": "planned",
                },
            },
        ),
        encoding="utf-8",
    )
    return runner, summary


def _plan(summary: Path, subscription: Path) -> _PublishPlan:
    return _PublishPlan(
        paths=[str(subscription), str(summary)],
        subscription_paths={_canonical_output_path(str(subscription))},
        metadata_paths={_canonical_output_path(str(summary))},
        requested=True,
    )


def _subscription() -> Path:
    path = resolve_safe_output_path("output/subscription.txt")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        base64.b64encode(b"vless://example\n").decode("ascii"),
        encoding="utf-8",
    )
    return path


@pytest.mark.asyncio
async def test_final_summary_followup_sends_finalized_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner, summary = _runner(tmp_path)
    subscription = _subscription()
    plan = _plan(summary, subscription)
    calls: list[dict[str, Any]] = []

    class Publisher:
        async def publish_files(
            self,
            files: dict[str, str],
            message: str,
            **kwargs: object,
        ) -> PublishOutcome:
            calls.append({"files": dict(files), "message": message, **kwargs})
            return PublishOutcome(
                requested=True,
                succeeded=True,
                changed=list(files),
                published=list(files),
            )

    async def enter(_stack: object) -> Publisher:
        return Publisher()

    monkeypatch.setattr(runner, "_enter_shared_publisher", enter)

    assert await runner._publish_files(plan.paths, plan=plan) is True
    await runner._finalize_publish_summary(str(summary), plan)

    assert len(calls) == 2
    first_payload = json.loads(calls[0]["files"]["output/run-summary.json"])
    assert first_payload["publish"]["state"] == "planned"
    content = calls[1]["files"]["output/run-summary.json"]
    payload = json.loads(content)
    assert payload["publish"]["succeeded"] is True
    assert payload["publish"]["state"] == "published"
    assert calls[1]["metadata_paths"] == {"output/run-summary.json"}
    assert calls[1]["subscription_paths"] == set()
    assert runner.publish_outcome.state == "published"


@pytest.mark.asyncio
async def test_failed_main_publish_syncs_failed_summary_without_resending_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner, summary = _runner(tmp_path)
    subscription = _subscription()
    plan = _plan(summary, subscription)
    calls: list[dict[str, Any]] = []

    class Publisher:
        async def publish_files(
            self,
            files: dict[str, str],
            message: str,
            **kwargs: object,
        ) -> PublishOutcome:
            calls.append({"files": dict(files), "message": message, **kwargs})
            if len(calls) == 1:
                return PublishOutcome(
                    requested=True,
                    succeeded=False,
                    failed=True,
                    failed_paths=["output/subscription.txt"],
                )
            return PublishOutcome(
                requested=True,
                succeeded=True,
                changed=["output/run-summary.json"],
                published=["output/run-summary.json"],
            )

    async def enter(_stack: object) -> Publisher:
        return Publisher()

    monkeypatch.setattr(runner, "_enter_shared_publisher", enter)

    assert await runner._publish_files(plan.paths, plan=plan) is False
    await runner._finalize_publish_summary(str(summary), plan)

    assert len(calls) == 2
    follow_up = calls[1]
    assert set(follow_up["files"]) == {"output/run-summary.json"}
    payload = json.loads(follow_up["files"]["output/run-summary.json"])
    assert payload["publish"]["state"] == "failed"
    assert payload["publish"]["succeeded"] is False
    assert follow_up["subscription_paths"] == set()
    assert "output/subscription.txt" not in follow_up["files"]
    assert runner.publish_outcome.state == "failed"
    assert runner.publish_outcome.failed_paths == ["output/subscription.txt"]
    assert runner._publish_ok is False


@pytest.mark.asyncio
async def test_invalid_plan_does_not_trigger_summary_followup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner, summary = _runner(tmp_path)
    subscription = _subscription()
    plan = _plan(summary, subscription)
    plan.invalid.append(str(subscription))
    calls = 0

    class Publisher:
        async def publish_files(
            self,
            _files: dict[str, str],
            _message: str,
            **_kwargs: object,
        ) -> PublishOutcome:
            nonlocal calls
            calls += 1
            raise AssertionError("invalid plans must not reach the publisher")

    async def enter(_stack: object) -> Publisher:
        return Publisher()

    monkeypatch.setattr(runner, "_enter_shared_publisher", enter)

    assert await runner._publish_files(plan.paths, plan=plan) is False
    assert runner._last_publish_call_completed is False
    await runner._finalize_publish_summary(str(summary), plan)

    assert calls == 0
    assert runner.publish_outcome.state == "failed"


@pytest.mark.asyncio
async def test_final_summary_followup_failure_is_reported(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner, summary = _runner(tmp_path)
    subscription = _subscription()
    plan = _plan(summary, subscription)
    calls = 0

    class Publisher:
        async def publish_files(
            self,
            files: dict[str, str],
            _message: str,
            **_kwargs: object,
        ) -> PublishOutcome:
            nonlocal calls
            calls += 1
            if calls == 1:
                return PublishOutcome(
                    requested=True,
                    succeeded=True,
                    changed=list(files),
                    published=list(files),
                )
            return PublishOutcome(
                requested=True,
                succeeded=False,
                failed=True,
                failed_paths=["output/run-summary.json"],
            )

    async def enter(_stack: object) -> Publisher:
        return Publisher()

    monkeypatch.setattr(runner, "_enter_shared_publisher", enter)

    assert await runner._publish_files(plan.paths, plan=plan) is True
    await runner._finalize_publish_summary(str(summary), plan)

    assert calls == 2
    payload = json.loads(summary.read_text(encoding="utf-8"))
    assert payload["status"] == "publish_failed"
    assert payload["publish"]["succeeded"] is False
    assert payload["publish"]["state"] == "failed"
    assert runner.publish_outcome.state == "failed"
    assert "output/subscription.txt" in runner.publish_outcome.changed
    assert "output/run-summary.json" in runner.publish_outcome.failed_paths
    assert runner._publish_ok is False
