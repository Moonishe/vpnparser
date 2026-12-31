"""GitHub Git Data API contracts and recovery after a lost update response."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock

import httpx
import pytest

from src.publisher.github import (
    MAX_API_RESPONSE_BYTES,
    GitHubPublisher,
    GitHubPublishError,
    _git_blob_id,
    _safe_log_text,
)
from src.publisher.verify import _verify

if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize(
    "base", ["", " https://api.github.com", "https://api.github.com:invalid"]
)
def test_malformed_api_base_is_rejected_at_setup(base: str) -> None:
    with pytest.raises(ValueError, match="GitHub api_base"):
        GitHubPublisher("test", "owner", "repo", api_base=base)


def test_bounded_error_log_still_redacts_and_flattens() -> None:
    message = "first\nsecret " + "x" * 200
    assert _safe_log_text(message, token="secret", limit=16) == "first | *** xxx…"


def test_response_size_checks_both_header_and_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    oversized = httpx.Response(
        200, headers={"Content-Length": str(MAX_API_RESPONSE_BYTES + 1)}
    )
    with pytest.raises(GitHubPublishError, match="lookup response too large"):
        GitHubPublisher._check_response_size(oversized, "lookup")

    monkeypatch.setattr("src.publisher.github.MAX_API_RESPONSE_BYTES", 4)
    invalid_header = {"Content-Length": "n/a"}
    GitHubPublisher._check_response_size(
        httpx.Response(200, headers=invalid_header, content=b"1234"), "lookup"
    )
    with pytest.raises(GitHubPublishError, match="lookup response too large"):
        GitHubPublisher._check_response_size(
            httpx.Response(200, headers=invalid_header, content=b"12345"), "lookup"
        )


async def test_local_validation_skips_remote_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    publisher = GitHubPublisher("test", "owner", "repo", branch="bad/../branch")
    request = AsyncMock()
    monkeypatch.setattr(publisher, "_request_response", request)
    with pytest.raises(ValueError, match="unsafe GitHub branch"):
        await publisher._git_ref_sha()
    publisher.branch = "main"
    assert await publisher.mismatched_files({}) == []
    outcome = await publisher.publish_files({"a": "text"}, "batch", metadata_paths=42)
    assert outcome.failed and outcome.failed_paths == ["a"]
    request.assert_not_awaited()


async def test_verify_no_output_needs_no_settings_or_network(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    outcome = {
        "requested": True,
        "succeeded": True,
        "failed": False,
        "published": [],
        "unchanged": [],
    }
    (tmp_path / "result.json").write_text(
        json.dumps({"publish": outcome}), encoding="utf-8"
    )
    assert await _verify(tmp_path, "result.json", "missing.yaml") == 0
    assert "No published or unchanged paths" in capsys.readouterr().out


async def test_nonempty_repository_never_bootstraps_a_missing_branch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    publisher = GitHubPublisher("test", "owner", "repo", branch="missing")
    request = AsyncMock(
        side_effect=[httpx.Response(404), httpx.Response(200, json={"size": 10})]
    )
    monkeypatch.setattr(publisher, "_request_response", request)
    with pytest.raises(GitHubPublishError, match="branch does not exist"):
        await publisher._git_ref_sha()
    assert [call.args[0] for call in request.await_args_list] == ["get", "get"]


@pytest.mark.parametrize("conflict", [409, 422])
async def test_concurrent_bootstrap_rechecks_head(
    monkeypatch: pytest.MonkeyPatch, conflict: int
) -> None:
    publisher = GitHubPublisher("test", "owner", "repo")
    request = AsyncMock(
        side_effect=[
            httpx.Response(409),
            httpx.Response(conflict),
            httpx.Response(200, json={"object": {"sha": "other"}}),
        ]
    )
    monkeypatch.setattr(publisher, "_request_response", request)
    assert await publisher._git_ref_sha() == "other"
    assert [call.args[0] for call in request.await_args_list] == ["get", "put", "get"]


@pytest.mark.parametrize("new_head", ["ours", "concurrent"])
async def test_ref_conflict_only_credits_our_own_commit(
    monkeypatch: pytest.MonkeyPatch, new_head: str
) -> None:
    publisher = GitHubPublisher("test", "owner", "repo", branch="release/next")
    summary, subscription = "output/status.json", "output/sub.txt"
    before = {subscription: _git_blob_id(b"unchanged")}
    after = {**before, summary: _git_blob_id(b"new")}
    replies = [
        httpx.Response(200, json={"object": {"sha": "base"}}),
        httpx.Response(200, json={"tree": {"sha": "initial"}}),
        httpx.Response(200, json={"tree": before}),
        httpx.Response(201, json={"sha": after[summary]}),
        httpx.Response(201, json={"sha": "updated"}),
        httpx.Response(201, json={"sha": "ours"}),
        httpx.Response(422),
        httpx.Response(200, json={"object": {"sha": new_head}}),
        httpx.Response(200, json={"tree": {"sha": "updated"}}),
        httpx.Response(200, json={"tree": after}),
    ]
    request = AsyncMock(side_effect=replies)
    monkeypatch.setattr(publisher, "_request_response", request)
    result = await publisher.publish_files(
        {subscription: "unchanged", summary: "new"},
        "refresh",
        subscription_paths=[subscription],
        metadata_paths=[summary],
    )
    assert result.succeeded
    if new_head == "ours":
        assert result.metadata_only
        assert result.changed == result.published == [summary]
        assert result.unchanged == [subscription]
    else:
        assert not result.metadata_only
        assert result.changed == result.published == []
        assert result.unchanged == [subscription, summary]
    assert request.await_count == len(replies)
    read, update, retry = (request.await_args_list[i] for i in (0, 6, 7))
    assert (
        read.args
        == retry.args
        == ("get", "/repos/owner/repo/git/ref/heads/release/next")
    )
    assert update.args == ("patch", "/repos/owner/repo/git/refs/heads/release/next")
    assert update.kwargs["json"] == {"sha": "ours", "force": False}
