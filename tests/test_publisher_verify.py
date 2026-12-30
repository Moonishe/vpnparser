from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from src.publisher import verify
from src.publisher.github import (
    GitHubPublisher,
    GitHubPublishError,
    PublishOutcome,
    _git_blob_id,
)

SUMMARY = "output/run-summary.json"
SETTINGS = "config/settings.yaml"
SUBSCRIPTION = "output/subscription.txt"
RETIRED = "output/locations/subscription-de.txt"
WITHHELD = "output/locations/subscription-fr.txt"


def _write_summary(root: Path, **overrides: Any) -> Path:
    path = root / SUMMARY
    path.parent.mkdir(parents=True, exist_ok=True)
    publish = PublishOutcome(
        requested=True,
        changed=[SUMMARY, SUBSCRIPTION, RETIRED],
        published=[SUMMARY, SUBSCRIPTION, RETIRED],
        unchanged=["output/stats.json"],
        withheld=[WITHHELD],
    ).as_dict()
    publish.update(overrides)
    path.write_text(json.dumps({"publish": publish}), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("configured", "mismatch"),
    [
        (True, False),
        (False, False),
        (True, True),
    ],
)
async def test_verify_compares_finalized_paths_on_one_live_head(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    configured: bool,
    mismatch: bool,
) -> None:
    summary = _write_summary(tmp_path)
    config = tmp_path / SETTINGS
    config.parent.mkdir()
    config.write_text(
        "publisher:\n  owner: configured\n  repo: target\n  branch: deploy\n"
        if configured
        else "publisher: {}\n",
        encoding="utf-8",
    )
    (tmp_path / SUBSCRIPTION).write_bytes(b"test line\r\n")
    (tmp_path / RETIRED).parent.mkdir()
    (tmp_path / RETIRED).write_bytes(b"")
    (tmp_path / "output/stats.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("GITHUB_OWNER", "environment")
    monkeypatch.delenv("GITHUB_REPO", raising=False)
    monkeypatch.setenv("GITHUB_REPOSITORY", "fallback-owner/fallback-repo")
    monkeypatch.setenv("GITHUB_BRANCH", "from-env")
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    owner, repo, branch = (
        ("configured", "target", "deploy")
        if configured
        else ("environment", "fallback-repo", "from-env")
    )
    base = f"/repos/{owner}/{repo}/git"
    ref_url = f"{base}/ref/heads/{branch}"
    commit_url = f"{base}/commits/live-commit"
    tree_url = f"{base}/trees/live-tree"
    calls: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        calls.append(request.url.path)
        if request.url.path == ref_url:
            return httpx.Response(200, json={"object": {"sha": "live-commit"}})
        if request.url.path == commit_url:
            return httpx.Response(200, json={"tree": {"sha": "live-tree"}})
        assert request.url.path == tree_url
        assert request.url.params["recursive"] == "1"
        blobs = {
            SUMMARY: summary.read_bytes(),
            SUBSCRIPTION: b"test line\n",
            RETIRED: b"",
            "output/stats.json": b"{}",
            WITHHELD: b"remote copy deliberately left alone",
        }
        if mismatch:
            blobs[SUMMARY] = b"pre-publish summary"
            del blobs[SUBSCRIPTION]
        return httpx.Response(
            200,
            json={
                "tree": [
                    {"path": path, "sha": _git_blob_id(content), "type": "blob"}
                    for path, content in blobs.items()
                ]
            },
        )

    async with httpx.AsyncClient(
        base_url="https://api.github.com",
        transport=httpx.MockTransport(handle),
    ) as http_client:

        async def get_mock_client(publisher: GitHubPublisher) -> httpx.AsyncClient:
            assert publisher.token == "fake-token"
            return http_client

        monkeypatch.setattr(GitHubPublisher, "_get_client", get_mock_client)
        assert await verify._verify(tmp_path, SUMMARY, SETTINGS) == int(mismatch)

    assert calls == [ref_url, commit_url, tree_url]
    if mismatch:
        assert capsys.readouterr().out.splitlines() == [
            "2 of 4 paths differ on GitHub.",
            f"  {SUMMARY!r}",
            f"  {SUBSCRIPTION!r}",
        ]


@pytest.mark.parametrize(
    "path",
    [
        "config/settings.yaml",
        "output/../config/settings.yaml",
        "output//name",
        "output/./name",
        "output\\name",
        "output/name:stream",
        "output/COM1.txt",
        "output/name. ",
        WITHHELD,
    ],
)
def test_confirmed_files_rejects_unsafe_or_withheld_paths(
    tmp_path: Path,
    path: str,
) -> None:
    _write_summary(tmp_path, published=[path], unchanged=[])
    with pytest.raises(ValueError, match="Invalid publish path"):
        verify._confirmed_files(tmp_path, SUMMARY)


@pytest.mark.parametrize(
    "invalid",
    [
        {"requested": False},
        {"succeeded": False},
        {"failed": True},
        {"failed_paths": [SUBSCRIPTION]},
        {"published": SUMMARY},
        {"withheld": [None]},
    ],
)
def test_confirmed_files_rejects_invalid_publish_state(
    tmp_path: Path,
    invalid: dict[str, Any],
) -> None:
    _write_summary(tmp_path, **invalid)
    with pytest.raises((TypeError, ValueError)):
        verify._confirmed_files(tmp_path, SUMMARY)


def test_confirmed_files_rejects_link_to_other_project_directory(
    tmp_path: Path,
) -> None:
    _write_summary(tmp_path, published=[SUBSCRIPTION], unchanged=[])
    settings = tmp_path / SETTINGS
    settings.parent.mkdir()
    settings.write_text("example", encoding="utf-8")
    try:
        (tmp_path / SUBSCRIPTION).symlink_to(settings)
    except OSError:
        pytest.skip("Creating symlinks is unavailable")
    with pytest.raises(ValueError, match="escapes the output directory"):
        verify._confirmed_files(tmp_path, SUMMARY)


def test_main_suppresses_error_details(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    async def fail(root: Path, summary_file: str, settings_file: str) -> int:
        assert (root, summary_file, settings_file) == (tmp_path, SUMMARY, SETTINGS)
        msg = "private contents"
        raise RuntimeError(msg)

    monkeypatch.setattr(verify, "_verify", fail)
    monkeypatch.setenv("VPNPARSER_PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["verify"])
    assert verify.main() == 1
    assert capsys.readouterr().out == "GitHub verification failed (RuntimeError).\n"


@pytest.mark.parametrize("status", [404, 409])
async def test_missing_remote_ref_never_bootstraps(
    monkeypatch: pytest.MonkeyPatch,
    status: int,
) -> None:
    calls: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        calls.append(request.url.path)
        return httpx.Response(status)

    async with httpx.AsyncClient(
        base_url="https://api.github.com",
        transport=httpx.MockTransport(handle),
    ) as http_client:

        async def get_mock_client(publisher: GitHubPublisher) -> httpx.AsyncClient:
            return http_client

        monkeypatch.setattr(GitHubPublisher, "_get_client", get_mock_client)
        publisher = GitHubPublisher("fake-token", "owner", "repo")
        with pytest.raises(GitHubPublishError, match="branch head is missing"):
            await publisher.mismatched_files({SUBSCRIPTION: "test"})

    assert calls == ["/repos/owner/repo/git/ref/heads/main"]


async def test_duplicate_normalized_paths_fail_before_any_requests() -> None:
    publisher = GitHubPublisher("fake-token", "owner", "repo")
    with pytest.raises(ValueError, match="Duplicate repository path"):
        await publisher.mismatched_files({SUBSCRIPTION: "test", f"/{SUBSCRIPTION}": ""})
