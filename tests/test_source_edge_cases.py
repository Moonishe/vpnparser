"""Source classification, GitHub adapter and direct-download edge cases."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, call

import httpx
import pytest

from src.sources import github, manager
from src.sources.github import GitHubClient, SourceBudget
from src.sources.list_types import (
    infer_source_list_type,
    normalize_config_list_type,
    normalize_list_type,
)
from src.sources.manager import SourceManager, validate_source_definition


def test_malformed_group_is_only_tolerated_at_runtime() -> None:
    assert normalize_list_type(False) == "mixed"
    with pytest.raises(TypeError, match="list_type must be a string, got bool"):
        normalize_config_list_type(False)


def test_explicit_aliases_must_agree_before_inferring_group() -> None:
    source = {"name": "black-list", "group": "WL", "category": "white"}
    assert infer_source_list_type(source) == "whitelist"
    with pytest.raises(ValueError, match="conflicting list_type values"):
        infer_source_list_type({**source, "bucket": "BL"})


@pytest.mark.parametrize(
    "origin", [" https://api.github.com", "https://api.github.com:bad"]
)
def test_malformed_api_origin_raises_consistent_error(origin: str) -> None:
    with pytest.raises(ValueError, match="GitHub api_base must be exactly"):
        GitHubClient(api_base=origin)


def test_budget_cannot_be_reinitialized_as_its_own_parent() -> None:
    budget = SourceBudget(max_bytes=12, bytes_used=3)
    with pytest.raises(ValueError, match="cannot share itself"):
        budget.__init__(global_budget=budget)
    assert budget.global_budget is None
    assert budget.bytes_used == 3
    assert budget.max_bytes == 12


def test_invalid_rate_limit_reset_preserves_default_wait() -> None:
    headers = {"X-RateLimit-Reset": "invalid"}
    assert github._rate_limit_wait(headers) == github._DEFAULT_RATELIMIT_WAIT


async def test_concurrent_preflights_share_the_same_api_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    barrier = asyncio.Barrier(2)

    async def approve(url: str, *, timeout: float) -> bool:
        assert url == "https://api.github.com"
        await barrier.wait()
        return True

    monkeypatch.setattr(github, "is_safe_public_url", approve)
    client = GitHubClient()
    try:
        async with asyncio.timeout(5):
            left, right = await asyncio.gather(
                client._get_client(), client._get_client()
            )
        assert left is right
        assert await client._get_client() is left
    finally:
        await client.aclose()
    assert left.is_closed


async def test_late_eviction_keeps_replacement_tree() -> None:
    client = GitHubClient()
    key = ("owner", "repo", "main")
    loop = asyncio.get_running_loop()
    previous = loop.create_future()
    previous.set_result([])
    replacement = loop.create_future()
    replacement.set_result([{"path": "list.txt"}])
    client._tree_cache[key] = replacement
    client._evict_tree_future(key, previous)
    assert client._tree_cache[key] is replacement


@pytest.mark.parametrize("payload", ["YQ==\r\n", b"YQ==\r\n"])
async def test_wrapped_base64_exactly_at_limit(
    monkeypatch: pytest.MonkeyPatch, payload: str | bytes
) -> None:
    client = GitHubClient()
    monkeypatch.setattr(github, "MAX_RAW_FILE_BYTES", 1)
    monkeypatch.setattr(
        client, "_request", AsyncMock(return_value={"content": payload})
    )
    assert await client.fetch_file("owner", "repo", "list.txt") == "a"


@pytest.mark.parametrize("payload", [1234, b"YWI=", b"YQ==\xff"])
async def test_invalid_or_oversized_content_uses_bounded_raw_fallback(
    monkeypatch: pytest.MonkeyPatch, payload: int | bytes
) -> None:
    client = GitHubClient()
    url = "https://raw.githubusercontent.com/owner/repo/main/list.txt"
    data = {"content": payload, "download_url": url}
    raw = AsyncMock(return_value="b")
    monkeypatch.setattr(github, "MAX_RAW_FILE_BYTES", 1)
    monkeypatch.setattr(client, "_request", AsyncMock(return_value=data))
    monkeypatch.setattr(client, "fetch_raw_file", raw)
    budget = SourceBudget(max_bytes=1)
    assert await client.fetch_file("owner", "repo", "list.txt", budget=budget) == "b"
    raw.assert_awaited_once_with(
        url, budget=budget, count_subscription_links=True, timeout=None, attempts=None
    )


def test_direct_subscription_accepts_null_optional_settings() -> None:
    source = validate_source_definition(
        {
            "name": "mirror",
            "type": "subscription",
            "url": "https://example.org/list.txt",
            "timeout": None,
            "include_files": None,
        }
    )
    assert SourceManager._direct_fetch_overrides(source) == {
        "timeout": manager.DEFAULT_FETCH_TIMEOUT
    }
    assert SourceManager._file_filter_predicate(source) is None


async def test_subscription_with_trailing_separator_gets_fallback_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(SourceManager, "_load_sources", lambda self: [])
    monkeypatch.setattr(SourceManager, "_load_settings", lambda self: {})
    async with SourceManager() as sources:
        monkeypatch.setattr(
            sources._github, "fetch_file", AsyncMock(return_value="text")
        )
        result = await sources.fetch_source(
            {
                "name": "mirror",
                "type": "subscription",
                "owner": "owner",
                "repo": "repo",
                "path": "list.txt/",
            }
        )
    assert result.files == [("mirror.txt", "text")]


@pytest.mark.parametrize("delay", [-1.0, float("nan"), 10**400])
async def test_invalid_retry_options_restore_bounded_backoff(
    monkeypatch: pytest.MonkeyPatch, delay: float
) -> None:
    download = AsyncMock(side_effect=httpx.ReadTimeout("slow mirror"))
    pause = AsyncMock()
    monkeypatch.setattr(SourceManager, "_get_validated", download)
    monkeypatch.setattr(manager.random, "random", lambda: 0.0)
    monkeypatch.setattr(manager.asyncio, "sleep", pause)
    with pytest.raises(httpx.ReadTimeout, match="slow mirror"):
        await SourceManager._fetch_direct_url(
            "https://example.org/list.txt", attempts=False, retry_delay=delay
        )
    assert download.await_count == manager.DEFAULT_FETCH_ATTEMPTS
    assert pause.await_args_list == [call(2.0), call(4.0)]
