"""Tests for src/publisher/github.py — GitHub Contents API publisher.

Uses inline _FakeResp / _FakeAsyncClient classes and monkeypatch to avoid
real HTTP calls and asyncio.sleep.
"""

from __future__ import annotations

import asyncio
import time
from email.utils import formatdate
from typing import Any

import httpx
import pytest

from src.publisher.github import (
    GitHubPublisher,
    GitHubPublishError,
    PublishOutcome,
    _clean_repo_path,
    _contents_url,
)

# ---------------------------------------------------------------------------
# _clean_repo_path
# ---------------------------------------------------------------------------


def test_clean_repo_path_strips_slashes() -> None:
    assert _clean_repo_path(" /foo/bar/ ") == "foo/bar"
    assert _clean_repo_path("//baz//") == "baz"
    assert _clean_repo_path("a/b/c/") == "a/b/c"


def test_clean_repo_path_normalizes_backslashes() -> None:
    assert _clean_repo_path("foo\\bar") == "foo/bar"


def test_clean_repo_path_raises_on_empty() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        _clean_repo_path("")
    with pytest.raises(ValueError, match="must not be empty"):
        _clean_repo_path("   ")


def test_clean_repo_path_raises_on_unsafe_dotdot() -> None:
    with pytest.raises(ValueError, match="unsafe"):
        _clean_repo_path("../secret.txt")
    with pytest.raises(ValueError, match="unsafe"):
        _clean_repo_path("foo/./bar")


def test_clean_repo_path_collapses_multiple_parts() -> None:
    assert _clean_repo_path("a//b///c") == "a/b/c"


# ---------------------------------------------------------------------------
# _contents_url
# ---------------------------------------------------------------------------


def test_contents_url_quotes_owner_repo_path() -> None:
    assert _contents_url("My Owner", "My Repo", "dir/file.txt") == (
        "/repos/My%20Owner/My%20Repo/contents/dir/file.txt"
    )


def test_contents_url_encodes_special_chars() -> None:
    assert _contents_url("o", "r", "dir/file+name.txt") == (
        "/repos/o/r/contents/dir/file%2Bname.txt"
    )


def test_contents_url_raises_on_unsafe_path() -> None:
    with pytest.raises(ValueError, match="unsafe"):
        _contents_url("o", "r", "../bad.txt")


# ---------------------------------------------------------------------------
# GitHubPublisher.__init__
# ---------------------------------------------------------------------------


def test_publisher_init_valid_args() -> None:
    pub = GitHubPublisher(
        token="ghp_token",
        owner="my-owner",
        repo="my-repo",
        branch="develop",
        api_base="https://api.github.com/",
        timeout=15.0,
    )
    assert pub.token == "ghp_token"
    assert pub.owner == "my-owner"
    assert pub.repo == "my-repo"
    assert pub.branch == "develop"
    assert pub.api_base == "https://api.github.com"  # rstrip("/")
    assert pub._timeout == 15.0


def test_publisher_init_defaults() -> None:
    pub = GitHubPublisher(token="t", owner="o", repo="r")
    assert pub.branch == "main"
    assert pub.api_base == "https://api.github.com"
    assert pub._timeout == 30.0


def test_publisher_init_rejects_unusable_timeout() -> None:
    """Timeout junk must degrade to the default instead of breaking httpx."""
    for bad_timeout in (None, True, 0, -5, float("nan"), float("inf"), "fast"):
        pub = GitHubPublisher(token="t", owner="o", repo="r", timeout=bad_timeout)
        assert pub._timeout == 30.0


def test_publisher_init_raises_on_missing_token() -> None:
    with pytest.raises(ValueError, match="GitHub token is required"):
        GitHubPublisher(token="", owner="o", repo="r")


def test_publisher_init_raises_on_missing_owner_or_repo() -> None:
    with pytest.raises(ValueError, match="GitHub owner and repo are required"):
        GitHubPublisher(token="t", owner="", repo="r")
    with pytest.raises(ValueError, match="GitHub owner and repo are required"):
        GitHubPublisher(token="t", owner="o", repo="")


# ---------------------------------------------------------------------------
# _is_rate_limited
# ---------------------------------------------------------------------------


def test_is_rate_limited_primary_ratelimit() -> None:
    resp = httpx.Response(403, headers={"X-RateLimit-Remaining": "0"})
    assert GitHubPublisher._is_rate_limited(resp) is True


def test_is_rate_limited_secondary_retry_after() -> None:
    resp = httpx.Response(403, headers={"Retry-After": "30"})
    assert GitHubPublisher._is_rate_limited(resp) is True


def test_is_rate_limited_no_headers() -> None:
    resp = httpx.Response(403, headers={})
    assert GitHubPublisher._is_rate_limited(resp) is False


def test_is_rate_limited_non_403_still_checks_headers() -> None:
    resp = httpx.Response(429, headers={"X-RateLimit-Remaining": "0"})
    assert GitHubPublisher._is_rate_limited(resp) is True


# ---------------------------------------------------------------------------
# _wait_for_rate_limit  (mocks asyncio.sleep)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "resp_headers, expected_lo, expected_hi",
    [
        ({"Retry-After": "15"}, 14, 16),
        ({}, 59, 61),  # default _DEFAULT_RATELIMIT_WAIT
    ],
)
async def test_wait_for_rate_limit_retry_after_and_default(
    monkeypatch, resp_headers: dict[str, str], expected_lo: float, expected_hi: float
) -> None:
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    fake_resp = type("FakeResp", (), {"status_code": 403, "headers": resp_headers})()

    pub = GitHubPublisher(token="t", owner="o", repo="r")
    await pub._wait_for_rate_limit(fake_resp)  # type: ignore[arg-type]

    assert len(slept) == 1
    assert expected_lo <= slept[0] <= expected_hi, (
        f"Expected sleep between {expected_lo} and {expected_hi}, got {slept[0]}"
    )


async def test_wait_for_rate_limit_reset_with_future_timestamp(monkeypatch) -> None:
    """X-RateLimit-Reset as a future epoch timestamp."""
    future_epoch = time.time() + 10  # 10 seconds from now
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    fake_resp = type(
        "FakeResp",
        (),
        {"status_code": 403, "headers": {"X-RateLimit-Reset": str(future_epoch)}},
    )()

    pub = GitHubPublisher(token="t", owner="o", repo="r")
    await pub._wait_for_rate_limit(fake_resp)  # type: ignore[arg-type]

    assert len(slept) == 1
    # Should be ~10 seconds (fudge factor of 2 for test execution time)
    assert 8 <= slept[0] <= 12


async def test_wait_for_rate_limit_cap_exceeded_raises(monkeypatch) -> None:
    fake_resp = type(
        "FakeResp",
        (),
        {"status_code": 403, "headers": {"X-RateLimit-Reset": "99999999999"}},
    )()

    pub = GitHubPublisher(token="t", owner="o", repo="r")
    with pytest.raises(GitHubPublishError, match="rate limit exhausted"):
        await pub._wait_for_rate_limit(fake_resp)  # type: ignore[arg-type]


async def test_wait_for_rate_limit_retry_after_date(monkeypatch) -> None:
    """Retry-After as an HTTP-date is parsed correctly."""
    future_ts = time.time() + 42
    future_date = formatdate(timeval=future_ts, usegmt=True)

    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    fake_resp = type(
        "FakeResp", (), {"status_code": 403, "headers": {"Retry-After": future_date}}
    )()

    pub = GitHubPublisher(token="t", owner="o", repo="r")
    await pub._wait_for_rate_limit(fake_resp)  # type: ignore[arg-type]

    assert len(slept) == 1
    assert 35 <= slept[0] <= 50, f"Unexpected sleep duration: {slept[0]}"


async def test_wait_for_rate_limit_retry_after_naive_http_date(monkeypatch) -> None:
    """Retry-After as an HTTP-date without a timezone is treated as UTC.

    ``-0000`` makes parsedate_to_datetime return a *naive* datetime; reading
    it in the runner's local timezone computed a wrong wait.
    """
    future_ts = time.time() + 42
    naive_date = formatdate(timeval=future_ts)  # usegmt=False ends in "-0000"

    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    fake_resp = type(
        "FakeResp", (), {"status_code": 403, "headers": {"Retry-After": naive_date}}
    )()

    pub = GitHubPublisher(token="t", owner="o", repo="r")
    await pub._wait_for_rate_limit(fake_resp)  # type: ignore[arg-type]

    assert len(slept) == 1
    assert 35 <= slept[0] <= 50, f"Unexpected sleep duration: {slept[0]}"


# ---------------------------------------------------------------------------
# Helpers for publish_file tests
# ---------------------------------------------------------------------------


class _FakeResp:
    """Simulates httpx.Response for publish_file tests."""

    def __init__(
        self,
        status_code: int = 200,
        json_data: object | None = None,
        headers: dict[str, str] | None = None,
        text: str = "",
    ) -> None:
        self.status_code = status_code
        self._json = json_data
        self.headers = headers or {}
        self.text = text

    def json(self) -> object:
        if self._json is None:
            raise ValueError("no json")
        return self._json

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"HTTP {self.status_code}",
                request=None,  # type: ignore[arg-type]
                response=self,  # type: ignore[arg-type]
            )


def _make_publisher(monkeypatch, fake_client: Any) -> GitHubPublisher:
    """Create a GitHubPublisher whose _get_client returns *fake_client*.

    Also ensures the fake client is stored in ``self._client`` so that
    ``aclose()`` works properly.
    """

    async def fake_get_client(self) -> Any:
        self._client = fake_client  # type: ignore[attr-defined]
        return fake_client

    monkeypatch.setattr(GitHubPublisher, "_get_client", fake_get_client)
    return GitHubPublisher(token="t", owner="o", repo="r")


# ---------------------------------------------------------------------------
# publish_file: creation (201)
# ---------------------------------------------------------------------------


async def test_publish_file_creates_new_file(monkeypatch) -> None:
    """File that doesn't exist yet (404 on GET) -> PUT with no sha -> 201."""

    class _FakeClient:
        def __init__(self) -> None:
            self.get_calls: list[str] = []
            self.put_calls: list[tuple[str, dict[str, Any] | None]] = []

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            self.get_calls.append(url)
            return _FakeResp(404)

        async def put(self, url: str, **kw: object) -> _FakeResp:
            body = kw.get("json")
            self.put_calls.append((url, body))  # type: ignore[arg-type]
            return _FakeResp(201, json_data={"content": {"sha": "newsha"}})

        async def aclose(self) -> None:
            return None

    fake = _FakeClient()
    pub = _make_publisher(monkeypatch, fake)

    result = await pub.publish_file("output/sub.txt", "hello world", "create test")

    assert result is True
    assert len(fake.get_calls) == 1
    assert len(fake.put_calls) == 1
    body = fake.put_calls[0][1]
    assert body is not None
    assert "sha" not in body  # creation has no sha


# ---------------------------------------------------------------------------
# publish_file: update (200)
# ---------------------------------------------------------------------------


async def test_publish_file_updates_existing_file(monkeypatch) -> None:
    """File exists (GET returns sha) -> PUT with sha -> 200."""

    class _FakeClient:
        def __init__(self) -> None:
            self.get_calls: list[str] = []
            self.put_calls: list[tuple[str, dict[str, Any] | None]] = []

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            self.get_calls.append(url)
            return _FakeResp(200, json_data={"sha": "abc123"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            body = kw.get("json")
            self.put_calls.append((url, body))  # type: ignore[arg-type]
            return _FakeResp(200, json_data={"content": {"sha": "def456"}})

        async def aclose(self) -> None:
            return None

    fake = _FakeClient()
    pub = _make_publisher(monkeypatch, fake)

    result = await pub.publish_file("output/sub.txt", "updated content", "update test")

    assert result is True
    assert len(fake.put_calls) == 1
    body = fake.put_calls[0][1]
    assert body is not None
    assert body.get("sha") == "abc123"


async def test_publish_file_skips_unchanged_content(monkeypatch) -> None:
    """Content identical to what the repo already holds -> no PUT, success.

    Publishing used to be unconditional: every run rewrote every file and
    spawned ~13 "auto-update" commits even when nothing changed."""
    import hashlib

    content = "updated content"
    content_bytes = content.encode("utf-8")
    blob_sha = hashlib.sha1(  # noqa: S324 - git object hash, not crypto
        b"blob %d\x00" % len(content_bytes) + content_bytes
    ).hexdigest()

    class _FakeClient:
        def __init__(self) -> None:
            self.get_calls: list[str] = []
            self.put_calls: list[tuple[str, dict[str, Any] | None]] = []

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            self.get_calls.append(url)
            return _FakeResp(200, json_data={"sha": blob_sha})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            body = kw.get("json")
            self.put_calls.append((url, body))  # type: ignore[arg-type]
            return _FakeResp(200, json_data={"content": {"sha": "def456"}})

        async def aclose(self) -> None:
            return None

    fake = _FakeClient()
    pub = _make_publisher(monkeypatch, fake)

    result = await pub.publish_file("output/sub.txt", content, "no-op test")

    assert result is True
    assert len(fake.get_calls) == 1
    assert fake.put_calls == []


# ---------------------------------------------------------------------------
# publish_file: 403 rate limit retry
# ---------------------------------------------------------------------------


async def test_publish_file_retries_on_403_rate_limit(monkeypatch) -> None:
    """First PUT returns 403 rate-limited, second succeeds."""
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    class _FakeClient:
        def __init__(self) -> None:
            self.put_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "abc"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            self.put_count += 1
            if self.put_count == 1:
                return _FakeResp(
                    403,
                    headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1"},
                )
            return _FakeResp(201, json_data={"content": {"sha": "x"}})

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is True
    assert slept  # at least one sleep was issued


# ---------------------------------------------------------------------------
# publish_file: 409 conflict
# ---------------------------------------------------------------------------


async def test_publish_file_conflict_409(monkeypatch) -> None:
    """409 conflict after all retries should return False."""

    class _FakeClient:
        def __init__(self) -> None:
            self.put_calls: list[str] = []

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "abc"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            self.put_calls.append(url)
            return _FakeResp(409, text="Conflict")

        async def aclose(self) -> None:
            return None

    fake = _FakeClient()
    pub = _make_publisher(monkeypatch, fake)

    # The initial PUT plus _CONFLICT_RETRIES re-PUTs, all conflicting.
    from src.publisher.github import _CONFLICT_RETRIES

    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is False
    assert len(fake.put_calls) == 1 + _CONFLICT_RETRIES


async def test_publish_file_conflict_409_then_succeeds(monkeypatch) -> None:
    """A 409 on the first PUT is retried with a fresh SHA and succeeds."""
    put_count = 0

    class _FakeClient:
        def __init__(self) -> None:
            self.put_shas: list[object] = []
            self.get_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            self.get_count += 1
            # The first GET (for the initial PUT) sees the old SHA; the
            # re-fetch after the 409 sees the fresh one.
            sha = "abc" if self.get_count == 1 else "fresh-sha"
            return _FakeResp(200, json_data={"sha": sha})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            nonlocal put_count
            put_count += 1
            body = kw.get("json")
            self.put_shas.append(body.get("sha") if isinstance(body, dict) else None)
            if put_count == 1:
                return _FakeResp(409, text="Conflict")
            return _FakeResp(201, json_data={"content": {"sha": "x"}})

        async def aclose(self) -> None:
            return None

    fake = _FakeClient()
    pub = _make_publisher(monkeypatch, fake)
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is True
    # The retry PUT carried the freshly fetched SHA.
    assert put_count == 2
    assert fake.put_shas[0] == "abc"  # SHA from the first GET
    assert fake.put_shas[1] == "fresh-sha"  # SHA re-fetched after 409


async def test_publish_file_conflict_deleted_file_refuses_recreate(
    monkeypatch,
) -> None:
    """A competing delete during a 409 retry must NOT silently recreate.

    The re-fetched SHA is None (the file is gone): the file existed at GET
    time, so someone deleted it mid-publish — recreating a deliberately
    removed subscription is worse than failing closed (exit 3).
    """
    get_count = 0

    class _FakeClient:
        def __init__(self) -> None:
            self.put_calls = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            nonlocal get_count
            get_count += 1
            # First GET sees the old file; after the conflict the file was
            # deleted by a manual commit, so the re-fetch sees nothing.
            if get_count == 1:
                return _FakeResp(200, json_data={"sha": "abc"})
            return _FakeResp(404, text="Not Found")

        async def put(self, url: str, **kw: object) -> _FakeResp:
            self.put_calls += 1
            return _FakeResp(409, text="Conflict")

        async def aclose(self) -> None:
            return None

    fake = _FakeClient()
    pub = _make_publisher(monkeypatch, fake)
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is False
    assert fake.put_calls == 1


async def test_publish_files_uses_one_git_data_commit(monkeypatch) -> None:
    import hashlib

    old = b"old"
    old_sha = hashlib.sha1(
        b"blob %d\x00" % len(old) + old,
        usedforsecurity=False,
    ).hexdigest()

    class _BatchClient:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        async def get(self, url: str, **_kwargs: object) -> _FakeResp:
            self.calls.append(("get", url))
            if "/ref/" in url:
                return _FakeResp(200, {"object": {"sha": "base"}})
            if "/commits/" in url:
                return _FakeResp(200, {"tree": {"sha": "tree"}})
            return _FakeResp(
                200,
                {"tree": [{"path": "same.txt", "sha": old_sha, "type": "blob"}]},
            )

        async def post(self, url: str, **_kwargs: object) -> _FakeResp:
            self.calls.append(("post", url))
            if url.endswith("/blobs"):
                return _FakeResp(201, {"sha": "blob"})
            if url.endswith("/trees"):
                return _FakeResp(201, {"sha": "tree-new"})
            return _FakeResp(201, {"sha": "commit-new"})

        async def patch(self, url: str, **_kwargs: object) -> _FakeResp:
            self.calls.append(("patch", url))
            return _FakeResp(200, {})

        async def aclose(self) -> None:
            return None

    client = _BatchClient()
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))
    outcome = await pub.publish_files(
        {"same.txt": "old", "new.txt": "new"},
        "batch",
    )

    assert bool(outcome) is True
    assert outcome.changed == ["new.txt"]
    assert outcome.unchanged == ["same.txt"]
    assert [method for method, _url in client.calls].count("post") == 3
    assert [method for method, _url in client.calls].count("patch") == 1


async def test_publish_files_refreshes_head_after_ref_conflict(monkeypatch) -> None:
    class _BatchConflictClient:
        def __init__(self) -> None:
            self.ref_reads = 0
            self.patch_count = 0
            self.commit_bodies: list[dict[str, object]] = []

        async def get(self, url: str, **_kwargs: object) -> _FakeResp:
            if "/git/ref/heads/" in url:
                self.ref_reads += 1
                sha = "base-1" if self.ref_reads == 1 else "base-2"
                return _FakeResp(200, {"object": {"sha": sha}})
            if "/git/commits/" in url:
                return _FakeResp(200, {"tree": {"sha": "tree"}})
            return _FakeResp(200, {"tree": []})

        async def post(self, url: str, **kwargs: object) -> _FakeResp:
            if url.endswith("/blobs"):
                return _FakeResp(201, {"sha": "blob"})
            if url.endswith("/trees"):
                return _FakeResp(201, {"sha": "tree-new"})
            if url.endswith("/commits"):
                body = kwargs.get("json")
                assert isinstance(body, dict)
                self.commit_bodies.append(body)
                return _FakeResp(201, {"sha": f"commit-{len(self.commit_bodies)}"})
            raise AssertionError("unexpected POST during batch retry")

        async def patch(self, url: str, **_kwargs: object) -> _FakeResp:
            assert "/git/refs/heads/main" in url
            self.patch_count += 1
            if self.patch_count == 1:
                return _FakeResp(409, text="Conflict")
            return _FakeResp(200, {})

        async def aclose(self) -> None:
            return None

    client = _BatchConflictClient()
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))
    outcome = await pub.publish_files({"output/status.json": "new"}, "batch")

    assert outcome.succeeded is True
    assert client.patch_count == 2
    assert client.ref_reads == 2
    assert len(client.commit_bodies) == 2
    assert client.commit_bodies[0]["parents"] == ["base-1"]
    assert client.commit_bodies[1]["parents"] == ["base-2"]


async def test_publish_files_failure_does_not_update_ref(monkeypatch) -> None:
    class _FailingBatchClient:
        def __init__(self) -> None:
            self.calls: list[str] = []

        async def get(self, url: str, **_kwargs: object) -> _FakeResp:
            self.calls.append(url)
            if "/ref/" in url:
                return _FakeResp(200, {"object": {"sha": "base"}})
            if "/commits/" in url:
                return _FakeResp(200, {"tree": {"sha": "tree"}})
            return _FakeResp(200, {"tree": []})

        async def post(self, url: str, **_kwargs: object) -> _FakeResp:
            self.calls.append(url)
            return _FakeResp(500)

        async def patch(self, url: str, **_kwargs: object) -> _FakeResp:
            self.calls.append(url)
            return _FakeResp(200, {})

        async def aclose(self) -> None:
            return None

    client = _FailingBatchClient()
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))
    outcome = await pub.publish_files({"new.txt": "new"}, "batch")

    assert bool(outcome) is False
    assert not any("/git/refs/" in url for url in client.calls)


async def _client(value: object) -> object:
    return value


async def test_publish_file_conflict_422_hands_off_to_recovery(monkeypatch) -> None:
    """A 422 surfacing mid-409-retry must reach the 422 recovery, not abort."""
    put_count = 0

    class _FakeClient:
        def __init__(self) -> None:
            self.put_calls = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "fresh-sha"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            nonlocal put_count
            put_count += 1
            if put_count == 1:
                return _FakeResp(409, text="Conflict")
            if put_count == 2:
                # The create-vs-create race surfaces on the conflict retry.
                return _FakeResp(422, text="Unprocessable")
            return _FakeResp(201, json_data={"content": {"sha": "x"}})

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is True
    # Initial PUT + conflict retry + one recovery PUT.
    assert put_count == 3


# ---------------------------------------------------------------------------
# publish_file: 422 unprocessable
# ---------------------------------------------------------------------------


async def test_publish_file_unprocessable_422(monkeypatch) -> None:
    """422 should return False."""

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(404)

        async def put(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(422, json_data={"message": "invalid"})

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is False


async def test_publish_file_422_create_race_recovers(monkeypatch) -> None:
    """A 422 after a create (GET 404) is retried with the fresh SHA."""
    put_count = 0

    class _FakeClient:
        def __init__(self) -> None:
            self.get_count = 0
            self.put_shas: list[object] = []

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            self.get_count += 1
            # First GET (before PUT): file absent. Re-GET after the 422 sees
            # the file the parallel run created.
            return (
                _FakeResp(404)
                if self.get_count == 1
                else _FakeResp(200, json_data={"sha": "parallel-sha"})
            )

        async def put(self, url: str, **kw: object) -> _FakeResp:
            nonlocal put_count
            put_count += 1
            body = kw.get("json")
            self.put_shas.append(body.get("sha") if isinstance(body, dict) else None)
            if put_count == 1:
                return _FakeResp(422, json_data={"message": "sha wasn't supplied"})
            return _FakeResp(201, json_data={"content": {"sha": "x"}})

        async def aclose(self) -> None:
            return None

    fake = _FakeClient()
    pub = _make_publisher(monkeypatch, fake)
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is True
    assert put_count == 2
    assert fake.put_shas[0] is None  # initial create had no sha
    assert fake.put_shas[1] == "parallel-sha"  # retry used the re-fetched sha


async def test_publish_file_422_without_recoverable_sha_fails(monkeypatch) -> None:
    """A 422 that stays unexplained (no sha on re-fetch) returns False."""

    class _FakeClient2:
        async def __aenter__(self) -> _FakeClient2:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(404)

        async def put(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(422, json_data={"message": "invalid"})

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient2())
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is False


# ---------------------------------------------------------------------------
# publish_file: network error on PUT
# ---------------------------------------------------------------------------


async def test_publish_file_network_error_on_put(monkeypatch) -> None:
    """httpx.RequestError on PUT should be caught and return False."""

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "abc123"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            raise httpx.ConnectError("connection refused")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is False


# ---------------------------------------------------------------------------
# publish_file: encoding error
# ---------------------------------------------------------------------------


class _FailingStr(str):
    """String subclass that fails on encode()."""

    def encode(self, encoding: str = "utf-8", errors: str = "strict") -> bytes:
        raise UnicodeEncodeError("utf-8", self, 0, len(self), "mock encoding failure")


async def test_publish_file_encoding_error(monkeypatch) -> None:
    """When content.encode('utf-8') fails, publish_file returns False."""

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            raise AssertionError("should not reach GET")

        async def put(self, url: str, **kw: object) -> _FakeResp:
            raise AssertionError("should not reach PUT")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", _FailingStr("data"), "msg")

    assert result is False


# ---------------------------------------------------------------------------
# publish_file: HTTPStatusError on GET sha
# ---------------------------------------------------------------------------


async def test_publish_file_http_status_error_on_get_sha(monkeypatch) -> None:
    """A non-404/non-403 HTTP error on GET should be caught and return False."""

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(500, text="Server Error")

        async def put(self, url: str, **kw: object) -> _FakeResp:
            raise AssertionError("should not reach PUT")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is False


# ---------------------------------------------------------------------------
# publish_file: GitHubPublishError propagates
# ---------------------------------------------------------------------------


async def test_publish_file_propagates_githubpublisherror(monkeypatch) -> None:
    """GitHubPublishError (cap exceeded in _get_file_sha) must propagate."""

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            # Primary rate limit with a reset time far in the future -> cap exceeds
            return _FakeResp(
                403,
                headers={
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": "99999999999",
                },
            )

        async def put(self, url: str, **kw: object) -> _FakeResp:
            raise AssertionError("should not reach PUT")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    with pytest.raises(GitHubPublishError):
        await pub.publish_file("f.txt", "data", "msg")


# ---------------------------------------------------------------------------
# async context manager
# ---------------------------------------------------------------------------


async def test_publisher_async_context_manager(monkeypatch) -> None:
    closed = False

    class FakeClient:
        async def __aenter__(self) -> FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def aclose(self) -> None:
            nonlocal closed
            closed = True

    async def fake_get_client(self: Any) -> FakeClient:
        self._client = FakeClient()  # type: ignore[attr-defined]
        return self._client

    monkeypatch.setattr(GitHubPublisher, "_get_client", fake_get_client)

    async with GitHubPublisher(token="t", owner="o", repo="r") as pub:
        assert pub.owner == "o"

    assert closed


# ---------------------------------------------------------------------------
# _headers
# ---------------------------------------------------------------------------


def test_headers_returns_dict() -> None:
    """_headers() returns the expected dict with auth and version headers."""
    pub = GitHubPublisher(token="test-token", owner="o", repo="r")
    headers = pub._headers()
    assert headers["User-Agent"] == GitHubPublisher.USER_AGENT
    assert headers["Authorization"] == "Bearer test-token"
    assert headers["X-GitHub-Api-Version"] == "2022-11-28"
    assert "application/vnd.github+json" in headers["Accept"]


def test_safe_log_text_redacts_and_bounds_token() -> None:
    from src.publisher.github import _safe_log_text

    token = "ghp_secret-token-9x7"
    text = _safe_log_text(
        f"https://api.github.com/?token={token}\n" + ("x" * 1000),
        token=token,
    )

    assert token not in text
    assert len(text) <= 300


# ---------------------------------------------------------------------------
# _get_client (real, not monkeypatched)
# ---------------------------------------------------------------------------


async def test_get_client_double_check_locking(monkeypatch) -> None:
    """_get_client creates the client on first call and reuses it on subsequent calls.

    Covers both branches of the double-checked locking pattern.
    """

    # Skip the SSRF gate for this locking test.
    async def _safe(_url: str, *, timeout: float = 5.0) -> bool:
        return True

    monkeypatch.setattr("src.publisher.github.is_safe_public_url", _safe)
    pub = GitHubPublisher(
        token="t",
        owner="o",
        repo="r",
        api_base="https://api.github.com",
    )
    # First call: client is None → enters lock → creates client (lines 106-114).
    client1 = await pub._get_client()
    assert client1 is not None
    assert pub._client is client1

    # Second call: client already exists → returns immediately (lines 104-105).
    client2 = await pub._get_client()
    assert client2 is client1

    await pub.aclose()
    assert pub._client is None


# ---------------------------------------------------------------------------
# _get_client: SSRF gate on api_base
# ---------------------------------------------------------------------------


async def test_get_client_rejects_non_https_api_base(monkeypatch) -> None:
    """http api_base must be rejected before any credential is sent."""

    async def _public(_url: str, *, timeout: float = 5.0) -> bool:
        return True

    monkeypatch.setattr("src.publisher.github.is_safe_public_url", _public)
    with pytest.raises(ValueError, match="must use https"):
        GitHubPublisher(token="t", owner="o", repo="r", api_base="http://example.com")


async def test_get_client_rejects_non_public_api_base(monkeypatch) -> None:
    """An internal/loopback api_base must never receive the bearer token."""

    async def _unsafe(_url: str, *, timeout: float = 5.0) -> bool:
        return False

    monkeypatch.setattr("src.publisher.github.is_safe_public_url", _unsafe)
    with pytest.raises(ValueError, match="non-public"):
        GitHubPublisher(
            token="t", owner="o", repo="r", api_base="https://127.0.0.1:8080"
        )


async def test_get_client_accepts_public_https_api_base(monkeypatch) -> None:
    """A verified public https api_base builds the client normally."""

    async def _public(_url: str, *, timeout: float = 5.0) -> bool:
        return True

    monkeypatch.setattr("src.publisher.github.is_safe_public_url", _public)
    async with GitHubPublisher(
        token="t", owner="o", repo="r", api_base="https://api.github.com"
    ) as pub:
        client = await pub._get_client()
        assert client is not None


@pytest.mark.parametrize(
    "api_base",
    [
        "https://api.github.com.evil.example",
        "https://evil.api.github.com",
        "https://api.github.com@evil.example",
        "https://xn--api-6of.com",
        "https://api.github.com/v3",
        "https://api.github.com:8443",
        "https://api.github.com?x=1",
        "https://api.github.com#fragment",
    ],
)
def test_publisher_rejects_non_official_api_origins(api_base: str) -> None:
    with pytest.raises(ValueError, match="exactly|lookalike|use https"):
        GitHubPublisher(token="t", owner="o", repo="r", api_base=api_base)


# ---------------------------------------------------------------------------
# _get_file_sha: rate-limited 403 then 404
# ---------------------------------------------------------------------------


async def test_get_file_sha_rate_limit_then_404(monkeypatch) -> None:
    """Rate-limited 403 on GET, then 404 on retry -> None (file missing)."""
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    class _FakeClient:
        def __init__(self) -> None:
            self.get_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            self.get_count += 1
            if self.get_count == 1:
                return _FakeResp(
                    403,
                    headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1"},
                )
            return _FakeResp(404)

        async def aclose(self) -> None:
            return None

    client = _FakeClient()
    pub = _make_publisher(monkeypatch, client)
    sha = await pub._get_file_sha("f.txt")
    assert sha is None
    assert len(slept) == 1  # waited once for rate limit
    # Asserted on the client the publisher actually used: a fresh
    # _FakeClient() here always had get_count == 0, so this line was a
    # tautology that could not fail.
    assert client.get_count > 0


# ---------------------------------------------------------------------------
# _get_file_sha: 409 conflict
# ---------------------------------------------------------------------------


async def test_get_file_sha_409_conflict(monkeypatch) -> None:
    """409 on GET -> treated as file missing, returns None."""

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(409)

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    sha = await pub._get_file_sha("f.txt")
    assert sha is None


# ---------------------------------------------------------------------------
# _get_file_sha: unexpected response shape
# ---------------------------------------------------------------------------


async def test_get_file_sha_unexpected_response(monkeypatch) -> None:
    """Non-dict JSON / dict missing 'sha' key -> returns None."""

    class _FakeClient:
        def __init__(self) -> None:
            self.call = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            self.call += 1
            if self.call == 1:
                return _FakeResp(200, json_data=["not", "a", "dict"])
            return _FakeResp(200, json_data={"sha": None})  # sha not a str

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    sha1 = await pub._get_file_sha("f1.txt")
    assert sha1 is None
    sha2 = await pub._get_file_sha("f2.txt")
    assert sha2 is None


# ---------------------------------------------------------------------------
# _wait_for_rate_limit: unparseable Retry-After date
# ---------------------------------------------------------------------------


async def test_wait_for_rate_limit_invalid_retry_after_date(monkeypatch) -> None:
    """Retry-After with a value that is neither a number nor an HTTP-date
    falls back to _DEFAULT_RATELIMIT_WAIT (~60s)."""
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    fake_resp = type(
        "FakeResp",
        (),
        {"status_code": 403, "headers": {"Retry-After": "garbage-value"}},
    )()

    pub = GitHubPublisher(token="t", owner="o", repo="r")
    await pub._wait_for_rate_limit(fake_resp)  # type: ignore[arg-type]

    assert len(slept) == 1
    assert 59 <= slept[0] <= 61


# ---------------------------------------------------------------------------
# publish_file: unexpected exception in _get_file_sha
# ---------------------------------------------------------------------------


async def test_publish_file_unexpected_error_on_get_sha(monkeypatch) -> None:
    """A generic Exception (not HTTPStatusError / GitHubPublishError) from
    _get_file_sha is caught and returns False."""

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            raise RuntimeError("unexpected internal failure")

        async def put(self, url: str, **kw: object) -> _FakeResp:
            raise AssertionError("should not reach PUT")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")
    assert result is False


async def test_publish_file_valueerror_on_get_sha_propagates(monkeypatch) -> None:
    """A rejected api_base (ValueError) must not be downgraded to False.

    The SSRF guard's rejection is the signal to fail closed; swallowing it
    would report a quiet recoverable failure instead.
    """

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            raise AssertionError("should not reach GET")

        async def put(self, url: str, **kw: object) -> _FakeResp:
            raise AssertionError("should not reach PUT")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())

    async def refused(_path: str) -> str:
        raise ValueError("Refusing to send GitHub credentials")

    monkeypatch.setattr(pub, "_get_file_sha", refused)

    with pytest.raises(ValueError, match="Refusing"):
        await pub.publish_file("f.txt", "data", "msg")


# ---------------------------------------------------------------------------
# publish_file: network error on PUT after rate-limit retry
# ---------------------------------------------------------------------------


async def test_publish_file_network_error_on_rate_limit_retry(monkeypatch) -> None:
    """First PUT is rate-limited. Retry PUT raises RequestError -> False."""
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    class _FakeClient:
        def __init__(self) -> None:
            self.put_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "abc"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            self.put_count += 1
            if self.put_count == 1:
                return _FakeResp(
                    403,
                    headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1"},
                )
            raise httpx.ConnectError("connection refused on retry")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")
    assert result is False
    assert len(slept) == 1


# ---------------------------------------------------------------------------
# publish_file: 422 with non-JSON body
# ---------------------------------------------------------------------------


async def test_publish_file_422_invalid_json(monkeypatch) -> None:
    """422 where response.json() raises -> falls back to response.text."""

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(404)

        async def put(self, url: str, **kw: object) -> _FakeResp:
            # No json_data -> _FakeResp.json() raises ValueError
            return _FakeResp(422, text="raw error text")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")
    assert result is False


# ---------------------------------------------------------------------------
# publish_file: unexpected HTTP status (not explicitly handled)
# ---------------------------------------------------------------------------


async def test_publish_file_unexpected_status_code(monkeypatch) -> None:
    """Auth failure (401) on PUT raises (config error, not recoverable)."""

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "abc"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(401, text="Unauthorized")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    with pytest.raises(GitHubPublishError):
        await pub.publish_file("f.txt", "data", "msg")


async def test_publish_file_2xx_non_200_201(monkeypatch) -> None:
    """A 2xx response that is not 200/201 (e.g. 202) reaches the final
    ``return False`` after ``raise_for_status()`` (line 317)."""

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "abc"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(202, json_data={"status": "accepted"})

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")
    assert result is False


# ---------------------------------------------------------------------------
# publish_file: 429 rate limit (secondary rate limit is retried like 403)
# ---------------------------------------------------------------------------


async def test_publish_file_retries_on_429_rate_limit(monkeypatch) -> None:
    """A 429 on the primary PUT is rate-limit handled: wait, then retry."""
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    class _FakeClient:
        def __init__(self) -> None:
            self.put_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "abc"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            self.put_count += 1
            if self.put_count == 1:
                # 429 + Retry-After: secondary rate limit, honour the hint.
                return _FakeResp(429, headers={"Retry-After": "7"})
            return _FakeResp(201, json_data={"content": {"sha": "x"}})

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is True
    assert slept == [7.0]


async def test_publish_file_429_rate_limit_cap_exceeded_raises(monkeypatch) -> None:
    """A 429 whose reset lies beyond the wait cap aborts the publish."""

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "abc"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(
                429,
                headers={
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": "99999999999",
                },
            )

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    with pytest.raises(GitHubPublishError, match="rate limit exhausted"):
        await pub.publish_file("f.txt", "data", "msg")


async def test_publish_file_429_on_get_file_sha_is_waited_out(monkeypatch) -> None:
    """A 429 on the SHA GET is retried after the wait, like the 403 path."""
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    class _FakeClient:
        def __init__(self) -> None:
            self.get_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            self.get_count += 1
            if self.get_count == 1:
                return _FakeResp(429, headers={"Retry-After": "3"})
            return _FakeResp(200, json_data={"sha": "after-429"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(201, json_data={"content": {"sha": "x"}})

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    sha = await pub._get_file_sha("f.txt")

    assert sha == "after-429"
    assert slept == [3.0]


async def test_publish_file_conflict_retry_hits_429_then_succeeds(monkeypatch) -> None:
    """A rate limit answering mid-conflict-recovery waits and re-PUTs.

    Falling through to raise_for_status aborted the publish while GitHub had
    already said when to retry.
    """
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    class _FakeClient:
        def __init__(self) -> None:
            self.put_count = 0
            self.get_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            self.get_count += 1
            return _FakeResp(200, json_data={"sha": f"sha-{self.get_count}"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            self.put_count += 1
            if self.put_count == 1:
                return _FakeResp(409, text="Conflict")
            if self.put_count == 2:
                # The conflict-retry PUT is answered with a rate limit.
                return _FakeResp(429, headers={"Retry-After": "5"})
            return _FakeResp(201, json_data={"content": {"sha": "x"}})

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is True
    assert slept == [5.0]


async def test_publish_file_conflict_retry_429_network_error_returns_false(
    monkeypatch,
) -> None:
    """A network error on the rate-limit retry inside the conflict loop
    returns False instead of crashing."""
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    class _FakeClient:
        def __init__(self) -> None:
            self.put_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "abc"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            self.put_count += 1
            if self.put_count == 1:
                return _FakeResp(409, text="Conflict")
            if self.put_count == 2:
                return _FakeResp(429, headers={"Retry-After": "5"})
            raise httpx.ConnectError("connection refused on conflict-retry PUT")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is False
    assert slept == [5.0]


async def test_publish_file_conflict_sha_get_fails_breaks_loop(monkeypatch) -> None:
    """A failing SHA re-fetch inside the conflict loop aborts the publish."""

    class _FakeClient:
        def __init__(self) -> None:
            self.put_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            if self.put_count == 0:
                return _FakeResp(200, json_data={"sha": "abc"})
            # The re-fetch after the 409 fails with a server error.
            return _FakeResp(500, text="Server Error")

        async def put(self, url: str, **kw: object) -> _FakeResp:
            self.put_count += 1
            return _FakeResp(409, text="Conflict")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is False


async def test_publish_file_422_sha_get_fails_returns_false(monkeypatch) -> None:
    """A failing SHA re-fetch in the 422 recovery path returns False."""

    class _FakeClient:
        def __init__(self) -> None:
            self.get_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            self.get_count += 1
            if self.get_count == 1:
                return _FakeResp(404)  # create path: no sha yet
            # The re-fetch after the 422 fails with a server error.
            return _FakeResp(500, text="Server Error")

        async def put(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(422, json_data={"message": "sha wasn't supplied"})

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")
    assert result is False


async def test_publish_file_conflict_retry_put_network_error(monkeypatch) -> None:
    """A network error on the conflict-retry PUT returns False."""

    class _FakeClient:
        def __init__(self) -> None:
            self.put_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "abc"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            self.put_count += 1
            if self.put_count == 1:
                return _FakeResp(409, text="Conflict")
            raise httpx.ConnectError("connection refused on conflict retry")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")
    assert result is False


async def test_publish_file_conflict_unexpected_status_breaks_loop(monkeypatch) -> None:
    """A non-409/non-2xx answer mid-conflict loop stops the retries."""

    class _FakeClient:
        def __init__(self) -> None:
            self.put_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            return _FakeResp(200, json_data={"sha": "abc"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            self.put_count += 1
            if self.put_count == 1:
                return _FakeResp(409, text="Conflict")
            return _FakeResp(500, text="Server Error")

        async def aclose(self) -> None:
            return None

    fake = _FakeClient()
    pub = _make_publisher(monkeypatch, fake)
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is False
    # The loop broke on the unexpected status instead of retrying again.
    assert fake.put_count == 2


async def test_publish_file_422_retry_network_error_returns_false(monkeypatch) -> None:
    """A network error on the 422-recovery PUT returns False."""

    class _FakeClient:
        def __init__(self) -> None:
            self.get_count = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            self.get_count += 1
            if self.get_count == 1:
                return _FakeResp(404)
            return _FakeResp(200, json_data={"sha": "parallel-sha"})

        async def put(self, url: str, **kw: object) -> _FakeResp:
            if self.get_count == 1:
                return _FakeResp(422, json_data={"message": "sha wasn't supplied"})
            raise httpx.ConnectError("connection refused on 422 retry")

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("f.txt", "data", "msg")
    assert result is False


async def test_publish_file_422_deleted_file_refuses_recreate(
    monkeypatch,
) -> None:
    """Same fail-closed rule as the 409 path: the file existed at GET time
    and is gone at retry time — refusing to recreate a deliberately
    removed subscription."""

    get_count = 0

    class _FakeClient:
        def __init__(self) -> None:
            self.put_calls = 0

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        async def get(self, url: str, **kw: object) -> _FakeResp:
            nonlocal get_count
            get_count += 1
            if get_count == 1:
                return _FakeResp(200, json_data={"sha": "abc"})
            return _FakeResp(404, text="Not Found")

        async def put(self, url: str, **kw: object) -> _FakeResp:
            self.put_calls += 1
            return _FakeResp(422, text="Unprocessable Entity")

        async def aclose(self) -> None:
            return None

    fake = _FakeClient()
    pub = _make_publisher(monkeypatch, fake)
    result = await pub.publish_file("f.txt", "data", "msg")

    assert result is False
    assert fake.put_calls == 1


@pytest.mark.parametrize("empty_status", [404, 409])
async def test_publish_files_bootstraps_missing_branch(
    monkeypatch, empty_status: int
) -> None:
    calls: list[tuple[str, dict[str, object]]] = []

    class _EmptyRepoClient:
        def __init__(self) -> None:
            self.ref_reads = 0

        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            calls.append(("get", {"url": url, **kwargs}))
            if url == "/repos/o/r":
                # A 404 on the branch is only evidence of an empty
                # repository once the repository metadata confirms size=0.
                return _FakeResp(200, {"size": 0})
            if "/git/ref/heads/" in url:
                self.ref_reads += 1
                if self.ref_reads == 1:
                    return _FakeResp(empty_status)
                return _FakeResp(200, {"object": {"sha": "bootstrap"}})
            if "/git/commits/" in url:
                return _FakeResp(200, {"tree": {"sha": "bootstrap-tree"}})
            return _FakeResp(200, {"tree": []})

        async def put(self, url: str, **kwargs: object) -> _FakeResp:
            calls.append(("put", {"url": url, **kwargs}))
            return _FakeResp(201, {"commit": {"sha": "bootstrap"}})

        async def post(self, url: str, **kwargs: object) -> _FakeResp:
            calls.append(("post", {"url": url, **kwargs}))
            if url.endswith("/blobs"):
                return _FakeResp(201, {"sha": "blob"})
            if url.endswith("/trees"):
                return _FakeResp(201, {"sha": "tree-new"})
            if url.endswith("/commits"):
                return _FakeResp(201, {"sha": "commit-new"})
            raise AssertionError("the Git ref-create API must not bootstrap a repo")

        async def patch(self, url: str, **kwargs: object) -> _FakeResp:
            calls.append(("patch", {"url": url, **kwargs}))
            return _FakeResp(200, {})

        async def aclose(self) -> None:
            return None

    pub = GitHubPublisher("t", "o", "r")
    client = _EmptyRepoClient()
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))
    outcome = await pub.publish_files({"new.txt": "data"}, "initial")

    assert outcome.succeeded is True
    assert outcome.changed == ["new.txt"]
    assert client.ref_reads == 2
    bootstrap = next(
        body
        for method, body in calls
        if method == "put"
        and str(body["url"]).endswith("/contents/.vpnparser-bootstrap")
    )
    bootstrap_json = bootstrap.get("json")
    assert isinstance(bootstrap_json, dict)
    assert bootstrap_json["branch"] == "main"
    assert "sha" not in bootstrap_json
    assert not any(
        method == "post" and str(body["url"]).endswith("/refs")
        for method, body in calls
    )
    tree_body = next(
        body
        for method, body in calls
        if method == "post" and str(body["url"]).endswith("/trees")
    )
    commit_body = next(
        body
        for method, body in calls
        if method == "post" and str(body["url"]).endswith("/commits")
    )
    tree_json = tree_body.get("json")
    commit_json = commit_body.get("json")
    assert isinstance(tree_json, dict)
    assert isinstance(commit_json, dict)
    assert tree_json["base_tree"] == "bootstrap-tree"
    assert commit_json["parents"] == ["bootstrap"]


def test_publish_outcome_aliases_and_states() -> None:
    outcome = PublishOutcome(
        requested=True,
        succeeded=True,
        changed=["a"],
        unchanged=["b"],
        metadata_only=False,
        withheld=["c"],
        published=["a"],
    )
    assert outcome["changed"] == ["a"]
    assert outcome.to_dict() == outcome.as_dict()
    assert outcome.failed_files == []
    assert outcome.changed_paths == ["a"]
    assert outcome.unchanged_paths == ["b"]
    assert outcome.withheld_paths == ["c"]
    assert outcome.published_paths == ["a"]
    assert outcome.is_success is True
    assert outcome.is_failed is False
    assert outcome.is_metadata_only is False
    assert outcome.is_withheld is True
    assert outcome.state == "published"
    assert PublishOutcome(requested=True, metadata_only=True).state == "metadata_only"
    assert PublishOutcome(requested=True, succeeded=True).state == "unchanged"
    assert PublishOutcome(requested=True, succeeded=False).state == "failed"
    assert PublishOutcome(requested=False).state == "no_publish"
    assert PublishOutcome(requested=True, no_publish=True).state == "no_publish"
    assert PublishOutcome.from_bool(False, paths=["x"]).failed_paths == ["x"]


async def test_request_response_error_and_retry_branches(monkeypatch) -> None:
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(object()))
    with pytest.raises(GitHubPublishError, match="no get method"):
        await pub._request_response("get", "/x")

    class _RetryClient:
        def __init__(self) -> None:
            self.calls = 0

        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            self.calls += 1
            if self.calls == 1:
                return _FakeResp(500)
            return _FakeResp(200, {"ok": True})

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    client = _RetryClient()
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))
    response = await pub._request_response("get", "/x")
    assert response.status_code == 200
    assert client.calls == 2

    class _RateClient:
        def __init__(self) -> None:
            self.calls = 0

        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            self.calls += 1
            if self.calls == 1:
                return _FakeResp(403, headers={"X-RateLimit-Remaining": "0"})
            return _FakeResp(200)

    async def no_wait(_response: httpx.Response) -> None:
        return None

    monkeypatch.setattr(pub, "_wait_for_rate_limit", no_wait)
    client = _RateClient()
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))
    assert (await pub._request_response("get", "/x")).status_code == 200
    assert client.calls == 2

    class _AuthResponse:
        status_code = 401
        headers: dict[str, str] = {}

        def raise_for_status(self) -> None:
            return None

    class _AuthClient:
        async def get(self, url: str, **kwargs: object) -> _AuthResponse:
            return _AuthResponse()

    monkeypatch.setattr(pub, "_get_client", lambda: _client(_AuthClient()))
    with pytest.raises(GitHubPublishError, match="auth failed"):
        await pub._request_response("get", "/x")

    class _ErrorClient:
        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            return _FakeResp(400)

    monkeypatch.setattr(pub, "_get_client", lambda: _client(_ErrorClient()))
    with pytest.raises(GitHubPublishError, match="HTTP 400"):
        await pub._request_response("get", "/x")

    class _MissingClient:
        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            return _FakeResp(404)

    monkeypatch.setattr(pub, "_get_client", lambda: _client(_MissingClient()))
    assert (
        await pub._request_response(
            "get",
            "/x",
            allow_status=frozenset({404}),
        )
    ).status_code == 404


async def test_publisher_response_validation_branches(monkeypatch) -> None:
    pub = GitHubPublisher("t", "o", "r")
    with pytest.raises(GitHubPublishError, match="invalid JSON"):
        pub._response_json(_FakeResp(200), "x")
    with pytest.raises(GitHubPublishError, match="non-object"):
        pub._response_json(_FakeResp(200, []), "x")
    with pytest.raises(GitHubPublishError, match="no SHA"):
        pub._required_sha({}, "x")

    async def ref_response(*args: object, **kwargs: object) -> _FakeResp:
        return _FakeResp(200, {"sha": "direct"})

    async def commit_response(*args: object, **kwargs: object) -> _FakeResp:
        return _FakeResp(200, {"tree_sha": "tree"})

    async def tree_response(*args: object, **kwargs: object) -> _FakeResp:
        return _FakeResp(200, {"tree": {"a": "sha-a", "bad": 1}})

    monkeypatch.setattr(pub, "_request_response", ref_response)
    assert await pub._git_ref_sha() == "direct"
    monkeypatch.setattr(pub, "_request_response", commit_response)
    assert await pub._git_commit_tree("commit") == "tree"
    monkeypatch.setattr(pub, "_request_response", tree_response)
    assert await pub._git_tree_entries("tree") == {"a": "sha-a"}

    async def missing_ref(*args: object, **kwargs: object) -> _FakeResp:
        return _FakeResp(200, {})

    monkeypatch.setattr(pub, "_request_response", missing_ref)
    with pytest.raises(GitHubPublishError, match="no commit SHA"):
        await pub._git_ref_sha()

    class _AsyncTreeResponse:
        status_code = 200

        def json(self) -> object:
            return {"tree": []}

    async def empty_tree_response(
        *args: object, **kwargs: object
    ) -> _AsyncTreeResponse:
        return _AsyncTreeResponse()

    monkeypatch.setattr(pub, "_request_response", empty_tree_response)
    assert await pub._git_tree_entries("tree") == {}

    class _BadTreeResponse:
        status_code = 200

        def json(self) -> object:
            return {"tree": "bad"}

    async def bad_tree_response(*args: object, **kwargs: object) -> _BadTreeResponse:
        return _BadTreeResponse()

    monkeypatch.setattr(pub, "_request_response", bad_tree_response)
    with pytest.raises(GitHubPublishError, match="no entries"):
        await pub._git_tree_entries("tree")


async def test_publish_files_input_validation_branches(monkeypatch) -> None:
    pub = GitHubPublisher("t", "o", "r")
    cases = [
        [{"path": "../bad", "content": "x"}],
        [("bad", b"\xff")],
        [("bad", 1)],
        [("same", "a"), ("same", "b")],
    ]
    for files in cases:
        outcome = await pub.publish_files(files, "msg")
        assert outcome.failed is True
    assert (await pub.publish_files([], "msg")).no_publish is True
    assert (
        await pub.publish_files({"x": "y"}, "msg", metadata_paths={"../bad"})
    ).failed is True

    async def broken_ref() -> str:
        raise RuntimeError("broken")

    monkeypatch.setattr(pub, "_git_ref_sha", broken_ref)
    outcome = await pub.publish_files({"x": "y"}, "msg")
    assert outcome.failed is True


async def test_publisher_remaining_response_and_alias_branches(monkeypatch) -> None:
    pub = GitHubPublisher("t", "o", "r")
    request_error = httpx.RequestError(
        "network",
        request=httpx.Request("GET", "https://api.github.com"),
    )

    class _InitialError:
        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            raise request_error

    monkeypatch.setattr(pub, "_get_client", lambda: _client(_InitialError()))
    with pytest.raises(GitHubPublishError, match="request failed"):
        await pub._request_response("get", "/x")

    class _RetryError:
        def __init__(self) -> None:
            self.calls = 0

        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            self.calls += 1
            if self.calls == 1:
                return _FakeResp(500)
            raise request_error

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    retry = _RetryError()
    monkeypatch.setattr(pub, "_get_client", lambda: _client(retry))
    with pytest.raises(GitHubPublishError, match="retry failed"):
        await pub._request_response("get", "/x")

    class _RateError:
        def __init__(self) -> None:
            self.calls = 0

        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            self.calls += 1
            if self.calls == 1:
                return _FakeResp(429)
            raise request_error

    async def no_wait(_response: httpx.Response) -> None:
        return None

    monkeypatch.setattr(pub, "_wait_for_rate_limit", no_wait)
    monkeypatch.setattr(
        pub,
        "_get_client",
        lambda: _client(_RateError()),
    )
    with pytest.raises(GitHubPublishError, match="rate-limit retry failed"):
        await pub._request_response("get", "/x")

    class _WeirdError:
        status_code = 400
        headers: dict[str, str] = {}

        def raise_for_status(self) -> None:
            return None

    class _WeirdClient:
        async def get(self, url: str, **kwargs: object) -> _WeirdError:
            return _WeirdError()

    monkeypatch.setattr(pub, "_get_client", lambda: _client(_WeirdClient()))
    with pytest.raises(GitHubPublishError, match="HTTP 400"):
        await pub._request_response("get", "/x")

    async def commit_fallback(*args: object, **kwargs: object) -> _FakeResp:
        return _FakeResp(200, {"sha": "fallback"})

    monkeypatch.setattr(pub, "_request_response", commit_fallback)
    # The top-level commit "sha" is the commit object, not its tree: using it as
    # base_tree would build a tree on a non-tree object, so it must fail closed.
    with pytest.raises(GitHubPublishError, match="no tree SHA"):
        await pub._git_commit_tree("commit")

    async def commit_nested_tree(*args: object, **kwargs: object) -> _FakeResp:
        return _FakeResp(200, {"sha": "commit", "tree": {"sha": "nested"}})

    monkeypatch.setattr(pub, "_request_response", commit_nested_tree)
    assert await pub._git_commit_tree("commit") == "nested"

    async def commit_missing(*args: object, **kwargs: object) -> _FakeResp:
        return _FakeResp(200, {})

    monkeypatch.setattr(pub, "_request_response", commit_missing)
    with pytest.raises(GitHubPublishError, match="no tree SHA"):
        await pub._git_commit_tree("commit")

    async def tree_items(*args: object, **kwargs: object) -> _FakeResp:
        return _FakeResp(200, {"tree": [None, {}, {"path": "x", "sha": "s"}]})

    monkeypatch.setattr(pub, "_request_response", tree_items)
    assert await pub._git_tree_entries("tree") == {"x": "s"}

    class BadText(str):
        def encode(self, *args: object, **kwargs: object) -> bytes:
            raise UnicodeError("bad")

    assert (await pub.publish_files({"x": BadText("x")}, "msg")).failed is True

    async def no_op_ref() -> str:
        return "base"

    async def no_op_tree(_sha: str) -> str:
        return "tree"

    original_sha = (
        __import__("hashlib")
        .sha1(
            b"blob 1\x00x",
            usedforsecurity=False,
        )
        .hexdigest()
    )

    async def no_op_entries(_sha: str) -> dict[str, str]:
        return {"x": original_sha}

    monkeypatch.setattr(pub, "_git_ref_sha", no_op_ref)
    monkeypatch.setattr(pub, "_git_commit_tree", no_op_tree)
    monkeypatch.setattr(pub, "_git_tree_entries", no_op_entries)
    assert (await pub.publish_files({"x": "x"}, "msg")).unchanged == ["x"]

    async def alias_publish(
        files: object, message: str, **kwargs: object
    ) -> PublishOutcome:
        return PublishOutcome(requested=True, succeeded=True)

    monkeypatch.setattr(pub, "publish_files", alias_publish)
    assert (await pub.publish_batch({"x": "x"}, "msg")).succeeded is True

    class _PatchClient:
        async def patch(self, url: str, **kwargs: object) -> None:
            return None

    async def delegated(*args: object, **kwargs: object) -> PublishOutcome:
        return PublishOutcome(requested=True, succeeded=True, changed=["x"])

    monkeypatch.setattr(pub, "_get_client", lambda: _client(_PatchClient()))
    monkeypatch.setattr(pub, "publish_files", delegated)
    assert await pub.publish_file("x", "x", "msg") is True


async def test_publisher_legacy_conflict_and_retry_branches(monkeypatch) -> None:
    class _AuthClient:
        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            return _FakeResp(401)

    pub = _make_publisher(monkeypatch, _AuthClient())
    with pytest.raises(GitHubPublishError, match="auth failed"):
        await pub._get_file_sha("x")

    class _FiveClient:
        def __init__(self) -> None:
            self.put_calls = 0

        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            return _FakeResp(404)

        async def put(self, url: str, **kwargs: object) -> _FakeResp:
            self.put_calls += 1
            if self.put_calls == 1:
                return _FakeResp(500)
            raise httpx.RequestError(
                "retry",
                request=httpx.Request("PUT", "https://api.github.com"),
            )

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    pub = _make_publisher(monkeypatch, _FiveClient())
    assert await pub.publish_file("x", "x", "msg") is False

    class _ConflictClient:
        def __init__(self, error: Exception) -> None:
            self.error = error
            self.get_calls = 0

        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            self.get_calls += 1
            if self.get_calls == 1:
                return _FakeResp(404)
            raise self.error

        async def put(self, url: str, **kwargs: object) -> _FakeResp:
            return _FakeResp(409)

    for error in (GitHubPublishError("stop"), ValueError("bad")):
        pub = _make_publisher(monkeypatch, _ConflictClient(error))
        with pytest.raises(type(error)):
            await pub.publish_file("x", "x", "msg")

    class _RateRecoveryClient:
        def __init__(self) -> None:
            self.put_calls = 0

        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            return _FakeResp(404)

        async def put(self, url: str, **kwargs: object) -> _FakeResp:
            self.put_calls += 1
            if self.put_calls == 1:
                return _FakeResp(422)
            if self.put_calls == 2:
                return _FakeResp(429)
            raise httpx.RequestError(
                "rate",
                request=httpx.Request("PUT", "https://api.github.com"),
            )

    async def no_wait(_response: httpx.Response) -> None:
        return None

    pub = _make_publisher(monkeypatch, _RateRecoveryClient())
    monkeypatch.setattr(pub, "_wait_for_rate_limit", no_wait)
    assert await pub.publish_file("x", "x", "msg") is False

    class _CreateAfter422:
        def __init__(self) -> None:
            self.put_calls = 0

        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            return _FakeResp(404)

        async def put(self, url: str, **kwargs: object) -> _FakeResp:
            self.put_calls += 1
            return _FakeResp(201) if self.put_calls == 2 else _FakeResp(422)

    pub = _make_publisher(monkeypatch, _CreateAfter422())
    assert await pub.publish_file("x", "x", "msg") is True


async def test_conflict_retry_can_recreate_file_deleted_before_initial_put(
    monkeypatch,
) -> None:
    get_count = 0
    put_bodies: list[dict[str, object]] = []

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def get(self, _url: str, **_kwargs: object) -> _FakeResp:
            nonlocal get_count
            get_count += 1
            return _FakeResp(404)

        async def put(self, _url: str, **kwargs: object) -> _FakeResp:
            body = kwargs.get("json")
            assert isinstance(body, dict)
            put_bodies.append(body)
            if len(put_bodies) == 1:
                return _FakeResp(409)
            return _FakeResp(201)

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    result = await pub.publish_file("output/sub.txt", "data", "msg")

    assert result is True
    assert get_count == 2
    assert "sha" not in put_bodies[0]
    assert "sha" not in put_bodies[1]


@pytest.mark.parametrize(
    "error",
    [GitHubPublishError("rate limit exhausted"), ValueError("unsafe api base")],
)
async def test_422_recovery_propagates_deliberate_abort(
    monkeypatch,
    error: Exception,
) -> None:
    get_count = 0

    class _FakeClient:
        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def get(self, _url: str, **_kwargs: object) -> _FakeResp:
            nonlocal get_count
            get_count += 1
            if get_count == 1:
                return _FakeResp(404)
            raise error

        async def put(self, _url: str, **_kwargs: object) -> _FakeResp:
            return _FakeResp(422)

        async def aclose(self) -> None:
            return None

    pub = _make_publisher(monkeypatch, _FakeClient())
    with pytest.raises(type(error), match=str(error)):
        await pub.publish_file("output/sub.txt", "data", "msg")


async def test_metadata_only_batch_has_typed_atomic_outcome(monkeypatch) -> None:
    class _BatchClient:
        def __init__(self) -> None:
            self.refs_patched = False

        async def get(self, url: str, **_kwargs: object) -> _FakeResp:
            if "/ref/" in url:
                return _FakeResp(200, {"object": {"sha": "base"}})
            if "/commits/" in url:
                return _FakeResp(200, {"tree": {"sha": "tree"}})
            return _FakeResp(200, {"tree": []})

        async def post(self, url: str, **_kwargs: object) -> _FakeResp:
            if url.endswith("/blobs"):
                return _FakeResp(201, {"sha": "blob"})
            if url.endswith("/trees"):
                return _FakeResp(201, {"sha": "tree-new"})
            return _FakeResp(201, {"sha": "commit-new"})

        async def patch(self, url: str, **_kwargs: object) -> _FakeResp:
            assert "/git/refs/heads/main" in url
            self.refs_patched = True
            return _FakeResp(200, {})

        async def aclose(self) -> None:
            return None

    client = _BatchClient()
    pub = GitHubPublisher("token", "owner", "repo")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))
    outcome = await pub.publish_files(
        {"output/status.json": "new metadata"},
        "refresh metadata",
        metadata_paths={"output/status.json"},
        subscription_paths={"output/subscription.txt"},
    )

    assert outcome.succeeded is True
    assert outcome.state == "metadata_only"
    assert outcome.changed == ["output/status.json"]
    assert outcome.published == ["output/status.json"]
    assert outcome.metadata_only is True
    assert client.refs_patched is True


def test_publish_outcome_post_init_keeps_state_atomic() -> None:
    outcome = PublishOutcome(
        requested=True,
        succeeded=False,
        changed=["output/new.txt"],
        published=["output/new.txt"],
    )
    snapshot = outcome.as_dict()

    assert outcome.failed is True
    assert outcome.succeeded is False
    assert outcome.state == "failed"
    assert snapshot["failed"] is True
    assert snapshot["succeeded"] is False
    assert snapshot["state"] == "failed"

    outcome.changed.append("later")
    outcome.published.append("later")
    assert snapshot["changed"] == ["output/new.txt"]
    assert snapshot["published"] == ["output/new.txt"]

    failed_by_path = PublishOutcome(
        requested=True,
        succeeded=True,
        failed_paths=["output/bad.txt"],
    )
    assert failed_by_path.failed is True
    assert failed_by_path.succeeded is False
    assert failed_by_path.state == "failed"


# ---------------------------------------------------------------------------
# Final ref update: 422 conflict, bounded transient retry, applied-then-error
# ---------------------------------------------------------------------------


class _RefUpdateClient:
    """Batch client whose final ref PATCH follows a scripted script.

    Every other step of the Git Data API batch answers normally, so the
    assertions can look purely at what the ref update did.
    """

    def __init__(
        self,
        patch_results: list[_FakeResp],
        *,
        head_after: dict[str, str] | None = None,
        ref_reads: list[str] | None = None,
    ) -> None:
        self.patch_results = list(patch_results)
        self.patch_calls = 0
        self.patch_bodies: list[dict[str, object]] = []
        self.ref_reads = 0
        self.commit_parents: list[object] = []
        self.head_after = head_after or {}
        self.heads = list(ref_reads or [])

    async def get(self, url: str, **_kwargs: object) -> _FakeResp:
        if "/git/ref/heads/" in url:
            index = self.ref_reads
            self.ref_reads += 1
            if index < len(self.heads):
                return _FakeResp(200, {"object": {"sha": self.heads[index]}})
            head = self.heads[-1] if self.heads else "base"
            return _FakeResp(200, {"object": {"sha": self.head_after.get(head, head)}})
        if "/git/commits/" in url:
            return _FakeResp(200, {"tree": {"sha": "tree"}})
        return _FakeResp(200, {"tree": []})

    async def post(self, url: str, **kwargs: object) -> _FakeResp:
        if url.endswith("/blobs"):
            return _FakeResp(201, {"sha": "blob"})
        if url.endswith("/trees"):
            return _FakeResp(201, {"sha": "tree-new"})
        body = kwargs.get("json")
        if isinstance(body, dict):
            self.commit_parents.append(body.get("parents"))
        return _FakeResp(201, {"sha": f"commit-{self.patch_calls + 1}"})

    async def patch(self, url: str, **kwargs: object) -> _FakeResp:
        assert "/git/refs/heads/main" in url
        body = kwargs.get("json")
        assert isinstance(body, dict)
        assert body["force"] is False
        self.patch_bodies.append(dict(body))
        self.patch_calls += 1
        if self.patch_calls <= len(self.patch_results):
            return self.patch_results[self.patch_calls - 1]
        return _FakeResp(200, {})

    async def aclose(self) -> None:
        return None


async def test_final_ref_update_recomputes_after_422_non_fast_forward(
    monkeypatch,
) -> None:
    """A 422 on the ref PATCH is a head conflict, not a publish failure.

    GitHub answers a non-fast-forward Git Data API ref update with 422, so
    treating only 409 as a conflict threw away a fully uploaded batch instead
    of refreshing the head and recomputing against the commit the branch
    actually points at now.
    """
    client = _RefUpdateClient(
        [_FakeResp(422, text="Update is not a fast forward")],
        ref_reads=["base-1", "base-2"],
    )
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))

    outcome = await pub.publish_files({"output/subscription.txt": "new"}, "batch")

    assert outcome.succeeded is True
    assert outcome.changed == ["output/subscription.txt"]
    assert client.patch_calls == 2
    assert client.commit_parents == [["base-1"], ["base-2"]]
    # The stale sha was never re-sent blindly: the retry recomputed a fresh commit.
    assert client.patch_bodies[0]["sha"] == "commit-1"
    assert client.patch_bodies[1]["sha"] == "commit-2"


async def test_final_ref_update_gives_up_after_bounded_422_retries(monkeypatch) -> None:
    """422 conflicts are bounded by _CONFLICT_RETRIES, then fail truthfully."""
    from src.publisher.github import _CONFLICT_RETRIES

    client = _RefUpdateClient(
        [_FakeResp(422) for _ in range(_CONFLICT_RETRIES + 1)],
        ref_reads=[f"base-{index}" for index in range(_CONFLICT_RETRIES + 2)],
    )
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))

    outcome = await pub.publish_files({"output/subscription.txt": "new"}, "batch")

    assert outcome.succeeded is False
    assert outcome.state == "failed"
    assert client.patch_calls == _CONFLICT_RETRIES + 1


@pytest.mark.parametrize("status", [500, 502, 503, 504])
async def test_final_ref_update_retries_transient_5xx(monkeypatch, status: int) -> None:
    """A transient 5xx on the ref PATCH is retried before giving up.

    The update is an idempotent {sha, force: false} write, so retrying it is
    safe: the batch is only discarded when the retry also fails.
    """

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    client = _RefUpdateClient(
        [_FakeResp(status), _FakeResp(200, {})],
        ref_reads=["base"],
    )
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))

    outcome = await pub.publish_files({"output/subscription.txt": "new"}, "batch")

    assert outcome.succeeded is True
    assert client.patch_calls == 2
    assert client.patch_bodies[0] == client.patch_bodies[1]


async def test_final_ref_update_waits_out_429_rate_limit(monkeypatch) -> None:
    """A rate-limited ref PATCH sleeps and retries instead of failing the run."""
    waits: list[httpx.Response] = []

    async def fake_wait(response: httpx.Response) -> None:
        waits.append(response)

    client = _RefUpdateClient(
        [
            _FakeResp(429, headers={"Retry-After": "1"}),
            _FakeResp(200, {}),
        ],
        ref_reads=["base"],
    )
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))
    monkeypatch.setattr(pub, "_wait_for_rate_limit", fake_wait)

    outcome = await pub.publish_files({"output/subscription.txt": "new"}, "batch")

    assert outcome.succeeded is True
    assert client.patch_calls == 2
    assert len(waits) == 1


async def test_final_ref_update_verifies_applied_update_after_error(
    monkeypatch,
) -> None:
    """An errored PATCH whose update did land is a success, verified by GET.

    GitHub can apply the ref update and still answer with a 5xx. The batch
    blobs are already uploaded, so the only honest check is the branch head.
    """

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    client = _RefUpdateClient(
        [_FakeResp(502), _FakeResp(502)],
        ref_reads=["base"],
        head_after={"base": "commit-1"},
    )
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))

    outcome = await pub.publish_files({"output/subscription.txt": "new"}, "batch")

    assert outcome.succeeded is True
    assert outcome.published == ["output/subscription.txt"]
    assert client.patch_calls == 2
    # The verification read the ref a second time (once per PATCH attempt).
    assert client.ref_reads == 2


async def test_final_ref_update_fails_when_head_differs_after_error(
    monkeypatch,
) -> None:
    """A persistently failed PATCH is never reported as published."""

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    client = _RefUpdateClient(
        [_FakeResp(500), _FakeResp(500)],
        ref_reads=["base"],
        head_after={"base": "some-other-commit"},
    )
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))

    outcome = await pub.publish_files({"output/subscription.txt": "new"}, "batch")

    assert outcome.succeeded is False
    assert outcome.state == "failed"
    assert outcome.published == []
    assert client.ref_reads == 2


async def test_final_ref_update_fails_when_head_cannot_be_verified(
    monkeypatch,
) -> None:
    """A failed verification lookup must not be read as a published branch."""

    class _UnverifiableClient(_RefUpdateClient):
        def __init__(self) -> None:
            super().__init__([_FakeResp(500), _FakeResp(500)], ref_reads=["base"])

        async def get(self, url: str, **kwargs: object) -> _FakeResp:
            response = await super().get(url, **kwargs)
            # The head reads fine while the batch is built, then GitHub answers
            # the verification read with a body that carries no commit SHA.
            if "/git/ref/heads/" in url and self.ref_reads > 1:
                return _FakeResp(200, {})
            return response

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    client = _UnverifiableClient()
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))

    outcome = await pub.publish_files({"output/subscription.txt": "new"}, "batch")

    assert outcome.succeeded is False
    assert outcome.published == []
    assert client.ref_reads == 2


async def test_ref_update_failure_message_names_status_and_retries() -> None:
    """The operator-facing conflict error names the status and the bound."""
    from src.publisher.github import GitHubPublisher as _GitHubPublisher

    with pytest.raises(GitHubPublishError) as excinfo:
        _GitHubPublisher._raise_batch_conflict(422, 2)
    assert "422" in str(excinfo.value)
    assert "2 retries" in str(excinfo.value)


# ---------------------------------------------------------------------------
# Commit/tree reads: nested tree SHA required, truncated trees rejected
# ---------------------------------------------------------------------------


async def test_git_commit_tree_requires_nested_tree_sha(monkeypatch) -> None:
    """A commit body without a nested tree SHA fails closed.

    The commit's own top-level "sha" is the commit object, so accepting it
    would send a non-tree object as base_tree and silently build the new tree
    on the wrong root.
    """
    pub = GitHubPublisher("t", "o", "r")

    async def top_level_only(*_args: object, **_kwargs: object) -> _FakeResp:
        return _FakeResp(200, {"sha": "commit-object-sha"})

    monkeypatch.setattr(pub, "_request_response", top_level_only)
    with pytest.raises(GitHubPublishError, match="no tree SHA"):
        await pub._git_commit_tree("commit")

    async def wrong_type(*_args: object, **_kwargs: object) -> _FakeResp:
        return _FakeResp(200, {"sha": "commit", "tree": "tree-object-sha"})

    monkeypatch.setattr(pub, "_request_response", wrong_type)
    with pytest.raises(GitHubPublishError, match="no tree SHA"):
        await pub._git_commit_tree("commit")

    async def empty_nested(*_args: object, **_kwargs: object) -> _FakeResp:
        return _FakeResp(200, {"sha": "commit", "tree": {"sha": ""}})

    monkeypatch.setattr(pub, "_request_response", empty_nested)
    with pytest.raises(GitHubPublishError, match="no tree SHA"):
        await pub._git_commit_tree("commit")


async def test_git_tree_entries_rejects_truncated_listing(monkeypatch) -> None:
    """A truncated tree is a partial listing and must abort the publish.

    Paths missing from a truncated tree look changed, so the publisher would
    re-upload blobs that are already there and could replace a live file.
    """
    pub = GitHubPublisher("t", "o", "r")

    async def truncated(*_args: object, **_kwargs: object) -> _FakeResp:
        return _FakeResp(
            200,
            {"truncated": True, "tree": [{"path": "kept.txt", "sha": "sha"}]},
        )

    monkeypatch.setattr(pub, "_request_response", truncated)
    with pytest.raises(GitHubPublishError, match="truncated"):
        await pub._git_tree_entries("tree")


async def test_publish_files_fails_closed_on_truncated_tree(monkeypatch) -> None:
    """A truncated branch listing aborts the batch before any blob is written."""
    posted: list[str] = []
    patched: list[str] = []

    class _TruncatedClient:
        async def get(self, url: str, **_kwargs: object) -> _FakeResp:
            if "/git/ref/heads/" in url:
                return _FakeResp(200, {"object": {"sha": "base"}})
            if "/git/commits/" in url:
                return _FakeResp(200, {"tree": {"sha": "tree"}})
            return _FakeResp(
                200,
                {"truncated": True, "tree": [{"path": "other.txt", "sha": "s"}]},
            )

        async def post(self, url: str, **_kwargs: object) -> _FakeResp:
            posted.append(url)
            return _FakeResp(201, {"sha": "created"})

        async def patch(self, url: str, **_kwargs: object) -> _FakeResp:
            patched.append(url)
            return _FakeResp(200, {})

        async def aclose(self) -> None:
            return None

    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(_TruncatedClient()))

    outcome = await pub.publish_files({"output/subscription.txt": "new"}, "batch")

    assert outcome.succeeded is False
    assert outcome.state == "failed"
    assert posted == []
    assert patched == []


# ---------------------------------------------------------------------------
# _get_client: the SSRF preflight is cached for the client lifetime
# ---------------------------------------------------------------------------


async def test_warm_client_skips_repeated_preflight_dns(monkeypatch) -> None:
    """The DNS-backed preflight runs once per client, not once per API call.

    Re-resolving api.github.com before every call duplicated the pinned
    transport's per-request resolution and let one transient resolver failure
    fail a whole batch against an already-verified client.
    """
    checks: list[str] = []

    async def counted(_url: str, *, timeout: float = 5.0) -> bool:
        checks.append(_url)
        return True

    monkeypatch.setattr("src.publisher.github.is_safe_public_url", counted)
    pub = GitHubPublisher("t", "o", "r", api_base="https://api.github.com")

    client = await pub._get_client()
    for _ in range(4):
        assert await pub._get_client() is client

    assert checks == ["https://api.github.com"]
    await pub.aclose()


async def test_warm_client_preflight_cache_resets_on_reuse(monkeypatch) -> None:
    """A closed client re-runs the preflight: the verdict is per client."""
    checks: list[str] = []

    async def counted(_url: str, *, timeout: float = 5.0) -> bool:
        checks.append(_url)
        return True

    monkeypatch.setattr("src.publisher.github.is_safe_public_url", counted)
    pub = GitHubPublisher("t", "o", "r", api_base="https://api.github.com")

    await pub._get_client()
    await pub.aclose()
    assert pub._client is None
    await pub._get_client()

    assert checks == ["https://api.github.com", "https://api.github.com"]
    await pub.aclose()


async def test_warm_client_preflight_cache_rechecks_new_api_base(
    monkeypatch,
) -> None:
    """A changed api_base is re-validated instead of trusting the cache."""
    checks: list[str] = []

    async def counted(url: str, *, timeout: float = 5.0) -> bool:
        checks.append(url)
        return url == "https://api.github.com"

    monkeypatch.setattr("src.publisher.github.is_safe_public_url", counted)
    pub = GitHubPublisher("t", "o", "r", api_base="https://api.github.com")
    await pub._get_client()

    # A lookalike host is rejected by the official-origin check itself, and a
    # warm client must not keep serving the previous verdict.
    pub.api_base = "https://api.github.com.evil.example"
    with pytest.raises(ValueError, match="exactly|lookalike"):
        await pub._get_client()
    await pub.aclose()

    assert checks == ["https://api.github.com"]


async def test_warm_client_dns_failure_after_verified_preflight(
    monkeypatch,
) -> None:
    """A resolver hiccup cannot fail a batch against a warm client."""
    verdicts = [True]

    async def flaky(_url: str, *, timeout: float = 5.0) -> bool:
        verdict = verdicts[0]
        verdicts[0] = False
        return verdict

    monkeypatch.setattr("src.publisher.github.is_safe_public_url", flaky)
    pub = GitHubPublisher("t", "o", "r", api_base="https://api.github.com")
    client = await pub._get_client()

    assert await pub._get_client() is client
    await pub.aclose()


async def test_preflight_refusal_never_reaches_the_transport(
    monkeypatch,
    caplog,
) -> None:
    """A non-public answer for the official host blocks the credentials.

    api.github.com is pinned to the official origin by the api_base check, so
    this is the only shape the preflight refusal can still take: the hostname
    resolves into a non-public range. No client is built, so the bearer token
    never leaves the process.
    """

    async def hijacked(_url: str, *, timeout: float = 5.0) -> bool:
        return False

    monkeypatch.setattr("src.publisher.github.is_safe_public_url", hijacked)
    pub = GitHubPublisher("t", "secret", "o", "r", api_base="https://api.github.com")

    with pytest.raises(ValueError, match="non-public"):
        await pub._get_client()
    assert pub._client is None
    assert pub._preflight_api_base is None
    assert "secret" not in caplog.text


async def test_rejected_preflight_verdict_is_not_cached(monkeypatch) -> None:
    """Only an affirmative verdict is remembered, so a retry can succeed."""
    verdicts = [False, True]

    async def recovering(_url: str, *, timeout: float = 5.0) -> bool:
        verdict = verdicts[0]
        verdicts[0] = True
        return verdict

    monkeypatch.setattr("src.publisher.github.is_safe_public_url", recovering)
    pub = GitHubPublisher("t", "o", "r", api_base="https://api.github.com")

    with pytest.raises(ValueError, match="non-public"):
        await pub._get_client()

    client = await pub._get_client()
    assert client is not None
    await pub.aclose()


# ---------------------------------------------------------------------------
# 3xx: never read a redirect target as metadata
# ---------------------------------------------------------------------------


class _RedirectBatchClient:
    """A batch client whose every GET answers with a redirect + GitHub-shaped body.

    The body carries exactly the fields the batch reads (``object.sha`` for the
    ref, ``tree.sha`` for the commit, ``sha`` for a blob), because a 3xx is
    handed back as a normal successful response and there is nothing
    distinguishing its body from a real answer except the status.
    """

    def __init__(self, status: int) -> None:
        self.status = status
        self.calls: list[str] = []

    async def get(self, url: str, **_kwargs: object) -> _FakeResp:
        self.calls.append(f"get {url}")
        if "/ref/" in url:
            return _FakeResp(self.status, {"object": {"sha": "from-a-redirect"}})
        if "/commits/" in url:
            return _FakeResp(self.status, {"tree": {"sha": "from-a-redirect"}})
        return _FakeResp(self.status, {"tree": [], "sha": "from-a-redirect"})

    async def post(self, url: str, **_kwargs: object) -> _FakeResp:
        self.calls.append(f"post {url}")
        return _FakeResp(self.status, {"sha": "from-a-redirect"})

    async def patch(self, url: str, **_kwargs: object) -> _FakeResp:
        self.calls.append(f"patch {url}")
        return _FakeResp(self.status, {"sha": "from-a-redirect"})

    async def aclose(self) -> None:
        return None


@pytest.mark.parametrize("status", [301, 302, 307, 308])
async def test_batch_never_publishes_from_a_redirect_body(
    monkeypatch,
    status: int,
) -> None:
    """A 3xx is refused before any metadata is read off the body.

    The refusal used to sit inside the ``status >= 400`` block, so it never ran:
    the batch parsed the redirect's JSON, found the ``sha`` fields it was
    looking for, and reported a complete commit that GitHub had never made.
    """
    client = _RedirectBatchClient(status)
    pub = GitHubPublisher("t", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))

    outcome = await pub.publish_files({"output/subscription.txt": "data"}, "batch")

    assert outcome.succeeded is False
    assert outcome.failed is True
    assert outcome.state == "failed"
    # The whole batch is reported as failed, and the branch ref is never touched.
    assert outcome.failed_paths == ["output/subscription.txt"]
    assert outcome.published == []
    assert [call for call in client.calls if call.startswith("patch")] == []
    assert [call for call in client.calls if call.startswith("post")] == []


@pytest.mark.parametrize("status", [301, 302, 307, 308])
async def test_batch_redirect_names_the_status_and_stays_quiet_about_the_target(
    monkeypatch,
    status: int,
    caplog,
) -> None:
    """The error says what happened, and never echoes the redirect target.

    The ``Location`` is a URL from an untrusted response and this string lands in
    ``run-summary.json``, so the message carries the status and nothing else.
    """
    client = _RedirectBatchClient(status)
    pub = GitHubPublisher("t", "secret", "o", "r")
    monkeypatch.setattr(pub, "_get_client", lambda: _client(client))

    with pytest.raises(GitHubPublishError, match=f"HTTP {status}"):
        await pub._request_response("get", "/repos/o/r/git/ref/heads/main")

    assert "secret" not in caplog.text


@pytest.mark.parametrize("status", [301, 302, 307, 308])
async def test_legacy_sha_lookup_refuses_a_redirect_body(
    monkeypatch,
    status: int,
) -> None:
    """The legacy path must not adopt a redirect's ``sha`` as the file's.

    That ``sha`` is the optimistic-lock token every later PUT carries, so
    accepting one means the whole publish is built on a body GitHub never meant
    us to read. It fails closed instead: no sha, no PUT, and the caller hears
    about it.
    """

    class _RedirectGetClient:
        def __init__(self) -> None:
            self.put_calls = 0

        async def get(self, _url: str, **_kwargs: object) -> _FakeResp:
            return _FakeResp(status, {"sha": "from-a-redirect"})

        async def put(self, _url: str, **_kwargs: object) -> _FakeResp:
            self.put_calls += 1
            return _FakeResp(201, {})

        async def aclose(self) -> None:
            return None

    client = _RedirectGetClient()
    pub = _make_publisher(monkeypatch, client)

    with pytest.raises(GitHubPublishError, match="unexpected redirect"):
        await pub._get_file_sha("output/subscription.txt")
    assert client.put_calls == 0


@pytest.mark.parametrize("status", [301, 302, 307, 308])
async def test_legacy_put_refuses_to_report_a_redirect_as_published(
    monkeypatch,
    status: int,
    caplog,
) -> None:
    """A 3xx PUT is a failed publish, in the primary and in both retry paths.

    The verdict alone is not the point — a 3xx falls through to ``False`` either
    way. The refusal is: each of the three places a PUT answer is read reports
    the redirect as a redirect instead of letting it fall through to the 422
    recovery or the generic ``raise_for_status`` tail, so a mislabelled error
    cannot send an operator chasing a conflict that never happened.
    """

    class _RedirectPutClient:
        def __init__(self, statuses: list[int]) -> None:
            self.statuses = list(statuses)
            self.put_bodies: list[dict[str, Any]] = []

        async def get(self, _url: str, **_kwargs: object) -> _FakeResp:
            return _FakeResp(404)

        async def put(self, _url: str, **kwargs: object) -> _FakeResp:
            body = kwargs.get("json")
            assert isinstance(body, dict)
            self.put_bodies.append(body)
            return _FakeResp(self.statuses.pop(0) if self.statuses else status)

        async def aclose(self) -> None:
            return None

    # Primary PUT, the 409-conflict retry and the 422 retry all land on the
    # refusal: a redirect body must never be read as a publish.
    for statuses in ([status], [409, status], [422, status]):
        caplog.clear()
        client = _RedirectPutClient(statuses)
        pub = _make_publisher(monkeypatch, client)
        assert await pub.publish_file("output/subscription.txt", "d", "m") is False
        assert len(client.put_bodies) == len(statuses)
        assert f"unexpected redirect (HTTP {status})" in caplog.text
        assert "GitHub 422 publishing" not in caplog.text
