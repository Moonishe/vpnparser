"""Tests for src.sources.github — 100% coverage target."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import math
import time
from email.utils import formatdate
from unittest import mock

import httpx
import pytest

from src.sources.github import (
    _SERVER_ERROR_RETRY_DELAY,
    MAX_API_RESPONSE_BYTES,
    GitHubClient,
    GitHubRateLimitError,
    SourceBudget,
    _APIResult,
    _base64_decoded_size_bound,
    _clean_repo_path,
    _contents_url,
    _quote_path,
    _raw_url,
    _retry_after_delay,
    charge_source_content,
    count_source_links,
    limit_source_links,
)
from src.utils.net import PinnedAsyncTransport

# ---------------------------------------------------------------------------
# Helper: a reusable FakeResponse / FakeClient pair
# ---------------------------------------------------------------------------


class _FakeResponse:
    """Simulates an httpx.Response."""

    def __init__(
        self,
        status_code: int = 200,
        *,
        json_data: object = None,
        text_data: str = "",
        headers: dict[str, str] | None = None,
        encoding: str = "utf-8",
    ):
        self.status_code = status_code
        self._json_data = json_data
        self.text = text_data or (
            json.dumps(json_data) if json_data is not None else ""
        )
        self.headers = headers or {}
        self.encoding = encoding

    async def aiter_bytes(self, chunk_size: int = 4):
        """Yield the body in small chunks, as a streamed response would.

        Chunking matters: the reader enforces its byte budget per chunk, so a
        single-chunk fake would not exercise the early bail-out.
        """
        payload = self.text.encode(self.encoding or "utf-8")
        for start in range(0, len(payload), chunk_size):
            yield payload[start : start + chunk_size]

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"{self.status_code} error",
                request=mock.MagicMock(),
                response=self,
            )

    def json(self) -> object:
        return self._json_data


class _FakeClient:
    """Mimics httpx.AsyncClient for use as _get_client() return value."""

    def __init__(self, responses: list[_FakeResponse] | None = None):
        self._responses = iter(responses or [_FakeResponse(json_data={})])
        self._call_count = 0
        self._last_url = None
        self._last_params = None

    def _next(self, method: str, url: str, kwargs: dict[str, object]) -> _FakeResponse:
        self._call_count += 1
        self._last_url = url
        self._last_params = kwargs.get("params")
        return next(self._responses)

    async def request(self, method: str, url: str, **kwargs) -> _FakeResponse:
        return self._next(method, url, kwargs)

    def stream(self, method: str, url: str, **kwargs) -> _StreamContext:
        response = self._next(method, url, kwargs)
        return _StreamContext(response)


class _StreamContext:
    def __init__(self, response: _FakeResponse) -> None:
        self.response = response

    async def __aenter__(self) -> _FakeResponse:
        return self.response

    async def __aexit__(self, *_args: object) -> None:
        return None


def _raw_client(handler, requested: list[str] | None = None):
    """Build an httpx.AsyncClient stand-in whose get()/stream() call *handler*.

    ``handler(url)`` returns the :class:`_FakeResponse` to serve, or raises to
    simulate a transport error. Raw downloads use ``stream()`` so the body is
    never buffered whole; ``get()`` stays for the JSON API paths.
    """

    class _StreamContext:
        def __init__(self, url):
            self._url = url

        async def __aenter__(self):
            return handler(self._url)

        async def __aexit__(self, *args):
            return None

    class _Client:
        def __init__(self, *args, **kwargs):
            self.kwargs = kwargs

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url, **kwargs):
            if requested is not None:
                requested.append(url)
            return handler(url)

        def stream(self, method, url, **kwargs):
            if requested is not None:
                requested.append(url)
            return _StreamContext(url)

    return _Client


# ===================================================================
# _clean_repo_path / _quote_path / _contents_url / _raw_url
# ===================================================================


class TestPathHelpers:
    def test_clean_repo_path_normalizes(self) -> None:
        assert _clean_repo_path("  dir/subdir  ") == "dir/subdir"
        assert _clean_repo_path("") == ""
        assert _clean_repo_path(None) == ""
        assert _clean_repo_path("  ") == ""
        assert _clean_repo_path("a/b/c") == "a/b/c"
        assert _clean_repo_path("a\\b") == "a/b"

    def test_clean_repo_path_rejects_dotdots(self) -> None:
        with pytest.raises(ValueError, match="unsafe repository path"):
            _clean_repo_path("../secret")
        with pytest.raises(ValueError, match="unsafe repository path"):
            _clean_repo_path("a/../b")
        with pytest.raises(ValueError, match="unsafe repository path"):
            _clean_repo_path(".")

    def test_quote_path_encodes_special_chars(self) -> None:
        assert _quote_path("dir/file+name.txt") == "dir/file%2Bname.txt"
        assert _quote_path("") == ""
        assert _quote_path("simple.txt") == "simple.txt"
        assert _quote_path("a b/c d") == "a%20b/c%20d"

    def test_quote_path_rejects_unsafe(self) -> None:
        with pytest.raises(ValueError):
            _quote_path("../secret")

    def test_contents_url_basic(self) -> None:
        assert _contents_url("owner", "repo", "") == "/repos/owner/repo/contents"
        assert _contents_url("owner", "repo", "file.txt") == (
            "/repos/owner/repo/contents/file.txt"
        )

    def test_contents_url_special_chars(self) -> None:
        url = _contents_url("owner", "repo", "dir/file+name.txt")
        assert url == "/repos/owner/repo/contents/dir/file%2Bname.txt"
        assert "+" not in url  # must be encoded

    def test_contents_url_strips_whitespace(self) -> None:
        url = _contents_url("  owner ", " repo ", "  path ")
        assert url == "/repos/owner/repo/contents/path"

    def test_contents_url_rejects_unsafe_path(self) -> None:
        with pytest.raises(ValueError):
            _contents_url("owner", "repo", "../secret")

    def test_raw_url_basic(self) -> None:
        url = _raw_url("owner", "repo", "main", "file.txt")
        assert url == "https://raw.githubusercontent.com/owner/repo/main/file.txt"

    def test_raw_url_special_chars(self) -> None:
        url = _raw_url("owner", "repo", "main", "dir/f+name.txt")
        assert url == (
            "https://raw.githubusercontent.com/owner/repo/main/dir/f%2Bname.txt"
        )
        assert "+" not in url

    def test_raw_url_strips_whitespace(self) -> None:
        url = _raw_url("  Owner ", " Repo ", " Feat ", " sub/file.txt ")
        assert url.startswith("https://raw.githubusercontent.com/")

    def test_raw_url_keeps_branch_slash(self) -> None:
        """A branch named ``feature/test`` keeps its slash in the raw URL.

        The raw host does not decode %2F in the ref position, so a
        percent-encoded slash made every file of such a branch 404.
        """
        url = _raw_url("owner", "repo", "feature/test", "dir/file.txt")
        assert "/owner/repo/feature/test/dir/file.txt" in url
        assert "%2F" not in url


class TestSourceBudget:
    def test_charge_is_atomic_and_reports_remaining(self) -> None:
        budget = SourceBudget(max_bytes=5, max_links=1)
        assert budget.charge(byte_count=6, link_count=1) is False
        assert budget.charge(byte_count=5, link_count=1) is True
        assert budget.remaining_bytes == 0
        assert budget.remaining_links == 0
        assert budget.exhausted is True

    def test_source_content_charges_bytes_and_links(self) -> None:
        budget = SourceBudget(max_bytes=100, max_links=1)
        assert charge_source_content(budget, "vless://one\nvless://two") is False
        assert budget.bytes_used == 0
        assert budget.links_used == 0
        assert count_source_links("vless://one\nss://two") == 2

    def test_byte_ceiling_is_decided_before_the_link_scan(self, monkeypatch) -> None:
        """An oversized body must not be base64-decoded to count its links.

        The subscription decoder is a base64/zlib decode plus a parse of every
        link in the result. Running it before the byte ceiling could say no meant
        a directory of oversized files paid the decode for every file and was
        then refused anyway, so the work bought nothing but the CPU.
        """
        import src.parsers.subscription as subscription_module

        scanned: list[str] = []

        def record(self, text: str):
            scanned.append(text)
            return ["vless://one", "trojan://two"]

        monkeypatch.setattr(
            subscription_module.SubscriptionParser,
            "parse_subscription",
            record,
        )
        body = base64.b64encode(b"vless://one\ntrojan://two").decode("ascii")
        # A small body cap: the byte charge is refused before any link counting.
        budget = SourceBudget(max_bytes=8, max_links=100, max_files=10)
        assert (
            charge_source_content(budget, body, count_subscription_links=True) is False
        )
        assert scanned == []
        assert budget.bytes_used == 0
        assert budget.links_used == 0
        # The same body with room to spare IS scanned, and the link ceiling is
        # what refuses it: the ordering is a shortcut, not a ceiling that
        # stopped existing.
        roomy = SourceBudget(max_bytes=10_000, max_links=1, max_files=10)
        assert (
            charge_source_content(roomy, body, count_subscription_links=True) is False
        )
        assert len(scanned) == 1
        assert roomy.links_used == 0

    def test_subscription_budget_counts_decoded_links_atomically(self) -> None:
        payload = base64.b64encode(
            b"vless://one@example.com:443\ntrojan://two@example.com:443"
        ).decode("ascii")
        budget = SourceBudget(max_bytes=1000, max_links=1, max_files=1)

        assert not charge_source_content(
            budget,
            payload,
            count_subscription_links=True,
        )
        # All-or-nothing: a refusal moves no counter at all, which is what makes
        # SourceBudget.exhaust the only way a caller records that this source is
        # finished.
        assert budget.bytes_used == 0
        assert budget.files_used == 0
        assert budget.links_used == 0

    def test_exhaust_spends_only_the_source_budget(self) -> None:
        """A refused charge is recorded with ``exhaust``, for THIS source.

        The run budget is left alone: one source hitting its ceiling must not end
        the run for the sources fetched after it.
        """
        run_budget = SourceBudget(max_bytes=10_000, max_links=100, max_files=100)
        budget = SourceBudget(
            max_bytes=1,
            max_links=100,
            max_files=100,
            global_budget=run_budget,
        )
        assert charge_source_content(budget, "a body that does not fit") is False
        assert budget.exhausted is False, "a refused charge moves no counter"

        budget.exhaust()
        assert budget.exhausted is True
        assert run_budget.exhausted is False

    def test_shared_budget_charges_source_and_run_atomically(self) -> None:
        run_budget = SourceBudget(max_bytes=5, max_links=1, max_files=1)
        source_budget = SourceBudget(
            max_bytes=4,
            max_links=2,
            max_files=2,
            global_budget=run_budget,
        )

        assert source_budget.charge(byte_count=3, link_count=1, file_count=1)
        assert not source_budget.charge(byte_count=3, link_count=1, file_count=1)
        assert source_budget.bytes_used == 3
        assert source_budget.links_used == 1
        assert source_budget.files_used == 1
        assert run_budget.bytes_used == 3
        assert run_budget.links_used == 1
        assert run_budget.files_used == 1
        assert run_budget.exhausted is True

    def test_file_budget_validation(self) -> None:
        with pytest.raises(ValueError, match="max_files"):
            SourceBudget(max_files=-1)
        budget = SourceBudget(max_files=1)
        assert budget.charge_files(1) is True
        assert budget.charge_files(1) is False

    def test_limit_source_links(self) -> None:
        links = ["one", "two", "three"]
        assert limit_source_links(links, None) == links
        assert limit_source_links(links, 2) == ["one", "two"]
        assert limit_source_links(links, 0) == []
        with pytest.raises(ValueError):
            limit_source_links(links, -1)

    def test_raw_fetch_applies_source_budget(self, monkeypatch) -> None:
        """A refused raw charge leaves "" AND spends the source's budget.

        Returning "" alone is invisible to a directory crawl: nothing is
        charged, so the next file's 12 MiB body is downloaded and thrown away
        too, and the crawl never learns that this source is finished.
        """
        client = GitHubClient()
        budget = SourceBudget(max_bytes=4, max_links=10)
        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(lambda url: _FakeResponse(text_data="12345")),
        )
        result = asyncio.run(
            client.fetch_raw_file(
                "https://raw.githubusercontent.com/o/r/main/f.txt",
                budget=budget,
            )
        )
        assert result == ""
        assert budget.exhausted is True
        # exhaust() spends the source's own limits, so the numbers are the
        # ceilings — the point is that they are spent rather than untouched.
        assert budget.bytes_used == budget.max_bytes
        assert budget.links_used == budget.max_links


# ===================================================================
# GitHubClient — __init__ / _headers / lifecycle
# ===================================================================


class TestInitAndHeaders:
    def test_init_without_token(self) -> None:
        client = GitHubClient()
        assert client.token is None
        assert client.api_base == "https://api.github.com"
        assert client._client is None

    def test_init_with_token(self) -> None:
        client = GitHubClient(token="ghp_secret")
        assert client.token == "ghp_secret"

    def test_init_normalizes_official_api_base(self) -> None:
        client = GitHubClient(api_base="https://api.github.com/")
        assert client.api_base == "https://api.github.com"

    def test_init_timeout_and_concurrency(self) -> None:
        client = GitHubClient(timeout=15.0, max_concurrent_api=5)
        assert client._timeout == 15.0
        assert client._api_semaphore._value == 5

    def test_headers_without_token(self) -> None:
        client = GitHubClient()
        headers = client._headers()
        assert headers["User-Agent"] == "vpn-config-parser/1.0"
        assert "Authorization" not in headers

    def test_headers_with_token(self) -> None:
        client = GitHubClient(token="ghp_secret")
        headers = client._headers()
        assert headers["Authorization"] == "Bearer ghp_secret"

    def test_raw_headers_never_authorization(self) -> None:
        client = GitHubClient(token="ghp_secret")
        headers = client._raw_headers()
        assert "Authorization" not in headers
        assert headers["Accept"] == "text/plain,*/*"

    def test_get_client_lazy_creation(self, monkeypatch) -> None:
        async def _public(_url: str, *, timeout: float = 5.0) -> bool:
            return True

        monkeypatch.setattr("src.sources.github.is_safe_public_url", _public)
        client = GitHubClient()
        assert client._client is None

        c = asyncio.run(client._get_client())
        assert c is not None
        assert client._client is c
        # second call returns same instance
        assert asyncio.run(client._get_client()) is c

    def test_get_client_concurrent_safety(self, monkeypatch) -> None:
        async def _public(_url: str, *, timeout: float = 5.0) -> bool:
            return True

        monkeypatch.setattr("src.sources.github.is_safe_public_url", _public)
        client = GitHubClient()
        results = []

        async def get():
            c = await client._get_client()
            results.append(c)

        async def run():
            await asyncio.gather(get(), get(), get())

        asyncio.run(run())
        # All coros got the same client instance
        assert len(set(id(r) for r in results)) == 1

    def test_aclose(self, monkeypatch) -> None:
        async def _public(_url: str, *, timeout: float = 5.0) -> bool:
            return True

        monkeypatch.setattr("src.sources.github.is_safe_public_url", _public)
        client = GitHubClient()
        c = asyncio.run(client._get_client())
        assert client._client is c

        asyncio.run(client.aclose())
        assert client._client is None

    def test_aclose_idempotent(self) -> None:
        client = GitHubClient()
        # no client yet, must not crash
        asyncio.run(client.aclose())

    def test_async_context_manager(self, monkeypatch) -> None:
        async def _public(_url: str, *, timeout: float = 5.0) -> bool:
            return True

        monkeypatch.setattr("src.sources.github.is_safe_public_url", _public)

        # Named `_body`, not `test`: pytest never collects a nested function,
        # so a helper called `test` here reads like a test that is silently not
        # running.
        async def _body() -> None:
            async with GitHubClient() as client:
                assert client._client is not None
            # After exit, client is closed
            assert client._client is None

        asyncio.run(_body())

    def test_request_calls_get_client(self, monkeypatch) -> None:
        client = GitHubClient()
        fake_resp = _FakeResponse(json_data={"name": "test"})
        fake_client = _FakeClient([fake_resp])

        async def fake_get_client():
            return fake_client

        monkeypatch.setattr(client, "_get_client", fake_get_client)

        result = asyncio.run(client._request("GET", "/repos/o/r/contents/f"))
        assert result == {"name": "test"}

    def test_get_client_rejects_non_https_api_base(self, monkeypatch) -> None:
        """http api_base must be rejected before any request is issued."""

        async def _public(_url: str, *, timeout: float = 5.0) -> bool:
            return True

        monkeypatch.setattr("src.sources.github.is_safe_public_url", _public)
        with pytest.raises(ValueError, match="must use https"):
            GitHubClient(api_base="http://example.com")

    def test_get_client_rejects_non_public_api_base(self, monkeypatch) -> None:
        """An internal/loopback api_base must never receive the bearer token."""

        async def _unsafe(_url: str, *, timeout: float = 5.0) -> bool:
            return False

        monkeypatch.setattr("src.sources.github.is_safe_public_url", _unsafe)
        with pytest.raises(ValueError, match="non-public"):
            GitHubClient(api_base="https://127.0.0.1:8080")

    def test_get_client_accepts_public_https_api_base(self, monkeypatch) -> None:
        """A verified public https api_base builds the client normally."""

        async def _public(_url: str, *, timeout: float = 5.0) -> bool:
            return True

        monkeypatch.setattr("src.sources.github.is_safe_public_url", _public)
        client = GitHubClient(api_base="https://api.github.com")
        c = asyncio.run(client._get_client())
        assert c is not None
        assert client._api_base_checked is True

    def test_api_base_preflight_runs_once_per_client(self, monkeypatch) -> None:
        """The origin check must not repeat for every request.

        ``api_base`` is pinned to a literal (``_normalize_github_api_base``
        returns a constant, so it cannot change under the client) and every
        request is re-resolved by ``PinnedAsyncTransport`` anyway.  Running
        the public-DNS preflight again on each call put a fresh
        ``getaddrinfo`` — up to two attempts — in front of every single API
        call, on the hottest path of the fetch stage.
        """
        calls: list[str] = []

        async def _public(url: str, *, timeout: float = 5.0) -> bool:
            calls.append(url)
            return True

        monkeypatch.setattr("src.sources.github.is_safe_public_url", _public)
        client = GitHubClient()

        first = asyncio.run(client._get_client())
        assert calls == ["https://api.github.com"]
        for _ in range(5):
            assert asyncio.run(client._get_client()) is first
        assert calls == ["https://api.github.com"]

        # Per-request pinning is untouched: the client still carries the
        # transport that re-validates every request's host.
        assert isinstance(first._transport, PinnedAsyncTransport)

        # A closed client starts a new lifetime, so the verdict is re-earned
        # rather than inherited across a new transport.
        asyncio.run(client.aclose())
        assert client._api_base_checked is False
        second = asyncio.run(client._get_client())
        assert second is not first
        assert calls == ["https://api.github.com", "https://api.github.com"]

    def test_api_base_refusal_is_never_cached(self, monkeypatch) -> None:
        """Only an affirmative verdict is remembered; a refusal is re-checked.

        Caching the negative too would let a single DNS hiccup (``None`` from
        the resolver reads as "not public") disable the whole client for the
        rest of the run.
        """
        answers = [False, True]
        calls: list[str] = []

        async def _flaky(url: str, *, timeout: float = 5.0) -> bool:
            calls.append(url)
            return answers.pop(0)

        monkeypatch.setattr("src.sources.github.is_safe_public_url", _flaky)
        client = GitHubClient()
        with pytest.raises(ValueError, match="non-public"):
            asyncio.run(client._get_client())
        assert client._api_base_checked is False
        assert client._client is None
        assert asyncio.run(client._get_client()) is not None
        assert client._api_base_checked is True
        assert calls == ["https://api.github.com", "https://api.github.com"]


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
def test_github_client_rejects_non_official_api_origins(api_base: str) -> None:
    with pytest.raises(ValueError, match="exactly|lookalike|use https"):
        GitHubClient(token="ghp_secret", api_base=api_base)


# ===================================================================
# Helper: patch _get_client with an async factory
# ===================================================================


def _patch_get_client(client: GitHubClient, monkeypatch, fc: _FakeClient):
    async def fake_get_client():
        return fc

    monkeypatch.setattr(client, "_get_client", fake_get_client)


# ===================================================================
# GitHubClient._request — success paths
# ===================================================================


class TestRequestSuccess:
    def test_request_returns_json_dict(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(json_data={"key": "val"})])
        _patch_get_client(client, monkeypatch, fc)
        result = asyncio.run(client._request("GET", "/url"))
        assert result == {"key": "val"}

    def test_request_returns_json_list(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(json_data=[1, 2, 3])])
        _patch_get_client(client, monkeypatch, fc)
        result = asyncio.run(client._request("GET", "/url"))
        assert result == [1, 2, 3]

    def test_request_returns_raw_text(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(text_data="raw text")])
        _patch_get_client(client, monkeypatch, fc)
        result = asyncio.run(client._request("GET", "/url", parse_json=False))
        assert result == "raw text"

    def test_request_streams_api_body_before_json(self, monkeypatch) -> None:
        client = GitHubClient()
        chunk_sizes: list[int] = []

        class _Response:
            status_code = 200
            headers: dict[str, str] = {}
            encoding = "utf-8"

            async def aiter_bytes(self, chunk_size: int = 1):
                chunk_sizes.append(chunk_size)
                yield b'{"ok":'
                yield b"true}"

        class _Client:
            def stream(self, method, url, **kwargs):
                return _StreamContext(_Response())

            async def request(self, *args, **kwargs):
                raise AssertionError("API bodies must use stream()")

        async def fake_get_client():
            return _Client()

        monkeypatch.setattr(client, "_get_client", fake_get_client)
        assert asyncio.run(client._request("GET", "/url")) == {"ok": True}
        assert chunk_sizes == [64 * 1024]

    def test_request_rejects_content_length_before_reading(self, monkeypatch) -> None:
        client = GitHubClient()
        started = False

        class _Response:
            status_code = 200
            headers = {"Content-Length": str(MAX_API_RESPONSE_BYTES + 1)}
            encoding = "utf-8"

            async def aiter_bytes(self, chunk_size: int = 1):
                nonlocal started
                started = True
                yield b"{}"

        class _Client:
            def stream(self, method, url, **kwargs):
                return _StreamContext(_Response())

        async def fake_get_client():
            return _Client()

        monkeypatch.setattr(client, "_get_client", fake_get_client)
        with pytest.raises(ValueError, match="too large"):
            asyncio.run(client._request("GET", "/url"))
        assert started is False

    def test_request_404_returns_empty_list(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(status_code=404)])
        _patch_get_client(client, monkeypatch, fc)
        result = asyncio.run(client._request("GET", "/url"))
        assert result == []

    def test_request_404_returns_empty_string(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(status_code=404)])
        _patch_get_client(client, monkeypatch, fc)
        result = asyncio.run(client._request("GET", "/url", parse_json=False))
        assert result == ""

    def test_request_raises_on_http_error(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(status_code=500)])
        _patch_get_client(client, monkeypatch, fc)
        with pytest.raises(httpx.HTTPStatusError):
            asyncio.run(client._request("GET", "/url"))


# ===================================================================
# GitHubClient._request — rate limit handling
# ===================================================================


class TestRequestRateLimit:
    def test_403_rate_limit_retry_success(self, monkeypatch) -> None:
        client = GitHubClient()
        reset_ts = str(int(time.time()) + 10)
        fc = _FakeClient(
            [
                _FakeResponse(
                    status_code=403,
                    headers={
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": reset_ts,
                    },
                ),
                _FakeResponse(json_data={"ok": True}),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)
        sleeps = []

        async def fake_sleep(secs):
            sleeps.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(client._request("GET", "/url"))
        assert result == {"ok": True}
        assert len(sleeps) == 1

    def test_403_retry_after_success(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(status_code=403, headers={"Retry-After": "5"}),
                _FakeResponse(json_data={"ok": True}),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)
        sleeps = []

        async def fake_sleep(secs):
            sleeps.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(client._request("GET", "/url"))
        assert result == {"ok": True}
        assert sleeps and 5.0 <= sleeps[0] <= 5.0 * 1.25

    def test_403_retry_after_invalid_default_wait(self, monkeypatch) -> None:
        """Invalid Retry-After falls back to _DEFAULT_RATELIMIT_WAIT."""
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(status_code=403, headers={"Retry-After": "not-a-number"}),
                _FakeResponse(json_data={"ok": True}),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)
        sleeps = []

        async def fake_sleep(secs):
            sleeps.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(client._request("GET", "/url"))
        assert result == {"ok": True}
        # default wait when retry-after is unparseable (plus up to 25% jitter)
        assert 60.0 <= sleeps[0] <= 60.0 * 1.25

    def test_403_rate_limit_exceeds_cap_raises(self, monkeypatch) -> None:
        """Wait > 300s raises GitHubRateLimitError."""
        client = GitHubClient()
        far_future = 9999999999
        fc = _FakeClient(
            [
                _FakeResponse(
                    status_code=403,
                    headers={
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(far_future),
                    },
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        with pytest.raises(GitHubRateLimitError, match=">300s cap"):
            asyncio.run(client._request("GET", "/url"))

    def test_403_after_retry_raises(self, monkeypatch) -> None:
        """Retry still gets 403 -> GitHubRateLimitError."""
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    status_code=403,
                    headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "0"},
                ),
                _FakeResponse(
                    status_code=403,
                    headers={"X-RateLimit-Remaining": "0"},
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        with pytest.raises(GitHubRateLimitError, match="after retry"):
            asyncio.run(client._request("GET", "/url"))

    def test_429_retry_after_success(self, monkeypatch) -> None:
        """A 429 (secondary rate limit) with Retry-After is waited out."""
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(status_code=429, headers={"Retry-After": "4"}),
                _FakeResponse(json_data={"ok": True}),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)
        sleeps = []

        async def fake_sleep(secs):
            sleeps.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(client._request("GET", "/url"))
        assert result == {"ok": True}
        assert sleeps and 4.0 <= sleeps[0] <= 4.0 * 1.25

    def test_bare_429_uses_default_retry(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(status_code=429),
                _FakeResponse(json_data={"ok": True}),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)
        sleeps = []

        async def fake_sleep(secs):
            sleeps.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(client._request("GET", "/url"))
        assert result == {"ok": True}
        assert fc._call_count == 2
        assert len(sleeps) == 1
        assert 60.0 <= sleeps[0] <= 60.0 * 1.25

    def test_429_http_date_retry_after_uses_parsed_delay(self, monkeypatch) -> None:
        client = GitHubClient()
        retry_at = formatdate(timeval=time.time() + 20, usegmt=True)
        fc = _FakeClient(
            [
                _FakeResponse(status_code=429, headers={"Retry-After": retry_at}),
                _FakeResponse(json_data={"ok": True}),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)
        sleeps = []

        async def fake_sleep(secs):
            sleeps.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(client._request("GET", "/url"))
        assert result == {"ok": True}
        assert len(sleeps) == 1
        assert 10.0 <= sleeps[0] <= 30.0

    def test_malformed_429_retry_after_uses_default_delay(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    status_code=429,
                    headers={"Retry-After": "not-a-date"},
                ),
                _FakeResponse(json_data={"ok": True}),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)
        sleeps = []

        async def fake_sleep(secs):
            sleeps.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(client._request("GET", "/url"))
        assert result == {"ok": True}
        assert 60.0 <= sleeps[0] <= 60.0 * 1.25

    def test_bare_429_exhaustion_raises_after_one_retry(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(status_code=429),
                _FakeResponse(status_code=429),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        with pytest.raises(GitHubRateLimitError, match="after retry"):
            asyncio.run(client._request("GET", "/url"))
        assert fc._call_count == 2

    def test_429_rate_limit_exceeds_cap_raises(self, monkeypatch) -> None:
        """A 429 whose wait exceeds the cap raises GitHubRateLimitError."""
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    status_code=429,
                    headers={"Retry-After": "999"},
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        with pytest.raises(GitHubRateLimitError, match=">300s cap"):
            asyncio.run(client._request("GET", "/url"))

    def test_429_after_retry_raises(self, monkeypatch) -> None:
        """Retry still gets 429 -> GitHubRateLimitError."""
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(status_code=429, headers={"Retry-After": "1"}),
                _FakeResponse(status_code=429, headers={"Retry-After": "1"}),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        with pytest.raises(GitHubRateLimitError, match="after retry"):
            asyncio.run(client._request("GET", "/url"))

    def test_403_non_rate_limit_raises_http_error(self, monkeypatch) -> None:
        """403 without rate limit headers -> regular HTTP error."""
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(status_code=403, headers={})])
        _patch_get_client(client, monkeypatch, fc)

        with pytest.raises(httpx.HTTPStatusError):
            asyncio.run(client._request("GET", "/url"))


# ===================================================================
# list_repo_contents
# ===================================================================


class TestListRepoContents:
    def test_list_directory(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data=[
                        {
                            "name": "file1.txt",
                            "path": "dir/file1.txt",
                            "download_url": "https://raw.githubusercontent.com/...",
                            "type": "file",
                        },
                        {
                            "name": "sub",
                            "path": "dir/sub",
                            "download_url": None,
                            "type": "dir",
                        },
                    ]
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.list_repo_contents("owner", "repo", "dir"))
        assert len(result) == 2
        assert result[0]["name"] == "file1.txt"
        assert result[0]["type"] == "file"
        assert result[1]["type"] == "dir"

    def test_list_single_file_returns_single_item_list(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "name": "file.txt",
                        "path": "file.txt",
                        "download_url": "https://...",
                        "type": "file",
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.list_repo_contents("owner", "repo", "file.txt"))
        assert len(result) == 1
        assert result[0]["name"] == "file.txt"

    def test_list_unexpected_response_type(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(json_data="unexpected string")])
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.list_repo_contents("owner", "repo", "dir"))
        assert result == []

    def test_list_404_returns_empty(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(status_code=404)])
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.list_repo_contents("owner", "repo", "dir"))
        assert result == []

    def test_list_skips_non_dict_entries(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data=[
                        {"name": "good.txt", "path": "good.txt", "type": "file"},
                        "invalid entry",
                        None,
                        42,
                    ]
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.list_repo_contents("owner", "repo", "dir"))
        assert len(result) == 1
        assert result[0]["name"] == "good.txt"

    def test_capped_listing_is_completed_via_tree(self, monkeypatch) -> None:
        """At the 1000-entry cap the listing is re-read through the Trees API.

        The Contents API has no pagination, so a directory at the cap is only
        fully visible via the recursive tree; without the fallback the files
        past the first 1000 would be silently dropped.
        """
        client = GitHubClient()
        capped = [
            {"name": f"f{i}.txt", "path": f"dir/f{i}.txt", "type": "file"}
            for i in range(1000)
        ]
        fc = _FakeClient(
            [
                _FakeResponse(json_data=capped),
                _FakeResponse(
                    json_data={
                        "sha": "abc",
                        "truncated": False,
                        "tree": [
                            {"path": "dir", "type": "tree"},
                            {"path": "dir/f0.txt", "type": "blob"},
                            {"path": "dir/sub", "type": "tree"},
                            # Deeper than one level: not a direct child.
                            {"path": "dir/sub/nested.txt", "type": "blob"},
                        ],
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.list_repo_contents("owner", "repo", "dir"))
        assert {(e["name"], e["type"]) for e in result} == {
            ("f0.txt", "file"),
            ("sub", "dir"),
        }
        assert result[0]["download_url"] is None
        # The tree request must use recursive=1.
        assert fc._last_params == {"recursive": "1"}

    def test_capped_listing_keeps_contents_when_tree_fails(self, monkeypatch) -> None:
        """A failed tree read keeps the (possibly truncated) Contents listing."""
        client = GitHubClient()
        capped = [
            {"name": f"f{i}.txt", "path": f"dir/f{i}.txt", "type": "file"}
            for i in range(1000)
        ]
        fc = _FakeClient(
            [
                _FakeResponse(json_data=capped),
                _FakeResponse(status_code=500),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.list_repo_contents("owner", "repo", "dir"))
        assert len(result) == 1000


# ===================================================================
# _list_repo_tree
# ===================================================================


class TestListRepoTree:
    def test_returns_direct_children_mapped_to_contents_shape(
        self, monkeypatch
    ) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "tree": [
                            {"path": "dir/a.txt", "type": "blob"},
                            {"path": "dir/sub", "type": "tree"},
                            {"path": "dir/sub/b.txt", "type": "blob"},
                            {"path": "other.txt", "type": "blob"},
                            "junk",
                        ]
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client._list_repo_tree("owner", "repo", "dir", "main"))
        assert result is not None
        assert {(e["name"], e["type"]) for e in result} == {
            ("a.txt", "file"),
            ("sub", "dir"),
        }
        assert all(e["download_url"] is None for e in result)

    def test_root_path_lists_top_level(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "tree": [
                            {"path": "a.txt", "type": "blob"},
                            {"path": "sub/b.txt", "type": "blob"},
                        ]
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client._list_repo_tree("owner", "repo", "", "main"))
        assert result is not None
        assert [e["name"] for e in result] == ["a.txt"]

    def test_request_failure_returns_none(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(status_code=500)])
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client._list_repo_tree("owner", "repo", "dir", "main"))
        assert result is None

    def test_non_dict_payload_returns_none(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(json_data=[1, 2, 3])])
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client._list_repo_tree("owner", "repo", "dir", "main"))
        assert result is None

    def test_tree_without_tree_key_returns_none(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(json_data={"truncated": False})])
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client._list_repo_tree("owner", "repo", "dir", "main"))
        assert result is None

    def test_truncated_tree_is_rejected(self, monkeypatch, caplog) -> None:
        """A truncated tree returns None — the caller keeps its own listing.

        The truncated listing can be missing the requested directory entirely
        (the 1000-entry cap cuts wherever GitHub decides), so serving it
        replaced a known-good partial Contents listing with a *smaller* one
        and silently lost files.
        """
        caplog.set_level(logging.WARNING)
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "truncated": True,
                        "tree": [{"path": "f.txt", "type": "blob"}],
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client._list_repo_tree("owner", "repo", "", "main"))
        assert result is None
        assert "truncated" in caplog.text

    def test_capped_listing_falls_back_to_none_on_truncated_tree(
        self, monkeypatch
    ) -> None:
        """At the cap a truncated tree leaves the Contents listing in place."""
        client = GitHubClient()
        capped = [
            {"name": f"f{i}.txt", "path": f"dir/f{i}.txt", "type": "file"}
            for i in range(1000)
        ]
        fc = _FakeClient(
            [
                _FakeResponse(json_data=capped),
                _FakeResponse(
                    json_data={
                        "truncated": True,
                        "tree": [{"path": "dir/f0.txt", "type": "blob"}],
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.list_repo_contents("owner", "repo", "dir"))
        # The (capped but known-good) Contents listing is kept as-is.
        assert len(result) == 1000

    def test_tree_skips_non_dict_entries(self, monkeypatch) -> None:
        """Junk entries in a tree payload are skipped, not mapped."""
        client = GitHubClient()

        async def fetch_with_junk(owner, repo, branch, **_kwargs):
            # Bypasses _fetch_repo_tree's own non-dict filter, as a cached
            # future from a differently-filtered path could.
            return [{"path": "dir/a.txt", "type": "blob"}, "junk", None]

        monkeypatch.setattr(client, "_fetch_repo_tree", fetch_with_junk)

        result = asyncio.run(client._list_repo_tree("owner", "repo", "dir", "main"))
        assert [e["name"] for e in result] == ["a.txt"]

    def test_tree_result_is_cached(self, monkeypatch) -> None:
        """The whole-branch tree is fetched once, not once per directory."""
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "tree": [{"path": "dir/a.txt", "type": "blob"}],
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        first = asyncio.run(client._list_repo_tree("owner", "repo", "dir", "main"))
        second = asyncio.run(client._list_repo_tree("owner", "repo", "dir", "main"))
        assert first == second
        assert fc._call_count == 1

    def test_tree_failure_is_not_cached(self, monkeypatch) -> None:
        """A transient failure must not pin the repo to a permanent 'no tree'.

        The failure used to be cached alongside successes, so one rate-limit
        or network blip disabled the Trees fallback for the whole run.
        """
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(status_code=500),
                _FakeResponse(
                    json_data={
                        "tree": [{"path": "dir/a.txt", "type": "blob"}],
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        first = asyncio.run(client._list_repo_tree("owner", "repo", "dir", "main"))
        assert first is None
        # The retry actually goes to the network again instead of a cached None.
        second = asyncio.run(client._list_repo_tree("owner", "repo", "dir", "main"))
        assert second is not None
        assert [e["name"] for e in second] == ["a.txt"]
        assert fc._call_count == 2

    def test_cancelled_tree_waiter_leaves_siblings_running(self, monkeypatch) -> None:
        """One waiter's cancellation must not cancel the shared fetch.

        ``fetch_directory`` walks subdirectories in parallel with its own
        per-source timeout, and all of them join the same in-flight future.
        Awaiting a bare future propagates the *waiter's* cancellation into it,
        so the first waiter to time out used to cancel the request every
        sibling was still waiting on: each of them then saw
        ``CancelledError`` and lost the whole directory listing — one source's
        slow tree API took down the rest of the run.
        """
        client = GitHubClient()
        shared: list[asyncio.Future[list[dict[str, object]] | None]] = []

        async def scenario() -> None:
            started = asyncio.Event()
            release = asyncio.Event()

            async def slow_fetch(
                owner: str, repo: str, branch: str, **_kwargs
            ) -> list[dict[str, object]] | None:
                started.set()
                await release.wait()
                return [{"path": "dir/a.txt", "type": "blob"}]

            client._fetch_repo_tree = slow_fetch  # type: ignore[method-assign]
            first = asyncio.ensure_future(
                client._list_repo_tree("owner", "repo", "dir", "main")
            )
            await started.wait()
            # The second waiter joins the SAME future the first one created.
            second = asyncio.ensure_future(
                client._list_repo_tree("owner", "repo", "dir", "main")
            )
            await asyncio.sleep(0)
            shared.extend(client._tree_cache.values())
            assert len(shared) == 1, "the two waiters did not share one fetch"

            first.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await first

            # The shared fetch is untouched: not cancelled, still cached.
            assert not shared[0].cancelled()
            assert not second.done()
            release.set()
            assert [e["name"] for e in await second] == ["a.txt"]

        asyncio.run(scenario())
        assert not shared[0].cancelled()

    def test_failed_shared_tree_fetch_evicts_itself(self, monkeypatch) -> None:
        """A failed fetch is dropped by its own completion, not by a waiter.

        Whichever waiter happens to observe the failure used to decide the
        cache's fate.  Eviction now belongs to the task that owns the fetch,
        so a failure can never leave a bad entry behind for the rest of the
        run, and no waiter's cancellation can evict a good one.
        """
        client = GitHubClient()
        attempts: list[int] = []

        async def scenario() -> None:
            async def failing_fetch(
                owner: str, repo: str, branch: str, **_kwargs
            ) -> list[dict[str, object]] | None:
                attempts.append(1)
                if len(attempts) == 1:
                    raise RuntimeError("tree API blip")
                return [{"path": "dir/a.txt", "type": "blob"}]

            client._fetch_repo_tree = failing_fetch  # type: ignore[method-assign]
            first = client._list_repo_tree("owner", "repo", "dir", "main")
            second = client._list_repo_tree("owner", "repo", "sub", "main")
            results = await asyncio.gather(first, second, return_exceptions=True)
            assert all(isinstance(r, RuntimeError) for r in results), results
            # Let the eviction done-callback run.
            await asyncio.sleep(0)
            assert client._tree_cache == {}
            # The next caller starts a fresh fetch instead of joining a
            # poisoned entry.
            retry = await client._list_repo_tree("owner", "repo", "dir", "main")
            assert [e["name"] for e in retry] == ["a.txt"]

        asyncio.run(scenario())
        assert len(attempts) == 2

    def test_concurrent_tree_requests_share_one_fetch(self, monkeypatch) -> None:
        """Parallel listings of the same repo must not duplicate the fetch.

        fetch_directory gathers subdirectories concurrently; without a shared
        in-flight future each of them would issue its own Trees API request,
        burning API budget on the same whole-branch tree.
        """
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "tree": [{"path": "dir/a.txt", "type": "blob"}],
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def _two_listings() -> tuple[object, object]:
            first = client._list_repo_tree("owner", "repo", "dir", "main")
            second = client._list_repo_tree("owner", "repo", "dir", "main")
            return await asyncio.gather(first, second)

        first, second = asyncio.run(_two_listings())
        assert first == second
        assert fc._call_count == 1

    def test_branch_with_slash_is_one_url_segment(self, monkeypatch) -> None:
        """A branch named ``feature/test`` is %-encoded, not split in the URL."""
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "tree": [{"path": "dir/a.txt", "type": "blob"}],
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(
            client._list_repo_tree("owner", "repo", "dir", "feature/test")
        )
        assert result is not None
        assert isinstance(fc._last_url, str)
        assert "/git/trees/feature/test" not in fc._last_url
        assert "feature%2Ftest" in fc._last_url


# ===================================================================
# fetch_file
# ===================================================================


class TestFetchFile:
    def test_fetch_file_base64_success(self, monkeypatch) -> None:
        client = GitHubClient()
        content_b64 = base64.b64encode(b"hello world").decode("ascii")
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "content": content_b64,
                        "encoding": "base64",
                        "name": "file.txt",
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.fetch_file("owner", "repo", "file.txt"))
        assert result == "hello world"

    def test_fetch_file_no_content_uses_download_url(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "download_url": "https://raw.githubusercontent.com/o/r/main/f.txt",
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def fake_raw(url, **_kwargs):
            return "from-raw"

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)

        result = asyncio.run(client.fetch_file("owner", "repo", "file.txt"))
        assert result == "from-raw"

    def test_fetch_file_oversized_base64_is_refused_before_decode(
        self, monkeypatch, caplog
    ) -> None:
        """The Contents API payload has its own DECODED-size ceiling.

        The transfer cap (:data:`MAX_API_RESPONSE_BYTES`) bounds what arrives,
        not what the decode allocates, so the decoded bound is stated
        explicitly and derived from ``MAX_RAW_FILE_BYTES`` — the same limit the
        raw path enforces while streaming. It is decided from the ENCODED
        length, so an oversized blob is never buffered.
        """
        caplog.set_level(logging.WARNING, logger="src.sources.github")
        monkeypatch.setattr("src.sources.github.MAX_RAW_FILE_BYTES", 64)
        client = GitHubClient()
        payload = base64.b64encode(b"x" * 128).decode("ascii")
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "content": payload,
                        "encoding": "base64",
                        "download_url": (
                            "https://raw.githubusercontent.com/o/r/main/big.txt"
                        ),
                    },
                ),
            ],
        )
        _patch_get_client(client, monkeypatch, fc)
        raw_calls: list[str] = []

        async def fake_raw(url, **_kwargs):
            raw_calls.append(url)
            return "streamed-and-capped"

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)

        result = asyncio.run(client.fetch_file("owner", "repo", "big.txt"))
        # Falls through to the raw path instead of buffering the blob in memory.
        assert result == "streamed-and-capped"
        assert raw_calls == ["https://raw.githubusercontent.com/o/r/main/big.txt"]
        assert "decodes to >" in caplog.text

    def test_fetch_file_base64_at_the_decoded_limit_is_kept(self, monkeypatch) -> None:
        monkeypatch.setattr("src.sources.github.MAX_RAW_FILE_BYTES", 128)
        client = GitHubClient()
        body = (b"vless://one" * 16)[:128]
        assert len(body) == 128
        payload = base64.b64encode(body).decode("ascii")
        fc = _FakeClient(
            [_FakeResponse(json_data={"content": payload, "encoding": "base64"})],
        )
        _patch_get_client(client, monkeypatch, fc)

        def _decode(url, **_kwargs):  # pragma: no cover - must not be reached
            raise AssertionError("the payload is within the decoded limit")

        monkeypatch.setattr(client, "fetch_raw_file", _decode)
        result = asyncio.run(client.fetch_file("owner", "repo", "big.txt"))
        assert result.encode("utf-8") == body

    def test_decoded_size_bound_ignores_wrapped_line_breaks(self) -> None:
        """GitHub wraps ``content`` every 60 chars; the wrap is not payload."""
        payload = base64.b64encode(b"x" * 300).decode("ascii")
        wrapped = "\n".join(payload[i : i + 60] for i in range(0, len(payload), 60))
        assert "\n" in wrapped
        assert _base64_decoded_size_bound(wrapped) == 300

    def test_fetch_file_base64_decode_failure_falls_back(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "content": "not-valid-base64!!!",
                        "encoding": "base64",
                        "download_url": "https://raw.githubusercontent.com/o/r/main/f.txt",
                    }
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def fake_raw(url, **_kwargs):
            return "fallback-content"

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)

        result = asyncio.run(client.fetch_file("owner", "repo", "file.txt"))
        assert result == "fallback-content"

    def test_fetch_file_non_dict_response(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(json_data=["not", "a", "dict"])])
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.fetch_file("owner", "repo", "file.txt"))
        assert result == ""

    def test_fetch_file_empty_response(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(json_data={})])
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.fetch_file("owner", "repo", "file.txt"))
        assert result == ""

    def test_fetch_file_rate_limit_fallback(self, monkeypatch) -> None:
        client = GitHubClient()

        async def failing_request(*args, **kwargs):
            raise GitHubRateLimitError("limited")

        monkeypatch.setattr(client, "_request", failing_request)

        async def fake_raw(url, **_kwargs):
            return "raw-content"

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)

        result = asyncio.run(client.fetch_file("owner", "repo", "dir/f.txt", "feature"))
        assert result == "raw-content"

    def test_fetch_file_rate_limit_fallback_failure_returns_empty(
        self, monkeypatch
    ) -> None:
        """A raw fallback still failing (429/5xx) returns '' instead of raising.

        fetch_file's contract is an empty string on failure — the Contents API
        being rate-limited must not crash the whole fetch stage.
        """
        client = GitHubClient()

        async def limited(*args, **kwargs):
            raise GitHubRateLimitError("limited")

        monkeypatch.setattr(client, "_request", limited)

        async def failing_raw(url, **_kwargs):
            raise httpx.HTTPStatusError(
                "429 still failing after retries",
                request=mock.MagicMock(),
                response=mock.MagicMock(status_code=429),
            )

        monkeypatch.setattr(client, "fetch_raw_file", failing_raw)

        result = asyncio.run(client.fetch_file("owner", "repo", "dir/f.txt", "feature"))
        assert result == ""

    def test_fetch_file_404_returns_empty(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(status_code=404)])
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.fetch_file("owner", "repo", "missing.txt"))
        assert result == ""


# ===================================================================
# fetch_raw_file
# ===================================================================


class TestFetchRawFile:
    def test_rejects_untrusted_host(self) -> None:
        client = GitHubClient()
        result = asyncio.run(client.fetch_raw_file("https://evil.example.com/file.txt"))
        assert result == ""

    def test_rejection_log_masks_query_token(self, caplog) -> None:
        """A ``?token=`` download_url is logged redacted, never raw."""
        client = GitHubClient()
        secret_url = "https://evil.example.com/file.txt?token=ghp_ABCDEF0123456789"
        with caplog.at_level(logging.WARNING, logger="src.sources.github"):
            result = asyncio.run(client.fetch_raw_file(secret_url))
        assert result == ""
        logged = "\n".join(record.getMessage() for record in caplog.records)
        assert "ghp_ABCDEF0123456789" not in logged
        assert "token=***" in logged

    def test_rejects_http_scheme(self) -> None:
        client = GitHubClient()
        result = asyncio.run(
            client.fetch_raw_file("http://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert result == ""

    def test_404_returns_empty(self, monkeypatch) -> None:
        client = GitHubClient()
        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(lambda url: _FakeResponse(status_code=404)),
        )

        result = asyncio.run(
            client.fetch_raw_file(
                "https://raw.githubusercontent.com/o/r/main/missing.txt"
            )
        )
        assert result == ""

    def test_raw_redirect_is_refused(self, monkeypatch, caplog) -> None:
        """A redirect from the raw host is refused, never followed (SSRF).

        The destination is not re-validated against the trusted-host
        allow-list, so it could be any host.
        """
        caplog.set_level(logging.WARNING)
        client = GitHubClient()
        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(
                lambda url: _FakeResponse(
                    status_code=302,
                    headers={"Location": "https://evil.example.com/f.txt"},
                )
            ),
        )

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert result == ""
        assert "refusing to follow" in caplog.text

    def test_retry_after_naive_http_date_is_parsed(self, monkeypatch) -> None:
        """A Retry-After HTTP-date without a timezone becomes a UTC delay.

        ``formatdate(usegmt=False)`` ends in ``-0000``, for which
        parsedate_to_datetime returns a naive datetime.
        """
        client = GitHubClient()
        attempt = {"count": 0}
        future = time.time() + 20

        def throttled(url):
            attempt["count"] += 1
            if attempt["count"] == 1:
                return _FakeResponse(
                    status_code=429,
                    headers={"Retry-After": formatdate(timeval=future)},
                )
            return _FakeResponse(text_data="after date throttle")

        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(throttled),
        )

        slept: list[float] = []

        async def fake_sleep(secs):
            slept.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert result == "after date throttle"
        assert attempt["count"] == 2
        # The parsed date delay (~20s) is used, not the 0.5s attempt backoff.
        assert 10 <= slept[0] <= 30

    def test_network_error_retry_then_empty(self, monkeypatch) -> None:
        client = GitHubClient()

        def always_fail(url):
            raise httpx.ConnectError("connection refused")

        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(always_fail),
        )

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert result == ""

    def test_read_timeout_returns_empty_after_retries(self, monkeypatch) -> None:
        """A wall-clock budget expiry inside fetch_raw_file is caught: bare
        TimeoutError is not an httpx.RequestError, so without its own handler
        it used to escape and fail the WHOLE source in the manager."""
        client = GitHubClient()

        class _HangingStream:
            async def __aenter__(self):
                raise TimeoutError("wall budget expired")

            async def __aexit__(self, *exc):
                return False

        class _HangingClient:
            def __init__(self) -> None:
                self.calls = 0

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return None

            def stream(self, method, url, **kwargs):
                self.calls += 1
                return _HangingStream()

        hanging = _HangingClient()
        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            lambda *a, **kw: hanging,
        )

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert result == ""
        assert hanging.calls == 3  # _RAW_FETCH_ATTEMPTS

    def test_successful_raw_fetch(self, monkeypatch) -> None:
        client = GitHubClient()
        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(lambda url: _FakeResponse(text_data="raw content")),
        )

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert result == "raw content"

    def test_retry_then_success(self, monkeypatch) -> None:
        client = GitHubClient()
        attempt = {"count": 0}

        def flaky(url):
            attempt["count"] += 1
            if attempt["count"] == 1:
                raise httpx.ConnectError("transient")
            return _FakeResponse(text_data="final content")

        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(flaky),
        )

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert result == "final content"
        assert attempt["count"] == 2

    def test_http_error_raises(self, monkeypatch) -> None:
        """A 5xx that survives every retry surfaces as HTTPStatusError."""
        client = GitHubClient()
        attempt = {"count": 0}

        def always_500(url):
            attempt["count"] += 1
            return _FakeResponse(status_code=500)

        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(always_500),
        )

        slept: list[float] = []

        async def fake_sleep(secs):
            slept.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        with pytest.raises(httpx.HTTPStatusError):
            asyncio.run(
                client.fetch_raw_file(
                    "https://raw.githubusercontent.com/o/r/main/f.txt"
                )
            )
        assert attempt["count"] == 3
        assert len(slept) == 2

    def test_no_response_after_retries(self, monkeypatch) -> None:
        """If every attempt raises a transport error, return empty string."""
        client = GitHubClient()

        def always_fail(url):
            raise httpx.ConnectError("always fails")

        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(always_fail),
        )

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert result == ""

    # --- transient statuses are retried (regression) --------------------

    def test_rate_limited_429_is_retried(self, monkeypatch) -> None:
        """429 from the raw host is transient: retry instead of raising."""
        client = GitHubClient()
        attempt = {"count": 0}

        def throttled(url):
            attempt["count"] += 1
            if attempt["count"] == 1:
                return _FakeResponse(status_code=429, headers={"Retry-After": "2"})
            return _FakeResponse(text_data="after throttle")

        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(throttled),
        )

        slept: list[float] = []

        async def fake_sleep(secs):
            slept.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert result == "after throttle"
        assert attempt["count"] == 2
        # Retry-After is honoured instead of the default backoff (plus up to
        # 25% jitter, like the API path).
        assert len(slept) == 1 and 2.0 <= slept[0] <= 2.0 * 1.25

    def test_retry_after_garbage_falls_back_to_backoff(self, monkeypatch) -> None:
        """An unparsable Retry-After uses the attempt backoff."""
        client = GitHubClient()
        attempt = {"count": 0}

        def throttled(url):
            attempt["count"] += 1
            if attempt["count"] == 1:
                return _FakeResponse(
                    status_code=503,
                    headers={"Retry-After": "later"},
                )
            return _FakeResponse(text_data="recovered")

        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(throttled),
        )

        slept: list[float] = []

        async def fake_sleep(secs):
            slept.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert result == "recovered"
        assert len(slept) == 1 and 0.5 <= slept[0] <= 0.5 * 1.25

    def test_client_error_is_not_retried(self, monkeypatch) -> None:
        """403 is not transient: raise on the first attempt, without sleeping."""
        client = GitHubClient()
        attempt = {"count": 0}

        def forbidden(url):
            attempt["count"] += 1
            return _FakeResponse(status_code=403)

        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(forbidden),
        )

        slept: list[float] = []

        async def fake_sleep(secs):
            slept.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)

        with pytest.raises(httpx.HTTPStatusError):
            asyncio.run(
                client.fetch_raw_file(
                    "https://raw.githubusercontent.com/o/r/main/f.txt"
                )
            )
        assert attempt["count"] == 1
        assert slept == []

    # --- body size cap (regression) -------------------------------------

    def test_oversized_body_is_discarded(self, monkeypatch, caplog) -> None:
        """A body past MAX_RAW_FILE_BYTES is dropped instead of parsed."""
        caplog.set_level("WARNING")
        client = GitHubClient()
        monkeypatch.setattr("src.sources.github.MAX_RAW_FILE_BYTES", 8)
        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(lambda url: _FakeResponse(text_data="1234567890123")),
        )

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/big.txt")
        )
        assert result == ""
        assert "exceeded" in caplog.text

    def test_oversized_body_stops_reading_early(self, monkeypatch) -> None:
        """The stream is abandoned mid-body instead of buffered then measured."""
        client = GitHubClient()
        monkeypatch.setattr("src.sources.github.MAX_RAW_FILE_BYTES", 8)
        chunks_served = 0

        class _EndlessResponse(_FakeResponse):
            async def aiter_bytes(self, chunk_size: int = 4):
                nonlocal chunks_served
                for _ in range(1024):
                    chunks_served += 1
                    yield b"x" * chunk_size

        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(lambda url: _EndlessResponse()),
        )

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/big.txt")
        )
        assert result == ""
        assert chunks_served == 1

    def test_body_at_limit_is_kept(self, monkeypatch) -> None:
        """A body exactly at the cap is still returned."""
        client = GitHubClient()
        monkeypatch.setattr("src.sources.github.MAX_RAW_FILE_BYTES", 10)
        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(lambda url: _FakeResponse(text_data="1234567890")),
        )

        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert result == "1234567890"

    @pytest.mark.parametrize("body", ["", "   \n\t "])
    def test_empty_body_is_not_charged(self, monkeypatch, body: str) -> None:
        """An unusable (empty) file must not spend a file slot.

        Every caller drops an empty body — ``_fetch_one_file`` keeps only
        truthy content and the manager reports "empty or not found" — yet the
        charge still counted it as a retained file. A directory of empty files
        therefore exhausted ``max_files_per_source`` before any real config was
        kept.
        """
        client = GitHubClient()
        budget = SourceBudget(max_bytes=1000, max_links=100, max_files=2)
        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(lambda url: _FakeResponse(text_data=body)),
        )

        result = asyncio.run(
            client.fetch_raw_file(
                "https://raw.githubusercontent.com/o/r/main/empty.txt",
                budget=budget,
            ),
        )
        assert result == ""
        assert budget.files_used == 0
        assert budget.bytes_used == 0
        assert budget.exhausted is False

    def test_non_empty_body_is_still_charged_once(self, monkeypatch) -> None:
        client = GitHubClient()
        budget = SourceBudget(max_bytes=1000, max_links=100, max_files=2)
        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(lambda url: _FakeResponse(text_data="vless://one")),
        )

        result = asyncio.run(
            client.fetch_raw_file(
                "https://raw.githubusercontent.com/o/r/main/one.txt",
                budget=budget,
            ),
        )
        assert result == "vless://one"
        assert budget.files_used == 1
        assert budget.links_used == 1


# ===================================================================
# fetch_directory
# ===================================================================


class TestFetchDirectory:
    def test_empty_directory(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(json_data=[])])
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.fetch_directory("owner", "repo", "empty"))
        assert result == []

    def test_max_depth_zero_returns_empty(self) -> None:
        client = GitHubClient()
        result = asyncio.run(
            client.fetch_directory("owner", "repo", "path", max_depth=0)
        )
        assert result == []

    def test_root_path_warning(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient([_FakeResponse(json_data=[])])
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(client.fetch_directory("owner", "repo", ""))
        assert result == []

    def test_raw_files_count_decoded_subscription_links_once(self, monkeypatch) -> None:
        """A raw file that is a base64 subscription is charged its links.

        ``fetch_file`` already counted decoded links, but the raw branch of the
        crawl did not: a ``raw`` source serving base64 blobs was charged 0 links
        and walked straight through ``max_links_per_source`` /
        ``max_links_per_run``. The charge stays inside ``fetch_raw_file``, so
        it still happens exactly once per file.
        """
        client = GitHubClient()
        payload = base64.b64encode(
            b"vless://one@a.example:443\ntrojan://two@a.example:443",
        ).decode("ascii")
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data=[
                        {
                            "name": "sub.txt",
                            "path": "dir/sub.txt",
                            "download_url": "https://raw.githubusercontent.com/o/r/sub.txt",
                            "type": "file",
                        },
                    ],
                ),
            ],
        )
        _patch_get_client(client, monkeypatch, fc)
        budget = SourceBudget(max_bytes=100_000, max_links=10, max_files=10)
        charges: list[bool] = []

        async def fake_raw(url, **kwargs):
            charges.append(bool(kwargs.get("count_subscription_links")))
            if kwargs.get("budget") is not None:
                assert kwargs["budget"].charge(
                    byte_count=len(payload),
                    link_count=2,
                    file_count=1,
                )
            return payload

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)
        result = asyncio.run(
            client.fetch_directory("owner", "repo", "dir", budget=budget),
        )
        assert [name for name, _content in result] == ["dir/sub.txt"]
        assert charges == [True]
        # The mock stands in for the single charge inside fetch_raw_file.
        assert budget.links_used == 2
        assert budget.files_used == 1

    def test_fetches_files_in_directory(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data=[
                        {
                            "name": "a.txt",
                            "path": "dir/a.txt",
                            "download_url": "https://raw.githubusercontent.com/a.txt",
                            "type": "file",
                        },
                        {
                            "name": "b.txt",
                            "path": "dir/b.txt",
                            "download_url": "https://raw.githubusercontent.com/b.txt",
                            "type": "file",
                        },
                    ]
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def fake_raw(url, **_kwargs):
            return (
                "content-a" if "a.txt" in url else "content-b" if "b.txt" in url else ""
            )

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)

        result = asyncio.run(client.fetch_directory("owner", "repo", "dir"))
        assert len(result) == 2
        assert ("dir/a.txt", "content-a") in result
        assert ("dir/b.txt", "content-b") in result

    def test_file_without_download_url_falls_back(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data=[
                        {
                            "name": "nodl.txt",
                            "path": "dir/nodl.txt",
                            "download_url": None,
                            "type": "file",
                        },
                    ]
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def fake_fetch_file(*args, **kwargs):
            return "content-from-api"

        monkeypatch.setattr(client, "fetch_file", fake_fetch_file)

        result = asyncio.run(client.fetch_directory("owner", "repo", "dir"))
        assert result == [("dir/nodl.txt", "content-from-api")]

    def test_file_fetch_error_skipped(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data=[
                        {
                            "name": "ok.txt",
                            "path": "dir/ok.txt",
                            "download_url": "https://raw.githubusercontent.com/ok.txt",
                            "type": "file",
                        },
                        {
                            "name": "bad.txt",
                            "path": "dir/bad.txt",
                            "download_url": "https://raw.githubusercontent.com/bad.txt",
                            "type": "file",
                        },
                    ]
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def fake_raw(url, **_kwargs):
            if "bad.txt" in url:
                raise httpx.HTTPStatusError(
                    "bad", request=mock.MagicMock(), response=mock.MagicMock()
                )
            return "ok content"

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)

        result = asyncio.run(client.fetch_directory("owner", "repo", "dir"))
        assert result == [("dir/ok.txt", "ok content")]

    def test_max_files_cap(self, monkeypatch) -> None:
        client = GitHubClient()
        entries = [
            {
                "name": f"f{i}.txt",
                "path": f"f{i}.txt",
                "download_url": f"https://example.com/{i}",
                "type": "file",
            }
            for i in range(10)
        ]
        fc = _FakeClient([_FakeResponse(json_data=entries)])
        _patch_get_client(client, monkeypatch, fc)

        async def fake_raw(url, **_kwargs):
            return "content"

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)

        result = asyncio.run(
            client.fetch_directory("owner", "repo", "dir", max_files=3)
        )
        assert len(result) == 3

    def test_subdirectory_recursion(self, monkeypatch) -> None:
        client = GitHubClient()
        list_root = _FakeResponse(
            json_data=[
                {
                    "name": "root.txt",
                    "path": "root.txt",
                    "download_url": "https://example.com/root",
                    "type": "file",
                },
                {
                    "name": "subdir",
                    "path": "subdir",
                    "download_url": None,
                    "type": "dir",
                },
            ]
        )
        list_sub = _FakeResponse(
            json_data=[
                {
                    "name": "sub_file.txt",
                    "path": "subdir/sub_file.txt",
                    "download_url": "https://example.com/sub",
                    "type": "file",
                },
            ]
        )
        fc = _FakeClient([list_root, list_sub])
        _patch_get_client(client, monkeypatch, fc)

        async def fake_raw(url, **_kwargs):
            return "content"

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)

        result = asyncio.run(client.fetch_directory("owner", "repo", "", max_depth=2))
        assert len(result) == 2
        assert ("root.txt", "content") in result
        assert ("subdir/sub_file.txt", "content") in result

    def test_subdirectory_recursion_exception_handled(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data=[
                        {
                            "name": "subdir",
                            "path": "subdir",
                            "download_url": None,
                            "type": "dir",
                        },
                    ]
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        original_fetch_directory = client.fetch_directory

        async def broken_recursion(*args, **kwargs):
            path_arg = args[2] if len(args) > 2 else ""
            if path_arg == "subdir" or "subdir" in str(path_arg):
                raise ValueError("recursion error")
            return await original_fetch_directory(*args, **kwargs)

        monkeypatch.setattr(client, "fetch_directory", broken_recursion)

        result = asyncio.run(client.fetch_directory("owner", "repo", ""))
        assert result == []

    def test_empty_file_results_not_included(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data=[
                        {
                            "name": "empty.txt",
                            "path": "empty.txt",
                            "download_url": "https://example.com/empty",
                            "type": "file",
                        },
                        {
                            "name": "full.txt",
                            "path": "full.txt",
                            "download_url": "https://example.com/full",
                            "type": "file",
                        },
                    ]
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def fake_raw(url, **_kwargs):
            return "full content" if "full" in url else ""

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)

        result = asyncio.run(client.fetch_directory("owner", "repo", "dir"))
        assert result == [("full.txt", "full content")]

    def test_budget_exhausted_with_dirs(self, monkeypatch) -> None:
        """max_files=0 skips the files *and* the subdirectories of a level."""
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data=[
                        {
                            "name": "file.txt",
                            "path": "dir/file.txt",
                            "download_url": "https://example.com/file",
                            "type": "file",
                        },
                        {
                            "name": "subdir",
                            "path": "dir/subdir",
                            "download_url": None,
                            "type": "dir",
                        },
                    ]
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(
            client.fetch_directory("owner", "repo", "dir", max_files=0)
        )
        assert result == []
        # Only the directory listing was requested — no file/subdir fetches.
        assert fc._call_count == 1

    def test_budget_exhausted_with_dirs_remaining(self, monkeypatch) -> None:
        """remaining_budget <= 0 with dir_entries still present (line 530-537).

        One file + one dir with max_files=1 → file consumes the budget,
        dir is skipped → elif at line 530 triggers.
        """
        client = GitHubClient()
        # Only one response needed: the top-level listing.
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data=[
                        {
                            "name": "file.txt",
                            "path": "file.txt",
                            "download_url": "https://example.com/file",
                            "type": "file",
                        },
                        {
                            "name": "subdir",
                            "path": "subdir",
                            "download_url": None,
                            "type": "dir",
                        },
                    ]
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def fake_raw(url, **_kwargs):
            return "content"

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)

        result = asyncio.run(
            client.fetch_directory("owner", "repo", "dir", max_files=1)
        )
        assert result == [("file.txt", "content")]

    def test_subdir_budget_zero(self, monkeypatch) -> None:
        """sub_budget <= 0 inside _recurse_subdir (line 503-504).

        Two dirs + no files + max_files=1 → budgets = [1, 0].
        The second dir's _recurse_subdir returns [] immediately (sub_budget=0).
        The first dir's recursion needs a second response (empty listing).
        """
        client = GitHubClient()
        fc = _FakeClient(
            [
                # Response 1: top-level list → two dirs, no files
                _FakeResponse(
                    json_data=[
                        {"name": "d1", "path": "d1", "type": "dir"},
                        {"name": "d2", "path": "d2", "type": "dir"},
                    ]
                ),
                # Response 2: first subdir recursion → empty
                _FakeResponse(json_data=[]),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        result = asyncio.run(
            client.fetch_directory("owner", "repo", "dir", max_files=1, max_depth=2)
        )
        assert result == []

    def test_file_without_download_url_fetch_file_raises(self, monkeypatch) -> None:
        """fetch_file raises exception for entry without download_url (lines 438-440)."""
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(
                    json_data=[
                        {
                            "name": "broken.txt",
                            "path": "broken.txt",
                            "download_url": None,
                            "type": "file",
                        },
                    ]
                ),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)

        async def broken_fetch_file(*args, **kwargs):
            raise ValueError("API error")

        monkeypatch.setattr(client, "fetch_file", broken_fetch_file)

        result = asyncio.run(client.fetch_directory("owner", "repo", "dir"))
        assert result == []


# ===================================================================
# fetch_raw_file — zero-attempt edge case
# ===================================================================


class TestFetchRawFileEdge:
    def test_fetch_raw_file_no_attempts(self, monkeypatch) -> None:
        """Patch _RAW_FETCH_ATTEMPTS to 0 so the loop never executes (lines 304-308)."""
        monkeypatch.setattr("src.sources.github._RAW_FETCH_ATTEMPTS", 0)
        client = GitHubClient()
        result = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/f")
        )
        assert result == ""


# ===================================================================
# Integration-style: _request with patched httpx.AsyncClient
# ===================================================================


class TestRequestIntegration:
    def test_request_with_real_client(self, monkeypatch) -> None:
        """Use a patched httpx.AsyncClient to test full request flow."""

        async def _public(_url: str, *, timeout: float = 5.0) -> bool:
            return True

        monkeypatch.setattr("src.sources.github.is_safe_public_url", _public)
        client = GitHubClient()

        class FakeHttpxClient:
            def __init__(self, *args, **kwargs):
                self.base_url = kwargs.get("base_url")
                self.headers = kwargs.get("headers", {})

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                pass

            def stream(self, method, url, **kwargs):
                return _StreamContext(
                    _FakeResponse(json_data={"method": method, "url": url})
                )

        monkeypatch.setattr("src.sources.github.httpx.AsyncClient", FakeHttpxClient)

        result = asyncio.run(client._request("GET", "/repos/o/r/contents/f"))
        assert result == {"method": "GET", "url": "/repos/o/r/contents/f"}


class TestServerErrorRetry:
    """A transient 502/503/504 from the API is retried once with backoff."""

    def test_502_retried_then_succeeds(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(status_code=502),
                _FakeResponse(json_data={"ok": True}),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)
        sleeps: list[float] = []

        async def fake_sleep(secs):
            sleeps.append(secs)

        monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)
        result = asyncio.run(client._request("GET", "/url"))
        assert result == {"ok": True}
        assert len(sleeps) == 1
        assert _SERVER_ERROR_RETRY_DELAY <= sleeps[0] <= _SERVER_ERROR_RETRY_DELAY + 1.0

    def test_502_on_every_attempt_raises(self, monkeypatch) -> None:
        """A 5xx that survives the retry surfaces as HTTPStatusError."""
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(status_code=503),
                _FakeResponse(status_code=503),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)
        with pytest.raises(httpx.HTTPStatusError):
            asyncio.run(client._request("GET", "/url"))

    def test_500_is_not_retried(self, monkeypatch) -> None:
        """Only the transient 502/503/504 set retries; a plain 500 raises."""
        client = GitHubClient()
        fc = _FakeClient(
            [
                _FakeResponse(status_code=500),
            ]
        )
        _patch_get_client(client, monkeypatch, fc)
        with pytest.raises(httpx.HTTPStatusError):
            asyncio.run(client._request("GET", "/url"))


class TestRawClientAuthIsolation:
    """Raw downloads must never carry the API bearer token.

    The raw client is a SEPARATE client on purpose: httpx merges client-level
    headers with per-request ones, so routing raw fetches through the API
    client would send ``Authorization: Bearer <token>`` to
    raw.githubusercontent.com.
    """

    def test_raw_request_carries_no_authorization(self, monkeypatch) -> None:
        client = GitHubClient(token="tok123")
        seen: dict[str, object] = {}

        class _RecordingResponse:
            status_code = 200

            def raise_for_status(self) -> None:
                return None

            async def aiter_bytes(self):
                yield b"content"

        class _RecordingCtx:
            async def __aenter__(self):
                return _RecordingResponse()

            async def __aexit__(self, *exc):
                return False

        class _RecordingRawClient:
            def stream(self, method: str, url: str, **kwargs):
                seen["headers"] = dict(kwargs.get("headers") or {})

                class _Resp:
                    status_code = 200

                    def raise_for_status(self) -> None:
                        return None

                    async def aiter_bytes(self):
                        yield b"content"

                class _StreamCtx:
                    async def __aenter__(self):
                        return _Resp()

                    async def __aexit__(self, *exc):
                        return False

                return _StreamCtx()

        recording = _RecordingRawClient()

        async def fake_get_raw():
            return recording

        monkeypatch.setattr(client, "_get_raw_client", fake_get_raw)

        async def _fake_read(response, *, max_bytes: int):
            return "content"

        monkeypatch.setattr(
            "src.sources.github.read_limited_text",
            _fake_read,
        )
        body = asyncio.run(
            client.fetch_raw_file("https://raw.githubusercontent.com/o/r/main/f.txt")
        )
        assert body == "content"
        headers = seen["headers"]
        assert isinstance(headers, dict)
        assert "Authorization" not in headers
        assert headers.get("User-Agent") == client.USER_AGENT

    def test_raw_client_is_reused_across_attempts(self, monkeypatch) -> None:
        """The raw client is created once, not per attempt/file."""
        client = GitHubClient()
        built: list[object] = []

        class _NoopClient:
            async def aclose(self) -> None:
                return None

        original = httpx.AsyncClient

        def counting_client(**kwargs):
            c = original(**kwargs)
            built.append(c)
            return c

        monkeypatch.setattr("src.sources.github.httpx.AsyncClient", counting_client)

        async def scenario():
            c1 = await client._get_raw_client()
            c2 = await client._get_raw_client()
            assert c1 is c2
            await client.aclose()
            c3 = await client._get_raw_client()
            assert c3 is not c1

        asyncio.run(scenario())
        assert len(built) == 2


class TestStreamingAndBudgetEdges:
    def test_retry_after_rejects_hostile_numeric_delay(self) -> None:
        with pytest.raises(GitHubRateLimitError, match=">300s cap"):
            _retry_after_delay("301", 1.0)
        assert _retry_after_delay("-10", 1.0) == 0.0
        assert _retry_after_delay(None, 2.5) == 2.5

    def test_buffered_api_body_over_limit_is_rejected(self, monkeypatch) -> None:
        class _BufferedResponse:
            status_code = 200
            headers: dict[str, str] = {}
            content = b"1234"

        monkeypatch.setattr("src.sources.github.MAX_API_RESPONSE_BYTES", 3)
        with pytest.raises(ValueError, match="too large"):
            GitHubClient._check_response_size(_BufferedResponse(), "https://api/x")

    def test_api_body_fallback_decodes_buffered_content(self, monkeypatch) -> None:
        class _BufferedResponse:
            status_code = 200
            headers: dict[str, str] = {}
            content = b'{"ok":true}'
            encoding = "utf-8"

        async def missing_reader(*_args, **_kwargs):
            raise AttributeError("streaming unavailable")

        monkeypatch.setattr("src.sources.github.read_limited_text", missing_reader)
        result = asyncio.run(
            GitHubClient()._read_api_response(_BufferedResponse(), "/x")
        )
        assert result.body == '{"ok":true}'

    def test_api_body_fallback_rejects_nonbytes_content(self, monkeypatch) -> None:
        class _BufferedResponse:
            status_code = 200
            headers: dict[str, str] = {}
            content = "not-bytes"
            encoding = "utf-8"

        async def missing_reader(*_args, **_kwargs):
            raise AttributeError("streaming unavailable")

        monkeypatch.setattr("src.sources.github.read_limited_text", missing_reader)
        with pytest.raises(TypeError, match="no readable body"):
            asyncio.run(GitHubClient()._read_api_response(_BufferedResponse(), "/x"))

    def test_api_body_fallback_rejects_buffered_over_limit(self, monkeypatch) -> None:
        class _BufferedResponse:
            status_code = 200
            headers: dict[str, str] = {}
            content = b"1234"
            encoding = "utf-8"

        async def missing_reader(*_args, **_kwargs):
            raise AttributeError("streaming unavailable")

        monkeypatch.setattr("src.sources.github.MAX_API_RESPONSE_BYTES", 3)
        monkeypatch.setattr("src.sources.github.read_limited_text", missing_reader)
        client = GitHubClient()
        monkeypatch.setattr(client, "_check_response_size", lambda *_args: None)
        with pytest.raises(ValueError, match="too large"):
            asyncio.run(client._read_api_response(_BufferedResponse(), "/x"))

    def test_api_body_none_is_reported(self, monkeypatch) -> None:
        class _Response:
            status_code = 200
            headers: dict[str, str] = {}
            content = b"unused"
            encoding = "utf-8"

        async def oversized_reader(*_args, **_kwargs):
            return None

        monkeypatch.setattr("src.sources.github.read_limited_text", oversized_reader)
        with pytest.raises(ValueError, match="too large"):
            asyncio.run(GitHubClient()._read_api_response(_Response(), "/x"))

    def test_request_rejects_missing_successful_body(self, monkeypatch) -> None:
        client = GitHubClient()

        async def get_client():
            return mock.MagicMock()

        async def request_once(_client, _method, _url, _params, _timeout=None):
            return _APIResult(200, {}, None)

        monkeypatch.setattr(client, "_get_client", get_client)
        monkeypatch.setattr(client, "_request_once", request_once)
        with pytest.raises(ValueError, match="too large"):
            asyncio.run(client._request("GET", "/x"))

    def test_base64_file_fetch_respects_budget(self, monkeypatch) -> None:
        client = GitHubClient()
        payload = base64.b64encode(b"vless://one").decode("ascii")

        async def request(*_args, **_kwargs):
            return {"content": payload, "encoding": "base64"}

        monkeypatch.setattr(client, "_request", request)
        budget = SourceBudget(max_bytes=1)
        assert asyncio.run(client.fetch_file("o", "r", "f.txt", budget=budget)) == ""
        # Spent, not merely refused: the Contents API payload is one of the two
        # charge sites a directory crawl goes through, and a refusal that moved
        # no counter left the crawl downloading bodies it would discard.
        assert budget.exhausted is True

    def test_rate_limit_raw_fallback_forwards_budget(self, monkeypatch) -> None:
        client = GitHubClient()
        seen: dict[str, object] = {}

        async def limited(*_args, **_kwargs):
            raise GitHubRateLimitError("limited")

        async def raw(url, *, budget=None, count_subscription_links=False, **_kwargs):
            seen["budget"] = budget
            seen["count_subscription_links"] = count_subscription_links
            return "raw"

        monkeypatch.setattr(client, "_request", limited)
        monkeypatch.setattr(client, "fetch_raw_file", raw)
        budget = SourceBudget(max_bytes=100)
        result = asyncio.run(client.fetch_file("o", "r", "f.txt", budget=budget))
        assert result == "raw"
        assert seen["budget"] is budget
        assert seen["count_subscription_links"] is True

    def test_a_rejected_charge_stops_the_directory_crawl(
        self, monkeypatch, caplog
    ) -> None:
        """One refused file must end the crawl, not just that file.

        A rejected charge moved no counter, so ``fetch_directory`` recursed into
        the remaining subdirectories and every listing pulled another body the
        byte ceiling refused again — the whole directory's worth of traffic for
        nothing. With the source budget spent, the recursion stops before it
        lists anything.
        """
        client = GitHubClient()
        budget = SourceBudget(max_bytes=1, max_links=100, max_files=100)
        listed: list[str] = []

        async def list_repo_contents(owner, repo, path, branch="main", **_kwargs):
            listed.append(str(path))
            if path == "root":
                return [
                    {
                        "name": "big.txt",
                        "path": "root/big.txt",
                        "type": "file",
                        "download_url": (
                            "https://raw.githubusercontent.com/o/r/main/big.txt"
                        ),
                    },
                    {"name": "more", "path": "root/more", "type": "dir"},
                ]
            raise AssertionError(f"{path!r} must not be listed: the budget is spent")

        monkeypatch.setattr(client, "list_repo_contents", list_repo_contents)
        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _raw_client(lambda url: _FakeResponse(text_data="a body too large")),
        )

        result = asyncio.run(
            client.fetch_directory("o", "r", "root", max_files=10, budget=budget)
        )

        assert result == []
        assert listed == ["root"]
        assert budget.exhausted is True
        assert "exceeded the source fetch budget" in caplog.text

    def test_directory_stops_before_listing_when_budget_exhausted(
        self, monkeypatch
    ) -> None:
        client = GitHubClient()
        budget = SourceBudget(max_files=1)
        assert budget.charge_files(1)

        async def unexpected(*_args, **_kwargs):
            raise AssertionError("directory listing must not run")

        monkeypatch.setattr(client, "list_repo_contents", unexpected)
        assert asyncio.run(client.fetch_directory("o", "r", "dir", budget=budget)) == []

    def test_directory_budget_limit_reaches_file_fetchers(self, monkeypatch) -> None:
        client = GitHubClient()
        budget = SourceBudget(max_files=2)
        entries = [
            {
                "name": "api.txt",
                "path": "api.txt",
                "type": "file",
                "download_url": None,
            },
            {
                "name": "raw.txt",
                "path": "raw.txt",
                "type": "file",
                "download_url": "https://raw.githubusercontent.com/raw.txt",
            },
        ]
        seen: list[tuple[str, object]] = []

        async def listing(*_args, **_kwargs):
            return entries

        async def file(*_args, **kwargs):
            seen.append(("file", kwargs.get("budget")))
            return "api"

        async def raw(_url, *, budget=None, **_kwargs):
            seen.append(("raw", budget))
            return "raw"

        monkeypatch.setattr(client, "list_repo_contents", listing)
        monkeypatch.setattr(client, "fetch_file", file)
        monkeypatch.setattr(client, "fetch_raw_file", raw)
        result = asyncio.run(
            client.fetch_directory("o", "r", "dir", max_files=2, budget=budget)
        )
        assert result == [("api.txt", "api"), ("raw.txt", "raw")]
        assert seen == [("file", budget), ("raw", budget)]

    def test_directory_zero_budget_skips_files(self, monkeypatch) -> None:
        client = GitHubClient()
        budget = SourceBudget(max_files=0)

        async def listing(*_args, **_kwargs):
            return [
                {
                    "name": "f.txt",
                    "path": "f.txt",
                    "type": "file",
                    "download_url": "https://raw.githubusercontent.com/f.txt",
                }
            ]

        async def raw(*_args, **_kwargs):
            raise AssertionError("raw fetch must not run")

        monkeypatch.setattr(client, "list_repo_contents", listing)
        monkeypatch.setattr(client, "fetch_raw_file", raw)
        assert (
            asyncio.run(
                client.fetch_directory("o", "r", "dir", max_files=10, budget=budget)
            )
            == []
        )

    def test_budgeted_directory_recursion_forwards_budget(self, monkeypatch) -> None:
        client = GitHubClient()
        budget = SourceBudget(max_files=2)
        listings = [
            [{"name": "sub", "path": "sub", "type": "dir"}],
            [
                {
                    "name": "f.txt",
                    "path": "sub/f.txt",
                    "type": "file",
                    "download_url": None,
                }
            ],
        ]

        async def listing(*_args, **_kwargs):
            return listings.pop(0)

        async def file(*_args, **kwargs):
            assert kwargs["budget"] is budget
            return "content"

        monkeypatch.setattr(client, "list_repo_contents", listing)
        monkeypatch.setattr(client, "fetch_file", file)
        assert asyncio.run(
            client.fetch_directory("o", "r", "root", max_depth=2, budget=budget)
        ) == [("sub/f.txt", "content")]

    def test_download_url_fallback_forwards_budget(self, monkeypatch) -> None:
        client = GitHubClient()
        seen: dict[str, object] = {}

        async def request(*_args, **_kwargs):
            return {"download_url": "https://raw.githubusercontent.com/o/r/main/f.txt"}

        async def raw(url, *, budget=None, count_subscription_links=False, **_kwargs):
            seen["budget"] = budget
            seen["count_subscription_links"] = count_subscription_links
            return "raw-content"

        monkeypatch.setattr(client, "_request", request)
        monkeypatch.setattr(client, "fetch_raw_file", raw)
        budget = SourceBudget(max_bytes=100)
        assert (
            asyncio.run(client.fetch_file("o", "r", "f.txt", budget=budget))
            == "raw-content"
        )
        assert seen == {"budget": budget, "count_subscription_links": True}


def _recording_client(
    calls: list[dict],
    responses: list[_FakeResponse] | None = None,
) -> _FakeClient:
    """A :class:`_FakeClient` that records the kwargs of every ``stream()``."""
    fc = _FakeClient(responses or [_FakeResponse(json_data={})])
    original = fc.stream

    def stream(method, url, **kwargs):
        calls.append({"method": method, "url": url, **kwargs})
        return original(method, url, **kwargs)

    fc.stream = stream  # type: ignore[method-assign]
    return fc


class _ScriptedClient:
    """API-client stand-in replaying a fixed script of responses/errors.

    Each script item is either a :class:`_FakeResponse` to serve or an
    exception instance to raise — a raised one stands in for a request lost in
    transport, exactly where httpx would raise it.
    """

    def __init__(self, script: list[object]) -> None:
        self._items = iter(script)
        self.calls: list[dict] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    def stream(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, **kwargs})
        item = next(self._items)
        if isinstance(item, BaseException):
            raise item
        return _StreamContext(item)  # type: ignore[arg-type]

    @property
    def served(self) -> int:
        return len(self.calls)


def _json_response(payload: object) -> _FakeResponse:
    return _FakeResponse(json_data=payload)


def _no_sleep(monkeypatch) -> list[float]:
    """Replace the client's sleeps; return the list the delays land in."""
    slept: list[float] = []

    async def fake_sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr("src.sources.github.asyncio.sleep", fake_sleep)
    return slept


class TestPerSourceOperationScope:
    """``timeout``/``attempts`` are documented per source; they must arrive.

    They reached the raw-download path but never the shared API client, so a
    ``raw``/``subscription`` source configured with ``timeout: 10`` still ran
    its Contents API calls on the client's own default. The scope is applied
    per REQUEST (httpx accepts a per-request timeout) and as a bounded replay
    budget — never by rebuilding or reconfiguring the shared client, which
    every concurrently-fetched source shares.
    """

    def test_contents_request_carries_the_per_source_timeout(self, monkeypatch) -> None:
        client = GitHubClient()
        calls: list[dict] = []
        _patch_get_client(client, monkeypatch, _recording_client(calls))

        asyncio.run(client.fetch_file("o", "r", "f.txt", timeout=7.0, attempts=1))
        assert calls[0]["timeout"] == 7.0

    def test_no_override_leaves_the_client_timeout_alone(self, monkeypatch) -> None:
        """An explicit ``timeout=None`` must not DISABLE the client timeout.

        httpx reads a per-request ``timeout=None`` as "no timeout at all", so
        the override is left out of the request instead of being passed through.
        """
        client = GitHubClient()
        calls: list[dict] = []
        _patch_get_client(client, monkeypatch, _recording_client(calls))

        asyncio.run(client.fetch_file("o", "r", "f.txt"))
        assert "timeout" not in calls[0]

    def test_directory_listing_inherits_the_scope(self, monkeypatch) -> None:
        client = GitHubClient()
        calls: list[dict] = []
        _patch_get_client(client, monkeypatch, _recording_client(calls))

        asyncio.run(
            client.list_repo_contents("o", "r", "dir", "main", timeout=11.0, attempts=2)
        )
        assert calls[0]["timeout"] == 11.0

    def test_tree_fallback_inherits_the_scope(self, monkeypatch) -> None:
        client = GitHubClient()
        calls: list[dict] = []
        _patch_get_client(
            client,
            monkeypatch,
            _recording_client(
                calls,
                [
                    _FakeResponse(
                        json_data=[{"name": "f", "type": "file"}] * 1000,
                    ),
                    _FakeResponse(json_data={"tree": []}),
                ],
            ),
        )

        asyncio.run(
            client.list_repo_contents("o", "r", "dir", "main", timeout=13.0, attempts=1)
        )
        # The first request is the Contents listing, the second the recursive
        # Trees API fallback it triggers at the 1000-entry cap.
        assert [call["timeout"] for call in calls[:2]] == [13.0, 13.0]

    def test_raw_fallback_inherits_the_scope(self, monkeypatch) -> None:
        client = GitHubClient()
        seen: dict[str, object] = {}

        async def request(*_args, **_kwargs):
            raise GitHubRateLimitError("limited")

        async def raw(url, *, timeout=None, attempts=None, **_kwargs):
            seen["timeout"] = timeout
            seen["attempts"] = attempts
            return "raw"

        monkeypatch.setattr(client, "_request", request)
        monkeypatch.setattr(client, "fetch_raw_file", raw)
        result = asyncio.run(
            client.fetch_file("o", "r", "f.txt", timeout=5.0, attempts=2)
        )
        assert result == "raw"
        assert seen == {"timeout": 5.0, "attempts": 2}

    def test_download_url_fallback_keeps_the_scope_without_a_budget(
        self, monkeypatch
    ) -> None:
        """The scope must not depend on whether a budget was supplied."""
        client = GitHubClient()
        seen: dict[str, object] = {}

        async def request(*_args, **_kwargs):
            return {"download_url": "https://raw.githubusercontent.com/o/r/main/f.txt"}

        async def raw(
            url,
            *,
            timeout=None,
            attempts=None,
            count_subscription_links=False,
            **_kw,
        ):
            seen["timeout"] = timeout
            seen["attempts"] = attempts
            seen["count_subscription_links"] = count_subscription_links
            return "raw"

        monkeypatch.setattr(client, "_request", request)
        monkeypatch.setattr(client, "fetch_raw_file", raw)
        result = asyncio.run(
            client.fetch_file("o", "r", "f.txt", timeout=6.0, attempts=4)
        )
        assert result == "raw"
        assert seen == {
            "timeout": 6.0,
            "attempts": 4,
            "count_subscription_links": True,
        }

    def test_bad_scope_values_degrade_to_the_defaults(self, monkeypatch) -> None:
        """A junk knob must fall back, never raise or hang the worker."""
        client = GitHubClient()
        calls: list[dict] = []
        _patch_get_client(client, monkeypatch, _recording_client(calls))

        asyncio.run(
            client.fetch_file(
                "o",
                "r",
                "f.txt",
                # inf would be an unbounded asyncio.timeout; the string is
                # not an int at all.
                timeout=math.inf,
                attempts="soon",
            )
        )
        # Both junk knobs degraded: the request carries the shared 30s default
        # explicitly rather than an unbounded budget.
        assert calls[0]["timeout"] == client._timeout
        assert math.isfinite(calls[0]["timeout"])


class TestApiTransportRetry:
    """``_request`` re-issues a request lost to the network, within budget."""

    def test_transport_error_is_retried_then_succeeds(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _ScriptedClient(
            [httpx.ConnectError("connection reset"), _json_response({"ok": True})],
        )
        _patch_get_client(client, monkeypatch, fc)
        _no_sleep(monkeypatch)

        assert asyncio.run(client._request("GET", "/repos/o/r/contents")) == {
            "ok": True
        }
        assert fc.served == 2

    def test_transport_error_on_every_attempt_raises(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _ScriptedClient(
            [httpx.ReadTimeout("no answer") for _ in range(2)],
        )
        _patch_get_client(client, monkeypatch, fc)
        _no_sleep(monkeypatch)

        with pytest.raises(httpx.ReadTimeout):
            asyncio.run(client._request("GET", "/x", attempts=2))
        assert fc.served == 2

    def test_attempts_bound_the_replay_count(self, monkeypatch) -> None:
        client = GitHubClient()
        fc = _ScriptedClient([httpx.ConnectError("down") for _ in range(5)])
        _patch_get_client(client, monkeypatch, fc)
        _no_sleep(monkeypatch)

        with pytest.raises(httpx.ConnectError):
            asyncio.run(client._request("GET", "/x", attempts=1))
        assert fc.served == 1

    def test_absurd_attempts_are_capped(self, monkeypatch) -> None:
        """A config asking for 10k replays gets the hard ceiling, not 10k."""
        client = GitHubClient()
        fc = _ScriptedClient([httpx.ConnectError("down") for _ in range(20)])
        _patch_get_client(client, monkeypatch, fc)
        _no_sleep(monkeypatch)

        with pytest.raises(httpx.ConnectError):
            asyncio.run(client._request("GET", "/x", attempts=10_000))
        assert fc.served == 10

    def test_permanent_request_error_is_never_replayed(self, monkeypatch) -> None:
        """A malformed request cannot be fixed by asking again."""
        client = GitHubClient()
        fc = _ScriptedClient([httpx.InvalidURL("nonsense") for _ in range(5)])
        _patch_get_client(client, monkeypatch, fc)
        _no_sleep(monkeypatch)

        with pytest.raises(httpx.InvalidURL):
            asyncio.run(client._request("GET", "/x", attempts=5))
        assert fc.served == 1

    def test_non_idempotent_method_is_not_replayed(self, monkeypatch) -> None:
        """Only verbs whose replay is a no-op may be re-issued blindly."""
        client = GitHubClient()
        fc = _ScriptedClient([httpx.ConnectError("down") for _ in range(5)])
        _patch_get_client(client, monkeypatch, fc)
        _no_sleep(monkeypatch)

        with pytest.raises(httpx.ConnectError):
            asyncio.run(client._request("POST", "/x", attempts=4))
        assert fc.served == 1

    def test_retry_never_double_charges_the_source_budget(self, monkeypatch) -> None:
        """The replay is transport-level: the charge still happens once, in
        the caller, after a body is finally in hand."""
        client = GitHubClient()
        budget = SourceBudget(max_bytes=1000, max_files=10)
        payload = base64.b64encode(b"vless://one").decode("ascii")
        fc = _ScriptedClient(
            [
                httpx.ConnectError("connection reset"),
                _json_response({"content": payload, "encoding": "base64"}),
            ],
        )
        _patch_get_client(client, monkeypatch, fc)
        _no_sleep(monkeypatch)

        result = asyncio.run(client.fetch_file("o", "r", "f.txt", budget=budget))
        assert result == "vless://one"
        assert fc.served == 2
        assert budget.files_used == 1
        assert budget.links_used == 1
        assert budget.bytes_used == len("vless://one")

    def test_retry_stays_inside_the_wall_clock_budget(self, monkeypatch) -> None:
        """No backoff is slept when it would not fit before the deadline.

        Real sleeps here on purpose: the point is that the ~2s first backoff is
        never started against a 0.04s budget, so the caller is not made to wait
        for a retry that was going to be cancelled anyway.
        """
        client = GitHubClient(timeout=0.01)
        fc = _ScriptedClient([httpx.ConnectError("down") for _ in range(5)])
        _patch_get_client(client, monkeypatch, fc)

        started = time.monotonic()
        with pytest.raises(httpx.ConnectError):
            asyncio.run(client._request("GET", "/x", attempts=3))
        assert fc.served == 1
        assert time.monotonic() - started < 1.0

    def test_status_retry_inside_an_attempt_is_unchanged(self, monkeypatch) -> None:
        """``attempts`` bounds the transport replays, not the 5xx retry.

        The single 502/503/504 retry is pre-existing behaviour and stays
        available even with ``attempts: 1``; a transport failure, by contrast,
        ends the request right there.
        """
        client = GitHubClient()
        fc = _ScriptedClient(
            [
                _FakeResponse(status_code=503),
                _json_response({"ok": True}),
                httpx.ConnectError("reset"),
            ],
        )
        _patch_get_client(client, monkeypatch, fc)
        _no_sleep(monkeypatch)

        assert asyncio.run(client._request("GET", "/x", attempts=1)) == {"ok": True}
        assert fc.served == 2

        with pytest.raises(httpx.ConnectError):
            asyncio.run(client._request("GET", "/x", attempts=1))
        assert fc.served == 3


class TestRawWallClockBudget:
    """The raw attempt budget must cover connect and headers, not just the body.

    It used to wrap ``read_limited_text`` only, so a host that accepted the
    connection and then held it — never sending headers, or dripping them one
    byte at a time under the per-read timeout — kept the attempt alive for
    good.
    """

    def test_hang_before_headers_is_cut_off(self, monkeypatch) -> None:
        client = GitHubClient()
        served = {"count": 0}

        class _SlowStream:
            async def __aenter__(self):
                served["count"] += 1
                # Stands in for a connect/TLS handshake that never finishes.
                await asyncio.sleep(30)
                raise AssertionError("unreachable")

            async def __aexit__(self, *exc):
                return False

        class _SlowClient:
            def __init__(self, *args, **kwargs) -> None:
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return None

            def stream(self, method, url, **kwargs):
                return _SlowStream()

        monkeypatch.setattr(
            "src.sources.github.httpx.AsyncClient",
            _SlowClient,
        )

        started = time.monotonic()
        result = asyncio.run(
            client.fetch_raw_file(
                "https://raw.githubusercontent.com/o/r/main/f.txt",
                timeout=0.05,
                attempts=2,
            )
        )
        elapsed = time.monotonic() - started
        assert result == ""
        # Two attempts, each cut off at 0.05 * 4 = 0.2s instead of 30s.
        assert served["count"] == 2
        assert elapsed < 5.0

    def test_hang_during_headers_is_cut_off(self, monkeypatch) -> None:
        client = GitHubClient()
        served = {"count": 0}

        class _DripStream:
            async def __aenter__(self):
                served["count"] += 1
                for _ in range(1000):
                    await asyncio.sleep(0.05)
                raise AssertionError("unreachable")

            async def __aexit__(self, *exc):
                return False

        class _DripClient:
            def __init__(self, *args, **kwargs) -> None:
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return None

            def stream(self, method, url, **kwargs):
                return _DripStream()

        monkeypatch.setattr("src.sources.github.httpx.AsyncClient", _DripClient)

        started = time.monotonic()
        result = asyncio.run(
            client.fetch_raw_file(
                "https://raw.githubusercontent.com/o/r/main/f.txt",
                timeout=0.05,
                attempts=1,
            )
        )
        assert result == ""
        assert served["count"] == 1
        assert time.monotonic() - started < 5.0


class TestAuditFixesGithubHardening:
    def test_bounded_timeout_rejects_bool(self) -> None:
        from src.sources.github import _bounded_attempts, _bounded_timeout

        assert _bounded_timeout(True, 30.0) == 30.0
        assert _bounded_timeout(False, 30.0) == 30.0
        assert _bounded_attempts(True, 3) == 3
        assert _bounded_attempts(False, 3) == 3

    def test_client_init_coerces_bad_timeout_and_concurrency(self) -> None:
        client = GitHubClient(timeout=True, max_concurrent_api=True)  # type: ignore[arg-type]
        assert client._timeout == 30.0
        assert client._api_semaphore._value == 10
        bad = GitHubClient(timeout=float("inf"), max_concurrent_api="x")  # type: ignore[arg-type]
        assert bad._timeout == 30.0
        assert bad._api_semaphore._value == 10

    def test_decoded_bound_ignores_trailing_newline(self) -> None:
        body = b"x" * 128
        payload = base64.b64encode(body).decode("ascii")
        wrapped = "\n".join(payload[i : i + 60] for i in range(0, len(payload), 60))
        assert _base64_decoded_size_bound(payload) == 128
        assert _base64_decoded_size_bound(wrapped + "\n") == 128
        assert _base64_decoded_size_bound(wrapped + "\r\n") == 128

    def test_owner_repo_branch_traversal_rejected(self) -> None:
        with pytest.raises(ValueError, match="unsafe GitHub owner"):
            _contents_url("..", "repo", "f.txt")
        with pytest.raises(ValueError, match="unsafe GitHub repo"):
            _contents_url("owner", "../x", "f.txt")
        with pytest.raises(ValueError, match="unsafe GitHub branch"):
            _raw_url("o", "r", "..", "f.txt")
        with pytest.raises(ValueError, match="unsafe GitHub branch"):
            _raw_url("o", "r", "", "f.txt")
        # Leading/trailing slashes are normalized, not a traversal.
        assert _raw_url("o", "r", "/main/", "f.txt").endswith("/main/f.txt")

    def test_transitive_budget_chain_is_charged(self) -> None:
        run = SourceBudget(max_bytes=10)
        mid = SourceBudget(max_bytes=10, global_budget=run)
        leaf = SourceBudget(max_bytes=10, global_budget=mid)
        assert leaf.charge(byte_count=6) is True
        assert run.bytes_used == 6
        assert mid.bytes_used == 6
        assert leaf.bytes_used == 6
        # A cycle must not hang the accounting.
        run.global_budget = leaf  # type: ignore[assignment]
        assert leaf.remaining_bytes == 4

    def test_buffered_fallback_handles_unknown_encoding(self, monkeypatch) -> None:
        class _BufferedResponse:
            status_code = 200
            headers: dict[str, str] = {}
            content = b"hello"
            encoding = "not-a-codec"

        async def missing_reader(*_args, **_kwargs):
            raise AttributeError("streaming unavailable")

        monkeypatch.setattr("src.sources.github.read_limited_text", missing_reader)
        result = asyncio.run(
            GitHubClient()._read_api_response(_BufferedResponse(), "/x")
        )
        assert result.body == "hello"

    def test_strict_base64_rejects_junk_but_keeps_wrapped(self, monkeypatch) -> None:
        client = GitHubClient()
        good = base64.b64encode(b"hello world").decode("ascii")
        wrapped = "\n".join(good[i : i + 4] for i in range(0, len(good), 4))
        fc = _FakeClient(
            [_FakeResponse(json_data={"content": wrapped, "encoding": "base64"})]
        )
        _patch_get_client(client, monkeypatch, fc)
        assert asyncio.run(client.fetch_file("o", "r", "f.txt")) == "hello world"

        junk = _FakeClient(
            [
                _FakeResponse(
                    json_data={
                        "content": "abcd!!!!",
                        "encoding": "base64",
                        "download_url": (
                            "https://raw.githubusercontent.com/o/r/main/f.txt"
                        ),
                    }
                )
            ]
        )
        _patch_get_client(client, monkeypatch, junk)

        async def fake_raw(url, **_kwargs):
            return "fallback"

        monkeypatch.setattr(client, "fetch_raw_file", fake_raw)
        assert asyncio.run(client.fetch_file("o", "r", "f.txt")) == "fallback"
