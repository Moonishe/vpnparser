"""Async GitHub API client for fetching files from repos.

Wraps the GitHub Contents API (https://docs.github.com/rest/repos/contents).
Handles authentication, rate limits, and 404s gracefully.

GitHub Enterprise is out of scope: ``api_base`` accepts only the official
``https://api.github.com`` origin, while raw downloads are pinned to
``_TRUSTED_RAW_HOSTS`` (a fixed literal), which is the entire SSRF guard for
that path.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import json
import logging
import math
import random
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote, urlparse, urlsplit

import httpx

from src.utils.http import read_limited_text, response_content_length
from src.utils.net import PinnedAsyncTransport, is_safe_public_url, redact_proxy_url

logger = logging.getLogger(__name__)

# Seconds to wait when primary rate limit is exhausted (fallback, normally
# derived from X-RateLimit-Reset header).
_DEFAULT_RATELIMIT_WAIT = 60.0

#: Pause before the single 5xx retry (see ``_request``).
_SERVER_ERROR_RETRY_DELAY = 2.0
_TRUSTED_RAW_HOSTS = {"raw.githubusercontent.com"}
_RAW_FETCH_ATTEMPTS = 3
_GITHUB_API_ORIGIN = "https://api.github.com"


def _normalize_github_api_base(api_base: str) -> str:
    if not isinstance(api_base, str) or not api_base or api_base != api_base.strip():
        raise ValueError("GitHub api_base must be exactly https://api.github.com.")
    if any(char in api_base for char in "\r\n\\") or "?" in api_base or "#" in api_base:
        raise ValueError("GitHub api_base must be exactly https://api.github.com.")
    try:
        parts = urlsplit(api_base)
        hostname = parts.hostname
        port = parts.port
        username = parts.username
        password = parts.password
    except ValueError as exc:
        raise ValueError(
            "GitHub api_base must be exactly https://api.github.com."
        ) from exc
    if parts.scheme.lower() != "https":
        raise ValueError(f"GitHub api_base must use https, got {parts.scheme!r}")
    if (
        hostname is None
        or hostname.lower() != "api.github.com"
        or parts.path not in {"", "/"}
        or parts.query
        or parts.fragment
        or username is not None
        or password is not None
        or "@" in parts.netloc
        or port not in (None, 443)
    ):
        raise ValueError(
            "GitHub api_base must be exactly https://api.github.com; "
            "refusing non-public or lookalike endpoints."
        )
    return _GITHUB_API_ORIGIN


#: A single Contents API directory listing is capped at 1000 entries with no
#: pagination endpoint; directories beyond that are only fully visible through
#: the Git Trees API (see ``_list_repo_tree``).
_CONTENTS_LISTING_LIMIT = 1000

#: Statuses worth retrying on a raw download: the raw host throttles bursts
#: with 429, and 5xx are transient by definition.
_RETRIABLE_RAW_STATUSES = frozenset({429, 500, 502, 503, 504})

#: The subset worth a *single* retry on the API path. 500 is left out on
#: purpose: GitHub answers a genuine server fault with it, so re-asking only
#: doubles the latency of a request that will fail the same way.
_RETRIABLE_API_STATUSES = frozenset({502, 503, 504})

#: Methods whose replay is side-effect free. Every call this client makes is a
#: GET, but the transport-retry loop keys off the verb so a future mutating
#: call can never be re-issued blindly.
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: httpx errors a replay can never fix — the request itself is unusable, so
#: retrying only burns the caller's budget.
_PERMANENT_REQUEST_ERRORS = (httpx.InvalidURL, httpx.UnsupportedProtocol)

#: Default number of attempts for one API request when a source sets no
#: ``attempts`` of its own. Mirrors :data:`_RAW_FETCH_ATTEMPTS`.
_DEFAULT_API_ATTEMPTS = 3

#: Ceiling on a per-source ``attempts`` override, for the API and the raw path
#: alike. The shipped source configs are external input; without a cap one
#: entry could ask for a thousand replays of a failing request.
_MAX_SOURCE_ATTEMPTS = 10

#: Wall-clock budget of one API request as a multiple of its per-operation
#: ``timeout``: retries, the rate-limit wait and every backoff happen inside
#: it, so a source cannot multiply its own timeout by its attempt count.
_REQUEST_BUDGET_FACTOR = 4

#: Upper bound on a honoured ``Retry-After``, so a hostile header cannot park
#: the pipeline for hours.
_MAX_RETRY_AFTER = 30.0

#: Hard cap on a single raw file. ``max_files``/``max_concurrent_urls`` multiply
#: whatever one download costs, so an oversized blob must not travel further
#: into the parsers (the httpx timeout bounds idle time, not volume). Enforced
#: while streaming, so an oversized body is never fully buffered.
MAX_RAW_FILE_BYTES = 12 * 1024 * 1024
MAX_API_RESPONSE_BYTES = 10 * 1024 * 1024

#: Statuses treated as a refusal in fetch_raw_file: the trusted-host allow-list
#: below is the whole SSRF guard for raw downloads, and a redirect destination
#: cannot be re-validated against it without re-entering the fetch path, so raw
#: redirects are rejected rather than followed. (GitHub Enterprise is out of
#: scope: its raw host would have to join _TRUSTED_RAW_HOSTS, which is
#: deliberately a fixed literal.) 300/305/306 are included for completeness
#: (httpx would otherwise treat them as a normal body); 304 (Not Modified)
#: is deliberately excluded — it is not a redirect.
_RAW_REDIRECT_STATUSES = frozenset({300, 301, 302, 303, 305, 306, 307, 308})

_SOURCE_LINK_RE = re.compile(
    r"(?i)(?:vmess|vless|trojan|ss|hysteria2|hy2|tuic|shadowtls|anytls|wireguard)://"
)


class SourceBudget:
    def __init__(
        self,
        *,
        max_bytes: int | None = None,
        max_links: int | None = None,
        max_files: int | None = None,
        bytes_used: int = 0,
        links_used: int = 0,
        files_used: int = 0,
        global_budget: SourceBudget | None = None,
    ) -> None:
        if max_bytes is not None and max_bytes < 0:
            raise ValueError("max_bytes must be non-negative")
        if max_links is not None and max_links < 0:
            raise ValueError("max_links must be non-negative")
        if max_files is not None and max_files < 0:
            raise ValueError("max_files must be non-negative")
        if bytes_used < 0 or links_used < 0 or files_used < 0:
            raise ValueError("budget usage must be non-negative")
        if global_budget is self:
            raise ValueError("a budget cannot share itself")
        self.max_bytes = max_bytes
        self.max_links = max_links
        self.max_files = max_files
        self.bytes_used = bytes_used
        self.links_used = links_used
        self.files_used = files_used
        self.global_budget = global_budget

    def _targets(self) -> tuple[SourceBudget, ...]:
        seen: set[int] = set()
        chain: list[SourceBudget] = []
        current: SourceBudget | None = self
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            chain.append(current)
            current = current.global_budget
        return tuple(chain)

    @property
    def remaining_bytes(self) -> int | None:
        remaining = [
            max(0, target.max_bytes - target.bytes_used)
            for target in self._targets()
            if target.max_bytes is not None
        ]
        return min(remaining) if remaining else None

    @property
    def remaining_links(self) -> int | None:
        remaining = [
            max(0, target.max_links - target.links_used)
            for target in self._targets()
            if target.max_links is not None
        ]
        return min(remaining) if remaining else None

    @property
    def remaining_files(self) -> int | None:
        remaining = [
            max(0, target.max_files - target.files_used)
            for target in self._targets()
            if target.max_files is not None
        ]
        return min(remaining) if remaining else None

    @property
    def exhausted(self) -> bool:
        return any(value == 0 for value in self.remaining_values)

    @property
    def remaining_values(self) -> tuple[int | None, ...]:
        return (
            self.remaining_bytes,
            self.remaining_links,
            self.remaining_files,
        )

    def _fits(
        self,
        *,
        byte_count: int,
        link_count: int,
        file_count: int,
    ) -> bool:
        if byte_count < 0 or link_count < 0 or file_count < 0:
            raise ValueError("budget charge must be non-negative")
        return not any(
            (
                target.max_bytes is not None
                and target.bytes_used + byte_count > target.max_bytes
            )
            or (
                target.max_links is not None
                and target.links_used + link_count > target.max_links
            )
            or (
                target.max_files is not None
                and target.files_used + file_count > target.max_files
            )
            for target in self._targets()
        )

    def fits(
        self,
        *,
        byte_count: int = 0,
        link_count: int = 0,
        file_count: int = 0,
    ) -> bool:
        """Whether such a charge would fit, without performing it.

        Lets a caller price the cheap half of a charge before paying for the
        expensive half — see :func:`charge_source_content`, where counting the
        links of a body means decoding it.
        """
        return self._fits(
            byte_count=byte_count,
            link_count=link_count,
            file_count=file_count,
        )

    def charge(
        self,
        *,
        byte_count: int = 0,
        link_count: int = 0,
        file_count: int = 0,
    ) -> bool:
        if not self._fits(
            byte_count=byte_count,
            link_count=link_count,
            file_count=file_count,
        ):
            return False
        for target in self._targets():
            target.bytes_used += byte_count
            target.links_used += link_count
            target.files_used += file_count
        return True

    def charge_bytes(self, byte_count: int) -> bool:
        return self.charge(byte_count=byte_count)

    def charge_links(self, link_count: int) -> bool:
        return self.charge(link_count=link_count)

    def charge_files(self, file_count: int) -> bool:
        return self.charge(file_count=file_count)

    def exhaust(self) -> None:
        """Spend this budget's own limits, refusing every later charge.

        A charge that does not fit says the headroom left is smaller than the
        content already in hand, so nothing further can be retained from this
        source. Recording that as spent is what turns "this download is
        discarded" into "no more downloads": without it the rejection is
        invisible to the fetch loop (counters are untouched on failure), and a
        200-URL index keeps pulling 12 MiB bodies whose results are all thrown
        away.

        Only the source's own counters move. The global (run) budget is
        deliberately left alone — one source hitting its ceiling must never
        end the run for the sources fetched after it.
        """
        for usage, limit in (
            ("bytes_used", self.max_bytes),
            ("links_used", self.max_links),
            ("files_used", self.max_files),
        ):
            if limit is not None:
                setattr(self, usage, limit)


def count_source_links(text: str) -> int:
    return sum(1 for _ in _SOURCE_LINK_RE.finditer(text))


def _base64_decoded_size_bound(payload: str) -> int:
    """Bytes *payload* decodes to, computed WITHOUT decoding it.

    Every four base64 characters carry three bytes, and the ``=`` padding
    carries none — a payload sitting exactly on :data:`MAX_RAW_FILE_BYTES` must
    not be refused, so the padding is subtracted instead of over-counted. Line
    breaks are excluded as well: GitHub wraps the Contents API ``content``
    field every 60 characters, and counting that wrap as data would inflate
    every file by up to 1.25%.

    The 4n+1 remainder encodes no whole byte group — the strict decode rejects
    it — so it contributes nothing here.
    """
    stripped = payload.rstrip("\r\n \t")
    compact = len(payload) - payload.count("\n") - payload.count("\r")
    if stripped.endswith("=="):
        padding = 2
    elif stripped.endswith("="):
        padding = 1
    else:
        padding = 0
    return max(0, (compact - padding) * 3 // 4)


def _bounded_timeout(timeout: float | None, default: float) -> float:
    """Coerce a per-source ``timeout`` override into a usable positive float.

    A source config is external input: ``int(float("inf"))``-style values, a
    string, ``True`` or a negative number must all degrade to the shared
    default instead of raising or — worse — producing an unbounded
    ``asyncio.timeout`` that hangs the worker for the whole run.
    """
    if timeout is None:
        return default
    if isinstance(timeout, bool):
        return default
    try:
        value = float(timeout)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(value) or value <= 0:
        return default
    return value


def _bounded_attempts(attempts: int | None, default: int) -> int:
    """Coerce a per-source ``attempts`` override into 1..``_MAX_SOURCE_ATTEMPTS``."""
    if attempts is None:
        return default
    if isinstance(attempts, bool):
        return default
    try:
        value = int(attempts)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(1, min(value, _MAX_SOURCE_ATTEMPTS))


def charge_source_content(
    budget: SourceBudget,
    content: str | bytes,
    *,
    file_count: int = 1,
    count_subscription_links: bool = False,
) -> bool:
    """Charge *content* against *budget*, bytes/files first and links after.

    The byte and file ceilings are priced FIRST, and the expensive link count is
    only computed once they fit. The order used to be the other way round: the
    subscription decoder (a base64/zlib decode plus a parse of every link in the
    result) ran over a body that the byte ceiling was about to refuse anyway, so
    a directory of oversized files paid the decode for every one of them and
    kept nothing. The link count is now also only computed on content the byte
    ceiling has already bounded.

    The charge itself stays all-or-nothing: a refusal moves no counter, which is
    what makes :meth:`SourceBudget.exhaust` the single way a caller records
    "this source is done" — without it a crawl keeps downloading bodies it will
    discard.

    Args:
        file_count: Files this content costs. Pass ``0`` for something fetched
            but not retained as a file.
        count_subscription_links: Also count links a base64 (optionally
            compressed) blob decodes to. A plain-text body is unaffected — the
            decoded count is only ever the maximum with the plain one — but a
            blob served by a non-subscription source used to be charged zero
            links, which is how a 500-config payload walked straight through
            ``max_links_per_source`` and ``max_links_per_run``.

    Returns:
        ``True`` when the whole charge fit. On ``False`` nothing is charged at
        all, and the caller decides whether to discard the content or spend its
        budget via :meth:`SourceBudget.exhaust`.
    """
    raw = (
        content
        if isinstance(content, bytes)
        else content.encode("utf-8", errors="replace")
    )
    if not budget.fits(byte_count=len(raw), file_count=file_count):
        return False
    text = (
        content.decode("utf-8", errors="replace")
        if isinstance(content, bytes)
        else content
    )
    link_count = count_source_links(text)
    if count_subscription_links:
        from src.parsers.subscription import SubscriptionParser

        link_count = max(
            link_count,
            len(SubscriptionParser().parse_subscription(text)),
        )
    return budget.charge(
        byte_count=len(raw),
        link_count=link_count,
        file_count=file_count,
    )


def limit_source_links(links: list[str], max_links: int | None) -> list[str]:
    if max_links is None:
        return list(links)
    if max_links < 0:
        raise ValueError("max_links must be non-negative")
    return list(links[:max_links])


def _retry_after_delay(header_value: str | None, fallback: float) -> float:
    """Return the delay to wait before a retry, honouring ``Retry-After``.

    ``Retry-After`` may be a delta in seconds or an absolute HTTP-date (RFC 7231).
    Only the numeric form used to be parsed; the date form fell back to a short
    backoff and could hammer a throttled endpoint.

    Raises:
        GitHubRateLimitError: if the requested wait exceeds 300s — fail fast
            instead of parking the pipeline (mirrors the ``>300s`` cap in
            :meth:`GitHubClient._request`).
    """
    if not header_value:
        return fallback
    try:
        seconds = float(header_value)
    except (TypeError, ValueError):
        seconds = None
    if seconds is None:
        try:
            parsed = parsedate_to_datetime(header_value)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            seconds = (parsed - datetime.now(UTC)).total_seconds()
        except (TypeError, ValueError, OverflowError):
            return fallback
    if seconds > 300:
        raise GitHubRateLimitError(
            f"GitHub rate limit wait {seconds:.0f}s exceeds >300s cap.",
        )
    return min(max(0.0, seconds), _MAX_RETRY_AFTER)


def _is_rate_limit_response(
    status_code: int,
    headers: Mapping[str, str],
) -> bool:
    if status_code == 429:
        return True
    if status_code != 403:
        return False
    remaining = str(headers.get("X-RateLimit-Remaining") or "").strip()
    return remaining == "0" or bool(headers.get("Retry-After"))


def _rate_limit_wait(headers: Mapping[str, str]) -> float:
    retry_after = headers.get("Retry-After")
    if retry_after:
        return _retry_after_delay(retry_after, _DEFAULT_RATELIMIT_WAIT)

    wait = _DEFAULT_RATELIMIT_WAIT
    reset = headers.get("X-RateLimit-Reset")
    if reset:
        try:
            raw_wait = max(1.0, float(reset) - time.time())
        except (TypeError, ValueError, OverflowError):
            return wait
        if raw_wait > 300:
            raise GitHubRateLimitError(
                f"GitHub rate limit wait {raw_wait:.0f}s exceeds >300s cap.",
            )
        wait = min(raw_wait, _MAX_RETRY_AFTER)
    return wait


def _clean_repo_path(path: str) -> str:
    """Normalize and validate a GitHub repository path."""
    path = (path or "").strip().replace("\\", "/").strip("/")
    if not path:
        return ""
    parts = [part for part in path.split("/") if part]
    if any(part in (".", "..") for part in parts):
        raise ValueError(f"unsafe repository path: {path!r}")
    return "/".join(parts)


def _quote_path(path: str) -> str:
    """URL-quote a repository path while preserving separators."""
    clean = _clean_repo_path(path)
    return "/".join(quote(part, safe="") for part in clean.split("/")) if clean else ""


def _clean_owner_repo(value: str, field: str) -> str:
    """Validate a GitHub owner/repo segment (single path component)."""
    text = str(value or "").strip()
    if not text or "/" in text or "\\" in text or text in {".", ".."}:
        raise ValueError(f"unsafe GitHub {field}: {value!r}")
    return text


def _clean_branch(value: str) -> str:
    """Validate a GitHub branch/ref (may contain "/" but no traversal)."""
    text = str(value or "").strip().strip("/")
    if not text:
        raise ValueError(f"unsafe GitHub branch: {value!r}")
    parts = [part for part in text.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise ValueError(f"unsafe GitHub branch: {value!r}")
    return "/".join(parts)


def _contents_url(owner: str, repo: str, path: str) -> str:
    """Build a safe GitHub Contents API URL path."""
    owner_q = quote(_clean_owner_repo(owner, "owner"), safe="")
    repo_q = quote(_clean_owner_repo(repo, "repo"), safe="")
    path_q = _quote_path(path)
    suffix = f"/{path_q}" if path_q else ""
    return f"/repos/{owner_q}/{repo_q}/contents{suffix}"


def _raw_url(owner: str, repo: str, branch: str, path: str) -> str:
    """Build a safe raw.githubusercontent.com URL."""
    owner_q = quote(_clean_owner_repo(owner, "owner"), safe="")
    repo_q = quote(_clean_owner_repo(repo, "repo"), safe="")
    # Branch names may contain "/" (feature/test): the raw host does NOT
    # decode %2F in the ref position, so percent-encoding the slash made the
    # URL 404 for every file of such a branch.
    branch_q = quote(_clean_branch(branch), safe="/")
    path_q = _quote_path(path)
    return f"https://raw.githubusercontent.com/{owner_q}/{repo_q}/{branch_q}/{path_q}"


class GitHubRateLimitError(Exception):
    """Raised when the GitHub API rate limit is exhausted and cannot be waited out."""


@dataclass(frozen=True)
class _APIResult:
    status_code: int
    headers: Mapping[str, str]
    body: str | None


class GitHubClient:
    """Async client for the GitHub Contents API.

    Lifecycle:
        Prefer using ``async with GitHubClient(...) as client:`` to ensure the
        underlying ``httpx.AsyncClient`` is closed. If used without ``async with``,
        call ``await client.aclose()`` when done (a lazily-created client will
        then be cleaned up).
    """

    USER_AGENT = "vpn-config-parser/1.0"

    # Default cap on concurrent API requests.  Prevents triggering GitHub's
    # secondary rate limit (which fires on too many simultaneous requests,
    # even when the primary hourly quota is fine).
    DEFAULT_MAX_CONCURRENT_API = 10

    def __init__(
        self,
        token: str | None = None,
        api_base: str = "https://api.github.com",
        timeout: float = 30.0,
        max_concurrent_api: int = DEFAULT_MAX_CONCURRENT_API,
    ) -> None:
        self.token = token
        self.api_base = _normalize_github_api_base(api_base)
        self._client: httpx.AsyncClient | None = None
        #: Separate client for raw downloads — never carries auth headers.
        self._raw_client: httpx.AsyncClient | None = None
        self._api_base_checked = False
        self._timeout = _bounded_timeout(timeout, 30.0)
        # Lock to avoid creating multiple clients on concurrent first calls.
        self._lock = asyncio.Lock()
        # Semaphore to bound concurrent HTTP requests across all operations
        # (file fetches, directory listings).  Prevents overwhelming the API
        # when fetch_directory recurses into a large repo tree. Capped at 50:
        # a caller-supplied burst must not trip the secondary rate limit on
        # its own.
        try:
            concurrency = int(max_concurrent_api)
        except (TypeError, ValueError, OverflowError):
            concurrency = self.DEFAULT_MAX_CONCURRENT_API
        if isinstance(max_concurrent_api, bool):
            concurrency = self.DEFAULT_MAX_CONCURRENT_API
        self._api_semaphore = asyncio.Semaphore(max(1, min(concurrency, 50)))
        #: Repo tree cache: (owner, repo, branch) -> in-flight or settled fetch.
        #: A settled future carries the recursive Trees API listing (or
        #: ``None``); only *successful* trees are retained — a failed, cancelled
        #: or empty fetch evicts itself in the owning task's done-callback, so a
        #: transient error cannot pin a repo to "no tree". Parallel callers
        #: await the very same future behind ``asyncio.shield``, so concurrent
        #: recursive listings share one request and a caller that gives up (its
        #: own timeout, a shutdown) cannot cancel the fetch for the others.
        self._tree_cache: dict[
            tuple[str, str, str],
            asyncio.Future[list[dict[str, object]] | None],
        ] = {}

    # --- client lifecycle ---

    def _headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": self.USER_AGENT,
            "Accept": "application/vnd.github+json",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _raw_headers(self) -> dict[str, str]:
        """Headers for raw file downloads. Never include bearer auth."""
        return {
            "User-Agent": self.USER_AGENT,
            "Accept": "text/plain,*/*",
        }

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is not None and self._api_base_checked:
            # The preflight below only has to affirm the origin once per
            # client: the base URL is pinned to a literal (api_base cannot
            # change — _normalize_github_api_base returns a constant), and
            # every request still goes through PinnedAsyncTransport, which
            # re-resolves the host and refuses non-public answers per request.
            # Re-running a public-DNS lookup (up to 2 attempts) for every
            # single API call was pure latency on the fetch hot path.
            return self._client
        self.api_base = _normalize_github_api_base(self.api_base)
        if not await is_safe_public_url(self.api_base, timeout=5.0):
            # Only an affirmative verdict is cached: a refusal must be
            # re-checked on the next call, never remembered.
            self._api_base_checked = False
            raise ValueError(
                "Refusing to send GitHub requests to non-public "
                f"api_base {self.api_base!r}."
            )
        self._api_base_checked = True
        if self._client is not None:
            return self._client
        async with self._lock:
            if self._client is None:
                self._client = httpx.AsyncClient(
                    base_url=self.api_base,
                    headers=self._headers(),
                    timeout=self._timeout,
                    follow_redirects=False,
                    transport=PinnedAsyncTransport(),
                )
        return self._client

    async def _get_raw_client(self) -> httpx.AsyncClient:
        """Lazily create the client for raw.githubusercontent.com fetches.

        A SECOND client, deliberately: the API client's default headers carry
        ``Authorization: Bearer <token>``, and httpx merges client headers
        with per-request ones — routing raw fetches through it would leak the
        token to the raw host. The raw client has no base_url and no auth
        headers at all (see ``_raw_headers``), and shares the API's semaphore
        so raw downloads cannot burst past the same limit.
        """
        if self._raw_client is not None:
            return self._raw_client
        async with self._lock:
            if self._raw_client is None:
                self._raw_client = httpx.AsyncClient(
                    timeout=self._timeout,
                    follow_redirects=False,
                    transport=PinnedAsyncTransport(),
                )
        return self._raw_client

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        if self._raw_client is not None:
            await self._raw_client.aclose()
            self._raw_client = None
        # Drop the cached validation so a reused instance re-checks api_base.
        self._api_base_checked = False

    async def __aenter__(self) -> GitHubClient:
        await self._get_client()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: object,
    ) -> None:
        await self.aclose()

    # --- low-level request helper ---

    @staticmethod
    def _check_no_redirect(response: httpx.Response, url: str) -> None:
        """Reject 3xx explicitly: the client never follows redirects."""
        status = getattr(response, "status_code", 0)
        if 300 <= status < 400:
            msg = f"Unexpected redirect {status} for {url!r} — refusing to follow"
            raise ValueError(msg)

    @staticmethod
    def _check_response_size(response: httpx.Response, url: str) -> None:
        """Reject API bodies larger than 10 MiB before parsing."""
        declared = response_content_length(response)
        if declared is not None and declared > MAX_API_RESPONSE_BYTES:
            msg = f"GitHub API response too large for {url!r}"
            raise ValueError(msg)
        if isinstance(response, httpx.Response):
            content = getattr(response, "_content", None)
        else:
            content = getattr(response, "content", None)
        if (
            isinstance(content, (bytes, bytearray))
            and len(content) > MAX_API_RESPONSE_BYTES
        ):
            msg = f"GitHub API response too large for {url!r}"
            raise ValueError(msg)

    @staticmethod
    def _status_error(
        method: str,
        url: str,
        status_code: int,
        headers: Mapping[str, str],
    ) -> httpx.HTTPStatusError:
        request = httpx.Request(method, url)
        response = httpx.Response(status_code, headers=headers, request=request)
        return httpx.HTTPStatusError(
            f"GitHub API returned HTTP {status_code}",
            request=request,
            response=response,
        )

    async def _read_api_response(
        self,
        response: httpx.Response,
        url: str,
    ) -> _APIResult:
        self._check_no_redirect(response, url)
        self._check_response_size(response, url)
        status_code = int(response.status_code)
        raw_headers = getattr(response, "headers", {}) or {}
        headers: Mapping[str, str] = raw_headers
        if not 200 <= status_code < 300:
            return _APIResult(status_code, headers, None)
        try:
            body = await read_limited_text(
                response,
                max_bytes=MAX_API_RESPONSE_BYTES,
            )
        except AttributeError as exc:
            content = getattr(response, "content", None)
            if not isinstance(content, (bytes, bytearray)):
                raise TypeError("GitHub API response has no readable body") from exc
            if len(content) > MAX_API_RESPONSE_BYTES:
                raise ValueError(f"GitHub API response too large for {url!r}") from exc
            encoding = getattr(response, "encoding", None) or "utf-8"
            try:
                import codecs as _codecs

                _codecs.lookup(encoding)
            except LookupError:
                encoding = "utf-8"
            body = bytes(content).decode(encoding, errors="replace")
        if body is None:
            raise ValueError(f"GitHub API response too large for {url!r}")
        return _APIResult(status_code, headers, body)

    async def _request_once(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        params: dict[str, str] | None,
        timeout: float | None = None,
    ) -> _APIResult:
        # Per-REQUEST timeout, never per-client: the shared client keeps the
        # timeout it was built with, while one operation may narrow it to its
        # own source's ``timeout`` knob. Passing ``timeout=None`` is not
        # equivalent to omitting it — httpx reads an explicit None as "no
        # timeout at all" — so the override is only added when there is one.
        extra: dict[str, Any] = {} if timeout is None else {"timeout": timeout}
        async with (
            self._api_semaphore,
            client.stream(
                method,
                url,
                params=params,
                follow_redirects=False,
                **extra,
            ) as response,
        ):
            return await self._read_api_response(response, url)

    async def _request_attempt(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        params: dict[str, str] | None,
        parse_json: bool,
        timeout: float | None,
    ) -> Any:
        """One API request with its status-level handling (404, rate limit, 5xx)."""
        result = await self._request_once(client, method, url, params, timeout)
        if _is_rate_limit_response(result.status_code, result.headers):
            wait = _rate_limit_wait(result.headers)
            wait *= 1.0 + random.random() * 0.25
            logger.warning(
                "GitHub rate limit hit; sleeping %.1fs before retrying %s",
                wait,
                url,
            )
            await asyncio.sleep(wait)
            result = await self._request_once(client, method, url, params, timeout)
            if _is_rate_limit_response(result.status_code, result.headers):
                raise GitHubRateLimitError(
                    "GitHub rate limit exhausted after retry.",
                )

        if result.status_code == 404:
            logger.debug("GitHub 404 for %s?%s", url, params)
            return [] if parse_json else ""

        if result.status_code in _RETRIABLE_API_STATUSES:
            logger.warning(
                "GitHub %d for %s; retrying once after backoff.",
                result.status_code,
                url,
            )
            delay = min(
                _SERVER_ERROR_RETRY_DELAY + random.uniform(0, 1),
                30.0,
            )
            await asyncio.sleep(delay)
            result = await self._request_once(client, method, url, params, timeout)
            if result.status_code == 404:
                logger.debug("GitHub 404 for %s?%s", url, params)
                return [] if parse_json else ""
            if _is_rate_limit_response(result.status_code, result.headers):
                raise GitHubRateLimitError(
                    "GitHub rate limit hit on a retried (5xx) request.",
                )

        if not 200 <= result.status_code < 300:
            raise self._status_error(
                method,
                url,
                result.status_code,
                result.headers,
            )
        body = result.body
        if body is None:
            raise ValueError(f"GitHub API response too large for {url!r}")
        if parse_json:
            return json.loads(body)
        return body

    async def _request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        parse_json: bool = True,
        timeout: float | None = None,
        attempts: int | None = None,
    ) -> Any:
        """Perform an HTTP request with rate-limit / 404 handling.

        ``timeout``/``attempts`` scope the request to the calling source
        without touching the shared client: the timeout rides on the single
        request, the attempt count bounds the replay loop below.

        Returns:
            - Parsed JSON (dict or list) when ``parse_json=True``
            - Raw text (str) when ``parse_json=False``
            - Empty list ``[]`` or ``""`` for 404s (depending on parse_json)

        Raises:
            GitHubRateLimitError: if rate limited and wait time exceeds a sane bound.
            httpx.HTTPStatusError: for other non-2xx statuses.
            httpx.RequestError: when every attempt failed in transport.
            ValueError: on an unexpected redirect or an oversized body.
        """
        client = await self._get_client()
        total_attempts = _bounded_attempts(attempts, _DEFAULT_API_ATTEMPTS)
        effective_timeout = _bounded_timeout(timeout, float(self._timeout))
        request_timeout: float | None = None if timeout is None else effective_timeout
        # One wall-clock budget for the whole logical request. Every transport
        # retry, the rate-limit sleep and every backoff happens inside it, so a
        # source's effective wait stays bounded by its own ``timeout`` instead
        # of timeout x attempts.
        budget = effective_timeout * _REQUEST_BUDGET_FACTOR or 120
        # A transport failure is a property of the network, not of the request:
        # replaying it is the one retry the API path was missing entirely, and
        # a lost source costs a whole directory listing. Only for verbs whose
        # replay is a no-op.
        replayable = method.upper() in _IDEMPOTENT_METHODS
        deadline = time.monotonic() + budget
        # The loop always runs at least once (_bounded_attempts floors at 1) and
        # every path through it either returns the result or re-raises, so there
        # is no fall-through to report here.
        async with asyncio.timeout(budget):
            for attempt in range(1, total_attempts + 1):
                try:
                    return await self._request_attempt(
                        client,
                        method,
                        url,
                        params,
                        parse_json,
                        request_timeout,
                    )
                except httpx.RequestError as exc:
                    if isinstance(exc, _PERMANENT_REQUEST_ERRORS) or not replayable:
                        raise
                    if attempt >= total_attempts:
                        raise
                    delay = min(
                        _SERVER_ERROR_RETRY_DELAY * (2 ** (attempt - 1))
                        + random.uniform(0, 1),
                        30.0,
                    )
                    # Never sleep past the caller's deadline: the wait would be
                    # cancelled by the timeout below anyway, and pretending to
                    # retry is worse than surfacing the transport error now.
                    if deadline - time.monotonic() <= delay:
                        raise
                    logger.warning(
                        "GitHub request %s failed in transport (%s); "
                        "retrying in %.1fs (attempt %d/%d).",
                        url,
                        type(exc).__name__,
                        delay,
                        attempt,
                        total_attempts,
                    )
                    await asyncio.sleep(delay)

    # --- public API ---

    async def list_repo_contents(
        self,
        owner: str,
        repo: str,
        path: str,
        branch: str = "main",
        *,
        timeout: float | None = None,
        attempts: int | None = None,
    ) -> list[dict[str, object]]:
        """List files in a repo directory.

        Returns a list of dicts with keys: ``name``, ``path``, ``download_url``,
        ``type`` (``"file"`` or ``"dir"``). Returns an empty list on 404.

        The Contents API hard-caps a directory listing at 1000 entries with no
        pagination; when the response hits that cap the listing is re-read
        through the recursive Git Trees API so nothing beyond the first 1000
        files is silently dropped from a large directory.

        ``timeout``/``attempts`` scope these requests to the calling source
        (see :meth:`_request`); they never touch the shared client.
        """
        url = _contents_url(owner, repo, path)
        data = await self._request(
            "GET",
            url,
            params={"ref": branch},
            parse_json=True,
            timeout=timeout,
            attempts=attempts,
        )
        if isinstance(data, dict):
            # Single file returned (path points to a file, not a dir).
            data = [data]
        if not isinstance(data, list):
            logger.warning(
                "Unexpected GitHub contents response for %s: %s",
                url,
                # download_url entries may carry ?token= for private repos.
                redact_proxy_url(repr(data)[:1000]),
            )
            return []
        if len(data) >= _CONTENTS_LISTING_LIMIT:
            # Likely truncated: the only complete view of a directory this size
            # is the recursive tree. On failure keep the partial listing — it
            # is no worse than what every previous run got.
            tree = await self._list_repo_tree(
                owner, repo, path, branch, timeout=timeout, attempts=attempts
            )
            # An EMPTY tree is not a better answer than a full listing: the
            # tree walk filters by the requested path prefix, so a case or
            # separators mismatch yields [] and the whole source was then
            # reported empty even though the 1000-entry listing above held
            # every file. Only a non-empty tree replaces the listing.
            if tree:
                return tree
        result: list[dict[str, object]] = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            result.append(
                {
                    "name": entry.get("name", ""),
                    "path": entry.get("path", ""),
                    "download_url": entry.get("download_url"),
                    "type": entry.get("type", "file"),
                },
            )
        return result

    def _evict_tree_future(
        self,
        key: tuple[str, str, str],
        future: asyncio.Future[list[dict[str, object]] | None],
    ) -> None:
        """Drop a cached tree listing once its owning task settles badly.

        Runs from the future's own done-callback, i.e. on the *fetch's*
        completion rather than on any waiter's — the waiters only observe. A
        failed, cancelled or empty listing must not survive: it would pin the
        repo to a permanent "no tree" for the rest of the run. A non-empty
        listing stays cached, and the identity check keeps a slow callback
        from evicting a replacement entry.
        """
        if self._tree_cache.get(key) is not future:
            return
        if future.cancelled() or future.exception() is not None:
            self._tree_cache.pop(key, None)
            return
        result = future.result()
        # An EMPTY listing is evicted too: the caller falls back to the
        # Contents listing when the tree is falsy, so a cached [] buys nothing
        # and pins the repo to "no tree" for the rest of the run.
        if not result:
            self._tree_cache.pop(key, None)

    async def _list_repo_tree(
        self,
        owner: str,
        repo: str,
        path: str,
        branch: str,
        *,
        timeout: float | None = None,
        attempts: int | None = None,
    ) -> list[dict[str, object]] | None:
        """Return the entries under *path* via the Git Trees API (recursive).

        ``GET /repos/{owner}/{repo}/git/trees/{branch}?recursive=1`` walks the
        whole tree in one request, so a directory with more entries than the
        Contents API listing cap is only fully visible through it. Only the
        direct children of *path* are returned, mapped to the same shape as
        :meth:`list_repo_contents` (``download_url`` is always ``None`` — the
        Trees API does not carry it, and callers fall back to the Contents
        API per file, which does).

        Returns ``None`` when the tree cannot be fetched (rate limit beyond
        the wait bound, missing ref, truncated payload); the caller then
        keeps its possibly truncated Contents listing.

        The listing is shared through :attr:`_tree_cache`, so concurrent
        callers join one request: ``timeout``/``attempts`` therefore apply to
        whichever source started the fetch, never to the ones waiting on it.
        """
        key = (
            str(owner).strip().lower(),
            str(repo).strip().lower(),
            str(branch).strip(),
        )
        if key not in self._tree_cache:
            # The first caller starts the fetch and publishes the future
            # BEFORE awaiting, so concurrent recursive listings (fetch_directory
            # gathers subdirectories in parallel) join the same in-flight
            # request instead of issuing a duplicate Trees API call each.
            future: asyncio.Future[list[dict[str, object]] | None] = (
                asyncio.ensure_future(
                    self._fetch_repo_tree(
                        owner, repo, branch, timeout=timeout, attempts=attempts
                    ),
                )
            )
            self._tree_cache[key] = future
            # Eviction belongs to the *owner* of the fetch, not to whoever
            # happens to await it: a waiter that timed out or was cancelled
            # must not decide the shared future's fate, and a failed fetch
            # must not stay cached for the rest of the run.
            future.add_done_callback(
                functools.partial(self._evict_tree_future, key),
            )
        else:
            future = self._tree_cache[key]
        # Shielded: awaiting a bare future propagates the *waiter's*
        # cancellation into it, so one caller's timeout used to cancel the
        # shared fetch and hand every sibling waiter a CancelledError (and
        # dropped the repo out of the cache with it).
        tree = await asyncio.shield(future)
        if tree is None:
            # Only *successful* trees are retained: a transient failure (rate
            # limit wait exceeded, network blip) must not pin this repo to an
            # eternal "no tree" state for the rest of the run.
            return None
        # Normalize the prefix the same way URL building does: a raw path in
        # Windows style ("dir\sub") would never match any tree path, and the
        # empty result used to REPLACE a correct (possibly truncated) Contents
        # listing instead of complementing it.
        prefix = str(_clean_repo_path(path)).strip("/")
        results: list[dict[str, object]] = []
        for entry in tree:
            if not isinstance(entry, dict):
                continue
            tree_path = str(entry.get("path") or "")
            if prefix:
                if not tree_path.startswith(prefix + "/"):
                    continue
                rel = tree_path[len(prefix) + 1 :]
            else:
                rel = tree_path
            if not rel or "/" in rel:
                # Only direct children of the requested directory.
                continue
            etype = entry.get("type")
            results.append(
                {
                    "name": rel.rsplit("/", 1)[-1],
                    "path": tree_path,
                    "download_url": None,
                    "type": "file" if etype == "blob" else "dir",
                },
            )
        return results

    async def _fetch_repo_tree(
        self,
        owner: str,
        repo: str,
        branch: str,
        *,
        timeout: float | None = None,
        attempts: int | None = None,
    ) -> list[dict[str, object]] | None:
        """Fetch the recursive tree of *branch*, or ``None`` on failure."""
        url = (
            f"/repos/{quote(_clean_owner_repo(owner, 'owner'), safe='')}/"
            f"{quote(_clean_owner_repo(repo, 'repo'), safe='')}/git/trees/"
            # The whole branch, percent-encoded as ONE path segment (mirrors
            # _raw_url): a branch named "feature/test" must not turn the tree
            # ref into two path segments, which GitHub would route wrong.
            f"{quote(_clean_branch(branch), safe='')}"
        )
        try:
            data = await self._request(
                "GET",
                url,
                params={"recursive": "1"},
                parse_json=True,
                timeout=timeout,
                attempts=attempts,
            )
        except Exception as exc:
            logger.warning(
                "Failed to list tree of %s/%s via Trees API: %s",
                owner,
                repo,
                exc,
            )
            return None
        if not isinstance(data, dict):
            logger.warning(
                "Unexpected GitHub trees response for %s: %s",
                url,
                # Tree payloads may embed URLs with ?token= for private repos.
                redact_proxy_url(repr(data)[:1000]),
            )
            return None
        if data.get("truncated"):
            logger.warning(
                "Tree of %s/%s is truncated by the Trees API — files beyond "
                "the truncation point are invisible.",
                owner,
                repo,
            )
            # The truncated listing must NOT replace the Contents listing it
            # is a fallback for: the requested directory may have been cut
            # off entirely, so returning it silently *lost* files. The
            # caller keeps its (capped but known-good) listing instead.
            return None
        entries = data.get("tree")
        if not isinstance(entries, list):
            return None
        return [entry for entry in entries if isinstance(entry, dict)]

    async def fetch_raw_file(
        self,
        download_url: str,
        *,
        budget: SourceBudget | None = None,
        count_subscription_links: bool = False,
        timeout: float | None = None,
        attempts: int | None = None,
    ) -> str:
        """Fetch raw file content from a ``download_url``.

        Network errors *and* transient statuses (429 — the raw host throttles
        bursts — plus 5xx) are retried up to ``attempts`` times (default
        ``_RAW_FETCH_ATTEMPTS``), honouring ``Retry-After``. The body is
        streamed and dropped as soon as it passes ``MAX_RAW_FILE_BYTES``, so an
        oversized file is never buffered whole nor handed to the parsers.

        ``timeout`` / ``attempts`` let a per-source override reach this path;
        they used to be accepted for URL sources only and silently ignored for
        GitHub-backed ones. The wall-clock budget they derive from covers a
        whole attempt — connect, headers and body — not just the body read.

        Returns:
            The file content, or an empty string on 404, on an untrusted URL,
            on an oversized body, or when every attempt hit a network error.

        Raises:
            httpx.HTTPStatusError: for non-retriable statuses, and for
                retriable ones that were still failing on the last attempt.
        """
        # Private repos get a ``?token=...`` on every Contents API download_url;
        # it authenticates the raw download, so no log line may carry it.
        log_url = redact_proxy_url(download_url)
        parsed = urlparse(download_url)
        if parsed.scheme != "https" or parsed.netloc.lower() not in _TRUSTED_RAW_HOSTS:
            logger.warning("Rejected untrusted raw download URL: %s", log_url)
            return ""
        # Coerced defensively: this is a public method documented to return ""
        # on failure, so a junk override must degrade rather than raise
        # (see _bounded_timeout / _bounded_attempts — the same guards now also
        # back the API path's per-source scope).
        effective_timeout = _bounded_timeout(timeout, float(self._timeout))
        total_attempts = _bounded_attempts(attempts, _RAW_FETCH_ATTEMPTS)
        # Wall-clock budget of ONE attempt, covering the connect, the header
        # wait and the body. It used to wrap only read_limited_text, so a host
        # that accepted the connection and then held it — no headers at all, or
        # a byte-per-chunk header drip — kept the whole attempt alive, and the
        # httpx read timeout restarting on every chunk never fired. The retry
        # sleep stays outside it, so backoff is not charged to the attempt.
        wall_budget = effective_timeout * _REQUEST_BUDGET_FACTOR or 120

        for attempt in range(1, total_attempts + 1):
            backoff = 0.5 * attempt
            retry_delay: float | None = None
            body: str | None = None
            try:
                async with asyncio.timeout(wall_budget):
                    # One client per instance, not per attempt: a fresh
                    # AsyncClient re-parses the CA bundle (~blocking) and
                    # re-handshakes on every attempt of every file. The client is
                    # the raw one — no auth headers, see _get_raw_client.
                    client = await self._get_raw_client()
                    # Bound concurrent raw downloads too — raw hosts also
                    # rate-limit, and a burst of parallel fetches can trigger it.
                    async with (
                        self._api_semaphore,
                        client.stream(
                            "GET",
                            download_url,
                            headers=self._raw_headers(),
                        ) as response,
                    ):
                        if response.status_code == 404:
                            logger.debug("404 fetching raw file %s", log_url)
                            return ""
                        if response.status_code in _RAW_REDIRECT_STATUSES:
                            # Never follow a redirect from the trusted host here:
                            # the destination is not re-validated, so it could be
                            # any host (SSRF). Raw file URLs do not legitimately
                            # redirect.
                            logger.warning(
                                "Raw download %s redirects (%d) - refusing to follow.",
                                log_url,
                                response.status_code,
                            )
                            return ""
                        if response.status_code in _RETRIABLE_RAW_STATUSES:
                            # May raise GitHubRateLimitError for a hostile
                            # Retry-After (>300s): it is not an httpx error, so
                            # it bypasses the handlers below and fails fast.
                            retry_delay = _retry_after_delay(
                                response.headers.get("Retry-After"),
                                backoff,
                            )
                        response.raise_for_status()
                        body = await read_limited_text(
                            response,
                            max_bytes=MAX_RAW_FILE_BYTES,
                        )
            except httpx.HTTPStatusError as exc:
                if retry_delay is None or attempt >= total_attempts:
                    raise
                # Jitter like the API path: parallel fetches derive the same
                # delay from the same Retry-After and must not retry in lockstep.
                sleep_delay = retry_delay * (1.0 + random.random() * 0.25)
                logger.warning(
                    "Raw fetch of %s got HTTP %d (attempt %d/%d) — retry in %.1fs",
                    log_url,
                    exc.response.status_code,
                    attempt,
                    total_attempts,
                    sleep_delay,
                )
                await asyncio.sleep(sleep_delay)
                continue
            except httpx.RequestError as exc:
                if attempt < total_attempts:
                    delay = min(2.0 * (2 ** (attempt - 1)) + random.uniform(0, 1), 30.0)
                    await asyncio.sleep(delay)
                    continue
                logger.warning(
                    "Failed to fetch raw file %s after %d attempts: %s: %s",
                    log_url,
                    total_attempts,
                    type(exc).__name__,
                    # httpx error strings embed the full request URL, token
                    # included — redact the message as well as the URL.
                    redact_proxy_url(str(exc)),
                )
                return ""
            except TimeoutError as exc:
                # The wall-clock budget (asyncio.timeout above) expired
                # mid-body: a slow drip that outlived every chunk read
                # timeout. Bare TimeoutError is NOT an httpx.RequestError,
                # so without this handler it used to escape fetch_raw_file
                # entirely — failing the WHOLE source in the manager instead
                # of degrading this one file to "".
                if attempt < total_attempts:
                    delay = min(2.0 * (2 ** (attempt - 1)) + random.uniform(0, 1), 30.0)
                    await asyncio.sleep(delay)
                    continue
                logger.warning(
                    "Raw fetch of %s timed out after %d attempt(s): %s",
                    log_url,
                    total_attempts,
                    exc,
                )
                return ""
            if body is None:
                logger.warning(
                    "Raw file %s exceeded the %d byte limit — discarded.",
                    log_url,
                    MAX_RAW_FILE_BYTES,
                )
                return ""
            if not body.strip():
                # An empty (or whitespace-only) file is unusable: the callers
                # drop it (``_fetch_one_file`` keeps only truthy content, the
                # manager reports "empty or not found"). Charging a file slot
                # for it spent part of max_files_per_source on bytes and links
                # that never reach a parser, so a directory full of empty files
                # exhausted the file budget before any real config was kept.
                logger.debug("Raw file %s is empty — nothing to charge.", log_url)
                return ""
            if budget is not None and not charge_source_content(
                budget,
                body,
                count_subscription_links=count_subscription_links,
            ):
                # The caller cannot tell "this file did not fit" from "this
                # source is done", and a rejected charge moves no counter — so a
                # directory crawl went on to pull every remaining 12 MiB body
                # and throw all of them away. Spend the source's own budget (the
                # run budget is deliberately untouched) and stop scheduling.
                budget.exhaust()
                logger.warning(
                    "Raw file %s exceeded the source fetch budget — discarded, "
                    "and the source's remaining fetches are skipped.",
                    log_url,
                )
                return ""
            return body
        # The loop always runs: _RAW_FETCH_ATTEMPTS is 3 and _bounded_attempts
        # floors any override at 1. Unreachable through the API; only a test
        # that monkeypatches the constant to 0 gets here.
        return ""

    async def fetch_file(
        self,
        owner: str,
        repo: str,
        path: str,
        branch: str = "main",
        *,
        budget: SourceBudget | None = None,
        timeout: float | None = None,
        attempts: int | None = None,
    ) -> str:
        """Fetch a single file's content.

        Uses the Contents API: response includes ``content`` (base64) and/or
        ``download_url``. Falls back to ``download_url`` if ``content`` is missing
        (e.g. large files). Returns empty string on 404.

        ``timeout``/``attempts`` scope BOTH the API request and the raw
        fallback to the calling source (see :meth:`_request`), so a per-source
        knob finally reaches a GitHub-backed fetch instead of being dropped.
        """
        url = _contents_url(owner, repo, path)
        try:
            data = await self._request(
                "GET",
                url,
                params={"ref": branch},
                parse_json=True,
                timeout=timeout,
                attempts=attempts,
            )
        except GitHubRateLimitError:
            raw_url = _raw_url(owner, repo, branch, path)
            logger.warning(
                "GitHub Contents API rate-limited for %s/%s/%s; falling back to raw URL.",  # noqa: E501
                owner,
                repo,
                path,
            )
            try:
                return await self.fetch_raw_file(
                    raw_url,
                    budget=budget,
                    count_subscription_links=True,
                    timeout=timeout,
                    attempts=attempts,
                )
            except httpx.HTTPStatusError as exc:
                # The raw fallback raises when a retriable status (429/5xx) is
                # still failing on its last attempt; keep fetch_file's contract of
                # returning an empty string on failure instead of propagating.
                logger.warning(
                    "Raw fallback for %s/%s/%s failed: HTTP %s",
                    owner,
                    repo,
                    path,
                    exc.response.status_code,
                )
                return ""
        if not isinstance(data, dict):
            logger.warning(
                "Unexpected GitHub file response for %s: %s",
                url,
                # download_url may carry ?token= for private repos.
                redact_proxy_url(repr(data)[:1000]),
            )
            return ""
        # Preferred: base64-encoded content payload.
        content_b64 = data.get("content")
        encoding = data.get("encoding", "base64")
        if content_b64 and encoding == "base64":
            # Explicit DECODED-size ceiling, derived from the raw-file cap and
            # decided from the ENCODED length before b64decode allocates
            # anything. The transfer ceiling (:data:`MAX_API_RESPONSE_BYTES`)
            # bounds what arrives, not what the decode produces: every byte of
            # the result is then UTF-8 decoded into a str and handed to the
            # parsers. A refusal is not a lost file — the download_url branch
            # below re-fetches it through fetch_raw_file, which enforces the
            # same ceiling while streaming.
            decoded_bound = (
                _base64_decoded_size_bound(content_b64)
                if isinstance(content_b64, str)
                else None
            )
            if decoded_bound is not None and decoded_bound > MAX_RAW_FILE_BYTES:
                logger.warning(
                    "Contents API payload for %s decodes to >%d bytes — "
                    "refusing to buffer it (using the raw download instead).",
                    url,
                    MAX_RAW_FILE_BYTES,
                )
            else:
                try:
                    raw_b64 = (
                        content_b64
                        if isinstance(content_b64, (str, bytes))
                        else str(content_b64)
                    )
                    clean_b64: str | bytes
                    if isinstance(raw_b64, str):
                        clean_b64 = "".join(raw_b64.split())
                    else:
                        clean_b64 = raw_b64
                    # ``surrogateescape``, matching read_limited_text: a byte
                    # that is not valid UTF-8 must survive as U+DC80-U+DCFF so
                    # the pipeline can PROVE the source byte was undecodable.
                    # ``replace`` turned it into U+FFFD — ordinary-looking text
                    # — and publish_gate then published a config whose password
                    # carried a character no client will ever send. This branch
                    # is the Contents-API twin of fetch_raw_file and has to
                    # honour the same contract.
                    content = base64.b64decode(clean_b64, validate=True).decode(
                        "utf-8",
                        errors="surrogateescape",
                    )
                    if budget is not None and not charge_source_content(
                        budget,
                        content,
                        count_subscription_links=True,
                    ):
                        # Same rule as fetch_raw_file: a refused charge is a
                        # terminal verdict for this source, and the crawl that
                        # asked for this file has to hear about it.
                        budget.exhaust()
                        logger.warning(
                            "Contents API payload for %s exceeded the source "
                            "fetch budget — discarded, and the source's "
                            "remaining fetches are skipped.",
                            url,
                        )
                        return ""
                    return content
                except Exception as exc:
                    logger.warning(
                        "Failed to decode base64 content for %s: %s", url, exc
                    )
        # Fallback: fetch via download_url (e.g. files > 1 MB). The scope and
        # the subscription link counting are passed unconditionally now: the
        # old ``if budget is None`` split dropped both whenever no budget was
        # supplied, so a caller that only wanted the content silently lost them.
        download_url = data.get("download_url")
        if download_url:
            return await self.fetch_raw_file(
                download_url,
                budget=budget,
                count_subscription_links=True,
                timeout=timeout,
                attempts=attempts,
            )
        return ""

    async def fetch_directory(
        self,
        owner: str,
        repo: str,
        path: str,
        branch: str = "main",
        max_depth: int = 3,
        max_files: int = 200,
        *,
        budget: SourceBudget | None = None,
        timeout: float | None = None,
        attempts: int | None = None,
        file_filter: Callable[[str], bool] | None = None,
    ) -> list[tuple[str, str]]:
        """Fetch all files in a directory, recursing into subdirectories.

        Recursion is bounded by ``max_depth`` (default 3) to prevent
        exhausting the API rate limit on very large repository trees.
        ``max_files`` (default 200) caps the total number of files *returned*
        across the entire recursion — once reached, remaining entries are
        skipped with a warning.  This prevents a root-level fetch on a
        large repo from making hundreds of API calls.  The budget counts
        successful fetches (not attempts), so empty/failed files do not
        starve subsequent subdirectories.

        Files at each directory level and subdirectory recursions are
        fetched **concurrently**, bounded by the client's internal
        semaphore (``max_concurrent_api``), rather than sequentially —
        dramatically reducing wall time for repos with many files.  The
        ``max_files`` budget is split across subdirectories *before* they
        are launched in parallel, so it remains a true global cap rather
        than a per-branch allowance that can explode API calls.

        Returns a list of ``(path, content)`` tuples where ``path`` is the
        full repo path of the file (e.g. ``"subdir/file.txt"``), enabling
        callers to filter on either the full path or the basename.  Empty
        list on 404 or empty dir.

        ``timeout``/``attempts`` scope every request this crawl makes —
        the listing, each file and each recursive call — to the calling
        source. The shared client itself is never reconfigured.
        """
        # Warn on potentially expensive root-level fetches.
        if not path.strip("/") and max_depth > 1:
            logger.warning(
                "fetch_directory on root of %s/%s with max_depth=%d — "
                "this may make many API calls. Consider reducing max_depth "
                "or specifying a subdirectory path.",
                owner,
                repo,
                max_depth,
            )

        if max_depth <= 0:
            logger.debug(
                "max_depth reached for %s/%s/%s — skipping.",
                owner,
                repo,
                path,
            )
            return []
        if budget is not None and budget.exhausted:
            return []

        entries = await self.list_repo_contents(
            owner,
            repo,
            path,
            branch,
            timeout=timeout,
            attempts=attempts,
        )
        results: list[tuple[str, str]] = []

        # Separate files and directories for concurrent processing.
        file_entries: list[dict[str, object]] = []
        dir_entries: list[dict[str, object]] = []
        for entry in entries:
            etype = entry.get("type", "file")
            if etype == "file":
                # Applied here, before the fetch and before the max_files cap,
                # so an excluded file costs neither a request nor a slot.
                # Filtering afterwards (the manager used to do it) let excluded
                # entries consume the budget and deterministically starve the
                # files the operator did ask for.
                if file_filter is not None and not file_filter(
                    str(entry.get("path") or entry.get("name") or "")
                ):
                    continue
                file_entries.append(entry)
            elif etype == "dir":
                dir_entries.append(entry)

        # --- Concurrent file fetches at this level ---
        async def _fetch_one_file(entry: dict[str, Any]) -> tuple[str, str] | None:
            name = entry.get("name", "")
            file_path = entry.get("path") or name
            download_url = entry.get("download_url")
            if not download_url:
                # Fallback to Contents API fetch_file (handles base64 payload).
                # Concurrency is bounded by _api_semaphore inside _request.
                try:
                    content = await self.fetch_file(
                        owner,
                        repo,
                        file_path,
                        branch,
                        budget=budget,
                        timeout=timeout,
                        attempts=attempts,
                    )
                except Exception as exc:
                    logger.warning("Failed to fetch %s: %s", name, exc)
                    return None
            else:
                # Concurrency is bounded by _api_semaphore inside fetch_raw_file.
                try:
                    content = await self.fetch_raw_file(
                        download_url,
                        budget=budget,
                        # Same source-aware link counting as fetch_file's
                        # base64 branch: a raw file of a "raw" source may be a
                        # base64 subscription, and it used to be charged 0
                        # links — the one fetch path that could walk straight
                        # through max_links_per_source/max_links_per_run. The
                        # charge stays inside fetch_raw_file, so it still
                        # happens exactly once per file.
                        count_subscription_links=True,
                        timeout=timeout,
                        attempts=attempts,
                    )
                except Exception as exc:
                    logger.warning(
                        "Failed to fetch raw %s: %s",
                        redact_proxy_url(download_url),
                        redact_proxy_url(str(exc)),
                    )
                    return None
            if content:
                return (file_path, content)
            logger.warning(
                "Fetched empty content for %s/%s/%s (download_url=%s)",
                owner,
                repo,
                file_path,
                redact_proxy_url(str(download_url)) if download_url else "<none>",
            )
            return None

        # Respect max_files: only fetch up to the remaining budget.
        remaining_budget = max_files
        if budget is not None and budget.remaining_files is not None:
            remaining_budget = min(remaining_budget, budget.remaining_files)
        if remaining_budget <= 0:
            logger.warning(
                "max_files budget exhausted in %s/%s/%s — skipping %d files.",
                owner,
                repo,
                path,
                len(file_entries),
            )
        else:
            files_to_fetch = file_entries[:remaining_budget]
            skipped = len(file_entries) - len(files_to_fetch)
            if skipped > 0:
                logger.warning(
                    "max_files cap reached in %s/%s/%s — skipping %d of %d files.",
                    owner,
                    repo,
                    path,
                    skipped,
                    len(file_entries),
                )
            file_results = await asyncio.gather(
                *(_fetch_one_file(e) for e in files_to_fetch),
            )
            fetched_here = 0
            for item in file_results:
                if item is not None:
                    results.append(item)
                    fetched_here += 1
            # Decrement by *successful* fetches so max_files is a true cap on
            # files returned (matching the docstring), not on failed attempts.
            # The previous code used len(files_to_fetch) (attempts), which
            # consumed budget for empty/failed files and starved subdirectories.
            remaining_budget -= fetched_here

        # --- Concurrent subdirectory recursion ---
        if remaining_budget > 0 and dir_entries:
            # Split the remaining budget across subdirectories BEFORE launching
            # them concurrently.  Pre-allocating shares (instead of handing each
            # subdir the full remaining budget) keeps max_files a true global
            # cap while still recursing in parallel for wall-time.
            n_dirs = len(dir_entries)
            base = remaining_budget // n_dirs if n_dirs else 0
            extra = remaining_budget % n_dirs if n_dirs else 0
            sub_budgets = [base + (1 if i < extra else 0) for i in range(n_dirs)]

            async def _recurse_subdir(
                entry: dict[str, object],
                sub_budget: int,
            ) -> list[tuple[str, str]]:
                if sub_budget <= 0:
                    return []
                # Use `or` fallback so a present-but-None "path" (which GitHub
                # never sends but defensive code should survive) doesn't crash
                # the recursive fetch_directory with NoneType.strip().
                sub_path = str(entry.get("path") or entry.get("name") or "")
                try:
                    return await self.fetch_directory(
                        owner,
                        repo,
                        sub_path,
                        branch,
                        max_depth=max_depth - 1,
                        max_files=sub_budget,
                        budget=budget,
                        timeout=timeout,
                        attempts=attempts,
                        file_filter=file_filter,
                    )
                except Exception as exc:
                    logger.warning("Subdirectory recursion failed: %s", exc)
                    return []

            sub_results = await asyncio.gather(
                *(
                    _recurse_subdir(e, b)
                    for e, b in zip(dir_entries, sub_budgets, strict=False)
                ),
            )
            for sub in sub_results:
                results.extend(sub)
        elif remaining_budget <= 0 and dir_entries:
            logger.warning(
                "max_files budget exhausted — skipping %d subdirectories in %s/%s/%s.",
                len(dir_entries),
                owner,
                repo,
                path,
            )

        return results
