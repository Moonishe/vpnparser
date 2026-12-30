"""GitHub publisher with an atomic Git Data API batch.

The batch path reads the current ref, tree and blob SHAs, uploads only changed
blobs, creates one tree and one commit, and updates the branch ref with an
optimistic non-forced update. The legacy single-file method remains as a
boolean-compatible compatibility surface.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import logging
import math
import os
import re
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC
from typing import Any, NoReturn, cast
from urllib.parse import quote, urlsplit

import httpx

from src.utils.net import PinnedAsyncTransport, is_safe_public_url, redact_proxy_url

logger = logging.getLogger(__name__)

# Fallback wait when X-RateLimit-Reset is missing/unparseable.
_DEFAULT_RATELIMIT_WAIT = 60.0
# Upper bound on a single rate-limit sleep to avoid blocking the pipeline forever.
_RATELIMIT_WAIT_CAP = 300.0
#: Retries for the optimistic-lock conflict (409/422): a parallel run or a
#: manual commit can bump the file SHA between our GET and PUT.
_CONFLICT_RETRIES = 2
#: Reads of a branch head after bootstrapping an empty repo: the Contents API
#: commit can lag the Git Data ref endpoint (eventual consistency).
_BOOTSTRAP_REF_RETRIES = 3
#: Ref-update statuses that mean "the branch head is not the commit we based
#: this batch on". GitHub answers a non-fast-forward Git Data API ref update
#: with 422 ("Update is not a fast forward"); 409 is the Contents API's code
#: for the same condition. Only classifying 409 as a conflict turned every
#: real race into a hard publish failure that discarded a fully uploaded batch.
_REF_HEAD_CONFLICT_STATUSES = frozenset({409, 422})

_EMPTY_REPO_BOOTSTRAP_PATH = ".vpnparser-bootstrap"
_EMPTY_REPO_BOOTSTRAP_CONTENT = b"vpnparser bootstrap\n"
_EMPTY_REPO_BOOTSTRAP_MESSAGE = "bootstrap empty repository"
_ERROR_LOG_LIMIT = 300
_GITHUB_API_ORIGIN = "https://api.github.com"
MAX_API_RESPONSE_BYTES = 10 * 1024 * 1024
_DEFAULT_TIMEOUT = 30.0


def _bounded_timeout(value: object, default: float = _DEFAULT_TIMEOUT) -> float:
    if isinstance(value, bool):
        return default
    try:
        timeout = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(timeout) or timeout <= 0:
        return default
    return timeout


def _is_redirect(status_code: int) -> bool:
    """Whether *status_code* is a 3xx this client must never read a body from.

    The publisher's clients are built with ``follow_redirects=False``, so a
    3xx is handed back as a normal "successful" response. Every metadata read
    (blob/tree/commit SHAs, a file object) is then free to parse a redirect
    target as if GitHub had meant it as the answer.
    """
    return 300 <= status_code < 400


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


def _safe_log_text(
    value: object, *, token: str = "", limit: int = _ERROR_LOG_LIMIT
) -> str:
    """Return bounded, credential-redacted text suitable for error logs."""
    text = str(value).strip() or type(value).__name__
    if len(text) > limit * 4:
        text = text[: limit * 4]
    lines = [line.strip() for line in text.splitlines()]
    safe = " | ".join(redact_proxy_url(line) for line in lines)
    if token:
        safe = safe.replace(token, "***")
        safe = safe.replace(quote(token, safe=""), "***")
    if len(safe) > limit:
        safe = f"{safe[: limit - 1]}…"
    return safe


def _git_blob_id(content: bytes) -> str:
    # Match Git's object ID for content comparison.
    return hashlib.sha1(
        b"blob %d\x00" % len(content) + content, usedforsecurity=False
    ).hexdigest()


def _clean_repo_path(path: str) -> str:
    """Normalize and validate a GitHub repository path."""
    path = (path or "").strip().replace("\\", "/").strip("/")
    if not path:
        raise ValueError("repository path must not be empty")
    if path.startswith("/") or re.match(r"^[A-Za-z]:/", path):
        raise ValueError(f"local absolute path is not a repository path: {path!r}")
    parts = [part for part in path.split("/") if part]
    if any(part in (".", "..") for part in parts):
        raise ValueError(f"unsafe repository path: {path!r}")
    return "/".join(parts)


def _clean_owner_repo(value: str, field: str) -> str:
    """Validate a GitHub owner/repo segment (single path component)."""
    text = str(value or "").strip()
    if not text or "/" in text or "\\" in text or text in {".", ".."}:
        raise ValueError(f"unsafe GitHub {field}: {value!r}")
    return text


def _contents_url(owner: str, repo: str, path: str) -> str:
    """Build a safe GitHub Contents API URL path."""
    owner_q = quote(_clean_owner_repo(owner, "owner"), safe="")
    repo_q = quote(_clean_owner_repo(repo, "repo"), safe="")
    clean_path = _clean_repo_path(path)
    path_q = "/".join(quote(part, safe="") for part in clean_path.split("/"))
    return f"/repos/{owner_q}/{repo_q}/contents/{path_q}"


class GitHubPublishError(Exception):
    """Raised when publishing to GitHub fails in a non-recoverable way."""


@dataclass
class PublishOutcome:
    """Typed result of a publish request.

    Path fields use repository paths. ``succeeded`` means that no requested
    change failed; an unchanged batch and a metadata-only batch therefore both
    evaluate as true. The object implements ``bool`` for callers of the former
    boolean publisher API.
    """

    requested: bool = False
    succeeded: bool = True
    failed: bool = False
    changed: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    metadata_only: bool = False
    withheld: list[str] = field(default_factory=list)
    published: list[str] = field(default_factory=list)
    failed_paths: list[str] = field(default_factory=list)
    no_publish: bool = False

    def __post_init__(self) -> None:
        self.failed = bool(self.failed or self.failed_paths or not self.succeeded)
        self.succeeded = bool(self.succeeded and not self.failed)

    def __bool__(self) -> bool:
        return self.succeeded

    def __getitem__(self, key: str) -> Any:
        return self.as_dict()[key]

    @property
    def failed_files(self) -> list[str]:
        return list(self.failed_paths)

    @property
    def changed_paths(self) -> list[str]:
        return list(self.changed)

    @property
    def unchanged_paths(self) -> list[str]:
        return list(self.unchanged)

    @property
    def withheld_paths(self) -> list[str]:
        return list(self.withheld)

    @property
    def published_paths(self) -> list[str]:
        return list(self.published)

    @property
    def is_success(self) -> bool:
        return self.succeeded

    @property
    def is_failed(self) -> bool:
        return self.failed

    @property
    def is_metadata_only(self) -> bool:
        return self.metadata_only

    @property
    def is_withheld(self) -> bool:
        return bool(self.withheld)

    @property
    def state(self) -> str:
        if not self.requested or self.no_publish:
            return "no_publish"
        if self.failed:
            return "failed"
        if self.metadata_only:
            return "metadata_only"
        if self.changed:
            return "published"
        return "unchanged"

    def as_dict(self) -> dict[str, Any]:
        return {
            "requested": self.requested,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "state": self.state,
            "changed": list(self.changed),
            "unchanged": list(self.unchanged),
            "metadata_only": self.metadata_only,
            "withheld": list(self.withheld),
            "published": list(self.published),
            "failed_paths": list(self.failed_paths),
            "no_publish": self.no_publish,
        }

    def to_dict(self) -> dict[str, Any]:
        return self.as_dict()

    @classmethod
    def from_bool(
        cls,
        value: bool,
        *,
        requested: bool = True,
        paths: Iterable[str] = (),
    ) -> PublishOutcome:
        normalized = list(paths)
        return cls(
            requested=requested,
            succeeded=bool(value),
            failed=not bool(value),
            changed=normalized if value else [],
            published=normalized if value else [],
            failed_paths=[] if value else normalized,
            no_publish=not requested,
        )


class GitHubPublisher:
    """Publishes output batches through the Git Data API.

    Lifecycle:
        Prefer ``async with GitHubPublisher(...) as pub:`` so the underlying
        ``httpx.AsyncClient`` is closed. Otherwise call ``await pub.aclose()``
        when done.
    """

    USER_AGENT = "vpn-config-parser/1.0"

    def __init__(
        self,
        token: str,
        owner: str,
        repo: str,
        branch: str = "main",
        api_base: str = "https://api.github.com",
        timeout: float = 30.0,
    ) -> None:
        if not token:
            raise ValueError("GitHub token is required for publishing.")
        if not owner or not repo:
            raise ValueError("GitHub owner and repo are required for publishing.")

        self.token = token
        self.owner = owner
        self.repo = repo
        self.branch = branch
        self.api_base = _normalize_github_api_base(api_base)
        self._timeout = _bounded_timeout(timeout)
        self._client: httpx.AsyncClient | None = None
        self._preflight_api_base: str | None = None
        self._lock = asyncio.Lock()

    # --- client lifecycle ---

    def _headers(self) -> dict[str, str]:
        return {
            "User-Agent": self.USER_AGENT,
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    async def _get_client(self) -> httpx.AsyncClient:
        self.api_base = _normalize_github_api_base(self.api_base)
        if self._client is not None and self._preflight_api_base == self.api_base:
            # The SSRF preflight resolves api.github.com over DNS. Re-running it
            # before every API call duplicated that resolution (the pinned
            # transport resolves again per request anyway) and let one transient
            # resolver failure fail an entire batch against a warm client. The
            # verdict is cached for this client's lifetime only; aclose() drops
            # it, and a changed api_base invalidates it.
            return self._client
        if not await is_safe_public_url(self.api_base, timeout=5.0):
            raise ValueError(
                "Refusing to send GitHub credentials to non-public "
                f"api_base {self.api_base!r}."
            )
        self._preflight_api_base = self.api_base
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

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
            self._preflight_api_base = None

    async def __aenter__(self) -> GitHubPublisher:
        await self._get_client()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: object,
    ) -> None:
        await self.aclose()

    # --- internal helpers ---

    async def _get_file_sha(self, path: str) -> str | None:
        """Return the current blob SHA of ``path``, or None if it doesn't exist.

        Uses GET /repos/{owner}/{repo}/contents/{path}?ref={branch}.
        """
        url = _contents_url(self.owner, self.repo, path)
        client = await self._get_client()
        response = await client.get(url, params={"ref": self.branch})

        # Transient 5xx -> one retry.
        if response.status_code in (500, 502, 503, 504):
            logger.warning(
                "GitHub GET %s hit HTTP %s; retrying once.",
                path,
                response.status_code,
            )
            await asyncio.sleep(2.0)
            response = await client.get(url, params={"ref": self.branch})

        if response.status_code == 404:
            logger.info(
                "File %s does not exist yet in %s/%s — will create.",
                path,
                self.owner,
                self.repo,
            )
            return None

        # Rate-limited 403/429 -> wait & retry once.
        if response.status_code in (403, 429) and self._is_rate_limited(response):
            await self._wait_for_rate_limit(response)
            response = await client.get(url, params={"ref": self.branch})
            if response.status_code == 404:
                return None

        if response.status_code == 409:
            # Repository is empty or branch mismatch — treat as "no file yet".
            logger.warning(
                "GitHub returned 409 for %s/%s (empty repo or branch gone) — treating as missing.",  # noqa: E501
                self.owner,
                self.repo,
            )
            return None

        if response.status_code in (401, 403) and not self._is_rate_limited(response):
            raise GitHubPublishError(
                f"GitHub auth failed for {path}: HTTP {response.status_code} — "
                "check GITHUB_TOKEN/owner/repo.",
            )

        # Ahead of the JSON below, and not inside the >= 400 tail: a 3xx is a
        # "successful" response for this client (follow_redirects=False), and
        # the legacy path read its body as a file object — a redirect body
        # carrying a "sha" became the optimistic-lock token, so the PUT that
        # followed was built on a body GitHub never meant us to read.
        if _is_redirect(response.status_code):
            raise GitHubPublishError(
                f"GitHub returned an unexpected redirect "
                f"(HTTP {response.status_code}) for {path}",
            )

        response.raise_for_status()
        data: Any = response.json()
        if isinstance(data, dict):
            sha = data.get("sha")
            # An empty sha is NOT a valid optimistic-lock token: publishing
            # with "sha": "" yields 422, and the recovery path then mistakes
            # the still-existing file for "deleted during publish" and
            # refuses to recreate it. _required_sha is strict; be strict too.
            if isinstance(sha, str) and sha:
                return sha
        logger.warning(
            "Unexpected SHA response for %s: %s",
            path,
            _safe_log_text(data, token=self.token),
        )
        return None

    @staticmethod
    def _refuse_redirect(path: str, status_code: int) -> None:
        """Log a 3xx the legacy path will not report as a publish.

        The message names the status and the file and nothing else: the
        redirect's ``Location`` is a URL from an untrusted response, and it
        lands in ``run-summary.json`` through the error path.
        """
        logger.error(
            "GitHub answered %s with an unexpected redirect (HTTP %s) — "
            "refusing to report it as published.",
            path,
            status_code,
        )

    @staticmethod
    def _is_rate_limited(response: httpx.Response) -> bool:
        """True when a 403/429 is due to a primary or secondary rate limit."""
        # A bare 429 is always a rate limit, even without Retry-After
        # (GitHub secondary limits sometimes omit the header).
        if response.status_code == 429:
            return True
        if response.headers.get("X-RateLimit-Remaining") == "0":
            return True
        # Secondary rate limit: GitHub sends Retry-After.
        return bool(response.headers.get("Retry-After"))

    async def _wait_for_rate_limit(self, response: httpx.Response) -> None:
        """Sleep until the rate limit resets (bounded by the cap).

        Handles both primary (X-RateLimit-Reset) and secondary
        (Retry-After: seconds or HTTP-date) rate limits.
        """
        wait = _DEFAULT_RATELIMIT_WAIT
        retry_after = response.headers.get("Retry-After")
        if retry_after:
            try:
                wait = max(1.0, float(retry_after))
            except ValueError:
                try:
                    from email.utils import parsedate_to_datetime

                    retry_dt = parsedate_to_datetime(retry_after)
                    if retry_dt.tzinfo is None:
                        # HTTP-dates are GMT; a naive datetime would otherwise
                        # be interpreted in the runner's local timezone.

                        retry_dt = retry_dt.replace(tzinfo=UTC)
                    wait = max(1.0, retry_dt.timestamp() - time.time())
                # OverflowError: a date far beyond datetime's range.
                except (TypeError, ValueError, OSError, OverflowError):
                    pass
        else:
            reset = response.headers.get("X-RateLimit-Reset")
            if reset:
                with contextlib.suppress(TypeError, ValueError):
                    wait = max(1.0, float(reset) - time.time())
        if wait > _RATELIMIT_WAIT_CAP:
            raise GitHubPublishError(
                f"GitHub rate limit exhausted; reset in {wait:.0f}s "
                f"(>{_RATELIMIT_WAIT_CAP}s cap) — aborting publish.",
            )
        logger.warning(
            "GitHub rate limit hit while publishing; sleeping %.1fs before retrying.",
            wait,
        )
        await asyncio.sleep(wait)

    def _git_repo_url(self) -> str:
        owner = quote(_clean_owner_repo(self.owner, "owner"), safe="")
        repo = quote(_clean_owner_repo(self.repo, "repo"), safe="")
        return f"/repos/{owner}/{repo}/git"

    def _ref_url(self) -> str:
        raw_branch = str(self.branch).strip().strip("/")
        if not raw_branch or "/../" in f"/{raw_branch}/" or raw_branch in {".", ".."}:
            raise ValueError(f"unsafe GitHub branch: {self.branch!r}")
        branch = quote(raw_branch, safe="/")
        return f"{self._git_repo_url()}/ref/heads/{branch}"

    async def _request_response(
        self,
        method: str,
        url: str,
        *,
        retry_transient: bool = True,
        allow_status: frozenset[int] = frozenset(),
        **kwargs: Any,
    ) -> httpx.Response:
        client = await self._get_client()
        request_method = getattr(client, method.lower(), None)
        if request_method is None:
            raise GitHubPublishError(f"GitHub client has no {method} method")
        try:
            response = cast(httpx.Response, await request_method(url, **kwargs))
        except httpx.RequestError as exc:
            raise GitHubPublishError(
                f"GitHub {method} request failed: "
                f"{_safe_log_text(exc, token=self.token)}"
            ) from exc
        if retry_transient and response.status_code in (500, 502, 503, 504):
            await asyncio.sleep(2.0)
            try:
                response = cast(httpx.Response, await request_method(url, **kwargs))
            except httpx.RequestError as exc:
                raise GitHubPublishError(
                    f"GitHub {method} retry failed: "
                    f"{_safe_log_text(exc, token=self.token)}"
                ) from exc
        if (
            retry_transient
            and response.status_code in (403, 429)
            and self._is_rate_limited(response)
        ):
            await self._wait_for_rate_limit(response)
            try:
                response = cast(httpx.Response, await request_method(url, **kwargs))
            except httpx.RequestError as exc:
                raise GitHubPublishError(
                    f"GitHub {method} rate-limit retry failed: "
                    f"{_safe_log_text(exc, token=self.token)}"
                ) from exc
        if response.status_code in allow_status:
            return response
        if _is_redirect(response.status_code):
            # Checked BEFORE anything reads the body, and outside the >= 400
            # block it used to live in (where it was unreachable, so the
            # refusal never ran). The client is built with
            # follow_redirects=False, so a 3xx arrives as a "successful"
            # response and its body is parsed as GitHub metadata — a redirect
            # target can perfectly well be JSON with a "sha" field, which is
            # how a batch reported a blob/tree/ref as published off a 302.
            raise GitHubPublishError(
                f"GitHub {method} returned an unexpected redirect "
                f"(HTTP {response.status_code})",
            )
        self._check_response_size(response, method)
        if response.status_code in (401, 403) and not self._is_rate_limited(response):
            raise GitHubPublishError(
                f"GitHub auth failed during {method}: HTTP {response.status_code}",
            )
        if response.status_code >= 400:
            try:
                response.raise_for_status()
            except Exception as exc:
                raise GitHubPublishError(
                    f"GitHub {method} failed with HTTP {response.status_code}",
                ) from exc
            if response.status_code >= 400:
                raise GitHubPublishError(
                    f"GitHub {method} failed with HTTP {response.status_code}",
                )
        return response

    @staticmethod
    def _check_response_size(response: httpx.Response, operation: str) -> None:
        """Reject API bodies larger than 10 MiB before parsing."""
        headers = getattr(response, "headers", None) or {}
        declared: int | None = None
        for key in ("Content-Length", "content-length"):
            raw = headers.get(key)
            if raw is not None:
                try:
                    declared = int(str(raw).strip())
                except (TypeError, ValueError):
                    declared = None
                break
        if declared is not None and declared > MAX_API_RESPONSE_BYTES:
            raise GitHubPublishError(
                f"GitHub {operation} response too large",
            )
        content = getattr(response, "content", None)
        if isinstance(content, (bytes, bytearray)) and len(content) > (
            MAX_API_RESPONSE_BYTES
        ):
            raise GitHubPublishError(
                f"GitHub {operation} response too large",
            )

    @staticmethod
    def _response_json(response: httpx.Response, operation: str) -> dict[str, Any]:
        try:
            data = response.json()
        except Exception as exc:
            raise GitHubPublishError(
                f"GitHub {operation} returned invalid JSON",
            ) from exc
        if not isinstance(data, dict):
            raise GitHubPublishError(f"GitHub {operation} returned a non-object")
        return data

    @staticmethod
    def _required_sha(data: dict[str, Any], operation: str) -> str:
        value = data.get("sha")
        if not isinstance(value, str) or not value:
            raise GitHubPublishError(f"GitHub {operation} returned no SHA")
        return value

    async def _bootstrap_empty_repository(self) -> None:
        response = await self._request_response(
            "put",
            _contents_url(
                self.owner,
                self.repo,
                _EMPTY_REPO_BOOTSTRAP_PATH,
            ),
            allow_status=frozenset({409, 422}),
            json={
                "message": _EMPTY_REPO_BOOTSTRAP_MESSAGE,
                "content": base64.b64encode(
                    _EMPTY_REPO_BOOTSTRAP_CONTENT,
                ).decode("ascii"),
                "branch": self.branch,
            },
        )
        if response.status_code in (409, 422):
            logger.info(
                "GitHub repository %s/%s was initialized concurrently; "
                "checking the branch head.",
                self.owner,
                self.repo,
            )
        else:
            logger.info(
                "Bootstrapped empty GitHub repository %s/%s on %s.",
                self.owner,
                self.repo,
                self.branch,
            )

    async def _git_ref_sha(self, *, bootstrap: bool = True) -> str:
        """Branch head SHA.

        ``bootstrap=False`` keeps this a READ: the post-failure verification in
        :meth:`_ref_head_is` used the default and, on a 404, wrote a
        ``.vpnparser-bootstrap`` commit through the Contents API before still
        reporting "the ref is not there" — an allowed publish created a commit
        while checking whether another commit had landed.
        """
        response = await self._request_response(
            "get",
            self._ref_url(),
            allow_status=frozenset({404, 409}),
        )
        if response.status_code in (404, 409) and not bootstrap:
            raise GitHubPublishError(
                f"GitHub branch head is missing (HTTP {response.status_code})"
            )
        bootstrapped = False
        if response.status_code == 404:
            repository = await self._request_response(
                "get", f"/repos/{self.owner}/{self.repo}"
            )
            metadata = self._response_json(repository, "repository lookup")
            if metadata.get("size") != 0:
                raise GitHubPublishError("GitHub branch does not exist (HTTP 404)")
            await self._bootstrap_empty_repository()
            bootstrapped = True
        elif response.status_code == 409:
            await self._bootstrap_empty_repository()
            bootstrapped = True

        if bootstrapped:
            # A bootstrap commit can take a moment to become visible through
            # the Git Data ref endpoint (eventual consistency / a concurrent
            # runner bootstrapping the same empty repo). Retry the ref read a
            # bounded number of times before declaring the batch failed: the
            # commit already exists on the remote, so a hard failure here used
            # to report a failed publish for an essentially completed state.
            for attempt in range(_BOOTSTRAP_REF_RETRIES):
                response = await self._request_response(
                    "get",
                    self._ref_url(),
                    allow_status=frozenset({404, 409}),
                )
                if response.status_code not in (404, 409):
                    break
                if attempt + 1 < _BOOTSTRAP_REF_RETRIES:
                    await asyncio.sleep(0.5 * (attempt + 1))
            if response.status_code in (404, 409):
                raise GitHubPublishError(
                    "GitHub repository has no branch head after bootstrap "
                    f"(HTTP {response.status_code})"
                )
        if response.status_code == 404:
            raise GitHubPublishError(
                "GitHub repository has no branch head after bootstrap (HTTP 404)"
            )
        data = self._response_json(response, "ref lookup")
        obj = data.get("object")
        if isinstance(obj, dict):
            sha = obj.get("sha")
            if isinstance(sha, str) and sha:
                return sha
        sha = data.get("sha")
        if isinstance(sha, str) and sha:
            return sha
        raise GitHubPublishError("GitHub ref response has no commit SHA")

    async def _git_commit_tree(self, commit_sha: str) -> str:
        url = f"{self._git_repo_url()}/commits/{quote(commit_sha, safe='')}"
        response = await self._request_response("get", url)
        data = self._response_json(response, "commit lookup")
        tree = data.get("tree")
        if isinstance(tree, dict):
            sha = tree.get("sha")
            if isinstance(sha, str) and sha:
                return sha
        sha = data.get("tree_sha")
        if isinstance(sha, str) and sha:
            return sha
        # The commit's own top-level "sha" is deliberately NOT accepted as a
        # tree: it is the commit object itself, and using it as base_tree would
        # ask GitHub to build a tree on a non-tree object. Fail closed instead.
        raise GitHubPublishError("GitHub commit response has no tree SHA")

    async def _git_tree_entries(self, tree_sha: str) -> dict[str, str]:
        url = f"{self._git_repo_url()}/trees/{quote(tree_sha, safe='')}"
        response = await self._request_response("get", url, params={"recursive": "1"})
        data = self._response_json(response, "tree lookup")
        # A truncated tree is a PARTIAL listing: any path missing from it looks
        # changed, so the publisher re-uploads blobs that are already there and
        # can replace an existing path with a fresh blob. Fail closed rather
        # than act on an incomplete view of the branch.
        if data.get("truncated") is True:
            raise GitHubPublishError(
                "GitHub tree response was truncated; refusing to publish "
                "against an incomplete branch listing",
            )
        raw_entries = data.get("tree")
        if isinstance(raw_entries, dict):
            return {
                str(path).strip("/"): str(sha)
                for path, sha in raw_entries.items()
                if isinstance(path, str) and isinstance(sha, str)
            }
        if not isinstance(raw_entries, list):
            raise GitHubPublishError("GitHub tree response has no entries")
        entries: dict[str, str] = {}
        for item in raw_entries:
            if not isinstance(item, dict):
                continue
            path = item.get("path")
            sha = item.get("sha")
            if isinstance(path, str) and isinstance(sha, str):
                entries[path.strip("/")] = sha
        return entries

    async def _ref_head_is(self, commit_sha: str) -> bool:
        """Return True when the branch head currently is *commit_sha*.

        A retried ref update can be answered with an error status even though
        GitHub already applied it, so the only honest success check is the
        remote head itself. Any lookup failure is reported as "not there" —
        a publish must never be called successful on a guess.
        """
        try:
            head = await self._git_ref_sha(bootstrap=False)
        except GitHubPublishError as exc:
            logger.warning(
                "Could not verify the branch head after a failed ref update: %s",
                _safe_log_text(exc, token=self.token),
            )
            return False
        return head == commit_sha

    @staticmethod
    def _raise_batch_conflict(status: int, retries: int) -> NoReturn:
        raise GitHubPublishError(
            f"GitHub {status} conflict updating branch after {retries} retries"
        )

    async def mismatched_files(self, files: Mapping[str, str]) -> list[str]:
        """Compare local text to blobs in one snapshot of the live branch."""
        expected: dict[str, str] = {}
        for path, content in files.items():
            clean_path = _clean_repo_path(path)
            if clean_path in expected:
                msg = "Duplicate repository path in verification"
                raise ValueError(msg)
            expected[clean_path] = _git_blob_id(content.encode("utf-8"))
        if not expected:
            return []
        head = await self._git_ref_sha(bootstrap=False)
        tree = await self._git_commit_tree(head)
        entries = await self._git_tree_entries(tree)
        return [
            path for path, blob_id in expected.items() if entries.get(path) != blob_id
        ]

    async def publish_files(
        self,
        files: Mapping[str, str] | Iterable[tuple[str, str]],
        commit_message: str,
        *,
        metadata_paths: Iterable[str] = (),
        subscription_paths: Iterable[str] = (),
        reraise_errors: bool = False,
    ) -> PublishOutcome:
        """Publish a set of files with one Git Data API commit."""
        pairs = list(files.items()) if isinstance(files, Mapping) else list(files)

        def _failed(items: Iterable[object]) -> list[str]:
            # failed_paths is published verbatim in run-summary.json. A repo
            # path can carry a credential, so apply the same redaction and cap
            # the log surface gets, not the raw caller data. A one-character
            # test stub is not a credential: redacting every "t" would corrupt
            # the path itself.
            token = self.token if len(self.token) >= 8 else ""
            return [
                _safe_log_text(str(value), token=token, limit=200) for value in items
            ]

        requested: list[str] = []
        invalid_paths: list[str] = []
        content_by_path: dict[str, str] = {}
        normalized_pairs: list[tuple[Any, Any]] = []
        for entry_index, item in enumerate(pairs):
            if isinstance(item, dict) and "path" in item and "content" in item:
                normalized_pairs.append((item.get("path"), item.get("content")))
            elif isinstance(item, (tuple, list)) and len(item) == 2:
                normalized_pairs.append((item[0], item[1]))
            else:
                # Anything else is a caller bug, not a file. Indexing it (a bare
                # string used to be read as its first two characters, and a
                # one-character string raised IndexError out of publish_files)
                # would publish a file named after a character of the intended
                # path — a wrong commit is worse than a refused batch.
                # The entry is caller data and can carry a credential; both the
                # log line and the failed-path list are capped and redacted like
                # every other error surface in this module.
                safe_entry = _safe_log_text(str(item), token=self.token, limit=200)
                logger.error(
                    "Invalid publish entry (%s): expected a (path, content) pair",
                    safe_entry,
                )
                return PublishOutcome(
                    requested=True,
                    succeeded=False,
                    failed=True,
                    # failed_paths is a list of REPO PATHS (run-summary shows
                    # it verbatim and callers match it against publish targets).
                    # A redacted rendering of the whole entry is log material,
                    # not a path: name the offending slot instead.
                    failed_paths=[f"invalid-entry[{entry_index}]"],
                )
        for raw_path, content in normalized_pairs:
            try:
                path = _clean_repo_path(str(raw_path))
            except ValueError as exc:
                safe_path = _safe_log_text(str(raw_path), token=self.token, limit=200)
                logger.error(
                    "Invalid publish path %r: %s",
                    safe_path,
                    _safe_log_text(exc, token=self.token),
                )
                invalid_paths.append(safe_path)
                continue
            if isinstance(content, bytes):
                try:
                    content = content.decode("utf-8")
                except UnicodeDecodeError:
                    return PublishOutcome(
                        requested=True,
                        succeeded=False,
                        failed=True,
                        failed_paths=_failed([path]),
                    )
            if not isinstance(content, str):
                return PublishOutcome(
                    requested=True,
                    succeeded=False,
                    failed=True,
                    failed_paths=_failed([path]),
                )
            if path in content_by_path and content_by_path[path] != content:
                return PublishOutcome(
                    requested=True,
                    succeeded=False,
                    failed=True,
                    failed_paths=_failed([path]),
                )
            if path not in content_by_path:
                requested.append(path)
                content_by_path[path] = content
        if invalid_paths:
            return PublishOutcome(
                requested=True,
                succeeded=False,
                failed=True,
                failed_paths=_failed(invalid_paths),
            )
        if not requested:
            return PublishOutcome(requested=True, succeeded=True, no_publish=True)

        encoded: dict[str, bytes] = {}
        for path, content in content_by_path.items():
            try:
                encoded[path] = content.encode("utf-8")
            except Exception:
                logger.exception("Failed to encode content for %s", path)
                return PublishOutcome(
                    requested=True,
                    succeeded=False,
                    failed=True,
                    failed_paths=_failed([path]),
                )

        # A single path is a natural way to call this and must not be iterated
        # character by character ("a.txt" -> a, ., t, x, t), which failed the
        # whole batch as an unsafe path classification.
        def _single_path(value: object) -> Iterable[object]:
            """A lone path — str, Path — treated as one item, not an iterable.

            ``metadata_paths="a.txt"`` used to be iterated character by
            character. An EMPTY string is not a path at all and must stay a
            no-op, as it was before the fix.
            """
            if isinstance(value, (str, os.PathLike)):
                return (value,) if str(value) else ()
            # A bare int is a caller bug, but iterating it raised a raw
            # TypeError out of publish_files instead of the typed
            # PublishOutcome every other rejected argument produces.
            if not isinstance(value, Iterable):
                raise TypeError(
                    "expected a path or an iterable of paths, "
                    f"got {type(value).__name__}"
                )
            return cast("Iterable[object]", value)

        try:
            metadata = {
                _clean_repo_path(str(path)) for path in _single_path(metadata_paths)
            }
            subscriptions = {
                _clean_repo_path(str(path)) for path in _single_path(subscription_paths)
            }
        except (TypeError, ValueError) as exc:
            logger.error("Invalid publish classification path: %s", exc)
            return PublishOutcome(
                requested=True,
                succeeded=False,
                failed=True,
                failed_paths=_failed(requested),
            )
        changed: list[str] = []
        unchanged: list[str] = []
        # Set once a commit for this batch has been created on the remote. On a
        # retry an empty ``changed`` then means "our commit is already there",
        # not "nothing to do".
        commit_created = False
        published_paths: list[str] = []
        try:
            for conflict_attempt in range(_CONFLICT_RETRIES + 1):
                changed = []
                unchanged = []
                # _git_ref_sha bootstraps a missing/empty branch through the
                # Contents API, so it either returns a head or raises: there is
                # no "no base commit" state to build an initial commit from.
                base_commit = await self._git_ref_sha()
                base_tree = await self._git_commit_tree(base_commit)
                remote_entries = await self._git_tree_entries(base_tree)
                for path, content_bytes in encoded.items():
                    local_sha = _git_blob_id(content_bytes)
                    if remote_entries.get(path) == local_sha:
                        unchanged.append(path)
                    else:
                        changed.append(path)

                if not changed:
                    # Every file is already on the branch — but on a RETRY that
                    # can be because OUR commit landed (a PATCH that applied
                    # and answered 5xx is retried, and the second answer is a
                    # 422; the conflict loop then re-reads the head it created).
                    # A no-op outcome there told the caller "no remote commit
                    # was created" while the commit existed.
                    if commit_created:
                        logger.info(
                            "GitHub batch: the branch head already holds the "
                            "commit this batch created; reporting it as published.",
                        )
                        # Same fields the normal success return sets: the
                        # metadata-only flag is read from the outcome, and a
                        # bypass here used to report the batch as a full
                        # subscription publish.
                        # A path cannot be both changed and unchanged: on a
                        # retry the recomputed head makes every file look
                        # unchanged, including the ones OUR commit published.
                        # run-summary used to receive two mutually exclusive
                        # lists for the same file.
                        return PublishOutcome(
                            requested=True,
                            succeeded=True,
                            changed=list(published_paths),
                            unchanged=[
                                path
                                for path in unchanged
                                if path not in published_paths
                            ],
                            published=list(published_paths),
                            metadata_only=bool(
                                published_paths
                                and metadata
                                and not any(
                                    path in subscriptions for path in published_paths
                                )
                            ),
                        )
                    logger.info(
                        "GitHub batch no-op: all requested files are unchanged."
                    )
                    return PublishOutcome(
                        requested=True,
                        succeeded=True,
                        unchanged=unchanged,
                    )

                tree_entries: list[dict[str, str]] = []
                for path in changed:
                    blob_body = {
                        "content": base64.b64encode(encoded[path]).decode("ascii"),
                        "encoding": "base64",
                    }
                    response = await self._request_response(
                        "post",
                        f"{self._git_repo_url()}/blobs",
                        json=blob_body,
                    )
                    blob_data = self._response_json(response, f"blob upload for {path}")
                    blob_sha = self._required_sha(
                        blob_data,
                        f"blob upload for {path}",
                    )
                    tree_entries.append(
                        {
                            "path": path,
                            "mode": "100644",
                            "type": "blob",
                            "sha": blob_sha,
                        },
                    )

                tree_body: dict[str, Any] = {
                    "tree": tree_entries,
                    "base_tree": base_tree,
                }
                tree_response = await self._request_response(
                    "post",
                    f"{self._git_repo_url()}/trees",
                    json=tree_body,
                )
                tree_data = self._response_json(tree_response, "tree creation")
                new_tree_sha = self._required_sha(tree_data, "tree creation")

                commit_body: dict[str, Any] = {
                    "message": commit_message,
                    "tree": new_tree_sha,
                    "parents": [base_commit],
                }
                commit_response = await self._request_response(
                    "post",
                    f"{self._git_repo_url()}/commits",
                    json=commit_body,
                )
                commit_data = self._response_json(commit_response, "commit creation")
                new_commit_sha = self._required_sha(commit_data, "commit creation")
                # The commit object exists on the remote from here on, whether
                # or not the ref update below is answered successfully.
                commit_created = True
                published_paths = list(changed)

                # retry_transient stays ON here. A 429/403 rate limit or a
                # transient 502/503/504 on the final ref update used to fail the
                # whole publish after every blob had already been uploaded; the
                # retry is safe because the update is an idempotent
                # non-fast-forward ref PATCH ({sha, force: false}) that either
                # applies or answers a conflict. 409/422 still mean "someone
                # else moved the branch" and are handled by the conflict path.
                try:
                    ref_response = await self._request_response(
                        "patch",
                        self._ref_url(),
                        allow_status=_REF_HEAD_CONFLICT_STATUSES,
                        json={"sha": new_commit_sha, "force": False},
                    )
                except GitHubPublishError:
                    # GitHub can apply a ref update and still answer with an
                    # error, and the bounded retry above hides that. The batch
                    # blobs are already uploaded, so the only honest success
                    # check is the branch head: accept only when it is already
                    # the new commit, and never report published otherwise.
                    if not await self._ref_head_is(new_commit_sha):
                        raise
                    logger.warning(
                        "GitHub ref update reported a failure but the branch "
                        "head is already at the new commit; treating the batch "
                        "as published.",
                    )
                    break
                if ref_response.status_code in _REF_HEAD_CONFLICT_STATUSES:
                    if conflict_attempt >= _CONFLICT_RETRIES:
                        self._raise_batch_conflict(
                            ref_response.status_code,
                            _CONFLICT_RETRIES,
                        )
                    logger.warning(
                        "GitHub %d conflict updating branch; refreshing "
                        "the head and recomputing the batch "
                        "(retry %d/%d).",
                        ref_response.status_code,
                        conflict_attempt + 1,
                        _CONFLICT_RETRIES,
                    )
                    continue
                break
        except GitHubPublishError as exc:
            logger.error(
                "GitHub batch publish failed: %s",
                _safe_log_text(exc, token=self.token),
            )
            # publish_file is the legacy single-file entry point: its
            # docstring promises raising non-recoverable failures. The batch
            # path normally reports them as a failed outcome instead.
            if reraise_errors:
                raise
            # ``changed`` lists what THIS attempt meant to publish, so putting
            # it in a failed outcome made run-summary claim publish.changed
            # while publish.published was empty — the paths were not changed
            # on the remote at all. A failed batch reports only the failure.
            return PublishOutcome(
                requested=True,
                succeeded=False,
                failed=True,
                changed=[],
                unchanged=unchanged,
                failed_paths=_failed(changed or requested),
            )
        except Exception as exc:
            logger.error(
                "GitHub batch publish failed: %s",
                _safe_log_text(exc, token=self.token),
            )
            return PublishOutcome(
                requested=True,
                succeeded=False,
                failed=True,
                changed=[],
                unchanged=unchanged,
                failed_paths=_failed(changed or requested),
            )

        metadata_only = bool(
            changed and metadata and not any(path in subscriptions for path in changed)
        )
        logger.info(
            "GitHub batch commit created: %d changed, %d unchanged.",
            len(changed),
            len(unchanged),
        )
        return PublishOutcome(
            requested=True,
            succeeded=True,
            changed=changed,
            unchanged=unchanged,
            metadata_only=metadata_only,
            published=list(changed),
        )

    async def publish_batch(
        self,
        files: Mapping[str, str] | Iterable[tuple[str, str]],
        commit_message: str,
        *,
        metadata_paths: Iterable[str] = (),
        subscription_paths: Iterable[str] = (),
    ) -> PublishOutcome:
        """Compatibility alias for :meth:`publish_files`."""
        return await self.publish_files(
            files,
            commit_message,
            metadata_paths=metadata_paths,
            subscription_paths=subscription_paths,
        )

    # --- public API ---

    async def publish_file(self, path: str, content: str, commit_message: str) -> bool:
        """Create or update ``path`` in the repo with ``content``.

        Args:
            path: Repo path for the file (e.g. ``output/subscription.txt``).
            content: UTF-8 text content to commit.
            commit_message: Commit message for the PUT.

        Returns:
            True on success, False on a recoverable failure (409 conflict,
            network error). Raises ``GitHubPublishError`` on non-recoverable
            failures (rate limit beyond cap, missing auth).
        """
        path = _clean_repo_path(path)

        try:
            content_bytes = content.encode("utf-8")
        except Exception:
            logger.exception("Failed to encode content for %s", path)
            return False

        content_b64 = base64.b64encode(content_bytes).decode("ascii")
        client = await self._get_client()
        if callable(getattr(client, "patch", None)):
            return bool(
                await self.publish_files(
                    {path: content},
                    commit_message,
                    reraise_errors=True,
                ),
            )

        # Step 1: fetch current sha (None if file does not exist yet).
        try:
            sha = await self._get_file_sha(path)
        except httpx.HTTPStatusError:
            logger.exception("Failed to GET %s for SHA", path)
            return False
        except GitHubPublishError:
            raise
        except ValueError:
            # A rejected api_base / SSRF guard must not be downgraded to a quiet
            # recoverable failure — surface it so the caller fails closed.
            raise
        except Exception:
            logger.exception("Unexpected error fetching SHA for %s", path)
            return False

        # Step 1.5: skip unchanged files. Every run used to PUT every file,
        # spawning ~13 "auto-update" commits per run even when the content was
        # byte-identical (~11k commits in the publish repository). The SHA the
        # Contents API reports for a file IS its git blob SHA, so comparing it
        # with a locally computed blob hash is exact and needs no extra request.
        # The hash is the git object hash GitHub itself reports — not a
        # security primitive; usedforsecurity=False silences both ruff S324
        # and Bandit B324 in the CI security gate.
        local_blob_sha = _git_blob_id(content_bytes)
        if sha == local_blob_sha:
            logger.info("Unchanged, skipping %s (%s).", path, local_blob_sha[:8])
            return True

        # Step 2: PUT the file.
        url = _contents_url(self.owner, self.repo, path)
        body: dict[str, Any] = {
            "message": commit_message,
            "content": content_b64,
            "branch": self.branch,
        }
        if sha:
            body["sha"] = sha
        # Whether the file existed when we first looked: a 409-retry that
        # re-GETs to None must not silently CREATE the file — it was
        # deleted by a competing commit mid-publish, and resurrecting a
        # deliberately removed subscription is worse than failing closed.
        existed = sha is not None

        client = await self._get_client()
        try:
            response = await client.put(url, json=body)
        except httpx.RequestError:
            logger.exception("Network error publishing %s", path)
            return False

        # Transient 5xx -> one retry (mirrors sources/github API client).
        if response.status_code in (500, 502, 503, 504):
            logger.warning(
                "GitHub PUT %s hit HTTP %s; retrying once.",
                path,
                response.status_code,
            )
            await asyncio.sleep(2.0)
            try:
                response = await client.put(url, json=body)
            except httpx.RequestError:
                logger.exception("Network error on 5xx retry publishing %s", path)
                return False

        # Rate-limited 403/429 -> wait & retry once.
        if response.status_code in (403, 429) and self._is_rate_limited(response):
            await self._wait_for_rate_limit(response)
            try:
                response = await client.put(url, json=body)
            except httpx.RequestError:
                logger.exception("Network error on retry publishing %s", path)
                return False

        if _is_redirect(response.status_code):
            # Ahead of the success check below: a 3xx is "successful" for this
            # client, and the legacy path reported the publish from the status
            # it carries. Nothing in this batch may be called published off a
            # redirect body.
            self._refuse_redirect(path, response.status_code)
            return False

        if response.status_code in (200, 201):
            action = "updated" if sha else "created"
            logger.info(
                "Successfully %s %s in %s/%s.",
                action,
                path,
                self.owner,
                self.repo,
            )
            return True

        # 409 = optimistic-lock race: another run (or a manual commit) bumped
        # the file's SHA after our GET. Re-fetch the SHA and retry a couple of
        # times before giving up — parallel runs are queued by the workflow
        # concurrency group, but manual commits and manual-dispatched runs can
        # still collide.
        if response.status_code == 409:
            for attempt in range(1, _CONFLICT_RETRIES + 1):
                logger.warning(
                    "GitHub 409 conflict publishing %s; fetching fresh SHA "
                    "(retry %d/%d).",
                    path,
                    attempt,
                    _CONFLICT_RETRIES,
                )
                try:
                    sha = await self._get_file_sha(path)
                except GitHubPublishError:
                    # Rate-limit cap mid-recovery is a deliberate abort,
                    # not a recoverable conflict — do not downgrade to False.
                    raise
                except ValueError:
                    raise
                except Exception:
                    logger.exception("Failed to GET %s for SHA after conflict", path)
                    break
                if sha:
                    body["sha"] = sha
                elif existed:
                    logger.error(
                        "File %s was deleted during publish; refusing to recreate it.",
                        path,
                    )
                    return False
                else:
                    # The file was deleted by a competing commit: PUT without
                    # a "sha" key creates it — "sha": null would 422 forever.
                    body.pop("sha", None)
                try:
                    response = await client.put(url, json=body)
                except httpx.RequestError:
                    logger.exception(
                        "Network error on conflict retry publishing %s", path
                    )
                    return False
                # A rate limit answered mid-conflict-recovery must go through
                # the same wait path as the primary PUT: falling through to
                # raise_for_status aborted the publish while GitHub had
                # already told us when to retry.
                if response.status_code in (403, 429) and self._is_rate_limited(
                    response
                ):
                    await self._wait_for_rate_limit(response)
                    try:
                        response = await client.put(url, json=body)
                    except httpx.RequestError:
                        logger.exception(
                            "Network error on rate-limit retry publishing %s",
                            path,
                        )
                        return False
                if response.status_code in (200, 201):
                    action = "updated" if sha else "created"
                    logger.info(
                        "Successfully %s %s in %s/%s (after conflict).",
                        action,
                        path,
                        self.owner,
                        self.repo,
                    )
                    return True
                if _is_redirect(response.status_code):
                    self._refuse_redirect(path, response.status_code)
                    return False
                if response.status_code == 422:
                    # A create-vs-create race surfaced mid-retry: the shared
                    # 422 recovery below can still fix this — don't abort.
                    break
                if response.status_code != 409:
                    break
            else:
                # Loop exhausted with the conflict still unresolved.
                logger.error(
                    "GitHub 409 conflict publishing %s (race or empty repo). Aborting this publish.",  # noqa: E501
                    path,
                )
                return False

        if response.status_code == 422:
            # Create-vs-create race: our GET saw no file (or a stale SHA) but
            # a parallel run created/updated it before our PUT — GitHub
            # answers 422 ("sha wasn't supplied" / invalid sha). Mirror the
            # 409 path: re-fetch the current SHA and retry once. This also
            # recovers the 409-on-GET case where the file actually exists.
            try:
                fresh_sha = await self._get_file_sha(path)
            except GitHubPublishError:
                raise
            except ValueError:
                raise
            except Exception:
                logger.exception("Failed to GET %s for SHA after 422", path)
                fresh_sha = None
            if fresh_sha:
                body["sha"] = fresh_sha
            elif existed:
                # Same fail-closed rule as the 409 path: the file existed
                # at GET time and is gone now — refusing to recreate a
                # deliberately removed subscription.
                logger.error(
                    "File %s was deleted during publish; refusing to recreate it.",
                    path,
                )
                return False
            else:
                # File deleted concurrently: retry as create (no sha).
                body.pop("sha", None)
            try:
                response = await client.put(url, json=body)
            except httpx.RequestError:
                logger.exception("Network error on 422 retry publishing %s", path)
                return False
            if response.status_code in (403, 429) and self._is_rate_limited(response):
                # Cap exhaustion raises GitHubPublishError (deliberate abort).
                await self._wait_for_rate_limit(response)
                try:
                    response = await client.put(url, json=body)
                except httpx.RequestError:
                    logger.exception("Network error on 422 rate-limit retry %s", path)
                    return False
            if response.status_code in (200, 201):
                if fresh_sha:
                    logger.info(
                        "Successfully updated %s in %s/%s (after 422 race).",
                        path,
                        self.owner,
                        self.repo,
                    )
                else:
                    logger.info(
                        "Successfully created %s in %s/%s (after 422 race).",
                        path,
                        self.owner,
                        self.repo,
                    )
                return True
            if _is_redirect(response.status_code):
                self._refuse_redirect(path, response.status_code)
                return False
            try:
                detail = response.json()
            except Exception:
                detail = response.text
            logger.error(
                "GitHub 422 publishing %s: %s",
                path,
                _safe_log_text(detail, token=self.token),
            )
            return False

        # Auth failures are config errors, not transient publish failures.
        if response.status_code in (401, 403) and not self._is_rate_limited(response):
            raise GitHubPublishError(
                f"GitHub publish auth failed for {path}: HTTP "
                f"{response.status_code} — check GITHUB_TOKEN/owner/repo.",
            )
        # Any other non-2xx.
        try:
            response.raise_for_status()
        except httpx.HTTPStatusError:
            logger.exception(
                "GitHub publish failed for %s: HTTP %s",
                path,
                response.status_code,
            )
            return False

        return False
