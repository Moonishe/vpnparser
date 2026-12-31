"""Source manager — orchestrates fetching VPN configs from all configured sources.

Loads source definitions from ``config/sources.json`` and runtime settings from
``config/settings.yaml``, then fetches files concurrently from each enabled
source via :class:`GitHubClient`. Per-source errors are isolated: one failing
source never stops the others.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import random
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, NoReturn
from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit
from weakref import WeakKeyDictionary

import httpx

from src.parsers.base import find_all_links
from src.scheduler.settings import Settings, load_settings_strict
from src.sources.github import (
    GitHubClient,
    SourceBudget,
    _retry_after_delay,
    charge_source_content,
    count_source_links,
)
from src.sources.list_types import (
    DEFAULT_LIST_TYPE,
    infer_source_list_type,
    normalize_config_list_type,
)
from src.sources.source_options import (
    DEFAULT_FETCH_ATTEMPTS,
    DEFAULT_FETCH_TIMEOUT,
    DEFAULT_LISTED_URL_ATTEMPTS,
    _direct_fetch_overrides,
    _fetch_timeout,
    _file_filter_predicate,
    _filter_files,
    _float_source_value,
    _int_source_value,
    _source_default_country,
)
from src.utils.http import read_limited_text
from src.utils.net import (
    RESOLVER_CONCURRENCY,
    SAFE_URL_SCHEMES,
    pinned_reuse_headers,
    redact_proxy_url,
    resolve_global_ips,
)
from src.utils.paths import resolve_project_path

logger = logging.getLogger(__name__)

#: Statuses httpx treats as redirects. Followed manually so every hop can be
#: re-validated against the SSRF guard. 300/305/306 are included for
#: completeness (httpx would otherwise treat them as a normal body);
#: 304 (Not Modified) is deliberately excluded — it is not a redirect.
_REDIRECT_STATUSES = frozenset({300, 301, 302, 303, 305, 306, 307, 308})

#: Maximum number of redirects followed for one untrusted URL.
_MAX_REDIRECT_HOPS = 5

#: Hard cap on the body accepted from one untrusted URL. The listed URLs are
#: written by a third party, so an endless or multi-gigabyte stream must not be
#: buffered into memory — the httpx timeout bounds idle time, not volume.
MAX_DOWNLOAD_BYTES = 12 * 1024 * 1024

_DEFAULT_MAX_BYTES_PER_SOURCE = 16 * 1024 * 1024
_DEFAULT_MAX_LINKS_PER_SOURCE = 50_000
_DEFAULT_MAX_FILES_PER_SOURCE = 200
_DEFAULT_MAX_BYTES_PER_RUN = 128 * 1024 * 1024
_DEFAULT_MAX_LINKS_PER_RUN = 200_000
_DEFAULT_MAX_FILES_PER_RUN = 1_000

#: Wall-clock budget for one attempt at one untrusted URL, as a multiple of the
#: per-operation ``timeout``. httpx restarts its read timer on every chunk, so a
#: host dripping one byte just before each read timeout keeps the stream open
#: forever while staying far below MAX_DOWNLOAD_BYTES. The budget also covers
#: the whole redirect chain, which is several operations by itself.
DOWNLOAD_TIMEOUT_FACTOR = 4.0

#: Fallbacks for the per-source ``timeout``/``attempts`` knobs live in
#: :mod:`src.sources.source_options` and are imported above.

#: Process-wide ceiling on untrusted downloads in flight. Two constraints pin it:
#: every fetch keeps one host lookup busy while it validates its target, and
#: more than :data:`~src.utils.net.RESOLVER_CONCURRENCY` lookups at once queue
#: past their own resolve timeout — a healthy source then looks unresolvable
#: and is dropped as non-public. The memory side used to be "same constant":
#: with :data:`MAX_DOWNLOAD_BYTES` buffered per fetch plus the decode copy,
#: 50 in-flight downloads peaked near 1.5 GB — enough to OOM a runner alongside
#: the later Xray stage. The download ceiling is therefore derived from the
#: byte budget, and the resolver still bounds it from above via ``min(...)``.
#: The per-source ``max_concurrent_urls`` semaphores enforce neither bound:
#: the shipped config alone runs four url-list sources of 20 at once.
#: The per-fetch cost counts the body (12 MiB cap) plus its decoded str copy
#: and split churn — the repo's own measurements put one fetch near 30 MB
#: with non-ASCII payloads, ~2.5x the body bytes the old estimate used.
#: The 384 MiB total download budget keeps the fetch stage at ~5% of a
#: 7 GB Actions runner's usable memory, leaving headroom for the Xray stage.
_FETCH_MEMORY_BUDGET_MIB = 30
_MAX_DOWNLOADS_FOR_MEMORY = max(1, (384 // _FETCH_MEMORY_BUDGET_MIB))

#: A comma or semicolon only separates two URLs when a ``scheme://`` follows
#: it. Inside a single URL both are legal characters (``.../list?alpn=h3,h2``,
#: ``.../fetch?x=1;y=2``): the old blanket ``replace(",", " ")`` silently
#: truncated such URLs and fetched the wrong address. ``;`` is used
#: interchangeably with ``,`` by index lists, and in the middle it otherwise
#: glues two URLs together and loses the second one.
_URL_SCHEME_SEPARATOR_RE = re.compile(r"[,;](?=[A-Za-z][A-Za-z0-9+.\-]*://)")

#: Characters that merely *delimit* URLs in these index files. Trimmed from the
#: two ENDS of a candidate only — a separator in the middle of a path or query
#: is part of the URL and must survive (see :func:`_trim_url_candidate`).
_URL_SEPARATOR_CHARS = ",;\t\r\n"

#: Jitter applied to a retry pause, as a fraction of the requested delay. The
#: same shape the GitHub paths use: parallel url-list fetches derive the very
#: same delay from the very same ``Retry-After`` and must not retry in lockstep.
_RETRY_JITTER = 0.25

MAX_INFLIGHT_DOWNLOADS = min(RESOLVER_CONCURRENCY, _MAX_DOWNLOADS_FOR_MEMORY)


def _trim_url_candidate(value: str) -> str:
    """Strip list separators from both ends of one index-line token.

    A trailing comma is the common shape (``"https://host/list.txt,"``) and it
    used to end up inside the fetched URL; a leading one appears when the split
    on a scheme-following comma left the separator behind. Only the ends are
    touched, so ``https://host/list?alpn=h3,h2`` and
    ``https://host/path,with,commas.txt`` are handed over intact.
    """
    return value.strip().strip(_URL_SEPARATOR_CHARS).strip()


#: Addresses tried per hop before the hop is declared unreachable. Pinning the
#: connection to one validated address (see :class:`_PinnedTarget`) loses the
#: connector's own walk over the ``getaddrinfo`` list, so a host whose first
#: answer is unroutable here — an AAAA record on an IPv4-only runner — must
#: still fall back to the next one.
_MAX_PINNED_ADDRESSES = 4

#: One gate per event loop: an ``asyncio.Semaphore`` binds to the loop that
#: first blocks on it, so a single module-level instance would raise "bound to a
#: different event loop" as soon as a second ``asyncio.run`` contended for it.
#: Every fetch of one run shares a loop, which is the scope that shares the
#: resolver pool and the memory budget.
_download_gates: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    WeakKeyDictionary()
)


def _host_literal(host: str) -> str:
    """Return *host* in URL form, re-bracketing an IPv6 literal."""
    return f"[{host}]" if ":" in host else host


def _redact_url(url: str) -> str:
    """Mask userinfo and credential query values for logs and published errors.

    Delegates to the shared redactor: GitHub raw ``download_url``s carry
    ``?token=`` for private repos, and these strings land in ``run-summary.json``.
    """
    return redact_proxy_url(url)


def _safe_error_message(exc: BaseException, *, limit: int = 300) -> str:
    """Short, bounded, single-line error text for logs and results.

    Full tracebacks and long messages can expose internal paths and stack
    structure; error strings also land in ``run-summary.json``, which is
    published to the repository. URL credentials (``user:pass@host``) are
    masked — httpx error strings embed the full request URL. The traceback
    itself stays in the debug log.
    """
    text = str(exc).strip() or type(exc).__name__
    # Error strings (and httpx ones in particular) can embed the full request
    # URL with credentials, sometimes across several lines; redact every line,
    # not just the first, before the value lands in run-summary.json.
    lines = [ln.strip() for ln in text.splitlines()] or [type(exc).__name__]
    joined = " | ".join(_redact_url(ln) for ln in lines)
    if len(joined) > limit:
        joined = f"{joined[: limit - 1]}…"
    return joined


def _download_gate() -> asyncio.Semaphore:
    """Return the download gate of the running event loop, creating it once."""
    loop = asyncio.get_running_loop()
    gate = _download_gates.get(loop)
    if gate is None:
        gate = asyncio.Semaphore(MAX_INFLIGHT_DOWNLOADS)
        _download_gates[loop] = gate
    return gate


@dataclass(frozen=True)
class _PinnedTarget:
    """A URL bound to the addresses its host was actually validated on.

    Validating the *name* and then handing the same name to httpx leaves a
    check-to-connect window: httpx resolves independently, so a record with
    TTL 0 can answer the guard with a public address and the connection with
    ``127.0.0.1`` or ``169.254.169.254`` (DNS rebinding). Connecting to the
    address the guard approved closes the window.

    Attributes:
        connect_urls: ``url`` with its host replaced by each approved address.
        host_header: ``Host`` value carrying the original host and port, so
            virtual hosting keeps working.
        extensions: httpx request extensions; ``sni_hostname`` keeps TLS
            negotiating and verifying against the hostname, not the address.
        reuse_headers: headers that keep the request off a pooled connection.
            A rewritten origin is the pool key, so a hostname request would
            otherwise be served over another host's already-verified TLS
            session — see :func:`src.utils.net.pinned_reuse_headers`.
    """

    connect_urls: tuple[str, ...]
    host_header: str
    extensions: dict[str, str]
    reuse_headers: dict[str, str] = field(default_factory=dict)


class SourceConfigError(ValueError):
    """The source configuration cannot be loaded safely."""


_SOURCE_TYPES = frozenset({"subscription", "raw", "url", "url-list"})
_SOURCE_FIELDS = frozenset(
    {
        "name",
        "type",
        "format",
        "list_type",
        "group",
        "category",
        "bucket",
        "enabled",
        "disabled",
        "owner",
        "repo",
        "path",
        "branch",
        "url",
        "filename",
        "default_country",
        "timeout",
        "attempts",
        "max_depth",
        "max_files",
        "max_concurrent_urls",
        "include_files",
        "exclude_files",
    }
)
_SOURCE_STRING_FIELDS = frozenset(
    {"name", "owner", "repo", "path", "branch", "url", "filename"}
)
_SOURCE_NUMBER_FIELDS = frozenset(
    {"timeout", "attempts", "max_depth", "max_files", "max_concurrent_urls"}
)
_SOURCE_LIST_FIELDS = frozenset({"include_files", "exclude_files"})
_DISABLED_FIELDS = frozenset({"at", "reason", "auto"})


def _source_error(location: str, message: str) -> NoReturn:
    msg = f"{location}: {message}"
    raise SourceConfigError(msg)


def _source_string(value: Any, location: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        _source_error(location, f"expected string, got {type(value).__name__}")
    text = value.strip()
    if not text and not allow_empty:
        _source_error(location, "must not be empty")
    return text


def _source_number(value: Any, location: str) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _source_error(location, f"expected number, got {type(value).__name__}")
    return value


def _source_bool(value: Any, location: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "yes", "on", "1"}:
            return True
        if normalized in {"false", "no", "off", "0"}:
            return False
    _source_error(location, f"expected boolean, got {type(value).__name__}")


def _source_url(value: Any, location: str) -> str:
    text = _source_string(value, location)
    parsed = urlparse(text)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        _source_error(location, "must be an absolute HTTP/HTTPS URL")
    try:
        _ = parsed.port
    except ValueError:
        _source_error(location, "has an invalid port")
    return text


def _source_repo_path(value: Any, location: str, *, allow_empty: bool) -> str:
    text = _source_string(value, location, allow_empty=allow_empty)
    normalized = text.replace("\\", "/")
    if (
        normalized.startswith("/")
        or (len(normalized) > 1 and normalized[1] == ":")
        or any(part in {".", ".."} for part in normalized.split("/"))
    ):
        _source_error(location, "must be a repository-relative path")
    return normalized


def _source_list_type(value: Any, location: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _source_error(location, "must be a non-empty list_type string")
    try:
        return normalize_config_list_type(value)
    except (TypeError, ValueError) as exc:
        _source_error(location, str(exc))


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _source_error("sources", f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _validate_disabled(value: Any, location: str) -> None:
    disabled = value
    if not isinstance(disabled, dict):
        _source_error(location, f"expected mapping, got {type(disabled).__name__}")
    unknown = sorted(str(key) for key in disabled if str(key) not in _DISABLED_FIELDS)
    if unknown:
        _source_error(location, f"unknown disabled key(s): {', '.join(unknown)}")
    if "at" in disabled:
        _source_string(disabled["at"], f"{location}.at")
    if "reason" in disabled:
        _source_string(disabled["reason"], f"{location}.reason")
    if "auto" in disabled:
        _source_bool(disabled["auto"], f"{location}.auto")


def validate_source_definition(
    source: Any,
    index: int | None = None,
    *,
    require_runtime: bool = True,
) -> dict[str, Any]:
    """Validate one source definition without discarding malformed entries."""
    location = "source" if index is None else f"sources[{index}]"
    if not isinstance(source, dict):
        _source_error(location, f"expected mapping, got {type(source).__name__}")
    unknown = sorted(str(key) for key in source if str(key) not in _SOURCE_FIELDS)
    if unknown:
        _source_error(location, f"unknown field(s): {', '.join(unknown)}")

    for key in sorted(_SOURCE_STRING_FIELDS):
        if key in source:
            if source[key] is None:
                continue
            allow_empty = key == "path"
            _source_string(source[key], f"{location}.{key}", allow_empty=allow_empty)
    for key in sorted(_SOURCE_NUMBER_FIELDS):
        if key in source:
            if source[key] is None:
                continue
            _source_number(source[key], f"{location}.{key}")
    for key in sorted(_SOURCE_LIST_FIELDS):
        if key in source:
            value = source[key]
            if value is None:
                continue
            if not isinstance(value, list):
                _source_error(
                    f"{location}.{key}",
                    f"expected list, got {type(value).__name__}",
                )
            for item_index, item in enumerate(value):
                _source_string(item, f"{location}.{key}[{item_index}]")
    if "enabled" in source:
        _source_bool(source["enabled"], f"{location}.enabled")
    if "disabled" in source:
        _validate_disabled(source["disabled"], f"{location}.disabled")
    if "default_country" in source and source["default_country"] is not None:
        _source_string(source["default_country"], f"{location}.default_country")

    # An explicit JSON null is "the key is not set", not "the value is wrong".
    # ``infer_source_list_type`` already skips it (``source[key] is not None``),
    # so a document written that way inferred a type here and was rejected
    # there — one null in a DISABLED source aborted the whole run before any
    # fetch. The ``default_country`` check above makes the same distinction.
    list_values = [
        (key, source[key])
        for key in ("list_type", "group", "category", "bucket")
        if key in source and source[key] is not None
    ]
    normalized_types: set[str] = set()
    for key, value in list_values:
        normalized = _source_list_type(value, f"{location}.{key}")
        normalized_types.add(normalized)
    if len(normalized_types) > 1:
        values = ", ".join(repr(value) for _key, value in list_values)
        _source_error(location, f"conflicting list_type values: {values}")

    source_type = source.get("type")
    if source_type is not None:
        _source_string(source_type, f"{location}.type")
    if "format" in source:
        if (
            source["format"] != "vless-checker"
            or str(source_type).strip().lower() != "url"
        ):
            _source_error(
                f"{location}.format", "expected vless-checker on a url source"
            )
        if not normalized_types or DEFAULT_LIST_TYPE in normalized_types:
            _source_error(
                f"{location}.list_type", "vless-checker requires blacklist or whitelist"
            )
    if "path" in source:
        _source_repo_path(
            source["path"],
            f"{location}.path",
            allow_empty=(
                isinstance(source_type, str) and source_type.strip().lower() == "raw"
            ),
        )
    if "url" in source:
        _source_url(source["url"], f"{location}.url")
    if require_runtime:
        _source_string(source.get("name"), f"{location}.name")
        if not isinstance(source_type, str) or not source_type.strip():
            _source_error(f"{location}.type", "is required")
        stype = source_type.strip().lower()
        if stype not in _SOURCE_TYPES:
            expected = ", ".join(sorted(_SOURCE_TYPES))
            _source_error(
                f"{location}.type",
                f"unknown source type {source_type!r}; expected {expected}",
            )
        if stype in {"url", "url-list"}:
            if "url" not in source:
                _source_error(f"{location}.url", "is required")
            _source_url(source["url"], f"{location}.url")
        else:
            has_direct_url = stype == "subscription" and bool(source.get("url"))
            if not has_direct_url:
                for key in ("owner", "repo"):
                    if key not in source:
                        _source_error(f"{location}.{key}", "is required")
                    _source_string(source[key], f"{location}.{key}")
            if "url" in source:
                _source_url(source["url"], f"{location}.url")
            if stype == "raw" and "path" not in source:
                _source_error(
                    f"{location}.path",
                    "is required for raw; use an empty string for repository root",
                )
            if "path" in source:
                _source_repo_path(
                    source["path"],
                    f"{location}.path",
                    allow_empty=stype == "raw",
                )
            if (
                stype == "subscription"
                and not has_direct_url
                and ("path" not in source or not str(source.get("path") or "").strip())
            ):
                _source_error(f"{location}.path", "is required for subscription")
    return source


def validate_sources_document(
    data: Any, *, source_path: str | Path | None = None
) -> list[dict[str, Any]]:
    """Validate the complete sources JSON document."""
    location = str(source_path) if source_path is not None else "sources"
    if not isinstance(data, dict):
        _source_error(location, f"root must be an object, got {type(data).__name__}")
    unknown = sorted(str(key) for key in data if str(key) != "sources")
    if unknown:
        _source_error(location, f"unknown root field(s): {', '.join(unknown)}")
    if "sources" not in data:
        _source_error(location, "missing required root field 'sources'")
    sources = data["sources"]
    if not isinstance(sources, list):
        _source_error(
            f"{location}.sources",
            f"expected list, got {type(sources).__name__}",
        )
    return [
        validate_source_definition(source, index, require_runtime=True)
        for index, source in enumerate(sources)
    ]


@dataclass
class SourceResult:
    """Result of fetching a single source.

    Attributes:
        source_name: Name of the source (from sources.json).
        files: List of ``(filename, content)`` tuples. For ``subscription``
            sources the single file is included here as one tuple.
        error: Error message if the fetch failed; ``None`` on success.
    """

    source_name: str
    files: list[tuple[str, str]] = field(default_factory=list)
    error: str | None = None
    list_type: str = DEFAULT_LIST_TYPE
    default_country: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


def _vless_checker_lists(content: str, budget: SourceBudget) -> dict[str, str]:
    """Read tiagorrg/vless-checker docs/keys.json without following metadata URLs."""
    size = len(content.encode("utf-8"))
    if size > 1024 * 1024 or not budget.fits(byte_count=size, file_count=1):
        msg = "vless-checker document exceeds its size or file budget"
        raise ValueError(msg)
    try:
        doc = json.loads(content, object_pairs_hook=_json_object)
    except (ValueError, RecursionError):
        msg = "invalid vless-checker JSON"
        raise ValueError(msg) from None
    if not isinstance(doc, dict):
        msg = "expected a vless-checker object"
        raise TypeError(msg)

    countries = ("baltics", "finland", "germany", "sweden", "netherlands", "poland")
    black = [doc.get(key) for key in countries]
    other = doc.get("other_countries")
    if isinstance(other, dict):
        black.extend(other.values())
    white = [doc.get(f"w_{key}") for key in (*countries, "other")]
    white.append(doc.get("russia"))
    output: dict[str, str] = {}
    link_count = 0
    for kind, groups in (("blacklist", black), ("whitelist", white)):
        # best repeats the first top10 entry. Keep distinct transports, paths
        # and credentials on the same endpoint for the regular parser.
        unique: dict[str, None] = {}
        for group in groups:
            if not isinstance(group, dict):
                continue
            keys = [group.get("best")]
            top = group.get("top10")
            if isinstance(top, list):
                keys.extend(row.get("key") for row in top[:10] if isinstance(row, dict))
            for key in keys:
                if (
                    isinstance(key, str)
                    and key.startswith("vless://")
                    and key.count("://") == 1
                    and not re.search(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]", key)
                    and find_all_links(key) == [key]
                ):
                    unique[key] = None
                    link_count += 1
        output[kind] = "\n".join(unique)
    # JSON escapes can hide scheme delimiters from the raw link counter.
    if not budget.charge(
        byte_count=size,
        file_count=1,
        link_count=max(link_count, count_source_links(content)),
    ):
        msg = "vless-checker document exceeds its fetch budget"
        raise ValueError(msg)
    return output


class SourceManager:
    """Loads config and fetches from all enabled GitHub sources concurrently."""

    def __init__(
        self,
        sources_file: str | Path = "config/sources.json",
        settings_file: str | Path = "config/settings.yaml",
        github_token: str | None = None,
    ) -> None:
        self.sources_file = self._resolve_config_path(sources_file, "sources_file")
        self.settings_file = self._resolve_config_path(settings_file, "settings_file")
        self.github_token = github_token

        # Loaded config ------------------------------------------------------
        self.settings: dict[str, Any] = self._load_settings()
        self.sources: list[dict[str, Any]] = self._load_sources()
        self._run_budget = self._new_run_budget()
        self._checker_feeds: (
            dict[tuple[str, float, int], asyncio.Task[dict[str, str]]] | None
        ) = None

        # Concurrency control ------------------------------------------------
        max_concurrent = self._settings_sources().get("max_concurrent_fetches", 10)
        try:
            max_concurrent = int(max_concurrent)
        except (TypeError, ValueError, OverflowError):
            # Defence in depth only. The real guard lives in
            # settings._validate_number, which load_settings_strict applies
            # before this __init__ runs and which rejects `.inf` outright —
            # so `int(float("inf"))` cannot reach this line through the normal
            # path. It stays for callers that construct SourceManager with a
            # hand-built settings mapping (bypassing the schema).
            logger.warning(
                "sources.max_concurrent_fetches=%r is not a usable integer — using 10.",
                max_concurrent,
            )
            max_concurrent = 10
        self._semaphore = asyncio.Semaphore(max(1, min(max_concurrent, 50)))

        # GitHub client (lazily used inside fetch_source; lifecycle owned here)
        # `or` (not the get() default): a present-but-empty key — YAML parses
        # bare "github_api_base:" as None — must not reach GitHubClient, whose
        # api_base.rstrip("/") would crash the whole pipeline at startup.
        api_base = (
            self._settings_sources().get("github_api_base") or "https://api.github.com"
        )
        self._github = GitHubClient(token=github_token, api_base=api_base)

    # --- config loading ---

    @staticmethod
    def _resolve_config_path(path: str | Path, field: str) -> Path:
        try:
            return resolve_project_path(path)
        except (TypeError, ValueError, OSError) as exc:
            msg = f"{field} is invalid: {exc}"
            raise SourceConfigError(msg) from exc

    def _settings_sources(self) -> dict[str, Any]:
        raw = self.settings.get("sources", {})
        if not isinstance(raw, dict):
            msg = f"settings.sources must be a mapping, got {type(raw).__name__}"
            raise SourceConfigError(msg)
        return raw

    def _new_run_budget(self) -> SourceBudget:
        config = self._settings_sources()
        return SourceBudget(
            max_bytes=Settings.as_int(
                config.get("max_bytes_per_run"),
                _DEFAULT_MAX_BYTES_PER_RUN,
                minimum=1,
            ),
            max_links=Settings.as_int(
                config.get("max_links_per_run"),
                _DEFAULT_MAX_LINKS_PER_RUN,
                minimum=1,
            ),
            max_files=Settings.as_int(
                config.get("max_files_per_run"),
                _DEFAULT_MAX_FILES_PER_RUN,
                minimum=1,
            ),
        )

    def _new_source_budget(self) -> SourceBudget:
        config = self._settings_sources()
        return SourceBudget(
            max_bytes=Settings.as_int(
                config.get("max_bytes_per_source"),
                _DEFAULT_MAX_BYTES_PER_SOURCE,
                minimum=1,
            ),
            max_links=Settings.as_int(
                config.get("max_links_per_source"),
                _DEFAULT_MAX_LINKS_PER_SOURCE,
                minimum=1,
            ),
            max_files=Settings.as_int(
                config.get("max_files_per_source"),
                _DEFAULT_MAX_FILES_PER_SOURCE,
                minimum=1,
            ),
            global_budget=self._run_budget,
        )

    def _load_settings(self) -> dict[str, Any]:
        if not self.settings_file.exists():
            msg = f"Settings file not found: {self.settings_file}"
            raise FileNotFoundError(msg)
        if not self.settings_file.is_file():
            msg = f"Settings path is not a file: {self.settings_file}"
            raise ValueError(msg)
        return load_settings_strict(str(self.settings_file), validate_paths=True)

    def _load_sources(self) -> list[dict[str, Any]]:
        if not self.sources_file.exists():
            msg = f"Sources file not found: {self.sources_file}"
            raise FileNotFoundError(msg)
        if not self.sources_file.is_file():
            msg = f"Sources path is not a file: {self.sources_file}"
            raise ValueError(msg)
        try:
            # utf-8-sig like the settings loaders: config/sources.json is
            # routinely hand-edited (and a Windows PowerShell 5.1 `>` redirect
            # writes a BOM), and a leading U+FEFF made json.load abort the whole
            # run with "Expecting value" — the pipeline never started.
            with self.sources_file.open("r", encoding="utf-8-sig") as fh:
                data = json.load(fh, object_pairs_hook=_json_object)
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            msg = f"Failed to load sources file {self.sources_file}: {exc}"
            raise SourceConfigError(msg) from exc
        return validate_sources_document(data, source_path=self.sources_file)

    # --- public API ---

    def enabled_sources(self) -> list[dict[str, Any]]:
        """Return only sources that are enabled.

        Hand-written string values are parsed rather than tested for
        truthiness: ``"true"``/``"yes"``/``"1"``/``"on"`` enable a source and
        ``"false"``/``"no"``/``"0"``/``"off"`` disable it. Plain ``bool(...)``
        would enable ``"false"`` — every non-empty string is truthy.
        """
        validated = [
            validate_source_definition(source, require_runtime=False)
            for source in self.sources
        ]
        return [
            source
            for source in validated
            if Settings.as_bool(source.get("enabled", False), default=False)
        ]

    async def fetch_all(self) -> list[SourceResult]:
        """Fetch from all enabled sources concurrently.

        Concurrency is bounded by ``max_concurrent_fetches`` from settings.
        Per-source errors are captured in ``SourceResult.error`` and never
        propagate to the caller. Returns results in the same order as the
        enabled sources appear in ``sources.json``.
        """
        enabled = self.enabled_sources()
        if not enabled:
            logger.info("No enabled sources to fetch.")
            return []

        self._run_budget = self._new_run_budget()
        tasks = [self._fetch_with_semaphore(s) for s in enabled]
        # return_exceptions=True so one raising task can never discard the
        # results of all the others — fulfils the "never propagate" contract.
        # Both list types must come from one snapshot and charge its budget once.
        self._checker_feeds = {}
        try:
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            self._checker_feeds = None
        results: list[SourceResult] = []
        for source, raw in zip(enabled, raw_results, strict=False):
            if isinstance(raw, Exception):
                name = (
                    source.get("name", "<unnamed>")
                    if isinstance(source, dict)
                    else "<unnamed>"
                )
                logger.error(
                    "Unhandled error fetching source '%s': %s",
                    name,
                    _safe_error_message(raw),
                )
                logger.debug("Fetch of source '%s' raised:", name, exc_info=raw)
                # Same declared metadata as every success path of
                # fetch_source: the parse stage reads list_type and
                # default_country off the result even for a failed fetch, so
                # leaving them at their dataclass defaults here made this the
                # one place where a source's own hints silently vanished —
                # an operator could not even tell WHICH list or country the
                # crashed source belonged to.
                list_type, default_country = self._declared_hints(source)
                results.append(
                    SourceResult(
                        source_name=name,
                        error=_safe_error_message(raw),
                        list_type=list_type,
                        default_country=default_country,
                    )
                )
            elif isinstance(raw, BaseException):
                # Cancellation / system exit — must propagate, not be swallowed.
                raise raw
            else:
                results.append(raw)
        return results

    def _declared_hints(self, source: Any) -> tuple[str, str | None]:
        """Return ``(list_type, default_country)`` declared by *source*.

        Reads the two hints through exactly the helpers :meth:`fetch_source`
        uses, so an error result reports the same metadata a success result
        would. Defensive by construction: this runs on the crash path, where
        the definition itself may be what is broken, so a hint that cannot be
        read degrades to the :data:`DEFAULT_LIST_TYPE` / ``None`` defaults
        instead of replacing the original error with a new traceback.
        """
        if not isinstance(source, dict):
            return DEFAULT_LIST_TYPE, None
        # Broad on purpose in BOTH reads: this is the crash-reporting path, and
        # a hint that cannot be read must not raise a second time on top of the
        # failure being reported. The narrower ``(TypeError, ValueError)`` this
        # list_type read used had let any other exception escape
        # fetch_all's gather loop, where it would abort the whole batch and
        # discard the results of every other source — breaking the "per-source
        # errors never propagate" contract for a metadata lookup.
        try:
            list_type = infer_source_list_type(source)
        except Exception:
            list_type = DEFAULT_LIST_TYPE
        try:
            default_country = self._source_default_country(source)
        except Exception:
            default_country = None
        return list_type, default_country

    async def _fetch_with_semaphore(self, source: dict[str, Any]) -> SourceResult:
        async with self._semaphore:
            return await self.fetch_source(source)

    async def _fetch_checker_lists(
        self, source: dict[str, Any], budget: SourceBudget
    ) -> dict[str, str]:
        url = str(source["url"])
        options = self._direct_fetch_overrides(source)
        key = (
            url,
            options.get("timeout", DEFAULT_FETCH_TIMEOUT),
            options.get("attempts", DEFAULT_FETCH_ATTEMPTS),
        )

        async def download() -> dict[str, str]:
            content = await self._fetch_direct_url(url, **options)
            return _vless_checker_lists(content, budget)

        cache = self._checker_feeds
        if cache is None:
            return await download()
        if key not in cache:
            cache[key] = asyncio.create_task(download())
        return await cache[key]

    async def fetch_source(self, source: dict[str, Any]) -> SourceResult:
        """Fetch one source; invalid definitions raise ``SourceConfigError``.

        Network and upstream failures become ``SourceResult.error`` values.

        Supported source types:
            * ``subscription`` — fetch a single file at ``path``; its content
              is a base64 blob (kept as a single (filename, content) tuple).
            * ``raw`` — fetch all files in the directory at ``path``; each file
              may contain one or more proxy config links.
            * ``url-list`` — fetch an index file at ``url`` containing one URL
              per line, then fetch each listed URL concurrently. Supports
              ``{YYYY}``, ``{MM}``, ``{DD}``, ``{M}``, ``{YYYYMM}``,
              ``{YYYYMMDD}`` placeholders.
        """
        source = validate_source_definition(source, require_runtime=False)
        name = source.get("name", "<unnamed>")
        list_type: str = DEFAULT_LIST_TYPE
        # Bound before the try on purpose: the handler below must be able to
        # report the hint the source declared, and the assignment that reads it
        # is inside the try (a malformed hint raises).
        default_country: str | None = None
        budget = self._new_source_budget()
        try:
            stype = str(source.get("type", "")).strip().lower()
            owner = source.get("owner", "")
            repo = source.get("repo", "")
            path = source.get("path", "")
            raw_branch = source.get("branch", "main")
            branch = (
                str(raw_branch).strip() if isinstance(raw_branch, str) else "main"
            ) or "main"
            url = source.get("url", "")
            list_type = infer_source_list_type(source)
            default_country = self._source_default_country(source)

            if source.get("format") == "vless-checker":
                groups = await self._fetch_checker_lists(source, budget)
                text = groups[list_type]
                if not text:
                    return SourceResult(
                        source_name=name,
                        error=f"vless-checker has no {list_type} links",
                        list_type=list_type,
                        default_country=default_country,
                    )
                return SourceResult(
                    source_name=name,
                    files=[(f"{list_type}.txt", text)],
                    list_type=list_type,
                    default_country=default_country,
                )

            if stype == "url" or (stype == "subscription" and url):
                content = await self._fetch_direct_url(
                    str(url),
                    **self._direct_fetch_overrides(source),
                )
                if not content:
                    redacted_url = _redact_url(str(url))
                    return SourceResult(
                        source_name=name,
                        error=f"url source '{redacted_url}' is empty or not found",
                        list_type=list_type,
                        default_country=default_country,
                    )
                if not charge_source_content(
                    budget,
                    content,
                    # Source-aware link counting for EVERY direct fetch, not
                    # just ``type: subscription``. A base64 blob served by a
                    # plain ``url`` source decodes to hundreds of configs and
                    # used to be charged 0 links — walking straight through
                    # max_links_per_source and max_links_per_run, which is
                    # exactly the injection the link ceilings exist to stop.
                    # charge_source_content keeps the larger of the plain and
                    # the decoded count, so a non-base64 body is unaffected,
                    # and the payload is already capped by MAX_DOWNLOAD_BYTES
                    # and by the byte ceiling charged right here.
                    count_subscription_links=True,
                ):
                    budget.exhaust()
                    return SourceResult(
                        source_name=name,
                        error=f"source '{name}' exceeded its fetch budget",
                        list_type=list_type,
                        default_country=default_country,
                    )
                filename = (
                    self._safe_filename(str(source.get("filename") or ""))
                    or self._filename_from_url(str(url))
                    or self._safe_filename(f"{name}.txt")
                    or "unnamed.txt"
                )
                return SourceResult(
                    source_name=name,
                    files=[(filename, content)],
                    list_type=list_type,
                    default_country=default_country,
                )

            if stype == "url-list":
                return await self._fetch_url_list(
                    source,
                    name,
                    list_type,
                    default_country,
                    budget=budget,
                )

            # subscription requires path; raw allows empty path (= root directory).
            if not (owner and repo):
                return SourceResult(
                    source_name=name,
                    error=f"source '{name}' is missing owner/repo",
                    list_type=list_type,
                    default_country=default_country,
                )
            if stype == "subscription" and not path:
                return SourceResult(
                    source_name=name,
                    error=f"subscription source '{name}' requires a file path",
                    list_type=list_type,
                    default_country=default_country,
                )

            if stype == "subscription":
                content = await self._github.fetch_file(
                    owner,
                    repo,
                    path,
                    branch,
                    budget=budget,
                    timeout=self._fetch_timeout(source),
                    attempts=self._int_source_value(
                        source,
                        "attempts",
                        DEFAULT_FETCH_ATTEMPTS,
                        maximum=10,
                    ),
                )
                if not content:
                    return SourceResult(
                        source_name=name,
                        error=f"subscription file '{path}' is empty or not found",
                        list_type=list_type,
                        default_country=default_country,
                    )
                filename = path.replace("\\", "/").rsplit("/", 1)[-1]
                if not filename:
                    filename = self._safe_filename(f"{name}.txt") or "unnamed.txt"
                return SourceResult(
                    source_name=name,
                    files=[(filename, content)],
                    list_type=list_type,
                    default_country=default_country,
                )

            if stype == "raw":
                if budget.exhausted:
                    return SourceResult(
                        source_name=name,
                        error=f"source '{name}' exceeded its fetch budget",
                        list_type=list_type,
                        default_country=default_country,
                    )
                max_depth = self._int_source_value(source, "max_depth", 3, maximum=10)
                max_files = self._int_source_value(
                    source, "max_files", 200, maximum=1000
                )
                if budget.remaining_files is not None:
                    max_files = min(max_files, budget.remaining_files)
                files = await self._github.fetch_directory(
                    owner,
                    repo,
                    path,
                    branch,
                    max_depth=max_depth,
                    max_files=max_files,
                    budget=budget,
                    # `timeout`/`attempts` are documented per-source knobs and
                    # used to be honoured for url/url-list sources ONLY, so
                    # setting them on a GitHub source was silently ignored.
                    timeout=self._fetch_timeout(source),
                    attempts=self._int_source_value(
                        source,
                        "attempts",
                        DEFAULT_FETCH_ATTEMPTS,
                        maximum=10,
                    ),
                    # include_files/exclude_files are applied HERE, before the
                    # fetch and the max_files cap: filtering the returned list
                    # afterwards let excluded entries consume the budget and
                    # deterministically drop the files that were asked for.
                    file_filter=self._file_filter_predicate(source),
                )
                files = self._filter_files(source, files)
                if not files:
                    return SourceResult(
                        source_name=name,
                        error=f"directory '{path}' is empty or not found",
                        list_type=list_type,
                        default_country=default_country,
                    )
                return SourceResult(
                    source_name=name,
                    files=files,
                    list_type=list_type,
                    default_country=default_country,
                )

            return SourceResult(
                source_name=name,
                error=(
                    f"unknown source type '{stype}' "
                    "(expected 'subscription', 'raw', 'url' or 'url-list')"
                ),
                list_type=list_type,
                default_country=default_country,
            )
        except Exception as exc:
            # Isolate failures: surface a concise reason as a structured error.
            # Full tracebacks stay in the debug log — error strings end up in
            # run-summary.json, which is published to the repository.
            logger.error(
                "Failed to fetch source '%s': %s", name, _safe_error_message(exc)
            )
            logger.debug("Fetch of source '%s' raised:", name, exc_info=True)
            return SourceResult(
                source_name=name,
                error=_safe_error_message(exc),
                list_type=list_type,
                # The hint is reported like every other declared field: the
                # parse stage reads it off the result even for a failed fetch,
                # and dropping it here made the error branch the single place
                # where a source's default country silently disappeared.
                default_country=default_country,
            )

    @staticmethod
    async def _fetch_direct_url(
        url: str,
        timeout: float = DEFAULT_FETCH_TIMEOUT,
        attempts: int = DEFAULT_FETCH_ATTEMPTS,
        retry_delay: float = 2.0,
        client: httpx.AsyncClient | None = None,
    ) -> str:
        """Fetch a direct HTTP(S) text source from an untrusted URL.

        These URLs come from third-party indexes (``url-list`` sources), so the
        fetch is guarded three ways: the host must resolve to public addresses
        only (SSRF guard), the streamed body is discarded past
        ``MAX_DOWNLOAD_BYTES``, and every attempt runs under a wall-clock budget
        of ``timeout * DOWNLOAD_TIMEOUT_FACTOR`` seconds.

        A retriable 408/429 is retried after the delay its ``Retry-After``
        header asks for, parsed by the same helper the GitHub paths use
        (delta-seconds or HTTP-date, malformed values fall back to the plain
        exponential backoff). Ignoring the header meant hammering a host that
        had just asked us to wait.

        Args:
            client: Shared client for a whole url-list batch. A fresh
                ``AsyncClient`` re-parses the CA bundle and re-handshakes per
                URL — a 200-URL index paid that 200 times. When omitted, a
                per-call client is created (the standalone/tools path).

        Returns:
            The response body, ``""`` on 404 or on an oversized body.

        Raises:
            ValueError: If the URL is not absolute http(s), points at a
                non-public host, or redirects more than
                ``_MAX_REDIRECT_HOPS`` times.
            httpx.HTTPError: If every attempt failed.
            TimeoutError: If the last attempt outlived its wall-clock budget.
            GitHubRateLimitError: If a ``Retry-After`` asks for more than the
                300s cap — failing fast beats parking the whole job on a
                throttled mirror. Reused from the GitHub client so both
                throttle paths share one parser and one cap.
        """
        parsed = urlparse((url or "").strip())
        if parsed.scheme not in SAFE_URL_SCHEMES or not parsed.netloc:
            msg = f"source url must be absolute HTTP/HTTPS: {_redact_url(url)!r}"
            raise ValueError(msg)

        import math as _math

        # The float conversion happens inside a try: ``float(10 ** 400)``
        # raises OverflowError, and calling it in the condition meant the
        # validation raised instead of falling back to the shared default —
        # and this input is a per-source override, i.e. external config.
        try:
            timeout_value = float(timeout)
        except (TypeError, ValueError, OverflowError):
            timeout_value = None
        if (
            timeout_value is None
            or isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not _math.isfinite(timeout_value)
            or timeout_value <= 0
        ):
            timeout = DEFAULT_FETCH_TIMEOUT
        else:
            timeout = timeout_value
        try:
            attempts_value = int(attempts)
        except (TypeError, ValueError, OverflowError):
            attempts_value = DEFAULT_FETCH_ATTEMPTS
        if isinstance(attempts, bool):
            attempts_value = DEFAULT_FETCH_ATTEMPTS
        max_attempts = max(1, min(attempts_value, 10))
        try:
            retry_delay_value = float(retry_delay)
        except (TypeError, ValueError, OverflowError):
            retry_delay_value = 2.0
        if (
            isinstance(retry_delay, bool)
            or not _math.isfinite(retry_delay_value)
            or retry_delay_value < 0
        ):
            retry_delay_value = 2.0
        retry_delay = retry_delay_value
        last_error: Exception | None = None
        budget = timeout * DOWNLOAD_TIMEOUT_FACTOR
        headers = {
            "User-Agent": "vpn-config-parser/1.0",
            "Accept": "text/plain,*/*",
        }

        def _retryable(exc: Exception) -> bool:
            # Deterministic 4xx never succeed on retry (408 timeout and 429
            # rate-limit are the retriable exceptions): retrying them just
            # burns attempts x budget wall clock.
            if isinstance(exc, httpx.HTTPStatusError):
                status = exc.response.status_code if exc.response is not None else 0
                if 400 <= status < 500 and status not in (408, 429):
                    return False
            return True

        def _retry_pause(attempt: int, exc: Exception | None) -> float:
            """Seconds to wait before the next attempt, honouring Retry-After."""
            # Annotated because `int ** int` is typed Any (complex support),
            # which would otherwise leak into the declared return type.
            backoff: float = min(
                max(0.0, retry_delay) * float(2 ** (attempt - 1)),
                30.0,
            )
            if isinstance(exc, httpx.HTTPStatusError):
                response_headers = getattr(exc.response, "headers", None) or {}
                retry_after: str | None = response_headers.get("Retry-After")
                if retry_after:
                    # May raise GitHubRateLimitError for a hostile header
                    # (>300s) — the failure mode we want, not a long nap.
                    backoff = _retry_after_delay(retry_after, backoff)
            return min(backoff * (1.0 + random.random() * _RETRY_JITTER), 30.0)

        async def _attempt(active: httpx.AsyncClient) -> str:
            # The gate is taken *outside* the budget: queue time is not the
            # host's fault, and charging it to the fetch would time out healthy
            # sources under load. Only the validated fetch itself is charged to
            # the budget.
            async with _download_gate():
                async with asyncio.timeout(budget):
                    return await SourceManager._get_validated(active, url, headers)

        # One loop for both client shapes, so the retry policy above cannot
        # drift apart between a shared batch client and a per-call one.
        async with contextlib.AsyncExitStack() as stack:
            # follow_redirects=False: httpx would follow a hop to 127.0.0.1 or to
            # the cloud metadata endpoint without re-checking it, so redirects are
            # walked manually with a fresh SSRF check per hop.
            active = (
                client
                if client is not None
                else await stack.enter_async_context(
                    httpx.AsyncClient(timeout=timeout, follow_redirects=False)
                )
            )
            for attempt in range(1, max_attempts + 1):
                try:
                    return await _attempt(active)
                except (httpx.RequestError, httpx.HTTPStatusError) as exc:
                    last_error = exc
                    if not _retryable(exc):
                        break
                except TimeoutError:
                    last_error = TimeoutError(
                        f"fetch of {_redact_url(url)!r} "
                        f"exceeded its {budget:.1f}s budget",
                    )
                if attempt >= max_attempts:
                    break
                logger.warning(
                    "Direct source fetch failed for %s (attempt %d/%d): %s",
                    _redact_url(url),
                    attempt,
                    max_attempts,
                    _safe_error_message(last_error),
                )
                await asyncio.sleep(_retry_pause(attempt, last_error))
        if last_error is not None:
            raise last_error
        return ""  # pragma: no cover

    @staticmethod
    async def _pin_public_target(url: str) -> _PinnedTarget:
        """Validate ``url`` against the SSRF guard and pin it to its addresses.

        Resolution happens exactly once, under the shared download gate, and the
        connection then goes to what was resolved — see :class:`_PinnedTarget`
        for why handing httpx the hostname instead is not enough.

        Returns:
            The target bound to the public addresses of its host.

        Raises:
            ValueError: If the URL is not http(s), carries no host, or its host
                does not resolve exclusively to public addresses.
        """
        try:
            parts = urlsplit(url)
            host = parts.hostname
            # Reading the port is what validates it; a redirect may well point
            # at "http://host:99999/".
            raw_port = parts.port
            port = f":{raw_port}" if raw_port is not None else ""
        except ValueError:
            parts = None
            host = None
            port = ""
            raw_port = None
        if parts is None or not host or parts.scheme.lower() not in SAFE_URL_SCHEMES:
            logger.warning("Dropped non-public source url: %s", _redact_url(url))
            msg = f"refusing to fetch non-public url: {_redact_url(url)!r}"
            raise ValueError(msg)
        if raw_port is not None and not 1 <= raw_port <= 65535:
            logger.warning("Dropped non-public source url: %s", _redact_url(url))
            msg = f"refusing to fetch non-public url: {_redact_url(url)!r}"
            raise ValueError(msg)

        # ``None`` = transient resolver failure (timeout / NXDOMAIN moment):
        # a dropped URL is final for the whole run, so one retry is cheap
        # insurance against losing a whole upstream index to one slow answer.
        # ``[]`` is a terminal SSRF verdict and is never retried — the same
        # split is_public_host uses.
        addresses = await resolve_global_ips(host)
        if addresses is None:
            await asyncio.sleep(0.25)
            addresses = await resolve_global_ips(host)
        if not addresses:
            logger.warning("Dropped non-public source url: %s", _redact_url(url))
            msg = f"refusing to fetch non-public url: {_redact_url(url)!r}"
            raise ValueError(msg)

        userinfo = ""
        if parts.username or parts.password:
            # Credentials in a plaintext sources.json URL leak into logs and
            # run-summary.json; warn so the operator notices the exposure.
            logger.warning(
                "Source URL for host %s contains userinfo; "
                "credentials in plaintext sources.json may leak",
                _redact_url(host),
            )
            # urlsplit() returns percent-ENCODED credentials (it does not
            # decode them), so they are rebuilt as-is: re-quoting turned
            # "p%40ss" into "p%2540ss" and the server answered 401 for a
            # password that was never wrong.
            username = parts.username or ""
            password = parts.password or ""
            userinfo = f"{username}:{password}@" if password else f"{username}@"
        connect_urls = tuple(
            urlunsplit(
                (
                    parts.scheme,
                    f"{userinfo}{_host_literal(address)}{port}",
                    parts.path,
                    parts.query,
                    parts.fragment,
                ),
            )
            for address in addresses[:_MAX_PINNED_ADDRESSES]
        )
        return _PinnedTarget(
            connect_urls=connect_urls,
            host_header=f"{_host_literal(host)}{port}",
            extensions=(
                {"sni_hostname": host} if parts.scheme.lower() == "https" else {}
            ),
            reuse_headers=pinned_reuse_headers(host),
        )

    @staticmethod
    async def _stream_hop(
        client: httpx.AsyncClient,
        pinned: _PinnedTarget,
        headers: dict[str, str],
        logical_url: str | None = None,
    ) -> tuple[str | None, str]:
        """GET one hop, falling back over the addresses approved for it.

        Args:
            client: Client used to issue the request.
            pinned: Target produced by :meth:`_pin_public_target`.
            headers: Request headers; ``Host`` is taken from *pinned*.
            logical_url: Human-facing URL of this hop (hostname form), for
                diagnostics alongside the pinned IP ``connect_url``.

        Returns:
            ``(location, body)``. ``location`` is the redirect target when the
            hop answered with one, and is ``None`` otherwise — then ``body``
            holds the payload, ``""`` for a 404 or an oversized response.

        Raises:
            httpx.RequestError: If none of the approved addresses answered.
        """
        request_headers = {
            **headers,
            **pinned.reuse_headers,
            "Host": pinned.host_header,
        }
        last_error: httpx.RequestError | None = None
        for connect_url in pinned.connect_urls:
            try:
                async with client.stream(
                    "GET",
                    connect_url,
                    headers=request_headers,
                    extensions=pinned.extensions,
                    follow_redirects=False,
                ) as response:
                    if response.status_code == 404:
                        return None, ""
                    if response.status_code in _REDIRECT_STATUSES:
                        location = response.headers.get("location")
                        stripped = location.strip() if isinstance(location, str) else ""
                        if stripped:
                            return stripped, ""
                        # A 3xx without Location used to fall through to
                        # raise_for_status() (a no-op for 3xx), read an empty
                        # body and surface as a "successful" empty fetch.
                        msg = (
                            f"redirect {response.status_code} without a "
                            f"Location header — refusing to treat it as success"
                        )
                        raise ValueError(msg)
                    response.raise_for_status()
                    body = await read_limited_text(
                        response,
                        max_bytes=MAX_DOWNLOAD_BYTES,
                    )
            except httpx.TransportError as exc:
                # Any transport failure on one pinned address (connect/read/
                # write timeouts, resets, protocol errors — e.g. IPv6 TIMEOUT
                # on an IPv4-only runner) must still try the next approved
                # address instead of failing the whole fetch. HTTPStatusError
                # (a completed response) is handled by the caller, not here.
                last_error = exc
                continue
            if body is None:
                logger.warning(
                    "Discarded oversized response for %s from %s (limit %d bytes).",
                    _redact_url(logical_url or connect_url),
                    _redact_url(connect_url),
                    MAX_DOWNLOAD_BYTES,
                )
                return None, ""
            return None, body
        if last_error is None:  # connect_urls is never empty; defensive
            raise RuntimeError
        raise last_error

    @staticmethod
    async def _get_validated(
        client: httpx.AsyncClient,
        url: str,
        headers: dict[str, str],
    ) -> str:
        """GET ``url``, re-validating every redirect hop against the SSRF guard.

        Returns:
            The response body, or ``""`` on 404 or an oversized body.

        Raises:
            ValueError: If a hop is not a public http(s) URL, an https URL
                redirects to http, or the redirect chain is longer than
                ``_MAX_REDIRECT_HOPS``.
        """
        target = url
        prior_scheme = urlsplit(target).scheme.lower()
        for _hop in range(_MAX_REDIRECT_HOPS + 1):
            pinned = await SourceManager._pin_public_target(target)
            location, body = await SourceManager._stream_hop(
                client, pinned, headers, logical_url=target
            )
            if location is None:
                return body
            # Relative redirects resolve against the *logical* URL, never the
            # pinned address one.
            target = urljoin(target, location)
            # A server-controlled redirect must not downgrade TLS, mirroring
            # proxy_pool's hop chain: an https source refetching over http is
            # refused instead of silently handing the fetch to plaintext.
            scheme = urlsplit(target).scheme.lower()
            if prior_scheme == "https" and scheme == "http":
                msg = f"https->http redirect refused: {_redact_url(target)!r}"
                raise ValueError(msg)
            prior_scheme = scheme
        msg = f"too many redirects while fetching {_redact_url(url)!r}"
        raise ValueError(msg)

    @staticmethod
    def _filename_from_url(url: str) -> str:
        parsed = urlparse((url or "").strip())
        # Sanitize override-safe: never return directory components.
        # Backslashes are normalized first: PurePosixPath does not treat
        # "dir\\file.txt" as a path separator, leaking the whole string.
        return PurePosixPath(parsed.path.replace("\\", "/")).name or ""

    @staticmethod
    def _safe_filename(raw: str) -> str:
        """Basename-only filename (no traversal via source override)."""
        return PurePosixPath((raw or "").strip().replace("\\", "/")).name or ""

    async def _fetch_url_list(
        self,
        source: dict[str, Any],
        name: str,
        list_type: str,
        default_country: str | None,
        budget: SourceBudget | None = None,
    ) -> SourceResult:
        """Fetch a file containing a list of URLs, then fetch each URL concurrently.

        The input file is expected to contain one URL per line. Lines that are
        empty, comments, or not absolute http/https URLs are skipped.
        """
        source = validate_source_definition(source, require_runtime=False)
        if budget is None:
            budget = self._new_source_budget()
        url = str(source.get("url") or "")
        if not url:
            return SourceResult(
                source_name=name,
                error=f"url-list source '{name}' is missing url",
                list_type=list_type,
                default_country=default_country,
            )

        # The index is an untrusted URL like every other one in the source:
        # ignoring the configured timeout here gave a hung mirror 30s*4 per try
        # and three tries, minutes of the job budget the operator had already
        # capped at ``timeout``.
        index_content = await self._fetch_direct_url(
            url,
            **self._direct_fetch_overrides(source),
        )
        if not index_content:
            return SourceResult(
                source_name=name,
                error=f"url-list index '{_redact_url(str(url))}' is empty or not found",
                list_type=list_type,
                default_country=default_country,
            )
        if not charge_source_content(
            budget,
            index_content,
            # The index is charged as a FILE, not as a free index read. With
            # file_count=0 it cost no file slot at all, so a 12 MiB index
            # scheduled up to max_files_per_source (200) further 12 MiB
            # downloads, every one of them rejected by the byte ceiling and
            # thrown away — ~2.4 GB of third-party traffic for a single source.
            # Links are counted the same source-aware way as a direct url, so
            # a base64 index cannot smuggle configs past the link ceilings.
            count_subscription_links=True,
        ):
            # A rejected charge leaves the counters untouched, so nothing
            # downstream could tell that this source is done. Spend it.
            budget.exhaust()
            return SourceResult(
                source_name=name,
                error=f"source '{name}' exceeded its fetch budget",
                list_type=list_type,
                default_country=default_country,
            )
        if budget.exhausted:
            return SourceResult(
                source_name=name,
                error=f"source '{name}' exceeded its fetch budget",
                list_type=list_type,
                default_country=default_country,
            )

        from datetime import UTC, datetime

        # Date tokens in listed URLs must be stable regardless of the runner's
        # local timezone — a local-time boundary produced yesterday's date.
        now = datetime.now(UTC)
        date_tokens = {
            "{YYYY}": now.strftime("%Y"),
            "{MM}": now.strftime("%m"),
            "{DD}": now.strftime("%d"),
            "{M}": str(now.month),
            "{YYYYMM}": now.strftime("%Y%m"),
            "{YYYYMMDD}": now.strftime("%Y%m%d"),
        }

        # Cap early: a 12MB index holds ~500k URLs; collecting all
        # before slicing to max_files wastes memory.
        max_files_early = self._int_source_value(source, "max_files", 200)
        max_files_early = min(max(1, max_files_early), 1000)
        seen: set[str] = set()
        urls: list[str] = []
        for line in index_content.splitlines():
            if len(urls) >= max_files_early:
                break
            # strip() does not remove U+FEFF, and urlparse then sees no scheme
            # in the first line — the first URL of every BOM-prefixed index
            # disappeared without a trace. Removed EVERYWHERE, not just from
            # the head: a BOM after a separator ("a.txt, \ufeffb.txt") also
            # stopped the splitter's lookahead and glued the two URLs into one.
            line = line.replace("\ufeff", "").strip()
            if not line or line.startswith(("#", "//")):
                continue
            # Some lists include URLs after labels like "URL: ..."; keep only
            # the URLs. Split tokens on whitespace, then on commas that precede
            # another scheme:// — commas inside a URL itself are legal and must
            # stay. EVERY candidate is considered, not just the first: the
            # ``break`` this loop used to end on made the splitter pointless,
            # silently dropping the second URL of "a.txt,b.txt" and every
            # listed URL after a label.
            # A semicolon separates URLs exactly like a comma when another
            # ``scheme://`` follows it; a blank comma-only split left
            # "https://a/x.txt;https://b/y.txt" as ONE candidate, so the second
            # URL was silently dropped and the glued address fetched instead.
            candidates = [
                _trim_url_candidate(part)
                for token in line.split()
                for part in _URL_SCHEME_SEPARATOR_RE.split(token)
            ]
            for candidate in candidates:
                if not candidate:
                    continue
                parsed = urlparse(candidate)
                if parsed.scheme not in SAFE_URL_SCHEMES or not parsed.netloc:
                    continue
                for token, value in date_tokens.items():
                    candidate = candidate.replace(token, value)
                if candidate not in seen:
                    seen.add(candidate)
                    urls.append(candidate)
                if len(urls) >= max_files_early:
                    break

        if not urls:
            redacted_url = _redact_url(str(url))
            return SourceResult(
                source_name=name,
                error=f"url-list index '{redacted_url}' contains no valid URLs",
                list_type=list_type,
                default_country=default_country,
            )

        max_files = self._int_source_value(source, "max_files", 200, maximum=1000)
        urls = urls[:max_files]

        concurrency = self._int_source_value(
            source, "max_concurrent_urls", 10, maximum=50
        )
        timeout = self._fetch_timeout(source)
        attempts = self._int_source_value(
            source,
            "attempts",
            DEFAULT_LISTED_URL_ATTEMPTS,
            maximum=10,
        )

        async def fetch_one(target: str) -> tuple[str, str] | None:
            try:
                content = await self._fetch_direct_url(
                    target,
                    timeout=timeout,
                    attempts=attempts,
                    # One client for the whole url-list batch: a fresh
                    # AsyncClient per URL re-parsed the CA bundle and
                    # re-handshaked 200 times for a 200-URL index.
                    client=shared_client,
                )
            except Exception as exc:
                logger.warning(
                    "url-list fetch failed for %s: %s",
                    _redact_url(target),
                    _safe_error_message(exc),
                )
                return None
            if not content:
                logger.warning(
                    "url-list fetch returned empty content for %s",
                    _redact_url(target),
                )
                return None
            if not charge_source_content(
                budget,
                content,
                # Same source-aware link counting as the index and the direct
                # url path: a listed file may be a base64 subscription too.
                count_subscription_links=True,
            ):
                # The rejection is invisible to the rest of the run (nothing is
                # charged), which is how a 200-URL index used to keep pulling
                # 12 MiB bodies that were all discarded. A charge that does not
                # fit means the headroom left is smaller than one download, so
                # every remaining URL would be fetched and thrown away: spend
                # this source's budget and stop. The run budget is untouched,
                # so the sources fetched after this one still get their turn.
                budget.exhaust()
                logger.warning(
                    "Discarded url-list content for %s after the fetch budget",
                    _redact_url(target),
                )
                return None
            filename = (
                self._safe_filename(str(source.get("filename") or ""))
                or self._filename_from_url(target)
                or self._safe_filename(f"{name}.txt")
                or "unnamed.txt"
            )
            return (filename, content)

        # A worker pool over the URL list rather than one task per URL: the
        # budget can be gone before the last URL is even reached (a rejected
        # charge above, or a ceiling reached exactly), and a worker checks it
        # before every single fetch instead of every URL having a task queued
        # that can no longer be usefully started. max_concurrent_urls still
        # bounds how many downloads are in flight.
        #
        # Results land at their INDEX, not in completion order: the
        # disambiguation below turns duplicates into "data", "data_1", so
        # appending as they finish would make the published filenames depend
        # on which mirror answered first.
        results: list[tuple[str, str] | None] = [None] * len(urls)
        cursor = 0

        async def worker() -> None:
            nonlocal cursor
            while cursor < len(urls) and not budget.exhausted:
                position = cursor
                target = urls[position]
                cursor += 1
                results[position] = await fetch_one(target)

        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
        ) as shared_client:
            await asyncio.gather(
                *(worker() for _ in range(max(1, min(concurrency, len(urls))))),
            )
        files = [item for item in results if item is not None]

        # Disambiguate duplicate filenames: a source-wide ``filename`` (or
        # index URLs sharing one basename) used to collapse every download to
        # the same entry, losing all but one file downstream.
        used_names: set[str] = set()
        deduped_files: list[tuple[str, str]] = []
        for filename, content in files:
            final = filename
            n = 1
            while final in used_names:
                suffix = PurePosixPath(filename).suffix
                if suffix:
                    stem = filename[: len(filename) - len(suffix)]
                    final = f"{stem}_{n}{suffix}"
                else:
                    # No extension: never invent one ("data" → "data_1").
                    final = f"{filename}_{n}"
                n += 1
            used_names.add(final)
            deduped_files.append((final, content))
        files = deduped_files

        if not files:
            return SourceResult(
                source_name=name,
                error=f"url-list source '{name}' fetched {len(urls)} URLs but none returned content",  # noqa: E501
                list_type=list_type,
                default_country=default_country,
            )

        return SourceResult(
            source_name=name,
            files=files,
            list_type=list_type,
            default_country=default_country,
        )

    @staticmethod
    def _source_default_country(source: dict[str, Any]) -> str | None:
        return _source_default_country(source)

    @staticmethod
    def _int_source_value(
        source: dict[str, Any],
        key: str,
        default: int,
        *,
        minimum: int = 1,
        maximum: int | None = None,
    ) -> int:
        return _int_source_value(source, key, default, minimum=minimum, maximum=maximum)

    @classmethod
    def _fetch_timeout(cls, source: dict[str, Any]) -> float:
        return _fetch_timeout(source)

    @classmethod
    def _direct_fetch_overrides(cls, source: dict[str, Any]) -> dict[str, Any]:
        return _direct_fetch_overrides(source)

    @staticmethod
    def _float_source_value(source: dict[str, Any], key: str, default: float) -> float:
        return _float_source_value(source, key, default)

    @staticmethod
    def _filter_files(
        source: dict[str, Any],
        files: list[tuple[str, str]],
    ) -> list[tuple[str, str]]:
        return _filter_files(source, files)

    @staticmethod
    def _file_filter_predicate(
        source: dict[str, Any],
    ) -> Callable[[str], bool] | None:
        return _file_filter_predicate(source)

    # --- cleanup ---

    async def aclose(self) -> None:
        """Close the underlying GitHub HTTP client. Safe to call multiple times."""
        await self._github.aclose()

    async def __aenter__(self) -> SourceManager:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: object,
    ) -> None:
        await self.aclose()
