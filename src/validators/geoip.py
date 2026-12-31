"""GeoIP enrichment: country lookup for proxy servers.

Two backends:

- **Offline** (preferred when ``geoip_mmdb_file`` is configured and usable):
  a pinned MaxMind-format database downloaded once via
  :func:`ensure_geoip_database`. Unlimited lookups, no network at enrich
  time — the ip-api rate limit is what kept 97% of unknown-country configs
  unenriched (300 lookups per run against thousands of addresses).
- **API**: the free ip-api.com JSON endpoint. The free tier allows 45
  requests/minute, which is a *global* budget: a semaphore alone does not
  enforce it, so all lookups pass through one :class:`_RateLimiter` and
  every address is queried at most once. Rate-limit responses are tolerated
  by returning None rather than raising.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import json
import logging
import os
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from src.parsers.base import Config
from src.utils.http import read_limited_text, response_content_length
from src.utils.net import (
    PinnedAsyncTransport,
    is_private_address,
    is_safe_public_url,
    redact_proxy_url,
    resolve_global_ips,
)
from src.utils.paths import resolve_safe_output_path

logger = logging.getLogger(__name__)

# In-flight lookups. The real throughput bound is _DEFAULT_REQUESTS_PER_MINUTE;
# this only caps how many slow responses may overlap.
_DEFAULT_CONCURRENCY = 8
# ip-api.com free tier allows 45 req/min. 40 leaves headroom for clock skew and
# for whatever else on the runner's IP talks to the same endpoint.
_DEFAULT_REQUESTS_PER_MINUTE = 40.0
# HTTPS-only default. Some free API tiers reject TLS requests; in that case the
# pinned offline MMDB remains authoritative and the API is disabled in settings.
_DEFAULT_API_URL = "https://ip-api.com/json/{ip}"

#: Byte budget for one API response — a country-code JSON answer is ~200 bytes.
_API_RESPONSE_MAX_BYTES = 64 * 1024

#: Redirect hops accepted for the mmdb download. GitHub release assets — the
#: pinned URL shape in settings.yaml — always 302 onto a signed CDN url, so a
#: fetch that refuses redirects can never succeed; the chain stays bounded
#: and every hop re-passes the SSRF gate, like everywhere else in the repo.
_MAX_DOWNLOAD_REDIRECTS = 5

#: Wall-clock budget for one mmdb download as a multiple of the per-operation
#: timeout. httpx restarts its read timer per chunk, so without a total
#: deadline a slow-drip server could keep the download (and the enrichment
#: stage) running indefinitely. Mirrors proxy_pool._DOWNLOAD_BUDGET_FACTOR.
_DOWNLOAD_BUDGET_FACTOR = 4.0

#: Injectable sleep, so tests can drive the limiter without real waiting.
SleepFunc = Callable[[float], Awaitable[None]]

#: Emitted once per process: lookups fail quietly, so a misconfigured endpoint
#: (https on the free tier, a paid plan behind the wrong host) would otherwise
#: burn the whole rate limit on 403s with nothing in the log to explain it.
#: A one-key dict, not a bare bool: the module has no ``global`` elsewhere and
#: the flag is reset by tests (same shape as tcp_check._refusals).
_403_state: dict[str, bool] = {"warned": False}


def _403_warn(message: str, *args: object) -> None:
    """Log *message* at warning level, but only the first time it fires."""
    if _403_state["warned"]:
        return
    _403_state["warned"] = True
    logger.warning(message, *args)


# is_safe_public_url re-resolves the API host on every call, and one run
# queries the same endpoint for up to hundreds of addresses. Cache the verdict
# per (scheme, host) — mirroring xray_probe._probe_host_blocked — with a cap
# instead of a bare dict so growth stays a property, not an assumption, in
# --continuous processes.
_GATE_VERDICT_CACHE_MAX = 16
_gate_verdict_cache: dict[tuple[str, str], bool] = {}


def clear_gate_verdict_cache() -> None:
    """Forget the cached url-gate verdicts (used by tests)."""
    _gate_verdict_cache.clear()


async def _url_is_safe_public(url: str, *, timeout: float) -> bool:
    """Cache :func:`is_safe_public_url` per (scheme, host) of *url*.

    Only affirmative verdicts are cached. A ``False`` usually means a
    transient DNS failure, and caching that for the process lifetime turned a
    momentary resolver hiccup into a permanent refusal of an otherwise fine
    API host — in ``--continuous`` mode, for the rest of the process.
    """
    try:
        parts = urlsplit(url.strip())
        key = (parts.scheme.lower(), parts.hostname or "")
    except (AttributeError, TypeError, ValueError):
        return False
    if not key[1]:
        return False
    cached = _gate_verdict_cache.get(key)
    if cached is not None:
        return cached
    verdict = await is_safe_public_url(url, timeout=timeout)
    if verdict:
        if len(_gate_verdict_cache) >= _GATE_VERDICT_CACHE_MAX:
            _gate_verdict_cache.clear()
        _gate_verdict_cache[key] = verdict
    return verdict


def _pin_client_transport(client: httpx.AsyncClient) -> httpx.AsyncClient:
    if not isinstance(client, httpx.AsyncClient):
        return client
    transport = getattr(client, "_transport", None)
    if isinstance(transport, httpx.AsyncBaseTransport) and not isinstance(
        transport,
        PinnedAsyncTransport,
    ):
        client._transport = PinnedAsyncTransport(transport)
    mounts = getattr(client, "_mounts", None)
    if isinstance(mounts, dict):
        for pattern, mounted in list(mounts.items()):
            if isinstance(mounted, httpx.AsyncBaseTransport) and not isinstance(
                mounted,
                PinnedAsyncTransport,
            ):
                mounts[pattern] = PinnedAsyncTransport(mounted)
    return client


def _is_private_ip(ip: str) -> bool:
    """Return ``True`` if *ip* is non-public or unparseable (fail-closed).

    Thin alias for :func:`src.utils.net.is_private_address`, kept because the
    SSRF rule ("never send an internal address to an external GeoIP API") is
    part of this module's contract and is unit-tested directly.
    """
    return is_private_address(ip)


def _build_api_url(api_url: str, ip: str) -> str | None:
    if not isinstance(api_url, str) or not api_url.strip():
        logger.warning("GeoIP API URL is empty or not a string.")
        return None
    template = api_url.strip()
    remainder = template.replace("{ip}", "")
    if template.count("{ip}") != 1 or "{" in remainder or "}" in remainder:
        logger.warning("GeoIP API URL must contain one {ip} placeholder.")
        return None
    try:
        parsed = urlsplit(template)
        _ = parsed.port
    except ValueError:
        logger.warning("GeoIP API URL has an invalid port.")
        return None
    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        logger.warning("GeoIP API URL must be an HTTPS URL without credentials.")
        return None
    try:
        address = ipaddress.ip_address(ip.strip().strip("[]"))
    except (AttributeError, TypeError, ValueError):
        logger.warning("Refusing GeoIP lookup for invalid address %r.", ip)
        return None
    if is_private_address(str(address)):
        logger.warning("Refusing GeoIP lookup for non-public address %s.", address)
        return None
    return template.replace("{ip}", str(address))


def _coerce_rate(value: object) -> float:
    """Coerce an API budget to a positive finite rate; default on junk.

    A misconfigured ``requests_per_minute`` (a string, ``None``, a bool, NaN
    or a non-positive number) must not raise inside the enrichment batch nor
    silently disable the free-tier budget. It falls back to
    :data:`_DEFAULT_REQUESTS_PER_MINUTE` with a warning, which is the
    fail-closed direction for a rate limit.
    """
    import math as _math

    if isinstance(value, bool):
        logger.warning(
            "Invalid GeoIP rate %r; using default %.0f requests/min.",
            value,
            _DEFAULT_REQUESTS_PER_MINUTE,
        )
        return _DEFAULT_REQUESTS_PER_MINUTE
    try:
        rate = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        # OverflowError: float(10**400) raises it, and this setting comes from
        # operator config — the same "one junk value" class already handled in
        # stats_history and proxy_health.
        logger.warning(
            "Invalid GeoIP rate %r; using default %.0f requests/min.",
            value,
            _DEFAULT_REQUESTS_PER_MINUTE,
        )
        return _DEFAULT_REQUESTS_PER_MINUTE

    if not _math.isfinite(rate) or rate <= 0:
        logger.warning(
            "Invalid GeoIP rate %r; using default %.0f requests/min.",
            value,
            _DEFAULT_REQUESTS_PER_MINUTE,
        )
        return _DEFAULT_REQUESTS_PER_MINUTE
    return rate


class _RateLimiter:
    """Serialize calls so the global rate stays under a per-minute cap.

    A semaphore bounds parallelism, not throughput: N slots with a sleep inside
    each slot still allow N requests per delay. This limiter instead hands out
    one slot per ``60 / requests_per_minute`` seconds, whatever the concurrency.
    """

    def __init__(
        self,
        requests_per_minute: float = _DEFAULT_REQUESTS_PER_MINUTE,
        *,
        sleep: SleepFunc | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.interval = 60.0 / max(1.0, _coerce_rate(requests_per_minute))
        self._sleep: SleepFunc = sleep or asyncio.sleep
        self._clock = clock
        # The lock is created lazily per running loop and dropped with it: an
        # asyncio.Lock binds to the loop that first awaited it, and the limiter
        # is process-wide while --continuous builds a fresh loop per iteration
        # (main.py asyncio.run). A lock created in __init__ therefore raised
        # "bound to a different event loop" on the second iteration as soon as
        # two lookups overlapped.
        self._lock: asyncio.Lock | None = None
        self._lock_loop: asyncio.AbstractEventLoop | None = None
        self._next_at: float | None = None

    def _loop_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lock is None or self._lock_loop is not loop:
            self._lock = asyncio.Lock()
            self._lock_loop = loop
            # A schedule computed on the old loop's clock says nothing about
            # this one; start the queue fresh rather than sleep on a stale
            # timestamp.
            self._next_at = None
        return self._lock

    def _now(self) -> float:
        return self._clock() if self._clock else asyncio.get_running_loop().time()

    async def acquire(self) -> None:
        """Block until the next request slot is due, then claim it."""
        async with self._loop_lock():
            now = self._now()
            if self._next_at is None:
                self._next_at = now
            wait = self._next_at - now
            if wait > 0:
                await self._sleep(wait)
                # Advance on the schedule, not on the clock: an injected no-op
                # sleep must not collapse the whole queue into one instant.
                now = self._next_at
            self._next_at = now + self.interval


# One limiter per process: a per-call limiter reset the 45 req/min ip-api
# budget on every enrich invocation, so continuous mode (and any second
# enrich_configs_geoip call in one run) silently exceeded the free-tier cap.
# A one-key dict, not a bare global — same shape as _403_state above.
_rate_limiter_state: dict[str, _RateLimiter | None] = {"limiter": None}


def reset_rate_limiter() -> None:
    """Drop the shared limiter (used by tests between cases)."""
    _rate_limiter_state["limiter"] = None


def _get_rate_limiter(
    requests_per_minute: float,
    sleep: SleepFunc | None,
) -> _RateLimiter:
    # Reconfigured IN PLACE, never replaced. The limiter is process-wide on
    # purpose (a per-call limiter reset the 45 req/min free-tier budget on every
    # enrich call and in continuous mode). Handing a second, faster limiter to
    # an overlapping caller would create a SECOND independent budget running
    # beside the first — measured 87 req/min against a 45/min tier. Adjusting
    # the shared schedule instead means a changed rate tightens or loosens the
    # one global limiter, which is what the setting is supposed to mean.
    limiter = _rate_limiter_state["limiter"]
    rate = _coerce_rate(requests_per_minute)
    if limiter is None:
        limiter = _RateLimiter(rate, sleep=sleep)
        _rate_limiter_state["limiter"] = limiter
        return limiter
    interval = 60.0 / max(1.0, rate)
    if interval != limiter.interval:
        logger.warning(
            "GeoIP rate changed from %.0f to %.0f requests/min; the shared "
            "limiter's pending slot is kept so no request jumps the queue.",
            60.0 / max(1e-9, limiter.interval),
            rate,
        )
        limiter.interval = interval
    return limiter


async def lookup_country(
    ip: str,
    api_url: str = _DEFAULT_API_URL,
    timeout: float = 5.0,
    client: httpx.AsyncClient | None = None,
) -> str | None:
    """Lookup the 2-letter country code for an IP address.

    Args:
        client: Shared client for a whole enrichment batch. A fresh
            ``AsyncClient`` per IP re-parsed the trust store (blocking) and
            re-handshaked per lookup. When omitted, a per-call client is
            created (the standalone/tools path).

    Returns the country code (e.g. "US") or None on any error: timeout,
    rate limit, non-200 response, missing/invalid fields, network error.
    Never raises.
    """
    url = _build_api_url(api_url, ip)
    if url is None:
        return None
    try:
        if not await _url_is_safe_public(url, timeout=timeout):
            logger.warning(
                "Refusing GeoIP lookup at non-public url %s.",
                redact_proxy_url(api_url),
            )
            return None
        if client is not None:
            client = _pin_client_transport(client)
            async with client.stream(
                "GET",
                url,
                follow_redirects=False,
            ) as resp:
                return await _country_from_response(resp, api_url)
        async with (
            httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                transport=PinnedAsyncTransport(),
            ) as owned,
            owned.stream("GET", url) as resp,
        ):
            return await _country_from_response(resp, api_url)
    except (
        httpx.HTTPError,
        httpx.InvalidURL,
        OSError,
        TypeError,
        ValueError,
        UnicodeError,
    ) as exc:
        logger.warning(
            "GeoIP lookup failed for %s: %s",
            redact_proxy_url(api_url),
            type(exc).__name__,
        )
        return None
    except Exception as exc:
        logger.warning(
            "GeoIP lookup failed for %s: %s",
            redact_proxy_url(api_url),
            type(exc).__name__,
        )
        return None


async def _country_from_response(resp: httpx.Response, api_url: str) -> str | None:
    """Parse a streamed GeoIP response under the byte budget (caller owns it)."""
    if resp.status_code != 200:
        if resp.status_code == 403:
            _403_warn(
                "GeoIP endpoint %s answered HTTP 403 — check TLS access and "
                "the endpoint plan.",
                redact_proxy_url(api_url),
            )
        # 429 = rate limited; treat as failure.
        return None

    try:
        body = await read_limited_text(resp, max_bytes=_API_RESPONSE_MAX_BYTES)
    except (
        httpx.HTTPError,
        httpx.InvalidURL,
        OSError,
        TypeError,
        ValueError,
        UnicodeError,
        AttributeError,
    ):
        return None
    if body is None:
        logger.warning(
            "GeoIP response from %s exceeded the %d byte cap — discarded.",
            redact_proxy_url(api_url),
            _API_RESPONSE_MAX_BYTES,
        )
        return None
    try:
        data = json.loads(body)
    except ValueError:
        return None

    # ip-api.com returns {"countryCode": "US", ...} on success,
    # or {"status": "fail", "message": "..."} on failure.
    if not isinstance(data, dict):
        return None
    if data.get("status") == "fail":
        return None

    country = data.get("countryCode")
    if isinstance(country, str) and len(country) == 2:
        # normalize_country_code validates against the same ISO set the
        # country filter uses — a bogus code from a spoofable http endpoint
        # would create junk location files (subscription-A1.txt).
        from src.validators.country_filter import normalize_country_code

        return normalize_country_code(country)
    return None


async def _resolve_to_ip(host: str) -> str | None:
    """Resolve a host to a single globally routable IP address.

    Handles IPv4 and IPv6 alike (a host with AAAA records only used to end up
    without a country) and drops private/reserved answers. Returns None when
    nothing public is left, including for a private IP literal.
    """
    public = await resolve_global_ips(host)
    return public[0] if public else None


def _warn_about_failures(results: list[object], action: str) -> None:
    """Report the failures ``gather(return_exceptions=True)`` collected.

    One unusable address must cost one config, not the batch: an escaping
    exception aborts the whole enrichment (up to a few hundred configs lose
    their country) and leaves the sibling tasks running as orphans.
    """
    failures = [result for result in results if isinstance(result, BaseException)]
    if not failures:
        return
    # Exception strings can embed the requested URL (httpx appends it to
    # connection errors); it may carry a credential in the query string.
    logger.warning(
        "GeoIP %s failed for %d/%d config(s); first error: %s: %s",
        action,
        len(failures),
        len(results),
        type(failures[0]).__name__,
        redact_proxy_url(str(failures[0])),
    )


async def enrich_configs_geoip(
    configs: list[Config],
    api_url: str = _DEFAULT_API_URL,
    concurrency: int = _DEFAULT_CONCURRENCY,
    *,
    requests_per_minute: float = _DEFAULT_REQUESTS_PER_MINUTE,
    sleep: SleepFunc | None = None,
) -> list[Config]:
    """Set the country field on all configs.

    Resolves each config's address to an IP (if it isn't already one), then
    looks up the country code. Each distinct IP is queried once and all lookups
    share one global rate limiter, so the free ip-api.com quota is respected
    even with hundreds of configs. Configs whose address can't be resolved or
    whose lookup fails keep country=None.

    Args:
        configs: Configs to enrich, mutated in place.
        api_url: Lookup endpoint template containing ``{ip}``.
        concurrency: Max overlapping HTTP lookups.
        requests_per_minute: Global lookup budget shared by all configs.
        sleep: Await-able delay used by the rate limiter; defaults to
            :func:`asyncio.sleep` and exists so tests can run without waiting.

    Returns the same list (mutated in place) for convenience.
    """
    if not configs:
        return configs

    try:
        concurrency_value = int(concurrency)
    except (TypeError, ValueError, OverflowError):
        logger.warning(
            "Invalid GeoIP concurrency %r; using default %d.",
            concurrency,
            _DEFAULT_CONCURRENCY,
        )
        concurrency_value = _DEFAULT_CONCURRENCY
    if isinstance(concurrency, bool) or concurrency_value < 1:
        concurrency_value = 1
    semaphore = asyncio.Semaphore(concurrency_value)
    limiter = _get_rate_limiter(requests_per_minute, sleep)
    by_ip: dict[str, list[Config]] = {}
    group_lock = asyncio.Lock()

    async def _resolve_one(cfg: Config) -> None:
        async with semaphore:
            ip = await _resolve_to_ip(cfg.address)
        if ip is None:
            return
        async with group_lock:
            by_ip.setdefault(ip, []).append(cfg)

    resolved = await asyncio.gather(
        *(_resolve_one(c) for c in configs),
        return_exceptions=True,
    )
    _warn_about_failures(list(resolved), "address resolution")

    async def _lookup_one(ip: str, targets: list[Config]) -> None:
        await limiter.acquire()
        async with semaphore:
            country = await lookup_country(ip, api_url=api_url, client=shared_client)
        if country is None:
            return
        for cfg in targets:
            cfg.country = country

    # One client for the whole batch: a per-IP client re-read the system
    # trust store (blocking) and re-handshaked per lookup.
    async with httpx.AsyncClient(
        timeout=5.0,
        transport=PinnedAsyncTransport(),
    ) as shared_client:
        looked_up = await asyncio.gather(
            *(_lookup_one(ip, targets) for ip, targets in by_ip.items()),
            return_exceptions=True,
        )
    _warn_about_failures(list(looked_up), "country lookup")
    return configs


# --- Offline (MaxMind database) backend ---

#: Hard cap on the downloaded database: the pinned GeoLite2-Country file is
#: ~9 MB; anything dramatically larger means the URL no longer points at the
#: pinned artifact.
_DEFAULT_MMDB_MAX_BYTES = 32 * 1024 * 1024

#: Callable opening an mmdb file into a reader with ``.get(ip)``/``.close()``.
#: Injectable so tests can enrich without a real database.
ReaderFactory = Callable[[str], Any]


def _open_mmdb(path: str) -> Any:
    import maxminddb

    return maxminddb.open_database(path)


def _file_sha256_matches(path: Path, expected: str | None) -> bool:
    if not path.is_file():
        return False
    if not expected:
        # Nothing pinned: the operator only asked for "use the file if there".
        return True
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    # Case-insensitive: `Get-FileHash` on Windows prints UPPERCASE, and a pin
    # copied from there used to fail forever, silently disabling the whole
    # offline backend (only a warning in the log).
    return digest.hexdigest() == expected.lower()


async def ensure_geoip_database(
    *,
    path: str,
    url: str,
    sha256: str | None = None,
    timeout: float = 120.0,
    max_bytes: int = _DEFAULT_MMDB_MAX_BYTES,
) -> str | None:
    """Make sure a usable offline database exists at *path*.

    The file is validated against *sha256* when one is pinned; a mismatch (or
    a missing file) triggers one streamed download from *url* — checksummed,
    size-capped and atomically renamed, so a broken download never replaces a
    working database. Downloads without a pinned checksum are refused: an
    unverified GeoIP database is an operator-controlled but still external
    artifact, and the checksum is one line of settings.

    Returns the resolved database path when it is usable, ``None`` otherwise
    (the caller feeds that path straight to the offline enrichment, so the
    run never depends on the working directory).
    """
    try:
        target = resolve_safe_output_path(path)
    except ValueError as exc:
        logger.warning("Unsafe GeoIP database path %r: %s", path, exc)
        return None
    if sha256 is not None and not isinstance(sha256, str):
        logger.warning("GeoIP database checksum must be a string.")
        return None
    if _file_sha256_matches(target, sha256):
        return str(target)
    if not url or not sha256:
        logger.warning(
            "GeoIP database %s is missing/invalid and no pinned url+sha256 "
            "is configured to fetch it.",
            path,
        )
        return None
    if not isinstance(url, str) or not isinstance(sha256, str):
        logger.warning("GeoIP database URL and checksum must be strings.")
        return None
    if not isinstance(max_bytes, int) or max_bytes <= 0:
        logger.warning("GeoIP database byte budget must be positive.")
        return None
    try:
        parsed_url = urlsplit(url)
    except ValueError:
        logger.warning("GeoIP database URL is malformed.")
        return None
    if parsed_url.scheme.lower() not in {"http", "https"} or not parsed_url.hostname:
        logger.warning("GeoIP database URL must be an absolute HTTP(S) URL.")
        return None

    part = target.with_name(target.name + ".part")
    digest = hashlib.sha256()
    size = 0
    too_large = False
    downloaded = False
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        # follow_redirects=False with a manual, gated hop loop: the pinned
        # GitHub-release URL always 302s onto a signed CDN url, so a
        # no-redirect fetch never returned 200 and the offline database
        # could never be installed on a clean runner. A redirect may not
        # silently move the fetch to a host nobody checked, so every hop
        # (first included) is validated by is_safe_public_url before the
        # request, and the chain is bounded like every other download.
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            transport=PinnedAsyncTransport(),
        ) as client:
            hop_url = url
            prior_scheme = urlsplit(url).scheme.lower()
            # Wall-clock ceiling for the whole download, redirects and body
            # included. httpx's `timeout` is per operation and restarts on
            # every chunk, so a throttling intermediary dripping one chunk per
            # `timeout` seconds kept this loop alive for hours (32 MB at 64 KB
            # per chunk is ~500 chunks) with no deadline anywhere, stalling the
            # enrichment stage. Mirrors proxy_pool's _DOWNLOAD_BUDGET_FACTOR.
            async with asyncio.timeout(timeout * _DOWNLOAD_BUDGET_FACTOR):
                for _hop in range(_MAX_DOWNLOAD_REDIRECTS + 1):
                    if not await is_safe_public_url(hop_url, timeout=timeout):
                        logger.warning(
                            "Refusing GeoIP database download from non-public url %s.",
                            redact_proxy_url(hop_url),
                        )
                        return None
                    async with client.stream("GET", hop_url) as resp:
                        if resp.is_redirect:
                            location = resp.headers.get("location")
                            if not location:
                                logger.warning(
                                    "GeoIP database download returned HTTP %d "
                                    "without a Location header.",
                                    resp.status_code,
                                )
                                return None
                            next_url = str(urljoin(hop_url, location))
                            next_scheme = urlsplit(next_url).scheme.lower()
                            # A server-controlled redirect must not downgrade
                            # TLS (same rule as proxy_pool's gated hop loop).
                            if prior_scheme == "https" and next_scheme == "http":
                                logger.warning(
                                    "GeoIP database download https->http redirect "
                                    "refused: %s",
                                    redact_proxy_url(next_url),
                                )
                                return None
                            prior_scheme = next_scheme
                            hop_url = next_url
                            continue
                        if resp.status_code != 200:
                            logger.warning(
                                "GeoIP database download returned HTTP %d.",
                                resp.status_code,
                            )
                            return None
                        declared = response_content_length(resp)
                        if declared is not None and declared > max_bytes:
                            too_large = True
                            break

                        # The hash/write pair is blocking I/O; keep it off the
                        # event loop like the probe dirs' cleanup sweep does.
                        def _write_chunk(data: bytes) -> None:
                            fh.write(data)

                        with part.open("wb") as fh:
                            chunk_size = min(64 * 1024, max_bytes - size + 1)
                            async for chunk in resp.aiter_bytes(max(1, chunk_size)):
                                size += len(chunk)
                                if size > max_bytes:
                                    too_large = True
                                    break
                                digest.update(chunk)
                                await asyncio.to_thread(_write_chunk, chunk)
                        if too_large:
                            break
                        downloaded = True
                        break
            if not downloaded and not too_large:
                logger.warning(
                    "GeoIP database download exceeded %d redirect hops at %s.",
                    _MAX_DOWNLOAD_REDIRECTS,
                    redact_proxy_url(hop_url),
                )
                return None
        if too_large:
            logger.warning(
                "GeoIP database at %s is larger than the size cap (%d bytes).",
                redact_proxy_url(url),
                max_bytes,
            )
            with contextlib.suppress(OSError):
                part.unlink(missing_ok=True)
            return None
        # .lower() on both sides: a pin copied from `Get-FileHash` (uppercase
        # on Windows) must match, same as _file_sha256_matches above.
        if digest.hexdigest() != (sha256 or "").lower():
            logger.warning(
                "GeoIP database checksum mismatch for %s — keeping the old "
                "file (if any).",
                redact_proxy_url(url),
            )
            with contextlib.suppress(OSError):
                part.unlink(missing_ok=True)
            return None
        os.replace(part, target)
        logger.info("Downloaded GeoIP database to %s (%d bytes).", path, size)
        return str(target)
    except TimeoutError:
        # str(TimeoutError()) is "", so the catch-all below logged a bare
        # "GeoIP database download failed: " with no reason at all — and the
        # wall-clock budget is the failure this path is most likely to hit.
        logger.warning(
            "GeoIP database download exceeded its %.0fs wall-clock budget.",
            timeout * _DOWNLOAD_BUDGET_FACTOR,
        )
        with contextlib.suppress(OSError):
            part.unlink(missing_ok=True)
        return None
    except Exception as exc:
        logger.warning("GeoIP database download failed: %s", redact_proxy_url(str(exc)))
        with contextlib.suppress(OSError):
            part.unlink(missing_ok=True)
        return None


def _country_from_mmdb_record(record: Any) -> str | None:
    """Read an ISO code out of a MaxMind lookup result, fail-soft to None.

    The code goes through the same :func:`normalize_country_code` as the API
    backend's ``countryCode``: a country outside the supported set (``NO``,
    ``DK``) must resolve to ``None`` here too, otherwise the offline path
    stamps a code the country filter never sanctions and the write stage
    creates a ``subscription-NO.txt`` location file for it.
    """
    if not isinstance(record, dict):
        return None
    for key in ("country", "registered_country"):
        node = record.get(key)
        if isinstance(node, dict):
            code = node.get("iso_code")
            if isinstance(code, str) and len(code) == 2:
                from src.validators.country_filter import normalize_country_code

                return normalize_country_code(code)
    return None


async def enrich_configs_geoip_offline(
    configs: list[Config],
    db_path: str,
    *,
    concurrency: int = _DEFAULT_CONCURRENCY,
    reader_factory: ReaderFactory | None = None,
) -> list[Config]:
    """Set the country field on all configs using the offline database.

    Same address grouping as the API backend, but every lookup is a local
    microsecond-priced ``reader.get()`` — no rate limiter and no per-run cap,
    which is what makes enriching the whole unknown-country backlog viable.

    Args:
        configs: Configs to enrich, mutated in place.
        db_path: Path to the mmdb database.
        concurrency: Max overlapping DNS resolutions.
        reader_factory: Opens the database; defaults to maxminddb. Injectable
            for tests.

    Returns the same list (mutated in place) for convenience.
    """
    if not configs:
        return configs
    open_reader = reader_factory or _open_mmdb
    try:
        reader = open_reader(str(db_path))
    except Exception as exc:
        logger.warning("Cannot open GeoIP database %r: %s", db_path, exc)
        return configs

    try:
        concurrency_value = int(concurrency)
    except (TypeError, ValueError, OverflowError):
        logger.warning(
            "Invalid GeoIP concurrency %r; using default %d.",
            concurrency,
            _DEFAULT_CONCURRENCY,
        )
        concurrency_value = _DEFAULT_CONCURRENCY
    if isinstance(concurrency, bool) or concurrency_value < 1:
        concurrency_value = 1
    semaphore = asyncio.Semaphore(concurrency_value)
    by_ip: dict[str, list[Config]] = {}
    group_lock = asyncio.Lock()

    async def _resolve_one(cfg: Config) -> None:
        async with semaphore:
            ip = await _resolve_to_ip(cfg.address)
        if ip is None:
            return
        async with group_lock:
            by_ip.setdefault(ip, []).append(cfg)

    try:
        # The reader is already open while DNS is pending. Cancellation of
        # the batch must release it even if no lookup has started yet.
        resolved = await asyncio.gather(
            *(_resolve_one(c) for c in configs),
            return_exceptions=True,
        )
        _warn_about_failures(list(resolved), "address resolution")
        for ip, targets in by_ip.items():
            try:
                record = reader.get(ip)
            except Exception as exc:
                # One bad record must not abandon the rest of the batch (or
                # skip reader.close, which the finally below still runs).
                logger.warning("GeoIP lookup failed for %s: %s", ip, exc)
                continue
            country = _country_from_mmdb_record(record)
            if country is None:
                continue
            for cfg in targets:
                cfg.country = country
    finally:
        close = getattr(reader, "close", None)
        if callable(close):
            with contextlib.suppress(Exception):
                close()
    return configs
