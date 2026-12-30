"""Proxy-pool lifecycle for the liveness stage.

Sources, health config, cached proxy URLs and the "pool died mid-run"
recovery: one cohesive concern that the validator composes as a mixin so
``LivenessValidator`` keeps only the probe orchestration.
"""

from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass
from typing import Any

from src.scheduler.health_history import HealthHistory
from src.scheduler.settings import Settings

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PoolPrecheck:
    """What one pool self-check managed to establish about the pool.

    The self-check dials every entry of the free pool, and an entry it could
    not attempt at all (a malformed URL, an unimportable probe library) proves
    nothing about the pool — see :meth:`LivenessPoolMixin._ensure_proxy_pool_available`.
    The collapse rule therefore needs more than the survivor list: it needs to
    know how many entries were actually dialled, and which ones, so that

    * an uncheckable entry is neither a survivor nor a death (it does not
      shrink the effective floor and manufacture a collapse), and
    * a pool that was *entirely* uncheckable is not judged by a floor derived
      from a count that was never measured.

    ``checkable_urls`` is the pool entries (never the operator proxy, which the
    self-check does not dial) that were dialled, in pool order.
    """

    attempted: int = 0
    checkable: int = 0
    alive: int = 0
    uncheckable: int = 0
    checkable_urls: tuple[str, ...] = ()

    def as_stats(self) -> dict[str, int]:
        return {
            "attempted": self.attempted,
            "checkable": self.checkable,
            "alive": self.alive,
            "uncheckable": self.uncheckable,
        }


class LivenessPoolMixin:
    """Validator proxy pool: config, cached URLs, health, refetch recovery.

    Attributes and host methods below are declared as annotations only: the
    composing :class:`LivenessValidator` owns their real initialisation, and
    the declarations give mypy the self-contract of the mixin.
    """

    #: Declared by the composing validator (see its ``__init__``).
    context: Any
    settings: Settings
    health: HealthHistory
    _proxy_url_getter: Any
    _validator_proxy_urls_cache: list[str] | None
    _proxy_health_history: Any
    _proxy_health_file: str | None
    _pool_refetch_count: int
    _pool_refetch_used: bool
    #: Accounting of the last :meth:`_ensure_proxy_pool_available` run, read by
    #: the collapse rule in :meth:`LivenessValidator._pool_collapsed`.
    _pool_precheck: PoolPrecheck
    _POOL_REFETCH_LIMIT: int
    # An ANNOTATION, not a stub method: LivenessPoolMixin precedes
    # LivenessStagesMixin in the validator's MRO, so a ``raise
    # NotImplementedError`` body here would shadow the real implementation
    # there. Annotation-only keeps mypy's view of the attribute while letting
    # the concrete method win at runtime.
    _probe_port: Any

    def _section(self, name: str) -> dict[str, Any]:
        """Provided by the composing validator."""
        raise NotImplementedError

    def _as_bool(self, value: Any, default: bool = False) -> bool:
        raise NotImplementedError

    def _as_int(self, value: Any, default: int, *, minimum: int | None = None) -> int:
        raise NotImplementedError

    def _as_float(
        self,
        value: Any,
        default: float,
        *,
        minimum: float | None = None,
    ) -> float:
        raise NotImplementedError

    # NOTE: _probe_port is NOT declared here. LivenessPoolMixin precedes
    # LivenessStagesMixin in the validator's MRO, so an abstract stub in this
    # class would shadow the concrete implementation there and every pool
    # read would raise NotImplementedError.

    def _source_list(self, value: Any) -> list[str] | None:
        raise NotImplementedError

    def reset_proxy_cache(self) -> None:
        raise NotImplementedError

    @staticmethod
    def _redact_proxy_url(proxy_url: str) -> str:
        raise NotImplementedError

    def _proxy_pool_config(self) -> dict[str, Any]:
        raw = self._section("validator").get("proxy_pool", {})
        return raw if isinstance(raw, dict) else {}

    def _explicit_proxy_url(self) -> str:
        """The operator-configured validator proxy (``proxy_url`` / env var).

        It is deliberately not part of the free pool: the self-check never
        dials it, so a survivor list keeps it without asking. It is kept only
        while it can be dialled at all - see ``_ensure_proxy_pool_available``,
        which drops an unparseable ``proxy_url`` instead of letting it carry
        probe traffic.
        """
        return str(
            self._section("validator").get("proxy_url")
            or os.environ.get("VALIDATOR_PROXY")
            or "",
        ).strip()

    def _proxy_health_config(self) -> dict[str, Any]:
        pool_cfg = self._proxy_pool_config()
        defaults = {
            "health_enabled": True,
            "health_history_file": "output/proxy-health-history.json",
            "ban_after_consecutive_failures": 3,
            "ban_seconds": 3600.0,
            "latency_window": 5,
            "max_latency_ms": 8000.0,
            "refresh_if_below_min": True,
        }
        provided = pool_cfg.get("health", {})
        if not isinstance(provided, dict):
            provided = {}
        merged = dict(defaults)
        merged.update(provided)
        return merged

    def _init_proxy_health_history(self) -> None:
        try:
            from src.validators.proxy_health import ProxyHealthHistory
        except ImportError:
            return
        hcfg = self._proxy_health_config()
        if not self._as_bool(hcfg.get("health_enabled"), True):
            return
        self._proxy_health_file = str(hcfg.get("health_history_file") or "")
        self._proxy_health_history = ProxyHealthHistory.load(
            self._proxy_health_file,
            window=self._as_int(hcfg.get("latency_window"), 5, minimum=1),
            ban_after_consecutive_failures=self._as_int(
                hcfg.get("ban_after_consecutive_failures"),
                3,
                minimum=1,
            ),
            max_latency_ms=self._as_float(
                hcfg.get("max_latency_ms"),
                8000.0,
                minimum=1.0,
            ),
            ban_seconds=self._as_float(
                hcfg.get("ban_seconds"),
                3600.0,
                minimum=0.0,
            ),
        )

    async def _search_validator_proxy_pool(
        self,
        load_proxy_pool: Any,
        sources: list[str] | None,
        pool_cfg: dict[str, Any],
    ) -> list[str]:
        """Search for working SOCKS5 proxies, widening candidates on retries."""
        max_proxies = self._as_int(pool_cfg.get("max_proxies"), 20, minimum=1)
        min_proxies = self._as_int(
            pool_cfg.get("min_proxies"),
            min(10, max_proxies),
            minimum=1,
        )
        max_proxies = max(max_proxies, min_proxies)

        search_rounds = self._as_int(pool_cfg.get("search_rounds"), 3, minimum=1)
        candidate_growth = self._as_float(
            pool_cfg.get("candidate_growth_factor"),
            2.0,
            minimum=1.0,
        )
        retry_delay = self._as_float(
            pool_cfg.get("retry_delay_seconds"),
            0.0,
            minimum=0.0,
        )
        base_max_candidates = self._as_int(
            pool_cfg.get("max_candidates"),
            200,
            minimum=1,
        )
        base_per_source = self._as_int(
            pool_cfg.get("max_candidates_per_source"),
            80,
            minimum=1,
        )

        # Append, never overwrite: the pool is searched once per run at fill
        # time and again on every mid-run refill — resetting proxy_search to
        # [] here wiped the earlier rounds from run-summary.json.
        _existing_search = self.context.liveness_stats.get("proxy_search")
        if not isinstance(_existing_search, list):
            _existing_search = []
        _round_offset = len(_existing_search)
        self.context.liveness_stats.update(
            {
                "proxy_min_proxies": min_proxies,
                "proxy_search_round_limit": search_rounds,
                "proxy_search_rounds": _round_offset,
                "proxy_search": _existing_search,
            },
        )

        pool_urls: list[str] = []
        for round_index in range(search_rounds):
            multiplier = candidate_growth**round_index
            max_candidates = max(
                base_max_candidates,
                int(base_max_candidates * multiplier),
            )
            max_candidates_per_source = max(
                base_per_source,
                int(base_per_source * multiplier),
            )
            round_urls = await load_proxy_pool(
                sources,
                fetch_timeout=self._as_float(
                    pool_cfg.get("fetch_timeout_seconds"),
                    10.0,
                    minimum=1.0,
                ),
                max_candidates=max_candidates,
                max_candidates_per_source=max_candidates_per_source,
                max_proxies=max_proxies,
                min_proxies=min_proxies,
                validate=self._as_bool(pool_cfg.get("validate"), True),
                validation_timeout=self._as_float(
                    pool_cfg.get("validation_timeout_seconds"),
                    5.0,
                    minimum=1.0,
                ),
                validation_concurrency=self._as_int(
                    pool_cfg.get("validation_concurrency"),
                    50,
                    minimum=1,
                ),
                probe_host=str(pool_cfg.get("probe_host") or "api.github.com"),
                probe_port=self._probe_port(pool_cfg),
                history=self._proxy_health_history,
                extra_probe_targets=self._extra_probe_targets(pool_cfg),
            )
            # Monotonic search: a later round with a wider candidate budget can
            # still validate FEWER proxies (the self-check races whatever
            # endpoints happen to answer), and plain overwriting used to throw
            # the earlier round's working set away — the widest search ending
            # with the poorest pool. Merge first-seen-first (earlier proxies
            # already proved themselves), still capped by the configured size.
            pool_urls = list(dict.fromkeys([*pool_urls, *round_urls]))[:max_proxies]
            self.context.liveness_stats["proxy_search_rounds"] = (
                _round_offset + round_index + 1
            )
            self.context.liveness_stats["proxy_search"].append(
                {
                    "round": _round_offset + round_index + 1,
                    "max_candidates": max_candidates,
                    "max_candidates_per_source": max_candidates_per_source,
                    "working": len(round_urls),
                    "pool": len(pool_urls),
                },
            )
            if len(pool_urls) >= min_proxies:
                break
            if retry_delay > 0 and round_index + 1 < search_rounds:
                await asyncio.sleep(retry_delay)

        if len(pool_urls) < min_proxies:
            logger.warning(
                "Proxy pool search found only %d/%d working SOCKS5 proxies "
                "after %d round(s).",
                len(pool_urls),
                min_proxies,
                search_rounds,
            )
        return pool_urls

    def _extra_probe_targets(self, pool_cfg: dict[str, Any]) -> list[tuple[str, int]]:
        """Failover self-check targets from settings ([[host, port], ...])."""
        raw = pool_cfg.get("probe_extra_targets")
        targets: list[tuple[str, int]] = []
        if isinstance(raw, (list, tuple)):
            for item in raw:
                if isinstance(item, (list, tuple)) and len(item) >= 2:
                    host = str(item[0]).strip()
                    try:
                        port = int(item[1])
                    except (TypeError, ValueError):
                        continue
                    if host and 1 <= port <= 65535:
                        targets.append((host, port))
        return targets

    async def _validator_proxy_urls(self) -> list[str]:
        """Return configured validator proxies, including optional free pool."""
        if self._validator_proxy_urls_cache is not None:
            return list(self._validator_proxy_urls_cache)

        urls: list[str] = []
        explicit = self._explicit_proxy_url()
        if explicit:
            # Checked here too: this list feeds the probe stages directly, and
            # a parse failure there is reported as a dead server (see
            # proxy_url_is_usable), which banned healthy configs. The
            # pre-check gate only ran when the pool was enabled and non-empty.
            from src.validators.proxy_pool import proxy_url_is_usable

            if proxy_url_is_usable(explicit):
                urls.append(explicit)
            else:
                logger.error(
                    "The configured validator proxy is not a usable SOCKS5 URL; "
                    "it is excluded instead of carrying probes.",
                )

        pool_cfg = self._proxy_pool_config()
        self.context.liveness_stats.update(
            {
                "explicit_proxy": bool(explicit),
                "proxy_pool_enabled": self._as_bool(pool_cfg.get("enabled"), False),
                "proxy_pool_required": self._as_bool(pool_cfg.get("required"), False),
                "proxy_pool_validate": self._as_bool(pool_cfg.get("validate"), True),
            },
        )
        if self._as_bool(pool_cfg.get("enabled"), False):
            try:
                from src.validators.proxy_pool import load_proxy_pool
            except ImportError as exc:
                logger.warning("Proxy pool unavailable: %s", exc)
            else:
                sources = self._source_list(pool_cfg.get("sources"))
                try:
                    pool_urls = await self._search_validator_proxy_pool(
                        load_proxy_pool,
                        sources,
                        pool_cfg,
                    )
                except Exception as exc:
                    logger.warning("Proxy pool load failed: %s", exc)
                else:
                    for proxy_url in pool_urls:
                        if proxy_url not in urls:
                            urls.append(proxy_url)

        self._validator_proxy_urls_cache = urls
        self.context.liveness_stats["proxy_count"] = len(urls)
        try:
            from src.validators.proxy_pool import count_proxy_networks

            networks = count_proxy_networks(urls)
        except Exception as exc:  # pragma: no cover - import-guard only
            logger.warning("Cannot count proxy networks: %s", exc)
            networks = 0
        self.context.liveness_stats["proxy_networks"] = networks
        if len(urls) > 1 and networks < 2:
            logger.warning(
                "Proxy pool: all %d working proxies sit in %d network(s) — "
                "one network event empties the subscription.",
                len(urls),
                networks,
            )
        if explicit and urls and urls[0] == explicit:
            # Only when the explicit proxy actually made it into the list: a
            # rejected one used to keep the placeholder, so the report showed
            # a phantom entry and lost the first real pool proxy.
            self.context.liveness_stats["proxy_urls"] = [
                "<explicit-proxy-hidden>",
                *[self._redact_proxy_url(url) for url in urls[1:]],
            ]
        else:
            self.context.liveness_stats["proxy_urls"] = [
                self._redact_proxy_url(url) for url in urls
            ]
        return list(urls)

    def _pool_degraded(self, alive_count: int, checked_count: int) -> bool:
        """Whether the pool looks dead even though the list is not empty.

        An empty list is the obvious signal, but a pool that dies mid-run
        usually shows up first as a collapsed alive ratio: 1 survivor out of
        hundreds is a dead-proxy spiral, not 99% dead input. Triggers the
        same self-check/recovery as the empty-list path.
        """
        if checked_count <= 0:
            return False
        if checked_count > 10 and alive_count < 2:
            return True
        try:
            ratio = float(alive_count) / float(checked_count)
        except (TypeError, ValueError, ZeroDivisionError):
            return False
        return ratio < 0.2

    async def _rebuild_validator_proxy_pool(self) -> list[str]:
        limit = int(getattr(self, "_POOL_REFETCH_LIMIT", 3) or 3)
        if self._pool_refetch_count >= limit:
            logger.warning(
                "Proxy pool is fully dead and the rebuild budget is exhausted "
                "(%d/%d attempts).",
                self._pool_refetch_count,
                limit,
            )
            return []
        self._pool_refetch_count += 1
        self.reset_proxy_cache()
        try:
            if self._proxy_url_getter is not None:
                fresh_urls = list(await self._proxy_url_getter())
            else:
                fresh_urls = list(await self._validator_proxy_urls())
        except Exception as exc:
            self._validator_proxy_urls_cache = None
            logger.warning("Proxy pool recovery failed: %s", exc)
            return []
        # Same gate the pre-check applies: a URL the dial path cannot parse is
        # answered as an ordinary dead server by every probe stage, so keeping
        # it here re-injected the operator's broken proxy into TCP/TLS/Xray and
        # banned healthy configs. Checked on the recovery path too — this
        # function rebuilt the pool without ever consulting it.
        from src.validators.proxy_pool import proxy_url_is_usable

        explicit = self._explicit_proxy_url()
        if explicit and not proxy_url_is_usable(explicit):
            logger.error(
                "Pool recovery: the configured validator proxy is not a usable "
                "SOCKS5 URL; it is excluded instead of carrying probes.",
            )
            explicit = ""
        fresh_pool = [
            url for url in fresh_urls if url != explicit and proxy_url_is_usable(url)
        ]
        if not fresh_pool:
            if not explicit:
                self._validator_proxy_urls_cache = None
                return []
            # The free pool is gone but the operator proxy is still there.
            # Returning an empty list threw it away, so a required pool
            # reported "no proxies" and the whole list was dropped even
            # though a configured working proxy remained. The self-check
            # never dials the explicit proxy (it is not pool stock), so it
            # is the one entry that survives a fully dead free pool.
            self._validator_proxy_urls_cache = [explicit]
            self.context.liveness_stats["proxy_count"] = 1
            logger.warning(
                "Proxy pool recovery found no free proxies; falling back to "
                "the configured validator proxy.",
            )
            return [explicit]
        rebuilt = (
            list(dict.fromkeys([explicit, *fresh_pool])) if explicit else fresh_pool
        )
        self._validator_proxy_urls_cache = rebuilt
        self.context.liveness_stats["proxy_count"] = len(rebuilt)
        logger.warning(
            "Proxy pool recovered with %d working proxie(s).",
            len(fresh_pool),
        )
        return list(rebuilt)

    def _record_pool_precheck(self, precheck: PoolPrecheck) -> None:
        """Publish one self-check's accounting.

        Kept out of the return value on purpose: the collapse rule runs after
        the self-check and after the probe, so it needs the accounting of *this*
        check, and the instance attribute is the only thing both can see.
        ``liveness_stats`` carries the same numbers into ``run-summary.json``,
        which is where an operator looks to tell "the pool died" apart from
        "the pool could not be checked".
        """
        self._pool_precheck = precheck
        self.context.liveness_stats["pool_precheck"] = precheck.as_stats()

    async def _ensure_proxy_pool_available(
        self,
        label: str,
        proxy_urls: list[str],
    ) -> tuple[list[str], bool]:
        """Dial every free-pool entry once and prune the ones that do not answer.

        Returns ``(survivors, death_detected)``. An entry the check could not
        attempt at all (a malformed URL, an unimportable probe library) is
        neither a survivor nor a death: it leaves the pool for this run, is not
        banned and is not recorded, and it is accounted separately in
        :class:`PoolPrecheck` so the collapse rule cannot read it as one.

        The accounting of this run is recorded in ``self._pool_precheck`` (see
        :meth:`_record_pool_precheck`).
        """
        pool_cfg = self._proxy_pool_config()
        if not self._as_bool(pool_cfg.get("enabled"), False):
            return list(proxy_urls), False

        from src.validators.proxy_pool import (
            ProxyPoolConfigError,
            proxy_connects,
            proxy_url_is_usable,
        )

        # Start from "nothing established": a check that returns early must not
        # leave the previous list's accounting behind for the collapse rule.
        self._record_pool_precheck(PoolPrecheck())
        explicit = self._explicit_proxy_url()
        # An unparseable operator proxy must never reach the probe stages, where
        # its parse failure reads as an ordinary dead server (see
        # proxy_url_is_usable). It is dropped here rather than only from the
        # survivor lists below, because with an empty free pool nothing is ever
        # dialled and this function returns before it gets that far.
        usable_explicit = explicit if proxy_url_is_usable(explicit) else ""
        if explicit and not usable_explicit:
            logger.error(
                "%s pool pre-check: the configured validator proxy is not a "
                "usable SOCKS5 URL; it is excluded instead of carrying probes.",
                label,
            )
        source_urls = list(
            dict.fromkeys(proxy_urls or self._validator_proxy_urls_cache or []),
        )
        urls = [
            url
            for url in source_urls
            if url and (url != explicit or url == usable_explicit)
        ]
        pool_only = [url for url in urls if url != explicit]
        if not pool_only:
            return urls, False

        probe_host = str(pool_cfg.get("probe_host") or "api.github.com")
        probe_port = self._probe_port(pool_cfg)
        results = await asyncio.gather(
            *(
                proxy_connects(
                    proxy_url,
                    probe_host=probe_host,
                    probe_port=probe_port,
                    extra_probe_targets=self._extra_probe_targets(pool_cfg),
                )
                for proxy_url in pool_only
            ),
            return_exceptions=True,
        )
        # A configuration/library fault is not a verdict about the proxy:
        # recording it would ban the entry for a typo (see
        # ProxyPoolConfigError). Such a proxy is neither alive nor dead here —
        # it simply was not checked.
        config_errors = [
            proxy_url
            for proxy_url, result in zip(pool_only, results, strict=False)
            if isinstance(result, ProxyPoolConfigError)
        ]
        if config_errors:
            logger.error(
                "%s pool pre-check could not attempt %d/%d proxies "
                "(configuration/library error, see the pool self-check log); "
                "they are not counted as dead and are not banned.",
                label,
                len(config_errors),
                len(pool_only),
            )
        alive = [
            proxy_url
            for proxy_url, result in zip(pool_only, results, strict=False)
            if result is True
        ]
        uncheckable = set(config_errors)
        if self._proxy_health_history is not None:
            for proxy_url, result in zip(pool_only, results, strict=False):
                if proxy_url in uncheckable:
                    continue
                try:
                    self._proxy_health_history.record(proxy_url, result is True)
                except Exception as exc:  # pragma: no cover - defensive only
                    logger.warning("Proxy pool self-check bookkeeping failed: %s", exc)
        checkable = [url for url in pool_only if url not in uncheckable]
        self._record_pool_precheck(
            PoolPrecheck(
                attempted=len(pool_only),
                checkable=len(checkable),
                alive=len(alive),
                uncheckable=len(config_errors),
                checkable_urls=tuple(checkable),
            ),
        )
        # The configured proxy is never dialled by the self-check, so it is the
        # one entry that may survive an unusable free pool. Whether it may do so
        # was already decided (and a bad URL dropped, with its own log line)
        # before the first dial, so `usable_explicit` is carried from there.
        if not checkable:
            # Nothing was verifiable, so nothing is known about the pool, and
            # "unknown" is not "dead". Rebuilding cannot fix a bad URL or a
            # missing library (a fresh list fails the same way), and claiming a
            # death here would discard the TCP and TLS verdicts already
            # collected for the list via "pool_unavailable_before_probe".
            # Fail closed on the free pool and keep the configured proxy, which
            # is exactly what validate_proxy_candidates does for this case.
            logger.error(
                "%s pool pre-check: no proxy could be attempted (%d/%d "
                "configuration/library errors); the pool is not marked dead.",
                label,
                len(config_errors),
                len(pool_only),
            )
            fallback = [usable_explicit] if usable_explicit else []
            self._validator_proxy_urls_cache = fallback or None
            self.context.liveness_stats["proxy_count"] = len(fallback)
            return fallback, False
        # Only a dialled proxy can speak for the pool. An entry that could not
        # be attempted is not a death, so it must not inflate the death count —
        # and it must not be dialled by the real probe either, because the very
        # fault that stopped the self-check (a bad URL, an unimportable probe
        # library) stops the probe the same way, where it is indistinguishable
        # from a dead server and kills every config it carries. It leaves the
        # pool for this run and stays unbanned and unrecorded in the history.
        death_detected = len(alive) != len(checkable)
        if alive:
            alive_set = set(alive)
            kept = [
                url
                for url in urls
                if (usable_explicit and url == usable_explicit) or url in alive_set
            ]
            self._validator_proxy_urls_cache = kept
            self.context.liveness_stats["proxy_count"] = len(kept)
            if death_detected:
                logger.warning(
                    "%s pool pre-check: %d/%d checkable proxies respond; "
                    "dead entries removed.",
                    label,
                    len(alive),
                    len(checkable),
                )
            return kept, death_detected
        logger.warning(
            "%s pool pre-check: 0/%d proxies respond; recovery required.",
            label,
            len(checkable),
        )
        recovered = await self._rebuild_validator_proxy_pool()
        return recovered, True

    async def _pool_died_after_empty_list(
        self,
        label: str,
        *,
        alive_count: int = 0,
        checked_count: int = 0,
    ) -> None:
        pool_cfg = self._proxy_pool_config()
        if not self._as_bool(pool_cfg.get("enabled"), False):
            return
        if not self._as_bool(
            self._proxy_health_config().get("refresh_if_below_min"),
            True,
        ):
            return
        await self._ensure_proxy_pool_available(
            label,
            list(self._validator_proxy_urls_cache or []),
        )
