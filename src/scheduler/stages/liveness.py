"""Liveness validation stage: TCP/TLS/Xray checks."""

from __future__ import annotations

import inspect
import logging
import time
from typing import Any

from src.parsers.base import Config
from src.scheduler.context import PipelineContext
from src.scheduler.health_history import HealthHistory
from src.scheduler.settings import validate_ru_transfer_settings
from src.scheduler.stages.base import PipelineStage
from src.scheduler.stages.liveness_pool import LivenessPoolMixin, PoolPrecheck
from src.scheduler.stages.liveness_stages import (
    LivenessStagesMixin,
    _by_list_setting,
    _ProbeLog,
)
from src.sources.list_types import normalize_list_type
from src.validators.address_guard import clear_verdict_cache
from src.validators.proxy_pool import proxy_url_is_usable

logger = logging.getLogger(__name__)


def _watchdog_checked_count(stats: dict[str, Any], input_count: int) -> int:
    # Built-in stages set "checked" to a flag. Older callers supply a count.
    # Use the last measured stage: engines split candidates between them,
    # whereas TCP and TLS can both have examined the same config.
    def count(key: str) -> int:
        value = stats.get(key)
        return (
            value
            if isinstance(value, int) and not isinstance(value, bool) and value > 0
            else 0
        )

    return (
        count("checked")
        or count("xray_checked") + count("singbox_checked")
        or count("tls_checked")
        or count("tcp_checked")
        or input_count
    )


class LivenessValidator(LivenessPoolMixin, LivenessStagesMixin, PipelineStage):
    """Validate configs via TCP/TLS/Xray and update health history.

    The proxy-pool lifecycle (config, cached URLs, health, refetch recovery)
    lives in :class:`LivenessPoolMixin`; the per-stage probe bodies (TCP,
    TLS, Xray) live in :class:`LivenessStagesMixin`. This class owns the
    probe orchestration and the health-bookkeeping contract.
    """

    def __init__(
        self,
        context: PipelineContext,
        health: HealthHistory | None = None,
        *,
        proxy_url_getter: Any | None = None,
        update_health_callback: Any | None = None,
        update_source_health_callback: Any | None = None,
    ) -> None:
        self.context = context
        self.settings = context.settings
        self.health = health or HealthHistory(self.settings)
        self._proxy_url_getter = proxy_url_getter
        self._update_health_callback = update_health_callback
        self._update_source_health_callback = update_source_health_callback
        #: Config keys already given a health verdict in this run — see the
        #: dedup comment where update() is called.
        self._health_update_seen: set[str] = set()
        self._source_health_pending: list[tuple[list[Config], dict[str, Any]]] = []
        self._defer_source_health = False
        self._health_async_loaded = False
        #: Pool rebuild budget per run (max 3): free SOCKS lists burn out
        #: within minutes, so one refill per run was not enough — the second
        #: degraded list rode on corpses again. Counter, not a bool flag.
        self._pool_refetch_count: int = 0
        self._pool_probe_health_trusted = True
        self._validator_proxy_urls_cache: list[str] | None = None
        self._proxy_health_history: Any | None = None
        self._proxy_health_file: str | None = None
        self._pool_precheck = PoolPrecheck()
        self._init_proxy_health_history()

    #: Max pool rebuilds per run (refill + empty-list recovery share it).
    _POOL_REFETCH_LIMIT: int = 3

    @property
    def _pool_refetch_used(self) -> bool:
        """Backward-compat: True once any pool refetch happened this run."""
        return self._pool_refetch_count > 0

    @_pool_refetch_used.setter
    def _pool_refetch_used(self, value: bool) -> None:
        # Tests and legacy paths flip the flag directly: True means the
        # budget is exhausted (legacy once-per-run semantic), False resets.
        if value:
            self._pool_refetch_count = int(getattr(self, "_POOL_REFETCH_LIMIT", 3))
        else:
            self._pool_refetch_count = 0

    def _section(self, name: str) -> dict[str, Any]:
        return self.settings.section(name)

    def _as_bool(self, value: Any, default: bool = False) -> bool:
        return self.settings.as_bool(value, default)

    def _as_int(self, value: Any, default: int, *, minimum: int | None = None) -> int:
        return self.settings.as_int(value, default, minimum=minimum)

    def _as_float(
        self,
        value: Any,
        default: float,
        *,
        minimum: float | None = None,
    ) -> float:
        return self.settings.as_float(value, default, minimum=minimum)

    def _source_list(self, value: Any) -> list[str] | None:
        if value is None:
            return None
        if isinstance(value, str):
            text = value.strip()
            return [text] if text else []
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        return []

    def _liveness_min_alive(self, total: int) -> int:
        if total <= 0:
            return 0
        vcfg = self._section("validator")
        raw = vcfg.get("min_alive_to_filter", 1)
        threshold = self._as_int(raw, 1, minimum=1)
        return min(threshold, total)

    def _pool_below_min_threshold(self, pool_cfg: dict[str, Any]) -> int:
        # Mirrors the search defaults in LivenessPoolMixin so a config that
        # omits min_proxies is compared against the same floor the search used.
        max_proxies = self._as_int(pool_cfg.get("max_proxies"), 20, minimum=1)
        return self._as_int(
            pool_cfg.get("min_proxies"),
            min(10, max_proxies),
            minimum=1,
        )

    def reset_proxy_cache(self) -> None:
        """Clear cached proxy URLs so they are re-fetched on the next run."""
        self._validator_proxy_urls_cache = None

    async def _load_health_async(self) -> None:
        if self._health_async_loaded:
            return
        loader = getattr(self.health, "load_async", None)
        if loader is None:
            return
        result = loader()
        if inspect.isawaitable(result):
            await result
        self._health_async_loaded = True

    def _queue_source_health(
        self,
        configs: list[Config],
        stats: dict[str, Any],
    ) -> None:
        if not configs:
            return
        self._source_health_pending.append((list(configs), stats))

    def _invalidate_pool_probe_health(
        self,
        probe_log: _ProbeLog,
        reason: str,
    ) -> None:
        self._pool_probe_health_trusted = False
        probe_log.configs.clear()
        probe_log.stats["pool_probe_health_discarded"] = reason

    def _restore_pool_probe_health(self) -> None:
        self._pool_probe_health_trusted = True

    def _pool_collapsed(
        self,
        proxy_urls: list[str],
        pool_cfg: dict[str, Any],
        *,
        previous_urls: list[str] | None = None,
        precheck: PoolPrecheck | None = None,
    ) -> bool:
        """Whether a post-probe self-check left the pool genuinely unusable.

        A single proxy dying is normal for a free SOCKS list and says nothing
        about the endpoints that were just probed, so it must not discard the
        run's verdicts. Only a real collapse does, and the contract is ordered —
        the first clause that matches decides:

        1. **Nothing usable is left**: ``proxy_urls`` holds no entry at all, so
           the list has no proxy left to be probed through and the verdicts it
           collected cannot speak for the endpoints.
        2. **Only the operator proxy is left**: the self-check never dials
           ``validator.proxy_url``, so it cannot speak for the free pool and an
           operator proxy alone is not a pool death.
        3. **The probed pool is gone**: at least one entry of it was actually
           dialled and none of those is in the survivor list. Entries a rebuild
           brought in are not survivors of the pool the probes ran through, so
           their verdicts are void.
        4. **Below the effective floor** ``min(configured min_proxies,
           checkable)``: capping the operator floor by what the pool actually
           held is what lets a one-to-three-proxy deployment keep its verdicts,
           while an established pool — one that did reach ``min_proxies`` — is
           still judged against that floor, so falling under it is a collapse.

        ``previous_urls`` is the pool that entered the self-check;
        ``precheck`` is that self-check's accounting (:class:`PoolPrecheck`).
        The floor is capped by ``precheck.checkable``, not by the raw previous
        size, because an entry the check could not attempt is neither a
        survivor nor a death: counting it would shrink the floor and turn
        "unknown" into a collapse. A measured ``checkable`` of zero (a pool the
        check could not attempt at all) is knowledge and not a missing value:
        its floor is zero, so only clause 1 can call it a collapse. Without a
        ``precheck`` the previous list is taken at face value — every entry
        counts as checkable, and an empty one leaves the configured floor
        standing — which is all a caller that only knows the pool size can
        honestly claim.

        The explicit proxy is excluded from both counts — it is the one entry
        the self-check never dials.
        """
        explicit = self._explicit_proxy_url()
        survivors = [url for url in proxy_urls if url and url != explicit]
        if not any(url for url in proxy_urls):
            return True
        if not survivors:
            return False
        previous = [url for url in (previous_urls or []) if url and url != explicit]
        if precheck is not None:
            checkable_urls = set(precheck.checkable_urls)
            checkable = precheck.checkable
        else:
            checkable_urls = set(previous)
            checkable = len(previous)
        if checkable > 0 and not checkable_urls.intersection(survivors):
            return True
        floor = self._pool_below_min_threshold(pool_cfg)
        if precheck is not None:
            floor = min(floor, checkable)
        elif previous:
            floor = min(floor, len(previous))
        return len(survivors) < floor

    async def _finalize_pool_probe_health(
        self,
        label: str,
        probe_log: _ProbeLog,
    ) -> None:
        pool_cfg = self._proxy_pool_config()
        if (
            not self._pool_probe_health_trusted
            or not self._as_bool(pool_cfg.get("enabled"), False)
            or not any(cfg.is_alive is False for cfg in probe_log.configs)
        ):
            return
        cached = list(self._validator_proxy_urls_cache or [])
        urls, _death_detected = await self._ensure_proxy_pool_available(label, cached)
        # The self-check just overwrote the accounting, so the collapse rule
        # reads it back from the instance rather than from a local captured
        # before the call.
        precheck = self._pool_precheck
        # Only a collapsed pool invalidates the verdicts: the deaths it
        # records are then the likely cause of every is_alive=False, and
        # keeping them would ban healthy endpoints for a proxy outage.
        if self._pool_collapsed(
            urls,
            pool_cfg,
            previous_urls=cached,
            precheck=precheck,
        ):
            logger.warning(
                "%s pool collapse: %d/%d checkable proxies survived the "
                "post-probe self-check (min_proxies=%d, %d of %d entries were "
                "uncheckable) — the list's %d probe verdict(s) are discarded.",
                label,
                precheck.alive,
                precheck.checkable,
                self._pool_below_min_threshold(pool_cfg),
                precheck.uncheckable,
                precheck.attempted,
                len(probe_log.configs),
            )
            self._invalidate_pool_probe_health(probe_log, "pool_died_during_probe")

    def _flush_source_health(self) -> None:
        if not self._source_health_pending:
            return
        pending = self._source_health_pending
        self._source_health_pending = []
        unique: list[Config] = []
        seen: set[tuple[str, str]] = set()
        for configs, _stats in pending:
            for cfg in configs:
                if cfg.is_alive is None:
                    continue
                # Keyed by (config, source), not by config alone: the same
                # endpoint routinely arrives from several sources, and
                # per-source health is what the ban/disable decisions read. A
                # config-only key let the first source's copy suppress the
                # rest, so a source that only ever republished a failing
                # endpoint was never credited with the failure and never
                # accumulated the bad runs needed to be disabled.
                key = (
                    HealthHistory.config_key(cfg),
                    str(getattr(cfg, "source_name", "?") or "?"),
                )
                if key in seen:
                    continue
                seen.add(key)
                unique.append(cfg)
        if not unique:
            return
        if self._defer_source_health:
            target_stats: dict[str, Any] = {
                "lists": self.context.liveness_stats.get("lists", {}),
            }
        else:
            target_stats = pending[-1][1]
        if self._update_source_health_callback:
            self._update_source_health_callback(unique, target_stats)
        else:
            self.health.update_sources(unique, target_stats)
        source_stats: dict[str, dict[str, int]] = {}
        for cfg in unique:
            if cfg.is_alive is None:
                continue
            source = str(getattr(cfg, "source_name", "?") or "?")
            if source.startswith("published-"):
                continue
            item = source_stats.setdefault(source, {"checked": 0, "alive": 0})
            item["checked"] += 1
            if cfg.is_alive:
                item["alive"] += 1
        target_stats["sources"] = source_stats
        for configs, stats in pending:
            calculator = getattr(self.health, "source_run_stats", None)
            calculated = calculator(configs) if callable(calculator) else None
            if not isinstance(calculated, dict):
                calculated = {}
                for cfg in configs:
                    if cfg.is_alive is None:
                        continue
                    source = str(getattr(cfg, "source_name", "?") or "?")
                    if source.startswith("published-"):
                        continue
                    item = calculated.setdefault(source, {"checked": 0, "alive": 0})
                    item["checked"] += 1
                    if cfg.is_alive:
                        item["alive"] += 1
            stats["sources"] = calculated

    def save_proxy_health_history(self) -> None:
        if self._proxy_health_history is None or not self._proxy_health_file:
            return
        try:
            self._proxy_health_history.save(self._proxy_health_file)
        except Exception as exc:
            logger.warning("Could not save proxy health history: %s", exc)

    @staticmethod
    def _redact_proxy_url(proxy_url: str) -> str:
        from urllib.parse import urlparse

        parsed = urlparse(proxy_url)
        if not parsed.scheme or not parsed.hostname:
            return "<invalid-proxy-url>"
        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        try:
            parsed_port = parsed.port
        except ValueError:
            return "<invalid-proxy-url>"
        port = f":{parsed_port}" if parsed_port else ""
        return f"{parsed.scheme}://{host}{port}"

    async def validate_by_list(
        self,
        configs_by_list: dict[str, list[Config]],
    ) -> dict[str, list[Config]]:
        clear_verdict_cache()
        self._health_update_seen = set()
        self._source_health_pending = []
        self._health_async_loaded = False
        self._pool_refetch_count = 0
        await self._load_health_async()
        vcfg = self._section("validator")
        tcp_enabled = self._as_bool(vcfg.get("tcp_enabled"), False)
        tls_enabled = self._as_bool(vcfg.get("tls_enabled"), False)
        xray_enabled = self._as_bool(vcfg.get("xray_enabled"), False)
        singbox_enabled = self._as_bool(vcfg.get("singbox_enabled"), False)
        pool_cfg = self._proxy_pool_config()
        ru_transfer = self._as_bool(vcfg.get("ru_transfer_check"), False)
        if ru_transfer:
            from src.validators.ru_network import verify_ru_network
            from src.validators.transfer_probe import TRANSFER_BYTES

            validate_ru_transfer_settings(vcfg)
            await verify_ru_network(vcfg)
        self.context.liveness_stats = {
            "tcp_enabled": tcp_enabled,
            "tls_enabled": tls_enabled,
            "xray_enabled": xray_enabled,
            "singbox_enabled": singbox_enabled,
            "fail_open_on_low_alive": self._as_bool(
                vcfg.get("fail_open_on_low_alive"),
                False,
            ),
            "drop_unchecked_after_tls": self._as_bool(
                vcfg.get("drop_unchecked_after_tls"),
                False,
            ),
            "proxy_pool_enabled": self._as_bool(pool_cfg.get("enabled"), False),
            "proxy_pool_required": self._as_bool(pool_cfg.get("required"), False),
            "proxy_pool_validate": self._as_bool(pool_cfg.get("validate"), True),
            "proxy_attempts_per_config": self._as_int(
                vcfg.get("proxy_attempts_per_config"),
                5,
                minimum=0,
            ),
            "tls_proxy_attempts_per_config": self._as_int(
                vcfg.get("tls_proxy_attempts_per_config"),
                self._as_int(vcfg.get("proxy_attempts_per_config"), 5, minimum=0),
                minimum=0,
            ),
            "check_hostnames": self._as_bool(vcfg.get("check_hostnames"), True),
            "resolve_timeout": self._as_float(
                vcfg.get("resolve_timeout"),
                5.0,
                minimum=0.1,
            ),
            "proxy_count": 0,
            "lists": {},
        }
        self._defer_source_health = True
        try:
            if (
                not tcp_enabled
                and not tls_enabled
                and not xray_enabled
                and not singbox_enabled
            ):
                self.context.liveness_stats["status"] = "disabled"
                logger.warning(
                    "Liveness validation fully disabled (tcp/tls/xray all off): "
                    "no config can be verified alive. Marking every config "
                    "not-alive so it is excluded from the subscription."
                )
                for list_configs in configs_by_list.values():
                    for cfg in list_configs:
                        cfg.is_alive = False
                return configs_by_list
            self.context.liveness_stats["status"] = "enabled"
            validated: dict[str, list[Config]] = {}
            for list_type, configs in configs_by_list.items():
                alive = await self.validate_configs(
                    list(configs),
                    label=list_type,
                    tcp_enabled=tcp_enabled,
                    tls_enabled=tls_enabled,
                    xray_enabled=xray_enabled,
                    singbox_enabled=singbox_enabled,
                )
                list_stats = self.context.liveness_stats.get("lists", {}).get(
                    normalize_list_type(list_type), {}
                )
                checked_count = _watchdog_checked_count(
                    list_stats if isinstance(list_stats, dict) else {}, len(configs)
                )
                if alive:
                    validated[list_type] = alive
                    if self._pool_degraded(len(alive), checked_count):
                        await self._call_pool_watchdog(
                            list_type,
                            alive_count=len(alive),
                            checked_count=checked_count,
                        )
                else:
                    await self._call_pool_watchdog(
                        list_type,
                        alive_count=0,
                        checked_count=checked_count,
                    )
            if ru_transfer:
                # Recheck before the writer sees any results. Routing can change
                # during a long run, e.g. on switching networks or starting a VPN.
                await verify_ru_network(vcfg)
                required_attempts = vcfg["xray_min_attempt_successes"]
                if any(
                    not cfg.xray_was_checked
                    or not cfg.is_alive
                    or (cfg.xray_attempt_successes or 0) < required_attempts
                    for group in validated.values()
                    for cfg in group
                ):
                    message = "RU transfer check returned an unverified config"
                    raise RuntimeError(message)
                self.context.liveness_stats["ru_transfer_check"] = {
                    "origin_country": "RU",
                    "bytes_per_download": TRANSFER_BYTES,
                    "reconnect_required": True,
                    "min_attempt_successes": required_attempts,
                    "passed_by_list": {
                        name: len(validated.get(name, [])) for name in configs_by_list
                    },
                }
            return validated
        finally:
            self._flush_source_health()
            self._defer_source_health = False

    async def _call_pool_watchdog(
        self,
        label: str,
        *,
        alive_count: int = 0,
        checked_count: int = 0,
    ) -> None:
        """Invoke the pool watchdog tolerating legacy single-arg overrides.

        Tests monkeypatch ``_pool_died_after_empty_list`` with a one-arg
        fake; passing the new keywords unconditionally broke them with
        TypeError. Try the rich call first, fall back to the legacy shape.
        """
        try:
            await self._pool_died_after_empty_list(
                label,
                alive_count=alive_count,
                checked_count=checked_count,
            )
        except TypeError as exc:
            # Only a legacy one-arg signature is retried; any other TypeError
            # (a bug inside the watchdog) must propagate, not be swallowed
            # into a second, also-failing call.
            msg = str(exc)
            if (
                "unexpected keyword argument" not in msg
                and "positional argument" not in msg
            ):
                raise
            await self._pool_died_after_empty_list(label)

    async def validate_configs(
        self,
        configs: list[Config],
        *,
        label: str,
        tcp_enabled: bool,
        tls_enabled: bool,
        xray_enabled: bool = False,
        singbox_enabled: bool = False,
    ) -> list[Config]:
        """Validate one list and keep the health history in sync.

        ``health.update()`` / ``update_sources()`` / ``is_banned()`` used to be
        called only inside the Xray branch, so with ``xray_enabled: false`` the
        history file was rewritten empty every run and
        ``ban_after_consecutive_failures``, ``ban_cooldown_hours`` and
        ``source_bad_runs_to_ban`` never did anything. Runs without Xray now
        record and enforce the TCP/TLS verdicts here; when Xray is enabled it
        stays the single source of truth, exactly as before.

        Args:
            configs: Configs of one list type.
            label: List label used for logging and per-list statistics.
            tcp_enabled: Run the TCP connect check.
            tls_enabled: Run the TLS handshake check.
            xray_enabled: Run the Xray protocol set.
            singbox_enabled: Run the sing-box protocol set.

        Returns:
            The configs that survived every enabled check.
        """
        await self._load_health_async()
        if not singbox_enabled:
            singbox_enabled = self._as_bool(
                self._section("validator").get("singbox_enabled"),
                False,
            )
        probe_log = _ProbeLog()
        self._pool_probe_health_trusted = True
        stage_started = time.monotonic()
        # Set inside the Xray branch once its health update consumed the
        # configs. That update registers every attempted config in
        # _health_update_seen first, so the _record_probe_health below skips
        # exactly those verdicts instead of recording them twice.
        self._xray_stage_consumed_probe_log = False
        try:
            result = await self._validate_configs(
                configs,
                label=label,
                tcp_enabled=tcp_enabled,
                tls_enabled=tls_enabled,
                xray_enabled=xray_enabled,
                singbox_enabled=singbox_enabled,
                probe_log=probe_log,
            )
        finally:
            # Stage duration lands in run-summary.json (list_stats is the same
            # dict stored in liveness_stats), so runtime trends are visible
            # without scraping logs.
            if probe_log.stats:
                probe_log.stats["duration_s"] = round(
                    time.monotonic() - stage_started,
                    1,
                )
            await self._finalize_pool_probe_health(label, probe_log)
            # Always record the TCP/TLS verdicts here. The old gate ran this
            # only when the Xray branch had not consumed the probe log, but
            # that branch records health for its own attempted subset only:
            # configs killed at the TCP/TLS stage never reached
            # health.update(), their consecutive_failures never grew, bans
            # never fired for them and their sources never accumulated
            # stats. _record_probe_health is idempotent per (run, dedup key)
            # via _health_update_seen, so a verdict the Xray branch already
            # recorded is skipped here, no matter which stages ran.
            self._record_probe_health(probe_log)
            if not self._defer_source_health:
                self._flush_source_health()
        if self._xray_stage_consumed_probe_log:
            # The Xray branch applied the health-ban filter itself; only a
            # run whose verdicts came from TCP/TLS alone drops here.
            return result
        # A config probed alive in this pass carries fresh evidence that
        # outranks stale history — above all a source-level ban from two bad
        # runs (mirrors the post-Xray filter): only configs the probes never
        # judged are still ban-filtered.
        fresh_alive_ids = {id(cfg) for cfg in probe_log.configs if cfg.is_alive}
        # An EMPTY fresh_alive_ids is the no-verdict fail-open: nothing was
        # proved, so there is no fresh evidence to exempt anyone and stale bans
        # must still apply. Returning `result` unfiltered there republished
        # every banned config whenever a fail-open produced no verdicts at all.
        return self._drop_banned(
            result,
            label=label,
            stats=probe_log.stats,
            fresh_alive_ids=fresh_alive_ids,
        )

    def _record_probe_health(self, probe_log: _ProbeLog) -> None:
        """Persist the health of everything the TCP/TLS checks judged.

        Runs for every validation, also when the Xray branch already recorded
        its own attempted subset: the shared ``_health_update_seen`` keys make
        it idempotent per (run, dedup key), so only the verdicts that stage
        never judged are recorded here.

        Same one-verdict-per-config-per-run rule the Xray branch applies
        (``_health_update_seen``): without it a server riding in two lists
        produced two ``recent`` entries per run, halving the streak the
        stability gate counts and halving the failures needed for a ban.

        Args:
            probe_log: Configs carrying a verdict from this validation.
        """
        if not probe_log.configs or not self._pool_probe_health_trusted:
            return
        seen_keys = self._health_update_seen
        unique_configs: list[Config] = []
        for cfg in probe_log.configs:
            # None = no verdict (budget-skip/cancel/infra/DNS-pin): the
            # Xray/sing-box stages reset is_alive to None for unprobed
            # candidates so a shared probe_log reference must not become
            # a false failure (or a false pass) in health history.
            if cfg.is_alive is None:
                continue
            key = HealthHistory.config_key(cfg)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            unique_configs.append(cfg)
        if not unique_configs:
            return
        if self._update_health_callback:
            self._update_health_callback(unique_configs)
        else:
            self.health.update(unique_configs)
        self._queue_source_health(unique_configs, probe_log.stats)

    def _drop_banned(
        self,
        configs: list[Config],
        *,
        label: str,
        stats: dict[str, Any],
        fresh_alive_ids: set[int],
    ) -> list[Config]:
        """Apply health/source bans, mirroring the Xray branch's ban step.

        Args:
            configs: Configs that survived the enabled checks.
            label: List label, for logging.
            stats: Per-list statistics to annotate.
            fresh_alive_ids: Ids of the configs that were probed alive in
                this very pass (the verdict _record_probe_health just
                recorded). A source ban must not erase configs with fresh
                successful probes, so they are exempt exactly like in the
                Xray branch; only configs the probes skipped are still
                ban-filtered.

        Returns:
            The configs that are not currently banned, or all of them when too
            few survived to risk erasing them with stale history.
        """
        health_ban_min_alive = self._as_int(
            self.settings.section("quality").get("health_ban_min_alive"),
            3,
            minimum=0,
        )
        if len(configs) <= health_ban_min_alive:
            logger.info(
                "%s liveness kept %d config(s) (<= %d); skipping health history bans.",
                label,
                len(configs),
                health_ban_min_alive,
            )
            return configs
        kept = [
            cfg
            for cfg in configs
            if id(cfg) in fresh_alive_ids or not self.health.is_banned(cfg)
        ]
        stats["output_after_health"] = len(kept)
        if len(kept) < len(configs):
            logger.info(
                "%s health history bans dropped %d config(s).",
                label,
                len(configs) - len(kept),
            )
        return kept

    async def _validate_configs(
        self,
        configs: list[Config],
        *,
        label: str,
        tcp_enabled: bool,
        tls_enabled: bool,
        xray_enabled: bool = False,
        singbox_enabled: bool = False,
        probe_log: _ProbeLog,
    ) -> list[Config]:
        """Run the enabled probe stages over one list.

        Pure orchestration: shared per-list setup and the TCP -> TLS -> Xray
        sequence, with the stage bodies themselves in
        :class:`LivenessStagesMixin`. A stage's fail-open exit arrives as an
        explicit early result (the original code returned it from the middle
        of ``_validate_configs``); otherwise the working list flows stage to
        stage unchanged.
        """
        if not configs:
            return []

        vcfg = self._section("validator")
        # Per-list pool snapshot: proxy latency baselines are NOT taken here.
        # Each stage snapshots them after its own recheck/refill (see
        # _run_tcp_stage / _run_xray_stage) so a mid-list pool rebuild does
        # not leave stale baselines describing dead proxies.
        proxy_urls = (
            await self._proxy_url_getter()
            if self._proxy_url_getter
            else await self._validator_proxy_urls()
        )
        pool_cfg = self._proxy_pool_config()
        pool_required = self._as_bool(pool_cfg.get("required"), False)
        pool_enabled = self._as_bool(pool_cfg.get("enabled"), False)
        fail_open_on_low_alive = self._as_bool(
            vcfg.get("fail_open_on_low_alive"), False
        )
        drop_unchecked_after_tls = self._as_bool(
            vcfg.get("drop_unchecked_after_tls"),
            False,
        )
        check_hostnames = self._as_bool(vcfg.get("check_hostnames"), True)
        resolve_timeout = self._as_float(vcfg.get("resolve_timeout"), 5.0, minimum=0.1)
        list_key = normalize_list_type(label)
        list_stats = {
            "input": len(configs),
            "proxy_count": len(proxy_urls),
            "checked": False,
            "filtered": False,
            "fail_open": False,
            "reason": "",
        }
        self.context.liveness_stats.setdefault("lists", {})[list_key] = list_stats
        probe_log.stats = list_stats
        if pool_enabled:
            proxy_urls, pool_death_detected = await self._ensure_proxy_pool_available(
                label,
                proxy_urls,
            )
            list_stats["proxy_count"] = len(proxy_urls)
            if pool_death_detected:
                list_stats["proxy_pool_recheck_required"] = True
            if not proxy_urls and pool_death_detected:
                self._invalidate_pool_probe_health(
                    probe_log,
                    "pool_unavailable_before_probe",
                )
                if not pool_required:
                    self._restore_pool_probe_health()
        # A list the operator opted OUT of the pool for is probed directly by
        # design (docs/OPERATIONS.md: "absolute opt-out of the pool for that
        # list"), so an empty pool is not a reason to drop it. This gate runs
        # before the opt-out is read in _run_xray_stage, which made the opt-out
        # ineffective exactly when the pool was down.
        list_opted_out = False
        if pool_enabled:
            by_list = _by_list_setting(vcfg.get("xray_probe_via_proxies_by_list"))
            specific = by_list.get(list_key) if by_list else None
            if specific is not None:
                list_opted_out = not self._as_bool(
                    specific,
                    self._as_bool(vcfg.get("xray_probe_via_proxies"), True),
                )
        if pool_enabled and pool_required and not proxy_urls and not list_opted_out:
            list_stats.update(
                {
                    "reason": "no_proxies",
                    "proxy_pool_empty": True,
                    "checked": False,
                    "filtered": True,
                    "tcp_checked": 0,
                    "tls_checked": 0,
                    "xray_checked": 0,
                    "xray_alive": 0,
                },
            )
            logger.warning(
                "%s liveness validation skipped: proxy_pool.required=true and "
                "no working proxy is available; dropping the list instead of "
                "publishing unvalidated configs, with no direct probe or "
                "health verdict recorded.",
                label,
            )
            return []
        elif not proxy_urls:
            # NOT gated on ``pool_enabled`` on purpose: the check below is
            # about the operator's explicit ``proxy_url``, and it is just as
            # much a leak when the free pool is switched off. With the pool
            # disabled and only that proxy configured, excluding it left an
            # empty list and every probe dialled the candidate straight from
            # this host — the very IP the proxy was configured to hide.
            if pool_enabled:
                list_stats["proxy_pool_empty"] = True
            # ``required: false`` means "validate directly when the free pool is
            # empty", which is the operator's own choice. It is not a licence to
            # probe directly when they DID configure a proxy and only the
            # uncheckable rule removed it: an unparseable ``proxy_url`` used to
            # stay in the pool, every probe then failed inside the SOCKS library
            # before sending a packet, and the list died quietly as "all dead".
            # Now that the entry is excluded, falling through here would dial
            # every candidate from this host — leaking the very IP the proxy was
            # configured to hide. Skip the list and name the fault instead.
            explicit_proxy = self._explicit_proxy_url()
            if explicit_proxy and not proxy_url_is_usable(explicit_proxy):
                list_stats.update(
                    {
                        "reason": "no_proxies",
                        "proxy_url_unusable": True,
                        "checked": False,
                        "filtered": True,
                        "tcp_checked": 0,
                        "tls_checked": 0,
                        "xray_checked": 0,
                        "xray_alive": 0,
                    },
                )
                logger.error(
                    "%s liveness validation skipped: validator.proxy_url is set "
                    "but is not a usable SOCKS5 URL and no free proxy survived; "
                    "dropping the list instead of probing directly from this "
                    "host (a direct probe exposes it to every candidate).",
                    label,
                )
                return []

        if pool_enabled and 0 < len(proxy_urls) < self._pool_below_min_threshold(
            pool_cfg
        ):
            min_proxies = self._pool_below_min_threshold(pool_cfg)
            list_stats["proxy_pool_below_min"] = True
            logger.warning(
                "%s proxy pool has %d/%d proxies (< min_proxies) — degraded; "
                "validation continues with a partial pool.",
                label,
                len(proxy_urls),
                min_proxies,
            )

        current = list(configs)
        # Skip configs with an active health ban BEFORE any network probe: a
        # config-level ban (2 consecutive failures, 12h) means the config just
        # failed everything recently, and re-probing the known-dead tail burned
        # most of the 2026-08-30 run's Xray budget. Skipped configs record no
        # verdict, so their bans simply expire — time-boxed self-heal, not a
        # permanent drop. Source bans are NOT pre-filtered: a passing probe is
        # fresh evidence that outranks the stale source-level ban (mirrors the
        # post-Xray filter below). Small lists are exempt: stale history must
        # not erase the last survivors.
        prefilter_min_alive = self._as_int(
            self.settings.section("quality").get("health_ban_min_alive"),
            3,
            minimum=0,
        )
        if len(current) > prefilter_min_alive and self.health.is_enabled():
            banned_configs = [
                cfg for cfg in current if self.health.is_config_banned(cfg)
            ]
            if banned_configs:
                banned_ids = {id(cfg) for cfg in banned_configs}
                current = [cfg for cfg in current if id(cfg) not in banned_ids]
                list_stats["ban_prefiltered"] = len(banned_configs)
                logger.info(
                    "%s health bans pre-filtered %d config(s) before probing.",
                    label,
                    len(banned_configs),
                )
        # Set when a fail-open kept the unfiltered list: the remaining optional
        # filters are skipped, but mandatory Xray validation still runs.
        fail_open_active = False

        if tcp_enabled:
            current, fail_open_active, fail_open_result = await self._run_tcp_stage(
                current,
                label=label,
                vcfg=vcfg,
                proxy_urls=proxy_urls,
                check_hostnames=check_hostnames,
                resolve_timeout=resolve_timeout,
                xray_enabled=xray_enabled or singbox_enabled,
                fail_open_on_low_alive=fail_open_on_low_alive,
                list_stats=list_stats,
                probe_log=probe_log,
            )
            # Fail-open with no Xray stage left: the pre-filtered working
            # list IS the final result (the fail-open relaxes the alive
            # floor, never the health-ban pre-filter).
            if fail_open_result is not None:
                return fail_open_result

        if tls_enabled:
            current, fail_open_result = await self._run_tls_stage(
                current,
                label=label,
                vcfg=vcfg,
                proxy_urls=proxy_urls,
                check_hostnames=check_hostnames,
                resolve_timeout=resolve_timeout,
                xray_enabled=xray_enabled or singbox_enabled,
                fail_open_on_low_alive=fail_open_on_low_alive,
                drop_unchecked_after_tls=drop_unchecked_after_tls,
                fail_open_active=fail_open_active,
                list_stats=list_stats,
                probe_log=probe_log,
            )
            if fail_open_result is not None:
                return fail_open_result

        if (xray_enabled or singbox_enabled) and current:
            current = await self._run_xray_stage(
                current,
                label=label,
                list_key=list_key,
                vcfg=vcfg,
                proxy_urls=proxy_urls,
                check_hostnames=check_hostnames,
                resolve_timeout=resolve_timeout,
                list_stats=list_stats,
                xray_enabled=xray_enabled,
                singbox_enabled=singbox_enabled,
                probe_log=probe_log,
            )

        return current

    @staticmethod
    def _merge_unsupported(
        before_xray: list[Config],
        alive: list[Config],
        unsupported: list[Config],
    ) -> list[Config]:
        """Add Xray-unsupported configs back to the Xray-alive ones.

        Used when ``xray_drop_unsupported`` is false: protocols Xray cannot
        probe (for example hysteria2) must survive the stage instead of being
        silently dropped together with the configs that failed the probe.

        Args:
            before_xray: Configs as they entered the Xray stage, in order.
            alive: Configs that passed Xray validation.
            unsupported: Configs Xray cannot validate at all.

        Returns:
            Alive plus unsupported configs, in the original input order and
            without duplicates.
        """
        keep = {id(cfg) for cfg in alive} | {id(cfg) for cfg in unsupported}
        merged = [cfg for cfg in before_xray if id(cfg) in keep]
        seen = {id(cfg) for cfg in merged}
        merged.extend(cfg for cfg in alive if id(cfg) not in seen)
        return merged

    def _xray_candidate_preselect(
        self,
        configs: list[Config],
        max_total: int,
        list_type: str,
    ) -> list[Config]:
        from src.scheduler.stages.aggregate import Aggregator

        if normalize_list_type(list_type) == "whitelist":
            # _whitelist_balance honors whitelist_ru_ratio strictly: with
            # ratio=1.0 a shortfall of RU servers stays a shortfall and fewer
            # candidates reach Xray. That is intentional — the operator asked
            # for RU-only; final balancing happens later in Aggregator anyway.
            return Aggregator(self.context)._whitelist_balance(configs, max_total)
        return Aggregator(self.context)._country_balanced_limit(configs, max_total)
