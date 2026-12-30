"""Quality filtering stage: slow config dropping, source/config bans."""

from __future__ import annotations

import logging
from typing import Any

from src.aggregator.merger import _numeric_value, quality_sort_key
from src.parsers.base import Config
from src.scheduler.context import PipelineContext
from src.scheduler.health_history import HealthHistory
from src.scheduler.stages.base import PipelineStage

logger = logging.getLogger(__name__)


class QualityFilter(PipelineStage):
    """Apply quality filters and health/source bans to validated configs."""

    def __init__(
        self,
        context: PipelineContext,
        health: HealthHistory | None = None,
    ) -> None:
        self.context = context
        self.settings = context.settings
        self.health = health or HealthHistory(self.settings)

    def apply(
        self,
        configs_by_list: dict[str, list[Config]],
    ) -> dict[str, list[Config]]:
        qcfg = self.settings.section("quality")
        max_latency = self.settings.as_float(
            qcfg.get("max_latency_ms"),
            10000.0,
            minimum=1.0,
        )
        drop_slow = self.settings.as_bool(qcfg.get("drop_slow_configs"), True)
        min_alive_to_skip_slow_drop = self.settings.as_int(
            qcfg.get("min_alive_to_skip_slow_drop"),
            1,
            minimum=0,
        )
        # A config needs this many consecutive passing runs (this one
        # included) to be published; relaxed when it would drain a list.
        min_consecutive_passes = self.settings.as_int(
            qcfg.get("min_consecutive_passes"),
            1,
            minimum=1,
        )
        stability_min_alive = self.settings.as_int(
            qcfg.get("stability_min_alive"),
            10,
            minimum=0,
        )
        # The absolute ``stability_min_alive`` floor alone mis-scales both
        # ways on large lists: 10 stable configs out of 500 passed the gate
        # and pruned the other 490 down to a stub, while 9 stable kept all
        # 500 untouched.  Enforcement therefore additionally requires the
        # stable core to be this share of the kept list, so the gate prunes
        # only when what remains is still a working subscription.
        stability_enforce_fraction = min(
            1.0,
            max(
                0.0,
                self.settings.as_float(
                    qcfg.get("stability_enforce_fraction"),
                    0.3,
                    minimum=0.0,
                ),
            ),
        )
        # A config on its first-ever pass has no run-to-run history to be
        # "unstable" against: with the gate unqualified it could never enter
        # the subscription until it survived a second full run, which — with
        # the TTL fast-path probing cheaply — starved new candidates. When
        # enabled, only configs WITH history are judged by the streak.
        stability_exempt_first_pass = self.settings.as_bool(
            qcfg.get("stability_exempt_first_pass"),
            True,
        )
        result: dict[str, list[Config]] = {}
        quality_stats: dict[str, Any] = {
            "drop_slow": drop_slow,
            "max_latency_ms": max_latency,
            "min_alive_to_skip_slow_drop": min_alive_to_skip_slow_drop,
            "min_consecutive_passes": min_consecutive_passes,
        }
        for list_type, configs in configs_by_list.items():
            fast: list[Config] = []
            slow: list[Config] = []
            for cfg in configs:
                # ``_numeric_value`` is the same tolerance the sort keys use:
                # a non-numeric latency (a hand-built Config, a corrupted
                # summary) used to raise TypeError out of this comparison and
                # abort the whole quality stage — after every probe had
                # already run. Non-numeric and NaN mean "no usable number",
                # so the config is not classified as slow.
                latency = _numeric_value(cfg.latency_ms)
                if drop_slow and latency is not None and latency > max_latency:
                    slow.append(cfg)
                else:
                    fast.append(cfg)
            kept = fast
            slow_dropped = len(slow)
            if fast and not slow:
                for cfg in fast:
                    cfg.quality_score = self.health.score(cfg)
            elif slow and (
                min_alive_to_skip_slow_drop <= 0
                or len(fast) < min_alive_to_skip_slow_drop
            ):
                # 0 means "never drop slow configs": even a fully-slow list
                # keeps its entries instead of publishing nothing.
                for cfg in fast + slow:
                    cfg.quality_score = self.health.score(cfg)
                kept = fast + slow
                slow_dropped = 0
                quality_stats.setdefault("slow_preserved", {})[list_type] = len(slow)
            else:
                for cfg in fast:
                    cfg.quality_score = self.health.score(cfg)
            kept.sort(key=quality_sort_key)
            stability_dropped = 0
            # The streak lives in the health history; without it (or when
            # the required streak cannot fit the recent-verdict window) the
            # gate would silently drop everything.
            recent_window = self.settings.as_int(
                qcfg.get("health_recent_window"),
                5,
                minimum=1,
            )
            if min_consecutive_passes > recent_window:
                logger.warning(
                    "quality.min_consecutive_passes=%d exceeds "
                    "health_recent_window=%d; using window as the effective "
                    "floor so the stability gate cannot demand an "
                    "unreachable streak.",
                    min_consecutive_passes,
                    recent_window,
                )
            effective_min_passes = min(min_consecutive_passes, recent_window)
            if effective_min_passes > 1 and self.health.is_enabled():
                stable = [
                    cfg
                    for cfg in kept
                    # A skipped candidate (budget/infra/DNS-pin: is_alive is
                    # None) carries no fresh verdict this run — an old streak
                    # must not pass it through the stability gate.
                    if cfg.is_alive is not None
                    and (
                        self.health.consecutive_successes(cfg) >= effective_min_passes
                        or (
                            stability_exempt_first_pass
                            and self.health.is_first_pass(cfg)
                        )
                    )
                ]
                enforce_floor = (
                    max(
                        stability_min_alive,
                        int(len(kept) * stability_enforce_fraction),
                    )
                    if stability_min_alive > 0
                    else 0
                )
                quality_stats.setdefault("stability_enforce_floor", {})[list_type] = (
                    enforce_floor
                )
                if enforce_floor > 0:
                    if len(stable) >= enforce_floor:
                        stable_ids = {id(cfg) for cfg in stable}
                        for cfg in kept:
                            if id(cfg) not in stable_ids:
                                cfg.quality_block_reason = "stability"
                        stability_dropped = len(kept) - len(stable)
                        kept = stable
                    else:
                        # Enforcing the gate would leave the list below the floor:
                        # a smaller-but-stable subscription is not worth an empty
                        # one, so the run keeps every alive config.
                        quality_stats.setdefault("stability_relaxed", {})[list_type] = (
                            len(stable)
                        )
            if kept:
                result[list_type] = kept
            quality_stats[list_type] = {
                "input": len(configs),
                "kept": len(kept),
                "slow_dropped": slow_dropped,
                "stability_dropped": stability_dropped,
                "avg_score": (
                    sum(float(getattr(cfg, "quality_score", 0) or 0) for cfg in kept)
                    / len(kept)
                    if kept
                    else 0
                ),
            }
        self.context.liveness_stats["quality"] = quality_stats
        return result

    def is_banned(self, cfg: Config) -> bool:
        return self.health.is_banned(cfg)
