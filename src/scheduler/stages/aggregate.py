"""Aggregation stage: sorting, country balancing, whitelist mix, and limiting."""

from __future__ import annotations

import logging
import math
from typing import Any

from src.aggregator.merger import quality_sort_key
from src.parsers.base import ALLOW_INSECURE_TLS_SETTING, Config
from src.scheduler.context import PipelineContext
from src.scheduler.stages.base import PipelineStage
from src.scheduler.stages.filter import DedupFilter

logger = logging.getLogger(__name__)

#: Documented fallback for ``aggregator.max_configs_in_output`` (shared with
#: :meth:`src.scheduler.runner.PipelineRunner._max_configs` so the interleave
#: cap and this stage's cap can never disagree again).
DEFAULT_MAX_CONFIGS_IN_OUTPUT = 500


class Aggregator(PipelineStage):
    """Sort, dedup (cross-list), and limit configs into the final combined output.

    The runner calls the explicit methods (``_dedup_only``,
    ``_sort_and_limit``, ``_country_balanced_limit``) directly — the generic
    ``run(state)`` form is not part of this stage's contract.
    """

    def __init__(self, context: PipelineContext) -> None:
        self.context = context
        self.settings = context.settings

    def _allow_insecure_tls(self) -> bool:
        """The operator's insecure-TLS opt-in, read the way the writer reads it.

        The aggregator needs it for the same reason the writer does: it decides
        whether a config is publishable at all, and a quota must not be spent
        on one that never reaches a file.
        """
        return self.settings.as_bool(
            self.settings.section("validator").get(ALLOW_INSECURE_TLS_SETTING),
            False,
        )

    def _publishable_only(self, configs: list[Config]) -> list[Config]:
        """Drop configs the publication gate refuses, BEFORE any quota is applied.

        A quota is a budget for what subscribers receive. Counting configs that
        :func:`~src.parsers.base.publish_gate` rejects anyway (an inexpressible
        transport, a reality config without ``pbk``, an unexpressible TCP header,
        a bypass the operator did not opt into) spent that budget on entries the
        writer then skipped: the file ended up with fewer configs than the cap
        allows — in a bad case none at all — while the cap looked satisfied.
        """
        from src.parsers.base import publish_gate

        allow_insecure = self._allow_insecure_tls()
        return [
            cfg
            for cfg in configs
            if cfg is not None
            and getattr(cfg, "is_alive", None) is not False
            and publish_gate(cfg, allow_insecure_tls=allow_insecure).allowed
        ]

    def _max_configs(self) -> int:
        """Canonical output cap for this stage.

        ``max_configs_in_output: 0`` is the documented "unlimited" spelling
        (:meth:`_country_balanced_limit` treats any ``max_total <= 0`` that way).
        A NEGATIVE value used to arrive here as ``0`` through ``minimum=0`` and
        therefore silently switched the stage to unlimited — the opposite of
        what a typo like ``-1`` means. The strict settings schema now rejects
        negatives outright; this lenient path (tools/tests build ``Settings``
        without the schema) falls back to the documented default instead, which
        is also the fail-closed direction: a cap, not "write everything".
        """
        raw = self.settings.section("aggregator").get("max_configs_in_output")
        value = self.settings.as_int(raw, DEFAULT_MAX_CONFIGS_IN_OUTPUT)
        if value < 0:
            logger.warning(
                "aggregator.max_configs_in_output=%r is negative; using the "
                "default %d (0 is the only 'unlimited' spelling).",
                raw,
                DEFAULT_MAX_CONFIGS_IN_OUTPUT,
            )
            return DEFAULT_MAX_CONFIGS_IN_OUTPUT
        return value

    @staticmethod
    def _dedup_only(configs: list[Config]) -> list[Config]:
        return DedupFilter.dedup_only(configs)

    def _sort_and_limit(self, configs: list[Config]) -> list[Config]:
        """Sort and limit configs (dedup already done).

        Fails CLOSED. The previous fallback (``configs[:max_configs]``, or the
        whole list when the cap is "unlimited") kept the total cap but dropped
        the country balance, the per-country quota and the sort order, so a
        crash inside the balancer published a plausible-looking file that no
        longer held the reviewed set. Returning nothing is the policy every
        other stage uses for an internal failure: the caller writes an empty
        placeholder, the runner registers it as empty and the per-file publish
        floor keeps the last working published file in place.
        """
        try:
            return self._country_balanced_limit(
                self._publishable_only(configs),
                self._max_configs(),
            )
        except Exception:
            logger.exception(
                "Sort/limit failed — publishing no configs for this output "
                "instead of an unfiltered list."
            )
            return []

    def _country_balanced_limit(
        self,
        configs: list[Config],
        max_total: int,
        *,
        apply_per_country_cap: bool = True,
    ) -> list[Config]:
        """Limit configs by taking one server per country in repeated rounds.

        ``apply_per_country_cap=False`` skips the ``max_per_country`` quota.
        The whitelist balance needs that: its ru_ratio *is* the per-country
        intent for that output, and letting the combined-output quota cap the
        RU bucket silently shrank the share to ~67/33 instead of the
        configured 80/20.

        ``max_total == 0`` means unlimited (one semantic across the codebase:
        ``max_configs_to_validate: 0`` and ``merge_and_filter(max_total=0)``
        behave the same way) — previously the stage returned ``[]`` here while
        the merger treated 0 as "no limit", so an operator expecting the
        documented "0 = unlimited" emptied every output file.

        A NEGATIVE ``max_total`` is a configuration mistake and fails closed:
        it used to share the unlimited branch above, so a typo shipped the
        whole candidate set instead of the reviewed, capped set.
        """
        if not configs:
            return []
        if max_total < 0:
            logger.warning(
                "max_total=%d is negative; publishing no configs (0 is the "
                "only 'unlimited' spelling).",
                max_total,
            )
            return []
        if max_total == 0:
            # Unlimited: still sort and apply max_per_country so the output
            # is deterministic and the quota holds; the round-robin then
            # exhausts every group. Returning the input unsorted skipped both.
            acfg_unlimited = self.settings.section("aggregator")
            try:
                mpc_unlimited = int(acfg_unlimited.get("max_per_country", 0))
            except (TypeError, ValueError, OverflowError):
                mpc_unlimited = 0
            if not apply_per_country_cap:
                mpc_unlimited = 0
            try:
                from src.aggregator.merger import sort_configs
            except (ImportError, AttributeError):
                logger.exception("Cannot import sort_configs — skipping sort.")
                sorted_unlimited = list(configs)
            else:
                sorted_unlimited = sort_configs(
                    configs,
                    sort_by=str(acfg_unlimited.get("sort_by", "country")),
                )
            if mpc_unlimited > 0:
                seen_per_country: dict[str, int] = {}
                capped_unlimited: list[Config] = []
                for cfg in sorted_unlimited:
                    if cfg.country is None:
                        if seen_per_country.get("__UNKNOWN__", 0) < mpc_unlimited:
                            capped_unlimited.append(cfg)
                            seen_per_country["__UNKNOWN__"] = (
                                seen_per_country.get("__UNKNOWN__", 0) + 1
                            )
                        continue
                    code = str(cfg.country).upper()
                    if seen_per_country.get(code, 0) < mpc_unlimited:
                        capped_unlimited.append(cfg)
                        seen_per_country[code] = seen_per_country.get(code, 0) + 1
                sorted_unlimited = capped_unlimited
            return sorted_unlimited

        acfg = self.settings.section("aggregator")
        sort_by = str(acfg.get("sort_by", "country"))
        try:
            max_per_country = int(acfg.get("max_per_country", 0))
        except (TypeError, ValueError, OverflowError):
            max_per_country = 0
        if not apply_per_country_cap:
            max_per_country = 0

        try:
            from src.aggregator.merger import sort_configs
        except (ImportError, AttributeError):
            logger.exception("Cannot import sort_configs — skipping sort.")
            sorted_configs = list(configs)
        else:
            sorted_configs = sort_configs(
                configs,
                sort_by=sort_by,
            )

        groups: dict[str, list[Config]] = {}
        unknown_bucket: list[Config] = []
        for cfg in sorted_configs:
            if cfg.country is None:
                # Preserve configs with an unknown country in a fallback bucket
                # instead of silently dropping them. The bucket then joins the
                # round-robin as one more "country" (last, because "__UNKNOWN__"
                # sorts after any code), so max_per_country must apply to it too
                # — mixed-list sources have no country and would otherwise
                # ignore the quota entirely.
                if max_per_country <= 0 or len(unknown_bucket) < max_per_country:
                    unknown_bucket.append(cfg)
                continue
            country = str(cfg.country).upper()
            bucket = groups.setdefault(country, [])
            if max_per_country > 0 and len(bucket) >= max_per_country:
                continue
            bucket.append(cfg)
        if unknown_bucket:
            logger.info(
                "country-balanced limit: %d config(s) have no detected country; "
                "kept in fallback bucket.",
                len(unknown_bucket),
            )
            unknown_bucket.sort(key=quality_sort_key)
            groups["__UNKNOWN__"] = unknown_bucket

        for bucket in groups.values():
            bucket.sort(key=quality_sort_key)

        countries = sorted(groups)
        result: list[Config] = []
        indexes = dict.fromkeys(countries, 0)
        while len(result) < max_total:
            progressed = False
            for country in countries:
                index = indexes[country]
                bucket = groups[country]
                if index >= len(bucket):
                    continue
                result.append(bucket[index])
                indexes[country] = index + 1
                progressed = True
                if len(result) >= max_total:
                    break
            if not progressed:
                break

        return result

    def _whitelist_balance(self, configs: list[Config], max_total: int) -> list[Config]:
        """Build whitelist output: mostly RU servers plus EU fallback servers."""
        # The ru_ratio is a budget over what subscribers receive; a config the
        # publication gate refuses must not consume a slot of it.
        configs = self._publishable_only(configs)
        vcfg = self.settings.section("validator")
        try:
            ru_ratio = float(vcfg.get("whitelist_ru_ratio", 0.8))
        except (TypeError, ValueError, OverflowError):
            ru_ratio = 0.8
        # float(10**400) raises above, but float("inf")/nan slips through:
        # inf would clamp to 1.0 and nan would poison the quota arithmetic
        # below, so both fall back to the documented default (fail-closed to
        # a cap, never to an unbounded or empty output).
        if not math.isfinite(ru_ratio):
            logger.warning(
                "validator.whitelist_ru_ratio=%r is not finite; using 0.8.",
                vcfg.get("whitelist_ru_ratio"),
            )
            ru_ratio = 0.8
        ru_ratio = min(1.0, max(0.0, ru_ratio))
        eu_raw = vcfg.get("whitelist_eu_countries", ["DE", "FI", "NL", "FR"])
        if isinstance(eu_raw, str):
            eu_raw = [eu_raw]
        if not isinstance(eu_raw, (list, tuple, set, frozenset)):
            # An explicit null/int in settings used to crash the whole run
            # with TypeError here (the strict schema rejects it, but lenient
            # Settings built by tools/tests do not). Fail closed to the
            # documented default instead of aborting the pipeline.
            logger.warning(
                "validator.whitelist_eu_countries=%r is not a list; using the "
                "default [DE, FI, NL, FR].",
                eu_raw,
            )
            eu_raw = ["DE", "FI", "NL", "FR"]
        eu_countries = {str(code).upper() for code in eu_raw if str(code).strip()}

        # Uppercase BOTH sides. The pipeline normalizes countries upstream in
        # most paths (limit_per_country, _country_balanced_limit), but a config
        # carrying "ru"/"Ru" -- a library caller, a hand-built Config, a source
        # hint that skipped normalisation -- matched neither bucket, so the
        # whitelist output came back EMPTY and the run published nothing. The
        # eu_countries set above is already uppercased, so only the config side
        # needed fixing.
        ru = [c for c in configs if str(c.country or "").upper() == "RU"]
        eu = [c for c in configs if str(c.country or "").upper() in eu_countries]

        if max_total <= 0:
            # Unlimited: keep both buckets intact instead of truncating to 0.
            return self._country_balanced_limit(
                ru, max_total, apply_per_country_cap=False
            ) + self._country_balanced_limit(eu, max_total, apply_per_country_cap=False)

        # Round the RU (minority) share instead of truncating it: with a cap of
        # 7 and the default 0.8 ratio, ``int(5.6)`` asked for 5 RU / 2 EU where
        # the configured share is 5.6/1.4. The EU side is the exact remainder
        # (``max_total - ru_target``), so the two quotas always add up to
        # ``max_total`` and the shortfall logic below still sees a real budget.
        ru_target = int(max_total * ru_ratio + 0.5)
        eu_target = max_total - ru_target

        ru_sorted = self._country_balanced_limit(
            ru,
            max_total,
            apply_per_country_cap=False,
        )
        eu_sorted = self._country_balanced_limit(
            eu,
            max_total,
            apply_per_country_cap=False,
        )

        ru_result = ru_sorted[:ru_target]
        eu_result = eu_sorted[:eu_target]

        shortfall = max_total - len(ru_result) - len(eu_result)
        if shortfall > 0:
            # The fillers must respect the ratio's bounds: with
            # whitelist_ru_ratio=1.0 the EU quota is zero and a shortfall of RU
            # servers must stay a shortfall, not be silently padded with EU
            # configs the operator asked to exclude.
            if (
                eu_target > 0
                and len(ru_result) < ru_target
                and len(eu_sorted) > len(eu_result)
            ):
                extra = eu_sorted[len(eu_result) : len(eu_result) + shortfall]
                eu_result.extend(extra)
            elif (
                ru_target > 0
                and len(eu_result) < eu_target
                and len(ru_sorted) > len(ru_result)
            ):
                extra = ru_sorted[len(ru_result) : len(ru_result) + shortfall]
                ru_result.extend(extra)
            else:
                logger.warning(
                    "Whitelist balance: %d config(s) of shortfall unfilled — "
                    "the ru_ratio=%.2f quota leaves no configs to borrow.",
                    shortfall,
                    ru_ratio,
                )

        result = ru_result + eu_result
        logger.info(
            "Whitelist balance: %d RU + %d EU = %d total.",
            len(ru_result),
            len(eu_result),
            len(result),
        )
        return result

    def _build_mixed_output(
        self,
        preprocessed_by_list: dict[str, list[Config]],
        max_total: int,
    ) -> list[Config]:
        """Build the blacklist + whitelist mix output from live configs.

        The split defaults to 50/50 of ``max_total`` and is overridden by
        ``publisher.mix_blacklist_count`` / ``publisher.mix_whitelist_count``.
        This is the only reader of those keys, so honouring them here is what
        makes the documented "100 + 100" mix reachable at all - previously the
        mix was always ``max_configs_in_output`` halved, no matter what was
        configured.

        Candidates come from the same sorted, limited list the split output
        uses, so a target above ``aggregator.max_configs_in_output`` can only
        be filled by raising that key too — the shortfall is logged.

        ``publisher.mix_blacklist_count`` / ``mix_whitelist_count`` are honoured
        symmetrically in both budget modes. In unlimited mode the whitelist cap
        used to be discarded and recomputed from the candidate list, so the key
        silently did nothing there; and an unconfigured side now takes exactly
        the candidates it holds, so the "short on ..." warnings mean a real
        shortfall and not a per-country quota applied upstream.

        Args:
            preprocessed_by_list: Live configs grouped by normalized list type.
            max_total: Default size of the mix output.

        Returns:
            The blacklist part followed by the whitelist part, without repeats.
        """
        unlimited = max_total <= 0

        pcfg = self.settings.section("publisher")
        configured_bl = self.settings.as_int(
            pcfg.get("mix_blacklist_count"),
            0,
            minimum=0,
        )
        configured_wl = self.settings.as_int(
            pcfg.get("mix_whitelist_count"),
            0,
            minimum=0,
        )
        if unlimited:
            # A configured cap is the target verbatim; without one the target is
            # "everything the candidate list actually holds" (see below), which
            # is what the 0-means-unlimited mix has always meant.
            blacklist_target = configured_bl
            whitelist_target = configured_wl
        else:
            blacklist_target = configured_bl if configured_bl > 0 else max_total // 2
            whitelist_target = (
                configured_wl if configured_wl > 0 else max_total - max_total // 2
            )
        used_keys: set[Any] = set()

        blacklist_candidates = self._sort_and_limit(
            preprocessed_by_list.get("blacklist", []),
        )
        if unlimited:
            # _sort_and_limit applies max_configs_in_output; an unlimited mix
            # must honour that same unlimited budget, not the aggregator cap.
            # This path skips _sort_and_limit, so the publication filter has
            # to be applied here as well — otherwise a mix counted configs the
            # writer would refuse.
            blacklist_candidates = self._country_balanced_limit(
                self._publishable_only(preprocessed_by_list.get("blacklist", [])),
                0,
            )
        if unlimited and blacklist_target <= 0:
            blacklist_target = len(blacklist_candidates)
        blacklist_part = self._take_unique_configs(
            blacklist_candidates,
            blacklist_target,
            used_keys,
        )

        whitelist_source = [
            cfg
            for cfg in preprocessed_by_list.get("whitelist", [])
            if cfg.dedup_key not in used_keys
        ]
        whitelist_candidates = self._whitelist_balance(
            whitelist_source,
            whitelist_target if not unlimited else 0,
        )
        if unlimited and whitelist_target <= 0:
            # No configured cap: take everything the balance produced, so the
            # "short on whitelist" warning below stays reserved for a real
            # shortfall instead of firing on a full mix.
            whitelist_target = len(whitelist_candidates)
        whitelist_part = self._take_unique_configs(
            whitelist_candidates,
            whitelist_target,
            used_keys,
        )

        if len(blacklist_part) < blacklist_target:
            logger.warning(
                "Mix output short on blacklist configs: %d/%d.",
                len(blacklist_part),
                blacklist_target,
            )
        if len(whitelist_part) < whitelist_target:
            logger.warning(
                "Mix output short on whitelist configs: %d/%d.",
                len(whitelist_part),
                whitelist_target,
            )

        result = blacklist_part + whitelist_part
        logger.info(
            "Mix output: %d blacklist + %d whitelist = %d total.",
            len(blacklist_part),
            len(whitelist_part),
            len(result),
        )
        return result

    @staticmethod
    def _take_unique_configs(
        configs: list[Config],
        target: int,
        used_keys: set[Any],
    ) -> list[Config]:
        """Take up to target configs, skipping keys already used by another list."""
        if target <= 0:
            return []

        selected: list[Config] = []
        for cfg in configs:
            key = cfg.dedup_key
            if key in used_keys:
                continue
            selected.append(cfg)
            used_keys.add(key)
            if len(selected) >= target:
                break
        return selected

    def process_configs(
        self,
        configs: list[Config],
        *,
        label: str,
        preprocessor: Any,
    ) -> list[Config]:
        """Run configs through preprocess -> sort -> limit."""
        configs = preprocessor.preprocess(configs, label=label)
        if not configs:
            return []
        configs = self._sort_and_limit(configs)
        logger.info("%s after aggregation: %d configs.", label, len(configs))
        return configs
