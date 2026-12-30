"""Deduplication and sorting for aggregated VPN configs.

Pipeline: dedup → sort → limit per country → limit total.
Used by the aggregator to produce a clean, prioritized config list for output.
"""

from __future__ import annotations

import math
from collections import defaultdict

from src.parsers.base import Config


def _numeric_value(value: object) -> float | None:
    """Return a sortable float for *value*, or ``None`` when it is not one.

    ``None`` means "no usable number": non-numeric junk (a stray ``str`` from a
    hand-built config) and NaN, which must sort last because ``nan < nan`` is
    False and would make the ordering undefined.

    A giant int is finite but has NO float form — ``float(10 ** 400)`` and
    ``math.isnan(10 ** 400)`` both raise ``OverflowError``, which used to
    escape ``_latency_sort_key`` and abort the whole sorted() call with no
    verdict for the entire batch. Such a value saturates to a signed infinity
    instead: it keeps its place by magnitude (nothing measurable is larger) and
    the ``is_none`` flag still separates it from a real measurement.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (OverflowError, TypeError, ValueError):
        # Only reachable for ints too large to convert (see docstring).
        return math.inf if value > 0 else -math.inf
    return None if math.isnan(number) else number


def _latency_sort_key(config: Config) -> tuple[int, float]:
    """Sort key for latency: (is_none_flag, latency_value).

    None latency sorts last (is_none=1); real latency sorts first (is_none=0)
    in ascending order. math.inf guarantees None stays last even when all
    real latencies are large. NaN is treated like None: ``nan < nan`` is
    False, so a NaN latency would otherwise make dedup comparisons and
    sorted() order undefined.
    """
    latency = _numeric_value(config.latency_ms)
    if latency is None:
        return (1, math.inf)
    return (0, latency)


def quality_sort_key(config: Config) -> tuple[float, int, float]:
    """Ordering key: best quality first, then lowest latency, junk last.

    Shares :func:`_latency_sort_key`'s tolerance for non-numeric values. The
    call sites used to inline ``float(cfg.latency_ms)`` unguarded, so a
    non-numeric latency raised TypeError inside ``sorted()`` — with no
    per-stage exception boundary that aborted a run that had already spent
    hours probing. deduplicate() has always been tolerant here; sorting now is
    too.
    """
    score = _numeric_value(getattr(config, "quality_score", 0))
    return (-(score if score is not None else 0.0), *_latency_sort_key(config))


def _dedup_rank(config: Config) -> tuple[int, int, float]:
    """Preference key among duplicates: prefer a live config, then low latency.

    ``is_alive is False`` sorts last regardless of latency. A config that
    passed TCP and then failed TLS/Xray keeps the latency the TCP probe
    measured, so ranking on latency alone let a *dead* duplicate evict its
    live twin — and the writers skip dead configs, so the server then
    disappeared from every output. ``None`` (never checked) ranks with the
    live ones, matching ``write_subscription``, which only drops explicit
    ``False``.
    """
    is_dead = 1 if config.is_alive is False else 0
    none_flag, latency = _latency_sort_key(config)
    return (is_dead, none_flag, latency)


def deduplicate(configs: list[Config]) -> list[Config]:
    """Remove duplicate configs by dedup_key.

    dedup_key is (protocol, address, port, cred_hash); the credential hash
    covers the user credential, REALITY public key, shadowsocks method and
    security scheme, so two configs sharing protocol/address/port but carrying
    different credentials survive as distinct configs (collapsing them would
    silently drop working accounts on the same node).

    When duplicates are found, keep the best one by :func:`_dedup_rank`: a
    config not marked dead always beats one that is, and among equals the
    lowest latency_ms wins (``None``/NaN counts as infinity, i.e. worst).

    Preserves first-seen insertion order for the surviving config of each key.
    Returns an empty list for empty input.
    """
    if not configs:
        return []

    seen: dict[tuple[str, str, int, str], Config] = {}
    order: list[tuple[str, str, int, str]] = []

    for config in configs:
        if config is None:
            continue
        try:
            key = config.dedup_key
        except Exception:
            key = (
                str(getattr(config, "protocol", "") or "").lower(),
                str(getattr(config, "address", "") or "").strip().lower(),
                0,
                repr(config),
            )
        if key not in seen:
            seen[key] = config
            order.append(key)
        elif _dedup_rank(config) < _dedup_rank(seen[key]):
            seen[key] = config

    return [seen[key] for key in order]


def sort_configs(configs: list[Config], sort_by: str = "latency") -> list[Config]:
    """Sort configs by latency (ascending) or by country then latency.

    sort_by="latency": sort by latency_ms ascending; None latency goes last.
    sort_by="country": sort by country alphabetically (None/unknown last),
        then by latency within each country.

    Dead configs sort behind live ones in BOTH orders. ``deduplicate`` already
    prefers a live twin, but the sort that feeds the per-country and total
    quotas did not look at ``is_alive`` at all — so a dead config with a low
    measured latency took a slot, and the writers (which skip ``is_alive is
    False``) then dropped it, publishing fewer configs than the cap allows.
    ``None`` ("never checked") still ranks with the live ones, matching
    ``_dedup_rank`` and ``write_subscription``.

    Unknown sort_by values return a shallow copy of the input unchanged.
    Returns an empty list for empty input.
    """
    if not configs:
        return []
    # Like deduplicate: stray None entries never crash the sort.
    configs = [c for c in configs if c is not None]
    if not configs:
        return []

    if sort_by == "latency":

        def latency_key(config: Config) -> tuple[int, int, float]:
            is_dead = 1 if getattr(config, "is_alive", None) is False else 0
            none_flag, latency = _latency_sort_key(config)
            return (is_dead, none_flag, latency)

        return sorted(configs, key=latency_key)

    if sort_by == "country":

        def country_key(config: Config) -> tuple[int, int, str, int, float]:
            # Empty/unknown countries sort last (is_none=1); named first.
            # ``is None`` alone left "" (and whitespace) sorting FIRST,
            # ahead of every real country.
            is_none = 1 if not config.country else 0
            # Upper-cased so one country is one block: "DE" and "de" sorted
            # into two separate runs, which split a country's configs apart
            # in the output and made the round-robin in
            # _country_balanced_limit see two buckets. Every other consumer
            # here (limit_per_country, the balanced limiter) already folds
            # case, so this is the odd one out.
            # Non-str junk would poison sorted() with mixed-type comparison.
            country_name = str(config.country or "").upper()
            is_dead = 1 if getattr(config, "is_alive", None) is False else 0
            lat_key = _latency_sort_key(config)
            return (is_dead, is_none, country_name, lat_key[0], lat_key[1])

        return sorted(configs, key=country_key)

    return list(configs)


def _coerce_quota(value: object) -> int | None:
    """Coerce an aggregation quota to ``int``; ``None`` means invalid.

    A quota arrives from operator configuration, so a non-integer (a string,
    ``None``, a bool, a non-integral float) is a configuration mistake, not
    a value to guess at. ``None`` fails closed downstream (empty output)
    rather than raising ``TypeError`` inside the sort/limit/slice calls —
    one bad setting must empty the batch, never abort the run.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def limit_per_country(configs: list[Config], max_per_country: int = 0) -> list[Config]:
    """Limit configs per country. 0 = unlimited; a negative cap fails closed.

    Counts configs per country and keeps only the first max_per_country
    from each country, preserving the existing sort order within each
    country. Configs with country=None are counted under the None bucket.

    The bucket key is case-insensitive (uppercased): the pipeline normalises
    countries upstream, but library callers can pass raw ``"de"``/``"DE"``,
    and treating those as two buckets gave each a full quota.

    ``0`` is the documented "unlimited" spelling. A NEGATIVE value is a
    configuration mistake, not a request for "more": it used to fall into the
    same branch as 0 and silently disabled the quota, so a typo shipped the
    whole candidate set to every subscriber. It now returns nothing, which is
    the direction a bad cap must fail in.

    Returns a shallow copy of the input when max_per_country == 0 or input
    is empty.
    """
    if not configs:
        return []
    # Like deduplicate/sort: stray None entries are skipped, not counted.
    clean = [c for c in configs if c is not None]
    cap = _coerce_quota(max_per_country)
    if cap is None or cap < 0:
        return []
    if cap == 0:
        return list(clean)
    if not clean:
        return []

    counts: dict[str | None, int] = defaultdict(int)
    result: list[Config] = []

    for config in clean:
        bucket = str(config.country or "").upper() or None
        if counts[bucket] < cap:
            result.append(config)
            counts[bucket] += 1

    return result


def merge_and_filter(
    configs: list[Config],
    max_total: int = 500,
    sort_by: str = "latency",
    max_per_country: int = 50,
) -> list[Config]:
    """Full pipeline: dedup → sort → limit per country → limit total.

    1. deduplicate by dedup_key (prefer live over dead, then lowest latency)
    2. sort by sort_by ("latency" or "country")
    3. limit per country (only if max_per_country > 0)
    4. limit total to max_total (only if max_total > 0, take first N)

    ``0`` is the documented "unlimited" spelling for both caps. A negative cap
    is a configuration mistake and fails closed (empty output) rather than
    behaving like a larger-than-everything limit.

    The defaults below are generic library defaults, NOT the deployed
    values. The pipeline runner reads ``config/settings.yaml`` and passes
    the real values explicitly (``max_configs_in_output``, ``sort_by``,
    ``max_per_country``).
    Returns an empty list for empty input.
    """
    total_cap = _coerce_quota(max_total)
    country_cap = _coerce_quota(max_per_country)
    if total_cap is None or country_cap is None:
        return []
    if total_cap < 0 or country_cap < 0:
        return []
    deduped = deduplicate(configs)
    sorted_configs = sort_configs(deduped, sort_by=sort_by)
    limited = limit_per_country(sorted_configs, max_per_country=country_cap)

    if total_cap > 0 and len(limited) > total_cap:
        limited = limited[:total_cap]

    return limited
