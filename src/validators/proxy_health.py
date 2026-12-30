"""Proxy health tracking for the SOCKS5 proxy pool.

Keeps a lightweight history of which proxies succeeded/failed and how fast
they were, so the pipeline can prefer recently-working proxies and ban
consistently dead ones across runs.
"""

from __future__ import annotations

import json
import logging
import math
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from src.utils.net import redact_proxy_url

logger = logging.getLogger(__name__)

_COUNTER_FIELDS = ("attempts", "successes", "consecutive_failures")

#: How long a proxy nobody probed successfully or unsuccessfully is remembered.
#: The file is rewritten on every run and handed to the next one through the
#: Actions cache, so without an upper bound it keeps every proxy the upstream
#: lists ever rotated through.
_DEFAULT_RETENTION_SECONDS = 86400.0

#: Default latency/recent-results window, mirrored by _sanitize_records for
#: legacy-key migration merges (the instance window is not known there).
_DEFAULT_WINDOW = 5

#: How many of a record's most recent counter increments stay individually
#: identifiable in the persisted ledger (``counted_ids``). It exists to bound
#: the file: the ledger is never shortened from the front by age, only by this
#: cap, and a run probes one proxy a handful of times at most, so the window is
#: generous. Because the ledger is a sliding suffix, an increment that has rolled
#: out of it can no longer be *proven* counted, which is what
#: :func:`_ledger_reach` exists to keep the merge honest about — see there for
#: the one residual bound.
_LEDGER_CAP = 32

#: Evidence ids of window values that came from a file written before ids
#: existed. They sort before every real id (whose first field is a nonzero
#: nanosecond timestamp) and are generated from the record's own window
#: position, so two writers that upgrade the same legacy record independently
#: mint the SAME ids and their union deduplicates instead of double-counting.
_LEGACY_SAMPLE_ID = "00000000000000000000-legacy-latency-{index:04d}"
_LEGACY_VERDICT_ID = "00000000000000000000-legacy-verdict-{index:04d}"


def _as_count(value: Any) -> int | None:
    """Return *value* as a non-negative int, or None when it is not one."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    # int(float("inf")) raises OverflowError, and json decodes the literal
    # Infinity/NaN into exactly that: one such value in the cache file used to
    # escape _sanitize_entry and abort LivenessValidator initialization, so
    # every later run failed until the file was removed by hand.
    if isinstance(value, float) and not math.isfinite(value):
        return None
    count = int(value)
    return count if count >= 0 else None


def _as_optional_float(value: Any, default: float = 0.0) -> float:
    """Return *value* as a finite float, or *default* when it is not one.

    An ``int`` too large to convert (``float(10 ** 400)``) raises
    ``OverflowError`` from ``float()`` itself — the same escape hatch
    :func:`_as_count` guards for ``inf``/``nan``, but on the conversion call
    rather than on ``math.isfinite``. A hand-edited ``updated_at`` carrying
    such a literal aborted ``LivenessValidator`` initialization for every
    later run, so it degrades to the default here instead.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        return default
    try:
        number = float(value)
    except (OverflowError, ValueError, TypeError):
        return default
    return number if math.isfinite(number) else default


def _finite_timestamp(value: Any) -> float | None:
    """Return *value* as a finite float timestamp, or ``None`` when it is not one.

    Timestamps are read straight out of the cache file, so the conversion has to
    be defensive in both directions: a non-number (or a bool) is junk, and an
    ``int`` too large for a float makes ``float()`` raise ``OverflowError``
    while ``math.isfinite`` raises the SAME error on the raw int. The old
    inline ``if not math.isfinite(last_seen): return None`` guard therefore
    crashed on exactly the value it was written to reject.
    """
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError, TypeError):
        return None
    return number if math.isfinite(number) else None


def _as_id_list(value: Any) -> list[str] | None:
    """Return *value* as a list of non-empty ids, or ``None`` when it is not one.

    A partially usable id list is not a shorter one: an id that does not line up
    with the window it annotates would silently attribute a sample to the wrong
    measurement, so anything malformed is refused as a whole.
    """
    if not isinstance(value, list):
        return None
    ids: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            return None
        ids.append(item)
    return ids


def _sanitize_entry(raw: Any) -> dict[str, Any] | None:
    """Return a well-typed history entry, or None when *raw* is unusable.

    The history file is rewritten on every run and read back on the next one,
    so a truncated or hand-edited file must not reach :meth:`record` or
    :meth:`rank` — an ``int`` where a dict is expected used to raise deep inside
    the proxy pool, where the error is swallowed and the pool silently empties.
    """
    if not isinstance(raw, dict):
        return None

    entry: dict[str, Any] = {}
    for field in _COUNTER_FIELDS:
        count = _as_count(raw.get(field, 0))
        if count is None:
            return None
        entry[field] = count

    latencies = raw.get("latency_ms", [])
    if not isinstance(latencies, list):
        return None
    # ``math.isfinite`` itself raises OverflowError for an int too large to
    # convert to float (a JSON "1e999"-style literal or a hand-edited value),
    # so the guard below used to BE the crash it exists to prevent: one such
    # number aborted LivenessValidator initialization and every later run
    # failed until the cache file was deleted by hand. The conversion is done
    # inside a try/except instead of being filtered by a predicate.
    clean_latencies: list[float] = []
    for value in latencies:
        if isinstance(value, bool) or not isinstance(value, int | float):
            continue
        if value <= 0:
            continue
        try:
            number = float(value)
        except (OverflowError, ValueError):
            continue
        if math.isfinite(number):
            clean_latencies.append(number)
    entry["latency_ms"] = clean_latencies

    recent_results = raw.get("recent_results", [])
    if not isinstance(recent_results, list):
        return None
    entry["recent_results"] = [
        bool(value) for value in recent_results if isinstance(value, bool)
    ]

    raw_last_seen = raw.get("last_seen")
    if raw_last_seen is None:
        # Legacy records predate the last_seen field. Substituting 0.0 made
        # prune() — which save() always runs — drop them on the very next
        # write, silently destroying the accumulated ban/latency stats.
        # "Seen just now" buys the record one retention window to earn a
        # fresher last_seen from a real probe.
        last_seen_seconds = time.time()
    else:
        resolved_last_seen = _finite_timestamp(raw_last_seen)
        if resolved_last_seen is None:
            return None
        last_seen_seconds = resolved_last_seen
    entry["last_seen"] = last_seen_seconds

    banned_until_seconds = _finite_timestamp(raw.get("banned_until", 0.0))
    if banned_until_seconds is None:
        return None
    entry["banned_until"] = banned_until_seconds

    # Per-record revision / updated marker. They default to 0 rather than being
    # required: a file written before they existed must still load, and the
    # merge falls back to its documented tie-break for such a record.
    entry["revision"] = _as_count(raw.get("revision", 0)) or 0
    entry["updated_at"] = _as_optional_float(raw.get("updated_at", 0.0))
    _attach_evidence_ids(entry, raw)
    return entry


def _is_id_aware(entry: dict[str, Any]) -> bool:
    """Whether *entry* carries per-sample evidence ids for all of its evidence.

    The merge between two records of the same key can only deduplicate the
    windows and the counters when both sides know which sample is which; a
    record without ids (a file from before the ids existed) is merged by the
    documented recency tie-break instead of by union.
    """
    if not all(
        isinstance(entry.get(field), list)
        for field in ("sample_ids", "verdict_ids", "counted_ids", "counted_alive")
    ):
        return False
    return (
        len(entry["sample_ids"]) == len(entry.get("latency_ms") or [])
        and len(entry["verdict_ids"]) == len(entry.get("recent_results") or [])
        and len(entry["counted_ids"]) == len(entry["counted_alive"]) <= _LEDGER_CAP
        # The ledger is a suffix of the record's own attempt history, so it can
        # never name more increments than the record has. A file that claims
        # otherwise is hand-edited: its ids cannot be read as positions, and
        # refusing it whole keeps :func:`_ledger_reach` from claiming coverage
        # the record does not have.
        and len(entry["counted_ids"]) <= (_as_count(entry.get("attempts") or 0) or 0)
    )


def _attach_evidence_ids(entry: dict[str, Any], raw: dict[str, Any]) -> None:
    """Copy the per-sample evidence ids of *raw* onto *entry*, when usable.

    The ids are kept only when each list lines up with the evidence it
    annotates (``sample_ids`` with ``latency_ms``, ``verdict_ids`` with
    ``recent_results``, ``counted_ids`` with ``counted_alive``). A record
    written by an older version, hand-trimmed, or damaged therefore stays
    id-less instead of being read as evidence it cannot prove, and the merge
    treats it as such.
    """
    sample_ids = _as_id_list(raw.get("sample_ids"))
    verdict_ids = _as_id_list(raw.get("verdict_ids"))
    counted_ids = _as_id_list(raw.get("counted_ids"))
    counted_alive = raw.get("counted_alive")
    if (
        sample_ids is None
        or len(sample_ids) != len(entry["latency_ms"])
        or verdict_ids is None
        or len(verdict_ids) != len(entry["recent_results"])
        or counted_ids is None
        or not isinstance(counted_alive, list)
        or len(counted_ids) != len(counted_alive)
        or any(not isinstance(item, bool) for item in counted_alive)
    ):
        return
    # The ledger is capped: the oldest ids are the ones no still-running
    # writer can be holding.
    entry["sample_ids"] = sample_ids
    entry["verdict_ids"] = verdict_ids
    entry["counted_ids"] = counted_ids[-_LEDGER_CAP:]
    entry["counted_alive"] = [bool(item) for item in counted_alive[-_LEDGER_CAP:]]


def _merge_order_key(entry: dict[str, Any]) -> tuple[float, str]:
    """Return the canonical ordering key of a record of one proxy key.

    ``last_seen`` is the real recency signal. Two forked records of the same
    host:port can share it (same second, or a hand-written file), so the
    windowed tails break the tie: without a deterministic second key the
    merged record would depend on the order the records happen to appear in.
    """
    return (
        float(entry.get("last_seen") or 0.0),
        repr((entry.get("latency_ms"), entry.get("recent_results"))),
    )


def _merge_windows(older: list[Any], newer: list[Any], cap: int) -> list[Any]:
    """Return the most recent *cap* samples of two windowed tails.

    *newer* is the fresher record, so its samples come last — they are the
    evidence :meth:`ProxyHealthHistory._avg_latency` and ``_success_rate``
    read as current. The older record only fills whatever window is left.
    Concatenating in *file* order instead let a stale record's samples end up
    at the tail, where they counted as the latest verdict.
    """
    if len(newer) >= cap:
        return list(newer[-cap:])
    # The slice bound is >= 1 here: ``older[-0:]`` would be the WHOLE list.
    return [*older[-(cap - len(newer)) :], *newer]


def _merge_entries(
    first: dict[str, Any],
    second: dict[str, Any],
    *,
    cap: int,
) -> dict[str, Any]:
    """Merge two records of the same proxy key into a new record.

    Used for records that collapsed onto one key inside a SINGLE file — a
    credential spelling and its redacted twin, two pre-0.2.0 keys for one
    host:port. Those are disjoint observations of the same proxy, so their
    counters sum and their windowed tails are concatenated in recency order.
    That is NOT valid for two copies of the same record taken by concurrent
    writers: there the evidence overlaps, and :func:`_merge_with_disk` merges
    by sample id instead.

    Counters are summed (``consecutive_failures`` is a streak, not a total, so
    the larger one wins), the windowed tails are recency-ordered, and the
    max-fields (ban deadline, last seen) are carried over. The result does not
    depend on the order the two records are passed in.
    """
    if _merge_order_key(first) <= _merge_order_key(second):
        older, newer = first, second
    else:
        older, newer = second, first
    merged = dict(newer)
    merged["attempts"] = int(merged.get("attempts") or 0) + int(
        older.get("attempts") or 0
    )
    merged["successes"] = int(merged.get("successes") or 0) + int(
        older.get("successes") or 0
    )
    merged["consecutive_failures"] = max(
        int(merged.get("consecutive_failures") or 0),
        int(older.get("consecutive_failures") or 0),
    )
    merged["latency_ms"] = _merge_windows(
        list(older.get("latency_ms") or []),
        list(newer.get("latency_ms") or []),
        cap,
    )
    merged["recent_results"] = _merge_windows(
        list(older.get("recent_results") or []),
        list(newer.get("recent_results") or []),
        cap,
    )
    merged["last_seen"] = max(
        float(merged.get("last_seen") or 0.0),
        float(older.get("last_seen") or 0.0),
    )
    merged["banned_until"] = max(
        float(merged.get("banned_until") or 0.0),
        float(older.get("banned_until") or 0.0),
    )
    return merged


def _merge_entry_group(entries: list[dict[str, Any]], cap: int) -> dict[str, Any]:
    """Merge every record that collapsed onto one key, order-independently.

    The records are folded in their canonical order rather than in the order
    the file listed them, so the merged record cannot depend on that order.
    """
    ordered = sorted(entries, key=_merge_order_key)
    merged = dict(ordered[0])
    for entry in ordered[1:]:
        merged = _merge_entries(merged, entry, cap=cap)
    return merged


# ---------------------------------------------------------------------------
# concurrent-save merge: two copies of the SAME record
# ---------------------------------------------------------------------------


def _newest_id(ids: Any) -> str:
    """Return the newest evidence id of an id list (``""`` when there is none).

    Ids are ``<nanosecond timestamp>-<run id>-<sequence>``, so the largest one
    is the chronologically newest: the merged record is ordered by id alone,
    with no dependence on the order the two copies arrived in. The maximum is
    taken rather than the last element because a hand-edited file may not have
    them in order, and the merge must not depend on that either.
    """
    if not isinstance(ids, list):
        return ""
    newest = ""
    for item in ids:
        if isinstance(item, str) and item > newest:
            newest = item
    return newest


def _union_window(
    first: dict[str, Any],
    second: dict[str, Any],
    *,
    field: str,
    ids_field: str,
    cap: int,
) -> tuple[list[Any], list[str]]:
    """Union two id-tagged evidence windows into one chronological window.

    Each sample is identified by its id, so a sample both copies carry is kept
    exactly once (the two windows OVERLAP by construction — they descend from
    the same loaded file) while a sample only one copy holds is kept too (a
    concurrent run's increment, which a verbatim winner would have dropped).
    The newest *cap* samples survive, in chronological order, because that tail
    is what ``_avg_latency`` and ``_success_rate`` read as current.
    """
    samples: list[tuple[str, Any]] = []
    for entry in (first, second):
        values = entry.get(field)
        ids = entry.get(ids_field)
        if not isinstance(values, list) or not isinstance(ids, list):
            continue
        for sample_id, value in zip(ids, values, strict=False):
            samples.append((str(sample_id), value))
    # Sorted by id, and by the value's repr for a repeated id: the same id can
    # only carry the same measurement, but the tie-break keeps the choice
    # independent of the argument order if a hand-edited file says otherwise.
    samples.sort(key=lambda item: (item[0], repr(item[1])))
    unique: dict[str, Any] = {}
    for sample_id, value in samples:
        unique.setdefault(sample_id, value)
    # The slice bound is >= 1 (``cap`` is clamped to 1 by the callers), so the
    # ``[-0:]`` whole-list trap cannot apply.
    kept = list(unique.items())[-max(1, cap) :]
    return [value for _, value in kept], [sample_id for sample_id, _ in kept]


def _merge_ledger(
    first: dict[str, Any],
    second: dict[str, Any],
) -> tuple[list[str], list[bool]]:
    """Union the two counter ledgers into one chronological, capped ledger.

    An id present in both ledgers is an increment both copies already count;
    one present in a single ledger is an increment that copy holds and the
    other provably does not. Only the union is kept, so a merged record can be
    merged again without re-adding what it already holds.
    """
    merged: dict[str, bool] = {}
    for entry in (first, second):
        ids = entry.get("counted_ids")
        alive = entry.get("counted_alive")
        if not isinstance(ids, list) or not isinstance(alive, list):
            continue
        for sample_id, success in zip(ids, alive, strict=False):
            merged.setdefault(str(sample_id), bool(success))
    kept = sorted(merged.items())[-_LEDGER_CAP:]
    return [sample_id for sample_id, _ in kept], [success for _, success in kept]


def _ledger_reach(entry: dict[str, Any]) -> int:
    """Attempt ordinal below which *entry*'s ledger proves nothing.

    The ledger is a sliding **suffix** of the record's own attempt history: every
    :meth:`ProxyHealthHistory.record` appends one id and one attempt and both are
    cut from the front together, so the number of attempts the ledger cannot
    account for is exactly ``attempts - len(counted_ids)``, and the ledger's
    first id sits at that ordinal.

    This is what makes "the other copy holds an id mine does not" a decidable
    question. Without it the merge had to read absence as "never counted", and
    on any proxy with more than :data:`_LEDGER_CAP` attempts — the normal state
    of a hot proxy — the *base's own* oldest ids fell below its window and were
    re-added, inflating ``attempts``/``successes`` on every single save and
    compounding across runs. A record upgraded from a file without ids reaches
    ``attempts``: it counted those attempts, it just cannot name them.
    """
    ids = entry.get("counted_ids")
    size = len(ids) if isinstance(ids, list) else 0
    return max(0, int(entry.get("attempts") or 0) - size)


def _unaccounted_increments(
    base: dict[str, Any],
    other: dict[str, Any],
) -> list[tuple[str, bool]]:
    """Return the increments *other* holds that *base* provably never counted.

    An id present in both ledgers is an increment both copies already count, so
    it is dropped. An id absent from ``base`` is ambiguous on its own: it is
    either a concurrent increment ``base`` never saw, or an attempt ``base``
    already counted and then rolled out of its window. The ledger's reach
    (:func:`_ledger_reach`) separates the two, because both ledgers are suffixes
    of one shared history and so are positionally comparable:

    * ordinal >= ``base``'s reach — inside ``base``'s own window, so its absence
      there means ``base`` provably never made that increment. This is the
      concurrent run's probe, and it is added.
    * ordinal < ``base``'s reach — below ``base``'s window, so ``base`` may or
      may not have counted it. Skipped: under-counting one hot fork by a bounded
      amount is recoverable, and adding it is the double count this exists to
      prevent.

    Only the union is ever returned, so a merged record can be merged again
    without re-adding what it already holds.
    """
    ids = other.get("counted_ids")
    alive = other.get("counted_alive")
    if not isinstance(ids, list) or not isinstance(alive, list):
        return []
    base_ids = {str(item) for item in (base.get("counted_ids") or [])}
    base_reach = _ledger_reach(base)
    other_reach = _ledger_reach(other)
    missing: list[tuple[str, bool]] = []
    for offset, (sample_id, success) in enumerate(zip(ids, alive, strict=False)):
        key = str(sample_id)
        if key in base_ids:
            continue
        if other_reach + offset < base_reach:
            continue
        missing.append((key, bool(success)))
    return missing


def _merge_counters(
    first: dict[str, Any],
    second: dict[str, Any],
) -> tuple[int, int]:
    """Return the merged ``(attempts, successes)`` of two copies of one record.

    The larger total is the base: a writer only ever adds to the totals it
    loaded, and every write goes through the history lock, so the two copies are
    prefixes of one linear history and the larger total already contains
    everything the smaller one had counted. What it may be missing is the
    increments the smaller copy made and this one never saw, which is exactly
    the set :func:`_unaccounted_increments` isolates — so no increment is lost
    and none is counted twice.

    ``consecutive_failures`` is deliberately not summed here; it is a state
    machine, owned by the newest verdict (see :func:`_merged_failure_streak`).
    """
    if int(first.get("attempts") or 0) >= int(second.get("attempts") or 0):
        base, other = first, second
    else:
        base, other = second, first
    attempts = int(base.get("attempts") or 0)
    successes = int(base.get("successes") or 0)
    missing = _unaccounted_increments(base, other)
    if not missing:
        return attempts, successes
    return (
        attempts + len(missing),
        successes + sum(1 for _, success in missing if success),
    )


def _merged_failure_streak(
    first: dict[str, Any],
    second: dict[str, Any],
    verdict_ids: list[str],
) -> int:
    """Return the merged consecutive-failure streak of two copies.

    A streak is a state machine, not a total: the copy that observed the
    NEWEST verdict owns its value, because that is the last transition either
    copy saw. Summing or maximising it instead would resurrect a streak a later
    success had already cleared. When the newest evidence is shared (both
    copies end on the same id) the two have seen the same transitions, so the
    larger of the two is taken; with no verdict evidence at all there is no
    ordering to go by and the same rule applies.
    """
    first_newest = _newest_id(first.get("verdict_ids"))
    second_newest = _newest_id(second.get("verdict_ids"))
    newest = verdict_ids[-1] if verdict_ids else ""
    if not newest or first_newest == second_newest:
        return max(
            int(first.get("consecutive_failures") or 0),
            int(second.get("consecutive_failures") or 0),
        )
    # The union's newest id is the larger of the two copies' newest ids, so
    # exactly one of them owns that transition.
    if first_newest == newest:
        return int(first.get("consecutive_failures") or 0)
    return int(second.get("consecutive_failures") or 0)


def _merge_id_entries(
    first: dict[str, Any],
    second: dict[str, Any],
    *,
    cap: int,
) -> dict[str, Any]:
    """Merge two id-tagged copies of the same record into a new record.

    Every field is derived from the two evidence sets rather than from one
    copy being declared the winner, so the result does not depend on the order
    the two records are passed in — either writer may save first and reach the
    same file.
    """
    latency, sample_ids = _union_window(
        first,
        second,
        field="latency_ms",
        ids_field="sample_ids",
        cap=cap,
    )
    verdicts, verdict_ids = _union_window(
        first,
        second,
        field="recent_results",
        ids_field="verdict_ids",
        cap=cap,
    )
    attempts, successes = _merge_counters(first, second)
    counted_ids, counted_alive = _merge_ledger(first, second)
    merged = dict(first)
    merged["attempts"] = attempts
    merged["successes"] = successes
    merged["consecutive_failures"] = _merged_failure_streak(
        first,
        second,
        verdict_ids,
    )
    merged["latency_ms"] = latency
    merged["sample_ids"] = sample_ids
    merged["recent_results"] = verdicts
    merged["verdict_ids"] = verdict_ids
    merged["counted_ids"] = counted_ids
    merged["counted_alive"] = counted_alive
    merged["last_seen"] = max(
        float(first.get("last_seen") or 0.0),
        float(second.get("last_seen") or 0.0),
    )
    # A ban is a deadline: the longer one is the one still in force, and a
    # concurrent success can only shorten it, never resurrect an expired one.
    merged["banned_until"] = max(
        float(first.get("banned_until") or 0.0),
        float(second.get("banned_until") or 0.0),
    )
    merged["revision"] = max(
        int(first.get("revision") or 0),
        int(second.get("revision") or 0),
    )
    merged["updated_at"] = max(
        float(first.get("updated_at") or 0.0),
        float(second.get("updated_at") or 0.0),
    )
    return merged


def _legacy_recency_key(entry: dict[str, Any]) -> tuple[float, float, int]:
    """Return the tie-break key of a record that carries no evidence ids.

    ``last_seen`` is the only wall clock such a record can be trusted to have
    (every writer stamps it, and a file predating ``updated_at`` simply has no
    value for it, which must read as "unknown" rather than "oldest").
    ``updated_at`` and then ``revision`` only break ties between copies of the
    same shape; ``revision`` counts this process's own probes, so it is the
    weakest of the three signals and never decides recency on its own.
    """
    return (
        _as_optional_float(entry.get("last_seen")),
        _as_optional_float(entry.get("updated_at")),
        _as_count(entry.get("revision")) or 0,
    )


def _merge_with_disk(
    memory: dict[str, Any],
    disk: dict[str, Any],
    *,
    cap: int,
) -> dict[str, Any]:
    """Merge this run's record of a key with the copy on disk.

    Both sides are copies of ONE record — the same proxy, descended from the
    same loaded file — so their evidence overlaps and must be unioned by id
    (:func:`_merge_id_entries`). Declaring the in-memory copy the winner, as
    this did, silently discarded every increment a concurrent run made to the
    same proxy: the last writer's record simply overwrote the other's probes.

    A record without evidence ids (a file written before they existed, or a
    hand-edited one) cannot be unioned, so the documented tie-break applies: the
    record with the greater ``(last_seen, updated_at, revision)`` wins whole,
    and the in-memory copy wins an exact tie because it is the state this run
    observed. Nothing newer is ever replaced by something older — the old rule
    gave the disk copy the tie unconditionally, which is how a stale in-memory
    record replaced a concurrent run's fresher one. What such a merge can still
    cost is the loser's increments: a single record cannot be split without ids,
    and the ids appear the moment either copy is probed again.
    """
    if _is_id_aware(memory) and _is_id_aware(disk):
        return _merge_id_entries(memory, disk, cap=cap)
    winner = (
        memory if _legacy_recency_key(memory) >= _legacy_recency_key(disk) else disk
    )
    return dict(winner)


def _sanitize_records(
    data: dict[Any, Any], window: int = 5
) -> dict[str, dict[str, Any]]:
    """Keep only well-formed ``proxy_url -> entry`` pairs, warning about drops.

    Keys are migrated to the credential-free form: files written by pre-0.2.0
    versions (or restored from an old cache) carried raw
    ``socks5://user:pass@host`` keys, and without re-keying here the loaded
    records would re-persist that credential-at-rest on every save — plus
    fork the history, since new probes land under the redacted key.

    ``window`` caps the migrated latency/recent lists: ``load()`` passes the
    configured ``latency_window`` so a wide window is not silently truncated
    to the default on every restart.
    """
    cap = max(1, window)
    records: dict[str, dict[str, Any]] = {}
    # Records that collapse onto an already-seen key are collected instead of
    # folded on the spot: merging them in file order would bake the key order
    # of a hand-edited or forked legacy file into the windowed tails.
    seen: set[str] = set()
    collided: dict[str, list[dict[str, Any]]] = {}
    dropped: list[str] = []
    migrated = 0
    for key, raw in data.items():
        entry = _sanitize_entry(raw) if isinstance(key, str) and key.strip() else None
        if entry is None:
            dropped.append(str(key))
            continue
        new_key = ProxyHealthHistory._key(key)
        if new_key != key:
            migrated += 1
        if new_key in seen:
            # A redacted twin already loaded (or an earlier migration of the
            # same host:port): merge so no evidence is lost.
            collided.setdefault(new_key, []).append(entry)
            continue
        seen.add(new_key)
        records[new_key] = entry
    for new_key, group in collided.items():
        records[new_key] = _merge_entry_group([records[new_key], *group], cap)
    if dropped:
        logger.warning(
            "Dropped %d malformed proxy health record(s): %s",
            len(dropped),
            ", ".join(repr(redact_proxy_url(key)) for key in dropped[:5]),
        )
    if migrated:
        logger.info(
            "Migrated %d proxy health record(s) to credential-free keys.",
            migrated,
        )
    return records


def _masked_key(url: str) -> str:
    """Redact *url* for use as a record key, including scheme-less forms.

    ``redact_proxy_url``'s userinfo rule anchors on an authority (``//...@``),
    so a bare credential string (``user:pass@host``) would pass through
    unmasked and land in the persisted key on disk.
    """
    if "://" not in url and "@" in url:
        return redact_proxy_url("//" + url)
    return redact_proxy_url(url)


class ProxyHealthHistory:
    """In-memory proxy health history with JSON persistence.

    The evidence model is per-sample ids, and it is backward compatible by
    construction: every field it adds is optional on the way IN. A record
    written before the ids existed (an older Actions cache, a restored backup, a
    hand-edited file) loads with the same values it always had and simply has no
    ids, which is a state the merge handles explicitly rather than an error.
    Records are keyed by a CREDENTIAL-FREE URL (``scheme://host:port``): the
    history is persisted to ``output/proxy-health-history.json`` on every
    run, and raw keys carried ``user:pass@`` — a credential-at-rest in a file
    that lives on every dev/runner disk. Two free-list proxies that differ
    only in credentials share a record, which is fine for health scoring:
    liveness is a property of the host:port pair, not the account.

    Every record this class writes carries per-sample evidence ids
    (``sample_ids`` next to ``latency_ms``, ``verdict_ids`` next to
    ``recent_results``, and a capped ``counted_ids`` ledger for the attempt
    counters). They are what makes two copies of the same record mergeable: a
    full run and an hourly fast-track both hold their own copy of the file,
    and their evidence for one proxy overlaps by construction. See
    :func:`_merge_with_disk`.

    The contract, in the order a save applies it:

    * Evidence both copies hold is counted ONCE (union by id), so an
      overlapping latency/success window cannot be double counted.
    * An increment the other copy made and this one provably never saw is
      added, so a concurrent run's probes are never lost.
    * A record without ids cannot be unioned, so it merges by the documented
      ``(last_seen, updated_at, revision)`` recency tie-break. That can cost
      the loser's counters for one save; it can never replace newer evidence
      with older.
    """

    def __init__(
        self,
        records: dict[str, dict[str, Any]] | None = None,
        *,
        window: int = 5,
        ban_after_consecutive_failures: int = 3,
        max_latency_ms: float = 8000.0,
        ban_seconds: float = 3600.0,
    ) -> None:
        self.records: dict[str, dict[str, Any]] = records or {}
        self.window = max(1, window)
        self.ban_after_consecutive_failures = max(1, ban_after_consecutive_failures)
        self.max_latency_ms = max(1.0, max_latency_ms)
        # A proxy ban is time-boxed, not permanent: the counter alone excluded
        # a proxy hit by one transient network event until its whole record
        # aged out of retention (24h), with no success path in between. After
        # ``ban_seconds`` the proxy re-enters the pool and a passing probe
        # resets the counter. 0 disables banning entirely.
        self.ban_seconds = max(0.0, float(ban_seconds))
        # Identifies the samples this instance records. Two instances therefore
        # mint disjoint ids even for the same proxy, and the ids stay
        # chronologically sortable so a merged record needs no other ordering
        # rule.
        self._run_id = uuid.uuid4().hex[:12]
        self._sample_seq = 0

    @staticmethod
    def _key(proxy_url: str) -> str:
        """Credential-free, stable record key: ``scheme://host:port``.

        The previous key was the redacted URL, which still *contained* the
        userinfo: one proxy spelled ``socks5://user:pass@h:p`` and the same
        proxy spelled ``socks5://h:p`` produced two forked histories
        (``socks5://***@h:p`` vs ``socks5://h:p``), splitting consecutive
        failure counters and bans. The health of a proxy is the health of its
        dial target, so the key is the dial target itself. Unparseable or
        host-less input falls back to the masked URL rather than raising.
        """
        # A scheme-less "user:pass@host:port" needs the "//" prefix for urlsplit
        # to see an authority at all; without it the fallback key was
        # "//***@host:port", which is NOT the key the same proxy gets once the
        # scheme is known — one run forked its history in two. Adding the prefix
        # keeps the derived key identical to the scheme-less-free one.
        text = proxy_url.strip()
        candidate = text if "://" in text else "//" + text
        try:
            parts = urlsplit(candidate)
            host = (parts.hostname or "").strip()
            port = parts.port
        except ValueError:
            return _masked_key(text)
        if not host or port is None:
            return _masked_key(text)
        host_text = f"[{host}]" if ":" in host else host
        return f"{(parts.scheme or 'socks5').lower()}://{host_text}:{port}"

    @classmethod
    def load(cls, path: str | Path, **kwargs: Any) -> ProxyHealthHistory:
        from src.utils.paths import resolve_safe_output_path

        try:
            target = resolve_safe_output_path(path)
        except ValueError as exc:
            logger.warning("Unsafe proxy health path %r: %s", path, exc)
            return cls(**kwargs)
        if not target.exists():
            return cls(**kwargs)
        try:
            with target.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                return cls(**kwargs)
            try:
                window = max(1, int(kwargs.get("window", _DEFAULT_WINDOW)))
            except (TypeError, ValueError):
                window = _DEFAULT_WINDOW
            return cls(_sanitize_records(data, window), **kwargs)
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            # UnicodeDecodeError is a ValueError, not an OSError: one corrupt
            # byte used to escape here and abort LivenessValidator init, so
            # every later run failed until the file was removed by hand. The
            # stats-history loader already treats it as no history; this one
            # must as well (fail-closed to an empty pool, not a crash).
            logger.warning(
                "Failed to load proxy health history from %s: %s",
                target,
                exc,
            )
            return cls(**kwargs)

    def _adopt_disk_records(self, target: Path) -> None:
        """Merge the on-disk records into this instance's history.

        A full run and an hourly fast-track hold their own copy of the file
        (the Actions cache hands the same file to consecutive runs), and a
        plain write made the last writer the winner, silently discarding the
        other run's probes. A record unknown to this instance is disjoint from
        what it holds, so it is adopted as is; a key both sides know is the
        SAME record seen twice, so its two evidence sets are unioned by
        :func:`_merge_with_disk` — the in-memory copy alone is not the winner
        any more, because that silently dropped a concurrent run's increment
        to the very proxy this one had also probed.
        """
        try:
            with target.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            # Nothing written yet: the normal first run.
            return
        except (OSError, ValueError) as exc:
            logger.warning(
                "Failed to read proxy health history from %s: %s — the records "
                "it holds are lost by this write.",
                target,
                exc,
            )
            return
        if not isinstance(data, dict):
            logger.warning(
                "Proxy health history %s is %s, expected an object — rewriting "
                "it from this run's records only.",
                target,
                type(data).__name__,
            )
            return
        for key, entry in _sanitize_records(data, self.window).items():
            known = self.records.get(key)
            if not isinstance(known, dict):
                self.records[key] = entry
                continue
            self.records[key] = _merge_with_disk(known, entry, cap=self.window)

    def save(self, path: str | Path) -> None:
        """Write the history to *path*, forgetting proxies nobody saw lately.

        Pruning belongs here because this is the only moment the whole history
        is touched: the file is rewritten on every run and restored from the
        Actions cache by the next one, and nothing else ever dropped an entry,
        so it grew monotonically with every proxy the free lists rotated
        through. Everything probed during this run has a fresh ``last_seen``
        and survives.

        The read-modify-write runs under the same cross-process
        ``history_file_lock`` ``HealthHistory.save`` uses, with the disk copy
        re-read *inside* the lock and pruned only after the merge, so a
        concurrent run's records are kept and a stale one is not resurrected.
        The write itself is atomic (temp file + ``os.replace``): a crash
        mid-write would otherwise truncate the file and lose the accumulated
        history.
        """
        from src.utils.paths import (
            history_file_lock,
            resolve_safe_output_path,
            write_text_atomic,
        )

        try:
            target = resolve_safe_output_path(path)
        except ValueError as exc:
            logger.warning("Unsafe proxy health path %r: %s", path, exc)
            return
        try:
            with history_file_lock(target):
                self._adopt_disk_records(target)
                # Prune AFTER the merge: a record only the disk still holds
                # must not be resurrected by the merge, and one the disk holds
                # plus nobody has probed lately must still age out.
                self.prune()
                write_text_atomic(
                    target,
                    json.dumps(self.records, indent=2, ensure_ascii=False),
                )
        except OSError as exc:
            logger.warning("Failed to save proxy health history to %s: %s", target, exc)

    @staticmethod
    def _new_entry() -> dict[str, Any]:
        """Return a fresh, already id-aware record."""
        return {
            "attempts": 0,
            "successes": 0,
            "consecutive_failures": 0,
            "latency_ms": [],
            "recent_results": [],
            "last_seen": 0.0,
            "banned_until": 0.0,
            "revision": 0,
            "updated_at": 0.0,
            "sample_ids": [],
            "verdict_ids": [],
            "counted_ids": [],
            "counted_alive": [],
        }

    @staticmethod
    def _ensure_evidence_ids(entry: dict[str, Any]) -> None:
        """Make *entry* id-aware, seeding ids for evidence loaded without any.

        A record from a file written before the ids existed already holds
        window samples this run knows nothing about. They are given
        deterministic ids derived from their position in the window, so two
        writers that upgrade the same legacy record independently mint the same
        ids: the union then keeps the shared samples once instead of
        double-counting them, while each writer's own new samples still land.
        """
        if _is_id_aware(entry):
            return
        latencies = list(entry.get("latency_ms") or [])
        verdicts = list(entry.get("recent_results") or [])
        entry.setdefault("revision", 0)
        entry.setdefault("updated_at", 0.0)
        entry["sample_ids"] = [
            _LEGACY_SAMPLE_ID.format(index=index) for index in range(len(latencies))
        ]
        entry["verdict_ids"] = [
            _LEGACY_VERDICT_ID.format(index=index) for index in range(len(verdicts))
        ]
        entry["counted_ids"] = []
        entry["counted_alive"] = []

    def _next_sample_id(self) -> str:
        """Return an id for the next sample this instance records.

        ``<nanosecond timestamp>-<run id>-<sequence>``: unique across processes
        (the run id) and chronologically sortable (the timestamp), which is what
        lets a merged record order its evidence by id alone.
        """
        self._sample_seq += 1
        return f"{time.time_ns():020d}-{self._run_id}-{self._sample_seq:06d}"

    def record(
        self,
        proxy_url: str,
        success: bool,
        latency_ms: float | None = None,
    ) -> None:
        if not proxy_url or not proxy_url.strip():
            return
        key = self._key(proxy_url)
        if not key:
            # Whitespace-only input would create a "" record that
            # _sanitize_records drops on the next load — never store it.
            return
        entry = self.records.setdefault(key, self._new_entry())
        if not isinstance(entry, dict):
            # A hand-built or hand-edited history entry reached the probe path.
            # Replacing it is the same fail-closed choice _sanitize_records
            # makes on load: a record that is not a dict cannot be read here.
            entry = self._new_entry()
            self.records[key] = entry
        self._ensure_evidence_ids(entry)
        now = time.time()
        # One id per attempt: it annotates the ledger increment below and, when
        # a latency was measured, the latency sample too.
        sample_id = self._next_sample_id()
        entry["attempts"] += 1
        entry["last_seen"] = now
        entry["revision"] = int(entry.get("revision") or 0) + 1
        entry["updated_at"] = now
        entry["counted_ids"] = [*entry["counted_ids"], sample_id][-_LEDGER_CAP:]
        entry["counted_alive"] = [*entry["counted_alive"], success][-_LEDGER_CAP:]
        if success:
            entry["successes"] += 1
            entry["consecutive_failures"] = 0
            entry["banned_until"] = 0.0
        else:
            entry["consecutive_failures"] += 1
            if (
                self.ban_seconds > 0
                and entry["consecutive_failures"] >= self.ban_after_consecutive_failures
            ):
                entry["banned_until"] = now + self.ban_seconds
        if latency_ms is not None and latency_ms > 0:
            entry["latency_ms"] = [*entry["latency_ms"], latency_ms][-self.window :]
            entry["sample_ids"] = [*entry["sample_ids"], sample_id][-self.window :]
        # Windowed success/failure trail for ranking: the lifetime rate let a
        # proxy's ancient good streak outrank its recent death spiral.
        entry["recent_results"] = [*entry["recent_results"], success][-self.window :]
        entry["verdict_ids"] = [*entry["verdict_ids"], sample_id][-self.window :]

    def is_banned(self, proxy_url: str) -> bool:
        key = self._key(proxy_url)
        entry = self.records.get(key)
        if not entry:
            return False
        if (
            int(entry.get("consecutive_failures", 0))
            < self.ban_after_consecutive_failures
        ):
            return False
        # The counter alone is not the ban — it only marks the proxy as
        # ban-worthy.  The deadline decides: records predating the deadline
        # field (``banned_until`` missing/0) count as expired, so a proxy
        # banned under the old scheme is re-probed instead of frozen out
        # until retention forgets it a day later.
        return time.time() < float(entry.get("banned_until") or 0.0)

    def _avg_latency(self, proxy_url: str) -> float:
        entry = self.records.get(self._key(proxy_url))
        if not entry:
            return float("inf")
        latencies = entry.get("latency_ms", [])
        if not latencies:
            return float("inf")
        try:
            total = float(sum(latencies))
        except (OverflowError, ValueError, TypeError):
            # Belt and braces next to _sanitize_entry: an entry that reached
            # records by another path must not raise out of ranking either.
            return float("inf")
        return total / len(latencies)

    def average_latency(self, proxy_url: str) -> float | None:
        """Return the proxy's mean latency in ms, or ``None`` without history."""
        avg = self._avg_latency(proxy_url)
        return None if avg == float("inf") else avg

    def _success_rate(self, entry: dict[str, Any]) -> float:
        """Success rate over the recent window, falling back to lifetime.

        A windowed rate exists from the moment any record() lands; records
        persisted before the field existed (or hand-trimmed files) fall back
        to the lifetime successes/attempts so ranking never regresses.
        """
        recent = [bool(v) for v in entry.get("recent_results", [])]
        if recent:
            return sum(1.0 for v in recent if v) / len(recent)
        attempts = max(1, int(entry.get("attempts", 0)))
        return int(entry.get("successes", 0)) / attempts

    def _score(self, proxy_url: str) -> float:
        entry = self.records.get(self._key(proxy_url))
        if not entry:
            return 0.5
        success_rate = self._success_rate(entry)
        avg_latency = self._avg_latency(proxy_url)
        if avg_latency == float("inf") or avg_latency > self.max_latency_ms:
            latency_penalty = 0.0
        else:
            latency_penalty = 1.0 - (avg_latency / self.max_latency_ms)
        return (0.7 * success_rate) + (0.3 * latency_penalty)

    def rank(
        self,
        proxies: list[str],
        *,
        drop_banned: bool = True,
        drop_slow: bool = True,
    ) -> list[str]:
        result: list[str] = []
        for proxy in proxies:
            key = self._key(proxy)
            if not key:
                continue
            if drop_banned and self.is_banned(key):
                logger.debug(
                    "Proxy %s is banned by health history.", redact_proxy_url(key)
                )
                continue
            # ``inf`` means "recorded, but never measured": record() appends a
            # latency only on success, so a proxy that has only ever failed has
            # a record with an empty latency list. Treating that as "too slow"
            # dropped it on every later run until retention forgot it a day
            # later — far stronger than the time-boxed ban this class
            # implements, and it also denied the proxy any chance to earn a
            # latency sample. _score() already reads ``inf`` as "no data".
            avg_latency = self._avg_latency(key)
            if (
                drop_slow
                and avg_latency != float("inf")
                and avg_latency > self.max_latency_ms
            ):
                logger.debug(
                    "Proxy %s is too slow by health history.",
                    redact_proxy_url(key),
                )
                continue
            result.append(proxy.strip())
        result.sort(key=lambda p: self._score(p), reverse=True)
        return result

    def prune(self, max_age_seconds: float = _DEFAULT_RETENTION_SECONDS) -> None:
        """Drop every record older than *max_age_seconds*.

        Age alone decides. Single-attempt records used to be exempt, which kept
        exactly the entries with the least information (a proxy seen once and
        never again) forever — 623 of the 1423 records in the shipped history
        file — so the history never actually stopped growing.
        """
        cutoff = time.time() - max_age_seconds
        self.records = {
            key: value
            for key, value in self.records.items()
            if float(value.get("last_seen", 0.0)) > cutoff
        }

    def to_dict(self) -> dict[str, dict[str, Any]]:
        return dict(self.records)
