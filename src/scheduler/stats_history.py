"""Run-over-run statistics: the trend file behind the README badge.

One JSON entry per run (alive counts per list, proxy pool size), appended to
a capped history that is published with the subscriptions, plus an SVG
sparkline rendered from it. The Telegram reporter reads the same file to
diff the current run against the previous one.
"""

from __future__ import annotations

import contextlib
import json
import logging
import time
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from src.utils.paths import resolve_safe_output_path, write_text_atomic

logger = logging.getLogger(__name__)

DEFAULT_STATS_HISTORY_FILE = "output/stats-history.json"
DEFAULT_TREND_SVG_FILE = "output/alive-trend.svg"
#: Two weeks of hourly runs; older entries are dropped on append.
DEFAULT_HISTORY_LIMIT = 336

#: (list name, line color) pairs drawn in the sparkline, in order.
_TREND_SERIES = (("blacklist", "#5b8def"), ("whitelist", "#3fbf6f"))


def load_stats_history(path: str = DEFAULT_STATS_HISTORY_FILE) -> list[dict[str, Any]]:
    """Return the stored entries; anything unreadable counts as no history."""
    try:
        target = resolve_safe_output_path(path)
    except ValueError as exc:
        logger.warning("Unsafe stats history path %r: %s", path, exc)
        return []
    if not target.exists():
        return []
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (
        json.JSONDecodeError,
        UnicodeDecodeError,
        OSError,
        ValueError,
        RecursionError,
    ) as exc:
        # UnicodeDecodeError (a ValueError) must be caught explicitly: one
        # corrupted byte used to raise past this loader forever — the file
        # survives in the Actions cache and every later run silently
        # stopped appending. Returning [] here also self-heals: the next
        # append overwrites the corrupt file with a fresh history.
        #
        # ``ValueError`` is the catch-all for the two SYNTAX-VALID shapes that
        # still raise: an integer literal longer than the interpreter's
        # string-conversion limit (CPython raises ValueError, not
        # JSONDecodeError) and a nesting depth beyond the recursion limit
        # (RecursionError). Both escaped this loader into the caller, which
        # swallowed them, so the file stayed corrupt FOREVER and neither the
        # history nor the SVG was written by any later run.
        logger.warning("Cannot read stats history %s: %s", path, exc)
        return []
    if not isinstance(raw, list):
        return []
    return [entry for entry in raw if isinstance(entry, dict)]


def _num(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        try:
            return int(float(value))
        except (TypeError, ValueError, OverflowError):
            return 0


def _count(value: Any) -> int:
    return max(0, _num(value))


def _first_count(item: Mapping[str, Any], keys: Sequence[str]) -> int:
    for key in keys:
        value = _count(item.get(key))
        if value:
            return value
    for key in keys:
        if key in item:
            return _count(item.get(key))
    return 0


def canonical_liveness_counts(
    liveness_stats: Mapping[str, Any],
    item: Mapping[str, Any],
    final_configs: Sequence[object] | None = None,
) -> tuple[int, int]:
    """Return the canonical alive/checked pair for one list."""
    status = str(liveness_stats.get("status") or "").lower()
    enabled_flags = (
        "tcp_enabled",
        "tls_enabled",
        "xray_enabled",
        "singbox_enabled",
    )
    has_mode_flags = any(flag in liveness_stats for flag in enabled_flags)
    if status in {"disabled", "validation_disabled"} or (
        has_mode_flags
        and not any(bool(liveness_stats.get(flag)) for flag in enabled_flags)
    ):
        return 0, 0

    def _backend_keys(suffix: str) -> tuple[str, ...] | None:
        if not has_mode_flags:
            return None
        if bool(liveness_stats.get("xray_enabled")) and bool(
            liveness_stats.get("singbox_enabled")
        ):
            return (f"xray_{suffix}", f"singbox_{suffix}")
        for flag, prefix in (
            ("xray_enabled", "xray"),
            ("singbox_enabled", "singbox"),
            ("tls_enabled", "tls"),
            ("tcp_enabled", "tcp"),
        ):
            if bool(liveness_stats.get(flag)):
                return (f"{prefix}_{suffix}",)
        return ()

    def _backend_count(suffix: str) -> int:
        selected = _backend_keys(suffix)
        if selected is None:
            pair = (f"xray_{suffix}", f"singbox_{suffix}")
            if all(key in item for key in pair):
                return sum(_count(item.get(key)) for key in pair)
            return _first_count(
                item,
                (*pair, f"tls_{suffix}", f"tcp_{suffix}"),
            )
        if len(selected) == 2:
            return sum(_count(item.get(key)) for key in selected)
        total = 0
        measured = False
        for key in selected:
            if key in item:
                total += _count(item.get(key))
                measured = True
        # ``xray_enabled: true`` with NO xray binary records ``xray_checked: 0``
        # and does the real measuring under ``tls_*``/``tcp_*``. Reading only
        # the enabled-but-absent backend reported checked=0 for a list that HAD
        # been measured: alive_pct became uncomputable and the degraded-reason
        # check (which keys off ``checked``) let a completely dead list —
        # 0 alive of 90 — be recorded as "ok".
        if not measured or total == 0:
            for fallback in (f"tls_{suffix}", f"tcp_{suffix}"):
                if fallback in item:
                    fallback_value = _count(item.get(fallback))
                    if fallback_value:
                        return fallback_value
        return total if measured else 0

    def _has_backend_count(suffix: str) -> bool:
        selected = _backend_keys(suffix)
        keys: tuple[str, ...]
        if selected is None:
            keys = (
                f"xray_{suffix}",
                f"singbox_{suffix}",
                f"tls_{suffix}",
                f"tcp_{suffix}",
            )
        else:
            keys = selected
        return any(key in item for key in keys)

    if final_configs is not None:
        # Only an explicit True is a survivor: None means "no verdict"
        # (budget skip, guard drop, infra failure) and must not count as
        # alive. Counting it inflated the summary and hid a dead pool.
        alive = sum(
            1 for cfg in final_configs if getattr(cfg, "is_alive", None) is True
        )
    elif item.get("alive") is not None:
        alive = _count(item.get("alive"))
    else:
        # An explicit JSON null means "this run took no measurement", not
        # "zero alive": the key exists, so a bare ``"alive" in item`` read it
        # as a measured 0 and the trend/badge recorded 0/50 for a list whose
        # backend counters said 41/50. Mirrors
        # src.notify.report._list_liveness_counts, which already draws this
        # distinction.
        alive = _backend_count("alive")

    if (
        final_configs is None
        and "checked" in item
        and not _has_backend_count("checked")
    ):
        checked = _count(item.get("checked"))
    else:
        checked = _backend_count("checked")

    return alive, checked


def run_stats_entry(
    liveness_stats: dict[str, Any],
    status: str,
    *,
    now: int | None = None,
    final_configs_by_list: Mapping[str, Sequence[object]] | None = None,
) -> dict[str, Any]:
    """Build one history entry out of the liveness stage statistics."""

    lists_raw = liveness_stats.get("lists")
    lists: dict[str, dict[str, int]] = {}
    if isinstance(lists_raw, dict):
        for list_type, item in lists_raw.items():
            if not isinstance(item, dict):
                continue
            final_configs: Sequence[object] | None = None
            if final_configs_by_list is not None:
                raw_configs = final_configs_by_list.get(str(list_type))
                if (
                    isinstance(raw_configs, Sequence)
                    and not isinstance(raw_configs, (str, bytes, bytearray))
                    and len(raw_configs) > 0
                ):
                    final_configs = raw_configs
                # A missing key or an empty list is NO measurement of this
                # list (the map is built after quality filters and may simply
                # not cover it). Passing () made canonical_liveness_counts
                # report alive=0 next to tcp_alive=41 — a false "collapse"
                # in the published history and the Telegram diff. Fall back
                # to the backend counters instead, exactly as when the whole
                # map is absent.
            alive, checked = canonical_liveness_counts(
                liveness_stats,
                item,
                final_configs,
            )
            lists[str(list_type)] = {
                "alive": alive,
                "checked": checked,
                "tcp_alive": _num(item.get("tcp_alive")),
                "tcp_checked": _num(item.get("tcp_checked")),
                "tls_alive": _num(item.get("tls_alive")),
                "tls_checked": _num(item.get("tls_checked")),
            }
    return {
        "ts": _num(now if now is not None else time.time()),
        "status": str(status),
        "proxy_count": _num(liveness_stats.get("proxy_count")),
        "proxy_networks": _num(liveness_stats.get("proxy_networks")),
        "lists": lists,
    }


@contextlib.contextmanager
def _history_file_lock(target: Path) -> Iterator[None]:
    """Deprecated alias for :func:`src.utils.paths.history_file_lock`.

    The implementation moved there so the health-history writer shares the
    same cross-process exclusion; kept as an alias for compatibility.
    """
    from src.utils.paths import history_file_lock

    with history_file_lock(target):
        yield


def append_run_stats(
    entry: dict[str, Any],
    path: str = DEFAULT_STATS_HISTORY_FILE,
    *,
    limit: int = DEFAULT_HISTORY_LIMIT,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Append *entry* to the history file (atomic write).

    The load-append-write sequence runs under a best-effort cross-process
    lock so two overlapping runs cannot lose each other's entries.

    Returns the full (capped) history and the written path — ``None`` for
    both when the history path cannot even be resolved (so the caller does
    not render a trend from a phantom list), or ``(history, None)`` when the
    write failed after a successful resolve.
    """
    try:
        target = resolve_safe_output_path(path)
    except Exception as exc:
        logger.warning("Cannot write stats history %s: %s", path, exc)
        return None, None
    with _history_file_lock(target):
        history = load_stats_history(path)
        history.append(entry)
        if limit > 0 and len(history) > limit:
            history = history[-limit:]
        try:
            write_text_atomic(
                target,
                json.dumps(history, ensure_ascii=False, indent=1),
            )
        except Exception as exc:
            logger.warning("Cannot write stats history %s: %s", path, exc)
            return history, None
        return history, path


def _series_points(
    history: list[dict[str, Any]],
    key: str,
    *,
    points: int,
) -> list[int]:
    values: list[int] = []
    for entry in history[-points:]:
        lists = entry.get("lists")
        item = lists.get(key, {}) if isinstance(lists, dict) else {}
        if not isinstance(item, dict):
            values.append(0)
            continue
        try:
            values.append(int(item.get("alive") or 0))
        except (TypeError, ValueError, OverflowError):
            try:
                raw_alive: Any = item.get("alive")
                values.append(int(float(raw_alive)))
            except (TypeError, ValueError, OverflowError):
                values.append(0)
    return values


def render_trend_svg(
    history: list[dict[str, Any]],
    path: str = DEFAULT_TREND_SVG_FILE,
    *,
    points: int = 120,
    width: int = 640,
    height: int = 120,
) -> str | None:
    """Render the alive-count sparkline; returns the path or ``None``."""
    rows = history[-points:]
    if not rows:
        return None
    all_series = {
        key: _series_points(history, key, points=points)
        for key, _color in _TREND_SERIES
    }
    max_alive = max((v for vals in all_series.values() for v in vals), default=0)
    top = max(max_alive, 1)
    pad_x, pad_y = 4.0, 18.0
    plot_w = float(width - 2 * pad_x)
    plot_h = float(height - 2 * pad_y)
    step = plot_w / max(1, len(rows) - 1)

    def _coords(values: list[int]) -> str:
        pts = []
        for index, value in enumerate(values):
            x = pad_x + index * step
            y = pad_y + plot_h * (1.0 - value / top)
            pts.append(f"{x:.1f},{y:.1f}")
        return " ".join(pts)

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="Alive configs trend">',
        f'<rect width="{width}" height="{height}" fill="#0d1117"/>',
    ]
    labels: list[str] = []
    offset = 8
    for key, color in _TREND_SERIES:
        values = all_series.get(key)
        if not values:
            continue
        lines.append(
            f'<polyline fill="none" stroke="{color}" stroke-width="2" '
            f'points="{_coords(values)}"/>'
        )
        current = values[-1]
        labels.append(
            f'<text x="{offset}" y="12" fill="{color}" font-size="10" '
            f'font-family="monospace">{key}: {current}</text>'
        )
        offset += 8 + 10 * (len(key) + len(str(current)) + 2)
    lines.extend(labels)
    lines.append(
        f'<text x="{width - 4}" y="12" fill="#8b949e" font-size="10" '
        f'text-anchor="end" font-family="monospace">max {max_alive}</text>'
    )
    lines.append("</svg>")
    try:
        target = resolve_safe_output_path(path)
        write_text_atomic(target, "\n".join(lines))
    except Exception as exc:
        logger.warning("Cannot write trend SVG %s: %s", path, exc)
        return None
    return path
