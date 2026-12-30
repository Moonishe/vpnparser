"""Helpers for source white/black list classification."""

from __future__ import annotations

import re
from typing import Any, NoReturn

DEFAULT_LIST_TYPE = "mixed"
LIST_TYPES = frozenset({"blacklist", "whitelist", DEFAULT_LIST_TYPE})

_BL_TAG = re.compile(r"-bl\b")
_WL_TAG = re.compile(r"-wl\b")

_ALIASES: dict[str, str] = {
    "black": "blacklist",
    "blacklist": "blacklist",
    "black_list": "blacklist",
    "black-list": "blacklist",
    "bl": "blacklist",
    "white": "whitelist",
    "whitelist": "whitelist",
    "white_list": "whitelist",
    "white-list": "whitelist",
    "wl": "whitelist",
    "mixed": "mixed",
    "common": "mixed",
    "general": "mixed",
    "pool": "mixed",
}


def _raise_type_error(message: str) -> NoReturn:
    msg = message
    raise TypeError(msg)


def _raise_value_error(message: str) -> NoReturn:
    msg = message
    raise ValueError(msg)


def normalize_list_type(value: Any, *, strict: bool = False) -> str:
    """Normalize a runtime list label, optionally rejecting unknown values."""
    if value is None:
        return DEFAULT_LIST_TYPE
    if not isinstance(value, str):
        if strict:
            _raise_type_error(f"list_type must be a string, got {type(value).__name__}")
        return DEFAULT_LIST_TYPE
    text = value.strip().lower()
    if not text:
        return DEFAULT_LIST_TYPE
    normalized = _ALIASES.get(text)
    if normalized is not None:
        return normalized
    if strict:
        expected = ", ".join(sorted(LIST_TYPES))
        _raise_value_error(f"unknown list_type {value!r}; expected one of {expected}")
    return DEFAULT_LIST_TYPE


def normalize_config_list_type(value: Any) -> str:
    """Normalize a configured list type and reject unknown values."""
    return normalize_list_type(value, strict=True)


def lookup_by_list(mapping: Any, list_type: Any) -> Any:
    """Return the per-list override for ``list_type``, or ``None``.

    Every ``*_by_list`` setting block is keyed by list name, and the schema
    accepts the aliases from ``_ALIASES`` plus any casing (it normalizes the
    key only to detect duplicate list types, then stores the raw key). A plain
    ``mapping.get(normalize_list_type(list_type))`` therefore missed a
    validated ``BLACKLIST:``/``black:``/``WL:`` key and the override silently
    fell back to the global setting — the country filter then published
    countries the operator had explicitly excluded. Compare normalized keys
    instead so an accepted spelling always reaches the reader.
    """
    if not isinstance(mapping, dict):
        return None
    target = normalize_list_type(list_type)
    for key, value in mapping.items():
        if not isinstance(key, str):
            continue
        if normalize_list_type(key) == target:
            return value
    return None


def infer_source_list_type(source: dict[str, Any]) -> str:
    """Return explicit or name/path-inferred source list type."""
    explicit_values = [
        source[key]
        for key in ("list_type", "group", "category", "bucket")
        if key in source and source[key] is not None
    ]
    if explicit_values:
        normalized = [normalize_config_list_type(value) for value in explicit_values]
        distinct = set(normalized)
        if len(distinct) > 1:
            values = ", ".join(repr(value) for value in explicit_values)
            _raise_value_error(f"conflicting list_type values: {values}")
        return normalized[0]

    haystack = " ".join(
        str(source.get(key, "")) for key in ("name", "path", "repo")
    ).lower()
    if "black" in haystack or "obhod_bl" in haystack or _BL_TAG.search(haystack):
        return "blacklist"
    if "white" in haystack or "obhod_wl" in haystack or _WL_TAG.search(haystack):
        return "whitelist"
    return DEFAULT_LIST_TYPE
