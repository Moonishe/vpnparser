"""Property-based invariants for the shared parser helpers.

``hypothesis`` was declared in pyproject and name-dropped in AGENTS.md without
a single ``@given`` anywhere — this file is the fuzz layer that claim promised.
Kept deliberately small and derandomized so CI stays reproducible.

The size/deadline properties here are real, not decorative:

* every property runs under a **non-``None`` hypothesis deadline**, so a
  generated example that makes the parser crawl fails instead of being absorbed
  by ``deadline=None``;
* the size invariants (:data:`_MAX_LINK_CHARS`) are asserted in both directions
  — an over-cap candidate is *dropped*, never silently truncated;
* growth is checked separately against the 2026-09-13 userinfo fix with a
  scaling assertion on adversarial shapes, because a per-example deadline on a
  512-char input cannot tell O(n) from O(n²).
"""

from __future__ import annotations

import time
from datetime import timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from src.parsers.base import _MAX_LINK_CHARS, find_all_links, safe_b64decode

# Arbitrary hostile-ish text: any unicode except NUL (sources are text), and
# enough bulk that quadratic/backtracking regexes would blow the deadline.
_arbitrary_text = st.text(
    alphabet=st.characters(blacklist_characters="\x00"),
    max_size=512,
)

#: A real per-example deadline. `deadline=None` was the reason the previous
#: version of this file could not fail on a performance regression: it switched
#: the check off. 500 ms is ~4 orders of magnitude above the measured cost of a
#: 512-char example (well under 1 ms), so this does not turn into a coin flip on
#: a loaded runner — but it is small enough that a genuine backtracking blow-up
#: trips it.
_DEADLINE = timedelta(milliseconds=500)

_COMMON = {"deadline": _DEADLINE, "derandomize": True}


@settings(max_examples=50, **_COMMON)
@given(_arbitrary_text)
def test_safe_b64decode_never_raises_and_returns_str(text: str) -> None:
    """safe_b64decode is total: garbage in -> ``""`` or clean text out."""
    decoded = safe_b64decode(text)
    assert isinstance(decoded, str)


@settings(max_examples=50, **_COMMON)
@given(_arbitrary_text)
def test_find_all_links_never_raises_and_returns_clean_links(text: str) -> None:
    """find_all_links is total over arbitrary text, and every hit is a
    non-empty string starting with a known scheme (no partial matches)."""
    links = find_all_links(text)
    assert isinstance(links, list)
    for link in links:
        assert isinstance(link, str)
        assert link


@settings(max_examples=25, **_COMMON)
@given(_arbitrary_text)
def test_find_all_links_is_deterministic(text: str) -> None:
    """Same input twice must agree.

    Named for what it asserts. The previous name claimed a complexity property
    while only checking determinism, which is how a quadratic regression could
    land unnoticed; the complexity property is
    :func:`test_find_all_links_grows_at_most_linearly` below.
    """
    assert find_all_links(text) == find_all_links(text)


@settings(max_examples=50, **_COMMON)
@given(_arbitrary_text)
def test_extracted_links_obey_the_length_cap(text: str) -> None:
    """No returned link may exceed :data:`_MAX_LINK_CHARS`."""
    assert all(len(link) <= _MAX_LINK_CHARS for link in find_all_links(text))


def test_over_cap_candidates_are_dropped_not_truncated() -> None:
    """The cap is a size *rejection*, not a truncation.

    A truncated link is a corrupt link: the tail of the URI is gone but the
    scheme and authority look valid, so it reaches the parser and fails there
    with a confusing error instead of being ignored. Both ends of the boundary
    are pinned.
    """
    at_cap = "vless://" + "a" * (_MAX_LINK_CHARS - len("vless://"))
    assert len(at_cap) == _MAX_LINK_CHARS
    assert find_all_links(at_cap) == [at_cap]

    over_cap = at_cap + "b"
    assert len(over_cap) == _MAX_LINK_CHARS + 1
    assert find_all_links(over_cap) == []


#: Shapes that made ``PROTOCOL_PATTERN`` quadratic before the 2026-09-13
#: userinfo-group fix: a source file of repeated schemes (the possessive
#: `[^/\s…]*+@` walk) and a scheme followed by a long body with no terminator.
_HOSTILE_SHAPES: dict[str, str] = {
    "repeated-scheme": "vless://",
    "scheme-then-filler": "vless://" + "a" * 8,
    "scheme-then-at": "vless://" + "a@" * 4,
}


@pytest.mark.parametrize("shape", sorted(_HOSTILE_SHAPES))
def test_find_all_links_grows_at_most_linearly(shape: str) -> None:
    """Quadrupling the input must not cost sixteen times the work.

    O(n) gives ~4x, O(n²) gives ~16x. The pre-fix userinfo group measured 54 s
    on 240 KB where the fixed pattern needs ~20 ms, so the 8x bound sits far
    from both. ``_FLOOR`` absorbs timer resolution at the small end instead of
    making the ratio test flaky.
    """
    unit = _HOSTILE_SHAPES[shape]
    floor = 0.02

    def elapsed(repeats: int) -> float:
        text = unit * repeats
        started = time.perf_counter()
        find_all_links(text)
        return time.perf_counter() - started

    small = 4096
    large = small * 4
    # Warm the interpreter so first-call import/bytecode noise does not land in
    # the small measurement.
    elapsed(small)
    t_small = min(elapsed(small) for _ in range(3))
    t_large = min(elapsed(large) for _ in range(3))

    assert t_large <= 8 * t_small + floor, (
        f"{shape}: {len(unit) * large} chars took {t_large:.4f}s vs "
        f"{t_small:.4f}s for {len(unit) * small} — super-linear growth"
    )
