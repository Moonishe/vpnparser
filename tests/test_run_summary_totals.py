"""Run-level ``alive_total`` / ``checked_total`` / ``alive_pct`` in the summary.

O4: the run summary carried only per-list counts plus the raw per-backend
counters, so a dashboard or a CI gate had to know the backend-selection rules to
read anything at all — and a run with ``xray_enabled: false`` reported
``alive=0`` for ever, because the only counters present were the xray ones.
"Every config is dead" and "nothing was checked" are different facts, and a
number that cannot tell them apart is worse than no number.

These tests pin the derivation: the totals come from the canonical per-list
counts (so they follow whichever check ran), the disjoint source lists are
summed, ``alive_pct`` is ``None`` — not ``0`` — when nothing was checked, and the
keys really reach the written JSON.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from src.scheduler.runner import PipelineRunner, _validation_totals
from tests.test_runner_and_base_edge_paths import _make_runner, _use_tmp_project_root


def _stats(**lists: Any) -> dict[str, Any]:
    return {"status": "enabled", "lists": dict(lists)}


@pytest.mark.parametrize(
    ("stats", "expected"),
    [
        # Nothing verified at all — an empty run, or a stage that never ran.
        ({}, (0, 0)),
        (_stats(), (0, 0)),
        (_stats(combined={"alive": 0, "checked": 0}), (0, 0)),
        # One list.
        (_stats(combined={"alive": 7, "checked": 10}), (7, 10)),
        # The lists are keyed by SOURCE list type and are disjoint, so the sum is
        # the run total. Three lists, so a "just read one of them"
        # implementation cannot pass.
        (
            _stats(
                mixed={"alive": 3, "checked": 4},
                whitelist={"alive": 1, "checked": 2},
                blacklist={"alive": 0, "checked": 6},
            ),
            (4, 12),
        ),
        # Junk entries are ignored, not summed: a non-mapping list, a
        # half-populated entry (alive without checked — it would inflate one
        # total only), a bool (an int subclass, and `True` is not a count) and
        # a negative number.
        (
            _stats(
                combined={"alive": 2, "checked": 5},
                broken="not-a-mapping",
                partial={"alive": 1},
                checked_only={"checked": 9},
                flagged={"alive": True, "checked": True},
                negative={"alive": -4, "checked": -4},
            ),
            (2, 5),
        ),
    ],
)
def test_validation_totals_sums_the_canonical_lists(
    stats: dict[str, Any],
    expected: tuple[int, int],
) -> None:
    """The total is the sum of the canonical per-list counts, junk excluded."""
    assert _validation_totals(stats) == expected


def _summary_payload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    liveness_stats: dict[str, Any],
) -> dict[str, Any]:
    """Write a real run summary over a fixed ``liveness_stats`` and read it back."""
    _use_tmp_project_root(tmp_path, monkeypatch)
    status = tmp_path / "output" / "run-summary.json"
    runner = _make_runner(tmp_path)
    runner._status_output_file = lambda: str(status)  # type: ignore[method-assign]
    runner._liveness_stats = liveness_stats  # type: ignore[attr-defined]
    assert runner._write_run_summary("ok") is not None
    assert status.is_file()
    return json.loads(status.read_text(encoding="utf-8"))


def test_the_summary_carries_the_run_level_totals(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``validation`` gains alive_total/checked_total/alive_pct, from the lists."""
    payload = _summary_payload(
        tmp_path,
        monkeypatch,
        {
            "status": "enabled",
            "xray_enabled": False,
            "tls_enabled": True,
            "proxy_urls": ["socks5://secret:1080"],
            "lists": {
                "mixed": {"alive": 3, "checked": 4},
                "whitelist": {"alive": 2, "checked": 2},
            },
        },
    )
    validation = payload["validation"]
    assert validation["alive_total"] == 5
    assert validation["checked_total"] == 6
    assert validation["alive_pct"] == 83.3
    # The per-list detail stays: the total is an addition, not a replacement.
    assert validation["lists"]["mixed"]["alive"] == 3
    # And the proxy URLs are still stripped — the summary is published.
    assert "proxy_urls" not in validation


def test_the_totals_follow_the_check_that_ran_not_the_xray_counter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With Xray off and TLS on, the total comes from the TLS counts.

    The O1 half of the finding: a run that never starts Xray has no xray
    counters at all, so anything reading them reported ``alive=0`` for ever.
    Here the xray counters are present and zero while the canonical counts say
    five alive — a summary derived from the xray numbers would say 0%.
    """
    payload = _summary_payload(
        tmp_path,
        monkeypatch,
        {
            "status": "enabled",
            "xray_enabled": False,
            "tls_enabled": True,
            "lists": {
                "mixed": {
                    "xray_alive": 0,
                    "xray_checked": 0,
                    "tls_alive": 5,
                    "tls_checked": 5,
                }
            },
        },
    )
    validation = payload["validation"]
    # The canonical counts are recomputed from the backend that ran.
    assert validation["lists"]["mixed"]["alive"] == 5
    assert validation["alive_total"] == 5
    assert validation["checked_total"] == 5
    assert validation["alive_pct"] == 100.0


def test_alive_pct_is_none_when_nothing_was_checked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Nothing checked must not read as "0% alive".

    The failure this prevents is an alert on a validation-disabled run: 0 of 0
    is not a dead fleet, it is a fleet nobody looked at, and a gate written
    against ``alive_pct < 50`` would fire on every such run.
    """
    payload = _summary_payload(
        tmp_path,
        monkeypatch,
        {"status": "enabled", "lists": {"mixed": {"alive": 0, "checked": 0}}},
    )
    validation = payload["validation"]
    assert validation["checked_total"] == 0
    assert validation["alive_total"] == 0
    assert validation["alive_pct"] is None


def test_a_validation_disabled_run_keeps_the_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A disabled stage still produces the keys, with a ``None`` percentage.

    The summary schema must not change shape between a validated and an
    unvalidated run — a consumer reading ``validation["alive_pct"]`` must not
    have to know in advance which kind of run it is looking at.
    """
    payload = _summary_payload(
        tmp_path,
        monkeypatch,
        {"status": "disabled", "lists": {"mixed": {"alive": 0, "checked": 0}}},
    )
    validation = payload["validation"]
    assert validation["alive_pct"] is None
    assert (validation["alive_total"], validation["checked_total"]) == (0, 0)


def test_the_totals_survive_a_liveness_stats_without_lists(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage that reported no ``lists`` at all must not crash the summary.

    The summary is written on the failure paths too (an empty run, a crash
    before the liveness stage), so the key derivation has to be total — the
    whole point of the block is that a consumer can always read the number.
    """
    payload = _summary_payload(tmp_path, monkeypatch, {"status": "enabled"})
    validation = payload["validation"]
    assert validation["alive_total"] == 0
    assert validation["checked_total"] == 0
    assert validation["alive_pct"] is None


def test_a_run_that_never_reached_liveness_gets_no_keys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An untouched ``liveness_stats`` stays empty, and the report says so.

    The run-level keys must not be added unconditionally: an empty ``validation``
    block is how "this run died before validation" is spelled, and the Telegram
    formatter reports exactly that. With the keys always present, every
    early-exit run (no sources, nothing parsed, no allowed country) told the
    operator that validation was **disabled** — the opposite of what happened,
    and a difference they cannot act on.
    """
    from src.notify.report import _format_validation_section

    payload = _summary_payload(tmp_path, monkeypatch, {})
    assert payload["validation"] == {}
    assert "выключена" not in _format_validation_section(payload)

    # …and a run that DID reach the stage reports the disabled state, so the
    # distinction survives the new keys.
    disabled = _summary_payload(
        tmp_path,
        monkeypatch,
        {"status": "disabled", "lists": {"mixed": {"alive": 0, "checked": 0}}},
    )
    assert disabled["validation"]["alive_pct"] is None
    assert "выключена" in _format_validation_section(disabled)


def test_the_pipeline_runner_exposes_the_helper_for_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sanity: the helper is importable and total on a non-mapping ``lists``.

    Guarding the shape a hand-edited or older summary can carry, because the
    summary is also *read* by the fast-track reparse and by operator tooling.
    """
    _use_tmp_project_root(tmp_path, monkeypatch)
    runner = _make_runner(tmp_path)
    assert isinstance(runner, PipelineRunner)
    assert _validation_totals({"lists": "not-a-mapping"}) == (0, 0)
    assert _validation_totals({"lists": {"mixed": None}}) == (0, 0)
