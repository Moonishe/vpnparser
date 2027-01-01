"""Edge-path tests for the three probe modules: branches the happy paths miss.

Every test here targets one specific branch of :mod:`src.validators.xray_probe`,
:mod:`src.validators.singbox_probe` or :mod:`src.validators.proxy_pool` that the
main suites leave untested, and each test states the invariant it defends rather
than the line it touches.

The branches cluster into two families, and both are the kind that stay invisible
in a passing run:

*Cleanup under cancellation and I/O failure.* The probe stages spawn real
subprocesses, reserve real ports and write credentials into temp directories, so
every cancellation path has to reap what it started. The ``_sweep_stale_probe_dirs``
and ``_line_chunks`` tests below are the same idea at the two ends of the module:
a vanished directory and a comment token must cost one entry, never the sweep.

*Fail-closed decisions.* ``require_distinct_outbound_ip``, the
``_SUPPORTED_NETWORKS`` gate, the transport verdict and the proxy-latency baseline
all decide whether a config gets a verdict, and a verdict is what the health
history and the publisher treat as "verified". Each of those guards is exercised
here from both sides of its boundary, because the failure mode is not a crash —
it is a config published as checked that was never dialled, or a probe left
running after the pipeline said it stopped.

No test touches the real network: the suite's ``_block_real_network`` guard stays
in place, the autouse ``_no_real_dns`` below resolves every hostname to a public
IP, and no xray/sing-box binary is involved — ``xray_probe_check`` and
``singbox_probe_check`` are stubbed, or the spawn itself is the thing under test.
The probe temp root stays pinned to this test's own ``tmp_path`` by the autouse
conftest fixture, so the sweep in these tests can only ever see what they plant.
"""

from __future__ import annotations

import asyncio
import logging
import os
import tempfile
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from conftest import ManualClock

from src.parsers.base import Config
from src.validators import address_guard, proxy_pool, xray_probe
from src.validators import singbox_probe as sb

#: Upper bound on "the stage got as far as I expected". Generous enough to
#: survive a loaded CI box, small enough that a hang fails as a failure rather
#: than as the suite timeout.
_STAGE_PARK_TIMEOUT = 10.0


@pytest.fixture(autouse=True)
def _no_real_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve every hostname to a public IP so no test touches real DNS."""

    async def _resolve(host: str, *, timeout: float = 5.0) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(address_guard, "resolve_host_addresses", _resolve)


def _make_cfg(**overrides: object) -> Config:
    """A plain vless config; ``network``/``security`` are what callers vary."""
    defaults: dict[str, object] = dict(
        protocol="vless",
        address="1.2.3.4",
        port=443,
        uuid_or_password="uuid",
        network="tcp",
        security="none",
        sni=None,
        host=None,
        alpn=None,
        fp=None,
        pbk=None,
        sid=None,
        path=None,
        flow=None,
        ss_method=None,
    )
    defaults.update(overrides)
    return Config(**defaults)  # type: ignore[arg-type]


def _make_sb_cfg(protocol: str = "hysteria2", **overrides: object) -> Config:
    """A sing-box-stage config (hysteria2/tuic/anytls/shadowtls only)."""
    defaults: dict[str, object] = dict(
        address="93.184.216.34",
        port=443,
        uuid_or_password="secret",
        sni=None,
        alpn=None,
    )
    defaults.update(overrides)
    return Config(protocol, **defaults)  # type: ignore[arg-type]


def _live_tasks() -> set[asyncio.Task[object]]:
    """Every task still alive in this loop apart from the test's own."""
    return {t for t in asyncio.all_tasks() if t is not asyncio.current_task()}


async def _cancel_parked_stage(
    stage: asyncio.Task[object],
    parked: asyncio.Event | None = None,
) -> set[asyncio.Task[object]]:
    """Cancel *stage* once its probes are provably in flight, and reap it.

    ``parked`` is set by the probe double, which cannot run before the stage has
    suspended on its own gather — so the cancellation is delivered at a known
    await point instead of at a guessed sleep. That determinism is the whole
    point: the cancellation handlers this file covers sit in different ``await``
    statements, and a sleep-based test would cover whichever one the scheduler
    happened to pick.

    ``parked`` is ``None`` for the variants that deliver the cancellation from
    inside the cancelled probe's own cleanup, which is itself the signal that
    the stage has reached the later await point.

    Returns the tasks that were alive inside the stage, so the caller can assert
    they are gone afterwards.
    """
    if parked is not None:
        await asyncio.wait_for(parked.wait(), timeout=_STAGE_PARK_TIMEOUT)
    children = _live_tasks() - {stage}
    assert children, "the stage never started a probe task"
    stage.cancel()
    with pytest.raises(asyncio.CancelledError):
        await stage
    assert not _live_tasks(), "a probe task outlived the cancelled stage"
    assert all(task.done() for task in children)
    return children


async def _await_self_cancelled_stage(
    stage: asyncio.Task[object],
    entered: asyncio.Event,
) -> set[asyncio.Task[object]]:
    """Await a stage that cancels itself from inside its own cancelled probe.

    The probe double cancels the stage while it is being torn down, which is the
    only moment the stage is provably parked on the gather it is about to
    await — so this variant needs no external trigger, and none is wanted:
    cancelling from the test would land on the earlier ``asyncio.wait`` and
    cover a different handler.

    ``entered`` is set by the probe that reaches the stop event, so the tasks
    below are captured while the stage still owns them.
    """
    await asyncio.wait_for(entered.wait(), timeout=_STAGE_PARK_TIMEOUT)
    children = _live_tasks() - {stage}
    assert children, "the stage never started a probe task"
    with pytest.raises(asyncio.CancelledError):
        await stage
    assert not _live_tasks(), "a probe task outlived the cancelled stage"
    assert all(task.done() for task in children)
    return children


# ===================== location asset: a blank candidate =====================


def test_apply_xray_location_asset_skips_a_blank_candidate(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A whitespace-only ``validator.xray_location_asset`` must be skipped.

    The loop guards with ``if not candidate``, which rejects only the empty
    string. A value that is *blank* — what an unset YAML key, a stripped shell
    variable or a trailing space in a settings file actually arrives as —
    survives into ``project_root() / text`` and exports the asset directory as
    the project root itself. The child then looks for geo files in a directory
    that has none, while the operator's real ``XRAY_LOCATION_ASSET`` is never
    consulted: a silently ignored knob, which is exactly the bug the twin
    functions were written to fix.
    """
    monkeypatch.delenv("XRAY_LOCATION_ASSET", raising=False)

    # Just inside the boundary: one non-blank character between the whitespace
    # is a real directory and wins, whitespace stripped.
    assert xray_probe.apply_xray_location_asset(f"  {tmp_path}  ") == str(tmp_path)
    assert os.environ["XRAY_LOCATION_ASSET"] == str(tmp_path)

    # Just outside: blank is skipped, so the next candidate is still consulted
    # in order instead of being shadowed by an unresolvable one.
    monkeypatch.setenv("XRAY_LOCATION_ASSET", str(tmp_path))
    assert xray_probe.apply_xray_location_asset("   ") == str(tmp_path)

    # Both blank -> nothing is exported, and a blank environment value is not
    # promoted into a path either.
    monkeypatch.delenv("XRAY_LOCATION_ASSET", raising=False)
    assert xray_probe.apply_xray_location_asset("\n\t ") is None
    assert "XRAY_LOCATION_ASSET" not in os.environ


def test_apply_singbox_location_asset_skips_a_blank_candidate(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """The sing-box twin must apply the same blank-candidate rule.

    ``apply_singbox_location_asset`` is a copy of the Xray function, so the two
    knobs must not drift: a blank ``validator.singbox_location_asset`` would
    otherwise export the project root as the asset directory and silently defeat
    the identically named environment variable the QUIC stage does read.
    """
    monkeypatch.delenv("SINGBOX_LOCATION_ASSET", raising=False)

    assert sb.apply_singbox_location_asset(f"\t{tmp_path} ") == str(tmp_path)
    assert os.environ["SINGBOX_LOCATION_ASSET"] == str(tmp_path)

    monkeypatch.setenv("SINGBOX_LOCATION_ASSET", str(tmp_path))
    assert sb.apply_singbox_location_asset("  ") == str(tmp_path)

    monkeypatch.delenv("SINGBOX_LOCATION_ASSET", raising=False)
    assert sb.apply_singbox_location_asset(" ") is None
    assert "SINGBOX_LOCATION_ASSET" not in os.environ


@pytest.mark.parametrize(
    ("env_value", "label"),
    [
        ("bin", "a relative path"),
        ("  ", "a blank value"),
        ("C:/nowhere/assets", "a path that does not exist"),
    ],
)
@pytest.mark.parametrize("module", ["xray", "singbox"], ids=["xray", "singbox"])
def test_a_rejected_environment_asset_is_not_handed_back(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    env_value: str,
    label: str,
    module: str,
) -> None:
    """A rejected ``*_LOCATION_ASSET`` is reported as ``None``, not echoed back.

    Both helpers ended with ``return os.environ.get("..._LOCATION_ASSET")`` after
    the loop had already refused that very value. The caller was therefore told
    "use this asset directory" about a directory that does not exist — and
    un-stripped and unresolved, so a relative value stayed relative and meant a
    different directory for a child started with another working directory. The
    environment variable itself is left untouched: it is the operator's, and the
    child inherits it either way.
    """
    if module == "xray":
        apply = xray_probe.apply_xray_location_asset
        variable = "XRAY_LOCATION_ASSET"
    else:
        apply = sb.apply_singbox_location_asset
        variable = "SINGBOX_LOCATION_ASSET"

    monkeypatch.setenv(variable, env_value)
    assert apply(None) is None, f"{label} was accepted as an asset directory"
    # The operator's own value is not silently deleted either.
    assert os.environ[variable] == env_value


# ===================== _stream_settings: the _SUPPORTED_NETWORKS gate =====================


def test_stream_settings_refuses_a_transport_xray_cannot_build() -> None:
    """``_SUPPORTED_NETWORKS`` is a second gate, and only a QUIC-family link
    can reach it.

    ``transport_verdict`` refuses exactly one transport (H2) plus anything the
    link-transport vocabulary cannot express. ``config_transport`` normalises the
    transport of hysteria2/tuic/anytls/shadowtls to ``quic``/``tcp`` *without*
    consulting that vocabulary, so a ``net=quic`` value on such a link passes
    the verdict and lands on the ``_SUPPORTED_NETWORKS`` membership test. A
    vless link with the same value never gets there — it is refused earlier as
    an unknown transport — which is why a suite that only builds vless configs
    cannot reach this guard at all.

    The guard exists because Xray-core does not implement QUIC for these
    protocols: without it the child would be handed a ``network: "quic"``
    streamSettings, fail at load time, and the attempt would be reported as a
    server problem rather than a support problem.
    """
    # Just outside: quic is expressible by neither Xray nor the twins.
    quic = _make_cfg(protocol="hysteria2", network="quic", security="none")
    assert xray_probe._stream_settings(quic) is None

    # Just inside: the same protocol on the plain-TCP transport still builds.
    tcp = _make_cfg(protocol="hysteria2", network="tcp", security="none")
    assert xray_probe._stream_settings(tcp) == {"network": "tcp"}

    # The vless spelling is refused one guard earlier, by the transport
    # verdict — a different reason, so the two must not be conflated.
    vless_quic = _make_cfg(protocol="vless", network="quic", security="none")
    assert xray_probe._stream_settings(vless_quic) is None


# ===================== _sweep_stale_probe_dirs: a vanishing entry =====================


# Before Python 3.12 only the platform-specific Path class can be subclassed.
class _FlakyProbeEntry(type(Path())):
    """A probe temp dir whose age cannot be read, next to ones that can.

    ``_sweep_stale_probe_dirs`` walks a real race between ``is_dir()`` and
    ``stat().st_mtime``: another pipeline process (or this one, in its next
    pass) can ``rmtree`` the directory in between, and on Windows the delete can
    still be in flight when the age is read. Reproducing that on a real
    filesystem needs a scheduler win, so the *entry* is faked instead of the
    timing: this one reports itself as a directory and then refuses to be aged.
    """

    def is_dir(self) -> bool:
        return True

    def stat(self, **kwargs: object) -> os.stat_result:
        if "vanished" in self.name:
            raise OSError(2, "no such file or directory", str(self))
        return super().stat(**kwargs)  # type: ignore[arg-type]


def test_sweep_skips_an_entry_whose_stat_fails(
    isolated_probe_tempdir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A directory that vanishes mid-sweep costs one entry, not the sweep.

    The sweep runs on a worker thread at the start of every probe stage and is
    wrapped in ``contextlib.suppress(OSError)``. That suppression is the whole
    safety argument for the age check: without a per-entry ``except``, the OSError
    would escape to the outer ``suppress`` and abort the loop, silently leaving
    every *later* leftover directory — each carrying a ``config.json`` with the
    probe's credentials — on disk for the rest of the run.

    The age read must also stay a skip rather than a delete: an entry whose age
    is unknown cannot be shown to be old enough, and deleting a live probe's
    directory would unlink the config another process is still using.
    """
    vanished = isolated_probe_tempdir / "vpnparser-xray-vanished"
    vanished.mkdir()
    reclaimable = isolated_probe_tempdir / "vpnparser-xray-reclaimable"
    reclaimable.mkdir()
    untouched = isolated_probe_tempdir / "keep-me"
    untouched.mkdir()
    old = time.time() - 3600
    for stale in (vanished, reclaimable):
        os.utime(stale, (old, old))

    monkeypatch.setattr(xray_probe, "Path", _FlakyProbeEntry)

    assert xray_probe._sweep_stale_probe_dirs() == 1
    # The unreadable entry is skipped, not guessed at and not deleted.
    assert vanished.exists()
    # ... and the loop kept going: the entry *after* it was still reclaimed.
    assert not reclaimable.exists()
    assert untouched.exists()


# ===================== validate_configs_xray: distinct outbound IP =====================


@pytest.mark.asyncio
async def test_distinct_ip_fails_closed_when_the_direct_ip_cannot_be_read(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An unreadable direct public IP must yield no configs at all.

    ``require_distinct_outbound_ip`` compares each probed config's exit IP with
    the runner's own. If the runner's IP is unknown, every comparison would
    silently pass — a "VPN" that merely exits through the CI datacenter, which
    is the one thing this option exists to exclude. So an exception from the
    identity probe must be reported and then fail the whole stage closed,
    before a single config is dialled.

    The "before a single config is dialled" part is the load-bearing half: the
    cheap response is to keep going with an empty reject set, and that is
    precisely the fail-open behaviour the guard rules out.
    """
    caplog.set_level(logging.WARNING)
    cfg = _make_cfg(address="93.184.216.34", port=443)

    async def _identity_unreachable(**_kwargs: object) -> str:
        raise TimeoutError("identity endpoints unreachable")

    with (
        patch(
            "src.validators.xray_probe.xray_probe_check", new_callable=AsyncMock
        ) as probe,
        patch(
            "src.validators.xray_probe.discover_public_ip",
            new=_identity_unreachable,
        ),
    ):
        result = await xray_probe.validate_configs_xray(
            [cfg],
            xray_path="/x",
            timeout=1.0,
            require_distinct_outbound_ip=True,
            probe_proxy_urls=["socks5://p1:1080"],
        )

    assert result == []
    probe.assert_not_awaited()
    # No verdict was recorded either way: the stage never judged this config, so
    # the health history must not count it as a failed probe. Asserted as exact
    # values, not `is not True` / `in (None, False)`: the unconditional
    # bookkeeping at the end of `_check_one` writes those same values on a
    # successful run, so the weak forms pass either way.
    assert cfg.xray_was_checked is False
    assert cfg.is_alive is None
    assert "Cannot determine direct public IP: TimeoutError." in caplog.text
    assert "failing closed (no configs pass)" in caplog.text


@pytest.mark.asyncio
async def test_distinct_ip_with_a_readable_direct_ip_probes_normally() -> None:
    """Just inside the same boundary: a readable direct IP is a real baseline.

    The fail-closed guard above must not fire on the normal path, or the option
    would be unusable rather than strict. Both identity lookups run — the direct
    one and one per pool proxy — and both discovered addresses end up in the
    reject set handed to the probe, which is what makes a config whose exit
    equals either of them fail rather than pass.
    """
    cfg = _make_cfg(address="93.184.216.34", port=443)
    asked: list[str | None] = []
    rejected: list[set[str]] = []

    async def _identity(*, proxy_url: str | None = None, **_kwargs: object) -> str:
        asked.append(proxy_url)
        return "203.0.113.7" if proxy_url is None else "203.0.113.8"

    async def _probe(_cfg: Config, **kwargs: object) -> float:
        rejected.append(set(kwargs["reject_outbound_ips"]))
        return 0.25

    with (
        patch("src.validators.xray_probe.discover_public_ip", new=_identity),
        patch("src.validators.xray_probe.xray_probe_check", new=_probe),
    ):
        result = await xray_probe.validate_configs_xray(
            [cfg],
            xray_path="/x",
            timeout=1.0,
            require_distinct_outbound_ip=True,
            probe_proxy_urls=["socks5://p1:1080"],
        )

    assert result == [cfg]
    assert cfg.is_alive is True
    assert asked == [None, "socks5://p1:1080"]
    assert rejected == [{"203.0.113.7"}]


@pytest.mark.parametrize(
    ("proxy_exit_ip", "min_proxy_successes", "verdict"),
    [
        # Just inside: one eligible proxy for one required success -> judged.
        ("203.0.113.8", 1, "alive"),
        # Just outside: the pool cannot be sized to satisfy the requirement,
        # so nothing is judged at all.
        ("", 1, "no-verdict"),
        ("203.0.113.8", 2, "no-verdict"),
    ],
)
@pytest.mark.asyncio
async def test_distinct_ip_pool_too_small_for_the_required_successes(
    proxy_exit_ip: str,
    min_proxy_successes: int,
    verdict: str,
) -> None:
    """An undersized pool is a pool problem, not a verdict about the config.

    Under ``require_distinct_outbound_ip`` a pool entry whose exit IP could not
    be determined is *ineligible*: probing through it cannot prove the exit
    differs from the runner's. When fewer entries are eligible than
    ``min_proxy_successes`` demands, the requirement is unreachable before any
    proxy is dialled, and the only honest outcome is "not probed".

    Recording a verdict here would be the expensive mistake: the health history
    reads a dead config as evidence against it and moves it towards a ban, so a
    transient identity-endpoint outage would retire working servers. That is why
    this branch returns before the proxy loop instead of letting it find zero
    successes and declare the config dead.
    """
    cfg = _make_cfg(address="93.184.216.34", port=443)
    dials: list[str | None] = []

    async def _identity(*, proxy_url: str | None = None, **_kwargs: object) -> str:
        return "203.0.113.7" if proxy_url is None else proxy_exit_ip

    async def _probe(_cfg: Config, **kwargs: object) -> float:
        dials.append(kwargs["dial_proxy_url"])
        return 0.25

    with (
        patch("src.validators.xray_probe.discover_public_ip", new=_identity),
        patch("src.validators.xray_probe.xray_probe_check", new=_probe),
    ):
        result = await xray_probe.validate_configs_xray(
            [cfg],
            xray_path="/x",
            timeout=1.0,
            probe_proxy_urls=["socks5://p1:1080"],
            min_proxy_successes=min_proxy_successes,
            require_distinct_outbound_ip=True,
        )

    if verdict == "alive":
        assert result == [cfg]
        assert cfg.is_alive is True
        # The requirement was reachable, so the proxy really was dialled.
        assert dials == [None, "socks5://p1:1080"]
    else:
        assert result == []
        assert cfg.xray_was_checked is False
        assert cfg.is_alive is None
        assert dials == [None], "an ineligible pool must not be dialled"


# ===================== proxy-latency baseline sanitisation =====================


@pytest.mark.parametrize(
    ("baseline", "expected_latency_ms"),
    [
        # Just inside: a real baseline is subtracted from the measurement.
        (200.0, 300.0),
        # A small but real baseline must SURVIVE the clamp, i.e. still be
        # subtracted. This row is the guard against an OVER-eager clamp
        # (`baseline <= 1.0` instead of `< 0`), which would silently discard a
        # real sub-millisecond measurement and read 500.0 here. A zero baseline
        # cannot tell the two apart at all, because `x - 0.0` and the clamp's
        # `baseline = 0.0` are the same number. The clamp's own necessity is
        # carried by the negative and non-finite rows below.
        (1.0, 499.0),
        # A negative baseline would *add* to every via-proxy latency and hand the
        # quality stage inflated numbers.
        (-250.0, 500.0),
        # Non-finite: NaN survives arithmetic, and max(nan, 1.0) is nan, so an
        # unclamped NaN would sort unpredictably and poison the median.
        (float("inf"), 500.0),
        (float("nan"), 500.0),
    ],
)
@pytest.mark.asyncio
async def test_proxy_latency_baseline_that_is_not_a_plausible_duration(
    baseline: float,
    expected_latency_ms: float,
) -> None:
    """A corrupt health baseline must fail closed to zero, not into the latency.

    ``proxy_latency_ms`` is the SOCKS pool's self-check latency, subtracted from
    a via-proxy probe so the quality stage is not slow-dropping a server for the
    free proxy in front of it. The value crosses a trust boundary — it comes from
    the pool's own history, computed by a different run — so it can be NaN, an
    infinity or simply negative.

    Every one of those breaks the stage in a different, quiet way if it reaches
    ``raw_ms - baseline``: an infinity drives the clamp to the 1 ms floor, a
    negative inflates the recording, and a NaN defeats both the clamp and the
    median sort. Zero is the only safe fallback because it leaves the raw
    measurement standing, which is what the config was actually judged on.
    """
    cfg = _make_cfg(address="93.184.216.34", port=443)

    async def _probe(_cfg: Config, **_kwargs: object) -> float:
        return 0.5

    with patch("src.validators.xray_probe.xray_probe_check", new=_probe):
        result = await xray_probe.validate_configs_xray(
            [cfg],
            xray_path="/x",
            timeout=1.0,
            probe_proxy_urls=["socks5://p1:1080"],
            probe_via_proxies=True,
            proxy_latency_ms={"socks5://p1:1080": baseline},
        )

    assert result == [cfg]
    assert cfg.latency_ms == expected_latency_ms


@pytest.mark.parametrize(
    ("baseline", "expected_latency_ms"),
    [
        (200.0, 300.0),
        # The same "do not over-clamp" row the Xray table carries, so the
        # "identical clamp" claim is checked on both sides and not only on the
        # Xray one.
        (1.0, 499.0),
        (0.0, 500.0),
        (-250.0, 500.0),
        (float("inf"), 500.0),
        (float("nan"), 500.0),
    ],
)
@pytest.mark.asyncio
async def test_singbox_proxy_latency_baseline_that_is_not_a_plausible_duration(
    monkeypatch: pytest.MonkeyPatch,
    baseline: float,
    expected_latency_ms: float,
) -> None:
    """The QUIC stage applies the same baseline clamp as the Xray stage.

    The two stages write the *same* ``latency_ms`` field and the quality stage
    reads it without knowing which probe produced it, so a clamp that exists in
    only one of them shows up as a stage-dependent slow-drop: identical servers,
    different verdicts depending on which protocol happened to carry them.
    """
    _patch_singbox_validate_prelude(monkeypatch)

    async def _probe(_cfg: Config, **_kwargs: object) -> float:
        return 0.5

    monkeypatch.setattr(sb, "singbox_probe_check", _probe)
    cfg = _make_sb_cfg()

    out = await sb.validate_configs_singbox(
        [cfg],
        singbox_path="/x",
        probe_proxy_urls=["socks5://p1:1080"],
        probe_via_proxies=True,
        proxy_latency_ms={"socks5://p1:1080": baseline},
    )

    assert out == [cfg]
    assert cfg.latency_ms == expected_latency_ms


# ===================== per-config deadlines carried across passes =====================


@pytest.mark.asyncio
async def test_singbox_per_config_deadline_is_carried_across_passes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A config re-probed in a later pass must not receive a fresh ceiling.

    ``per_config_deadlines`` is the orchestrator's map keyed by config identity,
    handed to the stage so the fresh/retry/stale passes of one list share a
    budget. It only works as a pair: the first pass *writes* an absolute
    deadline into it, and the next pass *reads* that deadline instead of minting
    a new one. If the read were dropped, a config that keeps failing would be
    granted a fresh ``per_config_timeout`` on every pass and the stage budget
    could grow to three times the configured ceiling — a runaway stage that the
    ceiling exists to prevent.

    The budgets are compared rather than the map asserted, because a map that
    was written but never read still looks correct to a ``key in deadlines``
    check.
    """
    _patch_singbox_validate_prelude(monkeypatch)
    clock = ManualClock(1000.0)
    budgets: list[float | None] = []

    async def _probe(_cfg: Config, **kwargs: object) -> None:
        budgets.append(kwargs["per_config_timeout"])
        clock.advance(2.0)

    monkeypatch.setattr(sb, "time", clock)
    monkeypatch.setattr(sb, "singbox_probe_check", _probe)

    cfg = _make_sb_cfg()
    deadlines: dict[int, float] = {}
    for _ in range(2):
        await sb.validate_configs_singbox(
            [cfg],
            singbox_path="/x",
            per_config_timeout=5.0,
            per_config_deadlines=deadlines,
        )

    assert deadlines == {id(cfg): 1005.0}
    # 5 s on the first pass, then the 3 s that is left of the *same* deadline.
    # A re-mint would report 5.0 again.
    assert budgets == pytest.approx([5.0, 3.0])


@pytest.mark.asyncio
async def test_xray_per_config_deadline_is_carried_across_passes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The Xray stage honours the same carry-over, or the two stages diverge.

    Identical mechanism and identical failure mode to the QUIC stage: an
    explicit absolute ``deadline`` already wins over ``time_budget_seconds`` for
    the stage as a whole, but the *per-config* ceiling is only shared through
    this map, so dropping the read would multiply the configured ceiling by the
    number of passes while the stage-level budget stayed fixed.
    """
    clock = ManualClock(1000.0)
    budgets: list[float | None] = []

    async def _probe(_cfg: Config, **kwargs: object) -> None:
        budgets.append(kwargs["per_config_timeout"])
        clock.advance(2.0)

    monkeypatch.setattr(xray_probe, "time", clock)
    monkeypatch.setattr(xray_probe, "xray_probe_check", _probe)

    cfg = _make_cfg(address="93.184.216.34", port=443)
    deadlines: dict[int, float] = {}
    for _ in range(2):
        await xray_probe.validate_configs_xray(
            [cfg],
            xray_path="/x",
            per_config_timeout=5.0,
            per_config_deadlines=deadlines,
        )

    assert deadlines == {id(cfg): 1005.0}
    assert budgets == pytest.approx([5.0, 3.0])


# ===================== validate_configs_xray: cancellation cleanup =====================


@pytest.mark.asyncio
async def test_xray_cancellation_during_the_early_stop_wait_reaps_probes() -> None:
    """Cancelling the stage while it waits for the early stop must reap probes.

    A runner shutdown (Ctrl-C, a job timeout) cancels the stage coroutine while
    it sits in ``asyncio.wait`` on the gather and the stop-event watcher. The
    in-flight ``_check_one`` tasks each own a probe: a real Xray child and a
    reserved port number. Without the handler's explicit ``cancel()`` plus a
    second await of both futures, they are only *requested* to stop and survive
    the stage — the child outlives the run and the port number stays in
    circulation while the process that reserved it is gone.

    So this asserts both halves: the cancellation propagates to the caller (the
    shutdown must not be swallowed), and nothing the stage started outlives it.
    """
    cfgs = [_make_cfg(address=f"93.184.216.{i}", port=443) for i in (1, 2)]
    parked = asyncio.Event()

    async def _hang(_cfg: Config, **_kwargs: object) -> float:
        parked.set()
        await asyncio.Event().wait()
        raise AssertionError("a cancelled probe must never return")

    with patch("src.validators.xray_probe.xray_probe_check", new=_hang):
        stage = asyncio.create_task(
            xray_probe.validate_configs_xray(
                cfgs, xray_path="/x", timeout=5.0, concurrency=2, max_alive=1
            )
        )
        await _cancel_parked_stage(stage, parked)


@pytest.mark.asyncio
async def test_xray_cancellation_while_awaiting_the_gather_reaps_probes() -> None:
    """The second cleanup site: cancellation after the early stop already fired.

    Once the stop event has been set and ``asyncio.wait`` has returned, the stage
    is parked on the gather itself. That is a *different* await from the one the
    previous test interrupts, and it is reached by an ordinary run, so a runner
    shutdown arriving a few milliseconds later lands here. It needs its own
    handler: the tasks were already cancelled by the preceding ``finally``, and
    a cancelled gather re-raises rather than returning its results, so without
    the handler the stage would report success for probes that never finished.

    The cancellation is delivered from inside the cancelled probe's own cleanup,
    which is the only moment the stage is provably parked on the gather.

    The hanging probe is scheduled *first* and the cap-reaching one yields a loop
    turn before it succeeds, because ``_check_one`` returns immediately once the
    stop event is set: with the order reversed the second task would exit at that
    check, never be cancelled, and the stage would simply finish — exercising
    nothing.
    """
    stuck = _make_cfg(address="93.184.216.1", port=443)
    winner = _make_cfg(address="93.184.216.2", port=443)
    entered = asyncio.Event()

    async def _probe(cfg: Config, **_kwargs: object) -> float:
        if cfg is winner:
            # One loop turn, so the hanging probe is already inside its await
            # before the stop event this config sets goes up.
            await asyncio.sleep(0)
            return 0.25
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            stage.cancel()

    with patch("src.validators.xray_probe.xray_probe_check", new=_probe):
        stage = asyncio.create_task(
            xray_probe.validate_configs_xray(
                [stuck, winner], xray_path="/x", timeout=5.0, concurrency=2, max_alive=1
            )
        )
        await _await_self_cancelled_stage(stage, entered)


@pytest.mark.asyncio
async def test_xray_cancellation_without_an_early_stop_reaps_probes() -> None:
    """With no ``max_alive`` there is no watcher, so the gather is the only wait.

    ``max_alive=0`` — the default — skips the ``done_event`` race entirely and
    awaits the gather directly. That path has its own handler for the same
    reason: the children must be cancelled and reaped, and the shutdown must
    still reach the caller instead of being reported as a finished stage that
    happened to return nothing.
    """
    cfgs = [_make_cfg(address=f"93.184.216.{i}", port=443) for i in (1, 2)]
    parked = asyncio.Event()

    async def _hang(_cfg: Config, **_kwargs: object) -> float:
        parked.set()
        await asyncio.Event().wait()
        raise AssertionError("a cancelled probe must never return")

    with patch("src.validators.xray_probe.xray_probe_check", new=_hang):
        stage = asyncio.create_task(
            xray_probe.validate_configs_xray(
                cfgs, xray_path="/x", timeout=5.0, concurrency=2
            )
        )
        await _cancel_parked_stage(stage, parked)


# ===================== validate_configs_singbox: cancellation cleanup =====================


@pytest.mark.asyncio
async def test_singbox_cancellation_during_the_early_stop_wait_reaps_probes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The QUIC stage must reap its probes on the same early-stop cancellation.

    Each ``_check_one`` here owns a sing-box child and a reserved port exactly as
    the Xray twin does, so an orphaned task is the same failure with the same
    consequence — plus a UDP tunnel left running against an operator's server
    after the pipeline reported it had stopped.
    """
    _patch_singbox_validate_prelude(monkeypatch)
    parked = asyncio.Event()

    async def _hang(_cfg: Config, **_kwargs: object) -> float:
        parked.set()
        await asyncio.Event().wait()
        raise AssertionError("a cancelled probe must never return")

    monkeypatch.setattr(sb, "singbox_probe_check", _hang)
    stage = asyncio.create_task(
        sb.validate_configs_singbox(
            [_make_sb_cfg(uuid_or_password=f"secret{i}") for i in range(2)],
            singbox_path="/x",
            concurrency=2,
            max_alive=1,
        )
    )
    await _cancel_parked_stage(stage, parked)


@pytest.mark.asyncio
async def test_singbox_cancellation_while_awaiting_the_gather_reaps_probes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cancellation at the gather itself must reap and re-raise.

    ``validate_configs_singbox`` builds its gather unconditionally and awaits it
    after the optional watcher race, so a shutdown that arrives while the probes
    are simply running (no ``max_alive``) arrives here. The handler must cancel
    the children, wait for them, and let the ``CancelledError`` reach the caller:
    a stage that returned normally on cancellation would be counted as a
    successful stage run with zero results.
    """
    _patch_singbox_validate_prelude(monkeypatch)
    parked = asyncio.Event()

    async def _hang(_cfg: Config, **_kwargs: object) -> float:
        parked.set()
        await asyncio.Event().wait()
        raise AssertionError("a cancelled probe must never return")

    monkeypatch.setattr(sb, "singbox_probe_check", _hang)
    stage = asyncio.create_task(
        sb.validate_configs_singbox(
            [_make_sb_cfg(uuid_or_password=f"secret{i}") for i in range(2)],
            singbox_path="/x",
            concurrency=2,
        )
    )
    await _cancel_parked_stage(stage, parked)


# ===================== sing-box config builder: the transport verdict =====================


def test_build_singbox_config_refuses_an_inexpressible_transport(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The sing-box builder must apply the same transport verdict as the twins.

    ``transport_verdict`` is the one decision the two output writers and the two
    probes share, so a config the Clash twin refuses can never be reported alive
    by the QUIC stage. That only holds if the builder consults it, and for these
    four protocols the question is live: hysteria2 and tuic run over QUIC and
    anytls/shadowtls carry their own TLS framing, so there is no plain-TCP stream
    for a header obfuscation to apply to. Probing the bare endpoint anyway would
    certify something a subscriber's client never dials.

    Both refusal reasons are covered because they are different bugs: an unknown
    header type is inexpressible everywhere, while an expressible one on a
    non-TCP transport is a link whose ``headerType`` the writers would drop —
    the same normalisation ``normalize_tcp_header_type`` documents.
    """
    caplog.set_level(logging.DEBUG)
    # Just outside: a header type no writer here can express.
    unknown_header = _make_sb_cfg()
    unknown_header.header_type = "wireguard"
    assert sb.build_singbox_config(unknown_header, 18080) is None

    # Just inside: the single header type this pipeline does express is kept.
    expressible = _make_sb_cfg()
    expressible.header_type = "http"
    assert sb.build_singbox_config(expressible, 18080) is not None

    # The same expressible header on a QUIC link is refused for a different
    # reason: it needs the plain-TCP transport the link denies.
    on_quic = _make_sb_cfg(network="quic")
    on_quic.header_type = "http"
    assert sb.build_singbox_config(on_quic, 18080) is None

    assert "is not expressible in the probe or in either output twin" in caplog.text
    assert "needs the plain TCP transport" in caplog.text


# ===================== the probe bodies: a cancellation during the spawn =====================


@pytest.mark.parametrize(
    ("module", "probe", "path_kwarg", "cfg"),
    [
        (
            xray_probe,
            xray_probe.xray_probe_check,
            "xray_path",
            _make_cfg(address="93.184.216.34", port=443),
        ),
        (sb, sb.singbox_probe_check, "singbox_path", _make_sb_cfg()),
    ],
    ids=["xray", "singbox"],
)
@pytest.mark.asyncio
async def test_probe_spawn_cancellation_closes_the_captured_handles(
    monkeypatch: pytest.MonkeyPatch,
    module: object,
    probe: object,
    path_kwarg: str,
    cfg: Config,
) -> None:
    """A cancellation while the child is being spawned must close the log files.

    The two output streams are opened *before* the spawn precisely so a child
    that dies at startup can be diagnosed from them. The ``OSError`` branch
    closes them again, but a cancellation — or any other non-OSError
    ``BaseException`` — takes the sibling branch. Without it the handles stay
    open until garbage collection, and on Windows that is not merely a leak: the
    ``TemporaryDirectory`` cannot unlink ``config.json``, which carries the
    server's credentials, for as long as the handle lives. The handles are
    therefore closed explicitly rather than left to a finaliser, and the
    cancellation still has to reach the caller.

    Both bodies are covered because they are separate copies of the same
    sequence: a fix applied to one twin is a fix the other does not have.
    """
    monkeypatch.setattr(
        module, "resolve_pinned_addresses", AsyncMock(return_value=["93.184.216.34"])
    )
    monkeypatch.setattr(module, "_free_local_port", lambda *a, **k: 18080)
    job = MagicMock()
    monkeypatch.setattr(module, "ProcessJob", MagicMock(return_value=job))

    created: list[str] = []

    class _RecordingDir(tempfile.TemporaryDirectory):
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(*args, **kwargs)
            created.append(self.name)

    monkeypatch.setattr(tempfile, "TemporaryDirectory", _RecordingDir)

    closed: list[tuple[object, object]] = []
    real_close = module._close_probe_logs

    def _spy(err_fh: object, out_fh: object) -> None:
        closed.append((err_fh, out_fh))
        real_close(err_fh, out_fh)

    monkeypatch.setattr(module, "_close_probe_logs", _spy)
    monkeypatch.setattr(
        asyncio,
        "create_subprocess_exec",
        AsyncMock(side_effect=asyncio.CancelledError()),
    )

    with pytest.raises(asyncio.CancelledError):
        await probe(cfg, **{path_kwarg: "/usr/bin/probe"}, startup_timeout=1.0)

    assert job.close.call_count == 1, "the job object must not outlive the spawn"
    assert len(closed) == 1, "the captured output handles must be closed explicitly"
    err_fh, out_fh = closed[0]
    assert getattr(err_fh, "closed", False)
    assert getattr(out_fh, "closed", False)
    # On Windows this is the observable consequence: with the handles closed the
    # credential-bearing config.json is removed, and with them leaked it would
    # be left behind for the rest of the run.
    assert created, "the probe never created its temp directory"
    assert not Path(created[0]).exists()


# ===================== validate_configs_singbox helpers =====================


def _patch_singbox_validate_prelude(monkeypatch: pytest.MonkeyPatch) -> None:
    """Skip the network-facing public-address filter, pass configs through."""
    monkeypatch.setattr(
        sb,
        "filter_public_configs",
        AsyncMock(side_effect=lambda configs, **kw: configs),
    )


# ===================== proxy_pool: packed lines with a comment =====================


def test_parse_proxy_candidates_stops_a_packed_line_at_a_comment_token() -> None:
    """A packed line's annotation must not be scanned for more proxies.

    ``_line_chunks`` splits a line carrying several proxies into whitespace
    tokens, so a list written as ``a:1 b:2 # rotated`` hands the scanner the
    annotation too. Everything from the ``#`` token on has to be dropped,
    because a comment routinely contains digits and colons ("# dead since
    1.2.3.4:1080") which the anchored regex would happily mint into a pool
    candidate. Every minted phantom costs a real SOCKS handshake out of the
    self-check budget, so a chatty list could crowd out the working proxies.

    The stop is at the token, not at the line: the proxies before the comment on
    the same line are still legitimate entries and must survive.
    """
    packed = "1.2.3.4:1080 5.6.7.8:1080 # dead:9.10.11.12:1080"
    assert proxy_pool.parse_proxy_candidates(packed) == [
        "socks5://1.2.3.4:1080",
        "socks5://5.6.7.8:1080",
    ]
    # Just outside the boundary: the same packed line with no comment keeps
    # every token, so the comment handling costs nothing when unused.
    assert proxy_pool.parse_proxy_candidates("1.2.3.4:1080 5.6.7.8:1080") == [
        "socks5://1.2.3.4:1080",
        "socks5://5.6.7.8:1080",
    ]
    # A comment before the first proxy yields nothing at all, rather than
    # resuming the scan after it.
    assert proxy_pool.parse_proxy_candidates("# note 1.2.3.4:1080 b:2") == []


# ===================== proxy_pool: cancellation cleanup =====================


@pytest.mark.asyncio
async def test_proxy_pool_cancellation_during_the_early_stop_wait_reaps_checks() -> (
    None
):
    """Cancelling the self-check while it races the early stop must reap it.

    ``validate_proxy_candidates`` runs every candidate lookup as its own task and
    races the gather against a watcher on the stop event. A shutdown arriving
    while it waits leaves live SOCKS handshakes behind unless the handler both
    cancels and *awaits* them — ``cancel()`` only requests cancellation, so a
    return without the second await would strand them past the stage.
    """
    parked = asyncio.Event()

    async def _hang(proxy_url: str, **_kwargs: object) -> bool:
        parked.set()
        await asyncio.Event().wait()
        raise AssertionError("a cancelled lookup must never return")

    with patch("src.validators.proxy_pool.proxy_connects", new=_hang):
        stage = asyncio.create_task(
            proxy_pool.validate_proxy_candidates(
                ["socks5://1.2.3.4:1080", "socks5://5.6.7.8:1080"],
                max_proxies=1,
                timeout=1.0,
            )
        )
        await _cancel_parked_stage(stage, parked)


@pytest.mark.asyncio
async def test_proxy_pool_cancellation_while_awaiting_the_gather_reaps_checks() -> None:
    """The second cleanup site: cancellation after the stop event already fired.

    A cancellation that arrives between ``asyncio.wait`` returning and the gather
    completing lands on the await *after* the watcher race, which needs its own
    handler: the gather has been cancelled by then, so it re-raises instead of
    returning, and the shutdown must still reach the caller rather than being
    reported as a completed self-check.

    The cancellation is delivered from inside the cancelled lookup's own
    cleanup, the only moment the pool is provably parked on the gather.

    The hanging lookup is scheduled first and the passing one yields a loop turn
    before it reports in, because ``_check`` also returns immediately once the
    stop event is set: with the order reversed the second task would exit at that
    check, never be cancelled, and the self-check would simply finish.
    """
    stuck = "socks5://1.2.3.4:1080"
    good = "socks5://5.6.7.8:1080"
    entered = asyncio.Event()

    async def _probe(proxy_url: str, **_kwargs: object) -> bool:
        if proxy_url == good:
            # One loop turn, so the hanging lookup is already inside its await
            # before the stop event this one sets goes up.
            await asyncio.sleep(0)
            return True
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            stage.cancel()

    with patch("src.validators.proxy_pool.proxy_connects", new=_probe):
        stage = asyncio.create_task(
            proxy_pool.validate_proxy_candidates(
                [stuck, good], max_proxies=1, timeout=1.0
            )
        )
        await _await_self_cancelled_stage(stage, entered)
