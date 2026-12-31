"""Regressions for the scheduler/aggregation fail-open and telemetry fixes.

One class per confirmed bug, each pinning the behaviour that was wrong:

* coherent degraded thresholds (zero-alive vs near-zero rate),
* no trend SVG when the stats history write failed,
* ``mix_whitelist_count`` honoured like ``mix_blacklist_count``,
* fail-closed dedup / sort-limit,
* proxy self-check configuration errors are not health failures
  (the pool pre-check half of that promise: test_pool_uncheckable_proxy.py),
* empty-slice publish protection independent of ``min_publish_configs`` — it
  is unconditional, and the opt-out now disables the count floor only,
* one explicit UTC format for the summary and the commit message,
* a negative output cap is not "unlimited", non-integral floats are rejected,
* the whitelist RU quota rounds instead of truncating,
* per-run LLM counters reset in a reused ``LinkParser``,
* ``verification_ttl_minutes`` documented as health-history dependent,
* same-content / empty-whitelist degeneration is visible in the summary, and
  byte identity between non-empty outputs stays informational instead of
  marking a healthy run degraded.
"""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import json
import logging
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from src.aggregator.output import _watermark_link
from src.parsers.base import Config
from src.publisher.github import PublishOutcome
from src.scheduler.context import PipelineContext, PipelineState
from src.scheduler.runner import PipelineRunner
from src.scheduler.settings import (
    Settings,
    SettingsValidationError,
    validate_settings_schema,
)
from src.scheduler.stages.aggregate import Aggregator
from src.scheduler.stages.filter import DedupFilter
from src.scheduler.stages.parse import LinkParser
from src.utils.paths import resolve_safe_output_path

UU = "11111111-1111-4111-8111-111111111111"
_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _runner(tmp_path: Path, settings_text: str, *, token: str | None = None):
    settings = tmp_path / "settings.yaml"
    settings.write_text(settings_text, encoding="utf-8")
    sources = tmp_path / "sources.json"
    sources.write_text('{"sources": []}', encoding="utf-8")
    return PipelineRunner(
        settings_path=str(settings),
        sources_path=str(sources),
        github_token=token,
    )


def _agg(settings_dict: dict[str, Any] | None = None) -> Aggregator:
    return Aggregator(
        PipelineContext(
            settings=Settings(settings_dict or {}),
            github_token=None,
            sources_path="missing.json",
        ),
    )


def _cfg(name: str, country: str | None = None) -> Config:
    return Config(
        protocol="vless",
        address=f"{name}.example",
        port=443,
        uuid_or_password=UU,
        country=country,
        raw_link=f"vless://{UU}@{name}.example:443#{name}",
    )


def _write_subscription(path: Path, links: list[str]) -> None:
    body = "\n".join([_watermark_link(), *links])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(base64.b64encode(body.encode("utf-8")))


def _summary_payload(runner: PipelineRunner) -> dict[str, Any]:
    path = runner._write_run_summary("ok")
    assert path is not None
    return json.loads(resolve_safe_output_path(path).read_text("utf-8"))


# ---------------------------------------------------------------------------
# 1. degraded detector: one coherent threshold for both collapse rules
# ---------------------------------------------------------------------------


class TestDegradedThresholds:
    @pytest.mark.parametrize(
        ("alive", "checked"),
        [
            (0, 50),
            (1, 50),  # exactly 2% — the inclusive boundary
            (1, 60),
            (1, 99),
            (2, 100),  # exactly 2% again
            (1, 4343),
        ],
    )
    def test_near_zero_rate_is_reported_from_50_checked(
        self,
        tmp_path: Path,
        alive: int,
        checked: int,
    ) -> None:
        """The rate rule used to need checked>=100, so 1-2 survivors out of
        50-99 checked configs — the shape of a dead probe pool — reported a
        healthy "ok" run."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: summary.json\n")
        r._liveness_stats = {
            "lists": {"blacklist": {"xray_alive": alive, "xray_checked": checked}},
        }
        reasons = r._degraded_reasons()
        assert len(reasons) == 1
        assert reasons[0].startswith("blacklist: ")

    @pytest.mark.parametrize(("alive", "checked"), [(1, 49), (0, 10), (2, 20)])
    def test_small_lists_are_not_alarmed(
        self,
        tmp_path: Path,
        alive: int,
        checked: int,
    ) -> None:
        """A tiny list with no survivors is a bad draw, not a dead pool."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: summary.json\n")
        r._liveness_stats = {
            "lists": {"blacklist": {"xray_alive": alive, "xray_checked": checked}},
        }
        assert r._degraded_reasons() == []

    def test_healthy_rate_is_not_reported(self, tmp_path: Path) -> None:
        r = _runner(tmp_path, "publisher:\n  status_output_file: summary.json\n")
        r._liveness_stats = {
            "lists": {"blacklist": {"xray_alive": 10, "xray_checked": 200}},
        }
        assert r._degraded_reasons() == []

    def test_mixed_xray_singbox_keeps_generic_label(self, tmp_path: Path) -> None:
        """The canonical count is xray+sing-box here, so the rate rule must not
        call it "Xray-checked" either."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: summary.json\n")
        r._liveness_stats = {
            "status": "enabled",
            "xray_enabled": True,
            "singbox_enabled": True,
            "lists": {
                "blacklist": {
                    "xray_alive": 1,
                    "xray_checked": 60,
                    "singbox_alive": 0,
                    "singbox_checked": 40,
                },
            },
        }
        assert r._degraded_reasons() == [
            "blacklist: alive rate 1/100 (1.0%) below 2% — suspected "
            "probe-infrastructure failure",
        ]


# ---------------------------------------------------------------------------
# 2. no SVG badge when the stats history write failed
# ---------------------------------------------------------------------------


class TestStatsHistoryWriteFailure:
    def test_unpersisted_history_renders_no_badge(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """``append_run_stats`` returns (history, None) when the JSON write
        failed. Rendering the SVG from that in-memory list published a badge
        that disagreed with the persisted history until a later run."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/s.json\n")
        r._liveness_stats = {
            "lists": {"blacklist": {"xray_alive": 1, "xray_checked": 2}},
        }
        rendered: list[object] = []
        monkeypatch.setattr(
            "src.scheduler.stats_history.append_run_stats",
            lambda *_a, **_k: ([{"ts": 1, "lists": {}}], None),
        )
        monkeypatch.setattr(
            "src.scheduler.stats_history.render_trend_svg",
            lambda history, path, **_k: rendered.append(path) or path,
        )
        with caplog.at_level(logging.WARNING):
            assert r._write_stats_history("ok") == []
        assert rendered == []
        assert not resolve_safe_output_path("output/alive-trend.svg").exists()
        assert "not persisted" in caplog.text

    def test_persisted_history_still_renders(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The happy path is unchanged: a confirmed write renders and returns
        both trend files."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/s.json\n")
        r._liveness_stats = {
            "lists": {"blacklist": {"xray_alive": 1, "xray_checked": 2}},
        }
        monkeypatch.setattr(
            "src.scheduler.stats_history.append_run_stats",
            lambda entry, path, **_k: ([entry], path),
        )
        files = r._write_stats_history("ok")
        assert [f.replace("\\", "/") for f in files] == [
            "output/stats-history.json",
            "output/alive-trend.svg",
        ]


# ---------------------------------------------------------------------------
# 3. mix_whitelist_count is honoured like mix_blacklist_count
# ---------------------------------------------------------------------------


class TestMixCountsUnlimited:
    def _lists(self) -> dict[str, list[Config]]:
        return {
            "blacklist": [_cfg(f"bl-{i}", "DE") for i in range(10)],
            "whitelist": [_cfg(f"wl-{i}", "RU") for i in range(10)],
        }

    def test_configured_whitelist_cap_is_honoured(self) -> None:
        """In unlimited mode the configured whitelist cap was overwritten with
        len(candidates), so the key did nothing there while the blacklist cap
        was obeyed."""
        agg = _agg(
            {
                "aggregator": {"max_configs_in_output": 0, "sort_by": "country"},
                "publisher": {"mix_blacklist_count": 4, "mix_whitelist_count": 3},
            },
        )
        result = agg._build_mixed_output(self._lists(), 0)
        assert sum(1 for c in result if c.address.startswith("bl-")) == 4
        assert sum(1 for c in result if c.address.startswith("wl-")) == 3

    def test_unconfigured_caps_take_everything(self) -> None:
        agg = _agg(
            {"aggregator": {"max_configs_in_output": 0, "sort_by": "country"}},
        )
        assert len(agg._build_mixed_output(self._lists(), 0)) == 20

    def test_no_false_short_warning_from_the_country_quota(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The per-country quota shrinks the candidate list below the source
        size; without a configured cap that is not a mix shortfall."""
        agg = _agg(
            {
                "aggregator": {
                    "max_configs_in_output": 0,
                    "max_per_country": 4,
                    "sort_by": "country",
                },
            },
        )
        with caplog.at_level(logging.WARNING):
            result = agg._build_mixed_output(self._lists(), 0)
        # 4 DE (quota applies) + 10 RU (the balance runs without the quota)
        assert sum(1 for c in result if c.address.startswith("bl-")) == 4
        assert "short on" not in caplog.text

    def test_configured_cap_shortfall_still_warns(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        agg = _agg(
            {
                "aggregator": {"max_configs_in_output": 0, "sort_by": "country"},
                "publisher": {"mix_whitelist_count": 99},
            },
        )
        with caplog.at_level(logging.WARNING):
            agg._build_mixed_output(self._lists(), 0)
        assert "short on whitelist" in caplog.text


# ---------------------------------------------------------------------------
# 4. fail-closed dedup / sort-limit
# ---------------------------------------------------------------------------


class TestFailClosedAggregation:
    def test_dedup_import_error_drops_everything(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import src.aggregator.merger as merger_mod

        monkeypatch.delattr(merger_mod, "deduplicate", raising=False)
        assert DedupFilter.dedup_only([_cfg("a"), _cfg("a")]) == []

    def test_dedup_internal_error_drops_everything(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import src.aggregator.merger as merger_mod

        def _boom(*_args: object, **_kwargs: object) -> list[Config]:
            raise RuntimeError("dedup boom")

        monkeypatch.setattr(merger_mod, "deduplicate", _boom)
        assert DedupFilter.dedup_only([_cfg("a"), _cfg("b")]) == []

    def test_sort_limit_failure_drops_everything(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        agg = _agg({"aggregator": {"max_configs_in_output": 10}})

        def _boom(*_args: object, **_kwargs: object) -> list[Config]:
            raise RuntimeError("balancer boom")

        monkeypatch.setattr(agg, "_country_balanced_limit", _boom)
        assert agg._sort_and_limit([_cfg("a"), _cfg("b")]) == []

    def test_failed_split_output_is_withheld_from_publish(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """End to end: a split that sorted to nothing goes through the empty
        placeholder, is recorded as empty, and the publish plan withholds it so
        the last working published file survives."""
        r = _runner(
            tmp_path,
            "publisher:\n"
            "  output_file: output/subscription.txt\n"
            "  min_publish_configs: 1\n"
            "  split_output_files:\n"
            "    blacklist: output/subscription-blacklist.txt\n",
        )
        monkeypatch.setattr(r, "_sort_and_limit", lambda _configs: [])
        split_file = "output/subscription-blacklist.txt"
        combined = "output/subscription.txt"
        live = _cfg("live")
        _write_subscription(
            resolve_safe_output_path(combined),
            [live.raw_link],
        )
        r._write_empty_output(split_file)
        r._record_output_stats("combined", combined, [live])
        r._record_output_stats("blacklist", split_file, [])

        plan = r._make_publish_plan(
            [combined, split_file],
            combined,
            combined_count=1,
        )
        assert plan.paths == [combined]
        assert plan.withheld == [split_file]


# ---------------------------------------------------------------------------
# 5. proxy self-check configuration errors are not health failures
#
# The pre-check half of the same promise — an uncheckable entry is not a pool
# death, is not handed probe traffic, and does not spend the rebuild budget —
# lives in tests/test_pool_uncheckable_proxy.py, which owns that contract.
# ---------------------------------------------------------------------------


class TestProxyPoolConfigErrors:
    async def test_malformed_url_is_not_a_dead_proxy(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        from src.validators import proxy_pool
        from src.validators.proxy_health import ProxyHealthHistory

        history = ProxyHealthHistory()
        url = "socks5://"
        with pytest.raises(proxy_pool.ProxyPoolConfigError):
            await proxy_pool.proxy_connects(url)
        with caplog.at_level(logging.ERROR):
            alive = await proxy_pool.validate_proxy_candidates(
                [url],
                max_proxies=5,
                history=history,
            )
        assert alive == []
        # No verdict at all: the proxy must not be banned for a config typo.
        assert history.records == {}
        assert "not counted as a health failure" in caplog.text
        assert "could not attempt 1 of 1 candidate" in caplog.text

    async def test_missing_probe_library_is_a_config_error(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from src.validators import proxy_pool

        # A None entry in sys.modules makes the import raise ImportError.
        monkeypatch.setitem(sys.modules, "python_socks.async_.asyncio", None)
        with pytest.raises(proxy_pool.ProxyPoolConfigError) as excinfo:
            await proxy_pool.proxy_connects("socks5://1.2.3.4:1080")
        assert "python-socks" in str(excinfo.value)

    async def test_dead_proxy_still_records_a_health_failure(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Ban semantics unchanged: a proxy that refuses the connection is an
        ordinary failure."""
        import python_socks.async_.asyncio as psi

        from src.validators import proxy_pool
        from src.validators.proxy_health import ProxyHealthHistory

        class _Nope:
            async def connect(self, **_kwargs: object) -> None:
                raise OSError("dead")

        monkeypatch.setattr(psi.Proxy, "from_url", staticmethod(lambda _url: _Nope()))
        history = ProxyHealthHistory()
        url = "socks5://1.2.3.4:1080"
        assert await proxy_pool.validate_proxy_candidates([url], history=history) == []
        assert history.records[url]["consecutive_failures"] == 1

    async def test_pool_precheck_does_not_ban_on_a_config_error(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The liveness pre-check reads the same verdict. A configuration error
        must not land in the health history as a death."""
        from src.scheduler.stages.liveness import LivenessValidator
        from src.validators import proxy_pool
        from src.validators.proxy_health import ProxyHealthHistory

        history = ProxyHealthHistory()

        async def _boom(proxy_url: str, **_kwargs: object) -> bool:
            raise proxy_pool.ProxyPoolConfigError(f"{proxy_url}: bad url")

        monkeypatch.setattr("src.validators.proxy_pool.proxy_connects", _boom)
        validator = LivenessValidator(
            PipelineContext(
                settings=Settings(
                    {"validator": {"proxy_pool": {"enabled": True}}},
                ),
                github_token=None,
                sources_path="missing.json",
            ),
        )
        validator._proxy_health_history = history
        with caplog.at_level(logging.ERROR):
            await validator._ensure_proxy_pool_available(
                "blacklist", ["socks5://p1:1080"]
            )
        assert history.records == {}
        assert "could not attempt 1/1 proxies" in caplog.text


# 6. empty-slice protection independent of the count floor
# ---------------------------------------------------------------------------


class TestEmptySliceProtection:
    def test_count_floor_opt_out_still_protects_empty_slices(
        self,
        tmp_path: Path,
    ) -> None:
        """``min_publish_configs: 0`` disables the COUNT floor. It must not
        disable the guard that stops a watermark-only slice from overwriting a
        working published file."""
        r = _runner(
            tmp_path,
            "publisher:\n"
            "  output_file: output/subscription.txt\n"
            "  min_publish_configs: 0\n"
            "  split_output_files:\n"
            "    blacklist: output/subscription-blacklist.txt\n"
            "    whitelist: output/subscription-whitelist.txt\n",
        )
        live = _cfg("live")
        combined = "output/subscription.txt"
        blacklist = "output/subscription-blacklist.txt"
        whitelist = "output/subscription-whitelist.txt"
        for path in (combined, blacklist):
            _write_subscription(resolve_safe_output_path(path), [live.raw_link])
        # The whitelist list came back empty: watermark-only placeholder.
        r._write_empty_output(whitelist)
        r._record_output_stats("combined", combined, [live])
        r._record_output_stats("blacklist", blacklist, [live])
        r._record_output_stats("whitelist", whitelist, [])

        plan = r._make_publish_plan(
            [combined, blacklist, whitelist],
            combined,
            combined_count=1,
        )
        assert plan.paths == [combined, blacklist]
        assert plan.withheld == [whitelist]

    def test_count_floor_opt_out_still_protects_an_empty_mix(
        self,
        tmp_path: Path,
    ) -> None:
        """The mix output is guarded exactly like a split."""
        r = _runner(
            tmp_path,
            "publisher:\n"
            "  output_file: output/subscription.txt\n"
            "  min_publish_configs: 0\n"
            "  mix_output_file: output/subscription-mix.txt\n",
        )
        live = _cfg("live")
        combined = "output/subscription.txt"
        mix = "output/subscription-mix.txt"
        _write_subscription(resolve_safe_output_path(combined), [live.raw_link])
        r._write_empty_output(mix)
        r._record_output_stats("combined", combined, [live])
        r._record_output_stats("mix", mix, [])

        plan = r._make_publish_plan([combined, mix], combined, combined_count=1)
        assert plan.paths == [combined]
        assert plan.withheld == [mix]

    def test_fully_empty_run_withholds_every_placeholder(
        self,
        tmp_path: Path,
    ) -> None:
        """A fully empty run publishes no placeholder, whatever the floor says.

        Every artifact of an empty run is a watermark by construction, so the
        opt-out cannot mean "replace the live subscription with placeholders":
        there is nothing in the run worth publishing and a working file is
        being thrown away. Metadata still goes out.
        """
        r = _runner(
            tmp_path,
            "publisher:\n"
            "  output_file: output/subscription.txt\n"
            "  min_publish_configs: 0\n"
            "  status_output_file: output/run-summary.json\n"
            "  mix_output_file: output/subscription-mix.txt\n"
            "  split_output_files:\n"
            "    blacklist: output/subscription-blacklist.txt\n",
        )
        combined = "output/subscription.txt"
        split = "output/subscription-blacklist.txt"
        mix = "output/subscription-mix.txt"
        summary = "output/run-summary.json"
        for path in (combined, split, mix):
            r._write_empty_output(path)
        r._record_output_stats("combined", combined, [])
        r._record_output_stats("blacklist", split, [])
        r._record_output_stats("mix", mix, [])
        # The summary is written and read back by _make_publish_plan's validator.
        _write_subscription(resolve_safe_output_path(summary), [_cfg("s").raw_link])
        r._write_run_summary("no_sources")

        plan = r._make_publish_plan(
            [combined, split, mix, summary],
            combined,
            combined_count=0,
        )
        assert plan.paths == [summary]
        assert sorted(plan.withheld) == sorted([combined, split, mix])
        assert plan.invalid == []

    def test_watermark_only_combined_is_withheld_without_the_empty_marker(
        self,
        tmp_path: Path,
    ) -> None:
        """A fail-closed dedup/sort that empties the combined is still caught.

        The combined is then written through the NORMAL writer, so it is
        non-empty on disk and is not in the recorded empty-output set: only
        reading the file back reveals that it holds nothing but the watermark.
        Publishing it would retire a working subscription on a run that merely
        had a broken aggregate stage.
        """
        r = _runner(
            tmp_path,
            "publisher:\n"
            "  output_file: output/subscription.txt\n"
            "  min_publish_configs: 0\n",
        )
        combined = "output/subscription.txt"
        # Exactly what write_subscription([]) leaves behind.
        path = resolve_safe_output_path(combined)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(base64.b64encode(_watermark_link().encode("utf-8")))
        r._record_output_stats("combined", combined, [])
        assert r._empty_output_files == set()

        plan = r._make_publish_plan([combined], combined, combined_count=1)
        assert plan.paths == []
        assert plan.withheld == [combined]

    def test_populated_combined_still_publishes_with_the_floor_disabled(
        self,
        tmp_path: Path,
    ) -> None:
        """The opt-out is not a publish ban: a populated combined goes out."""
        r = _runner(
            tmp_path,
            "publisher:\n"
            "  output_file: output/subscription.txt\n"
            "  min_publish_configs: 0\n",
        )
        live = _cfg("live")
        combined = "output/subscription.txt"
        _write_subscription(resolve_safe_output_path(combined), [live.raw_link])
        r._record_output_stats("combined", combined, [live])

        plan = r._make_publish_plan([combined], combined, combined_count=1)
        assert plan.paths == [combined]
        assert plan.withheld == []

    def test_empty_clash_twin_is_withheld_too(self, tmp_path: Path) -> None:
        """A `proxies: []` document is the Clash twin's placeholder shape.

        The empty-run writer leaves exactly that behind, and handing it to the
        publisher would replace a working published twin with an empty one.
        """
        r = _runner(
            tmp_path,
            "publisher:\n"
            "  output_file: output/subscription.txt\n"
            "  min_publish_configs: 0\n"
            "  clash_output_file: output/subscription-clash.yaml\n",
        )
        live = _cfg("live")
        combined = "output/subscription.txt"
        clash = "output/subscription-clash.yaml"
        _write_subscription(resolve_safe_output_path(combined), [live.raw_link])
        path = resolve_safe_output_path(clash)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("proxies: []\n", encoding="utf-8")
        r._record_output_stats("combined", combined, [live])
        r._record_output_stats("clash", clash, [])

        plan = r._make_publish_plan([combined, clash], combined, combined_count=1)
        assert plan.paths == [combined]
        assert plan.withheld == [clash]

    @pytest.mark.parametrize(
        ("name", "body", "expected"),
        [
            # Readable and provably empty.
            ("empty.txt", "", 0),
            ("blank.txt", "   \n", 0),
            # Readable and provably NOT empty: a watermark-only body, and a
            # body with one real link. Both are base64 like the real artifact.
            ("watermark.txt", base64.b64encode(_watermark_link().encode()).decode(), 0),
            (
                "populated.txt",
                base64.b64encode(
                    f"{_watermark_link()}\n{_cfg('live').raw_link}".encode()
                ).decode(),
                1,
            ),
            # Unreadable / undecodable: NOT zero, so this helper never mistakes a
            # broken file for a placeholder (the validator rejects those).
            ("missing.txt", None, None),
            ("garbage.txt", "not base64 at all !!", None),
            ("plain.txt", "vless://x@example:443#a", None),
            ("metadata.json", '{"status": "ok"}', None),
        ],
    )
    def test_publishable_link_count_reads_the_file(
        self,
        tmp_path: Path,
        name: str,
        body: str | None,
        expected: int | None,
    ) -> None:
        r = _runner(tmp_path, "publisher:\n  output_file: output/sub.txt\n")
        path = resolve_safe_output_path(f"output/{name}")
        path.parent.mkdir(parents=True, exist_ok=True)
        if body is not None:
            path.write_text(body, encoding="utf-8")
        count = r._publishable_link_count(f"output/{name}")
        if expected is None:
            assert count is None
            assert r._holds_no_publishable_config(f"output/{name}") is False
        else:
            assert count == expected
            assert r._holds_no_publishable_config(f"output/{name}") is (expected == 0)

    def test_clash_link_count_reads_the_yaml_proxies_list(self, tmp_path: Path) -> None:
        r = _runner(
            tmp_path,
            "publisher:\n"
            "  output_file: output/subscription.txt\n"
            "  clash_output_file: output/clash.yaml\n",
        )
        path = resolve_safe_output_path("output/clash.yaml")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("proxies: []\n", encoding="utf-8")
        assert r._publishable_link_count("output/clash.yaml") == 0
        path.write_text("proxies:\n  - name: a\n", encoding="utf-8")
        assert r._publishable_link_count("output/clash.yaml") == 1
        # Not a mapping document at all: no proxies list to read.
        path.write_text("- just\n- a list\n", encoding="utf-8")
        assert r._publishable_link_count("output/clash.yaml") is None
        # Undecodable YAML is the validator's business, not a placeholder.
        path.write_text("proxies: [unclosed\n", encoding="utf-8")
        assert r._publishable_link_count("output/clash.yaml") is None

    @pytest.mark.asyncio
    async def test_fast_track_withholds_one_emptied_list(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The hourly fast-track, on a pool that is only partly alive.

        Fast-track reads the last PUBLISHED split files and rewrites the same
        outputs, so a list that has died since the last run leaves its own file
        as a watermark placeholder while the surviving list and the combined
        are healthy. With ``min_publish_configs: 0`` the emptied list must
        still be withheld: the count floor is off, but publishing a placeholder
        over that list's working published file is a regression regardless of
        how many configs the *other* list has.
        """
        monkeypatch.setattr(
            "src.utils.paths._find_project_root",
            lambda anchor="pyproject.toml": tmp_path,
        )
        # Inside output/, or the publish allowlist rejects the split paths and
        # clears the whole plan — which would hide what is under test.
        published_bl = resolve_safe_output_path("output/subscription-blacklist.txt")
        published_wl = resolve_safe_output_path("output/subscription-whitelist.txt")
        _write_subscription(
            published_bl, [_cfg("alive1").raw_link, _cfg("alive2").raw_link]
        )
        _write_subscription(published_wl, [_cfg("dead1").raw_link])
        settings = tmp_path / "settings.yaml"
        settings.write_text(
            "validator:\n"
            "  allowed_countries: []\n"
            "aggregator:\n"
            "  max_configs_in_output: 100\n"
            "publisher:\n"
            "  min_publish_configs: 0\n"
            "  output_file: output/combined.txt\n"
            "  status_output_file: output/run-summary.json\n"
            "  owner: owner\n"
            "  repo: repo\n"
            "  split_output_files:\n"
            "    blacklist: output/subscription-blacklist.txt\n"
            "    whitelist: output/subscription-whitelist.txt\n",
            encoding="utf-8",
        )
        sources = tmp_path / "sources.json"
        sources.write_text('{"sources": []}', encoding="utf-8")
        r = PipelineRunner(
            settings_path=str(settings),
            sources_path=str(sources),
            github_token="t" * 40,
        )

        # The whitelist's only config died since the last run; the blacklist
        # is healthy. A mix, not a total wipe: the run is NOT an empty run.
        async def revalidate(
            data: dict[str, list[Config]],
        ) -> dict[str, list[Config]]:
            return {
                name: (
                    [dataclasses.replace(cfg, is_alive=False) for cfg in configs]
                    if name == "whitelist"
                    else configs
                )
                for name, configs in data.items()
            }

        monkeypatch.setattr(r, "_validate_liveness_by_list", revalidate)
        monkeypatch.setattr(r, "_apply_quality_filters", lambda data: data)

        # The REAL publish path, so the outcome (and therefore the summary) is
        # the one production builds: a publisher that never opens plus the
        # documented per-file ``_publish`` patch surface.
        async def no_publisher(_stack: object) -> None:
            return None

        published_paths: list[str] = []

        async def fake_publish(output_file: str, repo_path: str | None = None) -> bool:
            published_paths.append(str(repo_path or output_file))
            return True

        monkeypatch.setattr(r, "_enter_shared_publisher", no_publisher)
        monkeypatch.setattr(r, "_publish", fake_publish)

        count = await r.rerun_published(
            output_file="output/combined.txt",
            publish=True,
        )
        assert count == 2
        # The emptied list's placeholder was still written locally...
        assert published_wl.exists()
        # ...and the healthy artifacts are published.
        assert any("combined.txt" in path for path in published_paths)
        assert any("subscription-blacklist.txt" in path for path in published_paths)
        # ...while the placeholder is not, and the run summary says exactly
        # that, naming the file it held back.
        assert not any("subscription-whitelist.txt" in path for path in published_paths)
        summary = json.loads(
            resolve_safe_output_path("output/run-summary.json").read_text("utf-8")
        )
        assert summary["outputs"]["combined"]["count"] == 2
        assert summary["outputs"]["whitelist"]["count"] == 0
        assert summary["publish"]["withheld"] == [
            "output/subscription-whitelist.txt",
        ]
        # Withholding is a normal outcome, not a failure: the exit code stays 0.
        assert summary["publish"]["failed"] is False
        assert summary["status"] == "ok"

    def test_a_ledger_like_reload_of_the_plan_is_stable(self, tmp_path: Path) -> None:
        """Building the plan twice must give the same verdict.

        The plan reads every subscription file back, so it is not a pure
        function of the stats dict; an operator re-planning (or a retried
        publish) must not see a placeholder become publishable and back.
        """
        r = _runner(
            tmp_path,
            "publisher:\n"
            "  output_file: output/subscription.txt\n"
            "  min_publish_configs: 0\n",
        )
        combined = "output/subscription.txt"
        r._write_empty_output(combined)
        r._record_output_stats("combined", combined, [])

        first = r._make_publish_plan([combined], combined, combined_count=0)
        second = r._make_publish_plan([combined], combined, combined_count=0)
        assert first.paths == second.paths == []
        assert first.withheld == second.withheld == [combined]

    def test_publishable_link_count_falls_back_for_an_unsafe_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A ``..``-spelled path is still read, rather than crashing the plan.

        The safe resolver refuses a traversal component, so the helper falls
        back to a plain path lookup — the publish plan must not raise on an
        awkward spelling of a real output path.
        """
        r = _runner(tmp_path, "publisher:\n  output_file: output/sub.txt\n")
        monkeypatch.chdir(tmp_path)
        (tmp_path / "output").mkdir(exist_ok=True)
        (tmp_path / "outside.txt").write_text("c3Vic2NyaXB0aW9u\n", encoding="utf-8")
        # Decodes to a body with no link: zero publishable configs.
        assert r._publishable_link_count("output/../outside.txt") == 0
        (tmp_path / "outside.txt").write_text("not base64 !!", encoding="utf-8")
        assert r._publishable_link_count("output/../outside.txt") is None


# ---------------------------------------------------------------------------
# 7. one explicit UTC format for the summary and the commit message
# ---------------------------------------------------------------------------


class _FixedTime:
    """Stands in for the runner's ``time`` module with a frozen UTC clock."""

    def __init__(self) -> None:
        self.gmtime_calls = 0

    def gmtime(self, *_args: object) -> time.struct_time:
        self.gmtime_calls += 1
        return time.struct_time((2026, 1, 2, 3, 4, 5, 4, 2, 0))

    @staticmethod
    def strftime(fmt: str, struct: object = None) -> str:
        return time.strftime(fmt, struct)  # type: ignore[arg-type]

    @staticmethod
    def monotonic() -> float:
        return 0.0


def test_run_summary_timestamp_is_utc(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    r = _runner(tmp_path, "publisher:\n  status_output_file: output/summary.json\n")
    fake = _FixedTime()
    monkeypatch.setattr("src.scheduler.runner.time", fake)
    assert _summary_payload(r)["generated_at"] == "2026-01-02T03:04:05Z"
    assert fake.gmtime_calls >= 1


def test_commit_message_timestamp_uses_the_same_utc_clock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The commit message used localtime next to a UTC summary, so the same
    run's files carried two different clocks."""
    r = _runner(
        tmp_path,
        "publisher:\n"
        "  owner: o\n"
        "  repo: r\n"
        "  min_publish_configs: 0\n"
        "  commit_message: 'auto-update [{timestamp}]'\n",
        token="t",
    )
    monkeypatch.setattr("src.scheduler.runner.time", _FixedTime())
    combined = "output/subscription.txt"
    live = _cfg("live")
    _write_subscription(resolve_safe_output_path(combined), [live.raw_link])
    r._record_output_stats("combined", combined, [live])
    captured: dict[str, str] = {}

    class _Publisher:
        async def publish_files(
            self,
            files: dict[str, str],
            message: str,
            **_kwargs: object,
        ) -> PublishOutcome:
            captured["message"] = message
            return PublishOutcome(
                requested=True,
                succeeded=True,
                changed=list(files),
                published=list(files),
            )

    async def _enter(_stack: object) -> _Publisher:
        return _Publisher()

    monkeypatch.setattr(r, "_enter_shared_publisher", _enter)
    plan = r._make_publish_plan([combined], combined, combined_count=1)
    assert asyncio.run(
        r._publish_files([combined], combined_output_file=combined, plan=plan),
    )
    assert captured["message"] == "auto-update [2026-01-02 03:04:05 UTC]"


# ---------------------------------------------------------------------------
# 8. negative output cap and non-integral floats
# ---------------------------------------------------------------------------


class TestSettingsIntegerKeys:
    @pytest.mark.parametrize(
        "data",
        [
            {"aggregator": {"max_configs_in_output": -1}},
            {"aggregator": {"max_configs_in_output": 1.5}},
            {"publisher": {"min_publish_configs": -7}},
            {"validator": {"xray_concurrency": 2.5}},
        ],
    )
    def test_invalid_integer_keys_are_rejected(self, data: dict[str, Any]) -> None:
        with pytest.raises(SettingsValidationError):
            validate_settings_schema(data)

    @pytest.mark.parametrize(
        "data",
        [
            {"aggregator": {"max_configs_in_output": 0}},
            {"aggregator": {"max_configs_in_output": 300.0}},
            # Fractional values stay legal for keys read with as_float.
            {"validator": {"singbox_startup_timeout_seconds": 6.5}},
            {"quality": {"source_bad_alive_rate": 0.02}},
        ],
    )
    def test_valid_keys_are_accepted(self, data: dict[str, Any]) -> None:
        assert validate_settings_schema(data) == data

    def test_as_int_falls_back_instead_of_truncating(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        with caplog.at_level(logging.WARNING):
            assert Settings.as_int(1.9, 7) == 7
        assert "fractional value" in caplog.text

    def test_negative_cap_falls_back_to_the_default(self, tmp_path: Path) -> None:
        r = _runner(tmp_path, "aggregator:\n  max_configs_in_output: -1\n")
        assert r._max_configs() == 500
        stage = _agg({"aggregator": {"max_configs_in_output": -1}})
        assert stage._max_configs() == 500

    def test_key_sets_stay_consistent(self) -> None:
        from src.scheduler import settings as settings_module

        assert settings_module._INTEGER_NUMBER_KEYS <= settings_module._NUMBER_KEYS
        assert (
            settings_module._NON_NEGATIVE_INTEGER_KEYS
            <= settings_module._INTEGER_NUMBER_KEYS
        )


# ---------------------------------------------------------------------------
# 9. the whitelist RU quota rounds instead of truncating
# ---------------------------------------------------------------------------


class TestWhitelistQuotaRounding:
    def _agg(self) -> Aggregator:
        return _agg(
            {
                "validator": {
                    "whitelist_ru_ratio": 0.8,
                    "whitelist_eu_countries": ["DE"],
                },
            },
        )

    def test_minority_share_rounds_and_total_stays_exact(self) -> None:
        """int(7 * 0.8) asked for 5 RU / 2 EU where the configured share is
        5.6 / 1.4; the two quotas must still add up to max_total."""
        ru = [_cfg(f"ru-{i}", "RU") for i in range(20)]
        eu = [_cfg(f"de-{i}", "DE") for i in range(20)]
        result = self._agg()._whitelist_balance(ru + eu, 7)
        assert len(result) == 7
        assert sum(1 for c in result if c.country == "RU") == 6
        assert sum(1 for c in result if c.country == "DE") == 1

    def test_exact_ratio_is_unchanged(self) -> None:
        ru = [_cfg(f"ru-{i}", "RU") for i in range(300)]
        eu = [_cfg(f"de-{i}", "DE") for i in range(100)]
        result = self._agg()._whitelist_balance(ru + eu, 300)
        assert sum(1 for c in result if c.country == "RU") == 240
        assert sum(1 for c in result if c.country == "DE") == 60


# ---------------------------------------------------------------------------
# 10. per-run LLM counters reset in a reused LinkParser
# ---------------------------------------------------------------------------


class TestLlmCountersReset:
    async def test_counters_reset_between_runs(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        context = PipelineContext(
            settings=Settings({"llm": {"max_calls_per_run": 1}}),
            github_token=None,
            sources_path="missing.json",
        )
        parser = LinkParser(context)
        parser._llm_calls_made = 1
        parser._llm_calls_per_source = {"src": 1}
        seen: list[tuple[int, int]] = []

        async def _parse(
            self: LinkParser,
            _results: list[Any],
        ) -> dict[str, list[Config]]:
            seen.append((self._llm_calls_made, len(self._llm_calls_per_source)))
            return {}

        monkeypatch.setattr(LinkParser, "parse_all_by_list", _parse)
        await parser.run(PipelineState(sources=[]))
        assert seen == [(0, 0)]
        assert parser._llm_calls_made == 0
        assert parser._llm_calls_per_source == {}


# ---------------------------------------------------------------------------
# 11. verification_ttl_minutes depends on the health history
# ---------------------------------------------------------------------------


class TestTtlDocumentation:
    def test_readme_documents_the_health_history_dependency(self) -> None:
        readme = (_ROOT / "README.md").read_text(encoding="utf-8")
        row = next(
            line
            for line in readme.splitlines()
            if line.startswith("|") and "`verification_ttl_minutes`" in line
        )
        assert "health_history_enabled" in row

    def test_settings_yaml_documents_the_health_history_dependency(self) -> None:
        lines = (
            (_ROOT / "config" / "settings.yaml")
            .read_text(
                encoding="utf-8",
            )
            .splitlines()
        )
        index = next(
            i for i, line in enumerate(lines) if "verification_ttl_minutes:" in line
        )
        # The contiguous comment block directly above the key.
        block: list[str] = []
        cursor = index - 1
        while cursor >= 0 and lines[cursor].strip().startswith("#"):
            block.append(lines[cursor])
            cursor -= 1
        assert any("health_history_enabled" in line for line in block)


# ---------------------------------------------------------------------------
# 12. same-content / empty-whitelist degeneration is visible; byte identity
#     between non-empty outputs is informational, not degradation
# ---------------------------------------------------------------------------


class TestDegenerationSignal:
    def test_identical_outputs_and_empty_whitelist_are_reported(
        self,
        tmp_path: Path,
    ) -> None:
        """combined == blacklist == mix, whitelist empty: every count still
        looks healthy, so the degeneration has to be named."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/summary.json\n")
        live = _cfg("live")
        combined = "output/subscription.txt"
        blacklist = "output/subscription-blacklist.txt"
        mix = "output/subscription-mix.txt"
        whitelist = "output/subscription-whitelist.txt"
        for path in (combined, blacklist, mix):
            _write_subscription(resolve_safe_output_path(path), [live.raw_link])
        r._write_empty_output(whitelist)
        r._record_output_stats("combined", combined, [live])
        r._record_output_stats("blacklist", blacklist, [live])
        r._record_output_stats("mix", mix, [live])
        r._record_output_stats("whitelist", whitelist, [])

        payload = _summary_payload(r)
        assert payload["degraded"] is True
        joined = "\n".join(payload["degraded_reasons"])
        assert "byte-identical" in joined
        assert "whitelist: output slice is empty" in joined
        group = next(g for g in payload["same_content_outputs"] if combined in g)
        assert blacklist in group
        assert mix in group

    def test_primary_collapse_names_the_empty_contributor(
        self,
        tmp_path: Path,
    ) -> None:
        """The byte-identical reason must say WHY the three primaries are one
        file: the list that produced nothing is the cause, and it is named."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/summary.json\n")
        live = _cfg("live")
        combined = "output/subscription.txt"
        for path in (combined, "output/subscription-blacklist.txt"):
            _write_subscription(resolve_safe_output_path(path), [live.raw_link])
        _write_subscription(
            resolve_safe_output_path("output/subscription-mix.txt"),
            [live.raw_link],
        )
        r._write_empty_output("output/subscription-whitelist.txt")
        r._record_output_stats("combined", combined, [live])
        r._record_output_stats("blacklist", "output/subscription-blacklist.txt", [live])
        r._record_output_stats("mix", "output/subscription-mix.txt", [live])
        r._record_output_stats(
            "whitelist",
            "output/subscription-whitelist.txt",
            [],
        )

        identical = [
            reason for reason in r._degraded_reasons() if "byte-identical" in reason
        ]
        assert len(identical) == 1
        assert "whitelist produced nothing" in identical[0]
        assert "a list has stopped contributing" in identical[0]

    def test_identical_non_empty_cross_list_outputs_are_informational(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The live false positive: ONE alive config reached both the blacklist
        split and its US location file, so the two files hold the same bytes.
        Counts are 1 and 1 — neither list stopped contributing, and a good run
        must not carry `degraded`."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/summary.json\n")
        live = _cfg("live", "US")
        other = _cfg("other", "DE")
        combined = "output/subscription.txt"
        blacklist = "output/subscription-blacklist.txt"
        location_us = "output/locations/subscription-US.txt"
        # The combined output holds more than the blacklist, so the only
        # identical pair is the blacklist split against its US location file.
        _write_subscription(
            resolve_safe_output_path(combined),
            [live.raw_link, other.raw_link],
        )
        for path in (blacklist, location_us):
            _write_subscription(resolve_safe_output_path(path), [live.raw_link])
        r._record_output_stats("combined", combined, [live, other])
        r._record_output_stats("blacklist", blacklist, [live])
        r._record_output_stats("location_us", location_us, [live])

        with caplog.at_level(logging.INFO, logger="src.scheduler.runner"):
            payload = _summary_payload(r)
        assert "degraded" not in payload
        assert r._degraded_reasons() == []
        (group,) = payload["same_content_outputs"]
        assert set(group) == {blacklist, location_us}
        # The counts ship with the paths: this is what an operator reads to see
        # a one-config coincidence instead of a duplicated list.
        assert payload["same_content_counts"] == dict.fromkeys(group, 1)
        assert "informational only" in caplog.text
        assert f"{location_us} (1 config)" in caplog.text

    def test_identical_primary_outputs_with_healthy_lists_are_informational(
        self,
        tmp_path: Path,
    ) -> None:
        """combined == mix with both lists populated: the mix legitimately
        repeats the combined content. Nothing stopped contributing."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/summary.json\n")
        first = _cfg("first")
        second = _cfg("second")
        combined = "output/subscription.txt"
        mix = "output/subscription-mix.txt"
        blacklist = "output/subscription-blacklist.txt"
        whitelist = "output/subscription-whitelist.txt"
        for path in (combined, mix):
            _write_subscription(
                resolve_safe_output_path(path),
                [first.raw_link, second.raw_link],
            )
        _write_subscription(
            resolve_safe_output_path(blacklist),
            [first.raw_link],
        )
        _write_subscription(
            resolve_safe_output_path(whitelist),
            [second.raw_link],
        )
        r._record_output_stats("combined", combined, [first, second])
        r._record_output_stats("mix", mix, [first, second])
        r._record_output_stats("blacklist", blacklist, [first])
        r._record_output_stats("whitelist", whitelist, [second])

        payload = _summary_payload(r)
        assert "degraded" not in payload
        (group,) = payload["same_content_outputs"]
        assert set(group) == {combined, mix}
        assert payload["same_content_counts"] == {combined: 2, mix: 2}

    def test_empty_slice_duplicated_onto_a_populated_output_is_degraded(
        self,
        tmp_path: Path,
    ) -> None:
        """A split recorded with 0 configs whose file still holds the populated
        location file's bytes: the empty contributor is duplicated onto real
        output, which no healthy run can produce."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/summary.json\n")
        live = _cfg("live", "US")
        combined = "output/subscription.txt"
        whitelist = "output/subscription-whitelist.txt"
        location_us = "output/locations/subscription-US.txt"
        _write_subscription(resolve_safe_output_path(combined), [live.raw_link])
        # Written with the location file's bytes: an emptied slice that was
        # never emptied (failed write, stale copy) instead of the watermark.
        for path in (whitelist, location_us):
            _write_subscription(resolve_safe_output_path(path), [live.raw_link])
        r._record_output_stats("combined", combined, [live])
        r._record_output_stats("whitelist", whitelist, [])
        r._record_output_stats("location_us", location_us, [live])

        payload = _summary_payload(r)
        assert payload["degraded"] is True
        identical = [
            reason
            for reason in payload["degraded_reasons"]
            if "byte-identical" in reason
        ]
        assert len(identical) == 1
        assert "whitelist recorded 0 configs" in identical[0]
        # The empty whitelist slice keeps its own reason too.
        assert "whitelist: output slice is empty" in "\n".join(
            payload["degraded_reasons"],
        )

    def test_group_member_without_a_recorded_count_stays_informational(
        self,
        tmp_path: Path,
    ) -> None:
        """An entry with no readable count is not an empty contributor, and it
        is not reported as a zero-config output either."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/summary.json\n")
        live = _cfg("live")
        combined = "output/subscription.txt"
        other = "output/subscription-other.txt"
        for path in (combined, other):
            _write_subscription(resolve_safe_output_path(path), [live.raw_link])
        r._record_output_stats("combined", combined, [live])
        r._output_stats["other"] = {"file": other}
        # Entries a previous run or another stage may have left behind: they
        # are skipped by the name/count lookup, not read as empty outputs.
        r._output_stats["leftover"] = "kept-as-is"
        r._output_stats["no_file"] = {"count": 1}

        payload = _summary_payload(r)
        assert "degraded" not in payload
        (group,) = payload["same_content_outputs"]
        assert payload["same_content_counts"] == {combined: 1}

    def test_populated_distinct_outputs_are_not_reported(
        self,
        tmp_path: Path,
    ) -> None:
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/summary.json\n")
        live = _cfg("a")
        _write_subscription(
            resolve_safe_output_path("output/subscription.txt"),
            [
                live.raw_link,
            ],
        )
        r._record_output_stats("combined", "output/subscription.txt", [live])
        assert r._degraded_reasons() == []
        payload = _summary_payload(r)
        assert "same_content_outputs" not in payload
        assert "degraded" not in payload

    def test_empty_run_placeholders_are_not_called_degenerate(
        self,
        tmp_path: Path,
    ) -> None:
        """On an empty run every file is a watermark placeholder and they are
        identical by construction; the run status already says so."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/summary.json\n")
        r._write_empty_output("output/subscription.txt")
        r._write_empty_output("output/subscription-blacklist.txt")
        r._record_output_stats("combined", "output/subscription.txt", [])
        r._record_output_stats("blacklist", "output/subscription-blacklist.txt", [])
        assert r._degraded_reasons() == []

    def test_unreadable_output_is_skipped_not_grouped(
        self,
        tmp_path: Path,
    ) -> None:
        """A missing file must not be hashed as "the same bytes as everything
        else"; it is simply not comparable."""
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/summary.json\n")
        live = _cfg("live")
        _write_subscription(
            resolve_safe_output_path("output/subscription.txt"),
            [
                live.raw_link,
            ],
        )
        r._record_output_stats("combined", "output/subscription.txt", [live])
        r._output_stats["blacklist"] = {
            "file": "output/never-written.txt",
            "count": 3,
        }
        # A non-dict entry and one without a usable file are skipped, not
        # hashed (a previous run's leftovers must not create a fake group).
        r._output_stats["leftover"] = "kept-as-is"
        r._output_stats["no_file"] = {"count": 1}
        assert r._identical_output_groups() == []

    def test_non_numeric_count_is_ignored(self, tmp_path: Path) -> None:
        r = _runner(tmp_path, "publisher:\n  status_output_file: output/summary.json\n")
        r._output_stats = {
            "combined": {"file": "output/subscription.txt", "count": 5},
            "whitelist": {"file": "output/subscription-whitelist.txt", "count": "?"},
        }
        assert r._recorded_output_count("whitelist") is None
        assert r._recorded_output_count("blacklist") is None
        # An unreadable count is not "zero configs": no empty-slice claim.
        assert r._degraded_reasons() == []


class TestSplitCombinedAliasWarns:
    """A split that aliases the combined output must warn, not vanish.

    Reproduction: split_output_files blacklist -> output/subscription.txt
    (the combined path) was dropped silently, leaving the operator with no
    split and no reason. The same-list-type and same-path collisions both
    warn; this third alias must as well (fail-closed to a skipped split).
    """

    def test_combined_alias_is_skipped_with_warning(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        caplog.set_level("WARNING")
        r = _runner(
            tmp_path,
            "publisher:\n"
            "  split_output_files:\n"
            "    blacklist: output/subscription.txt\n"
            "    whitelist: output/subscription-whitelist.txt\n",
        )
        splits = r._split_output_files("output/subscription.txt")
        assert splits == {"whitelist": "output/subscription-whitelist.txt"}
        assert "points to the combined output" in caplog.text
