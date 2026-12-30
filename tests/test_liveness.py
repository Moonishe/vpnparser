"""Tests for liveness.py — 100% coverage."""

from __future__ import annotations

import asyncio
import logging
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.parsers.base import Config
from src.scheduler.context import PipelineContext, PipelineState
from src.scheduler.health_history import HealthHistory
from src.scheduler.settings import Settings
from src.scheduler.stages.liveness import LivenessValidator
from src.scheduler.stages.liveness_pool import PoolPrecheck
from src.scheduler.stages.liveness_stages import _ProbeLog
from src.validators.proxy_pool import ProxyPoolConfigError

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_context(settings_dict: dict | None = None) -> PipelineContext:
    return PipelineContext(
        settings=Settings(settings_dict or {}),
        github_token=None,
        sources_path="missing.json",
    )


def _make_config(
    address: str = "test.example",
    port: int = 443,
    *,
    protocol: str = "vless",
    security: str = "none",
    is_alive: bool | None = None,
    source_name: str | None = None,
    country: str | None = None,
    latency_ms: float | None = None,
) -> Config:
    return Config(
        protocol=protocol,
        address=address,
        port=port,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        security=security,
        is_alive=is_alive,
        source_name=source_name,
        country=country,
        latency_ms=latency_ms,
    )


def _make_liveness(
    settings_dict: dict | None = None,
    **kwargs,
) -> LivenessValidator:
    context = _make_context(settings_dict)
    return LivenessValidator(context, **kwargs)


async def _empty_proxy_list() -> list[str]:
    return []


def _patch_pool_selfcheck(monkeypatch) -> list[str]:
    """Keep the per-list proxy-pool self-check off the network.

    Returns the proxies the self-check dialed, so a test can prove the pool
    path really ran: with ``proxy_pool`` in the wrong settings section the
    self-check is skipped entirely and the required-pool guards these tests
    exercise would stay unverified.
    """
    probed: list[str] = []

    async def _connects(proxy_url: str, **_kwargs: object) -> bool:
        probed.append(proxy_url)
        return True

    monkeypatch.setattr("src.validators.proxy_pool.proxy_connects", _connects)
    return probed


async def _mock_validate_tcp_returns(configs_to_return: list[Config] | None = None):
    """Return an async mock for validate_configs_tcp."""
    if configs_to_return is None:
        configs_to_return = []

    async def mock_tcp(batch, **kwargs):
        return list(configs_to_return)

    return mock_tcp


async def _mock_validate_tls_returns(configs_to_return: list[Config] | None = None):
    """Return an async mock for validate_configs_tls."""
    if configs_to_return is None:
        configs_to_return = []

    async def mock_tls(configs, **kwargs):
        return list(configs_to_return)

    return mock_tls


# ============================================================================
# LivenessValidator.run (lines 48-49)
# ============================================================================


class TestRun:
    """The generic ``run(state)`` form is not part of the liveness contract."""

    async def test_default_run_raises_not_implemented(self) -> None:
        """The runner calls validate_by_list directly; run() must not pretend otherwise."""
        lv = _make_liveness()
        state = PipelineState(preprocessed={"blacklist": []})
        with pytest.raises(NotImplementedError):
            await lv.run(state)


# ============================================================================
# _source_list (lines 70-77)
# ============================================================================


class TestSourceList:
    """Cover lines 70-77."""

    def test_source_list_none_returns_none(self) -> None:
        lv = _make_liveness()
        assert lv._source_list(None) is None

    def test_source_list_str_nonempty(self) -> None:
        lv = _make_liveness()
        assert lv._source_list("abc") == ["abc"]

    def test_source_list_str_empty(self) -> None:
        lv = _make_liveness()
        assert lv._source_list("  ") == []

    def test_source_list_list_filters_empty(self) -> None:
        lv = _make_liveness()
        assert lv._source_list(["a", "", "b", "  "]) == ["a", "b"]

    def test_source_list_other_type(self) -> None:
        lv = _make_liveness()
        assert lv._source_list(42) == []


# ============================================================================
# _liveness_min_alive (line 81)
# ============================================================================


class TestBanPrefilter:
    """Configs with an active health ban are skipped before any probing."""

    def _seed_health(self, tmp_path, configs_to_ban):
        settings = Settings(
            {
                "quality": {
                    "health_history_enabled": True,
                    "health_history_file": str(tmp_path / "health.json"),
                    "source_health_enabled": False,
                    "ban_after_consecutive_failures": 2,
                },
            },
        )
        health = HealthHistory(settings)
        for cfg in configs_to_ban:
            cfg.is_alive = False
            # Two consecutive failed runs is the ban threshold (see settings).
            health.update([cfg])
            health.update([cfg])
        return health

    async def test_banned_configs_skipped_before_tcp(
        self, tmp_path, monkeypatch
    ) -> None:
        """A config-level ban keeps the config out of the TCP batch entirely."""
        banned = _make_config("banned.example", 443, protocol="vless")
        health = self._seed_health(tmp_path, [banned])
        assert health.is_config_banned(banned) is True

        lv = LivenessValidator(
            _make_context(
                {
                    "validator": {
                        "tcp_enabled": True,
                        "tcp_candidate_limit": 0,
                    },
                    "quality": {
                        # Exempt the small-list guard so the two-config list
                        # still exercises the pre-filter.
                        "health_ban_min_alive": 0,
                    },
                },
            ),
            health=health,
            proxy_url_getter=_empty_proxy_list,
        )
        seen_batches: list[list[Config]] = []

        async def mock_tcp(batch, **kwargs):
            seen_batches.append(list(batch))
            return list(batch)

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            mock_tcp,
        )

        fresh = _make_config("fresh.example", 443, protocol="vless")
        result = await lv.validate_configs(
            [banned, fresh],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        assert all(banned not in batch for batch in seen_batches)
        assert fresh in seen_batches[0]
        assert fresh in result
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["ban_prefiltered"] == 1

    async def test_source_banned_configs_are_not_prefiltered(
        self, tmp_path, monkeypatch
    ) -> None:
        """A source ban must not pre-filter: a live probe outranks it."""
        health = HealthHistory(
            Settings(
                {
                    "quality": {
                        "health_history_enabled": True,
                        "health_history_file": str(tmp_path / "health.json"),
                        "source_health_enabled": True,
                        "source_health_history_file": str(tmp_path / "health.json"),
                    },
                },
            ),
        )
        health.load()["sources"]["dead_src"] = {"banned_until": 9_999_999_999}

        lv = LivenessValidator(
            _make_context(
                {
                    "validator": {
                        "tcp_enabled": True,
                        "tcp_candidate_limit": 0,
                    },
                },
            ),
            health=health,
            proxy_url_getter=_empty_proxy_list,
        )
        seen: list[Config] = []

        async def mock_tcp(batch, **kwargs):
            seen.extend(batch)
            return list(batch)

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            mock_tcp,
        )

        cfg = _make_config("from-banned-source.example", 443, source_name="dead_src")
        await lv.validate_configs(
            [cfg],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        assert cfg in seen
        assert "ban_prefiltered" not in lv.context.liveness_stats["lists"]["blacklist"]


class TestLivenessMinAlive:
    """Cover line 81."""

    def test_total_zero_returns_zero(self) -> None:
        lv = _make_liveness()
        assert lv._liveness_min_alive(0) == 0


# ============================================================================
# _proxy_health_config (line 103)
# ============================================================================


class TestProxyHealthConfig:
    """Cover line 103."""

    def test_health_not_dict_defaults_to_empty(self) -> None:
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_pool": {
                        "health": "not-a-dict",
                    },
                },
            }
        )
        cfg = lv._proxy_health_config()
        assert cfg["health_enabled"] is True


# ============================================================================
# _init_proxy_health_history (lines 111-112, 115)
# ============================================================================


class TestInitProxyHealthHistory:
    """Cover lines 111-112, 115."""

    def test_import_error_returns_early(self, monkeypatch) -> None:
        lv = _make_liveness()
        # Reset so we can verify the import error path clears nothing
        lv._proxy_health_history = None
        import src.validators.proxy_health as ph_mod

        monkeypatch.delattr(ph_mod, "ProxyHealthHistory", raising=False)
        lv._init_proxy_health_history()
        assert lv._proxy_health_history is None

    def test_health_disabled_returns_early(self, monkeypatch) -> None:
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_pool": {
                        "health": {"health_enabled": False},
                    },
                },
            }
        )
        mock_history = MagicMock()
        monkeypatch.setattr(
            "src.validators.proxy_health.ProxyHealthHistory",
            mock_history,
        )
        lv._init_proxy_health_history()
        assert lv._proxy_health_history is None


# ============================================================================
# save_proxy_health_history (lines 133-138)
# ============================================================================


class TestSaveProxyHealthHistory:
    """Cover lines 133-138."""

    def test_history_none_returns_early(self) -> None:
        lv = _make_liveness()
        lv._proxy_health_history = None
        lv._proxy_health_file = "some/path"
        lv.save_proxy_health_history()  # should not raise

    def test_no_file_returns_early(self) -> None:
        lv = _make_liveness()
        lv._proxy_health_history = MagicMock()
        lv._proxy_health_file = None
        lv.save_proxy_health_history()  # should not raise

    def test_save_success(self) -> None:
        lv = _make_liveness()
        mock_history = MagicMock()
        lv._proxy_health_history = mock_history
        lv._proxy_health_file = "/tmp/test.json"
        lv.save_proxy_health_history()
        mock_history.save.assert_called_once_with("/tmp/test.json")

    def test_save_exception_logs_warning(self, caplog) -> None:
        lv = _make_liveness()
        mock_history = MagicMock()
        mock_history.save.side_effect = OSError("mock error")
        lv._proxy_health_history = mock_history
        lv._proxy_health_file = "/tmp/test.json"
        caplog.set_level(logging.WARNING)
        lv.save_proxy_health_history()
        assert "Could not save proxy health history" in caplog.text


# ============================================================================
# _redact_proxy_url (lines 142-155, especially 146)
# ============================================================================


class TestRedactProxyUrl:
    """Cover lines 142-155, especially 146."""

    def test_invalid_url(self) -> None:
        result = LivenessValidator._redact_proxy_url("not-a-url")
        assert result == "<invalid-proxy-url>"

    def test_valid_url_no_port(self) -> None:
        result = LivenessValidator._redact_proxy_url("socks5://proxy.example.com")
        assert result == "socks5://proxy.example.com"

    def test_valid_url_with_port(self) -> None:
        result = LivenessValidator._redact_proxy_url("socks5://proxy.example.com:1080")
        assert result == "socks5://proxy.example.com:1080"

    def test_ipv6_host(self) -> None:
        result = LivenessValidator._redact_proxy_url("socks5://[::1]:1080")
        assert result == "socks5://[::1]:1080"


# ============================================================================
# _search_validator_proxy_pool (lines 164-261, especially 251, 254)
# ============================================================================


class TestSearchValidatorProxyPool:
    """Cover lines 164-261, especially 251, 254."""

    async def test_retry_delay_sleeps_on_retry(self, monkeypatch) -> None:
        """retry_delay > 0 triggers sleep between rounds."""
        lv = _make_liveness()
        pool_cfg: dict = {
            "max_proxies": 20,
            "min_proxies": 5,
            "search_rounds": 2,
            "candidate_growth_factor": 2.0,
            "retry_delay_seconds": 0.01,
            "max_candidates": 200,
            "max_candidates_per_source": 80,
            "fetch_timeout_seconds": 10.0,
            "validate": True,
            "validation_timeout_seconds": 5.0,
            "validation_concurrency": 50,
        }

        call_count = 0

        async def mock_load(sources=None, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return []
            # Distinct URLs: the real loader deduplicates, and the search's
            # monotonic merge keeps first-seen order per unique proxy.
            return [f"socks5://p{i}:1080" for i in range(10)]

        sleep_log: list[float] = []
        original_sleep = asyncio.sleep

        async def track_sleep(delay):
            sleep_log.append(delay)
            await original_sleep(delay)

        monkeypatch.setattr(asyncio, "sleep", track_sleep)

        result = await lv._search_validator_proxy_pool(mock_load, None, pool_cfg)
        assert len(result) >= 5
        assert len(sleep_log) == 1

    async def test_warning_when_below_min_proxies(self, caplog) -> None:
        """Warning logged when pool search returns too few proxies."""
        lv = _make_liveness()
        pool_cfg: dict = {
            "max_proxies": 20,
            "min_proxies": 5,
            "search_rounds": 1,
            "candidate_growth_factor": 2.0,
            "retry_delay_seconds": 0.0,
            "max_candidates": 200,
            "max_candidates_per_source": 80,
            "fetch_timeout_seconds": 10.0,
            "validate": True,
            "validation_timeout_seconds": 5.0,
            "validation_concurrency": 50,
        }

        async def mock_load(sources=None, **kwargs):
            return []

        caplog.set_level(logging.WARNING)
        result = await lv._search_validator_proxy_pool(mock_load, None, pool_cfg)
        assert result == []
        assert "Proxy pool search found only" in caplog.text

    async def test_stats_are_updated(self) -> None:
        """liveness_stats are updated with search metadata."""
        lv = _make_liveness()
        pool_cfg: dict = {
            "max_proxies": 20,
            "min_proxies": 5,
            "search_rounds": 1,
            "candidate_growth_factor": 2.0,
            "retry_delay_seconds": 0.0,
            "max_candidates": 200,
            "max_candidates_per_source": 80,
            "fetch_timeout_seconds": 10.0,
            "validate": True,
            "validation_timeout_seconds": 5.0,
            "validation_concurrency": 50,
        }

        async def mock_load(sources=None, **kwargs):
            return ["socks5://p1:1080"] * 10

        await lv._search_validator_proxy_pool(mock_load, None, pool_cfg)
        stats = lv.context.liveness_stats
        assert stats["proxy_search_rounds"] == 1
        assert len(stats["proxy_search"]) == 1


# ============================================================================
# _validator_proxy_urls (lines 266, 277, 289-306, 311)
# ============================================================================


class TestXrayPoolRefill:
    """A depleted probe pool is rebuilt from fresh sources before Xray."""

    # proxy_pool belongs under validator: the runtime reads
    # validator.proxy_pool, so a top-level block configured nothing at all and
    # the required-pool guards these tests are about never ran.
    _SETTINGS = {
        "validator": {
            "xray_enabled": True,
            "xray_executable": "/usr/bin/xray",
            "xray_probe_via_proxies": True,
            "xray_proxy_probe_count": 8,
            "proxy_pool": {"enabled": True, "required": True, "min_proxies": 1},
        },
    }

    async def test_refill_when_fewer_than_half_alive(self, monkeypatch) -> None:
        """Recheck leaving <probe_count/2 alive triggers a pool rebuild."""
        calls: list[str] = []

        async def _pool() -> list[str]:
            calls.append("getter")
            return [f"socks5://fresh{i}:1080" for i in range(8)]

        async def _fake_revalidate(proxies, *, max_proxies, history=None, **kwargs):
            # Only 2 of 8 rechecked proxies survive (< half of probe_count=8).
            return proxies[:2]

        lv = _make_liveness(self._SETTINGS, proxy_url_getter=_pool)
        lv._validator_proxy_urls_cache = [f"socks5://stale{i}:1080" for i in range(8)]
        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            _fake_revalidate,
        )
        probed = _patch_pool_selfcheck(monkeypatch)

        async def mock_xray(configs, **kwargs):
            # The stage must probe through the REFILLED pool slice.
            assert list(kwargs.get("probe_proxy_urls") or []) == [
                f"socks5://fresh{i}:1080" for i in range(8)
            ]
            return []

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        configs = [_make_config("h.example", 443, protocol="vless")]
        await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert calls == ["getter", "getter"]  # resolve + refill
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["xray_pool_refilled"] == 8
        assert lv._pool_refetch_used is True
        # The pool really was on: its self-check dialed the resolved URLs.
        assert probed == [f"socks5://fresh{i}:1080" for i in range(8)]

    async def test_no_refill_when_pool_healthy(self, monkeypatch) -> None:
        """A recheck keeping >= half the probes never triggers a rebuild."""
        calls: list[str] = []

        async def _pool() -> list[str]:
            calls.append("getter")
            return [f"socks5://p{i}:1080" for i in range(8)]

        async def _fake_revalidate(proxies, *, max_proxies, history=None, **kwargs):
            # 8 of 8 alive — healthy, no refill needed.
            return proxies[:8]

        lv = _make_liveness(self._SETTINGS, proxy_url_getter=_pool)
        lv._validator_proxy_urls_cache = [f"socks5://p{i}:1080" for i in range(8)]
        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            _fake_revalidate,
        )
        probed = _patch_pool_selfcheck(monkeypatch)

        async def mock_xray(configs, **kwargs):
            return []

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        configs = [_make_config("h.example", 443, protocol="vless")]
        await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(calls) == 1  # pool resolve only — no refill getter call
        assert (
            "xray_pool_refilled"
            not in (lv.context.liveness_stats["lists"]["blacklist"])
        )
        assert probed == [f"socks5://p{i}:1080" for i in range(8)]


class TestValidatorProxyUrls:
    """Cover lines 264-319."""

    async def test_cached_returns_cached(self) -> None:
        """Cached proxy URLs are returned directly."""
        lv = _make_liveness()
        lv._validator_proxy_urls_cache = ["socks5://cached:1080"]
        result = await lv._validator_proxy_urls()
        assert result == ["socks5://cached:1080"]

    async def test_explicit_proxy_url(self, monkeypatch) -> None:
        """Explicit proxy_url from settings is used."""
        monkeypatch.delenv("VALIDATOR_PROXY", raising=False)
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_url": "socks5://explicit:1080",
                },
            }
        )
        result = await lv._validator_proxy_urls()
        assert "socks5://explicit:1080" in result
        assert lv.context.liveness_stats["explicit_proxy"] is True

    async def test_pool_import_error_logs_warning(self, monkeypatch, caplog) -> None:
        """ImportError during pool load is caught and logged."""
        # conftest drops an ambient VALIDATOR_PROXY for every test; repeated
        # here so the reason this test needs an empty proxy_url is visible.
        monkeypatch.delenv("VALIDATOR_PROXY", raising=False)
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_url": "",
                    "proxy_pool": {"enabled": True},
                },
            }
        )
        caplog.set_level(logging.WARNING)
        # Make the import fail by removing attribute from module
        import src.validators.proxy_pool as pp_mod

        monkeypatch.delattr(pp_mod, "load_proxy_pool", raising=False)
        result = await lv._validator_proxy_urls()
        assert "Proxy pool unavailable" in caplog.text
        assert result == []

    async def test_pool_search_error_logs_warning(self, monkeypatch, caplog) -> None:
        """Exception from _search_validator_proxy_pool is caught."""
        # Same isolation as test_pool_import_error_logs_warning: without it the
        # result depends on whether the developer's shell exports a proxy.
        monkeypatch.delenv("VALIDATOR_PROXY", raising=False)
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_url": "",
                    "proxy_pool": {"enabled": True, "sources": ["test"]},
                },
            }
        )

        async def _raise(*args, **kwargs):
            raise RuntimeError("search failed")

        monkeypatch.setattr(lv, "_search_validator_proxy_pool", _raise)
        caplog.set_level(logging.WARNING)
        result = await lv._validator_proxy_urls()
        assert "Proxy pool load failed" in caplog.text
        assert result == []

    async def test_pool_success_adds_urls(self, monkeypatch) -> None:
        """Working pool search adds URLs to the list."""
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_url": "socks5://explicit:1080",
                    "proxy_pool": {"enabled": True, "sources": ["test"]},
                },
            }
        )

        async def mock_search(*args, **kwargs):
            return ["socks5://pool1:1080", "socks5://pool2:1080"]

        monkeypatch.setattr(lv, "_search_validator_proxy_pool", mock_search)
        result = await lv._validator_proxy_urls()
        assert "socks5://explicit:1080" in result
        assert "socks5://pool1:1080" in result
        assert "socks5://pool2:1080" in result
        assert lv.context.liveness_stats["proxy_count"] == 3

    async def test_stats_explicit_proxy_hidden(self, monkeypatch) -> None:
        """Explicit proxy URLs are hidden in stats as '<explicit-proxy-hidden>'."""
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_url": "socks5://secret:1080",
                    "proxy_pool": {"enabled": True, "sources": ["test"]},
                },
            }
        )

        async def mock_search(*args, **kwargs):
            return ["socks5://pool1:1080"]

        monkeypatch.setattr(lv, "_search_validator_proxy_pool", mock_search)
        await lv._validator_proxy_urls()
        stats_urls = lv.context.liveness_stats["proxy_urls"]
        assert "<explicit-proxy-hidden>" in stats_urls
        assert "socks5://secret:1080" not in str(stats_urls)

    async def test_pool_search_is_monotonic_across_rounds(self) -> None:
        """A wider later round that validates FEWER proxies must not erase the
        earlier round's working set (used to end the widest search with the
        poorest pool)."""
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_pool": {
                        "enabled": True,
                        "sources": ["test"],
                        "min_proxies": 10,
                        "max_proxies": 20,
                        "retry_delay_seconds": 0,
                    },
                },
            }
        )
        lv._proxy_health_history = None

        async def fake_load(
            sources,
            *,
            max_candidates,
            max_candidates_per_source,
            **_kwargs,
        ):
            if max_candidates <= 200:
                return [
                    "socks5://p1:1080",
                    "socks5://p2:1080",
                    "socks5://p3:1080",
                    "socks5://p4:1080",
                    "socks5://p5:1080",
                ]
            return ["socks5://p9:1080"]

        pool = await lv._search_validator_proxy_pool(
            fake_load,
            ["test"],
            dict(
                lv._proxy_pool_config(),
                min_proxies=10,
                max_proxies=20,
                retry_delay_seconds=0,
            ),
        )
        assert set(pool) == {
            "socks5://p1:1080",
            "socks5://p2:1080",
            "socks5://p3:1080",
            "socks5://p4:1080",
            "socks5://p5:1080",
            "socks5://p9:1080",
        }

    async def test_pool_recovery_self_check_uses_configured_target(
        self, monkeypatch
    ) -> None:
        """The mid-run recovery check must probe the same configured target as
        the initial search — the hardcoded api.github.com default disagreed
        with it and could invalidate a pool the search had just proven."""
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_url": "socks5://explicit:1080",
                    "proxy_pool": {
                        "enabled": True,
                        "sources": ["test"],
                        "probe_host": "probe.example",
                        "probe_port": 8443,
                        "probe_extra_targets": [["alt.example", 8080]],
                    },
                },
            }
        )
        lv._proxy_health_history = None
        lv._validator_proxy_urls_cache = [
            "socks5://p1:1080",
            "socks5://p2:1080",
        ]
        seen: list[dict] = []

        async def fake_connects(proxy_url, **kwargs):
            seen.append(kwargs)
            return proxy_url == "socks5://p1:1080"

        monkeypatch.setattr("src.validators.proxy_pool.proxy_connects", fake_connects)
        await lv._pool_died_after_empty_list("whitelist")
        assert seen and all(
            kwargs.get("probe_host") == "probe.example"
            and kwargs.get("probe_port") == 8443
            and kwargs.get("extra_probe_targets") == [("alt.example", 8080)]
            for kwargs in seen
        )


# ============================================================================
# validate_by_list (lines 325-374)
# ============================================================================


class TestValidateByList:
    """Cover lines 325-374."""

    async def test_all_disabled_marks_configs_not_alive(self) -> None:
        """When all validators disabled, configs are marked not-alive (fail-closed).

        Publishing unverified configs would put dead/N-A entries in the
        subscription, so a fully-disabled validation stage refuses to vouch for
        any config: each is marked ``is_alive=False`` and dropped downstream.
        """
        lv = _make_liveness()
        config = _make_config("a.com")
        configs = {"whitelist": [config]}
        result = await lv.validate_by_list(configs)
        assert result is configs
        assert lv.context.liveness_stats["status"] == "disabled"
        assert config.is_alive is False

    async def test_enabled_loops_over_lists(self, monkeypatch) -> None:
        """Enabled validation iterates over lists and returns alive only."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tcp_timeout_seconds": 5.0,
                    "tcp_concurrency": 300,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            # Return only the first config
            return [batch[0]] if batch else []

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            mock_tcp,
        )

        configs = {
            "blacklist": [
                _make_config("alive.com", 443),
                _make_config("dead.com", 444),
            ],
        }
        result = await lv.validate_by_list(configs)
        assert lv.context.liveness_stats["status"] == "enabled"
        assert "blacklist" in result
        assert len(result["blacklist"]) == 1


# ============================================================================
# validate_configs — empty / passthrough (line 386)
# ============================================================================


class TestValidateConfigsEmpty:
    """Cover line 386."""

    async def test_empty_configs_returns_empty(self) -> None:
        lv = _make_liveness()
        result = await lv.validate_configs(
            [],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
        )
        assert result == []


# ============================================================================
# validate_configs — TCP (lines 430-550, especially 449, 464-465, 476, 486, 516)
# ============================================================================


class TestValidateConfigsTCP:
    """Cover TCP validation branches."""

    async def test_tcp_per_list_max_alive(self, monkeypatch) -> None:
        """tcp_max_alive_by_list overrides global tcp_max_alive."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tcp_timeout_seconds": 5.0,
                    "tcp_concurrency": 300,
                    "tcp_max_alive": 0,
                    "tcp_max_alive_by_list": {"blacklist": 2},
                    "tcp_candidate_limit": 100,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            return batch[:2]

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            mock_tcp,
        )

        configs = [
            _make_config(f"h{i}.com", 4000 + i, protocol="vless") for i in range(5)
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["tcp_max_alive"] == 2

    async def test_tcp_candidate_limit_zero(self, monkeypatch) -> None:
        """candidate_limit <= 0 forces single round with full list."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tcp_timeout_seconds": 5.0,
                    "tcp_concurrency": 300,
                    "tcp_candidate_limit": 0,
                    "tcp_search_rounds": 5,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            return batch[:1]

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            mock_tcp,
        )

        configs = [_make_config(f"h{i}.com", 4000 + i) for i in range(3)]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["tcp_search_rounds"] == 1

    async def test_tcp_remaining_alive_zero_breaks_early(self, monkeypatch) -> None:
        """When tcp_max_alive > 0 and remaining_alive <= 0, loop breaks."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tcp_timeout_seconds": 5.0,
                    "tcp_concurrency": 300,
                    "tcp_max_alive": 1,
                    "tcp_candidate_limit": 10,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            return batch[:1]

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            mock_tcp,
        )

        configs = [
            _make_config(f"h{i}.com", 4000 + i, protocol="vless") for i in range(10)
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        # Only 1 alive config found
        assert stats["tcp_alive"] == 1

    async def test_tcp_dedup_key_skips_duplicates(self, monkeypatch) -> None:
        """Configs with same dedup_key are skipped (continue)."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tcp_timeout_seconds": 5.0,
                    "tcp_concurrency": 300,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp_return_dupes(batch, **kwargs):
            # Return two configs with same address:port
            return [
                _make_config("same.host", 443),
                _make_config("same.host", 443),
            ]

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            mock_tcp_return_dupes,
        )

        configs = [_make_config("dummy.host", 443)]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        # Only one should survive dedup
        assert len(result) == 1

    async def test_tcp_passthrough_skipped_protocols(self, monkeypatch) -> None:
        """Protocols in _TCP_SKIP_PROTOCOLS bypass TCP check."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tcp_timeout_seconds": 5.0,
                    "tcp_concurrency": 300,
                    "fail_open_on_low_alive": False,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            return []

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            mock_tcp,
        )

        configs = [
            _make_config("tcp-checked.com", 443, protocol="vless"),
            _make_config("skipped.com", 444, protocol="hysteria2"),
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        # TCP returns 0 alive → strict mode keeps only alive (empty) + passthrough
        assert len(result) == 1
        assert result[0].protocol == "hysteria2"

    async def test_tcp_below_min_alive_fail_open(self, monkeypatch, caplog) -> None:
        """Below min_alive with fail_open keeps all configs."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tcp_timeout_seconds": 5.0,
                    "tcp_concurrency": 300,
                    "min_alive_to_filter": 10,
                    "fail_open_on_low_alive": True,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            return []

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            mock_tcp,
        )

        configs = [_make_config(f"h{i}.com", 4000 + i) for i in range(3)]
        caplog.set_level(logging.WARNING)
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        # fail_open returns the original full configs list
        assert len(result) == 3
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["fail_open"] is True
        assert "below_min_alive" in stats.get("reason", "")


# ============================================================================
# validate_configs — TLS (lines 558-657)
# ============================================================================


class TestValidateConfigsTLS:
    """Cover TLS validation branches."""

    async def test_tls_candidate_limit_truncates(self, monkeypatch) -> None:
        """TLS candidate_limit truncates the checkable list."""
        lv = _make_liveness(
            {
                "validator": {
                    "tls_enabled": True,
                    "tls_timeout_seconds": 5.0,
                    "tls_concurrency": 120,
                    "tls_candidate_limit": 2,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tls(configs, **kwargs):
            return configs[:1]

        monkeypatch.setattr(
            "src.validators.tls_check.validate_configs_tls",
            mock_tls,
        )

        configs = [
            _make_config(f"h{i}.com", 4000 + i, security="tls") for i in range(5)
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=True,
        )
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["tls_candidates"] == 5

    async def test_tls_below_min_alive_fail_open(self, monkeypatch, caplog) -> None:
        """TLS below min_alive with fail_open returns pre-TLS configs."""
        lv = _make_liveness(
            {
                "validator": {
                    "tls_enabled": True,
                    "tls_timeout_seconds": 5.0,
                    "tls_concurrency": 120,
                    "min_alive_to_filter": 10,
                    "fail_open_on_low_alive": True,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tls(configs, **kwargs):
            return []

        monkeypatch.setattr(
            "src.validators.tls_check.validate_configs_tls",
            mock_tls,
        )

        configs = [
            _make_config("a.com", 443, security="tls"),
            _make_config("b.com", 444, security="none"),
        ]
        caplog.set_level(logging.WARNING)
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=True,
        )
        # fail_open returns the before_tls configs (all original after TCP)
        assert len(result) == 2
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["fail_open"] is True
        assert "below_min_alive_tls" in stats.get("reason", "")

    async def test_tls_no_candidates_drop_unchecked(self, monkeypatch, caplog) -> None:
        """No TLS candidates with drop_unchecked_after_tls clears current."""
        lv = _make_liveness(
            {
                "validator": {
                    "tls_enabled": True,
                    "drop_unchecked_after_tls": True,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        configs = [
            _make_config("a.com", 443, security="none"),
        ]
        caplog.set_level(logging.WARNING)
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=True,
        )
        # All configs dropped because no TLS candidates
        assert result == []
        assert "TLS validation has no TLS/REALITY candidates" in caplog.text

    async def test_tls_with_tcp_and_passthrough(self, monkeypatch) -> None:
        """TLS validation after TCP keeps TLS-passthrough configs."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tls_enabled": True,
                    "tcp_timeout_seconds": 5.0,
                    "tcp_concurrency": 300,
                    "tls_timeout_seconds": 5.0,
                    "tls_concurrency": 120,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            return batch  # all alive

        async def mock_tls(configs, **kwargs):
            return [c for c in configs if c.security == "tls"]

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            mock_tcp,
        )
        monkeypatch.setattr(
            "src.validators.tls_check.validate_configs_tls",
            mock_tls,
        )

        configs = [
            _make_config("tls.com", 443, security="tls", protocol="vless"),
            _make_config("none.com", 444, security="none", protocol="vless"),
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=True,
        )
        # After TCP: both alive. After TLS: only tls.com is alive, none.com passthrough
        assert len(result) == 2

    async def test_tls_strict_mode_below_min_alive(self, monkeypatch, caplog) -> None:
        """TLS below min_alive without fail_open keeps only TLS-alive."""
        lv = _make_liveness(
            {
                "validator": {
                    "tls_enabled": True,
                    "tls_timeout_seconds": 5.0,
                    "tls_concurrency": 120,
                    "min_alive_to_filter": 10,
                    "fail_open_on_low_alive": False,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tls(configs, **kwargs):
            return []

        monkeypatch.setattr(
            "src.validators.tls_check.validate_configs_tls",
            mock_tls,
        )

        configs = [
            _make_config("a.com", 443, security="tls"),
            _make_config("b.com", 444, security="none"),
        ]
        caplog.set_level(logging.WARNING)
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=True,
        )
        # Strict mode: only TLS-alive (empty) + passthrough (security="none")
        assert len(result) == 1
        assert result[0].security == "none"


# ============================================================================
# validate_configs — Xray (lines 658-866)
# ============================================================================


class TestValidateConfigsXray:
    """Cover Xray validation branches."""

    async def test_xray_unavailable_required_drops_all(
        self, monkeypatch, caplog
    ) -> None:
        """Xray required but executable unavailable → return []."""
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_required": True,
                    "xray_executable": "",
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: None,
        )

        caplog.set_level(logging.WARNING)
        result = await lv.validate_configs(
            [_make_config("a.com")],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert result == []
        assert "xray executable is unavailable" in caplog.text

    async def test_xray_unavailable_not_required_returns_current(
        self,
        monkeypatch,
        caplog,
    ) -> None:
        """Xray not required and unavailable → return current configs."""
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_required": False,
                    "xray_executable": "",
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: None,
        )

        caplog.set_level(logging.WARNING)
        configs = [_make_config("a.com")]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert result == configs
        assert "Xray validation skipped" in caplog.text

    async def test_xray_no_supported_configs(self, monkeypatch) -> None:
        """No Xray-supported configs with drop_unsupported=True → return []."""
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_drop_unsupported": True,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: False,
        )

        configs = [_make_config("a.com")]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert result == []

    async def test_xray_no_supported_configs_keep_unsupported(
        self,
        monkeypatch,
    ) -> None:
        """No Xray-supported configs with drop_unsupported=False → return current."""
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_drop_unsupported": False,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: False,
        )

        configs = [_make_config("a.com")]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert result == configs

    async def test_xray_per_list_max_alive(self, monkeypatch) -> None:
        """xray_max_alive_by_list overrides global max_alive."""
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_max_alive": 0,
                    "xray_max_alive_by_list": {"blacklist": 2},
                    "xray_probe_url": "https://example.com/probe",
                    "xray_timeout_seconds": 12.0,
                    "xray_startup_timeout_seconds": 4.0,
                    "xray_concurrency": 6,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs[:2])

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        configs = [_make_config(f"h{i}.com", 4000 + i) for i in range(5)]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["xray_max_alive"] == 2

    async def test_xray_probe_urls_as_string(self, monkeypatch) -> None:
        """xray_probe_urls as a string is parsed correctly."""
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_probe_urls": "https://p1.com/probe;https://p2.com/probe",
                    "xray_timeout_seconds": 12.0,
                    "xray_startup_timeout_seconds": 4.0,
                    "xray_concurrency": 6,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        configs = [_make_config("a.com")]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(result) == 1

    async def test_xray_full_health_fallback(self, monkeypatch) -> None:
        """Xray health update falls back to self.health (no callbacks)."""
        mock_health = MagicMock(spec=HealthHistory)
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_probe_url": "https://example.com/probe",
                    "xray_timeout_seconds": 12.0,
                    "xray_startup_timeout_seconds": 4.0,
                    "xray_concurrency": 6,
                },
            },
            proxy_url_getter=_empty_proxy_list,
            health=mock_health,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        configs = [_make_config("a.com")]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(result) == 1
        # Verify health.update was called (the fallback path)
        mock_health.update.assert_called_once()
        mock_health.update_sources.assert_called_once()

    async def test_xray_health_ban_threshold(self, monkeypatch) -> None:
        """A fresh Xray pass overrides stale bans even above the threshold."""
        mock_health = MagicMock(spec=HealthHistory)
        mock_health.is_banned.return_value = True
        # The pre-filter runs on config-level bans only; this scenario keeps
        # the configs in the probe batch (e.g. source-level bans), so it must
        # not short-circuit the stage before Xray.
        mock_health.is_config_banned.return_value = False
        mock_health.update.return_value = None
        mock_health.update_sources.return_value = None

        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_probe_url": "https://example.com/probe",
                    "xray_timeout_seconds": 12.0,
                    "xray_startup_timeout_seconds": 4.0,
                    "xray_concurrency": 6,
                },
                "quality": {
                    "health_ban_min_alive": 2,
                },
            },
            proxy_url_getter=_empty_proxy_list,
            health=mock_health,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        configs = [_make_config(f"h{i}.com", 4000 + i) for i in range(5)]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        # All 5 are "banned" in the history, but each just passed its Xray
        # probe: fresh evidence wins and nothing alive is erased.
        assert len(result) == 5
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["output_after_health"] == 5

    async def test_xray_probe_via_proxies_wiring(self, monkeypatch) -> None:
        """xray_probe_via_proxies reaches validate_configs_xray with the pool."""

        async def _pool() -> list[str]:
            return [
                "socks5://p1:1080",
                "socks5://p2:1080",
                "socks5://p3:1080",
            ]

        captured: dict = {}

        async def mock_xray(configs, **kwargs):
            captured.update(kwargs)
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        lv = _make_liveness(
            _xray_settings(
                xray_probe_via_proxies=True,
                xray_proxy_probe_count=3,
            ),
            proxy_url_getter=_pool,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        result = await lv.validate_configs(
            [_make_config("h1.com", 4001)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(result) == 1
        assert captured["probe_via_proxies"] is True
        assert captured["probe_proxy_urls"] == [
            "socks5://p1:1080",
            "socks5://p2:1080",
            "socks5://p3:1080",
        ]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["xray_probe_via_proxies"] is True

    @pytest.mark.parametrize(
        ("label", "expected"),
        [("whitelist", False), ("blacklist", True)],
    )
    async def test_xray_probe_via_proxies_by_list_override(
        self,
        monkeypatch,
        label: str,
        expected: bool,
    ) -> None:
        """The per-list map overrides the global via-proxy flag per list."""

        async def _pool() -> list[str]:
            return [
                "socks5://p1:1080",
                "socks5://p2:1080",
                "socks5://p3:1080",
            ]

        captured: dict = {}

        async def mock_xray(configs, **kwargs):
            captured.update(kwargs)
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        lv = _make_liveness(
            _xray_settings(
                xray_probe_via_proxies=True,
                xray_probe_via_proxies_by_list={"whitelist": False},
                xray_proxy_probe_count=3,
            ),
            proxy_url_getter=_pool,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        result = await lv.validate_configs(
            [_make_config("h1.com", 4001)],
            label=label,
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(result) == 1
        assert captured["probe_via_proxies"] is expected
        assert captured["probe_proxy_urls"] == [
            "socks5://p1:1080",
            "socks5://p2:1080",
            "socks5://p3:1080",
        ]
        stats = lv.context.liveness_stats["lists"][label]
        assert stats["xray_probe_via_proxies"] is expected

    async def test_xray_probe_via_proxies_by_list_uppercase_key(
        self, monkeypatch
    ) -> None:
        """Override keys are case-insensitive: YAML ``WHITELIST: false`` used
        to configure nothing (the lookup key is the lowercase list name)."""

        async def _pool() -> list[str]:
            return ["socks5://p1:1080"]

        captured: dict = {}

        async def mock_xray(configs, **kwargs):
            captured.update(kwargs)
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        lv = _make_liveness(
            _xray_settings(
                xray_probe_via_proxies=True,
                xray_probe_via_proxies_by_list={"WHITELIST": False},
                xray_proxy_probe_count=1,
            ),
            proxy_url_getter=_pool,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        await lv.validate_configs(
            [_make_config("h1.com", 4001)],
            label="whitelist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert captured["probe_via_proxies"] is False

    @pytest.mark.parametrize(
        ("label", "expected"),
        [("whitelist", 0), ("blacklist", 2)],
    )
    async def test_the_per_list_pool_opt_out_beats_min_proxy_successes(
        self,
        monkeypatch,
        label: str,
        expected: int,
    ) -> None:
        """A list that opts out of the pool is not judged by the pool.

        Not a shipped configuration: the shipped one pairs
        ``xray_min_proxy_successes: 0`` with the whitelist opt-out, so the two
        never collided. Raise the bar to 2 and the whitelist was probed
        through the pool anyway — the direct attempt succeeded, then the extra
        pool checks ran and marked living RU servers dead, which is the exact
        0-alive result the opt-out was added to prevent. The opt-out wins; the
        blacklist, which kept the pool, still gets the bar.
        """

        async def _pool() -> list[str]:
            return ["socks5://p1:1080", "socks5://p2:1080", "socks5://p3:1080"]

        captured: dict = {}

        async def mock_xray(configs, **kwargs):
            captured.update(kwargs)
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        lv = _make_liveness(
            _xray_settings(
                xray_probe_via_proxies=True,
                xray_probe_via_proxies_by_list={"whitelist": False},
                xray_proxy_probe_count=3,
                xray_min_proxy_successes=2,
            ),
            proxy_url_getter=_pool,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        result = await lv.validate_configs(
            [_make_config("h1.com", 4001)],
            label=label,
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )

        assert len(result) == 1
        assert captured["min_proxy_successes"] == expected
        stats = lv.context.liveness_stats["lists"][label]
        assert stats["xray_min_proxy_successes"] == expected
        if expected == 0:
            # The operator's value is not silently swallowed — it is reported.
            assert stats["xray_min_proxy_successes_disabled"] is True
            assert stats["xray_min_proxy_successes_requested"] == 2
        else:
            assert "xray_min_proxy_successes_disabled" not in stats

    @pytest.mark.parametrize("empty_map", [False, True])
    async def test_xray_probe_via_proxies_by_list_missing_keeps_global(
        self,
        monkeypatch,
        empty_map: bool,
    ) -> None:
        """A missing or empty per-list map leaves the global flag untouched."""

        async def _pool() -> list[str]:
            return ["socks5://p1:1080", "socks5://p2:1080"]

        captured: dict = {}

        async def mock_xray(configs, **kwargs):
            captured.update(kwargs)
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        extra = {
            "xray_probe_via_proxies": True,
            "xray_proxy_probe_count": 2,
        }
        if empty_map:
            extra["xray_probe_via_proxies_by_list"] = {}
        lv = _make_liveness(
            _xray_settings(**extra),
            proxy_url_getter=_pool,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        result = await lv.validate_configs(
            [_make_config("w1.com", 4101)],
            label="whitelist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(result) == 1
        assert captured["probe_via_proxies"] is True
        stats = lv.context.liveness_stats["lists"]["whitelist"]
        assert stats["xray_probe_via_proxies"] is True

    async def test_xray_pool_required_no_proxies(
        self,
        monkeypatch,
        caplog,
    ) -> None:
        """A required empty pool skips direct Xray validation."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": False,
                    "tls_enabled": False,
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_probe_url": "https://example.com/probe",
                    "xray_timeout_seconds": 12.0,
                    "xray_startup_timeout_seconds": 4.0,
                    "xray_concurrency": 6,
                    "proxy_pool": {
                        "enabled": True,
                        "required": True,
                    },
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        # xray_path not None (the xray required-but-no-proxies path)
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        caplog.set_level(logging.WARNING)
        configs = [_make_config("a.com")]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert result == []
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["reason"] == "no_proxies"
        assert stats["xray_checked"] == 0
        assert "no direct probe" in caplog.text

    async def test_xray_candidate_preselect_whitelist(self, monkeypatch) -> None:
        """_xray_candidate_preselect whitelist branch is exercised."""
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_candidate_limit": 1,
                    "xray_probe_url": "https://example.com/probe",
                    "xray_timeout_seconds": 12.0,
                    "xray_startup_timeout_seconds": 4.0,
                    "xray_concurrency": 6,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        # Mock the aggregate to avoid complex dependency
        mock_aggregator = MagicMock()
        mock_aggregator._whitelist_balance.return_value = [
            _make_config("selected.com", 443),
        ]
        monkeypatch.setattr(
            "src.scheduler.stages.aggregate.Aggregator",
            lambda ctx: mock_aggregator,
        )

        configs = [_make_config(f"h{i}.com", 4000 + i) for i in range(3)]
        result = await lv.validate_configs(
            configs,
            label="whitelist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(result) == 1


# ============================================================================
# Remaining uncovered lines
# ============================================================================


class TestRemainingLines:
    """Cover edge-case branches not exercised by earlier tests."""

    # ---- _redact_proxy_url ValueError (line 152-153) ----

    def test_redact_proxy_url_value_error(self) -> None:
        """parsed.port raises ValueError → <invalid-proxy-url>."""
        result = LivenessValidator._redact_proxy_url("socks5://host:abc")
        assert result == "<invalid-proxy-url>"

    # ---- pool required + no proxies + xray disabled (lines 415-420) ----

    async def test_pool_required_no_proxies_no_xray(self, monkeypatch, caplog) -> None:
        """pool_required, no proxies, xray disabled drops configs (fail-closed)."""
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_url": "",
                    "proxy_pool": {
                        "enabled": True,
                        "required": True,
                    },
                },
            }
        )

        # Mock _validator_proxy_urls to return empty (no proxies)
        async def mock_empty():
            return []

        monkeypatch.setattr(lv, "_validator_proxy_urls", mock_empty)

        caplog.set_level(logging.WARNING)
        configs = [_make_config("a.com")]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=False,
        )
        # Fail-closed: with no proxy pool and Xray disabled there is no
        # validator left, so unvalidated configs must not be published.
        assert len(result) == 0
        assert (
            "dropping the list instead of publishing unvalidated configs" in caplog.text
        )

    # ---- TLS drop_unchecked_after_tls with checkable configs (line 575) ----

    async def test_tls_drop_unchecked_with_checkable(self, monkeypatch) -> None:
        """drop_unchecked_after_tls=True with TLS checkables clears passthrough."""
        lv = _make_liveness(
            {
                "validator": {
                    "tls_enabled": True,
                    "tls_timeout_seconds": 5.0,
                    "tls_concurrency": 120,
                    "drop_unchecked_after_tls": True,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tls(configs, **kwargs):
            return [c for c in configs if c.security == "tls"]

        monkeypatch.setattr(
            "src.validators.tls_check.validate_configs_tls",
            mock_tls,
        )

        configs = [
            _make_config("tls.com", 443, security="tls"),
            _make_config("none.com", 444, security="none"),
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=True,
        )
        # TLS passthrough (none.com) is DROPPED because drop_unchecked=True
        # Only TLS-checked configs survive
        assert len(result) == 1
        assert result[0].security == "tls"

    # ---- TLS stage must not TCP-handshake QUIC protocols ----

    async def test_tls_skips_quic_protocols(self, monkeypatch) -> None:
        """hysteria2/tuic cannot answer a TLS-over-TCP handshake — passthrough."""
        lv = _make_liveness(
            {
                "validator": {
                    "tls_enabled": True,
                    "tls_timeout_seconds": 5.0,
                    "tls_concurrency": 120,
                    "drop_unchecked_after_tls": False,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        seen: list[list[str]] = []

        async def mock_tls(configs, **kwargs):
            seen.append([c.address for c in configs])
            return list(configs)

        monkeypatch.setattr(
            "src.validators.tls_check.validate_configs_tls",
            mock_tls,
        )

        configs = [
            _make_config("tls.com", 443, security="tls"),
            _make_config("hy.com", 444, protocol="hysteria2", security="tls"),
            _make_config("tuic.com", 445, protocol="tuic", security="tls"),
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=True,
            xray_enabled=False,
        )
        # Only the TCP/TLS-capable config reaches the handshake probe; the
        # QUIC ones survive as passthrough instead of dying there.
        assert seen == [["tls.com"]]
        assert [c.address for c in result] == ["tls.com", "hy.com", "tuic.com"]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["tls_unchecked_passthrough"] == 2

    # ---- xray_candidate_limit_by_list (line 707) ----

    async def test_xray_candidate_limit_by_list(self, monkeypatch) -> None:
        """xray_candidate_limit_by_list overrides candidate_limit."""
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_candidate_limit": 100,
                    "xray_candidate_limit_by_list": {"blacklist": 1},
                    "xray_probe_url": "https://example.com/probe",
                    "xray_timeout_seconds": 12.0,
                    "xray_startup_timeout_seconds": 4.0,
                    "xray_concurrency": 6,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        # Mock Aggregator to avoid real country_balanced_limit dependency
        mock_agg = MagicMock()
        mock_agg._country_balanced_limit.return_value = [
            _make_config("selected.com", 443),
        ]
        monkeypatch.setattr(
            "src.scheduler.stages.aggregate.Aggregator",
            lambda ctx: mock_agg,
        )

        configs = [_make_config(f"h{i}.com", 4000 + i) for i in range(5)]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        # Only 1 candidate should be preselected (due to per-list limit)
        assert len(result) == 1

    # ---- xray_probe_urls as list (line 743) ----

    async def test_xray_probe_urls_as_list(self, monkeypatch) -> None:
        """xray_probe_urls as a list is processed correctly."""
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_probe_urls": [
                        "https://p1.com/probe",
                        "https://p2.com/probe",
                    ],
                    "xray_timeout_seconds": 12.0,
                    "xray_startup_timeout_seconds": 4.0,
                    "xray_concurrency": 6,
                    "xray_min_attempt_successes": 1,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        configs = [_make_config("a.com")]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(result) == 1

    # ---- _update_health_callback called (line 839) ----

    async def test_xray_health_callback_invoked(self, monkeypatch) -> None:
        """_update_health_callback is called when provided."""
        callback = MagicMock()
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_probe_url": "https://example.com/probe",
                    "xray_timeout_seconds": 12.0,
                    "xray_startup_timeout_seconds": 4.0,
                    "xray_concurrency": 6,
                },
            },
            proxy_url_getter=_empty_proxy_list,
            update_health_callback=callback,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        configs = [_make_config("a.com")]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(result) == 1
        callback.assert_called_once()

    # ---- _update_source_health_callback called (line 843) ----

    async def test_xray_source_health_callback_invoked(self, monkeypatch) -> None:
        """_update_source_health_callback is called when provided."""
        source_callback = MagicMock()
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_probe_url": "https://example.com/probe",
                    "xray_timeout_seconds": 12.0,
                    "xray_startup_timeout_seconds": 4.0,
                    "xray_concurrency": 6,
                },
            },
            proxy_url_getter=_empty_proxy_list,
            update_source_health_callback=source_callback,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        configs = [_make_config("a.com")]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(result) == 1
        source_callback.assert_called_once()

    # ---- _xray_candidate_preselect non-whitelist (line 880) ----

    async def test_xray_candidate_preselect_non_whitelist(self, monkeypatch) -> None:
        """_xray_candidate_preselect non-whitelist uses country_balanced_limit."""
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "xray_candidate_limit": 1,
                    "xray_probe_url": "https://example.com/probe",
                    "xray_timeout_seconds": 12.0,
                    "xray_startup_timeout_seconds": 4.0,
                    "xray_concurrency": 6,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        # Mock Aggregator to return only 1 config
        mock_agg = MagicMock()
        mock_agg._country_balanced_limit.return_value = [
            _make_config("selected.com", 443),
        ]
        monkeypatch.setattr(
            "src.scheduler.stages.aggregate.Aggregator",
            lambda ctx: mock_agg,
        )

        configs = [_make_config(f"h{i}.com", 4000 + i) for i in range(3)]
        result = await lv.validate_configs(
            configs,
            label="blacklist",  # not whitelist
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(result) == 1

    # ---- TCP remaining_alive break (line 486) ----

    async def test_tcp_remaining_alive_break(self, monkeypatch) -> None:
        """remaining_alive <= 0 break after finding max_alive."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tcp_timeout_seconds": 5.0,
                    "tcp_concurrency": 300,
                    "tcp_max_alive": 1,
                    "tcp_candidate_limit": 1,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp_single(batch, **kwargs):
            """Treat the first config as alive, but we only get 1 per batch."""
            return list(batch)

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            mock_tcp_single,
        )

        configs = [_make_config("a.com"), _make_config("b.com")]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        # max_alive=1 means only 1 config checked (strict mode, no passthrough)
        assert len(result) == 1
        assert result[0].address == "a.com"


# ============================================================================
# Regression: xray_drop_unsupported=false with a mixed protocol list
# ============================================================================


def _xray_settings(**extra) -> dict:
    validator = {
        "xray_enabled": True,
        "xray_executable": "/usr/bin/xray",
        "xray_probe_url": "https://example.com/probe",
        "xray_timeout_seconds": 12.0,
        "xray_startup_timeout_seconds": 4.0,
        "xray_concurrency": 6,
    }
    validator.update(extra)
    return {"validator": validator}


def _patch_xray(monkeypatch, alive_prefix: str = "ok") -> None:
    """Patch the xray probe so only ``alive_prefix`` vless configs pass."""
    monkeypatch.setattr(
        "src.validators.xray_probe.find_xray_executable",
        lambda p: "/usr/bin/xray",
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.is_xray_supported",
        lambda cfg, **_kwargs: cfg.protocol == "vless",
    )

    async def mock_xray(configs, **kwargs):
        alive = []
        for cfg in configs:
            cfg.xray_was_checked = True
            if cfg.address.startswith(alive_prefix):
                cfg.is_alive = True
                alive.append(cfg)
        return alive

    monkeypatch.setattr(
        "src.validators.xray_probe.validate_configs_xray",
        mock_xray,
    )


class TestXrayUnsupportedHandling:
    """xray_drop_unsupported must be honoured for mixed protocol lists."""

    @staticmethod
    def _mixed_configs() -> list[Config]:
        return [
            _make_config("ok0.com", 4000, protocol="vless"),
            _make_config("hy0.com", 4001, protocol="hysteria2"),
            _make_config("dead1.com", 4002, protocol="vless"),
            _make_config("hy1.com", 4003, protocol="hysteria2"),
            _make_config("ok2.com", 4004, protocol="vless"),
        ]

    async def test_unsupported_kept_when_drop_disabled(self, monkeypatch) -> None:
        """Unsupported protocols survive in original order when kept."""
        lv = _make_liveness(
            _xray_settings(xray_drop_unsupported=False),
            proxy_url_getter=_empty_proxy_list,
        )
        _patch_xray(monkeypatch)

        result = await lv.validate_configs(
            self._mixed_configs(),
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )

        assert [cfg.address for cfg in result] == [
            "ok0.com",
            "hy0.com",
            "hy1.com",
            "ok2.com",
        ]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["xray_unsupported"] == 2
        assert stats["xray_unsupported_kept"] == 2

    async def test_unsupported_dropped_when_drop_enabled(self, monkeypatch) -> None:
        """The default (drop) behaviour keeps only Xray-alive configs."""
        lv = _make_liveness(
            _xray_settings(xray_drop_unsupported=True),
            proxy_url_getter=_empty_proxy_list,
        )
        _patch_xray(monkeypatch)

        result = await lv.validate_configs(
            self._mixed_configs(),
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )

        assert [cfg.address for cfg in result] == ["ok0.com", "ok2.com"]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert "xray_unsupported_kept" not in stats

    async def test_kept_unsupported_counted_in_stage_output(self, monkeypatch) -> None:
        """output_after_* must describe the merged list the stage returns."""
        lv = _make_liveness(
            _xray_settings(xray_drop_unsupported=False),
            proxy_url_getter=_empty_proxy_list,
        )
        _patch_xray(monkeypatch)

        result = await lv.validate_configs(
            self._mixed_configs(),
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )

        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert len(result) == 4
        assert stats["xray_alive"] == 2
        assert stats["output_after_xray"] == len(result)
        assert stats["output_after_health"] == len(result)

    async def test_kept_unsupported_still_obey_source_ban(self, monkeypatch) -> None:
        """A banned source must not slip back in via an unprobed protocol.

        A config that passed its Xray probe overrides the ban (fresh
        evidence), but an unsupported protocol carries no such evidence.
        """
        settings = _xray_settings(xray_drop_unsupported=False)
        settings["quality"] = {"health_ban_min_alive": 0}
        lv = _make_liveness(settings, proxy_url_getter=_empty_proxy_list)
        _patch_xray(monkeypatch)
        lv.health.load()["sources"]["bad-src"] = {"banned_until": 9_999_999_999}

        configs = [
            _make_config("ok0.com", 4000, protocol="vless", source_name="bad-src"),
            _make_config("hy0.com", 4001, protocol="hysteria2", source_name="bad-src"),
            _make_config("ok1.com", 4002, protocol="vless", source_name="good-src"),
            _make_config("hy1.com", 4003, protocol="hysteria2", source_name="good-src"),
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )

        # ok0 passed Xray right now and survives despite the source ban;
        # hy0 was never probed and stays banned.
        assert [cfg.address for cfg in result] == ["ok0.com", "ok1.com", "hy1.com"]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["output_after_health"] == 3


# ============================================================================
# Regression: fail-open must not bypass the Xray stage
# ============================================================================


class TestFailOpenDoesNotSkipXray:
    """A TCP/TLS fail-open keeps configs unfiltered but still runs Xray."""

    async def test_tcp_fail_open_still_requires_xray(self, monkeypatch) -> None:
        """Required-but-missing xray drops everything even after a TCP fail-open."""
        lv = _make_liveness(
            _xray_settings(
                tcp_enabled=True,
                tcp_timeout_seconds=5.0,
                tcp_concurrency=300,
                min_alive_to_filter=10,
                fail_open_on_low_alive=True,
                xray_required=True,
            ),
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            return []

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: None,
        )

        result = await lv.validate_configs(
            [_make_config(f"h{i}.com", 4000 + i) for i in range(3)],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
            xray_enabled=True,
        )

        assert result == []
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["fail_open"] is True
        assert stats["reason"] == "xray_unavailable"

    async def test_tcp_fail_open_configs_reach_xray(self, monkeypatch) -> None:
        """All configs — not only TCP-alive ones — are handed to Xray."""
        lv = _make_liveness(
            _xray_settings(
                tcp_enabled=True,
                tcp_timeout_seconds=5.0,
                tcp_concurrency=300,
                min_alive_to_filter=10,
                fail_open_on_low_alive=True,
            ),
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            return []

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
        _patch_xray(monkeypatch)

        configs = [
            _make_config("ok0.com", 4000, protocol="vless"),
            _make_config("dead1.com", 4001, protocol="vless"),
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
            xray_enabled=True,
        )

        assert [cfg.address for cfg in result] == ["ok0.com"]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["fail_open"] is True
        assert stats["xray_checked"] == 2

    async def test_tcp_fail_open_without_xray_keeps_old_behaviour(
        self,
        monkeypatch,
    ) -> None:
        """Without Xray a TCP fail-open still returns the untouched input list."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tls_enabled": True,
                    "tcp_timeout_seconds": 5.0,
                    "tcp_concurrency": 300,
                    "min_alive_to_filter": 10,
                    "fail_open_on_low_alive": True,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            return []

        async def mock_tls(configs, **kwargs):
            msg = "TLS must not run after a TCP fail-open"
            raise AssertionError(msg)

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
        monkeypatch.setattr("src.validators.tls_check.validate_configs_tls", mock_tls)

        configs = [
            _make_config(f"h{i}.com", 4000 + i, security="tls") for i in range(3)
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=True,
        )

        assert result == configs

    async def test_tls_fail_open_still_runs_xray(self, monkeypatch) -> None:
        """A TLS fail-open no longer returns pre-TLS configs unvalidated."""
        lv = _make_liveness(
            _xray_settings(
                tls_enabled=True,
                tls_timeout_seconds=5.0,
                tls_concurrency=120,
                min_alive_to_filter=10,
                fail_open_on_low_alive=True,
            ),
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tls(configs, **kwargs):
            return []

        monkeypatch.setattr("src.validators.tls_check.validate_configs_tls", mock_tls)
        _patch_xray(monkeypatch)

        configs = [
            _make_config("ok0.com", 4000, protocol="vless", security="tls"),
            _make_config("dead1.com", 4001, protocol="vless", security="tls"),
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=True,
            xray_enabled=True,
        )

        assert [cfg.address for cfg in result] == ["ok0.com"]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["fail_open"] is True
        assert stats["xray_checked"] == 2

    async def test_tcp_fail_open_records_step_output(self, monkeypatch) -> None:
        """A TCP fail-open must report the unfiltered list as its output."""
        lv = _make_liveness(
            _xray_settings(
                tcp_enabled=True,
                tcp_timeout_seconds=5.0,
                tcp_concurrency=300,
                min_alive_to_filter=10,
                fail_open_on_low_alive=True,
            ),
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            return []

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
        _patch_xray(monkeypatch)

        configs = [
            _make_config("ok0.com", 4000, protocol="vless"),
            _make_config("dead1.com", 4001, protocol="vless"),
        ]
        await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
            xray_enabled=True,
        )

        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["fail_open"] is True
        assert stats["output_after_tcp"] == 2

    async def test_tls_fail_open_records_step_output(self, monkeypatch) -> None:
        """A fail-open must still report how many configs left TCP and TLS."""
        lv = _make_liveness(
            _xray_settings(
                tcp_enabled=True,
                tls_enabled=True,
                tcp_timeout_seconds=5.0,
                tcp_concurrency=300,
                tls_timeout_seconds=5.0,
                tls_concurrency=120,
                min_alive_to_filter=10,
                fail_open_on_low_alive=True,
            ),
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            return list(batch)

        async def mock_tls(configs, **kwargs):
            return []

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
        monkeypatch.setattr("src.validators.tls_check.validate_configs_tls", mock_tls)
        _patch_xray(monkeypatch)

        configs = [
            _make_config("ok0.com", 4000, protocol="vless", security="tls"),
            _make_config("dead1.com", 4001, protocol="vless", security="tls"),
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=True,
            xray_enabled=True,
        )

        assert [cfg.address for cfg in result] == ["ok0.com"]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        # TCP passed 2 through, then the TLS fail-open kept the same 2.
        assert stats["output_after_tcp"] == 2
        assert stats["output_after_tls"] == 2


# ============================================================================
# Regression: liveness_stats defaults must match the effective defaults
# ============================================================================


class TestLivenessStatsDefaults:
    """run-summary.json must not report proxy settings that were never used."""

    async def test_defaults_match_effective_values(self) -> None:
        """Without a validator.proxy_pool section the pool is off, not on."""
        lv = _make_liveness({"validator": {"tcp_enabled": True}})

        await lv.validate_by_list({})

        stats = lv.context.liveness_stats
        assert stats["proxy_pool_enabled"] is False
        assert stats["proxy_pool_required"] is False
        assert stats["proxy_attempts_per_config"] == 5
        assert stats["tls_proxy_attempts_per_config"] == 5


# ============================================================================
# Regression: health history, thresholds and reasons outside the Xray branch
# ============================================================================


class TestHealthHistoryWithoutXray:
    """The quality block must not depend on the Xray stage running."""

    async def test_tcp_only_run_updates_health_and_sources(self, monkeypatch) -> None:
        """health.update()/update_sources() ran only inside the Xray branch.

        With xray_enabled: false the history file was rewritten empty on every
        run, so ban_after_consecutive_failures, ban_cooldown_hours and
        source_bad_runs_to_ban never had anything to work with.
        """
        lv = _make_liveness(
            {
                "validator": {"tcp_enabled": True, "min_alive_to_filter": 1},
                "quality": {"health_history_enabled": True},
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            alive = []
            for index, cfg in enumerate(batch):
                cfg.is_alive = index == 0
                if cfg.is_alive:
                    alive.append(cfg)
            return alive

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)

        configs = [
            _make_config(f"h{i}.com", 4000 + i, source_name="src-a") for i in range(3)
        ]
        await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )

        history = lv.health.load()
        assert len(history["configs"]) == 3
        records = list(history["configs"].values())
        assert sum(1 for r in records if r["passes"] == 1) == 1
        assert sum(1 for r in records if r["fails"] == 1) == 2
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["sources"]["src-a"] == {"checked": 3, "alive": 1}

    async def test_source_ban_keeps_freshly_probed_configs(self, monkeypatch) -> None:
        """A source ban must not erase configs probed alive in this pass.

        ``_drop_banned`` used to feed every survivor — including configs that
        had just passed their TCP probe — through ``is_banned``, so one
        source-level ban wiped an entire freshly validated list.
        """
        lv = _make_liveness(
            {
                "validator": {"tcp_enabled": True, "min_alive_to_filter": 1},
                "quality": {
                    "health_history_enabled": True,
                    "health_ban_min_alive": 0,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )
        configs = [
            _make_config(f"h{i}.com", 4000 + i, source_name="bad-src") for i in range(3)
        ]
        lv.health._cache = {
            "configs": {},
            "sources": {"bad-src": {"banned_until": 4102444800}},
        }

        async def mock_tcp(batch, **kwargs):
            for cfg in batch:
                cfg.is_alive = True
            return list(batch)

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)

        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        # Fresh evidence outranks the stale source-level ban.
        assert [cfg.address for cfg in result] == ["h0.com", "h1.com", "h2.com"]
        assert configs[0].quality_block_reason is None

    async def test_source_ban_still_drops_unprobed_configs(self, monkeypatch) -> None:
        """Recorded bans stay enforced for configs the probes never judged.

        The fresh-verdict exemption covers configs probed in this pass only:
        an unprobed config (here: a TCP skip-list protocol riding through as
        passthrough) from a banned source is still dropped.
        """
        lv = _make_liveness(
            {
                "validator": {"tcp_enabled": True, "min_alive_to_filter": 1},
                "quality": {
                    "health_history_enabled": True,
                    "health_ban_min_alive": 0,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )
        lv.health._cache = {
            "configs": {},
            "sources": {"bad-src": {"banned_until": 4102444800}},
        }

        async def mock_tcp(batch, **kwargs):
            for cfg in batch:
                if cfg.protocol == "vless":
                    cfg.is_alive = True
            return [cfg for cfg in batch if cfg.protocol == "vless"]

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)

        configs = [
            _make_config("fresh.com", 4000, source_name="bad-src"),
            _make_config(
                "unprobed.com",
                4001,
                protocol="hysteria2",
                source_name="bad-src",
            ),
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        assert [cfg.address for cfg in result] == ["fresh.com"]
        assert configs[1].quality_block_reason == "source_ban"

    async def test_health_updates_go_through_injected_callbacks(
        self,
        monkeypatch,
    ) -> None:
        """The runner injects its own health callbacks; they must be used."""
        recorded: list[list[Config]] = []
        source_calls: list[dict] = []
        lv = _make_liveness(
            {
                "validator": {"tcp_enabled": True, "min_alive_to_filter": 1},
                "quality": {"health_history_enabled": True},
            },
            proxy_url_getter=_empty_proxy_list,
            update_health_callback=recorded.append,
            update_source_health_callback=lambda cfgs, stats: source_calls.append(
                stats,
            ),
        )

        async def mock_tcp(batch, **kwargs):
            for cfg in batch:
                cfg.is_alive = True
            return list(batch)

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)

        await lv.validate_configs(
            [_make_config("h1.com", 443)],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        assert len(recorded) == 1
        assert len(recorded[0]) == 1
        list_stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert source_calls == [list_stats]

    async def test_unprobed_configs_are_not_recorded(self, monkeypatch) -> None:
        """Only configs a validator actually judged reach the history."""
        lv = _make_liveness(
            {
                "validator": {"tcp_enabled": True, "min_alive_to_filter": 1},
                "quality": {"health_history_enabled": True},
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            # Emulates the address guard: the second config never gets a socket.
            batch[0].is_alive = True
            return [batch[0]]

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)

        configs = [_make_config("h0.com", 4000), _make_config("h1.com", 4001)]
        await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        assert len(lv.health.load()["configs"]) == 1


class TestLivenessReportingRegressions:
    """Per-list statistics must describe what really happened."""

    async def test_empty_required_pool_reports_no_proxies_and_runs_no_xray(
        self,
        monkeypatch,
    ) -> None:
        """An empty required pool short-circuits before any Xray probe.

        The previous name said the reason was *cleared when Xray validates*,
        which is the opposite of what happens: the Xray stage never runs, so
        nothing can clear the reason. A future reader who believed the name
        would "fix" the early return and break the reporting it exists for.
        The Xray mocks below are therefore deliberate dead weight — they prove
        the stage is NOT reached.
        """
        lv = _make_liveness(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "proxy_pool": {"enabled": True, "required": True},
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        await lv.validate_configs(
            [_make_config("h1.com", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["reason"] == "no_proxies"
        assert stats["proxy_pool_empty"] is True
        assert stats["xray_checked"] == 0

    async def test_min_alive_counts_only_checked_candidates(
        self,
        monkeypatch,
        caplog,
    ) -> None:
        """The fail-open threshold must not include candidates never tried.

        With tcp_candidate_limit * tcp_search_rounds below the candidate count
        the untried remainder was counted as dead, which made the threshold
        unreachable and fired the fail-open on every run.
        """
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tcp_candidate_limit": 2,
                    "tcp_search_rounds": 1,
                    "min_alive_to_filter": 5,
                    "fail_open_on_low_alive": True,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            for cfg in batch:
                cfg.is_alive = True
            return list(batch)

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)

        caplog.set_level(logging.WARNING)
        configs = [_make_config(f"h{i}.com", 4000 + i) for i in range(10)]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["tcp_checked"] == 2
        assert stats["min_alive_to_filter_tcp"] == 2
        assert stats["fail_open"] is False
        assert len(result) == 2

    async def test_tls_skip_after_tcp_fail_open_is_recorded(self, monkeypatch) -> None:
        """A TLS stage skipped by the fail-open must leave a trace."""
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tls_enabled": True,
                    "xray_enabled": True,
                    "xray_executable": "/usr/bin/xray",
                    "min_alive_to_filter": 10,
                    "fail_open_on_low_alive": True,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **kwargs):
            for cfg in batch:
                cfg.is_alive = False
            return []

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "",
        )

        await lv.validate_configs(
            [_make_config("h1.com", 443, security="tls")],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=True,
            xray_enabled=True,
        )
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["tls_skipped"] == "tcp_fail_open"


# ============================================================================
# sing-box integration (hysteria2/tuic L3 probe)
# ============================================================================


class TestSingboxIntegration:
    async def test_hy2_probed_by_singbox(self, monkeypatch) -> None:
        """hysteria2 configs go through sing-box instead of dying unsupported."""
        health_callback = MagicMock()
        lv = _make_liveness(
            _xray_settings(singbox_enabled=True),
            proxy_url_getter=_empty_proxy_list,
            update_health_callback=health_callback,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: cfg.protocol == "vless",
        )
        monkeypatch.setattr(
            "src.validators.singbox_probe.find_singbox_executable",
            lambda p: "/usr/bin/sing-box",
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        async def mock_singbox(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        monkeypatch.setattr(
            "src.validators.singbox_probe.validate_configs_singbox",
            mock_singbox,
        )

        configs = [
            _make_config("ok.com", 4000, protocol="vless"),
            _make_config("hy.com", 4001, protocol="hysteria2", security="tls"),
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert [cfg.protocol for cfg in result] == ["vless", "hysteria2"]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["singbox_alive"] == 1
        assert stats["xray_checked"] == 1
        assert stats["xray_alive"] == 1
        health_callback.assert_called_once()
        assert {cfg.address for cfg in health_callback.call_args.args[0]} == {
            "ok.com",
            "hy.com",
        }

    async def test_singbox_runs_and_records_with_xray_disabled(
        self, monkeypatch
    ) -> None:
        health_callback = MagicMock()
        source_callback = MagicMock()
        lv = _make_liveness(
            _xray_settings(xray_enabled=False, singbox_enabled=True),
            proxy_url_getter=_empty_proxy_list,
            update_health_callback=health_callback,
            update_source_health_callback=source_callback,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda _path: None,
        )
        monkeypatch.setattr(
            "src.validators.singbox_probe.find_singbox_executable",
            lambda _path: "/usr/bin/sing-box",
        )
        singbox = AsyncMock()

        async def mark_alive(configs, **_kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        singbox.side_effect = mark_alive
        monkeypatch.setattr(
            "src.validators.singbox_probe.validate_configs_singbox",
            singbox,
        )
        cfg = _make_config(
            "quic.example",
            443,
            protocol="hysteria2",
            security="tls",
            source_name="quic-source",
        )

        result = await lv.validate_by_list({"blacklist": [cfg]})

        assert result["blacklist"] == [cfg]
        singbox.assert_awaited_once()
        health_callback.assert_called_once_with([cfg])
        source_callback.assert_called_once()
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert lv.context.liveness_stats["xray_enabled"] is False
        assert stats["xray_candidates"] == 0
        assert stats["singbox_candidates"] == 1
        assert stats["singbox_checked"] == 1
        assert stats["singbox_alive"] == 1
        assert stats["xray_checked"] == 0
        assert stats["xray_alive"] == 0

    async def test_optional_xray_binary_does_not_skip_singbox(
        self, monkeypatch
    ) -> None:
        lv = _make_liveness(
            _xray_settings(
                xray_required=False,
                singbox_enabled=True,
            ),
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda _path: None,
        )
        monkeypatch.setattr(
            "src.validators.singbox_probe.find_singbox_executable",
            lambda _path: "/usr/bin/sing-box",
        )
        xray_probe = AsyncMock()

        async def mock_singbox(configs, **_kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            xray_probe,
        )
        monkeypatch.setattr(
            "src.validators.singbox_probe.validate_configs_singbox",
            mock_singbox,
        )
        configs = [
            _make_config("vless.example", 443, protocol="vless"),
            _make_config("quic.example", 443, protocol="hysteria2"),
        ]

        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
            singbox_enabled=True,
        )

        assert result == configs
        xray_probe.assert_not_awaited()
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["xray_candidates"] == 0
        assert stats["xray_unavailable_retained"] == 1
        assert stats["singbox_checked"] == 1
        assert stats["singbox_alive"] == 1

    async def test_singbox_unavailable_drops_hy2(self, monkeypatch) -> None:
        """No sing-box binary -> hy2 keeps the old 'unsupported' fate."""
        lv = _make_liveness(
            _xray_settings(singbox_enabled=True),
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: cfg.protocol == "vless",
        )
        monkeypatch.setattr(
            "src.validators.singbox_probe.find_singbox_executable",
            lambda p: None,
        )

        async def mock_xray(configs, **kwargs):
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        result = await lv.validate_configs(
            [
                _make_config("ok.com", 4000, protocol="vless"),
                _make_config("hy.com", 4001, protocol="hysteria2", security="tls"),
            ],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert [cfg.protocol for cfg in result] == ["vless"]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats.get("singbox_alive") is None

    async def test_singbox_disabled_by_default_drops_hy2(self, monkeypatch) -> None:
        lv = _make_liveness(
            _xray_settings(),
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: cfg.protocol == "vless",
        )

        async def mock_xray(configs, **kwargs):
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        monkeypatch.setattr(
            "src.validators.singbox_probe.find_singbox_executable",
            lambda p: "/usr/bin/sing-box",
        )

        result = await lv.validate_configs(
            [_make_config("hy.com", 4001, protocol="hysteria2", security="tls")],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert result == []

    async def test_singbox_skipped_when_budget_full(self, monkeypatch) -> None:
        """A saturated Xray budget must not turn into 'unlimited' for sing-box."""
        lv = _make_liveness(
            _xray_settings(singbox_enabled=True, xray_max_alive=1),
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: cfg.protocol == "vless",
        )
        monkeypatch.setattr(
            "src.validators.singbox_probe.find_singbox_executable",
            lambda p: "/usr/bin/sing-box",
        )

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        async def mock_singbox(configs, **kwargs):  # pragma: no cover - must not run
            raise AssertionError("sing-box must not run with a full budget")

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        monkeypatch.setattr(
            "src.validators.singbox_probe.validate_configs_singbox",
            mock_singbox,
        )

        result = await lv.validate_configs(
            [
                _make_config("ok.com", 4000, protocol="vless"),
                _make_config("ok2.com", 4002, protocol="vless"),
                _make_config("hy.com", 4001, protocol="hysteria2", security="tls"),
            ],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert all(cfg.protocol == "vless" for cfg in result)
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["singbox_skipped"] == "budget_full"


# ============================================================================
# Verification TTL cache
# ============================================================================


class TestVerificationTtl:
    async def test_fresh_configs_get_single_attempt(self, monkeypatch) -> None:
        lv = _make_liveness(
            _xray_settings(verification_ttl_minutes=60, xray_attempts_per_config=2),
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        # Record a pass "just now" for one config.
        fresh_cfg = _make_config("fresh.com", 4000, is_alive=True)
        stale_cfg = _make_config("stale.com", 4001)
        lv.health.update([fresh_cfg])
        record = lv.health.load()["configs"][lv.health.config_key(fresh_cfg)]
        record["last_alive"] = int(time.time())

        attempts_seen: list[int] = []

        async def mock_xray(configs, **kwargs):
            attempts_seen.append(int(kwargs.get("attempts_per_config", 0)))
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        result = await lv.validate_configs(
            [fresh_cfg, stale_cfg],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(result) == 2
        # One call for fresh (1 attempt), one for stale (full attempts).
        assert sorted(attempts_seen) == [1, 2]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["xray_fresh_verified"] == 1

    async def test_fresh_budget_reserved_for_new_candidates(self, monkeypatch) -> None:
        """Fresh re-probes must not consume the whole alive budget."""
        lv = _make_liveness(
            _xray_settings(verification_ttl_minutes=60, xray_max_alive=4),
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        fresh_cfg = _make_config("fresh.com", 4000, is_alive=True)
        stale_cfg = _make_config("stale.com", 4001)
        lv.health.update([fresh_cfg])
        record = lv.health.load()["configs"][lv.health.config_key(fresh_cfg)]
        record["last_alive"] = int(time.time())

        budgets: list[int] = []

        async def mock_xray(configs, **kwargs):
            budgets.append(int(kwargs.get("max_alive", 0)))
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        await lv.validate_configs(
            [fresh_cfg, stale_cfg],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        # Fresh gets at most half of max_alive (4 -> 2); the unused headroom
        # plus the reserved half flows to the stale (new-candidate) call.
        assert budgets == [2, 3]

    async def test_ttl_zero_disables_split(self, monkeypatch) -> None:
        lv = _make_liveness(
            _xray_settings(),
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        fresh_cfg = _make_config("fresh.com", 4000, is_alive=True)
        lv.health.update([fresh_cfg])

        calls: list[list[str]] = []

        async def mock_xray(configs, **kwargs):
            calls.append([cfg.address for cfg in configs])
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        await lv.validate_configs(
            [fresh_cfg],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(calls) == 1
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert "xray_fresh_verified" not in stats

    async def test_ttl_fresh_failure_gets_standard_retry(self, monkeypatch) -> None:
        """A failed fast re-probe must be retried before it counts toward a ban.

        The TTL path probes with attempts_per_config=1; without the retry,
        two unlucky single-probe runs in a row banned exactly the servers
        that had recently passed (2 consecutive failures -> 12h ban).
        """
        lv = _make_liveness(
            _xray_settings(
                verification_ttl_minutes=60,
                xray_attempts_per_config=2,
            ),
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        fresh_cfg = _make_config("fresh.com", 4000, is_alive=True)
        lv.health.update([fresh_cfg])
        record = lv.health.load()["configs"][lv.health.config_key(fresh_cfg)]
        record["last_alive"] = int(time.time())

        calls: list[tuple[list[str], int | None]] = []

        async def mock_xray(configs, **kwargs):
            calls.append(
                ([c.address for c in configs], kwargs.get("attempts_per_config"))
            )
            for cfg in configs:
                cfg.xray_was_checked = True
            if len(calls) == 1:
                # The cheap single re-probe transiently fails. The real
                # validator records that verdict on the config, so the mock
                # does too — a returned [] with is_alive untouched would be
                # indistinguishable from a config the pass never judged.
                for cfg in configs:
                    cfg.is_alive = False
                return []
            for cfg in configs:
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        result = await lv.validate_configs(
            [fresh_cfg],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        # Second call happened, with standard attempts, and the config survived.
        assert [addr for addr, _ in calls] == [["fresh.com"], ["fresh.com"]]
        assert calls[0][1] == 1
        assert calls[1][1] == 2
        assert [cfg.address for cfg in result] == ["fresh.com"]
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["xray_fresh_retried"] == 1

    async def test_trimmed_surplus_is_not_retried(self, monkeypatch) -> None:
        """An early-stop trim is surplus, never a failure.

        validate_configs_xray trims its selection to max_alive, and every
        trimmed config had already passed. The stage used to hand those back
        as ``failed_fresh``: they were re-probed with a second budget and then
        reset to None, so a surplus success was recorded as "no verdict,
        retry next run" and never counted as a pass.
        """
        lv = _make_liveness(
            _xray_settings(
                verification_ttl_minutes=60,
                xray_attempts_per_config=2,
            ),
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        surplus = _make_config("surplus.example", 4001, is_alive=True)
        kept = _make_config("kept.example", 4002, is_alive=True)
        for cfg in (surplus, kept):
            lv.health.update([cfg])
            lv.health.load()["configs"][lv.health.config_key(cfg)]["last_alive"] = int(
                time.time()
            )
        calls: list[tuple[list[str], int | None]] = []

        async def mock_xray(configs, **kwargs):
            calls.append(
                ([c.address for c in configs], kwargs.get("attempts_per_config"))
            )
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            # Both configs pass; only the first is selected for the output.
            return list(configs[:1])

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        started = int(time.time())

        result = await lv.validate_configs(
            [surplus, kept],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )

        # One pass only: no retry for a config that already proved alive.
        assert calls == [(["surplus.example", "kept.example"], 1)]
        assert [cfg.address for cfg in result] == ["surplus.example"]
        assert kept.is_alive is True
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["xray_fresh_trimmed"] == 1
        assert "xray_fresh_retried" not in stats
        # The pass is on record — the run's evidence survived the trim.
        record = lv.health.load()["configs"][lv.health.config_key(surplus)]
        assert record["last_alive"] >= started
        assert record.get("consecutive_failures", 0) == 0

    async def test_fresh_retry_shares_one_per_config_deadline_map(
        self, monkeypatch
    ) -> None:
        lv = _make_liveness(
            _xray_settings(
                singbox_enabled=True,
                verification_ttl_minutes=60,
                xray_attempts_per_config=2,
                xray_per_config_timeout_seconds=5.0,
                singbox_per_config_timeout_seconds=7.0,
            ),
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda _path: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: cfg.protocol == "vless",
        )
        monkeypatch.setattr(
            "src.validators.singbox_probe.find_singbox_executable",
            lambda _path: "/usr/bin/sing-box",
        )
        fresh = _make_config("fresh.example", 443, protocol="vless", is_alive=True)
        quic = _make_config("quic.example", 443, protocol="hysteria2")
        lv.health.update([fresh])
        record = lv.health.load()["configs"][lv.health.config_key(fresh)]
        record["last_alive"] = int(time.time())
        calls: list[dict] = []

        async def mock_xray(configs, **kwargs):
            calls.append(kwargs)
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = False
            return []

        async def mock_singbox(configs, **kwargs):
            calls.append(kwargs)
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        monkeypatch.setattr(
            "src.validators.singbox_probe.validate_configs_singbox",
            mock_singbox,
        )

        await lv.validate_configs(
            [fresh, quic],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
            singbox_enabled=True,
        )

        xray_calls = [
            call for call in calls if call.get("progress_label") == "blacklist Xray"
        ]
        singbox_calls = [call for call in calls if "singbox_path" in call]
        assert len(xray_calls) == 2
        assert (
            xray_calls[0]["per_config_deadlines"]
            is xray_calls[1]["per_config_deadlines"]
        )
        assert singbox_calls[0]["per_config_timeout"] == 7.0
        assert (
            singbox_calls[0]["per_config_deadlines"]
            is not xray_calls[0]["per_config_deadlines"]
        )


# ============================================================================
# Mid-run pool death check (_pool_died_after_empty_list)
# ============================================================================


class TestPoolDiedAfterEmptyList:
    async def test_partial_death_prunes_dead_proxies(self, monkeypatch) -> None:
        lv = _make_liveness(
            {"validator": {"proxy_pool": {"enabled": True}}},
        )
        lv._validator_proxy_urls_cache = [
            "socks5://10.0.0.1:1080",
            "socks5://10.0.0.2:1080",
        ]
        recorded: list[tuple[str, bool]] = []

        class FakeHistory:
            def record(self, proxy_url: str, success: bool, latency_ms=None):
                recorded.append((proxy_url, success))

        lv._proxy_health_history = FakeHistory()

        async def fake_connects(proxy_url, **kwargs):
            return proxy_url == "socks5://10.0.0.2:1080"

        monkeypatch.setattr(
            "src.validators.proxy_pool.proxy_connects",
            fake_connects,
        )

        await lv._pool_died_after_empty_list("blacklist")

        assert lv._validator_proxy_urls_cache == ["socks5://10.0.0.2:1080"]
        assert sorted(recorded) == [
            ("socks5://10.0.0.1:1080", False),
            ("socks5://10.0.0.2:1080", True),
        ]

    async def test_total_death_invalidates_cache_once(self, monkeypatch) -> None:
        lv = _make_liveness(
            {"validator": {"proxy_pool": {"enabled": True}}},
        )
        lv._validator_proxy_urls_cache = ["socks5://10.0.0.1:1080"]

        connect_calls: list[str] = []

        async def fake_connects(proxy_url, **kwargs):
            connect_calls.append(proxy_url)
            return False

        monkeypatch.setattr(
            "src.validators.proxy_pool.proxy_connects",
            fake_connects,
        )

        await lv._pool_died_after_empty_list("blacklist")
        assert lv._validator_proxy_urls_cache is None
        assert lv._pool_refetch_used is True

        # A second zero-alive list in the same run does not re-fetch again.
        await lv._pool_died_after_empty_list("whitelist")
        assert len(connect_calls) == 1

    async def test_disabled_pool_is_a_noop(self, monkeypatch) -> None:
        lv = _make_liveness({"validator": {"proxy_pool": {"enabled": False}}})
        called = False

        async def fake_connects(proxy_url, **kwargs):
            nonlocal called
            called = True
            return False

        monkeypatch.setattr(
            "src.validators.proxy_pool.proxy_connects",
            fake_connects,
        )
        lv._pool_refetch_used = False
        lv._validator_proxy_urls_cache = None
        await lv._pool_died_after_empty_list("blacklist")
        assert not called

    async def test_refresh_knob_disabled_is_a_noop(self, monkeypatch) -> None:
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_pool": {
                        "enabled": True,
                        "health": {"refresh_if_below_min": False},
                    },
                },
            },
        )
        called = False

        async def fake_connects(proxy_url, **kwargs):
            nonlocal called
            called = True
            return False

        monkeypatch.setattr(
            "src.validators.proxy_pool.proxy_connects",
            fake_connects,
        )
        lv._validator_proxy_urls_cache = ["socks5://10.0.0.1:1080"]
        await lv._pool_died_after_empty_list("blacklist")
        assert not called
        assert lv._validator_proxy_urls_cache == ["socks5://10.0.0.1:1080"]

    async def test_explicit_only_cache_is_a_noop(self, monkeypatch) -> None:
        import os

        lv = _make_liveness(
            {
                "validator": {
                    "proxy_pool": {"enabled": True},
                    "proxy_url": "socks5://exp:1",
                }
            },
        )
        called = False

        async def fake_connects(proxy_url, **kwargs):
            nonlocal called
            called = True
            return False

        monkeypatch.setattr(
            "src.validators.proxy_pool.proxy_connects",
            fake_connects,
        )
        monkeypatch.setattr(os, "environ", {**os.environ})
        lv._validator_proxy_urls_cache = ["socks5://exp:1"]
        await lv._pool_died_after_empty_list("blacklist")
        assert not called

    async def test_healthy_pool_untouched(self, monkeypatch) -> None:
        """All proxies respond → the zero-alive verdict is the lists', cache stays."""
        lv = _make_liveness(
            {"validator": {"proxy_pool": {"enabled": True}}},
        )
        lv._validator_proxy_urls_cache = ["socks5://10.0.0.1:1080"]

        async def fake_connects(proxy_url, **kwargs):
            return True

        monkeypatch.setattr(
            "src.validators.proxy_pool.proxy_connects",
            fake_connects,
        )
        await lv._pool_died_after_empty_list("blacklist")
        assert lv._validator_proxy_urls_cache == ["socks5://10.0.0.1:1080"]

    async def test_selfcheck_without_history_still_prunes(self, monkeypatch) -> None:
        lv = _make_liveness(
            {"validator": {"proxy_pool": {"enabled": True}}},
        )
        lv._proxy_health_history = None
        lv._validator_proxy_urls_cache = [
            "socks5://10.0.0.1:1080",
            "socks5://10.0.0.2:1080",
        ]

        async def fake_connects(proxy_url, **kwargs):
            return proxy_url.endswith(":1080") and "10.0.0.2" in proxy_url

        monkeypatch.setattr(
            "src.validators.proxy_pool.proxy_connects",
            fake_connects,
        )
        await lv._pool_died_after_empty_list("blacklist")
        assert lv._validator_proxy_urls_cache == ["socks5://10.0.0.2:1080"]


# ============================================================================
# _extra_probe_targets (lines 324-332)
# ============================================================================


class TestExtraProbeTargets:
    def test_valid_and_invalid_entries(self) -> None:
        """Failover targets parse [[host, port], ...] and skip unusable rows."""
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_pool": {
                        "probe_extra_targets": [
                            ["h1.example", 443],
                            ["bad.example", "notaport"],
                            ["", 443],
                            ["h2.example", 0],
                            ["h3.example", 70000],
                            ["h4.example"],
                            ["h5.example", 8443],
                        ],
                    },
                },
            },
        )
        targets = lv._extra_probe_targets(lv._proxy_pool_config())
        assert targets == [("h1.example", 443), ("h5.example", 8443)]

    def test_non_list_raw_yields_no_targets(self) -> None:
        lv = _make_liveness(
            {"validator": {"proxy_pool": {"probe_extra_targets": "nope"}}},
        )
        assert lv._extra_probe_targets(lv._proxy_pool_config()) == []


# ============================================================================
# _validator_proxy_urls — single-network warning (line 391)
# ============================================================================


class TestValidatorProxyNetworkWarning:
    async def test_all_proxies_in_one_network_warns(
        self,
        monkeypatch,
        caplog,
    ) -> None:
        """A pool sitting in one /16 is one network event away from empty."""
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_url": "socks5://10.0.0.1:1080",
                    "proxy_pool": {"enabled": True, "sources": ["test"]},
                },
            },
        )

        async def mock_search(*args, **kwargs):
            return ["socks5://10.0.0.2:1080", "socks5://10.0.0.3:1080"]

        monkeypatch.setattr(lv, "_search_validator_proxy_pool", mock_search)
        caplog.set_level(logging.WARNING)
        await lv._validator_proxy_urls()
        assert "one network event empties the subscription" in caplog.text
        assert lv.context.liveness_stats["proxy_networks"] == 1


# ============================================================================
# validate_by_list — empty list triggers the pool-death check (line 484)
# ============================================================================


class TestEmptyListPoolDeathCheck:
    async def test_list_validating_to_zero_notifies_pool_watchdog(
        self,
        monkeypatch,
    ) -> None:
        lv = _make_liveness(
            {"validator": {"tcp_enabled": True, "tcp_candidate_limit": 0}},
            proxy_url_getter=_empty_proxy_list,
        )
        labels: list[str] = []

        async def mock_tcp(batch, **kwargs):
            return []

        async def fake_pool_death(label: str) -> None:
            labels.append(label)

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
        monkeypatch.setattr(lv, "_pool_died_after_empty_list", fake_pool_death)
        result = await lv.validate_by_list(
            {"blacklist": [_make_config("h.com", 443)]},
        )
        assert result == {}
        assert labels == ["blacklist"]


# ============================================================================
# _pool_died_after_empty_list — refetch already spent (lines 559-563)
# ============================================================================


class TestPoolDeathRefetchSpent:
    async def test_fully_dead_pool_keeps_cache_when_refetch_already_used(
        self,
        monkeypatch,
        caplog,
    ) -> None:
        """A second full pool death in one run must not re-fetch again."""
        lv = _make_liveness({"validator": {"proxy_pool": {"enabled": True}}})
        lv._pool_refetch_used = True
        lv._validator_proxy_urls_cache = ["socks5://10.0.0.1:1080"]

        async def fake_connects(proxy_url, **kwargs):
            return False

        monkeypatch.setattr("src.validators.proxy_pool.proxy_connects", fake_connects)
        caplog.set_level(logging.WARNING)
        await lv._pool_died_after_empty_list("blacklist")
        assert lv._validator_proxy_urls_cache == ["socks5://10.0.0.1:1080"]
        assert lv._pool_refetch_used is True
        assert "rebuild budget is exhausted" in caplog.text


# ============================================================================
# _record_probe_health — one verdict per config per run (lines 656, 660)
# ============================================================================


class TestProbeHealthDedup:
    async def test_two_lists_sharing_a_config_get_one_verdict(
        self,
        monkeypatch,
    ) -> None:
        """A server riding in two lists produces one `recent` entry per run."""
        recorded: list[list[str]] = []
        lv = _make_liveness(
            {"validator": {"tcp_enabled": True, "tcp_candidate_limit": 0}},
            proxy_url_getter=_empty_proxy_list,
            update_health_callback=lambda cfgs: recorded.append(
                [c.address for c in cfgs],
            ),
            update_source_health_callback=lambda cfgs, stats: None,
        )

        async def mock_tcp(batch, **kwargs):
            for cfg in batch:
                cfg.is_alive = True
            return list(batch)

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)

        shared = _make_config("shared.example", 443)
        await lv.validate_configs(
            [shared, _make_config("a.example", 443)],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        await lv.validate_configs(
            [shared, _make_config("b.example", 443)],
            label="whitelist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        # A fresh object with the same identity is recognised as already seen.
        await lv.validate_configs(
            [_make_config("shared.example", 443)],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        assert recorded[0] == ["shared.example", "a.example"]
        assert recorded[1] == ["b.example"]
        # The third run recorded nothing new: every verdict was already given.
        assert len(recorded) == 2


# ============================================================================
# TCP stage — pool latency baselines (lines 860-865)
# ============================================================================


async def _pooled_proxy_list() -> list[str]:
    return ["socks5://p1:1080"]


async def _two_proxy_list() -> list[str]:
    return ["socks5://p1:1080", "socks5://p2:1080"]


class TestTcpProxyLatencyBaseline:
    async def test_pool_average_latency_reaches_tcp_validator(
        self,
        monkeypatch,
    ) -> None:
        lv = _make_liveness(
            {"validator": {"tcp_enabled": True, "tcp_candidate_limit": 0}},
            proxy_url_getter=_pooled_proxy_list,
        )
        fake_history = MagicMock()
        fake_history.average_latency.return_value = 123.0
        lv._proxy_health_history = fake_history

        seen: dict = {}

        async def mock_tcp(batch, **kwargs):
            seen.update(kwargs)
            return list(batch)

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
        await lv.validate_configs(
            [_make_config("h.com", 443)],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )
        assert seen["proxy_latency_ms"] == {"socks5://p1:1080": 123.0}


# ============================================================================
# Xray pool refill — failure paths (lines 1408-1411, 1429-1430)
# ============================================================================


class TestXrayPoolRefillFailures:
    """A failed pool rebuild must not leave the cache empty or lie in stats."""

    # Nested under validator on purpose: a top-level proxy_pool block is not
    # read by the runtime, which silently disabled the pool (and with it the
    # required-pool guards) in this class.
    _SETTINGS = {
        "validator": {
            "xray_enabled": True,
            "xray_executable": "/usr/bin/xray",
            "xray_probe_via_proxies": True,
            "xray_proxy_probe_count": 8,
            "proxy_pool": {"enabled": True, "required": True, "min_proxies": 1},
        },
    }

    @staticmethod
    def _patch_revalidate(monkeypatch) -> None:
        async def fake_revalidate(proxies, **kwargs):
            return list(proxies[:2])

        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            fake_revalidate,
        )

    @staticmethod
    def _patch_xray_stage(monkeypatch) -> list[list[str]]:
        seen_slices: list[list[str]] = []

        async def mock_xray(configs, **kwargs):
            seen_slices.append(list(kwargs.get("probe_proxy_urls") or []))
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        return seen_slices

    async def test_refill_invalidates_cache_before_getter(
        self,
        monkeypatch,
    ) -> None:
        """The refill getter must run against an invalidated cache."""
        stale = [f"socks5://stale{i}:1080" for i in range(8)]
        cache_states: list = []

        async def _pool() -> list[str]:
            cache_states.append(lv._validator_proxy_urls_cache)
            return list(stale)

        lv = _make_liveness(self._SETTINGS, proxy_url_getter=_pool)
        lv._validator_proxy_urls_cache = list(stale)
        self._patch_xray_stage(monkeypatch)
        self._patch_revalidate(monkeypatch)
        probed = _patch_pool_selfcheck(monkeypatch)

        await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        # Initial resolve rides the stale cache; the refill getter runs only
        # after reset_proxy_cache() — otherwise it would return the corpses.
        assert cache_states[0] == stale
        assert cache_states[1] is None
        assert lv._pool_refetch_used is True
        assert probed == stale

    async def test_refill_getter_returning_empty_restores_stale_pool(
        self,
        monkeypatch,
    ) -> None:
        stale = [f"socks5://stale{i}:1080" for i in range(8)]
        cache_states: list = []

        async def _pool() -> list[str]:
            cache_states.append(lv._validator_proxy_urls_cache)
            return list(stale) if len(cache_states) == 1 else []

        lv = _make_liveness(self._SETTINGS, proxy_url_getter=_pool)
        lv._validator_proxy_urls_cache = list(stale)
        seen_slices = self._patch_xray_stage(monkeypatch)
        self._patch_revalidate(monkeypatch)
        probed = _patch_pool_selfcheck(monkeypatch)

        await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert cache_states[1] is None
        # The failed rebuild restored the stale pool and claimed no refill.
        assert lv._validator_proxy_urls_cache == stale
        assert lv._pool_refetch_used is False
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert "xray_pool_refilled" not in stats
        # Without an applied refill the rechecked survivors are probed.
        assert seen_slices == [stale[:2]]
        assert probed == stale

    async def test_refill_getter_raising_restores_stale_pool(
        self,
        monkeypatch,
        caplog,
    ) -> None:
        stale = [f"socks5://stale{i}:1080" for i in range(8)]
        cache_states: list = []

        async def _pool() -> list[str]:
            cache_states.append(lv._validator_proxy_urls_cache)
            if len(cache_states) > 1:
                raise RuntimeError("pool source exploded")
            return list(stale)

        lv = _make_liveness(self._SETTINGS, proxy_url_getter=_pool)
        lv._validator_proxy_urls_cache = list(stale)
        seen_slices = self._patch_xray_stage(monkeypatch)
        self._patch_revalidate(monkeypatch)
        probed = _patch_pool_selfcheck(monkeypatch)
        caplog.set_level(logging.WARNING)

        await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert cache_states[1] is None
        assert lv._validator_proxy_urls_cache == stale
        assert "pool refill failed" in caplog.text
        assert seen_slices == [stale[:2]]
        assert probed == stale

    async def test_recheck_failure_skips_pool_backed_probe(
        self,
        monkeypatch,
        caplog,
    ) -> None:
        pool = [f"socks5://p{i}:1080" for i in range(8)]

        async def _pool() -> list[str]:
            return list(pool)

        lv = _make_liveness(self._SETTINGS, proxy_url_getter=_pool)
        seen_slices = self._patch_xray_stage(monkeypatch)
        probed = _patch_pool_selfcheck(monkeypatch)

        async def _boom(*args, **kwargs):
            raise RuntimeError("recheck exploded")

        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            _boom,
        )
        caplog.set_level(logging.WARNING)
        result = await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert "Xray probe recheck failed" in caplog.text
        # required=true: an unusable pool drops the list instead of probing
        # directly through a pool the operator declared mandatory.
        assert seen_slices == []
        assert result == []
        assert lv.context.liveness_stats["lists"]["blacklist"]["reason"] == "no_proxies"
        # The pool really was on: its self-check dialed every resolved URL.
        assert probed == pool


# ============================================================================
# Xray stage — probe-proxy latency baselines (lines 1450-1463)
# ============================================================================


class TestXrayProxyLatencyBaselines:
    @staticmethod
    def _patch_xray_stage(monkeypatch) -> dict:
        captured: dict = {}

        async def mock_xray(configs, **kwargs):
            captured.update(kwargs)
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        return captured

    async def test_baselines_come_from_in_memory_history(
        self,
        monkeypatch,
    ) -> None:
        """Baselines read the in-memory history, not a fresh disk load.

        The in-memory instance already carries the recheck verdicts recorded
        seconds earlier; re-reading the file per list both dropped those and
        re-parsed the JSON on every list.
        """
        captured = self._patch_xray_stage(monkeypatch)
        lv = _make_liveness(
            _xray_settings(
                xray_probe_via_proxies=True,
                xray_proxy_probe_count=2,
                proxy_pool={"health": {"health_history_file": "unused.json"}},
            ),
            proxy_url_getter=_two_proxy_list,
        )

        class FakePoolHistory:
            def average_latency(self, proxy_url: str):
                return 250.0

        lv._proxy_health_history = FakePoolHistory()
        await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert captured["proxy_latency_ms"] == {
            "socks5://p1:1080": 250.0,
            "socks5://p2:1080": 250.0,
        }

    async def test_baseline_history_failure_is_logged(
        self,
        monkeypatch,
        caplog,
    ) -> None:
        """A failing in-memory history degrades to no baselines, loudly."""
        self._patch_xray_stage(monkeypatch)
        lv = _make_liveness(
            _xray_settings(
                xray_probe_via_proxies=True,
                xray_proxy_probe_count=2,
                proxy_pool={"health": {"health_history_file": "unused.json"}},
            ),
            proxy_url_getter=_two_proxy_list,
        )

        class _ExplodingHistory:
            def average_latency(self, *args, **kwargs):
                raise OSError("disk gone")

        lv._proxy_health_history = _ExplodingHistory()
        caplog.set_level(logging.WARNING)
        await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert "Cannot load proxy latency baselines" in caplog.text

    async def test_baseline_fallback_builds_empty_history(self, monkeypatch) -> None:
        """Without any loaded history the baselines dict stays empty, not None."""
        captured = self._patch_xray_stage(monkeypatch)
        lv = _make_liveness(
            _xray_settings(
                xray_probe_via_proxies=True,
                xray_proxy_probe_count=2,
            ),
            proxy_url_getter=_two_proxy_list,
        )
        lv._proxy_health_history = None
        await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert captured["proxy_latency_ms"] == {}


# ============================================================================
# _run_xray_stage — probe-proxy latency baselines via direct stage entry
# ============================================================================


class TestXrayBaselinesDirectStageEntry:
    """The baselines block must not depend on the orchestrator's probe path.

    The ``validate_configs`` entry reaches ``_run_xray_stage`` through pool
    pre-selection, recheck and refill whose outcome varies by platform (live
    socket behaviour), which left the baselines fallback branches uncovered
    on Linux. Calling the stage directly with explicit proxy URLs pins the
    inputs, so every branch is covered deterministically on all platforms.
    """

    @staticmethod
    def _patch_stage(monkeypatch) -> dict:
        captured: dict = {}

        async def mock_xray(configs, **kwargs):
            captured.update(kwargs)
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        return captured

    @staticmethod
    def _stage_settings(**extra) -> dict:
        settings = _xray_settings(
            xray_probe_via_proxies=True,
            xray_proxy_probe_count=2,
            **extra,
        )
        return settings["validator"]

    async def _run_stage(self, lv, vcfg, monkeypatch):
        captured = self._patch_stage(monkeypatch)
        list_stats: dict = {}
        result = await lv._run_xray_stage(
            [_make_config("h.example", 443)],
            label="blacklist",
            list_key="blacklist",
            vcfg=vcfg,
            proxy_urls=["socks5://p1:1080", "socks5://p2:1080"],
            check_hostnames=False,
            resolve_timeout=5.0,
            list_stats=list_stats,
        )
        return result, captured

    async def test_direct_entry_builds_empty_history_when_none(
        self, monkeypatch
    ) -> None:
        """No loaded history: an empty in-memory history is built, not None."""
        lv = _make_liveness(
            _xray_settings(
                xray_probe_via_proxies=True,
                xray_proxy_probe_count=2,
            ),
            proxy_url_getter=_two_proxy_list,
        )
        lv._proxy_health_history = None
        _, captured = await self._run_stage(lv, self._stage_settings(), monkeypatch)
        assert captured["proxy_latency_ms"] == {}

    async def test_direct_entry_reads_in_memory_history(self, monkeypatch) -> None:
        """A loaded history supplies per-proxy latency baselines."""

        class FakePoolHistory:
            def average_latency(self, proxy_url: str):
                return 250.0

        lv = _make_liveness(
            _xray_settings(
                xray_probe_via_proxies=True,
                xray_proxy_probe_count=2,
            ),
            proxy_url_getter=_two_proxy_list,
        )
        lv._proxy_health_history = FakePoolHistory()
        _, captured = await self._run_stage(lv, self._stage_settings(), monkeypatch)
        assert captured["proxy_latency_ms"] == {
            "socks5://p1:1080": 250.0,
            "socks5://p2:1080": 250.0,
        }

    async def test_direct_entry_history_failure_is_logged(
        self, monkeypatch, caplog
    ) -> None:
        """A failing history degrades to no baselines, loudly."""

        class _ExplodingHistory:
            def average_latency(self, *args, **kwargs):
                raise OSError("disk gone")

        lv = _make_liveness(
            _xray_settings(
                xray_probe_via_proxies=True,
                xray_proxy_probe_count=2,
            ),
            proxy_url_getter=_two_proxy_list,
        )
        lv._proxy_health_history = _ExplodingHistory()
        caplog.set_level(logging.WARNING)
        _, captured = await self._run_stage(lv, self._stage_settings(), monkeypatch)
        assert captured["proxy_latency_ms"] == {}
        assert "Cannot load proxy latency baselines" in caplog.text


# ============================================================================
# Alive budget full — fresh retry and stale pass skipped (lines 1577-1579,
# 1625-1626)
# ============================================================================


class TestAliveBudgetFullSkips:
    async def test_fresh_retry_and_stale_pass_skipped_when_budget_full(
        self,
        monkeypatch,
    ) -> None:
        """A saturated alive budget must not re-probe or run the stale pass.

        ``fresh2`` is the early-stop trim: validate_configs_xray proved it
        alive and then dropped it from the selection to honour max_alive. It
        is surplus, NOT a failure, so it keeps its verdict and is not
        retried; only ``flaky``, which really failed the fast probe, is
        reset to "no verdict" when the budget leaves no room for the retry.
        """
        lv = _make_liveness(
            _xray_settings(verification_ttl_minutes=60, xray_max_alive=1),
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        calls: list[list[str]] = []

        async def mock_xray(configs, **kwargs):
            calls.append([c.address for c in configs])
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = cfg.address.startswith("fresh")
            # The alive budget (1) is filled by the first config; fresh2 proved
            # alive too and is trimmed out of the selection.
            return [cfg for cfg in configs if cfg.address == "fresh1.example"]

        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        fresh1 = _make_config("fresh1.example", 4001, is_alive=True)
        fresh2 = _make_config("fresh2.example", 4002, is_alive=True)
        flaky = _make_config("flaky.example", 4004, is_alive=True)
        stale = _make_config("stale.example", 4003)
        lv.health.update([fresh1])
        lv.health.update([fresh2])
        lv.health.update([flaky])
        for cfg in (fresh1, fresh2, flaky):
            lv.health.load()["configs"][lv.health.config_key(cfg)]["last_alive"] = int(
                time.time()
            )

        result = await lv.validate_configs(
            [fresh1, fresh2, flaky, stale],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["xray_fresh_verified"] == 3
        # The retry pass must not run: the alive budget is already full.
        assert stats["xray_fresh_retry_skipped"] == "budget_full"
        assert stats["xray_fresh_retried"] == 0
        assert stats["xray_stale_skipped"] == "budget_full"
        assert calls == [["fresh1.example", "fresh2.example", "flaky.example"]]
        # The trimmed surplus kept its verdict (it did pass); the real failure
        # keeps none, so a single fast-probe miss never reaches the ban.
        assert fresh2.is_alive is True
        assert flaky.is_alive is None
        assert flaky.xray_was_checked is False
        assert stats["xray_fresh_trimmed"] == 1
        assert [c.address for c in result] == ["fresh1.example"]


# ============================================================================
# Xray branch — one health verdict per config across lists (line 1753)
# ============================================================================


class TestXrayHealthDedupAcrossLists:
    async def test_shared_config_gets_one_xray_verdict(
        self,
        tmp_path,
        monkeypatch,
    ) -> None:
        settings = {
            "validator": {
                "xray_enabled": True,
                "xray_executable": "/usr/bin/xray",
                "xray_probe_url": "https://example.com/probe",
                "xray_timeout_seconds": 12.0,
                "xray_startup_timeout_seconds": 4.0,
                "xray_concurrency": 6,
            },
            "quality": {
                "health_history_enabled": True,
                "health_history_file": str(tmp_path / "health.json"),
                "source_health_enabled": False,
            },
        }
        lv = _make_liveness(settings, proxy_url_getter=_empty_proxy_list)
        _patch_xray(monkeypatch, alive_prefix="shared")

        await lv.validate_configs(
            [_make_config("shared.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        await lv.validate_configs(
            [_make_config("shared.example", 443)],
            label="whitelist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        history = lv.health.load()
        assert len(history["configs"]) == 1
        record = next(iter(history["configs"].values()))
        # Two lists riding the same server must not double its `recent` log.
        assert record["recent"].count(True) == 1


# ============================================================================
# Xray enabled but binary missing — TCP verdicts still recorded and bans
# still applied (the validate_configs finally path)
# ============================================================================


class TestXrayMissingBinaryStillRecords:
    async def test_tcp_verdicts_recorded_and_bans_applied_without_xray(
        self,
        tmp_path,
        monkeypatch,
        caplog,
    ) -> None:
        settings = Settings(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tcp_candidate_limit": 0,
                    "xray_enabled": True,
                    "xray_required": False,
                },
                "quality": {
                    "health_history_enabled": True,
                    "health_history_file": str(tmp_path / "health.json"),
                    "source_health_enabled": True,
                    "source_health_history_file": str(tmp_path / "health.json"),
                    "health_ban_min_alive": 0,
                },
            },
        )
        health = HealthHistory(settings)
        health.load()["sources"]["bad-src"] = {"banned_until": 9_999_999_999}
        lv = LivenessValidator(
            _make_context(settings),
            health=health,
            proxy_url_getter=_empty_proxy_list,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: None,
        )

        async def mock_tcp(batch, **kwargs):
            for cfg in batch:
                cfg.is_alive = True
            return list(batch)

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
        caplog.set_level(logging.WARNING)
        configs = [
            _make_config(f"bad{i}.example", 4000 + i, source_name="bad-src")
            for i in range(2)
        ]
        unprobed = _make_config(
            "unprobed.example",
            4002,
            protocol="hysteria2",
            source_name="bad-src",
        )
        configs += [
            unprobed,
            _make_config("good.example", 4003, source_name="good-src"),
        ]
        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
            xray_enabled=True,
        )
        # The Xray branch never consumed the probe log, so the finally block
        # recorded the TCP verdicts in the health history...
        assert len(lv.health.load()["configs"]) == 3
        # ...the freshly probed configs outrank the stale source ban...
        assert [c.address for c in result] == [
            "bad0.example",
            "bad1.example",
            "good.example",
        ]
        # ...and the run still ban-filtered the config no probe ever judged.
        assert unprobed.quality_block_reason == "source_ban"
        assert "Xray validation skipped" in caplog.text


# ============================================================================
# Xray enabled — TCP/TLS verdicts still reach health.update (idempotent per
# run via _health_update_seen)
# ============================================================================


class TestTcpVerdictsRecordedWithXray:
    async def test_tcp_dead_config_accumulates_failures_and_bans(
        self,
        tmp_path,
        monkeypatch,
    ) -> None:
        """A config killed at the TCP stage bans even when Xray is enabled.

        The old gate skipped _record_probe_health whenever the Xray branch
        had consumed the probe log, and that branch only records its own
        attempted subset: TCP-dead configs never reached health.update(),
        consecutive_failures never grew and bans never fired for them.
        """
        settings = {
            "validator": {
                "tcp_enabled": True,
                "tcp_candidate_limit": 0,
                "xray_enabled": True,
                "xray_executable": "/usr/bin/xray",
                "xray_probe_url": "https://example.com/probe",
            },
            "quality": {
                "health_history_enabled": True,
                "health_history_file": str(tmp_path / "health.json"),
                "source_health_enabled": False,
                "ban_after_consecutive_failures": 2,
            },
        }
        lv = _make_liveness(settings, proxy_url_getter=_empty_proxy_list)

        async def mock_tcp(batch, **kwargs):
            for cfg in batch:
                cfg.is_alive = cfg.address == "alive.example"
            return [cfg for cfg in batch if cfg.is_alive]

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)

        async def mock_xray(configs, **kwargs):
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )

        # Run 1: dead.example fails the TCP check and never reaches Xray;
        # alive.example passes TCP and gets its verdict from the Xray branch.
        dead = _make_config("dead.example", 4000)
        alive = _make_config("alive.example", 4001)
        await lv.validate_by_list({"blacklist": [dead, alive]})
        history = lv.health.load()
        dead_record = history["configs"][lv.health.config_key(dead)]
        # The TCP verdict was recorded although the Xray branch consumed the
        # probe log for its own subset.
        assert dead_record["fails"] == 1
        assert dead_record["recent"] == [False]
        # One verdict per config per run: TCP and Xray must not both append.
        assert history["configs"][lv.health.config_key(alive)]["recent"] == [True]

        # Run 2: the second consecutive TCP failure triggers the ban.
        dead2 = _make_config("dead.example", 4000)
        await lv.validate_by_list({"blacklist": [dead2]})
        dead_record = lv.health.load()["configs"][lv.health.config_key(dead2)]
        assert dead_record["fails"] == 2
        assert dead_record["consecutive_failures"] == 2
        assert dead_record["banned_until"] > 0


# ============================================================================
# Xray pool refill — fully dead pool probes directly (audit round 2)
# ============================================================================


class TestXrayPoolFullyDeadProbesDirectly:
    """An empty recheck must not fall back to the pre-selected corpses."""

    # Nested under validator: with the pool switched off (a top-level
    # proxy_pool block is never read) the required-pool guard below could not
    # fire, so this class asserted the direct-probe fallback that
    # required=true is supposed to prevent.
    _SETTINGS = {
        "validator": {
            "xray_enabled": True,
            "xray_executable": "/usr/bin/xray",
            "xray_probe_via_proxies": True,
            "xray_proxy_probe_count": 8,
            "proxy_pool": {"enabled": True, "required": True, "min_proxies": 1},
        },
    }

    @staticmethod
    def _patch_xray_stage(monkeypatch) -> list[list[str]]:
        seen_slices: list[list[str]] = []

        async def mock_xray(configs, **kwargs):
            seen_slices.append(list(kwargs.get("probe_proxy_urls") or []))
            for cfg in configs:
                cfg.xray_was_checked = True
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.xray_probe.find_xray_executable",
            lambda p: "/usr/bin/xray",
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.is_xray_supported",
            lambda cfg, **_kwargs: True,
        )
        monkeypatch.setattr(
            "src.validators.xray_probe.validate_configs_xray",
            mock_xray,
        )
        return seen_slices

    async def test_empty_required_recheck_skips_probe(self, monkeypatch) -> None:
        """A required pool that cannot recover must not trigger direct probes."""
        stale = [f"socks5://stale{i}:1080" for i in range(8)]

        async def _pool() -> list[str]:
            return []

        lv = _make_liveness(self._SETTINGS, proxy_url_getter=_pool)
        lv._validator_proxy_urls_cache = list(stale)
        seen_slices = self._patch_xray_stage(monkeypatch)
        probed = _patch_pool_selfcheck(monkeypatch)

        async def _all_dead(proxies, **kwargs):
            return []

        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            _all_dead,
        )
        result = await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        # Every pool proxy failed the recheck and the refill found nothing, so
        # required=true drops the list: no probe runs, neither through the
        # corpses nor directly.
        assert seen_slices == []
        assert result == []
        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["reason"] == "no_proxies"
        assert stats["proxy_pool_empty"] is True
        # The pool really was on: its self-check dialed the cached pool.
        assert probed == stale


async def test_dead_pool_before_probe_does_not_mutate_health(monkeypatch) -> None:
    health = MagicMock(spec=HealthHistory)
    health.load_async = AsyncMock()
    health_callback = MagicMock()
    source_callback = MagicMock()
    stale = ["socks5://stale:1080"]
    getter_calls = 0

    async def pool_getter() -> list[str]:
        nonlocal getter_calls
        getter_calls += 1
        return list(stale) if getter_calls == 1 else []

    lv = LivenessValidator(
        _make_context(
            {
                "validator": {
                    "tcp_enabled": True,
                    "proxy_pool": {"enabled": True, "required": True},
                },
            },
        ),
        health=health,
        proxy_url_getter=pool_getter,
        update_health_callback=health_callback,
        update_source_health_callback=source_callback,
    )
    lv._validator_proxy_urls_cache = list(stale)

    async def dead_proxy(_proxy_url: str, **_kwargs: object) -> bool:
        return False

    async def unexpected_probe(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("a probe must not run without a live pool")

    monkeypatch.setattr("src.validators.proxy_pool.proxy_connects", dead_proxy)
    monkeypatch.setattr(
        "src.validators.tcp_check.validate_configs_tcp",
        unexpected_probe,
    )

    result = await lv.validate_by_list(
        {"blacklist": [_make_config("dead-pool.example", source_name="source")]},
    )

    assert result == {}
    assert getter_calls == 2
    health_callback.assert_not_called()
    source_callback.assert_not_called()
    health.update.assert_not_called()
    health.update_sources.assert_not_called()
    stats = lv.context.liveness_stats["lists"]["blacklist"]
    assert stats["reason"] == "no_proxies"
    assert stats["pool_probe_health_discarded"] == "pool_unavailable_before_probe"


async def test_pool_dies_during_probe_does_not_mutate_health(monkeypatch) -> None:
    health = MagicMock(spec=HealthHistory)
    health.load_async = AsyncMock()
    health_callback = MagicMock()
    source_callback = MagicMock()
    pool = ["socks5://pool:1080"]
    pool_dead = False
    getter_calls = 0

    async def pool_getter() -> list[str]:
        nonlocal getter_calls
        getter_calls += 1
        return list(pool) if getter_calls == 1 else []

    lv = LivenessValidator(
        _make_context(
            {
                "validator": {
                    "tcp_enabled": True,
                    "xray_enabled": True,
                    "xray_probe_via_proxies": True,
                    "xray_proxy_probe_count": 1,
                    "proxy_pool": {"enabled": True, "required": True},
                },
            },
        ),
        health=health,
        proxy_url_getter=pool_getter,
        update_health_callback=health_callback,
        update_source_health_callback=source_callback,
    )
    lv._validator_proxy_urls_cache = list(pool)

    async def proxy_available(_proxy_url: str, **_kwargs: object) -> bool:
        return not pool_dead

    async def mock_tcp(batch, **_kwargs: object) -> list[Config]:
        for cfg in batch:
            cfg.is_alive = True
        return list(batch)

    async def mock_xray(batch, **_kwargs: object) -> list[Config]:
        nonlocal pool_dead
        for cfg in batch:
            cfg.xray_was_checked = True
            cfg.is_alive = False
        pool_dead = True
        return []

    async def healthy_at_stage_recheck(proxies, **_kwargs: object) -> list[str]:
        return list(proxies)

    monkeypatch.setattr("src.validators.proxy_pool.proxy_connects", proxy_available)
    monkeypatch.setattr(
        "src.validators.proxy_pool.validate_proxy_candidates", healthy_at_stage_recheck
    )
    monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
    monkeypatch.setattr(
        "src.validators.xray_probe.find_xray_executable",
        lambda _path: "/usr/bin/xray",
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.is_xray_supported",
        lambda _cfg, **_kwargs: True,
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.validate_configs_xray",
        mock_xray,
    )
    cfg = _make_config("dies.example", source_name="source")

    result = await lv.validate_by_list({"blacklist": [cfg]})

    assert result == {}
    assert getter_calls == 2
    health_callback.assert_not_called()
    source_callback.assert_not_called()
    health.update.assert_not_called()
    health.update_sources.assert_not_called()
    stats = lv.context.liveness_stats["lists"]["blacklist"]
    assert stats["pool_probe_health_discarded"] == "pool_died_during_probe"


async def test_healthy_pool_persists_legitimate_endpoint_failure(monkeypatch) -> None:
    health = MagicMock(spec=HealthHistory)
    health.load_async = AsyncMock()
    health_callback = MagicMock()
    source_callback = MagicMock()
    pool = ["socks5://pool:1080"]

    async def pool_getter() -> list[str]:
        return list(pool)

    lv = LivenessValidator(
        _make_context(
            {
                "validator": {
                    "xray_enabled": True,
                    "xray_probe_via_proxies": True,
                    "xray_proxy_probe_count": 1,
                    "proxy_pool": {"enabled": True, "required": True},
                },
            },
        ),
        health=health,
        proxy_url_getter=pool_getter,
        update_health_callback=health_callback,
        update_source_health_callback=source_callback,
    )

    async def proxy_available(_proxy_url: str, **_kwargs: object) -> bool:
        return True

    async def healthy_at_stage_recheck(proxies, **_kwargs: object) -> list[str]:
        return list(proxies)

    async def mock_xray(batch, **_kwargs: object) -> list[Config]:
        for cfg in batch:
            cfg.xray_was_checked = True
            cfg.is_alive = False
        return []

    monkeypatch.setattr("src.validators.proxy_pool.proxy_connects", proxy_available)
    monkeypatch.setattr(
        "src.validators.proxy_pool.validate_proxy_candidates", healthy_at_stage_recheck
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.find_xray_executable",
        lambda _path: "/usr/bin/xray",
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.is_xray_supported",
        lambda _cfg, **_kwargs: True,
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.validate_configs_xray",
        mock_xray,
    )
    cfg = _make_config("dead-endpoint.example", source_name="source")

    result = await lv.validate_by_list({"blacklist": [cfg]})

    assert result == {}
    health_callback.assert_called_once_with([cfg])
    source_callback.assert_called_once()
    health.update.assert_not_called()
    health.update_sources.assert_not_called()


async def test_required_empty_pool_skips_all_probes_and_health(monkeypatch) -> None:
    health = MagicMock(spec=HealthHistory)
    health.load_async = AsyncMock()
    lv = LivenessValidator(
        _make_context(
            {
                "validator": {
                    "tcp_enabled": True,
                    "tls_enabled": True,
                    "xray_enabled": True,
                    "proxy_pool": {"enabled": True, "required": True},
                },
            },
        ),
        health=health,
        proxy_url_getter=_empty_proxy_list,
    )

    async def fail_probe(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("direct probe must not run")

    monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", fail_probe)
    monkeypatch.setattr("src.validators.tls_check.validate_configs_tls", fail_probe)
    monkeypatch.setattr("src.validators.xray_probe.validate_configs_xray", fail_probe)

    result = await lv.validate_by_list(
        {"blacklist": [_make_config("required.example", 443)]},
    )

    assert result == {}
    stats = lv.context.liveness_stats["lists"]["blacklist"]
    assert stats["reason"] == "no_proxies"
    assert stats["checked"] is False
    health.update.assert_not_called()
    health.update_sources.assert_not_called()
    health.load_async.assert_awaited_once()


async def test_source_health_is_updated_once_after_all_lists(monkeypatch) -> None:
    health = MagicMock(spec=HealthHistory)
    health.load_async = AsyncMock()
    health.is_enabled.return_value = False
    health.source_run_stats.side_effect = lambda configs: {
        str(configs[0].source_name): {"checked": len(configs), "alive": len(configs)},
    }
    source_calls: list[tuple[list[Config], dict]] = []
    lv = LivenessValidator(
        _make_context({"validator": {"tcp_enabled": True}}),
        health=health,
        proxy_url_getter=_empty_proxy_list,
        update_source_health_callback=lambda configs, stats: source_calls.append(
            (configs, stats),
        ),
    )

    async def mock_tcp(batch, **_kwargs: object) -> list[Config]:
        for cfg in batch:
            cfg.is_alive = True
        return list(batch)

    monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
    result = await lv.validate_by_list(
        {
            "blacklist": [_make_config("a.example", 443, source_name="a")],
            "whitelist": [_make_config("b.example", 443, source_name="b")],
        },
    )

    assert set(result) == {"blacklist", "whitelist"}
    assert len(source_calls) == 1
    assert {cfg.address for cfg in source_calls[0][0]} == {"a.example", "b.example"}
    health.load_async.assert_awaited_once()


async def test_liveness_bookkeeping_edge_branches() -> None:
    health = MagicMock(spec=HealthHistory)
    health.source_run_stats = None
    lv = LivenessValidator(_make_context(), health=health)
    lv.health = SimpleNamespace()
    await lv._load_health_async()
    lv.health = health
    cfg = _make_config("edge.example", source_name="source")
    cfg.is_alive = True
    skipped = _make_config("skip.example", source_name="skip")
    skipped.is_alive = None
    stats: dict[str, object] = {}
    skipped_stats: dict[str, object] = {}
    lv._queue_source_health([cfg, cfg], stats)
    lv._queue_source_health([skipped], skipped_stats)
    lv._flush_source_health()
    health.update_sources.assert_called_once()
    assert stats["sources"] == {"source": {"checked": 2, "alive": 2}}

    lv._defer_source_health = True
    lv.context.liveness_stats = {"lists": {"x": {}}}
    lv._queue_source_health([cfg], {})
    lv._flush_source_health()
    assert health.update_sources.call_count == 2

    calls: list[str] = []

    async def legacy_watchdog(label: str) -> None:
        calls.append(label)

    lv._pool_died_after_empty_list = legacy_watchdog
    await lv._call_pool_watchdog("x", alive_count=0, checked_count=0)
    assert calls == ["x"]

    async def broken_watchdog(label: str, **kwargs: object) -> None:
        raise TypeError("unexpected internal failure")

    lv._pool_died_after_empty_list = broken_watchdog
    with pytest.raises(TypeError, match="unexpected internal failure"):
        await lv._call_pool_watchdog("x")

    lv._record_probe_health(_ProbeLog([skipped], {}))
    assert lv._health_update_seen == set()


# ============================================================================
# Regressions: pool-health bookkeeping must survive a healthy pool
# ============================================================================


def _probe_pool_settings(**pool_extra: object) -> dict:
    validator: dict = {
        "xray_enabled": True,
        "xray_executable": "/usr/bin/xray",
        "xray_probe_via_proxies": True,
        "xray_proxy_probe_count": 8,
    }
    pool: dict = {"enabled": True, "required": True, "min_proxies": 1}
    pool.update(pool_extra)
    validator["proxy_pool"] = pool
    return {"validator": validator}


def _patch_l3_probe(monkeypatch, *, alive: bool = False) -> list[list[str]]:
    """Stub the L3 probe and record the proxy slice it was handed."""
    slices: list[list[str]] = []

    async def mock_xray(configs, **kwargs):
        slices.append(list(kwargs.get("probe_proxy_urls") or []))
        for cfg in configs:
            cfg.xray_was_checked = True
            cfg.is_alive = alive
        return list(configs) if alive else []

    monkeypatch.setattr(
        "src.validators.xray_probe.find_xray_executable",
        lambda _path: "/usr/bin/xray",
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.is_xray_supported",
        lambda _c, **_kwargs: True,
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.validate_configs_xray",
        mock_xray,
    )
    return slices


class TestRecheckComparesSurvivorSets:
    """The recheck result is completion-ordered; the pool comparison must not be."""

    async def test_reordered_survivors_keep_health_and_pool_order(
        self,
        monkeypatch,
    ) -> None:
        """A fully healthy pool must not be flagged poisoned by reordering.

        validate_proxy_candidates appends survivors as their probes complete,
        so a slow-but-working proxy can come back last. Comparing the result
        with the input list by equality called that pool poisoned, which
        discarded the run's TCP/TLS/Xray verdicts and can ban healthy
        endpoints. The probe slice must also stay in pool order.
        """
        pool = [f"socks5://p{i}:1080" for i in range(4)]
        lv = _make_liveness(_probe_pool_settings(), proxy_url_getter=_empty_proxy_list)
        lv._validator_proxy_urls_cache = list(pool)
        _patch_pool_selfcheck(monkeypatch)
        slices = _patch_l3_probe(monkeypatch, alive=True)
        seen_targets: list[list[tuple[str, int]]] = []

        async def _reversed_alive(urls, **kwargs):
            seen_targets.append(list(kwargs.get("extra_probe_targets") or []))
            return list(reversed(urls))

        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            _reversed_alive,
        )
        health_callback = MagicMock()

        result = await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )

        assert len(result) == 1
        assert slices == [pool]
        assert (
            "pool_probe_health_discarded"
            not in lv.context.liveness_stats["lists"]["blacklist"]
        )
        health_callback.assert_not_called()
        # probe_extra_targets parsed safely (empty here).
        assert seen_targets == [[]]

    async def test_malformed_extra_targets_keep_the_pool_usable(
        self,
        monkeypatch,
    ) -> None:
        """A junk probe_extra_targets row must not empty a required pool.

        The stage parsed the targets with a bare int(); one malformed row
        raised, the exception aborted the whole recheck, and with
        required=true the list was dropped as if no proxy existed. The shared
        safe parser drops the unusable row instead.
        """
        pool = [f"socks5://p{i}:1080" for i in range(4)]
        settings = _probe_pool_settings(
            probe_extra_targets=[
                ["ok.example", "8443"],
                ["bad.example", "not-a-port"],
                ["zero.example", 0],
            ],
        )
        lv = _make_liveness(settings, proxy_url_getter=_empty_proxy_list)
        lv._validator_proxy_urls_cache = list(pool)
        _patch_pool_selfcheck(monkeypatch)
        slices = _patch_l3_probe(monkeypatch, alive=True)
        seen_targets: list[list[tuple[str, int]]] = []

        async def _all_alive(urls, **kwargs):
            seen_targets.append(list(kwargs.get("extra_probe_targets") or []))
            return list(urls)

        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            _all_alive,
        )

        result = await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )

        assert len(result) == 1
        assert slices == [pool]
        assert seen_targets == [[("ok.example", 8443)]]
        assert (
            lv.context.liveness_stats["lists"]["blacklist"].get(
                "pool_probe_health_discarded",
            )
            is None
        )

    async def test_odd_pool_depletion_triggers_refill(self, monkeypatch) -> None:
        """4 survivors out of 9 is 44% — below half, so the pool is rebuilt.

        The floor division ``survivors < len(pool) // 2`` rounded the pool size
        down, so an odd pool needed one extra corpse before a rebuild fired.
        """
        pool = [f"socks5://p{i}:1080" for i in range(9)]
        refill_calls: list[int] = []

        async def _pool() -> list[str]:
            refill_calls.append(1)
            return list(pool)

        lv = _make_liveness(_probe_pool_settings(), proxy_url_getter=_pool)
        lv._validator_proxy_urls_cache = list(pool)
        _patch_pool_selfcheck(monkeypatch)
        _patch_l3_probe(monkeypatch, alive=True)

        async def _four_left(urls, **_kwargs):
            return list(urls[:4])

        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            _four_left,
        )

        await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        # resolve + refill
        assert len(refill_calls) == 2
        assert (
            lv.context.liveness_stats["lists"]["blacklist"]["xray_pool_refilled"] == 9
        )

    async def test_odd_pool_above_half_keeps_the_pool(self, monkeypatch) -> None:
        """5 survivors out of 9 is 55% — the pool is kept as it is."""
        pool = [f"socks5://p{i}:1080" for i in range(9)]
        refill_calls: list[int] = []

        async def _pool() -> list[str]:
            refill_calls.append(1)
            return list(pool)

        lv = _make_liveness(_probe_pool_settings(), proxy_url_getter=_pool)
        lv._validator_proxy_urls_cache = list(pool)
        _patch_pool_selfcheck(monkeypatch)
        slices = _patch_l3_probe(monkeypatch, alive=True)

        async def _five_left(urls, **_kwargs):
            return list(urls[:5])

        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            _five_left,
        )

        await lv.validate_configs(
            [_make_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=False,
            xray_enabled=True,
        )
        assert len(refill_calls) == 1
        assert slices == [pool[:5]]


class TestPoolCollapseRule:
    """Only a real pool collapse discards the run's verdicts."""

    @staticmethod
    def _validator(**pool_extra: object) -> LivenessValidator:
        pool: dict = {"enabled": True, "required": True, "min_proxies": 3}
        pool.update(pool_extra)
        return _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "proxy_pool": pool,
                },
            },
        )

    def test_healthy_pool_is_not_a_collapse(self) -> None:
        lv = self._validator()
        pool = {"enabled": True, "min_proxies": 3}
        assert (
            lv._pool_collapsed([f"socks5://p{i}:1080" for i in range(3)], pool) is False
        )
        # A single natural death in a pool that was one above the floor.
        assert (
            lv._pool_collapsed([f"socks5://p{i}:1080" for i in range(3)], pool) is False
        )

    def test_floor_is_capped_by_the_previous_pool_size(self) -> None:
        """A pool that never reached min_proxies is judged on its own size."""
        lv = self._validator()
        pool = {"enabled": True, "min_proxies": 10}
        # One survivor out of a one-proxy pool: nothing left to collapse.
        assert (
            lv._pool_collapsed(
                ["socks5://p0:1080"],
                pool,
                previous_urls=["socks5://p0:1080"],
            )
            is False
        )
        # One of two: half the pool died, that IS a collapse.
        assert (
            lv._pool_collapsed(
                ["socks5://p0:1080"],
                pool,
                previous_urls=["socks5://p0:1080", "socks5://p1:1080"],
            )
            is True
        )

    def test_total_death_is_a_collapse_even_after_a_rebuild(self) -> None:
        """None of the probed proxies answered any more — verdicts are void.

        The self-check may already have rebuilt the pool by the time we look,
        so the rebuilt entries must not read as survivors of the pool the
        probes actually ran through.
        """
        lv = self._validator()
        pool = {"enabled": True, "min_proxies": 2}
        assert (
            lv._pool_collapsed(
                ["socks5://fresh0:1080", "socks5://fresh1:1080"],
                pool,
                previous_urls=["socks5://p0:1080", "socks5://p1:1080"],
            )
            is True
        )

    def test_collapse_cases(self) -> None:
        lv = self._validator()
        pool = {"enabled": True, "min_proxies": 3}
        # Nothing usable left at all.
        assert lv._pool_collapsed([], pool) is True
        # Below the configured floor.
        assert (
            lv._pool_collapsed([f"socks5://p{i}:1080" for i in range(2)], pool) is True
        )

    def test_explicit_proxy_alone_is_not_a_collapse(self, monkeypatch) -> None:
        monkeypatch.delenv("VALIDATOR_PROXY", raising=False)
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_url": "socks5://explicit:1080",
                    "proxy_pool": {"enabled": True, "min_proxies": 3},
                },
            },
        )
        pool = lv._proxy_pool_config()
        # The self-check never dials the explicit proxy, so it survives a fully
        # dead free pool without that being a pool death.
        assert lv._pool_collapsed(["socks5://explicit:1080"], pool) is False
        assert lv._pool_collapsed([], pool) is True

    def test_small_configured_pool_is_judged_on_what_it_had(self) -> None:
        """A 1-3 proxy deployment must not lose its verdicts to a big floor.

        The floor is the operator's ``min_proxies`` (10 by default), which a
        two-proxy pool never reached; capping it by what the pool actually held
        is what keeps the list's verdicts alive.
        """
        lv = self._validator()
        pool = {"enabled": True, "min_proxies": 10}
        a, b = "socks5://p0:1080", "socks5://p1:1080"
        precheck = PoolPrecheck(
            attempted=2,
            checkable=2,
            alive=2,
            checkable_urls=(a, b),
        )
        assert (
            lv._pool_collapsed(
                [a, b],
                pool,
                previous_urls=[a, b],
                precheck=precheck,
            )
            is False
        )
        # Losing one of the two is a collapse: there is nothing left to
        # compensate for it.
        precheck = PoolPrecheck(
            attempted=2,
            checkable=2,
            alive=1,
            checkable_urls=(a, b),
        )
        assert (
            lv._pool_collapsed([a], pool, previous_urls=[a, b], precheck=precheck)
            is True
        )

    def test_established_pool_falling_under_the_floor_is_a_collapse(self) -> None:
        """The cap only helps a pool that never reached the floor."""
        lv = self._validator()
        pool = {"enabled": True, "min_proxies": 3}
        previous = [f"socks5://p{i}:1080" for i in range(10)]
        # At the floor of an established ten-proxy pool: not a collapse, even
        # though seven eighths of it died.
        at_floor = PoolPrecheck(
            attempted=10,
            checkable=10,
            alive=3,
            checkable_urls=tuple(previous),
        )
        assert (
            lv._pool_collapsed(
                previous[:3],
                pool,
                previous_urls=previous,
                precheck=at_floor,
            )
            is False
        )
        under_floor = PoolPrecheck(
            attempted=10,
            checkable=10,
            alive=2,
            checkable_urls=tuple(previous),
        )
        assert (
            lv._pool_collapsed(
                previous[:2],
                pool,
                previous_urls=previous,
                precheck=under_floor,
            )
            is True
        )

    def test_survivor_order_does_not_change_the_verdict(self) -> None:
        """The rule counts sets, never completion order.

        The self-check answers in the order its dials finish, so a healthy pool
        used to be read as collapsed whenever a slow proxy answered last.
        """
        lv = self._validator()
        pool = {"enabled": True, "min_proxies": 3}
        previous = [f"socks5://p{i}:1080" for i in range(4)]
        precheck = PoolPrecheck(
            attempted=4,
            checkable=4,
            alive=3,
            checkable_urls=tuple(previous),
        )
        forward = lv._pool_collapsed(
            previous[:3],
            pool,
            previous_urls=previous,
            precheck=precheck,
        )
        reversed_order = lv._pool_collapsed(
            list(reversed(previous[:3])),
            pool,
            previous_urls=list(reversed(previous)),
            precheck=precheck,
        )
        assert forward is False
        assert reversed_order is forward

    def test_uncheckable_entry_does_not_shrink_the_floor(self) -> None:
        """An entry the check could not attempt is neither survivor nor death.

        Counting it as a member of the previous pool made the floor larger than
        the pool that was ever dialled, so a two-proxy pool that survived whole
        read as a collapse and the run's verdicts were discarded.
        """
        lv = self._validator()
        pool = {"enabled": True, "min_proxies": 3}
        bad = "socks5://this is not a url"
        a, b = "socks5://p0:1080", "socks5://p1:1080"
        precheck = PoolPrecheck(
            attempted=3,
            checkable=2,
            alive=2,
            uncheckable=1,
            checkable_urls=(a, b),
        )
        assert (
            lv._pool_collapsed(
                [a, b],
                pool,
                previous_urls=[bad, a, b],
                precheck=precheck,
            )
            is False
        )

    def test_uncheckable_only_pool_is_judged_on_what_is_left(self) -> None:
        """A pool nothing could be said about is judged by what is left.

        ``checkable`` is a measured zero, not a missing number, so the floor
        collapses to zero and neither the "total death" clause nor the floor
        clause may fire off arithmetic that was never measured. Only an empty
        result is left to decide — and an empty result is no probe path at all.
        """
        lv = self._validator()
        pool = {"enabled": True, "min_proxies": 3}
        bad = ["socks5://this is not a url", "socks5://neither is this"]
        precheck = PoolPrecheck(attempted=2, checkable=0, alive=0, uncheckable=2)
        assert (
            lv._pool_collapsed(
                [],
                pool,
                previous_urls=bad,
                precheck=precheck,
            )
            is True
        )
        assert (
            lv._pool_collapsed(
                ["socks5://p9:1080"],
                pool,
                previous_urls=bad,
                precheck=precheck,
            )
            is False
        )

    def test_uncheckable_only_pool_keeps_the_operator_proxy_alive(
        self,
        monkeypatch,
    ) -> None:
        monkeypatch.delenv("VALIDATOR_PROXY", raising=False)
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_url": "socks5://explicit:1080",
                    "proxy_pool": {"enabled": True, "min_proxies": 3},
                },
            },
        )
        precheck = PoolPrecheck(attempted=1, checkable=0, alive=0, uncheckable=1)
        assert (
            lv._pool_collapsed(
                ["socks5://explicit:1080"],
                lv._proxy_pool_config(),
                previous_urls=["socks5://this is not a url"],
                precheck=precheck,
            )
            is False
        )

    @staticmethod
    def _pool_dying_after_probe(
        monkeypatch,
        dead: list[str],
        *,
        uncheckable: list[str] | None = None,
    ) -> None:
        """Self-check answers for every proxy, except ``dead`` ones once flipped.

        The flag is flipped by the probe mock, so the pool is healthy for the
        per-list pre-check and only collapses while the endpoints are being
        validated — the window _finalize_pool_probe_health exists for.
        ``uncheckable`` answers like an entry the self-check cannot attempt at
        all (see tests/test_pool_uncheckable_proxy.py).
        """
        collapsed = {"value": False}
        cannot_attempt = set(uncheckable or ())

        async def _connects(proxy_url: str, **_kwargs: object) -> bool:
            if proxy_url in cannot_attempt:
                raise ProxyPoolConfigError(f"{proxy_url}: cannot attempt")
            return not collapsed["value"] or proxy_url not in dead

        async def _probe(batch, **_kwargs: object) -> list[Config]:
            collapsed["value"] = True
            for cfg in batch:
                cfg.is_alive = False
            return []

        monkeypatch.setattr("src.validators.proxy_pool.proxy_connects", _connects)
        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", _probe)
        return collapsed

    async def test_uncheckable_entry_does_not_collapse_a_live_pool(
        self,
        monkeypatch,
    ) -> None:
        """End to end: a malformed URL must not cost the list its verdicts.

        The pool held two dialable proxies and one entry the check could not
        attempt. Counting that entry as a member of the pool put the floor at
        ``min_proxies`` while only two proxies could ever satisfy it, so a
        perfectly healthy pool was read as a collapse and the run's TCP verdict
        was thrown away with it.
        """
        pool = ["socks5://p0:1080", "socks5://p1:1080"]
        bad = "socks5://this is not a url"
        health_callback = MagicMock()
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "proxy_pool": {
                        "enabled": True,
                        "required": True,
                        "min_proxies": 3,
                    },
                },
            },
            proxy_url_getter=_constant_pool_getter([*pool, bad]),
            update_health_callback=health_callback,
        )
        lv._validator_proxy_urls_cache = [*pool, bad]
        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            _all_proxies_alive,
        )
        # The endpoint dies, the pool does not: only the finalize path runs.
        self._pool_dying_after_probe(monkeypatch, [], uncheckable=[bad])

        await lv.validate_configs(
            [_make_config("dead.example", 443, source_name="src")],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )

        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert "pool_probe_health_discarded" not in stats
        # The last self-check ran on the pruned pool, so the malformed entry is
        # no longer part of it — the pre-check is what excluded it.
        assert lv.context.liveness_stats["pool_precheck"] == {
            "attempted": 2,
            "checkable": 2,
            "alive": 2,
            "uncheckable": 0,
        }
        health_callback.assert_called_once()

    async def test_single_death_in_healthy_pool_keeps_verdicts(
        self,
        monkeypatch,
    ) -> None:
        """End to end: one dead proxy out of four must keep the verdicts.

        Any death used to invalidate every verdict, so an endpoint that really
        died was never recorded — and neither was its source's failure, which
        is exactly what the health bans count.
        """
        pool = [f"socks5://p{i}:1080" for i in range(4)]
        health_callback = MagicMock()
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "proxy_pool": {
                        "enabled": True,
                        "required": True,
                        "min_proxies": 3,
                    },
                },
            },
            proxy_url_getter=_constant_pool_getter(pool),
            update_health_callback=health_callback,
        )
        lv._validator_proxy_urls_cache = list(pool)
        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            _all_proxies_alive,
        )
        self._pool_dying_after_probe(monkeypatch, ["socks5://p3:1080"])

        await lv.validate_configs(
            [_make_config("dead.example", 443, source_name="src")],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )

        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert "pool_probe_health_discarded" not in stats
        health_callback.assert_called_once()

    async def test_collapse_below_min_proxies_discards_verdicts(
        self,
        monkeypatch,
        caplog,
    ) -> None:
        pool = [f"socks5://p{i}:1080" for i in range(4)]
        health_callback = MagicMock()
        lv = _make_liveness(
            {
                "validator": {
                    "tcp_enabled": True,
                    "proxy_pool": {
                        "enabled": True,
                        "required": True,
                        "min_proxies": 3,
                    },
                },
            },
            proxy_url_getter=_constant_pool_getter(pool),
            update_health_callback=health_callback,
        )
        lv._validator_proxy_urls_cache = list(pool)
        monkeypatch.setattr(
            "src.validators.proxy_pool.validate_proxy_candidates",
            _all_proxies_alive,
        )
        self._pool_dying_after_probe(
            monkeypatch,
            ["socks5://p1:1080", "socks5://p2:1080", "socks5://p3:1080"],
        )

        with caplog.at_level(logging.WARNING):
            await lv.validate_configs(
                [_make_config("dead.example", 443, source_name="src")],
                label="blacklist",
                tcp_enabled=True,
                tls_enabled=False,
            )

        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["pool_probe_health_discarded"] == "pool_died_during_probe"
        # The numbers behind the decision are in the log, not just in the
        # summary: one of four checkable proxies left, the floor was three.
        assert "pool collapse: 1/4 checkable proxies survived" in caplog.text
        assert "min_proxies=3" in caplog.text
        health_callback.assert_not_called()


def _constant_pool_getter(pool: list[str]):
    async def _pool() -> list[str]:
        return list(pool)

    return _pool


async def _all_proxies_alive(urls, **_kwargs: object) -> list[str]:
    return list(urls)


async def _only_first_proxy_answers(proxy_url: str, **_kwargs: object) -> bool:
    return proxy_url.endswith("p0:1080")


class TestPoolRecoveryKeepsExplicitProxy:
    """A dead free pool must not throw away the configured validator proxy."""

    async def test_explicit_proxy_survives_empty_rebuild(
        self,
        monkeypatch,
        caplog,
    ) -> None:
        monkeypatch.delenv("VALIDATOR_PROXY", raising=False)
        lv = _make_liveness(
            {
                "validator": {
                    "proxy_url": "socks5://explicit:1080",
                    "proxy_pool": {"enabled": True, "min_proxies": 2},
                },
            },
        )
        lv._validator_proxy_urls_cache = ["socks5://explicit:1080", "socks5://p1:1080"]

        async def _no_free_proxies(*_args: object, **_kwargs: object) -> list[str]:
            return []

        monkeypatch.setattr(
            "src.validators.proxy_pool.proxy_connects",
            _only_first_proxy_answers,
        )
        monkeypatch.setattr(lv, "_proxy_url_getter", _no_free_proxies)
        caplog.set_level(logging.WARNING)

        urls, death_detected = await lv._ensure_proxy_pool_available(
            "blacklist",
            ["socks5://explicit:1080", "socks5://p1:1080"],
        )

        assert death_detected is True
        assert urls == ["socks5://explicit:1080"]
        assert lv._validator_proxy_urls_cache == ["socks5://explicit:1080"]
        assert "falling back to" in caplog.text

    async def test_no_explicit_proxy_still_yields_empty(self, monkeypatch) -> None:
        monkeypatch.delenv("VALIDATOR_PROXY", raising=False)
        lv = _make_liveness(
            {"validator": {"proxy_pool": {"enabled": True, "min_proxies": 2}}},
        )

        async def _no_proxies(*_args: object, **_kwargs: object) -> list[str]:
            return []

        monkeypatch.setattr(
            "src.validators.proxy_pool.proxy_connects",
            _always_dead,
        )
        monkeypatch.setattr(lv, "_proxy_url_getter", _no_proxies)

        urls, death_detected = await lv._ensure_proxy_pool_available(
            "blacklist",
            ["socks5://p1:1080", "socks5://p2:1080"],
        )

        assert urls == []
        assert death_detected is True
        assert lv._validator_proxy_urls_cache is None


async def _always_dead(_proxy_url: str, **_kwargs: object) -> bool:
    return False


class TestTlsMinAliveFollowsTheProbedSet:
    async def test_cap_below_floor_keeps_the_capped_pass(
        self,
        monkeypatch,
    ) -> None:
        """tls_min_alive must be measured against the capped candidate set.

        With min_alive_to_filter=5, a cap of 2 and both candidates alive, the
        pre-cap floor (5) made a perfect capped pass look like a collapse and
        triggered the fail-open / strict drop for nothing.
        """
        lv = _make_liveness(
            {
                "validator": {
                    "tls_enabled": True,
                    "min_alive_to_filter": 5,
                    "tls_candidate_limit": 2,
                    "fail_open_on_low_alive": False,
                },
            },
            proxy_url_getter=_empty_proxy_list,
        )
        seen: list[list[Config]] = []

        async def mock_tls(configs, **_kwargs):
            seen.append(list(configs))
            for cfg in configs:
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr("src.validators.tls_check.validate_configs_tls", mock_tls)
        configs = [_make_config(f"h{i}.example", 443, security="tls") for i in range(4)]

        result = await lv.validate_configs(
            configs,
            label="blacklist",
            tcp_enabled=False,
            tls_enabled=True,
        )

        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert [cfg.address for cfg in seen[0]] == ["h0.example", "h1.example"]
        assert stats["min_alive_to_filter_tls"] == 2
        assert stats["tls_alive"] == 2
        assert stats.get("reason") != "below_min_alive_tls"
        assert [cfg.address for cfg in result] == ["h0.example", "h1.example"]


class TestFailOpenKeepsBanPrefilter:
    async def test_no_verdict_fail_open_does_not_republish_banned_configs(
        self,
        tmp_path,
        monkeypatch,
    ) -> None:
        """A no-verdict fail-open must not undo the health-ban pre-filter.

        Nothing was probed, so there is no fresh evidence to exempt a config
        and no verdict to record: returning the raw input republished every
        banned endpoint the pre-filter had just removed.
        """
        settings = Settings(
            {
                "quality": {
                    "health_history_enabled": True,
                    "health_history_file": str(tmp_path / "health.json"),
                    "source_health_enabled": False,
                    "ban_after_consecutive_failures": 2,
                    "health_ban_min_alive": 0,
                },
            },
        )
        health = HealthHistory(settings)
        banned = _make_config("banned.example", 443, source_name="src")
        banned.is_alive = False
        health.update([banned])
        health.update([banned])
        assert health.is_config_banned(banned) is True

        lv = LivenessValidator(
            _make_context(
                {
                    "validator": {
                        "tcp_enabled": True,
                        "tcp_candidate_limit": 0,
                        "min_alive_to_filter": 5,
                        "fail_open_on_low_alive": True,
                    },
                    "quality": {
                        "health_history_enabled": True,
                        "health_history_file": str(tmp_path / "health.json"),
                        "source_health_enabled": False,
                        "health_ban_min_alive": 0,
                    },
                },
            ),
            health=health,
            proxy_url_getter=_empty_proxy_list,
        )

        async def mock_tcp(batch, **_kwargs):
            # No verdict at all: the address guard refused every candidate.
            return []

        monkeypatch.setattr("src.validators.tcp_check.validate_configs_tcp", mock_tcp)
        fresh = _make_config("fresh.example", 443, source_name="src")

        result = await lv.validate_configs(
            [banned, fresh],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
        )

        stats = lv.context.liveness_stats["lists"]["blacklist"]
        assert stats["fail_open"] is True
        assert stats["ban_prefiltered"] == 1
        assert stats["output_after_tcp"] == 1
        assert [cfg.address for cfg in result] == ["fresh.example"]
