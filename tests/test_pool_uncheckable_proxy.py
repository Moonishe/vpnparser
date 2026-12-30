"""A proxy the pool pre-check cannot attempt must not become a verdict.

``ProxyPoolConfigError`` (unparseable URL, unimportable probe library) says
something about the operator's configuration, not about the proxy. Three
behaviours in ``_ensure_proxy_pool_available`` disagreed with that:

* the uncheckable entry counted as a death, so the run reported
  ``proxy_pool_recheck_required`` and, when nothing was checkable at all,
  ``pool_unavailable_before_probe`` discarded the TCP/TLS verdicts collected
  for the whole list;
* a *usable* operator proxy and an uncheckable pool entry were kept by the same
  rule, while the pruning has to stay for the uncheckable one (the same fault
  stops the real probe, where ``tcp_check``/``tls_check`` answer "this config is
  dead") and the operator proxy has to stay only when it is dialable at all;
* a fully uncheckable pool re-fetched the proxy lists, spending the run's whole
  rebuild budget on a fault a fresh list cannot fix.
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Set
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.parsers.base import Config
from src.scheduler.context import PipelineContext
from src.scheduler.health_history import HealthHistory
from src.scheduler.settings import Settings
from src.scheduler.stages.liveness import LivenessValidator
from src.scheduler.stages.liveness_pool import PoolPrecheck
from src.validators import proxy_pool
from src.validators.proxy_health import ProxyHealthHistory

GOOD_1 = "socks5://10.0.0.1:1080"
GOOD_2 = "socks5://10.0.0.2:1080"
EXPLICIT = "socks5://10.0.0.9:1080"
BAD = "socks5://this is not a url"


def _config(address: str = "h.example", port: int = 443) -> Config:
    return Config(
        protocol="vless",
        address=address,
        port=port,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
    )


def _validator(
    *,
    proxy_url: str = "",
    history: ProxyHealthHistory | None = None,
) -> LivenessValidator:
    validator = LivenessValidator(
        PipelineContext(
            settings=Settings(
                {
                    "validator": {
                        "proxy_url": proxy_url,
                        "proxy_pool": {"enabled": True, "required": True},
                    },
                },
            ),
            github_token=None,
            sources_path="missing.json",
        ),
    )
    validator._proxy_health_history = history
    return validator


def _stub_connect(
    monkeypatch: pytest.MonkeyPatch,
    *,
    dead: Set[str] = frozenset(),
    config_error: Set[str] = frozenset(),
) -> None:
    """Replace the SOCKS dial with a deterministic verdict table."""

    async def _connect(proxy_url: str, **_kwargs: Any) -> bool:
        if proxy_url in config_error:
            raise proxy_pool.ProxyPoolConfigError(f"{proxy_url}: cannot attempt")
        return proxy_url not in dead

    monkeypatch.setattr("src.validators.proxy_pool.proxy_connects", _connect)


def _pool_source(
    validator: LivenessValidator,
    urls: list[str],
) -> list[int]:
    """Give the validator a pool source; return its call log."""
    calls: list[int] = []

    async def _get() -> list[str]:
        calls.append(1)
        return list(urls)

    validator._proxy_url_getter = _get
    return calls


class TestUncheckableProxyIsNotADeath:
    async def test_config_error_does_not_report_a_death(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """One malformed URL among working proxies is not "a proxy died"."""
        history = ProxyHealthHistory()
        validator = _validator(history=history)
        _stub_connect(monkeypatch, config_error={BAD})

        urls, death_detected = await validator._ensure_proxy_pool_available(
            "blacklist",
            [GOOD_1, BAD, GOOD_2],
        )

        assert urls == [GOOD_1, GOOD_2]
        # The flag drives proxy_pool_recheck_required and, with an empty pool,
        # the discard of every verdict already collected for the list.
        assert death_detected is False
        assert BAD not in history.records
        assert history.records[GOOD_1]["consecutive_failures"] == 0

    async def test_uncheckable_proxy_is_not_handed_probe_traffic(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """It leaves the pool: the same fault stops the real dial, where a
        broken URL cannot be told apart from a dead server."""
        validator = _validator()
        _stub_connect(monkeypatch, config_error={BAD})

        urls, death_detected = await validator._ensure_proxy_pool_available(
            "blacklist",
            [GOOD_1, BAD],
        )

        assert urls == [GOOD_1]
        assert death_detected is False
        assert BAD not in (validator._validator_proxy_urls_cache or [])

    async def test_a_real_death_is_still_detected(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Excluding config errors must not hide ordinary proxy deaths."""
        history = ProxyHealthHistory()
        validator = _validator(history=history)
        _stub_connect(monkeypatch, dead={GOOD_2})

        urls, death_detected = await validator._ensure_proxy_pool_available(
            "blacklist",
            [GOOD_1, GOOD_2],
        )

        assert urls == [GOOD_1]
        assert death_detected is True
        assert history.records[GOOD_2]["consecutive_failures"] == 1

    async def test_death_of_a_checkable_proxy_still_rebuilds(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """When the checkable part of the pool died, recovery still runs."""
        validator = _validator()
        calls = _pool_source(validator, [GOOD_2])
        _stub_connect(monkeypatch, dead={GOOD_1}, config_error={BAD})

        urls, death_detected = await validator._ensure_proxy_pool_available(
            "blacklist",
            [GOOD_1, BAD],
        )

        assert calls == [1]
        assert death_detected is True
        assert GOOD_2 in urls
        assert BAD not in urls

    async def test_precheck_accounting_separates_uncheckable_entries(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The self-check reports what it dialled, not what it held.

        The collapse rule caps the operator floor by this number, so an
        uncheckable entry counted into it would manufacture a collapse out of a
        pool that is entirely alive.
        """
        validator = _validator()
        _stub_connect(monkeypatch, config_error={BAD})

        await validator._ensure_proxy_pool_available(
            "blacklist",
            [GOOD_1, GOOD_2, BAD],
        )

        precheck = validator._pool_precheck
        assert precheck.attempted == 3
        assert precheck.checkable == 2
        assert precheck.alive == 2
        assert precheck.uncheckable == 1
        assert precheck.checkable_urls == (GOOD_1, GOOD_2)
        # The same numbers reach the run summary, where an operator tells
        # "the pool died" apart from "the pool could not be checked".
        assert validator.context.liveness_stats["pool_precheck"] == {
            "attempted": 3,
            "checkable": 2,
            "alive": 2,
            "uncheckable": 1,
        }

    async def test_precheck_accounting_of_a_pool_it_could_not_check(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A measured zero, not a missing number — and not a death."""
        validator = _validator()
        _stub_connect(monkeypatch, config_error={GOOD_1, GOOD_2})

        await validator._ensure_proxy_pool_available("blacklist", [GOOD_1, GOOD_2])

        precheck = validator._pool_precheck
        assert precheck.attempted == 2
        assert precheck.checkable == 0
        assert precheck.alive == 0
        assert precheck.uncheckable == 2
        assert precheck.checkable_urls == ()

    async def test_precheck_accounting_is_reset_by_a_check_that_runs_nothing(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The next list must not be judged on this one's accounting."""
        validator = _validator(proxy_url=EXPLICIT)
        _stub_connect(monkeypatch, config_error={BAD})
        await validator._ensure_proxy_pool_available("blacklist", [BAD, EXPLICIT])
        assert validator._pool_precheck.uncheckable == 1

        # Only the operator proxy: it is never dialled, so nothing is
        # established about the free pool.
        await validator._ensure_proxy_pool_available("whitelist", [EXPLICIT])
        assert validator._pool_precheck == PoolPrecheck()


class TestFullyUncheckablePool:
    async def test_no_refetch_and_no_death_claim(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A bad URL is not fixed by a fresh list, and "unknown" is not "dead".

        Claiming a death here discarded every TCP/TLS verdict the list had
        already collected (``pool_unavailable_before_probe``), and the rebuild
        spent the run's whole refetch budget re-reading the same source.
        """
        validator = _validator()
        calls = _pool_source(validator, [BAD])
        _stub_connect(monkeypatch, config_error={BAD})

        with caplog.at_level(logging.INFO):
            urls, death_detected = await validator._ensure_proxy_pool_available(
                "whitelist",
                [BAD],
            )

        assert urls == []
        assert death_detected is False
        assert calls == []
        assert validator._pool_refetch_count == 0
        assert "not marked dead" in caplog.text

    async def test_usable_configured_proxy_survives(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The operator proxy is never dialled by the self-check, so it stays."""
        validator = _validator(proxy_url=GOOD_1)
        _pool_source(validator, [BAD])
        _stub_connect(monkeypatch, config_error={BAD})

        urls, death_detected = await validator._ensure_proxy_pool_available(
            "whitelist",
            [GOOD_1, BAD],
        )

        assert urls == [GOOD_1]
        assert death_detected is False
        assert validator._pool_refetch_count == 0

    async def test_unusable_configured_proxy_is_dropped(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A malformed ``validator.proxy_url`` must not carry probe traffic.

        Every survivor list keeps the operator proxy unconditionally and the
        self-check never dials it, so an unparseable one reached the probe
        stages and returned "dead" for each config it carried.
        """
        validator = _validator(proxy_url=BAD)
        _stub_connect(monkeypatch)

        with caplog.at_level(logging.ERROR):
            urls, _death = await validator._ensure_proxy_pool_available(
                "blacklist",
                [BAD, GOOD_1],
            )

        assert urls == [GOOD_1]
        assert BAD not in (validator._validator_proxy_urls_cache or [])
        assert "not a usable SOCKS5 URL" in caplog.text

    async def test_usable_configured_proxy_still_carries_probes(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The guard must not drop a correctly configured operator proxy."""
        validator = _validator(proxy_url=GOOD_1)
        _stub_connect(monkeypatch, config_error={BAD})

        with caplog.at_level(logging.ERROR):
            urls, _death = await validator._ensure_proxy_pool_available(
                "blacklist",
                [GOOD_1, BAD],
            )

        assert urls == [GOOD_1]
        assert "not a usable SOCKS5 URL" not in caplog.text


class TestProxyUrlIsUsable:
    def test_classifies_dialable_and_undialable_urls(self) -> None:
        assert proxy_pool.proxy_url_is_usable(GOOD_1) is True
        assert proxy_pool.proxy_url_is_usable("socks5://user:pw@h.example:1080") is True
        assert proxy_pool.proxy_url_is_usable(BAD) is False
        assert proxy_pool.proxy_url_is_usable("socks5://:1080") is False
        assert proxy_pool.proxy_url_is_usable("socks5://host:port") is False
        assert proxy_pool.proxy_url_is_usable("") is False

    def test_a_missing_probe_library_makes_every_url_unusable(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Same verdict as the dial path, which raises ProxyPoolConfigError."""
        monkeypatch.setitem(sys.modules, "python_socks.async_.asyncio", None)
        assert proxy_pool.proxy_url_is_usable(GOOD_1) is False


class TestUnusableOperatorProxyCannotCarryProbes:
    """An unparseable ``validator.proxy_url`` must never reach a probe stage.

    The self-check never dials the operator proxy, so nothing else notices a
    broken one: it stayed in the survivor list, the probe stages caught the
    parse failure as an ordinary socket error, and every config it carried was
    reported dead. With the entry now excluded, the empty pool must not fall
    through to a direct probe either — that would dial every candidate from this
    host, leaking the very IP the proxy was configured to hide.
    """

    @staticmethod
    def _stage(
        *,
        proxy_url: str,
        required: bool,
    ) -> tuple[LivenessValidator, MagicMock]:
        health = MagicMock(spec=HealthHistory)
        health.load_async = AsyncMock()
        validator = LivenessValidator(
            PipelineContext(
                settings=Settings(
                    {
                        "validator": {
                            "proxy_url": proxy_url,
                            "proxy_pool": {
                                "enabled": True,
                                "required": required,
                            },
                        },
                    },
                ),
                github_token=None,
                sources_path="missing.json",
            ),
            health=health,
            update_health_callback=MagicMock(),
            update_source_health_callback=MagicMock(),
        )
        return validator, health

    @staticmethod
    def _patch_tcp(
        monkeypatch: pytest.MonkeyPatch,
    ) -> list[dict[str, Any]]:
        """Replace the TCP stage; return the kwargs of every call it received."""
        calls: list[dict[str, Any]] = []

        async def _tcp(configs: list[Any], **kwargs: Any) -> list[Any]:
            calls.append(dict(kwargs))
            for cfg in configs:
                cfg.is_alive = True
            return list(configs)

        monkeypatch.setattr(
            "src.validators.tcp_check.validate_configs_tcp",
            _tcp,
        )
        return calls

    async def test_empty_free_pool_does_not_keep_the_bad_operator_url(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The early return must prune too: nothing is dialled on that path.

        With no free-pool entry there is nothing to attempt, so the function
        used to hand back the configured list untouched — including an
        unparseable operator URL that then carried every probe of the list.
        """

        async def _never(_proxy_url: str, **_kwargs: Any) -> bool:
            raise AssertionError("no dial is possible on this path")

        monkeypatch.setattr("src.validators.proxy_pool.proxy_connects", _never)
        validator = _validator(proxy_url=BAD)
        validator._validator_proxy_urls_cache = [BAD]

        with caplog.at_level(logging.ERROR):
            urls, death_detected = await validator._ensure_proxy_pool_available(
                "whitelist",
                [BAD],
            )

        assert urls == []
        assert death_detected is False
        assert "not a usable SOCKS5 URL" in caplog.text

    async def test_stage_drops_the_list_instead_of_probing_directly(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """``proxy_pool.required: false`` is not a licence to probe directly."""
        validator, _health = self._stage(proxy_url=BAD, required=False)
        validator._validator_proxy_urls_cache = [BAD]
        calls = self._patch_tcp(monkeypatch)

        with caplog.at_level(logging.ERROR):
            result = await validator.validate_configs(
                [_config("h.example", 443)],
                label="blacklist",
                tcp_enabled=True,
                tls_enabled=False,
                xray_enabled=False,
            )

        assert calls == []
        assert result == []
        stats = validator.context.liveness_stats["lists"]["blacklist"]
        assert stats["reason"] == "no_proxies"
        assert stats["proxy_url_unusable"] is True
        assert stats["proxy_count"] == 0
        assert "not a usable SOCKS5 URL" in caplog.text

    async def test_no_configured_proxy_still_probes_directly(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The documented meaning of ``required: false`` stays untouched.

        The marker stats are asserted as well: they are written only inside the
        empty-pool branch, so they prove the guard ran and declined to act —
        without them this would also pass if the pool path were skipped.
        """
        validator, _health = self._stage(proxy_url="", required=False)
        validator._validator_proxy_urls_cache = []
        calls = self._patch_tcp(monkeypatch)

        result = await validator.validate_configs(
            [_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
            xray_enabled=False,
        )

        assert len(calls) == 1
        assert calls[0].get("proxy_urls") == []
        assert len(result) == 1
        stats = validator.context.liveness_stats["lists"]["blacklist"]
        assert stats["proxy_pool_empty"] is True
        assert "proxy_url_unusable" not in stats

    async def test_a_live_free_pool_still_carries_the_probes(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A broken operator URL must not blind a pool that is working fine."""
        validator, _health = self._stage(proxy_url=BAD, required=False)
        validator._validator_proxy_urls_cache = [BAD, GOOD_1]
        _stub_connect(monkeypatch)
        calls = self._patch_tcp(monkeypatch)

        result = await validator.validate_configs(
            [_config("h.example", 443)],
            label="blacklist",
            tcp_enabled=True,
            tls_enabled=False,
            xray_enabled=False,
        )

        assert len(calls) == 1
        assert calls[0].get("proxy_urls") == [GOOD_1]
        assert len(result) == 1
