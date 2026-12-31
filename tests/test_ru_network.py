"""Offline checks of the direct Russian egress requirement."""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any
from unittest.mock import AsyncMock, MagicMock, call

import pytest

from src.utils.paths import project_root
from src.validators import ru_network as ru

_DATA = b"fixture database"
_V4 = "8.8.4.4"
_V6 = "2606:4700:4700::1111"
_RU = {"country": {"iso_code": "RU"}}


@pytest.fixture
def vcfg(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.delenv("VALIDATOR_PROXY", raising=False)
    (project_root() / "fixture.mmdb").write_bytes(_DATA)
    return {
        "geoip_mmdb_file": "fixture.mmdb",
        "geoip_mmdb_sha256": hashlib.sha256(_DATA).hexdigest(),
        "geoip_mmdb_url": "https://example.invalid/never-download",
    }


@pytest.fixture(autouse=True)
def discover(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    probe = AsyncMock(side_effect=[_V4, _V6])
    monkeypatch.setattr(ru.xray_probe, "discover_public_ip", probe)
    return probe


@pytest.fixture
def database(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    opener = MagicMock()
    opener.return_value.__enter__.return_value.get.return_value = _RU
    monkeypatch.setattr(ru.maxminddb, "open_database", opener)
    return opener


async def test_independent_verified_direct_probes(
    vcfg: dict[str, Any], discover: AsyncMock, database: MagicMock
) -> None:
    await ru.verify_ru_network(vcfg)
    assert database.call_args.args[0].getvalue() == _DATA
    assert database.call_args.kwargs == {"mode": ru.maxminddb.MODE_FD}
    assert discover.await_args_list == [
        call(probe_urls=[url], proxy_url=None, verify_tls=True, timeout=12.0)
        for url in ("https://api.ipify.org", "https://www.cloudflare.com/cdn-cgi/trace")
    ]
    assert database.return_value.__enter__.return_value.get.call_args_list == [
        call(_V4),
        call(_V6),
    ]
    database.return_value.__exit__.assert_called_once()


@pytest.mark.parametrize("source", ["settings", "environment"])
async def test_proxy_refused_before_network(
    vcfg: dict[str, Any],
    discover: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
    source: str,
) -> None:
    value = "socks5://ignored.invalid:1234"
    if source == "settings":
        vcfg["proxy_url"] = value
    else:
        monkeypatch.setenv("VALIDATOR_PROXY", value)
    with pytest.raises(RuntimeError, match="validator proxy") as error:
        await ru.verify_ru_network(vcfg)
    assert value not in str(error.value)
    discover.assert_not_awaited()


@pytest.mark.parametrize(
    "override",
    [
        {"geoip_mmdb_file": "absent.mmdb"},
        {"geoip_mmdb_file": "../fixture.mmdb"},
        {"geoip_mmdb_file": "config"},
        {"geoip_mmdb_sha256": ""},
        {"geoip_mmdb_sha256": None},
        {"geoip_mmdb_sha256": "0" * 64},
    ],
)
async def test_database_must_be_local_and_pinned(
    vcfg: dict[str, Any],
    discover: AsyncMock,
    database: MagicMock,
    override: dict[str, Any],
) -> None:
    with pytest.raises(RuntimeError, match="local GeoIP"):
        await ru.verify_ru_network(vcfg | override)
    database.assert_not_called()
    discover.assert_not_awaited()


async def test_corrupt_database_fails_before_network(
    vcfg: dict[str, Any], discover: AsyncMock
) -> None:
    with pytest.raises(RuntimeError, match="local GeoIP"):
        await ru.verify_ru_network(vcfg)
    discover.assert_not_awaited()


async def test_oversized_database_refused(
    monkeypatch: pytest.MonkeyPatch,
    vcfg: dict[str, Any],
    discover: AsyncMock,
    database: MagicMock,
) -> None:
    monkeypatch.setattr(ru, "_DEFAULT_MMDB_MAX_BYTES", len(_DATA) - 1)
    with pytest.raises(RuntimeError, match="local GeoIP"):
        await ru.verify_ru_network(vcfg)
    database.assert_not_called()
    discover.assert_not_awaited()


@pytest.mark.parametrize(
    "answer",
    ["bad", "127.0.0.1", "100.64.1.1", "::1", "ff02::1", _V6 + "%eth0"],
)
async def test_second_witness_must_report_a_public_address(
    vcfg: dict[str, Any], database: MagicMock, discover: AsyncMock, answer: str
) -> None:
    discover.side_effect = [_V4, answer, None]
    with pytest.raises(RuntimeError, match="direct public"):
        await ru.verify_ru_network(vcfg)
    assert discover.await_count == 2
    database.return_value.__enter__.return_value.get.assert_not_called()


async def test_missing_response_retries_same_service_once(
    vcfg: dict[str, Any], database: MagicMock, discover: AsyncMock
) -> None:
    discover.side_effect = [None, _V4, _V6]
    await ru.verify_ru_network(vcfg)
    first, second, _ = ru._WITNESSES
    assert [c.kwargs["probe_urls"] for c in discover.await_args_list] == [
        [first],
        [first],
        [second],
    ]
    assert database.return_value.__enter__.return_value.get.call_args_list == [
        call(_V4),
        call(_V6),
    ]


@pytest.mark.parametrize("unavailable", [0, 1])
async def test_backup_replaces_one_unavailable_witness(
    vcfg: dict[str, Any], database: MagicMock, discover: AsyncMock, unavailable: int
) -> None:
    results: list[str | None] = [_V4, _V6]
    results[unavailable:unavailable] = [None, None]
    discover.side_effect = results
    await ru.verify_ru_network(vcfg)
    urls = list(ru._WITNESSES)
    urls.insert(unavailable, urls[unavailable])
    assert discover.await_args_list == [
        call(probe_urls=[url], proxy_url=None, verify_tls=True, timeout=12.0)
        for url in urls
    ]
    assert database.return_value.__enter__.return_value.get.call_args_list == [
        call(_V4),
        call(_V6),
    ]


async def test_one_available_witness_is_insufficient(
    vcfg: dict[str, Any], database: MagicMock, discover: AsyncMock
) -> None:
    discover.side_effect = [_V4, None, None, None, None]
    with pytest.raises(RuntimeError, match="direct public"):
        await ru.verify_ru_network(vcfg)
    assert discover.await_count == 5
    database.return_value.__enter__.return_value.get.assert_not_called()


@pytest.mark.parametrize(
    "bad",
    [
        None,
        {"registered_country": {"iso_code": "RU"}},
        {"country": {"iso_code": "DE"}, "registered_country": {"iso_code": "RU"}},
        {"country": {"iso_code": "ru"}},
        {"country": "RU"},
        RuntimeError(_V6),
    ],
)
@pytest.mark.parametrize("position", [0, 1])
async def test_both_lookups_require_actual_ru_country(
    vcfg: dict[str, Any], database: MagicMock, bad: Any, position: int
) -> None:
    results: list[Any] = [_RU, _RU]
    results[position] = bad
    database.return_value.__enter__.return_value.get.side_effect = results
    with pytest.raises(RuntimeError, match="Russian egress") as error:
        await ru.verify_ru_network(vcfg)
    assert _V6 not in str(error.value)
    assert error.value.__suppress_context__
    database.return_value.__exit__.assert_called_once()


async def test_probe_failure_redacted_and_logging_restored(
    vcfg: dict[str, Any],
    database: MagicMock,
    discover: AsyncMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def fail(**kwargs: Any) -> None:
        ru.xray_probe.logger.warning("witness: %s", _V4)
        raise OSError(_V6)

    discover.side_effect = fail
    with pytest.raises(RuntimeError, match="direct public") as error:
        await ru.verify_ru_network(vcfg)
    ru.xray_probe.logger.warning("logging restored")
    assert "logging restored" in caplog.text
    assert _V4 not in caplog.text
    assert _V6 not in str(error.value)
    assert error.value.__suppress_context__
    database.return_value.__exit__.assert_called_once()


async def test_cancellation_propagates_and_cleans_up(
    vcfg: dict[str, Any], database: MagicMock, discover: AsyncMock
) -> None:
    filters = ru.xray_probe.logger.filters.copy()
    discover.side_effect = asyncio.CancelledError
    with pytest.raises(asyncio.CancelledError):
        await ru.verify_ru_network(vcfg)
    assert ru.xray_probe.logger.filters == filters
    database.return_value.__exit__.assert_called_once()
