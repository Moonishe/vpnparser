"""Network validation, cancellation and transport boundary regressions."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from python_socks import ProxyError

from src.parsers.base import Config
from src.utils import paths, win_job
from src.utils.http import read_limited_text
from src.utils.net import PinnedAsyncTransport
from src.validators import address_guard, country_filter, geoip, tcp_check, tls_check


def _config(name: str = "edge.example") -> Config:
    return Config("vless", name, 443, "uuid")


async def test_socks_policy_failure_does_not_condemn_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = "socks5://proxy.example:1080"
    for module in (tcp_check, tls_check):
        opener = AsyncMock(side_effect=ProxyError("not allowed", error_code=2))
        monkeypatch.setattr(module, "_open_connection_via_socks", opener)
    assert await tcp_check.tcp_check(
        "edge.example", 443, proxy_url=proxy, pin_address=False
    ) == (None, None)
    assert tcp_check._last_no_verdict_reason.get() == tcp_check._NO_VERDICT_PROXY
    assert (
        await tls_check.tls_check(
            "edge.example", 443, proxy_url=proxy, pin_address=False
        )
        is None
    )
    assert tls_check._last_proxy_failure.get() is True


async def test_late_proxy_failure_during_address_iteration_is_inconclusive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def interrupted() -> Iterator[str]:
        yield "93.184.216.34"
        raise ProxyError("proxy disconnected")

    monkeypatch.setattr(
        tcp_check, "resolve_pinned_addresses", AsyncMock(return_value=interrupted())
    )
    dial = AsyncMock(side_effect=ConnectionRefusedError)
    monkeypatch.setattr(tcp_check, "_open_connection_via_socks", dial)
    assert await tcp_check.tcp_check(
        "edge.example", 443, proxy_url="socks5://proxy.example:1080"
    ) == (None, None)
    dial.assert_awaited_once()
    assert tcp_check._last_no_verdict_reason.get() == tcp_check._NO_VERDICT_PROXY


async def test_pool_timeout_stops_retrying_without_assigning_a_verdict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _config()
    cfg.is_alive = True
    cfg.latency_ms = 11.0
    check = AsyncMock(side_effect=TimeoutError)
    monkeypatch.setattr(tcp_check, "tcp_check", check)
    alive = await tcp_check.validate_configs_tcp(
        [cfg],
        proxy_urls=["socks5://a.example:1080", "socks5://b.example:1080"],
        proxy_attempts_per_config=0,
        check_hostnames=False,
    )
    check.assert_awaited_once()
    assert not alive
    assert cfg.is_alive is None and cfg.latency_ms is None


@pytest.mark.parametrize("max_alive", [0, 1])
async def test_cancelled_tcp_batch_clears_inflight_and_queued_results(
    monkeypatch: pytest.MonkeyPatch, max_alive: int
) -> None:
    configs = [_config("a.example"), _config("b.example")]
    for cfg in configs:
        cfg.is_alive = True
        cfg.latency_ms = 11.0
    started = asyncio.Event()
    finished = asyncio.Event()

    async def block(*args: object, **kwargs: object) -> None:
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            finished.set()

    monkeypatch.setattr(tcp_check, "tcp_check", block)
    async with asyncio.timeout(5):
        batch = asyncio.create_task(
            tcp_check.validate_configs_tcp(
                configs, concurrency=1, max_alive=max_alive, check_hostnames=False
            )
        )
        await started.wait()
        batch.cancel()
        with pytest.raises(asyncio.CancelledError):
            await batch
    assert finished.is_set()
    assert [(c.is_alive, c.latency_ms) for c in configs] == [(None, None)] * 2


@pytest.mark.parametrize("name", ["a." * 127 + "t", "é" * 60 + ".example"])
def test_invalid_sni_length_before_or_after_idna(name: str) -> None:
    assert tls_check._split_server_names(f"{name},good.example") == ["good.example"]


async def test_oversized_timeout_falls_back_and_missing_host_preserves_custom_port() -> (
    None
):
    resolve = AsyncMock(return_value=["93.184.216.34"])
    send = AsyncMock(return_value=httpx.Response(200))
    transport = PinnedAsyncTransport(
        httpx.MockTransport(send), resolver=resolve, resolve_timeout=2.5
    )
    request = httpx.Request("GET", "https://edge.example:8443/")
    del request.headers["Host"]
    request.extensions["timeout"] = {"connect": 10**500}
    await transport.handle_async_request(request)
    resolve.assert_awaited_once_with("edge.example", timeout=2.5)
    sent = send.await_args.args[0]
    assert sent.headers["Host"] == "edge.example:8443"
    assert sent.extensions["sni_hostname"] == "edge.example"


async def test_hostless_request_never_reaches_resolver() -> None:
    resolve = AsyncMock()
    send = AsyncMock()
    transport = PinnedAsyncTransport(httpx.MockTransport(send), resolver=resolve)
    with pytest.raises(httpx.InvalidURL, match="requires a host"):
        await transport.handle_async_request(httpx.Request("GET", "https:///missing"))
    resolve.assert_not_awaited()
    send.assert_not_awaited()


@pytest.mark.parametrize("answers", [None, []])
async def test_no_pinned_addresses_refuses_before_dial(
    answers: list[str] | None,
) -> None:
    send = AsyncMock()
    transport = PinnedAsyncTransport(
        httpx.MockTransport(send), resolver=AsyncMock(return_value=answers)
    )
    with pytest.raises(httpx.ConnectError, match="unresolvable host"):
        await transport.handle_async_request(
            httpx.Request("GET", "https://edge.example/")
        )
    send.assert_not_awaited()


async def test_geoip_client_pins_mounted_transport_once() -> None:
    url = httpx.URL("https://api.example/")
    mounted = httpx.MockTransport(AsyncMock())
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(AsyncMock()),
        mounts={"https://api.example": mounted},
        trust_env=False,
    ) as client:
        geoip._pin_client_transport(client)
        transport = client._transport_for_url(url)
        assert isinstance(transport, PinnedAsyncTransport)
        assert transport._transport is mounted
        geoip._pin_client_transport(client)
        assert client._transport_for_url(url) is transport


async def test_offline_geoip_zero_concurrency_still_resolves_serially(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reader = Mock()
    reader.get.return_value = {"country": {"iso_code": "DE"}}
    active = peak = 0

    async def resolve(host: str) -> str:
        nonlocal active, peak
        active += 1
        peak = max(active, peak)
        await asyncio.sleep(0)
        active -= 1
        return "93.184.216.34"

    monkeypatch.setattr(geoip, "_resolve_to_ip", resolve)
    configs = [_config("a.example"), _config("b.example")]
    async with asyncio.timeout(5):
        await geoip.enrich_configs_geoip_offline(
            configs, "fixture.mmdb", reader_factory=lambda _: reader, concurrency=0
        )
    assert peak == 1
    assert [cfg.country for cfg in configs] == ["DE", "DE"]
    reader.get.assert_called_once()
    reader.close.assert_called_once()


async def test_offline_geoip_closes_reader_on_resolution_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reader = Mock()
    started = asyncio.Event()

    async def resolve(host: str) -> None:
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(geoip, "_resolve_to_ip", resolve)
    async with asyncio.timeout(5):
        batch = asyncio.create_task(
            geoip.enrich_configs_geoip_offline(
                [_config()], "fixture.mmdb", reader_factory=lambda _: reader
            )
        )
        await started.wait()
        batch.cancel()
        with pytest.raises(asyncio.CancelledError):
            await batch
    reader.get.assert_not_called()
    reader.close.assert_called_once()


async def test_incomplete_utf16_unit_preserves_complete_prefix() -> None:
    response = httpx.Response(
        200,
        content="ok".encode("utf-16-le") + b"a",
        headers={"Content-Type": "text/plain; charset=utf-16-le"},
    )
    assert await read_limited_text(response, max_bytes=5) == "ok"


@pytest.mark.parametrize("platform", ["posix", "nt"])
def test_collision_key_respects_platform_case_and_trailing_dot(
    monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    monkeypatch.setattr(paths, "os", SimpleNamespace(name=platform))
    path = Path("Result.TXT. ")
    assert paths._ntfs_canonical(path) == (
        "result.txt" if platform == "nt" else str(path)
    )


def test_failed_exit_query_keeps_job_assignment_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kernel = Mock()
    kernel.OpenProcess.return_value = 123
    kernel.AssignProcessToJobObject.return_value = False
    kernel.GetLastError.return_value = win_job._ERROR_ACCESS_DENIED
    kernel.GetExitCodeProcess.return_value = False
    monkeypatch.setattr(win_job, "_kernel32", lambda: kernel)
    assert win_job._assign_pid(1, 2) == (False, win_job._ERROR_ACCESS_DENIED)
    kernel.CloseHandle.assert_called_once_with(123)


async def test_all_rejected_parser_results_skip_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    classify = AsyncMock()
    monkeypatch.setattr(address_guard, "classify_host", classify)
    assert await address_guard.filter_public_configs([None, None], stage="TCP") == []
    classify.assert_not_awaited()


def test_country_name_matched_by_casefold() -> None:
    assert country_filter.detect_country("\u017fingapore") == "SG"
