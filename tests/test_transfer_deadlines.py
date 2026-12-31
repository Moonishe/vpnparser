"""Offline checks for strict downloads across pinned DNS addresses."""

import asyncio
from functools import partial
from unittest.mock import AsyncMock, Mock

import pytest
from python_socks.async_.asyncio import Proxy

from src.parsers.base import Config
from src.validators import singbox_probe, xray_probe
from src.validators.transfer_probe import (
    RECONNECT_PROBE_URL,
    TRANSFER_BYTES,
    TRANSFER_FALLBACK_URL,
    TRANSFER_PROBE_URL,
    TRANSFER_PROBE_URLS,
)

_ADDRESSES = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1"]


def _response(url: str) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    header = b"HTTP/1.1 200 OK\r\n"
    if url == TRANSFER_FALLBACK_URL:
        header = (
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-131071/1048576\r\n"
        )
    reader.feed_data(header + b"Content-Length: 131072\r\n\r\n" + bytes(TRANSFER_BYTES))
    reader.feed_eof()
    return reader


@pytest.fixture
def sockets(monkeypatch: pytest.MonkeyPatch) -> tuple[AsyncMock, AsyncMock]:
    monkeypatch.setattr(xray_probe, "_probe_ssl_context", Mock())
    monkeypatch.setattr(
        xray_probe, "_validated_probe_addresses", AsyncMock(return_value=_ADDRESSES[:2])
    )
    connect = AsyncMock(return_value=Mock())
    monkeypatch.setattr(Proxy, "from_url", Mock(return_value=Mock(connect=connect)))
    open_tls = AsyncMock()
    monkeypatch.setattr(asyncio, "open_connection", open_tls)
    return connect, open_tls


@pytest.mark.parametrize("url", TRANSFER_PROBE_URLS)
async def test_fast_failures_release_unused_time_after_dns(
    monkeypatch: pytest.MonkeyPatch, sockets: tuple[AsyncMock, AsyncMock], url: str
) -> None:
    async def resolve(*_args: object) -> list[str]:
        await asyncio.sleep(0.06)
        return _ADDRESSES

    monkeypatch.setattr(xray_probe, "_validated_probe_addresses", resolve)
    connect, open_tls = sockets
    connect.side_effect = [OSError, OSError, OSError, Mock()]
    open_tls.return_value = (_response(url), Mock(spec=asyncio.StreamWriter))
    result = await xray_probe._https_probe_response(
        probe_url=url, socks_port=10800, timeout=2.0
    )
    assert result == (200, "")
    assert [call.kwargs["dest_host"] for call in connect.await_args_list] == _ADDRESSES
    shares = [call.kwargs["timeout"] for call in connect.await_args_list]
    assert shares[0] < 0.49  # DNS elapsed before the first of four equal shares.
    assert shares[0] < shares[1] < shares[2] < shares[3] < 1.96
    assert shares[3] > 3 * shares[0]


async def test_late_socks_result_never_starts_tls_or_another_dial(
    monkeypatch: pytest.MonkeyPatch, sockets: tuple[AsyncMock, AsyncMock]
) -> None:
    # A driver completing synchronously may not yield to the timeout callback.
    # Advance only the probe's sampled clock, never the test runner's event loop.
    connect, open_tls = sockets
    now = asyncio.get_running_loop().time()
    clock = Mock()
    clock.time.return_value = now
    timer = Mock(wraps=asyncio, get_running_loop=Mock(return_value=clock))
    monkeypatch.setattr(xray_probe, "asyncio", timer)
    sock = Mock()

    async def late_dial(**_kwargs: object) -> Mock:
        clock.time.return_value = now + 10
        return sock

    connect.side_effect = late_dial
    result = await xray_probe._https_probe_response(
        probe_url=TRANSFER_PROBE_URL, socks_port=10800, timeout=2
    )
    assert result == (None, "")
    connect.assert_awaited_once()
    sock.close.assert_called_once()
    open_tls.assert_not_awaited()


@pytest.mark.parametrize("phase", ["socks", "tls", "drain", "body"])
async def test_stalled_phase_cannot_starve_second_address(
    sockets: tuple[AsyncMock, AsyncMock], phase: str
) -> None:
    connect, open_tls = sockets
    stalled, good = Mock(spec=asyncio.StreamWriter), Mock(spec=asyncio.StreamWriter)
    first_sock = Mock()

    async def dial(**_kwargs: object) -> Mock:
        if connect.await_count == 1:
            if phase == "socks":
                await asyncio.Event().wait()
            return first_sock
        return Mock()

    async def handshake(
        *, sock: Mock, **_kwargs: object
    ) -> tuple[asyncio.StreamReader, Mock]:
        if sock is first_sock:
            if phase == "tls":
                await asyncio.Event().wait()
            if phase == "drain":
                stalled.drain.side_effect = asyncio.Event().wait
            return asyncio.StreamReader(), stalled
        return _response(TRANSFER_PROBE_URL), good

    connect.side_effect = dial
    open_tls.side_effect = handshake
    async with asyncio.timeout(2):
        result = await xray_probe._https_probe_response(
            probe_url=TRANSFER_PROBE_URL, socks_port=10800, timeout=0.4
        )
    assert result == (200, "")
    assert connect.await_count == 2
    good.close.assert_called_once()
    if phase == "tls":
        first_sock.close.assert_called_once()
    if phase in {"drain", "body"}:
        stalled.close.assert_called_once()


@pytest.mark.parametrize("url", TRANSFER_PROBE_URLS)
@pytest.mark.parametrize("stage", ["socks", "tls", "body"])
async def test_early_socket_timeouts_have_no_verdict(
    sockets: tuple[AsyncMock, AsyncMock], url: str, stage: str
) -> None:
    connect, open_tls = sockets
    if stage == "socks":
        connect.side_effect = TimeoutError
    elif stage == "tls":
        open_tls.side_effect = TimeoutError
    else:
        reader = asyncio.StreamReader()
        reader.set_exception(TimeoutError())
        open_tls.return_value = (reader, Mock(spec=asyncio.StreamWriter))
    with pytest.raises(xray_probe._ProbeTimeoutError):
        await xray_probe._https_probe_response(
            probe_url=url, socks_port=10800, timeout=5.0
        )
    assert connect.await_count == 2


async def test_early_timeout_followed_by_definitive_failure_is_a_failure(
    sockets: tuple[AsyncMock, AsyncMock],
) -> None:
    connect, _ = sockets
    connect.side_effect = [TimeoutError, ConnectionRefusedError]
    result = await xray_probe._https_probe_response(
        probe_url=TRANSFER_PROBE_URL, socks_port=10800, timeout=5
    )
    assert result == (None, "")
    assert connect.await_count == 2


async def test_stalled_tls_shutdown_preserves_verified_body(
    sockets: tuple[AsyncMock, AsyncMock],
) -> None:
    connect, open_tls = sockets
    writer = Mock(spec=asyncio.StreamWriter)
    writer.wait_closed.side_effect = asyncio.Event().wait
    open_tls.return_value = (_response(TRANSFER_PROBE_URL), writer)
    result = await xray_probe._https_probe_response(
        probe_url=TRANSFER_PROBE_URL, socks_port=10800, timeout=1
    )
    assert result == (200, "")
    connect.assert_awaited_once()
    writer.close.assert_called_once()
    writer.transport.abort.assert_called_once()


@pytest.mark.parametrize("engine", ["xray", "singbox"])
@pytest.mark.parametrize("ceiling", [None, 5.0])
async def test_timeout_switches_server_pin_and_reuses_working_address(
    monkeypatch: pytest.MonkeyPatch, engine: str, ceiling: float | None
) -> None:
    if engine == "xray":
        module = xray_probe
        protocol = "vless"
        validate = partial(module.validate_configs_xray, xray_path="/unused")
    else:
        module = singbox_probe
        protocol = "hysteria2"
        validate = partial(module.validate_configs_singbox, singbox_path="/unused")
    cfg = Config(protocol, "test.example.org", 443, "test")
    monkeypatch.setattr(module, "filter_public_configs", AsyncMock(return_value=[cfg]))
    pins = _ADDRESSES[:2]
    monkeypatch.setattr(
        module, "resolve_pinned_addresses", AsyncMock(return_value=pins)
    )
    probe = AsyncMock(side_effect=[xray_probe._ProbeTimeoutError, 0.1, 0.2])
    monkeypatch.setattr(module, f"_{engine}_probe_pinned", probe)
    result = await validate(
        [cfg],
        probe_urls=[TRANSFER_PROBE_URL, RECONNECT_PROBE_URL],
        min_probe_successes=2,
        attempts_per_config=3,
        min_attempt_successes=2,
        per_config_timeout=ceiling,
        probe_via_proxies=False,
    )
    assert result == [cfg]
    calls = [call.kwargs for call in probe.await_args_list]
    assert [args["pinned_address"] for args in calls] == [pins[0], pins[1], pins[1]]
    assert calls[0]["probe_urls"] == [TRANSFER_PROBE_URL, RECONNECT_PROBE_URL]
    assert calls[1]["probe_urls"] == [TRANSFER_FALLBACK_URL, RECONNECT_PROBE_URL]
    assert pins == _ADDRESSES[:2]  # Never mutate a resolver's cached order.
