"""Offline checks for the second HTTPS request in the RU transfer profile."""

import asyncio
from unittest.mock import AsyncMock, Mock

import pytest

from src.validators import xray_probe
from src.validators.transfer_probe import (
    RECONNECT_FALLBACK_URL,
    RECONNECT_PROBE_URL,
    TRANSFER_PROBE_URLS,
    is_transfer_reconnect,
    read_reconnect_response,
)

_STATUS = b"HTTP/1.1 204 No Content\r\n"
_GSTATIC = _STATUS + b"Content-Length: 0\r\nConnection: close\r\n\r\n"


def _response(data: bytes) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return reader


@pytest.mark.parametrize("response", [_STATUS + b"\r\n", _GSTATIC])
async def test_accepts_complete_split_204_without_waiting_for_eof(
    response: bytes,
) -> None:
    reader = Mock(spec=asyncio.StreamReader)
    reader.read.side_effect = [response[:9], response[9:-3], response[-3:]]
    assert await read_reconnect_response(reader)
    assert reader.read.await_count == 3


@pytest.mark.parametrize(
    "response",
    [
        b"",
        b"HTTP/1.1 204",
        _STATUS,
        _GSTATIC[:-1],
        b"HTTP/1.0 204 No Content\r\n\r\n",
        b"HTTP/1.1 204 No Content\n\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 302 Found\r\n\r\n",
        _STATUS + b"bad header\r\n\r\n",
        _STATUS + b"Content-Length: 1\r\n\r\n",
        _STATUS + b"Transfer-Encoding: chunked\r\n\r\n",
        _GSTATIC + b"body\r\n\r\n",
        _STATUS + b"X-Padding: " + b"a" * 16384 + b"\r\n\r\n",
    ],
    ids=[
        "eof",
        "truncated-status",
        "no-headers",
        "truncated-headers",
        "http-1.0",
        "lf-only",
        "200",
        "redirect",
        "bad-header",
        "nonzero-length",
        "chunked",
        "unexpected-body",
        "oversized",
    ],
)
async def test_rejects_incomplete_or_wrong_response(response: bytes) -> None:
    assert not await read_reconnect_response(_response(response))


async def test_reconnect_read_timeout_reaches_the_address_budget() -> None:
    reader = Mock(spec=asyncio.StreamReader)
    reader.read.side_effect = [_STATUS, TimeoutError]
    with pytest.raises(TimeoutError):
        await read_reconnect_response(reader)


@pytest.mark.parametrize("download", TRANSFER_PROBE_URLS)
def test_reconnect_requires_a_transfer_target(download: str) -> None:
    reconnect = RECONNECT_PROBE_URL
    assert is_transfer_reconnect(reconnect, [download, reconnect])
    assert not is_transfer_reconnect(download, [download, reconnect])
    assert not is_transfer_reconnect(reconnect, [reconnect])
    assert not is_transfer_reconnect(
        reconnect, ["https://cp.cloudflare.com/generate_204", reconnect]
    )


@pytest.mark.parametrize("url", [RECONNECT_PROBE_URL, RECONNECT_FALLBACK_URL])
@pytest.mark.parametrize(
    ("strict", "response", "status"),
    [(True, _GSTATIC, 204), (True, _STATUS, None), (False, _STATUS, 204)],
)
async def test_only_transfer_reconnect_requires_complete_204_and_tls(
    monkeypatch: pytest.MonkeyPatch,
    strict: bool,
    response: bytes,
    status: int | None,
    url: str,
) -> None:
    tls = Mock()
    monkeypatch.setattr(xray_probe, "_probe_ssl_context", tls)
    monkeypatch.setattr(
        xray_probe, "_validated_probe_addresses", AsyncMock(return_value=["1.1.1.1"])
    )
    writer = Mock(spec=asyncio.StreamWriter)
    monkeypatch.setattr(
        asyncio,
        "open_connection",
        AsyncMock(return_value=(_response(response), writer)),
    )
    assert await xray_probe._https_probe_response(
        probe_url=url,
        timeout=1,
        strict_reconnect=strict,
        verify_tls=False,
    ) == (status, "")
    tls.assert_called_once_with(strict)
    writer.close.assert_called_once()


@pytest.mark.parametrize(
    ("outcomes", "expected"),
    [
        ([(204, "")], True),
        ([(None, ""), (204, "")], True),
        ([xray_probe._ProbeTimeoutError, (204, "")], True),
        ([(None, ""), (None, "")], False),
        ([xray_probe._ProbeTimeoutError, xray_probe._ProbeTimeoutError], False),
    ],
)
async def test_reconnect_endpoints_share_one_budget(
    monkeypatch: pytest.MonkeyPatch, outcomes: list[object], expected: bool
) -> None:
    loop = asyncio.get_running_loop()
    calls: list[dict[str, object]] = []

    async def probe(**kwargs: object) -> object:
        calls.append(kwargs)
        # The first request used four seconds of its five-second allowance.
        if len(calls) == 1:
            clock[0] += 4
        else:
            clock[0] += 1
        outcome = outcomes[len(calls) - 1]
        if outcome is xray_probe._ProbeTimeoutError:
            raise xray_probe._ProbeTimeoutError
        return outcome

    clock = [100.0]
    with monkeypatch.context() as patch:
        patch.setattr(loop, "time", lambda: clock[0])
        patch.setattr(xray_probe, "_https_probe_response", probe)
        latency = await xray_probe._https_transfer_reconnect(
            socks_port=18080, probe_url=RECONNECT_PROBE_URL, timeout=10, verify_tls=True
        )
    assert latency == ((4.0 if len(outcomes) == 1 else 1.0) if expected else None)
    assert len(calls) == len(outcomes)
    assert [call["probe_url"] for call in calls] == [
        RECONNECT_PROBE_URL,
        RECONNECT_FALLBACK_URL,
    ][: len(outcomes)]
    assert [call["timeout"] for call in calls] == [5.0, 6.0][: len(outcomes)]
    assert all(
        call["strict_reconnect"] and call["verify_tls"] and call["socks_port"] == 18080
        for call in calls
    )


async def test_reconnect_skips_fallback_when_shared_deadline_has_expired(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loop = asyncio.get_running_loop()
    clock = [100.0]

    async def primary_expires(**_kwargs: object) -> tuple[None, str]:
        # The event loop can resume after the deadline under load.
        clock[0] = 110.0
        return (None, "")

    probe = AsyncMock(side_effect=primary_expires)
    with monkeypatch.context() as patch:
        patch.setattr(loop, "time", lambda: clock[0])
        patch.setattr(xray_probe, "_https_probe_response", probe)
        assert (
            await xray_probe._https_transfer_reconnect(
                socks_port=18080,
                probe_url=RECONNECT_PROBE_URL,
                timeout=10,
                verify_tls=True,
            )
            is None
        )
    probe.assert_awaited_once_with(
        socks_port=18080,
        probe_url=RECONNECT_PROBE_URL,
        timeout=5,
        verify_tls=True,
        strict_reconnect=True,
    )
