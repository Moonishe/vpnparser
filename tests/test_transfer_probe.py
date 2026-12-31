"""In-memory HTTP responses for the tunnel transfer check."""

import asyncio
import ssl
from unittest.mock import ANY, AsyncMock, Mock

import pytest
from python_socks.async_.asyncio import Proxy

from src.validators import xray_probe
from src.validators.transfer_probe import (
    TRANSFER_BYTES,
    TRANSFER_FALLBACK_URL,
    TRANSFER_PROBE_URL,
    read_transfer_response,
)

_BODY = bytes(range(256)) * 512
_OK = b"HTTP/1.1 200 OK\r\n"
_LENGTH = b"Content-Length: 131072\r\n"
_PARTIAL = b"HTTP/1.1 206 Partial Content\r\n"
_RANGE = b"Content-Range: bytes 0-131071/1048576\r\n"
_CHUNKED = b"Transfer-Encoding: chunked\r\n"


def _reader(data: bytes, *, eof: bool = True) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    if eof:
        reader.feed_eof()
    return reader


async def test_complete_binary_payload_does_not_require_socket_close() -> None:
    assert TRANSFER_BYTES == len(_BODY) == 131072
    assert TRANSFER_PROBE_URL == "https://speed.cloudflare.com/__down?bytes=131072"
    response = _OK + _LENGTH + b"Content-Encoding: Identity\r\n\r\n" + _BODY
    async with asyncio.timeout(1):
        assert await read_transfer_response(_reader(response, eof=False))


@pytest.mark.parametrize(
    ("status", "headers", "size", "expected"),
    [
        (_PARTIAL, _RANGE, TRANSFER_BYTES, True),
        (_PARTIAL, _RANGE, TRANSFER_BYTES - 1, False),
        (_PARTIAL, b"", TRANSFER_BYTES, False),
        (_PARTIAL, _RANGE * 2, TRANSFER_BYTES, False),
        (_PARTIAL, b"Content-Range: bytes 1-131072/1048576\r\n", TRANSFER_BYTES, False),
        (_PARTIAL, b"Content-Range: bytes 0-131071/*\r\n", TRANSFER_BYTES, False),
        (_OK, _RANGE, TRANSFER_BYTES, False),
        (_OK, b"", TRANSFER_BYTES, False),
    ],
)
async def test_fallback_requires_exact_range(
    status: bytes, headers: bytes, size: int, expected: bool
) -> None:
    data = status + headers + _LENGTH + b"\r\n" + _BODY[:size]
    assert (
        await read_transfer_response(_reader(data), probe_url=TRANSFER_FALLBACK_URL)
        is expected
    )


async def test_range_is_only_valid_for_the_approved_fallback() -> None:
    data = _OK + _RANGE + _LENGTH + b"\r\n" + _BODY
    assert not await read_transfer_response(_reader(data))
    unknown = "https://example.org/1mb.test"
    assert not await read_transfer_response(_reader(data), probe_url=unknown)


async def test_chunked_body_counts_only_payload() -> None:
    chunk = b"4000;ext=1\r\n" + _BODY[:16384] + b"\r\n"
    prefix = b"HTTP/1.1 103 Early Hints\r\n\r\n" + _OK + _CHUNKED + b"\r\n"
    end = b"0\r\nX-Info: end\r\n\r\n"
    assert await read_transfer_response(_reader(prefix + chunk * 8 + end))
    assert not await read_transfer_response(_reader(prefix + chunk * 8))
    assert not await read_transfer_response(_reader(prefix + chunk * 9 + end))
    short = b"1ffff\r\n" + _BODY[:-1] + b"\r\n"
    assert not await read_transfer_response(_reader(prefix + short + end))


async def test_close_delimited_body_requires_exact_size() -> None:
    assert await read_transfer_response(_reader(_OK + b"\r\n" + _BODY))
    assert not await read_transfer_response(_reader(_OK + b"\r\n" + _BODY[:-1]))
    assert not await read_transfer_response(_reader(_OK + b"\r\n" + _BODY + b"x"))


@pytest.mark.parametrize(
    "headers",
    [
        b"HTTP/1.1 302 Found\r\nLocation: https://example.org/\r\n",
        b"HTTP/1.1 206 Partial Content\r\n",
        b"HTTP/1.0 200 OK\r\n",
        b"HTTP/1.0 103 Early Hints\r\n\r\n" + _OK,
        _OK + b"Content-Encoding: gzip\r\n",
        _OK + b"Content-Encoding: gzip\r\nContent-Encoding: identity\r\n",
        _OK + b"Content-Length: 131071\r\n",
        _OK + b"Content-Length: bad\r\n",
        _OK + b"Transfer-Encoding: compress\r\n",
        _OK + _LENGTH + _CHUNKED,
        _OK + _LENGTH + b"Content-Length: 1\r\n",
    ],
)
async def test_rejects_bad_status_encoding_and_lengths(headers: bytes) -> None:
    assert not await read_transfer_response(_reader(headers + b"\r\n" + _BODY))


async def test_rejects_truncation_and_malformed_framing() -> None:
    for data in (
        b"",
        _OK + _LENGTH + b"\r\n" + _BODY[:16384],
        _OK + _LENGTH + b"\r\n" + _BODY + b"extra",
        _OK + _CHUNKED + b"\r\nzz\r\n",
        _OK + _CHUNKED + b"\r\n20000\r\n" + _BODY + b"\r\n0\r\n",
    ):
        assert not await read_transfer_response(_reader(data))


async def test_bounds_wire_bytes_even_with_valid_chunk_extensions() -> None:
    chunk = b"400;x=" + b"a" * 300 + b"\r\n" + _BODY[:1024] + b"\r\n"
    reader = _reader(_OK + _CHUNKED + b"\r\n" + chunk * 128 + b"0\r\n\r\n")
    assert not await read_transfer_response(reader)
    assert not reader.at_eof()


async def test_rejects_stalled_read_without_swallowing_cancellation() -> None:
    reader = _reader(b"", eof=False)
    reader.set_exception(TimeoutError())
    with pytest.raises(TimeoutError):
        await read_transfer_response(reader)
    reader.set_exception(ConnectionResetError())
    assert not await read_transfer_response(reader)
    task = asyncio.create_task(read_transfer_response(_reader(_OK, eof=False)))
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.parametrize(
    ("url", "host", "target", "prefix"),
    [
        (TRANSFER_PROBE_URL, "speed.cloudflare.com", "/__down?bytes=131072", _OK),
        (
            TRANSFER_FALLBACK_URL,
            "cachefly.cachefly.net",
            "/1mb.test",
            _PARTIAL + _RANGE,
        ),
    ],
)
@pytest.mark.parametrize(("size", "status"), [(TRANSFER_BYTES, 200), (16384, None)])
async def test_transfer_via_local_socks_checks_body_with_verified_tls(
    monkeypatch: pytest.MonkeyPatch,
    size: int,
    status: int | None,
    url: str,
    host: str,
    target: str,
    prefix: bytes,
) -> None:
    resolve = AsyncMock(return_value=["1.1.1.1"])
    monkeypatch.setattr(xray_probe, "_validated_probe_addresses", resolve)
    connect = AsyncMock(return_value=Mock())
    proxy = Mock(return_value=Mock(connect=connect))
    monkeypatch.setattr(Proxy, "from_url", proxy)
    reader = _reader(prefix + _LENGTH + b"\r\n" + _BODY[:size])
    writer = Mock(spec=asyncio.StreamWriter)
    open_tls = AsyncMock(return_value=(reader, writer))
    monkeypatch.setattr(asyncio, "open_connection", open_tls)

    result = await xray_probe._https_probe_response(
        probe_url=url, socks_port=10800, timeout=5, verify_tls=False
    )

    assert result == (status, "")
    resolve.assert_awaited_once_with(host, 5)
    proxy.assert_called_once_with("socks5://127.0.0.1:10800")
    connect.assert_awaited_once_with(dest_host="1.1.1.1", dest_port=443, timeout=ANY)
    open_tls.assert_awaited_once_with(
        sock=connect.return_value, ssl=ANY, server_hostname=host
    )
    context = open_tls.await_args.kwargs["ssl"]
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    request = writer.write.call_args.args[0]
    assert request.startswith(f"GET {target} HTTP/1.1\r\n".encode())
    assert f"\r\nHost: {host}\r\n".encode() in request
    if url == TRANSFER_FALLBACK_URL:
        assert b"\r\nRange: bytes=0-131071\r\n" in request
    else:
        assert b"\r\nRange:" not in request
    assert b"\r\nAccept-Encoding: identity\r\n" in request
    assert b"\r\nConnection: close\r\n" in request
    writer.close.assert_called_once()
    writer.wait_closed.assert_awaited_once()


async def test_transfer_tls_failure_closes_socks_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        xray_probe, "_validated_probe_addresses", AsyncMock(return_value=["1.1.1.1"])
    )
    sock = Mock()
    proxy = Mock(connect=AsyncMock(return_value=sock))
    monkeypatch.setattr(Proxy, "from_url", Mock(return_value=proxy))
    open_tls = AsyncMock(side_effect=ssl.SSLCertVerificationError())
    monkeypatch.setattr(asyncio, "open_connection", open_tls)

    result = await xray_probe._https_probe_response(
        probe_url=TRANSFER_PROBE_URL, socks_port=10800, timeout=5
    )
    assert result == (None, "")
    open_tls.assert_awaited_once()
    sock.close.assert_called_once()


async def test_transfer_deadline_rejects_stalled_body_and_closes_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        xray_probe, "_validated_probe_addresses", AsyncMock(return_value=["1.1.1.1"])
    )
    reader = _reader(_OK + _LENGTH + b"\r\n" + _BODY[:16384], eof=False)
    writer = Mock(spec=asyncio.StreamWriter)
    monkeypatch.setattr(
        asyncio, "open_connection", AsyncMock(return_value=(reader, writer))
    )
    xray_probe._probe_ssl_context(True)
    async with asyncio.timeout(3):
        result = await xray_probe._https_probe_response(
            probe_url=TRANSFER_PROBE_URL, timeout=0.2
        )
    assert result == (None, "")
    writer.write.assert_called_once()
    writer.close.assert_called_once()
    writer.wait_closed.assert_awaited_once()
