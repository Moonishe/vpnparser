"""Bounded HTTP/1.1 body verification for the tunnel download probe."""

import asyncio
from urllib.parse import urlsplit

import h11

TRANSFER_BYTES = 128 * 1024
_HOST = "speed.cloudflare.com"
_TARGET = f"/__down?bytes={TRANSFER_BYTES}"
TRANSFER_PROBE_URL = f"https://{_HOST}{_TARGET}"
TRANSFER_FALLBACK_URL = "https://cachefly.cachefly.net/1mb.test"
TRANSFER_PROBE_URLS = (TRANSFER_PROBE_URL, TRANSFER_FALLBACK_URL)
RECONNECT_PROBE_URL = "https://www.gstatic.com/generate_204"
RECONNECT_FALLBACK_URL = "https://connectivity-check.ubuntu.com/"
TRANSFER_RANGE = f"bytes=0-{TRANSFER_BYTES - 1}"
_CACHEFLY_CONTENT_RANGE = f"bytes 0-{TRANSFER_BYTES - 1}/1048576".encode("ascii")

# Include headers, chunk framing and trailers so a stream of tiny chunks
# cannot turn a fixed-size download into unbounded work.
_MAX_WIRE_BYTES = TRANSFER_BYTES + 32 * 1024
_MAX_RECONNECT_HEADERS = 16 * 1024


def transfer_attempt_urls(targets: list[str], download_failures: int) -> list[str]:
    """Switch the download server after a failed transfer."""
    if download_failures % 2 and targets == [TRANSFER_PROBE_URL, RECONNECT_PROBE_URL]:
        return [TRANSFER_FALLBACK_URL, RECONNECT_PROBE_URL]
    return targets


def is_transfer_reconnect(url: str, targets: list[str]) -> bool:
    """The ordinary status probe also uses gstatic, without a transfer."""
    return url == RECONNECT_PROBE_URL and any(t in TRANSFER_PROBE_URLS for t in targets)


async def read_reconnect_response(
    reader: asyncio.StreamReader, *, probe_url: str = RECONNECT_PROBE_URL
) -> bool:
    """Require a complete HTTP/1.1 204. The caller owns the read deadline."""
    endpoint = urlsplit(probe_url)
    parser = h11.Connection(h11.CLIENT)
    parser.send(
        h11.Request(
            method="GET", target=endpoint.path, headers=[("Host", endpoint.netloc)]
        )
    )
    parser.send(h11.EndOfMessage())
    remaining = _MAX_RECONNECT_HEADERS
    tail = b""
    try:
        while remaining:
            block = await reader.read(min(4096, remaining))
            if not block:
                return False
            remaining -= len(block)
            tail = (tail + block)[-4:]
            parser.receive_data(block)
            event = parser.next_event()
            if event is h11.NEED_DATA:
                continue
            if (
                not isinstance(event, h11.Response)
                or event.http_version != b"1.1"
                or event.status_code != 204
                or tail != b"\r\n\r\n"
                # gstatic can send a zero length even on 204 responses.
                or any(
                    name == b"transfer-encoding"
                    or (name == b"content-length" and int(value) != 0)
                    for name, value in event.headers
                )
            ):
                return False
            # A 204 ends at the empty line. Don't wait for TLS shutdown.
            return (
                isinstance(parser.next_event(), h11.EndOfMessage)
                and not (parser.trailing_data[0])
            )
    except h11.RemoteProtocolError:
        return False
    return False


def _valid_response(response: h11.Response, *, ranged: bool) -> bool:
    expected = 206 if ranged else 200
    if response.http_version != b"1.1" or response.status_code != expected:
        return False
    ranges = [v for k, v in response.headers if k == b"content-range"]
    if ranges != ([_CACHEFLY_CONTENT_RANGE] if ranged else []):
        return False
    has_length = False
    has_transfer_encoding = False
    for name, value in response.headers:
        if name == b"content-encoding" and value.lower() != b"identity":
            return False
        if name == b"content-length":
            if int(value) != TRANSFER_BYTES:
                return False
            has_length = True
        if name == b"transfer-encoding":
            has_transfer_encoding = True
    return not (has_length and has_transfer_encoding)


async def read_transfer_response(
    reader: asyncio.StreamReader, *, probe_url: str = TRANSFER_PROBE_URL
) -> bool:
    """Require a complete, uncompressed payload. The caller owns the deadline."""
    if probe_url not in TRANSFER_PROBE_URLS:
        return False
    ranged = probe_url == TRANSFER_FALLBACK_URL
    parts = urlsplit(probe_url)
    target = parts.path + ("?" + parts.query if parts.query else "")
    headers = [("Host", parts.netloc)]
    if ranged:
        headers.append(("Range", TRANSFER_RANGE))
    parser = h11.Connection(h11.CLIENT)
    # Mirror the caller's GET in h11's state machine so interim responses
    # (e.g. 103 Early Hints) are legal before the final response.
    parser.send(h11.Request(method="GET", target=target, headers=headers))
    parser.send(h11.EndOfMessage())
    remaining = _MAX_WIRE_BYTES
    received = 0
    try:
        while True:
            event = parser.next_event()
            if event is h11.NEED_DATA:
                if not remaining:
                    return False
                block = await reader.read(min(16 * 1024, remaining))
                remaining -= len(block)
                parser.receive_data(block)
            elif isinstance(event, h11.Response):
                if not _valid_response(event, ranged=ranged):
                    return False
            elif isinstance(event, h11.Data):
                received += len(event.data)
                if received > TRANSFER_BYTES:
                    return False
            elif isinstance(event, h11.EndOfMessage):
                return received == TRANSFER_BYTES and not parser.trailing_data[0]
            elif (
                not isinstance(event, h11.InformationalResponse)
                or event.http_version != b"1.1"
            ):
                return False
    except TimeoutError:
        # A socket can time out before the outer asyncio deadline. The caller
        # needs that distinction to avoid recording a dead node.
        raise
    except (h11.RemoteProtocolError, OSError, EOFError):
        return False
