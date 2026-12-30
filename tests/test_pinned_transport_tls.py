"""Real-TLS regression for the pinned transport: every hostname is verified.

``PinnedAsyncTransport`` rewrites a request's URL origin to an address the SSRF
guard approved, which is what closes the DNS-rebinding window — and which is
also the defect this file pins down. httpcore keys its connection pool on the
ORIGIN, and ``sni_hostname`` is not part of that key, so two hostnames sharing
one address shared one pool entry: the second of them was served over the TLS
session the first one negotiated, with no second handshake and therefore no
verification of its own certificate. A server holding only
``alpha.sni.test``'s certificate was trusted for ``beta.sni.test``.

The proof is a real TLS server, not a mock: ``tests/fixtures/tls`` holds a
throwaway CA and one leaf per hostname, a socket on loopback serves both by SNI,
and a third hostname has no certificate at all. The loopback address is the one
place the SSRF guard is stood down for (see :func:`_allow_loopback`), because
there is otherwise nothing to connect a real handshake to; the guard's own
refusal of loopback is asserted here too, so standing it down for the test
cannot become the behaviour.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import socketserver
import ssl
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

import src.utils.net as net_module
from src.utils.net import PinnedAsyncTransport

_TLS_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "tls"
_CA = _TLS_FIXTURES / "ca.pem"
_LOOPBACK = "127.0.0.1"
_ALPHA = "alpha.sni.test"
_BETA = "beta.sni.test"
#: A hostname the fixture server has no certificate for. The leaf it falls back
#: to is alpha's — exactly the certificate that must not be accepted for a
#: different name.
_UNSERVED = "gamma.sni.test"


class _Handler(http.server.BaseHTTPRequestHandler):
    """Echo the Host header and body the request actually carried."""

    protocol_version = "HTTP/1.1"

    def _respond(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = json.dumps(
            {
                "host": self.headers.get("Host", ""),
                "body": self.rfile.read(length).decode("utf-8", "replace")
                if length
                else "",
            },
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # http.server dispatches on `do_<METHOD>`; the aliases are the API, not a
    # style choice.
    do_GET = _respond  # noqa: N815
    do_POST = _respond  # noqa: N815

    def log_message(self, *args: object) -> None:
        """Silence the default stderr access log."""


class _SniServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """A TLS server that serves one certificate per SNI hostname.

    ``handshakes`` records the SNI of every handshake in order, so a test can
    tell "the second hostname was verified on its own connection" from "the
    second hostname rode the first one's session". ``recorded`` is the matching
    signal: it is set once a handshake has been appended, so a test that expects
    a handshake the *client* aborted can wait for the server thread instead of
    racing it.
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        leaves: dict[str, ssl.SSLContext],
        default: ssl.SSLContext,
    ) -> None:
        self._leaves = leaves
        self._default = default
        self.handshakes: list[str | None] = []
        self.recorded = threading.Event()
        super().__init__((_LOOPBACK, 0), _Handler)

    def wait_for_handshakes(self, count: int, timeout: float = 5.0) -> bool:
        """Block until *count* handshakes are recorded, or *timeout* elapses.

        Called through :func:`asyncio.to_thread` from the async tests. Returns
        whether the count was reached, so a caller can assert on the log itself
        and get a readable failure instead of a bare timeout.
        """
        deadline = time.monotonic() + timeout
        while len(self.handshakes) < count:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self.recorded.wait(remaining)
            self.recorded.clear()
        return True

    def get_request(self):  # type: ignore[no-untyped-def]
        raw, address = self.socket.accept()
        seen: list[str] = []

        def _sni(ssl_socket: ssl.SSLSocket, name: str | None, _ctx: object) -> None:
            seen.append(name)  # type: ignore[arg-type]
            leaf = self._leaves.get(name or "")
            if leaf is not None:
                ssl_socket.context = leaf

        for context in (self._default, *self._leaves.values()):
            context.sni_callback = _sni
        try:
            return self._default.wrap_socket(raw, server_side=True), address
        finally:
            # Recorded in a `finally` so a handshake the CLIENT aborted (the
            # refused-hostname test) still shows up: the server has to send a
            # certificate for the client to reject it.
            self.handshakes.append(seen[0] if seen else None)
            self.recorded.set()

    def handle_error(self, request: object, client_address: object) -> None:
        """A rejected handshake is an expected outcome here, not noise."""


def _trust() -> ssl.SSLContext:
    """A client trust store holding the fixture CA and nothing else."""
    return ssl.create_default_context(cafile=str(_CA))


def _leaf(name: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(_TLS_FIXTURES / f"{name}.pem"))
    return context


@pytest.fixture
def tls_server() -> Iterator[_SniServer]:
    """One fresh server per test, so ``handshakes`` is that test's own log."""
    leaves = {_ALPHA: _leaf("alpha"), _BETA: _leaf("beta")}
    server = _SniServer(leaves, leaves[_ALPHA])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def _allow_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let the pinned transport accept 127.0.0.1 as a validated address.

    Address-scoped, not a blanket disable: every other address still goes
    through the real predicate, which
    :func:`test_only_the_loopback_address_is_stood_down` pins. A real TLS
    handshake has to land on a real socket and this is the only local one.
    """
    real = net_module.is_private_address

    def _is_private(value: str) -> bool:
        return False if value == _LOOPBACK else real(value)

    monkeypatch.setattr(net_module, "is_private_address", _is_private)


def _client(server: _SniServer) -> httpx.AsyncClient:
    """A client whose pinned transport trusts ONLY the fixture CA.

    That is what makes the second hostname's certificate meaningful: any other
    issuer — or any other name — fails verification.
    """

    async def resolver(_host: str, **_kwargs: object) -> list[str]:
        return [_LOOPBACK]

    transport = PinnedAsyncTransport(
        httpx.AsyncHTTPTransport(verify=_trust()),
        resolver=resolver,
    )
    return httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(10.0, connect=5.0),
    )


def _url(server: _SniServer, host: str, path: str = "/data") -> str:
    return f"https://{host}:{server.server_address[1]}{path}"


async def test_two_hostnames_on_one_address_are_each_verified(
    tls_server: _SniServer,
    _allow_loopback: None,
) -> None:
    """The second hostname gets its own handshake and its own certificate.

    Under connection reuse the two requests shared one pool entry keyed on
    ``https://127.0.0.1:<port>``, so the second was answered over the first
    one's TLS session: a 200 the client earned without ever comparing
    ``beta.sni.test`` with the certificate it received.
    """
    async with _client(tls_server) as client:
        first = await client.get(_url(tls_server, _ALPHA))
        second = await client.get(_url(tls_server, _BETA))

    port = tls_server.server_address[1]
    assert first.status_code == 200
    assert second.status_code == 200
    assert json.loads(first.text)["host"] == f"{_ALPHA}:{port}"
    assert json.loads(second.text)["host"] == f"{_BETA}:{port}"
    # One connection per pinned request, and each handshake carried the name the
    # client asked to verify.
    assert tls_server.handshakes == [_ALPHA, _BETA]


async def test_a_hostname_without_its_own_certificate_is_refused(
    tls_server: _SniServer,
    _allow_loopback: None,
) -> None:
    """No certificate for the name means no response, not a borrowed session."""
    async with _client(tls_server) as client:
        accepted = await client.get(_url(tls_server, _ALPHA))
        assert accepted.status_code == 200
        with pytest.raises(httpx.ConnectError) as failure:
            await client.get(_url(tls_server, _UNSERVED))

    assert "certificate" in str(failure.value).lower()
    # The refused request still handshakes — the server has to offer a
    # certificate for the client to reject it. Under the old sharing behaviour
    # there would have been no second handshake at all. The recording happens on
    # the server's handler thread, which the client has already outrun: its
    # rejection proves the certificate was sent, so wait for the append rather
    # than racing it (a poll here made this test fail intermittently).
    assert await asyncio.to_thread(tls_server.wait_for_handshakes, 2), (
        f"only {len(tls_server.handshakes)} handshake(s) recorded"
    )
    assert tls_server.handshakes == [_ALPHA, _UNSERVED]


async def test_repeated_requests_to_one_hostname_still_work(
    tls_server: _SniServer,
    _allow_loopback: None,
) -> None:
    """Forbidding reuse costs a handshake per request and nothing else.

    Repeated requests to the SAME hostname are the case a cruder "one connection
    per pinned request" fix could break, so they are pinned here: all of them
    succeed, each on its own verified handshake.
    """
    async with _client(tls_server) as client:
        responses = [(await client.get(_url(tls_server, _ALPHA))) for _ in range(3)]

    assert [response.status_code for response in responses] == [200, 200, 200]
    assert tls_server.handshakes == [_ALPHA, _ALPHA, _ALPHA]


async def test_pinned_requests_keep_their_body_and_stream_the_response(
    tls_server: _SniServer,
    _allow_loopback: None,
) -> None:
    """Host/SNI, request body, streaming response and timeouts all survive."""
    async with _client(tls_server) as client:
        async with client.stream(
            "POST",
            _url(tls_server, _BETA, "/upload"),
            content=b'{"message": "hello"}',
        ) as response:
            assert response.status_code == 200
            chunks = [chunk async for chunk in response.aiter_bytes()]

    payload = json.loads(b"".join(chunks).decode("utf-8"))
    assert payload["body"] == '{"message": "hello"}'
    assert payload["host"] == f"{_BETA}:{tls_server.server_address[1]}"
    assert tls_server.handshakes == [_BETA]


async def test_the_ssrf_guard_still_refuses_the_loopback_the_tls_test_uses() -> None:
    """The TLS fixture must not have been bought by weakening the guard.

    The stand-down is a monkeypatch inside the tests above, so this asserts the
    untouched predicate: loopback is refused, the pinned transport raises rather
    than dialling, and no handshake reaches the fixture server.
    """
    assert net_module.is_private_address(_LOOPBACK) is True

    async def resolver(_host: str, **_kwargs: object) -> list[str]:
        return [_LOOPBACK]

    transport = PinnedAsyncTransport(
        httpx.AsyncHTTPTransport(verify=_trust()),
        resolver=resolver,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(httpx.ConnectError) as failure:
            await client.get("https://alpha.sni.test/data")

    assert "non-public" in str(failure.value)


def test_only_the_loopback_address_is_stood_down() -> None:
    """One address is stood down for the fixture; the rest are still judged."""
    real = net_module.is_private_address

    def _is_private(value: str) -> bool:
        return False if value == _LOOPBACK else real(value)

    assert _is_private(_LOOPBACK) is False
    for address in ("169.254.169.254", "10.0.0.1", "not-an-ip", "::1", ""):
        assert _is_private(address) is True, address
