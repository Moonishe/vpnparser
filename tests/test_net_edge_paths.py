"""Edge paths of :class:`~src.utils.net.PinnedAsyncTransport`.

The pinned transport is the SSRF boundary: it resolves a hostname itself, checks
every answer against the private-address guard, and rewrites the request origin
to the validated address. Every branch on that path is a *refusal* branch, so
they are easy to leave untested and expensive to get wrong — a branch that
silently stops refusing turns a rebinding window back into a hole.

The gaps closed here are the ones a normal "happy path with a fake resolver"
test never reaches: the constructor's own validation, the resolver answering
with the wrong *type* or an unparseable address, the ``Host`` header for a
non-default port, a non-HTTP(S) URL, and the ``pool``-only timeout fallback.
"""

from __future__ import annotations

import asyncio
import math
from collections.abc import Awaitable, Callable

import httpx
import pytest

import src.utils.net as net_module
from src.utils.net import PinnedAsyncTransport, is_loopback_hostname

_PUBLIC_IP = "93.184.216.34"

#: Sentinel for "no explicit answers", so a test can pass a literal ``None``
#: (which is what a timed-out resolver returns) and have it reach the guard.
_DEFAULT = object()


class _RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(
        self,
        handler: Callable[[httpx.Request], Awaitable[httpx.Response]],
    ) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return await self.handler(request)

    async def aclose(self) -> None:
        return None


def _ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, content=b"ok")


def _client(
    answers: object = _DEFAULT,
    handler: Callable[[httpx.Request], httpx.Response] = _ok,
    **constructor: object,
) -> tuple[PinnedAsyncTransport, _RecordingTransport]:
    """A pinned transport whose resolver returns *answers* verbatim.

    The raw value is passed through so a test can hand the resolver something
    that is not a list of strings at all — the type confusion the guard has to
    survive. Extra keyword arguments go to the constructor, so a test pins the
    real wiring (``max_addresses``) instead of assigning a private attribute.
    """
    seen: list[str] = []

    async def resolver(host: str, **_kwargs: object) -> object:
        seen.append(host)
        return [_PUBLIC_IP] if answers is _DEFAULT else answers

    async def handle(request: httpx.Request) -> httpx.Response:
        return handler(request)

    inner = _RecordingTransport(handle)
    return PinnedAsyncTransport(inner, resolver=resolver, **constructor), inner


async def _get(
    transport: PinnedAsyncTransport,
    url: str,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    async with httpx.AsyncClient(transport=transport) as client:
        return await client.get(url, headers=headers)


# --------------------------------------------------------------------------
# Constructor validation — a bad limit must fail at construction, not at dial.
# --------------------------------------------------------------------------


@pytest.mark.parametrize("max_addresses", [0, -1, -100])
def test_transport_rejects_a_non_positive_address_cap(max_addresses: int) -> None:
    """A cap of zero would silently refuse every host, and a negative one is a bug."""
    with pytest.raises(ValueError, match="max_addresses"):
        PinnedAsyncTransport(max_addresses=max_addresses)


@pytest.mark.parametrize(
    "resolve_timeout",
    [0.0, -1.0, math.inf, math.nan, -math.inf],
)
def test_transport_rejects_a_non_positive_or_infinite_timeout(
    resolve_timeout: float,
) -> None:
    """``inf`` would turn the DNS preflight into a hang instead of a bound.

    ``nan`` is refused for the same reason: every comparison against it is
    False, so it would slip past a naive ``<= 0`` check.
    """
    with pytest.raises(ValueError, match="resolve_timeout"):
        PinnedAsyncTransport(resolve_timeout=resolve_timeout)


async def test_transport_defaults_to_a_real_inner_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With no inner transport the guard still gets a working httpx transport.

    Asserted through the public behaviour (a request round-trips) rather than
    the attribute, so the default is not pinned to a private name.
    """
    created: list[object] = []

    class _Default(httpx.AsyncBaseTransport):
        def __init__(self) -> None:
            created.append(self)

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(204)

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr(net_module.httpx, "AsyncHTTPTransport", _Default)

    async def resolver(_host: str, **_kwargs: object) -> list[str]:
        return [_PUBLIC_IP]

    transport = PinnedAsyncTransport(resolver=resolver)
    response = await _get(transport, "https://example.test/data")
    assert response.status_code == 204
    assert len(created) == 1


# --------------------------------------------------------------------------
# Resolver answers: every wrong shape is a refusal, never a connection.
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "answers",
    [
        None,
        [],
        [""],
        ["not-an-ip"],
        ["  "],
        [None],
        [123],
        [b"93.184.216.34"],
        [["93.184.216.34"]],
    ],
    ids=repr,
)
async def test_a_malformed_resolver_answer_is_refused(answers: object) -> None:
    """Empty, non-string and unparseable answers all fail closed.

    ``None`` and ``[]`` are what a timed-out resolver returns; the rest are
    answers no resolver should give, and a transport that trusted one would
    either crash mid-dial or hand a garbage host to the socket layer.
    """
    transport, inner = _client(answers)
    with pytest.raises(httpx.ConnectError):
        await _get(transport, "https://example.test/data")
    assert inner.requests == []


async def test_a_private_answer_is_refused_even_among_public_ones(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One private address in the list poisons the whole request.

    Falling back to the public answers would be a downgrade: the guard is
    asked "may I connect to this host", and a rebinding answer is exactly the
    case it exists to refuse.
    """
    real = net_module.is_private_address
    monkeypatch.setattr(
        net_module,
        "is_private_address",
        lambda value: True if value == "10.0.0.1" else real(value),
    )
    transport, inner = _client([_PUBLIC_IP, "10.0.0.1"])
    with pytest.raises(httpx.ConnectError):
        await _get(transport, "https://example.test/data")
    assert inner.requests == []


async def test_duplicate_answers_are_collapsed_before_dialling() -> None:
    """A resolver answering the same address three times yields ONE dial attempt.

    Asserted with every dial FAILING, which is the only shape that can tell
    "collapsed" from "returned on the first success": a successful request stops
    at address 1 whether the list held one entry or three, so the earlier
    version of this test passed with the de-duplication guard deleted. Failing
    dials walk the whole list, and three copies of one address would produce
    three attempts at the same socket.
    """
    attempts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(str(request.url.host))
        raise httpx.ConnectError("refused")

    transport, inner = _client([_PUBLIC_IP] * 3, handler)
    with pytest.raises(httpx.ConnectError):
        await _get(transport, "https://example.test/data")
    assert attempts == [_PUBLIC_IP]
    assert len(inner.requests) == 1


async def test_distinct_answers_are_all_tried_in_order() -> None:
    """Distinct addresses ARE dialled in order — the counterweight to the above.

    A cap that also collapsed distinct addresses would satisfy the previous
    test, so the two together pin the difference: duplicates go, distinct
    addresses stay, and the order is the resolver's.
    """
    answers = ["93.184.216.34", "93.184.216.35", "93.184.216.36"]
    attempts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(str(request.url.host))
        raise httpx.ConnectError("refused")

    transport, _inner = _client(answers, handler)
    with pytest.raises(httpx.ConnectError):
        await _get(transport, "https://example.test/data")
    assert attempts == answers


async def test_the_address_cap_bounds_the_dial_list() -> None:
    """``max_addresses`` caps the dial list, through the real constructor.

    Both ends: the cap holds, and one more than the cap is refused (so a client
    cannot make the transport dial an unbounded list). The cap is passed to
    ``__init__`` rather than assigned, so the constructor wiring is under test
    too — an ``__init__`` that ignored the argument would pass a test that
    patched the attribute.
    """
    answers = [f"93.184.216.{index}" for index in range(1, 8)]
    attempts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(str(request.url.host))
        raise httpx.ConnectError("refused")

    transport, _inner = _client(answers, handler, max_addresses=3)
    with pytest.raises(httpx.ConnectError):
        await _get(transport, "https://example.test/data")
    assert attempts == answers[:3]

    attempts.clear()
    over_cap, _ = _client(answers, handler, max_addresses=7)
    with pytest.raises(httpx.ConnectError):
        await _get(over_cap, "https://example.test/data")
    assert attempts == answers


# --------------------------------------------------------------------------
# URL validation and the Host header.
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://example.test/data",
        "gopher://example.test/data",
    ],
)
async def test_a_non_http_scheme_is_refused(url: str) -> None:
    """The transport speaks HTTP(S) only — it is not a general fetcher."""
    transport, inner = _client()
    with pytest.raises(httpx.InvalidURL):
        await _get(transport, url)
    assert inner.requests == []


async def test_a_url_without_a_host_is_refused() -> None:
    """A hostless URL has nothing to validate, so nothing may be dialled."""
    transport, inner = _client()
    with pytest.raises(httpx.InvalidURL):
        await _get(transport, "https:///data")
    assert inner.requests == []


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.test/data", "example.test"),
        ("https://example.test:443/data", "example.test"),
        ("https://example.test:8443/data", "example.test:8443"),
        ("http://example.test:80/data", "example.test"),
        ("http://example.test:8080/data", "example.test:8080"),
    ],
)
async def test_the_host_header_carries_a_non_default_port(
    url: str,
    expected: str,
) -> None:
    """The rewritten origin must not lose the port the caller asked for.

    The URL the socket sees is rewritten to the *address*, so without this the
    ``Host`` header would name the default port and a vhost on 8443 would be
    reached over the wrong virtual host — a silent 404 or a wrong certificate.
    """
    transport, inner = _client()
    await _get(transport, url)
    assert inner.requests[0].headers["Host"] == expected


async def test_an_explicit_host_header_is_preserved() -> None:
    """A caller-supplied ``Host`` wins: it is what a vhost client needs."""
    transport, inner = _client()
    await _get(
        transport,
        "https://example.test:8443/data",
        headers={"Host": "panel.example.test"},
    )
    assert inner.requests[0].headers["Host"] == "panel.example.test"


async def test_a_bracketed_ipv6_host_header_stays_bracketed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An IPv6 literal needs its brackets back in the header.

    ``https://[2001:db8::1]:8443`` parses to a bare address, and
    ``2001:db8::1:8443`` in a ``Host`` header is ambiguous per RFC 2732.
    """
    real = net_module.is_private_address
    monkeypatch.setattr(
        net_module,
        "is_private_address",
        lambda value: False if value == "2001:db8::1" else real(value),
    )
    transport, inner = _client(["2001:db8::1"])
    await _get(transport, "https://[2001:db8::1]:8443/data")
    assert inner.requests[0].headers["Host"] == "[2001:db8::1]:8443"


# --------------------------------------------------------------------------
# Timeout plumbing: the resolve timeout follows the request's own budget.
# --------------------------------------------------------------------------


async def test_the_resolver_gets_the_requests_connect_timeout() -> None:
    """A caller that asked for a 2 s connect does not wait 5 s for DNS.

    The extension is set by hand because httpx only writes it at send time,
    inside the client; the transport reads it off the request it is handed.
    """
    seen: list[float] = []

    async def resolver(
        _host: str, *, timeout: float = 0.0, **_kwargs: object
    ) -> list[str]:
        seen.append(timeout)
        return [_PUBLIC_IP]

    transport = PinnedAsyncTransport(httpx.AsyncHTTPTransport(), resolver=resolver)
    request = httpx.Request("GET", "https://example.test/")
    request.extensions = {"timeout": {"connect": 2.0, "pool": 9.0}}
    await transport._addresses_for(request, "example.test")
    assert seen == [2.0]


async def test_a_pool_only_timeout_is_used_when_connect_is_absent() -> None:
    """``Timeout(5.0, connect=None)`` still bounds the resolve.

    httpx writes an explicit ``None`` into the extensions when only some
    timeouts are set, so reading ``connect`` alone would fall back to the
    transport default and silently exceed the caller's budget.
    """
    seen: list[float] = []

    async def resolver(
        _host: str, *, timeout: float = 0.0, **_kwargs: object
    ) -> list[str]:
        seen.append(timeout)
        return [_PUBLIC_IP]

    transport = PinnedAsyncTransport(httpx.AsyncHTTPTransport(), resolver=resolver)
    request = httpx.Request("GET", "https://example.test/")
    request.extensions = {"timeout": {"pool": 3.5, "connect": None}}
    await transport._addresses_for(request, "example.test")
    assert seen == [3.5]


@pytest.mark.parametrize(
    "extension",
    [
        {},
        {"timeout": "not-a-dict"},
        {"timeout": {"connect": None, "pool": None}},
        {"timeout": {"connect": 0}},
        {"timeout": {"connect": -1}},
        {"timeout": {"connect": math.inf}},
        {"timeout": {"connect": math.nan}},
        {"timeout": {"connect": True}},
        {"timeout": {"connect": "2"}},
    ],
    ids=repr,
)
async def test_an_unusable_request_timeout_falls_back_to_the_default(
    extension: dict[str, object],
) -> None:
    """Anything that is not a positive finite number uses the transport default.

    A bool reaching the comparison as ``1`` would look like a valid 1-second
    budget, and ``inf``/``nan`` would remove the bound entirely.
    """
    seen: list[float] = []

    async def resolver(
        _host: str, *, timeout: float = 0.0, **_kwargs: object
    ) -> list[str]:
        seen.append(timeout)
        return [_PUBLIC_IP]

    transport = PinnedAsyncTransport(
        httpx.AsyncHTTPTransport(),
        resolver=resolver,
        resolve_timeout=4.25,
    )
    request = httpx.Request("GET", "https://example.test/")
    request.extensions = extension  # type: ignore[assignment]
    await transport._addresses_for(request, "example.test")
    assert seen == [4.25]


# --------------------------------------------------------------------------
# Retry loop: a stream body may not be replayed across attempts.
# --------------------------------------------------------------------------


async def test_a_failing_dial_does_not_replay_a_request_body() -> None:
    """An unread request body fails the request instead of being retried.

    ``request.content`` raises :class:`httpx.RequestNotRead` for a streaming
    body, and re-sending such a request to the next address would consume the
    stream twice: the second attempt would read an exhausted stream and either
    send an empty body or raise. The transport therefore stops at the first
    address and leaves the stream untouched — a rejected attempt, not a
    corrupted one, and the caller still owns an unconsumed body.
    """

    class _UnbufferedStream(httpx.AsyncByteStream):
        def __init__(self) -> None:
            self.reads = 0

        async def __aiter__(self):
            self.reads += 1
            yield b"payload"

        async def aclose(self) -> None:
            return None

    stream = _UnbufferedStream()

    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    transport, inner = _client([_PUBLIC_IP, "93.184.216.35"], handler)
    request = httpx.Request(
        "POST",
        "https://example.test/data",
        content=stream,
        extensions={"timeout": {"connect": 5.0}},
    )
    with pytest.raises(httpx.TransportError):
        await transport.handle_async_request(request)
    # One address tried, not two: the second would have replayed the stream.
    assert len(inner.requests) == 1
    assert stream.reads == 0


async def test_a_bodyless_request_fails_over_to_the_next_address() -> None:
    """A bodyless request that fails on one address is retried on the next.

    The counterweight to the unread-stream rule above: a GET has no body to
    replay, so failing over is safe and is the whole point of validating several
    addresses — one AAAA answer that refuses must not fail a host whose A record
    works. The host header stays the ORIGINAL name across both attempts; only
    the socket target changes, or TLS would verify the wrong certificate.
    """
    attempts: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(request)
        if len(attempts) == 1:
            raise httpx.ConnectError("refused")
        return httpx.Response(200, content=b"second")

    transport, inner = _client([_PUBLIC_IP, "93.184.216.35"], handler)
    response = await _get(transport, "https://example.test/data")
    assert response.status_code == 200
    assert response.content == b"second"
    assert [str(request.url.host) for request in attempts] == [
        _PUBLIC_IP,
        "93.184.216.35",
    ]
    assert {request.headers["Host"] for request in inner.requests} == {"example.test"}


async def test_the_last_transport_error_is_re_raised() -> None:
    """After every address failed, the LAST error is the one the caller sees.

    The earlier error is not reported: the useful one is the most recent
    attempt, and surfacing the first would describe an address the transport
    already moved on from.
    """
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        host = str(request.url.host)
        seen.append(host)
        raise httpx.ConnectError(f"refused {host}")

    transport, _inner = _client([_PUBLIC_IP, "93.184.216.35"], handler)
    with pytest.raises(httpx.ConnectError, match="refused 93.184.216.35"):
        await _get(transport, "https://example.test/data")
    assert seen == [_PUBLIC_IP, "93.184.216.35"]


# --------------------------------------------------------------------------
# Loopback hostnames — the stand-down predicate, in its own right.
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("localhost", True),
        ("LOCALHOST", True),
        ("localhost.", True),
        ("ip6-localhost", True),
        ("ip6-loopback", True),
        ("localhost.localdomain", True),
        # RFC 6761 reserved TLDs ride along: they can only resolve to loopback
        # or to nothing, so the guard refuses them by name too.
        ("host.test", True),
        ("a.b.invalid", True),
        ("sub.localhost", True),
        ("localhost.example.test", True),
        # …but only in TLD position, and only whole labels: a lookalike public
        # name stays connectable, or the guard would drop real servers.
        ("test.myserver.com", False),
        ("notlocalhost", False),
        ("mylocalhost", False),
        ("example.com", False),
        ("myserver.test.local", True),
        # A single label is left to the address guard — it is not a name shape
        # this rule can judge. IP literals are not names at all: the private
        # address guard judges them, by value.
        ("test", False),
        ("127.0.0.1", False),
        ("::1", False),
        ("[::1]", False),
        ("", False),
        (None, False),
    ],
)
def test_is_loopback_hostname_matches_whole_labels_only(
    host: str | None,
    expected: bool,
) -> None:
    """Reserved names are matched as whole labels, never as substrings.

    This predicate is one of the two name-only checks that stay in force when
    DNS validation is off, so a loose match here (``localhost.example.test``,
    ``notlocalhost``) would hand every guard caller an SSRF bypass, and an
    over-strict one (``test.myserver.com``) would drop live servers.
    """
    assert is_loopback_hostname(host) is expected


def test_resolve_host_addresses_rejects_an_unconvertible_timeout() -> None:
    """``float(10 ** 400)`` raises OverflowError, not ValueError.

    ``resolve_host_addresses`` documents "unusable timeout -> None", and the
    timeout is caller-supplied. The conversion used to sit in a
    ``(TypeError, ValueError)`` guard, so a giant int escaped as an
    OverflowError instead of the documented refusal.
    """
    assert (
        asyncio.run(net_module.resolve_host_addresses("example.com", timeout=10**400))
        is None
    )


def test_a_giant_resolve_timeout_is_a_value_error_not_an_overflow() -> None:
    """The constructor contract is ``ValueError`` for any unusable timeout."""
    with pytest.raises(ValueError, match="resolve_timeout must be positive and finite"):
        PinnedAsyncTransport(resolve_timeout=10**400)  # type: ignore[arg-type]
