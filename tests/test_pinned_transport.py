from __future__ import annotations

from collections.abc import Awaitable, Callable

import httpx
import pytest

import src.utils.net as net_module
from src.parsers.llm_fallback import LLMFallbackParser
from src.publisher.github import GitHubPublisher
from src.sources.github import GitHubClient
from src.utils.net import PinnedAsyncTransport
from src.validators import geoip

_PUBLIC_IP = "93.184.216.34"
_SECOND_PUBLIC_IP = "93.184.216.35"


class _RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(
        self,
        handler: Callable[[httpx.Request], Awaitable[httpx.Response]],
    ) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []
        self.closed = False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return await self.handler(request)

    async def aclose(self) -> None:
        self.closed = True


class _OneShotStream(httpx.AsyncByteStream):
    def __init__(self) -> None:
        self.consumed = False

    async def __aiter__(self):
        if self.consumed:
            raise AssertionError("request stream was replayed")
        self.consumed = True
        yield b"payload"

    async def aclose(self) -> None:
        return None


def _install_fake_default_transport(
    monkeypatch: pytest.MonkeyPatch,
    handler: Callable[[httpx.Request], Awaitable[httpx.Response]],
) -> list[_RecordingTransport]:
    created: list[_RecordingTransport] = []

    def factory() -> _RecordingTransport:
        transport = _RecordingTransport(handler)
        created.append(transport)
        return transport

    monkeypatch.setattr(net_module.httpx, "AsyncHTTPTransport", factory)
    return created


def _install_public_resolver(
    monkeypatch: pytest.MonkeyPatch,
    addresses: list[str] | None = None,
) -> list[str]:
    resolved: list[str] = []
    answers = addresses or [_PUBLIC_IP]

    async def resolver(host: str, **_kwargs: object) -> list[str]:
        resolved.append(host)
        return list(answers)

    monkeypatch.setattr(net_module, "resolve_global_ips", resolver)
    return resolved


async def _safe_preflight(_url: str, *, timeout: float = 5.0) -> bool:
    return True


async def test_pinned_transport_preserves_request_and_closes_inner_transport() -> None:
    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=b"ok")

    inner = _RecordingTransport(handler)
    resolved: list[str] = []

    async def resolver(host: str, **kwargs: object) -> list[str]:
        resolved.append(host)
        assert kwargs["timeout"] == 2.5
        return [_PUBLIC_IP]

    transport = PinnedAsyncTransport(inner, resolver=resolver)
    async with httpx.AsyncClient(transport=transport, timeout=2.5) as client:
        response = await client.post(
            "https://API.example.test:8443/v1/call?q=1",
            headers={"Authorization": "Bearer secret", "X-Test": "yes"},
            json={"message": "hello"},
            extensions={"custom": "kept"},
        )

    assert response.status_code == 200
    assert await response.aread() == b"ok"
    assert resolved == ["api.example.test"]
    assert len(requests) == 1
    request = requests[0]
    assert request.method == "POST"
    assert str(request.url) == f"https://{_PUBLIC_IP}:8443/v1/call?q=1"
    assert request.headers["host"] == "api.example.test:8443"
    assert request.headers["authorization"] == "Bearer secret"
    assert request.headers["x-test"] == "yes"
    assert request.content == b'{"message":"hello"}'
    assert request.extensions["custom"] == "kept"
    assert request.extensions["sni_hostname"] == "api.example.test"
    assert request.extensions["timeout"]["connect"] == 2.5
    assert inner.closed is True


async def test_pinned_transport_rejects_any_non_public_answer_before_inner() -> None:
    calls: list[httpx.Request] = []

    async def resolver(_host: str, **_kwargs: object) -> list[str]:
        return [_PUBLIC_IP, "127.0.0.1"]

    async def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200)

    transport = PinnedAsyncTransport(_RecordingTransport(handler), resolver=resolver)
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(httpx.ConnectError):
            await client.get("https://rebind.example.test/data")

    assert calls == []


async def test_pinned_transport_fails_over_but_stops_on_http_response() -> None:
    requests: list[httpx.Request] = []

    async def resolver(_host: str, **_kwargs: object) -> list[str]:
        return [_PUBLIC_IP, _SECOND_PUBLIC_IP, "93.184.216.36"]

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            raise httpx.ConnectError("first address unavailable", request=request)
        return httpx.Response(503, content=b"upstream error")

    transport = PinnedAsyncTransport(_RecordingTransport(handler), resolver=resolver)
    async with httpx.AsyncClient(transport=transport) as client:
        response = await client.post(
            "https://failover.example.test/v1",
            json={"replay": "me"},
        )

    assert response.status_code == 503
    assert len(requests) == 2
    assert [request.url.host for request in requests] == [
        _PUBLIC_IP,
        _SECOND_PUBLIC_IP,
    ]
    assert all(
        request.headers["host"] == "failover.example.test" for request in requests
    )
    assert all(
        request.extensions["sni_hostname"] == "failover.example.test"
        for request in requests
    )
    assert all(request.content == b'{"replay":"me"}' for request in requests)


async def test_pinned_transport_forbids_connection_reuse_for_a_hostname() -> None:
    """A hostname request must not be able to land on a pooled connection.

    The pinned URL origin is the ADDRESS, and that origin is what httpcore keys
    its pool on — ``sni_hostname`` steers a handshake but is not part of the
    key. Without an explicit close, the second of two hostnames sharing one
    address is answered over the first one's verified TLS session, so its
    certificate is never checked. ``tests/test_pinned_transport_tls.py`` proves
    that against a real server; this pins the mechanism on the wire, including
    that a caller's own ``Connection`` header cannot re-enable reuse.
    """
    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=b"ok")

    transport = PinnedAsyncTransport(
        _RecordingTransport(handler),
        resolver=_public_resolver,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        for host in ("alpha.example.test", "beta.example.test"):
            response = await client.get(
                f"https://{host}/data",
                headers={"Connection": "keep-alive"},
            )
            assert response.status_code == 200

    assert [request.headers["connection"] for request in requests] == [
        "close",
        "close",
    ]
    # Host and SNI still name the logical host, not the address.
    assert requests[0].headers["host"] == "alpha.example.test"
    assert requests[1].headers["host"] == "beta.example.test"
    assert requests[1].extensions["sni_hostname"] == "beta.example.test"


async def test_pinned_transport_keeps_the_pool_for_an_ip_literal_host() -> None:
    """An IP host has no name to protect, so it is left reusable.

    ``pinned_reuse_headers`` is the single place that decision is made: the
    origin IS the identity there, so no second hostname can be laundered
    through it, and every fetch in a url-list batch keeps its connection.
    """
    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=b"ok")

    transport = PinnedAsyncTransport(
        _RecordingTransport(handler),
        resolver=_public_resolver,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        for _ in range(2):
            assert (await client.get(f"https://{_PUBLIC_IP}/data")).status_code == 200

    # httpx sends its own `Connection: keep-alive`; what matters is that the
    # transport did not override it with the close the hostname case demands.
    assert "close" not in requests[0].headers["connection"]
    assert net_module.pinned_reuse_headers("127.0.0.1") == {}
    assert net_module.pinned_reuse_headers("[2606:4700::1111]") == {}
    assert net_module.pinned_reuse_headers("example.test") == {"Connection": "close"}


async def test_pinned_transport_preserves_streaming_responses() -> None:
    async def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"streamed body")

    transport = PinnedAsyncTransport(
        _RecordingTransport(handler),
        resolver=_public_resolver,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        async with client.stream("GET", "https://stream.example.test/data") as response:
            assert response.status_code == 200
            assert await response.aread() == b"streamed body"


async def test_pinned_transport_does_not_replay_unread_request_stream() -> None:
    requests: list[httpx.Request] = []
    stream = _OneShotStream()

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        async for _chunk in request.stream:
            pass
        raise httpx.ConnectError("connection dropped", request=request)

    transport = PinnedAsyncTransport(
        _RecordingTransport(handler),
        resolver=_public_resolver,
    )
    request = httpx.Request(
        "POST", "https://one-shot.example.test/upload", stream=stream
    )
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(httpx.ConnectError):
            await client.send(request)

    assert len(requests) == 1
    assert stream.consumed is True


async def _public_resolver(_host: str, **_kwargs: object) -> list[str]:
    return [_PUBLIC_IP, _SECOND_PUBLIC_IP]


async def test_preflight_public_then_private_rebind_never_reaches_credentials(
    monkeypatch,
) -> None:
    answers: list[list[str]] = [[_PUBLIC_IP], ["127.0.0.1"]]
    resolved_hosts: list[str] = []
    inner_requests: list[httpx.Request] = []

    async def resolve_host(host: str, **_kwargs: object) -> list[str]:
        resolved_hosts.append(host)
        return answers.pop(0)

    async def handler(request: httpx.Request) -> httpx.Response:
        inner_requests.append(request)
        return httpx.Response(200)

    _install_fake_default_transport(monkeypatch, handler)
    monkeypatch.setattr(net_module, "resolve_host_addresses", resolve_host)
    publisher = GitHubPublisher(
        token="secret",
        owner="owner",
        repo="repo",
        api_base="https://api.github.com",
    )
    client = await publisher._get_client()

    with pytest.raises(httpx.ConnectError):
        await client.get("/repos/owner/repo/contents/file.txt")

    await publisher.aclose()
    assert resolved_hosts == ["api.github.com", "api.github.com"]
    assert inner_requests == []


async def test_publisher_api_path_uses_pinned_transport_on_retry(monkeypatch) -> None:
    import src.publisher.github as publisher_module

    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(500, content=b"retry")
        return httpx.Response(200, json={"sha": "abc"})

    created = _install_fake_default_transport(monkeypatch, handler)
    resolved = _install_public_resolver(monkeypatch)
    monkeypatch.setattr(publisher_module, "is_safe_public_url", _safe_preflight)

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(publisher_module.asyncio, "sleep", no_sleep)
    publisher = GitHubPublisher(
        token="secret",
        owner="owner",
        repo="repo",
        api_base="https://api.github.com",
    )
    assert await publisher._get_file_sha("file.txt") == "abc"
    await publisher.aclose()

    assert len(created) == 1
    assert len(requests) == 2
    assert resolved == ["api.github.com", "api.github.com"]
    assert all(request.url.host == _PUBLIC_IP for request in requests)
    assert all(
        request.headers["authorization"] == "Bearer secret" for request in requests
    )
    assert all(request.headers["host"] == "api.github.com" for request in requests)
    assert all(
        request.extensions["sni_hostname"] == "api.github.com" for request in requests
    )
    assert created[0].closed is True


async def test_publisher_batch_path_keeps_every_bearer_request_pinned(
    monkeypatch,
) -> None:
    import src.publisher.github as publisher_module

    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        path = request.url.path
        if request.method == "GET" and path.endswith("/git/ref/heads/main"):
            return httpx.Response(200, json={"object": {"sha": "base"}})
        if request.method == "GET" and path.endswith("/git/commits/base"):
            return httpx.Response(200, json={"tree": {"sha": "tree"}})
        if request.method == "GET" and path.endswith("/git/trees/tree"):
            return httpx.Response(200, json={"tree": []})
        if request.method == "POST" and path.endswith("/git/blobs"):
            return httpx.Response(201, json={"sha": "blob"})
        if request.method == "POST" and path.endswith("/git/trees"):
            return httpx.Response(201, json={"sha": "new-tree"})
        if request.method == "POST" and path.endswith("/git/commits"):
            return httpx.Response(201, json={"sha": "new-commit"})
        if request.method == "PATCH" and path.endswith("/git/refs/heads/main"):
            return httpx.Response(200, json={})
        raise AssertionError(f"unexpected publisher request: {request.method} {path}")

    created = _install_fake_default_transport(monkeypatch, handler)
    _install_public_resolver(monkeypatch)
    monkeypatch.setattr(publisher_module, "is_safe_public_url", _safe_preflight)
    publisher = GitHubPublisher(
        token="secret",
        owner="owner",
        repo="repo",
        api_base="https://api.github.com",
    )

    outcome = await publisher.publish_files({"file.txt": "content"}, "message")
    await publisher.aclose()

    assert outcome.succeeded is True
    assert len(created) == 1
    assert len(requests) == 7
    assert all(request.url.host == _PUBLIC_IP for request in requests)
    assert all(
        request.headers["authorization"] == "Bearer secret" for request in requests
    )
    assert all(request.headers["host"] == "api.github.com" for request in requests)


async def test_publisher_legacy_contents_path_keeps_bearer_request_pinned(
    monkeypatch,
) -> None:
    import src.publisher.github as publisher_module

    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(404)
        return httpx.Response(201, json={"content": {"sha": "new"}})

    _install_fake_default_transport(monkeypatch, handler)
    _install_public_resolver(monkeypatch)
    monkeypatch.setattr(publisher_module, "is_safe_public_url", _safe_preflight)
    publisher = GitHubPublisher(
        token="secret",
        owner="owner",
        repo="repo",
        api_base="https://api.github.com",
    )
    client = await publisher._get_client()
    monkeypatch.setattr(client, "patch", None)

    assert await publisher.publish_file("legacy.txt", "content", "message") is True
    await publisher.aclose()

    assert [request.method for request in requests] == ["GET", "PUT"]
    assert all(request.url.host == _PUBLIC_IP for request in requests)
    assert all(
        request.headers["authorization"] == "Bearer secret" for request in requests
    )


async def test_github_source_api_and_raw_paths_use_pinned_transport(
    monkeypatch,
) -> None:
    import src.sources.github as source_module

    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.host == _PUBLIC_IP and request.url.path.startswith("/repos"):
            return httpx.Response(200, json=[])
        return httpx.Response(200, content=b"raw body")

    created = _install_fake_default_transport(monkeypatch, handler)
    resolved = _install_public_resolver(monkeypatch)
    monkeypatch.setattr(source_module, "is_safe_public_url", _safe_preflight)

    client = GitHubClient(
        token="secret",
        api_base="https://api.github.com",
    )
    assert await client.list_repo_contents("owner", "repo", "dir") == []
    assert (
        await client.fetch_raw_file(
            "https://raw.githubusercontent.com/owner/repo/main/file.txt"
        )
        == "raw body"
    )
    await client.aclose()

    assert len(created) == 2
    assert resolved == ["api.github.com", "raw.githubusercontent.com"]
    assert all(request.url.host == _PUBLIC_IP for request in requests)
    api_request = next(
        request for request in requests if request.url.path.startswith("/repos")
    )
    raw_request = next(
        request for request in requests if request.url.path.endswith("file.txt")
    )
    assert api_request.headers["authorization"] == "Bearer secret"
    assert "authorization" not in raw_request.headers
    assert api_request.extensions["sni_hostname"] == "api.github.com"
    assert raw_request.extensions["sni_hostname"] == "raw.githubusercontent.com"
    assert all(created_transport.closed for created_transport in created)


async def test_llm_retry_resolves_and_pins_each_request(monkeypatch) -> None:
    import src.parsers.llm_fallback as llm_module

    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(503, content=b"retry")
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "vmess://ok"}}]},
        )

    created = _install_fake_default_transport(monkeypatch, handler)
    resolved = _install_public_resolver(monkeypatch)
    monkeypatch.setattr(net_module, "is_safe_public_url", _safe_preflight)

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(llm_module.asyncio, "sleep", no_sleep)
    parser = LLMFallbackParser(
        api_key="secret",
        api_base="https://llm.example.test/v1/chat/completions",
    )
    result = await parser._call_api(parser._build_chat_request("system", "user"))
    await parser.aclose()

    assert result == "vmess://ok"
    assert len(created) == 1
    assert len(requests) == 2
    assert resolved == ["llm.example.test", "llm.example.test"]
    assert all(request.url.host == _PUBLIC_IP for request in requests)
    assert all(request.headers["host"] == "llm.example.test" for request in requests)
    assert all(
        request.headers["authorization"] == "Bearer secret" for request in requests
    )
    assert all(
        request.extensions["sni_hostname"] == "llm.example.test" for request in requests
    )
    assert created[0].closed is True


async def test_geoip_api_paths_use_pinned_transport(monkeypatch) -> None:
    import src.validators.geoip as geoip_module

    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"countryCode": "US"})

    created = _install_fake_default_transport(monkeypatch, handler)
    resolved = _install_public_resolver(monkeypatch)
    monkeypatch.setattr(geoip_module, "is_safe_public_url", _safe_preflight)
    geoip.clear_gate_verdict_cache()

    assert (
        await geoip.lookup_country(
            "8.8.8.8",
            api_url="https://geo.example.test/json/{ip}",
        )
        == "US"
    )

    assert len(created) == 1
    assert resolved == ["geo.example.test"]
    assert len(requests) == 1
    assert requests[0].url.host == _PUBLIC_IP
    assert requests[0].headers["host"] == "geo.example.test"
    assert requests[0].extensions["sni_hostname"] == "geo.example.test"
    assert created[0].closed is True

    geoip.clear_gate_verdict_cache()


async def test_geoip_mmdb_redirects_use_pinned_transport(monkeypatch, tmp_path) -> None:
    import hashlib

    import src.validators.geoip as geoip_module

    payload = b"geoip-database"
    digest = hashlib.sha256(payload).hexdigest()
    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path == "/release.mmdb":
            return httpx.Response(
                302,
                headers={
                    "location": "https://cdn.example.test/file.mmdb?sig=secret",
                },
            )
        return httpx.Response(200, content=payload)

    created = _install_fake_default_transport(monkeypatch, handler)
    resolved = _install_public_resolver(monkeypatch)
    monkeypatch.setattr(geoip_module, "is_safe_public_url", _safe_preflight)

    database = tmp_path / "GeoLite2-Country.mmdb"
    result = await geoip_module.ensure_geoip_database(
        path=str(database),
        url="https://example.test/release.mmdb",
        sha256=digest,
    )

    assert result == str(database)
    assert database.read_bytes() == payload
    assert resolved == ["example.test", "cdn.example.test"]
    assert [request.url.host for request in requests] == [_PUBLIC_IP, _PUBLIC_IP]
    assert requests[0].headers["host"] == "example.test"
    assert requests[1].headers["host"] == "cdn.example.test"
    assert requests[0].extensions["sni_hostname"] == "example.test"
    assert requests[1].extensions["sni_hostname"] == "cdn.example.test"
    assert created[0].closed is True


async def test_geoip_pins_a_supplied_real_async_client(monkeypatch) -> None:
    import src.validators.geoip as geoip_module

    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"countryCode": "DE"})

    inner = _RecordingTransport(handler)
    client = httpx.AsyncClient(transport=inner)
    _install_public_resolver(monkeypatch)
    monkeypatch.setattr(geoip_module, "is_safe_public_url", _safe_preflight)
    geoip.clear_gate_verdict_cache()

    assert (
        await geoip.lookup_country(
            "1.1.1.1",
            api_url="https://geo.example.test/json/{ip}",
            client=client,
        )
        == "DE"
    )
    await client.aclose()

    assert isinstance(client._transport, PinnedAsyncTransport)
    assert requests[0].url.host == _PUBLIC_IP
    assert requests[0].headers["host"] == "geo.example.test"
    assert inner.closed is True
    geoip.clear_gate_verdict_cache()
