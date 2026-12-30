"""Tests for src/validators/geoip.py — SSRF guard, country lookup, DNS resolve,
and batch enrichment. httpx and getaddrinfo are mocked inline (no network).
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Iterator

import httpx
import pytest

from src.parsers.base import Config
from src.validators import geoip


@pytest.fixture(autouse=True)
def _reset_rate_limiter() -> Iterator[None]:
    """The shared limiter persists across calls; each test needs a fresh one."""
    geoip.reset_rate_limiter()
    yield
    geoip.reset_rate_limiter()


# --- _is_private_ip --------------------------------------------------------


def test_is_private_ip_rfc1918_ranges() -> None:
    assert geoip._is_private_ip("10.0.0.1") is True
    assert geoip._is_private_ip("172.16.0.1") is True
    assert geoip._is_private_ip("192.168.1.1") is True


def test_is_private_ip_special_ranges() -> None:
    assert geoip._is_private_ip("127.0.0.1") is True  # loopback
    assert geoip._is_private_ip("169.254.169.254") is True  # link-local / metadata
    assert geoip._is_private_ip("240.0.0.1") is True  # reserved
    assert geoip._is_private_ip("224.0.0.1") is True  # multicast
    assert geoip._is_private_ip("0.0.0.0") is True  # unspecified


def test_is_private_ip_public_addresses() -> None:
    assert geoip._is_private_ip("8.8.8.8") is False
    assert geoip._is_private_ip("1.1.1.1") is False
    # 203.0.113.10 is TEST-NET-3 (RFC 5737) — reserved, not public
    assert geoip._is_private_ip("203.0.113.10") is True


def test_is_private_ip_unparseable_is_fail_closed() -> None:
    # Fail-closed: unparseable input is treated as unsafe.
    assert geoip._is_private_ip("not-an-ip") is True
    assert geoip._is_private_ip("") is True


# --- lookup_country --------------------------------------------------------


class _FakeResp:
    def __init__(self, status: int, json_data: object | None = None) -> None:
        self.status_code = status
        self._json = json_data
        # read_limited_text (used instead of a raw resp.json() since the
        # byte-cap fix) reads the encoding and iterates bytes.
        self.encoding = "utf-8"

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json

    async def aiter_bytes(self):
        import json as _json

        if self._json is None:
            yield b"not json"
        else:
            yield _json.dumps(self._json).encode("utf-8")


class _FakeHttpClient:
    def __init__(self, result) -> None:
        self._result = result

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return None

    async def get(self, url):
        if isinstance(self._result, Exception):
            raise self._result
        return self._result

    def stream(self, method: str, url: str):
        # lookup_country streams since the byte-cap fix; the fake adapts the
        # same canned result to the streaming interface.
        if isinstance(self._result, Exception):
            exc = self._result

            class _FailingCtx:
                async def __aenter__(self):
                    raise exc

                async def __aexit__(self, *_exc):
                    return False

            return _FailingCtx()

        result = self._result

        class _StreamCtx:
            async def __aenter__(self):
                return result

            async def __aexit__(self, *_exc):
                return False

        return _StreamCtx()


async def _public_yes(url: str, *, timeout: float = 5.0) -> bool:
    return True


def _patch_geoip_httpx(monkeypatch, result) -> None:
    monkeypatch.setattr(
        "src.validators.geoip._url_is_safe_public",
        _public_yes,
    )
    monkeypatch.setattr(
        "src.validators.geoip.httpx.AsyncClient",
        lambda *a, **kw: _FakeHttpClient(result),
    )


def test_default_api_url_requires_https() -> None:
    assert geoip._DEFAULT_API_URL == "https://ip-api.com/json/{ip}"


def test_build_api_url_rejects_invalid_templates() -> None:
    assert geoip._build_api_url("", "8.8.8.8") is None
    assert geoip._build_api_url("https://geo.example/{other}", "8.8.8.8") is None
    assert geoip._build_api_url("https://geo.example/{ip}/{ip}", "8.8.8.8") is None


async def test_url_gate_rejects_malformed_url() -> None:
    assert await geoip._url_is_safe_public("https://[broken", timeout=1.0) is False


async def test_lookup_country_warns_once_on_403(monkeypatch, caplog) -> None:
    """A 403 means the endpoint scheme/tier is wrong; warn once, not per IP."""
    import logging as _logging

    caplog.set_level(_logging.WARNING)
    geoip._403_state["warned"] = False
    _patch_geoip_httpx(monkeypatch, _FakeResp(403))
    try:
        assert await geoip.lookup_country("8.8.8.8") is None
        assert await geoip.lookup_country("8.8.4.4") is None
    finally:
        warned_403 = [r for r in caplog.records if "403" in r.getMessage()]
        geoip._403_state["warned"] = False
    assert len(warned_403) == 1
    assert "ip-api.com" in warned_403[0].getMessage()


async def test_lookup_country_success_uppercases(monkeypatch) -> None:
    _patch_geoip_httpx(monkeypatch, _FakeResp(200, {"countryCode": "us"}))
    assert await geoip.lookup_country("8.8.8.8") == "US"


async def test_lookup_country_rejects_invalid_or_private_address(monkeypatch) -> None:
    monkeypatch.setattr(
        "src.validators.geoip._url_is_safe_public",
        _public_yes,
    )
    assert await geoip.lookup_country("not-an-ip") is None
    assert await geoip.lookup_country("10.0.0.1") is None


async def test_lookup_country_preserves_configured_https_url(monkeypatch) -> None:
    seen: list[tuple[str, dict[str, object]]] = []

    class _Client:
        def stream(self, method: str, url: str, **kwargs: object):
            seen.append((url, kwargs))
            result = _FakeResp(200, {"countryCode": "DE"})

            class _Context:
                async def __aenter__(self):
                    return result

                async def __aexit__(self, *_args: object) -> None:
                    return None

            return _Context()

    monkeypatch.setattr(
        "src.validators.geoip._url_is_safe_public",
        _public_yes,
    )
    country = await geoip.lookup_country(
        "8.8.8.8",
        api_url="https://geo.example/{ip}",
        client=_Client(),
    )
    assert country == "DE"
    assert seen == [("https://geo.example/8.8.8.8", {"follow_redirects": False})]


async def test_lookup_country_rejects_url_without_ip_placeholder(monkeypatch) -> None:
    monkeypatch.setattr(
        "src.validators.geoip._url_is_safe_public",
        _public_yes,
    )
    assert await geoip.lookup_country("8.8.8.8", api_url="https://geo.example/") is None


async def test_lookup_country_fails_closed_on_unsafe_endpoint(monkeypatch) -> None:
    async def _unsafe(_url: str, *, timeout: float = 5.0) -> bool:
        return False

    monkeypatch.setattr("src.validators.geoip._url_is_safe_public", _unsafe)
    assert await geoip.lookup_country("8.8.8.8") is None


async def test_lookup_country_handles_unexpected_client_error(monkeypatch) -> None:
    class _Client:
        def stream(self, *_args: object, **_kwargs: object):
            class _Context:
                async def __aenter__(self):
                    raise RuntimeError("unexpected")

                async def __aexit__(self, *_args: object) -> None:
                    return None

            return _Context()

    monkeypatch.setattr(
        "src.validators.geoip._url_is_safe_public",
        _public_yes,
    )
    assert await geoip.lookup_country("8.8.8.8", client=_Client()) is None


async def test_country_from_response_handles_stream_error() -> None:
    class _Response:
        status_code = 200
        encoding = "utf-8"

        async def aiter_bytes(self, chunk_size: int = 1):
            raise ValueError("broken stream")
            yield b""

    assert (
        await geoip._country_from_response(_Response(), "https://geo.example") is None
    )


async def test_lookup_country_fail_status(monkeypatch) -> None:
    _patch_geoip_httpx(monkeypatch, _FakeResp(200, {"status": "fail"}))
    assert await geoip.lookup_country("8.8.8.8") is None


async def test_lookup_country_rate_limited(monkeypatch) -> None:
    _patch_geoip_httpx(monkeypatch, _FakeResp(429))
    assert await geoip.lookup_country("8.8.8.8") is None


async def test_lookup_country_non_200(monkeypatch) -> None:
    _patch_geoip_httpx(monkeypatch, _FakeResp(500))
    assert await geoip.lookup_country("8.8.8.8") is None


async def test_lookup_country_network_error(monkeypatch) -> None:
    _patch_geoip_httpx(monkeypatch, httpx.ConnectError("boom"))
    assert await geoip.lookup_country("8.8.8.8") is None


async def test_lookup_country_missing_country_code(monkeypatch) -> None:
    _patch_geoip_httpx(monkeypatch, _FakeResp(200, {}))
    assert await geoip.lookup_country("8.8.8.8") is None


async def test_lookup_country_wrong_length(monkeypatch) -> None:
    _patch_geoip_httpx(monkeypatch, _FakeResp(200, {"countryCode": "USA"}))
    assert await geoip.lookup_country("8.8.8.8") is None


async def test_lookup_country_non_dict(monkeypatch) -> None:
    _patch_geoip_httpx(monkeypatch, _FakeResp(200, ["not", "dict"]))
    assert await geoip.lookup_country("8.8.8.8") is None


async def test_lookup_country_json_decode_error(monkeypatch) -> None:
    _patch_geoip_httpx(monkeypatch, _FakeResp(200, json_data=None))
    assert await geoip.lookup_country("8.8.8.8") is None


# --- _resolve_to_ip --------------------------------------------------------


def _fake_getaddrinfo(host, *_args, **_kwargs):
    table = {
        "good.example": [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
        "private.example": [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0))
        ],
        "ipv6.example": [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 0, 0, 0))
        ],
        "ipv6-public.example": [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("2606:4700:4700::1111", 0, 0, 0),
            )
        ],
    }
    if host in table:
        return table[host]
    raise socket.gaierror("no such host")


async def test_resolve_to_ip_public_literal_returned_directly() -> None:
    # Fast path: already an IPv4 literal, public -> returned unchanged.
    assert await geoip._resolve_to_ip("8.8.8.8") == "8.8.8.8"


async def test_resolve_to_ip_private_literal_rejected() -> None:
    assert await geoip._resolve_to_ip("10.0.0.1") is None


async def test_resolve_to_ip_hostname_resolves_to_public(monkeypatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    assert await geoip._resolve_to_ip("good.example") == "93.184.216.34"


async def test_resolve_to_ip_hostname_resolves_to_private_returns_none(
    monkeypatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    assert await geoip._resolve_to_ip("private.example") is None


async def test_resolve_to_ip_documentation_ipv6_rejected(monkeypatch) -> None:
    # 2001:db8::/32 is the documentation range — non-public, so no country.
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    assert await geoip._resolve_to_ip("ipv6.example") is None


async def test_resolve_to_ip_public_ipv6_is_used(monkeypatch) -> None:
    """A host with AAAA records only must still get a country lookup."""
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    assert await geoip._resolve_to_ip("ipv6-public.example") == "2606:4700:4700::1111"


async def test_resolve_to_ip_ipv6_literal_is_used() -> None:
    assert await geoip._resolve_to_ip("2606:4700:4700::1111") == "2606:4700:4700::1111"


async def test_resolve_to_ip_private_ipv6_literal_rejected() -> None:
    assert await geoip._resolve_to_ip("::1") is None


async def test_resolve_to_ip_hostname_gaierror(monkeypatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    assert await geoip._resolve_to_ip("bad.example") is None


async def test_resolve_to_ip_empty_sockaddr_skipped(monkeypatch) -> None:
    """Line 117: ``if not sockaddr: continue`` covers empty/None sockaddr."""

    def _fake_getaddrinfo_empty(host, port, *args, **kwargs):
        return [
            # First entry has AF_INET but empty sockaddr -> continue (line 117)
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ()),
            # Second entry is valid -> returned
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo_empty)
    assert await geoip._resolve_to_ip("some.host") == "93.184.216.34"


# --- enrich_configs_geoip --------------------------------------------------


async def test_enrich_configs_geoip_sets_countries(monkeypatch) -> None:
    cfg_ip = Config("vless", "1.1.1.1", 443, "u")
    cfg_unresolvable = Config("vless", "bad.example", 443, "u")
    cfg_preexisting = Config("vless", "bad2.example", 443, "u", country="DE")

    async def fake_resolve(host):
        return "1.1.1.1" if host == "1.1.1.1" else None

    async def fake_lookup(ip, **_kwargs):
        return "US" if ip == "1.1.1.1" else None

    monkeypatch.setattr(geoip, "_resolve_to_ip", fake_resolve)
    monkeypatch.setattr(geoip, "lookup_country", fake_lookup)

    result = await geoip.enrich_configs_geoip(
        [cfg_ip, cfg_unresolvable, cfg_preexisting]
    )

    assert result == [cfg_ip, cfg_unresolvable, cfg_preexisting]
    assert cfg_ip.country == "US"
    assert cfg_unresolvable.country is None
    # Unresolvable addresses must not wipe a country set by an earlier stage.
    assert cfg_preexisting.country == "DE"


async def test_enrich_configs_geoip_empty_list() -> None:
    assert await geoip.enrich_configs_geoip([]) == []


async def test_enrich_configs_geoip_concurrency_floor(monkeypatch) -> None:
    # concurrency=0 must be floored to 1 (no crash).
    cfg = Config("vless", "8.8.8.8", 443, "u")

    async def fake_resolve(host):
        return host

    async def fake_lookup(ip, **_kwargs):
        return None

    monkeypatch.setattr(geoip, "_resolve_to_ip", fake_resolve)
    monkeypatch.setattr(geoip, "lookup_country", fake_lookup)

    result = await geoip.enrich_configs_geoip([cfg], concurrency=0)
    assert result == [cfg]
    assert cfg.country is None


# --- global rate limiting --------------------------------------------------


async def test_rate_limiter_spaces_requests_by_interval() -> None:
    waits: list[float] = []
    clock = {"now": 100.0}

    async def fake_sleep(delay: float) -> None:
        waits.append(delay)
        clock["now"] += delay

    limiter = geoip._RateLimiter(  # 1 request/second
        60.0,
        sleep=fake_sleep,
        clock=lambda: clock["now"],
    )
    for _ in range(4):
        await limiter.acquire()

    # First slot is free; every later slot waits one full interval.
    assert waits == [pytest.approx(1.0), pytest.approx(1.0), pytest.approx(1.0)]
    assert clock["now"] == pytest.approx(103.0)


async def test_enrich_configs_geoip_rate_limits_all_lookups(monkeypatch) -> None:
    """The limiter must bound the whole batch, not each semaphore slot."""
    configs = [Config("vless", f"8.8.8.{i}", 443, "u") for i in range(1, 6)]
    waits: list[float] = []

    async def fake_sleep(delay: float) -> None:
        waits.append(delay)

    async def fake_resolve(host):
        return host

    async def fake_lookup(ip, **_kwargs):
        return "US"

    monkeypatch.setattr(geoip, "_resolve_to_ip", fake_resolve)
    monkeypatch.setattr(geoip, "lookup_country", fake_lookup)

    result = await geoip.enrich_configs_geoip(
        configs,
        concurrency=40,
        requests_per_minute=45.0,
        sleep=fake_sleep,
    )

    assert all(cfg.country == "US" for cfg in result)
    # 5 unique IPs -> 4 enforced gaps, even with concurrency=40. The old code
    # slept inside each of the 40 semaphore slots, so nothing was serialized.
    assert len(waits) == 4
    assert sum(waits) >= 4 * (60.0 / 45.0)


async def test_enrich_configs_geoip_queries_each_ip_once(monkeypatch) -> None:
    """Configs sharing an address must not spend the quota twice."""
    configs = [Config("vless", "same.example", 443, "u") for _ in range(3)]
    looked_up: list[str] = []
    waits: list[float] = []

    async def fake_sleep(delay: float) -> None:
        waits.append(delay)

    async def fake_resolve(host):
        return "93.184.216.34"

    async def fake_lookup(ip, **_kwargs):
        looked_up.append(ip)
        return "DE"

    monkeypatch.setattr(geoip, "_resolve_to_ip", fake_resolve)
    monkeypatch.setattr(geoip, "lookup_country", fake_lookup)

    await geoip.enrich_configs_geoip(configs, sleep=fake_sleep)

    assert looked_up == ["93.184.216.34"]
    assert waits == []
    assert [cfg.country for cfg in configs] == ["DE", "DE", "DE"]


async def test_enrich_configs_geoip_survives_a_failing_resolve(
    monkeypatch,
    caplog,
) -> None:
    """One unusable address must cost one config, not the whole batch.

    ``gather`` without ``return_exceptions`` re-raised the first error out of
    the stage ("GeoIP enrichment failed"), left every other config without a
    country and abandoned the sibling tasks as orphans.
    """
    caplog.set_level("WARNING")
    broken = Config("vless", "broken.example", 443, "u")
    good = Config("vless", "good.example", 443, "u")

    async def fake_resolve(host):
        if host == "broken.example":
            raise AttributeError("'NoneType' object has no attribute 'strip'")
        return "93.184.216.34"

    async def fake_lookup(ip, **_kwargs):
        return "DE"

    async def fake_sleep(_delay: float) -> None:
        return None

    monkeypatch.setattr(geoip, "_resolve_to_ip", fake_resolve)
    monkeypatch.setattr(geoip, "lookup_country", fake_lookup)

    await geoip.enrich_configs_geoip([broken, good], sleep=fake_sleep)

    assert good.country == "DE"
    assert broken.country is None
    assert "GeoIP address resolution failed for 1/2" in caplog.text


async def test_enrich_configs_geoip_survives_a_failing_lookup(
    monkeypatch,
    caplog,
) -> None:
    caplog.set_level("WARNING")
    configs = [Config("vless", "a.example", 443, "u")]

    async def fake_resolve(host):
        return "93.184.216.34"

    async def fake_lookup(ip, **_kwargs):
        raise RuntimeError("event loop is closed")

    async def fake_sleep(_delay: float) -> None:
        return None

    monkeypatch.setattr(geoip, "_resolve_to_ip", fake_resolve)
    monkeypatch.setattr(geoip, "lookup_country", fake_lookup)

    await geoip.enrich_configs_geoip(configs, sleep=fake_sleep)

    assert configs[0].country is None
    assert "GeoIP country lookup failed for 1/1" in caplog.text


# --- offline (mmdb) backend -------------------------------------------------


class _MMReader:
    def __init__(self, table: dict[str, dict] | None = None) -> None:
        self.table = table or {}
        self.closed = False

    def get(self, ip: str):
        return self.table.get(ip)

    def close(self) -> None:
        self.closed = True


class _MMResp:
    def __init__(
        self,
        status_code: int = 200,
        chunks: list[bytes] | None = None,
        headers: dict[str, str] | None = None,
    ):
        self.status_code = status_code
        self._chunks = list(chunks or [])
        self.headers = headers or {}
        # Mirrors httpx: a redirect needs 3xx AND a Location header.
        self.is_redirect = 300 <= status_code < 400 and bool(
            self.headers.get("location")
        )

    async def aiter_bytes(self, _n: int):
        for chunk in self._chunks:
            yield chunk


class _MMRespCM:
    def __init__(self, resp: _FakeResp) -> None:
        self._resp = resp

    async def __aenter__(self) -> _FakeResp:
        return self._resp

    async def __aexit__(self, *_exc) -> None:
        return None


class _MMClient:
    def __init__(self, resp: _FakeResp, follow_up: _FakeResp | None = None) -> None:
        self._resp = resp
        self._follow_up = follow_up
        self._calls = 0

    async def __aenter__(self) -> _MMClient:
        return self

    async def __aexit__(self, *_exc) -> None:
        return None

    def stream(self, _method: str, _url: str) -> _MMRespCM:
        if self._follow_up is not None and self._calls >= 1:
            self._calls += 1
            return _MMRespCM(self._follow_up)
        self._calls += 1
        return _MMRespCM(self._resp)


def _patch_mm_httpx(monkeypatch, resp: _FakeResp) -> None:
    # The download path now passes the same SSRF gate as every other fetch;
    # these tests exercise the download itself, not the gate.
    monkeypatch.setattr(geoip, "is_safe_public_url", _public_yes)
    monkeypatch.setattr(geoip.httpx, "AsyncClient", lambda **_kw: _MMClient(resp))


async def test_ensure_geoip_database_rejects_non_public_url(
    tmp_path, monkeypatch
) -> None:
    """The mmdb download is an outbound fetch and must pass the SSRF gate."""
    db = tmp_path / "db.mmdb"

    async def _public_no(url: str, *, timeout: float = 5.0) -> bool:
        return False

    monkeypatch.setattr(geoip, "is_safe_public_url", _public_no)
    _patch_mm_httpx(monkeypatch, _MMResp(chunks=[b"database-bytes"]))
    ok = await geoip.ensure_geoip_database(
        path=str(db), url="http://169.254.169.254/db.mmdb", sha256="00" * 32
    )
    assert ok is None
    assert not db.exists()


async def test_ensure_geoip_database_follows_gated_redirect(
    tmp_path, monkeypatch
) -> None:
    """GitHub release assets (the pinned URL shape) 302 onto a signed CDN url:
    the download must follow the redirect, with EVERY hop passing the SSRF
    gate (the old no-redirect fetch could never succeed there)."""
    import hashlib

    payload = b"database-bytes"
    sha = hashlib.sha256(payload).hexdigest()
    db = tmp_path / "db.mmdb"
    gated: list[str] = []

    async def _gate(url: str, *, timeout: float = 5.0) -> bool:
        gated.append(url)
        return True

    monkeypatch.setattr(geoip, "is_safe_public_url", _gate)
    redirect = _MMResp(
        status_code=302, headers={"location": "https://cdn.example/db.mmdb"}
    )
    final = _MMResp(chunks=[payload])
    monkeypatch.setattr(
        geoip.httpx, "AsyncClient", lambda **_kw: _MMClient(redirect, final)
    )
    ok = await geoip.ensure_geoip_database(
        path=str(db), url="https://example/db.mmdb", sha256=sha
    )
    assert ok is not None
    assert db.read_bytes() == payload
    assert gated == ["https://example/db.mmdb", "https://cdn.example/db.mmdb"]


async def test_ensure_geoip_database_refuses_https_to_http_redirect(
    tmp_path, monkeypatch
) -> None:
    """A server-controlled redirect must not downgrade TLS mid-download."""
    import hashlib

    db = tmp_path / "db.mmdb"
    payload = b"database-bytes"
    sha = hashlib.sha256(payload).hexdigest()

    async def _gate(url: str, *, timeout: float = 5.0) -> bool:
        return True

    monkeypatch.setattr(geoip, "is_safe_public_url", _gate)
    downgrade = _MMResp(
        status_code=302, headers={"location": "http://cdn.example/db.mmdb"}
    )
    monkeypatch.setattr(geoip.httpx, "AsyncClient", lambda **_kw: _MMClient(downgrade))
    ok = await geoip.ensure_geoip_database(
        path=str(db), url="https://example/db.mmdb", sha256=sha
    )
    assert ok is None
    assert not db.exists()


@pytest.mark.asyncio
async def test_geoip_sha256_pin_is_case_insensitive(tmp_path, monkeypatch) -> None:
    """A pin copied from `Get-FileHash` is UPPERCASE; a case-sensitive compare
    rejected the freshly downloaded database forever (only a warning), silently
    disabling the whole offline backend."""
    import hashlib

    payload = b"database-bytes"
    sha = hashlib.sha256(payload).hexdigest().upper()
    db = tmp_path / "db.mmdb"

    async def _gate(url: str, *, timeout: float = 5.0) -> bool:
        return True

    monkeypatch.setattr(geoip, "is_safe_public_url", _gate)
    final = _MMResp(chunks=[payload])
    monkeypatch.setattr(geoip.httpx, "AsyncClient", lambda **_kw: _MMClient(final))
    ok = await geoip.ensure_geoip_database(
        path=str(db), url="https://example/db.mmdb", sha256=sha
    )
    assert ok is not None
    assert db.read_bytes() == payload

    # The pre-existing-file path matches too (no download needed).
    assert geoip._file_sha256_matches(db, sha) is True


async def test_ensure_geoip_database_refuses_private_redirect_target(
    tmp_path, monkeypatch
) -> None:
    """A redirect may not move the fetch to a host the gate never checked."""
    db = tmp_path / "db.mmdb"

    async def _gate(url: str, *, timeout: float = 5.0) -> bool:
        return "169.254.169.254" not in url

    monkeypatch.setattr(geoip, "is_safe_public_url", _gate)
    redirect = _MMResp(
        status_code=302, headers={"location": "http://169.254.169.254/db.mmdb"}
    )
    monkeypatch.setattr(geoip.httpx, "AsyncClient", lambda **_kw: _MMClient(redirect))
    ok = await geoip.ensure_geoip_database(
        path=str(db), url="https://example/db.mmdb", sha256="00" * 32
    )
    assert ok is None
    assert not db.exists()


async def test_url_gate_caches_verdict_per_scheme_and_host(monkeypatch) -> None:
    """Every lookup re-checked the same API host — hundreds of DNS queries
    per run. The verdict must be asked once per (scheme, host)."""
    calls: list[str] = []

    async def _gate(url: str, *, timeout: float = 5.0) -> bool:
        calls.append(url)
        return True

    monkeypatch.setattr(geoip, "is_safe_public_url", _gate)
    geoip.clear_gate_verdict_cache()
    try:
        url = "http://gate.example/json/{ip}"
        assert await geoip._url_is_safe_public(url, timeout=1.0) is True
        assert await geoip._url_is_safe_public(url, timeout=1.0) is True
        assert len(calls) == 1
        # A different scheme is a different endpoint and re-checked.
        assert await geoip._url_is_safe_public("https://gate.example/x", timeout=1.0)
        assert len(calls) == 2
    finally:
        geoip.clear_gate_verdict_cache()


async def test_url_gate_rejects_hostless_url() -> None:
    assert await geoip._url_is_safe_public("http://", timeout=1.0) is False
    assert await geoip._url_is_safe_public("not a url", timeout=1.0) is False


async def test_ensure_geoip_database_rejects_unpinned_download(tmp_path) -> None:
    db = tmp_path / "db.mmdb"
    ok = await geoip.ensure_geoip_database(
        path=str(db), url="https://example/db.mmdb", sha256=None
    )
    assert ok is None
    assert not db.exists()


async def test_ensure_geoip_database_rejects_non_string_url(tmp_path) -> None:
    db = tmp_path / "db.mmdb"
    ok = await geoip.ensure_geoip_database(path=str(db), url=123, sha256="00" * 32)
    assert ok is None
    assert not db.exists()


async def test_ensure_geoip_database_accepts_existing_unpinned_file(tmp_path) -> None:
    db = tmp_path / "db.mmdb"
    db.write_bytes(b"data")
    ok = await geoip.ensure_geoip_database(path=str(db), url="", sha256=None)
    assert ok is not None


async def test_ensure_geoip_database_download_ok(tmp_path, monkeypatch) -> None:
    import hashlib

    payload = b"database-bytes"
    sha = hashlib.sha256(payload).hexdigest()
    db = tmp_path / "db.mmdb"
    _patch_mm_httpx(monkeypatch, _MMResp(chunks=[payload[:5], payload[5:]]))
    ok = await geoip.ensure_geoip_database(
        path=str(db), url="https://example/db.mmdb", sha256=sha
    )
    assert ok is not None
    assert db.read_bytes() == payload
    assert not (tmp_path / "db.mmdb.part").exists()


async def test_ensure_geoip_database_checksum_mismatch(tmp_path, monkeypatch) -> None:
    db = tmp_path / "db.mmdb"
    _patch_mm_httpx(monkeypatch, _MMResp(chunks=[b"not-the-pinned-bytes"]))
    ok = await geoip.ensure_geoip_database(
        path=str(db), url="https://example/db.mmdb", sha256="00" * 32
    )
    assert ok is None
    assert not db.exists()


async def test_ensure_geoip_database_rejects_oversize(tmp_path, monkeypatch) -> None:
    db = tmp_path / "db.mmdb"
    _patch_mm_httpx(monkeypatch, _MMResp(chunks=[b"x" * 64]))
    ok = await geoip.ensure_geoip_database(
        path=str(db), url="https://example/db.mmdb", sha256="00" * 32, max_bytes=16
    )
    assert ok is None
    assert not db.exists()


async def test_ensure_geoip_database_rejects_declared_oversize(
    tmp_path,
    monkeypatch,
) -> None:
    db = tmp_path / "db.mmdb"
    _patch_mm_httpx(
        monkeypatch,
        _MMResp(
            chunks=[b"x"],
            headers={"Content-Length": "17"},
        ),
    )
    ok = await geoip.ensure_geoip_database(
        path=str(db), url="https://example/db.mmdb", sha256="00" * 32, max_bytes=16
    )
    assert ok is None
    assert not db.exists()


async def test_ensure_geoip_database_http_error(tmp_path, monkeypatch) -> None:
    db = tmp_path / "db.mmdb"
    _patch_mm_httpx(monkeypatch, _MMResp(status_code=404, chunks=[]))
    ok = await geoip.ensure_geoip_database(
        path=str(db), url="https://example/db.mmdb", sha256="00" * 32
    )
    assert ok is None


def test_country_from_mmdb_record_shapes() -> None:
    assert geoip._country_from_mmdb_record({"country": {"iso_code": "de"}}) == "DE"
    assert (
        geoip._country_from_mmdb_record({"registered_country": {"iso_code": "US"}})
        == "US"
    )
    assert geoip._country_from_mmdb_record({"country": {"iso_code": "DEU"}}) is None
    assert geoip._country_from_mmdb_record(None) is None
    assert geoip._country_from_mmdb_record("junk") is None


async def test_offline_geoip_matches_api_for_unsupported_country() -> None:
    """Both backends must drop a code outside _SUPPORTED_CODES.

    The API path normalizes ``countryCode`` through ``normalize_country_code``;
    the offline path used to return any two-letter code verbatim, so a config
    geolocated in Norway (``NO``) got ``country="NO"`` and the write stage
    produced a ``subscription-NO.txt`` the country filter never sanctioned.
    """
    api_result = await geoip._country_from_response(
        _FakeResp(200, {"countryCode": "NO"}),
        "https://ip-api.com/json/8.8.8.8",
    )
    offline_result = geoip._country_from_mmdb_record({"country": {"iso_code": "NO"}})
    assert api_result is None
    assert offline_result is api_result


def test_country_from_mmdb_record_keeps_supported_codes() -> None:
    """Supported codes are still returned, uppercased, as before."""
    assert geoip._country_from_mmdb_record({"country": {"iso_code": "nl"}}) == "NL"
    assert (
        geoip._country_from_mmdb_record({"registered_country": {"iso_code": "US"}})
        == "US"
    )


@pytest.mark.parametrize("code", ["X", "123", "", None, 12, ["NL"]])
def test_country_from_mmdb_record_ignores_garbage(code: object) -> None:
    """Malformed iso_code values stay fail-soft to None."""
    assert geoip._country_from_mmdb_record({"country": {"iso_code": code}}) is None


async def test_enrich_configs_geoip_offline_groups_by_ip() -> None:
    first = Config("vless", "one.example", 443, "u")
    second = Config("vless", "two.example", 443, "u")
    third = Config("vless", "no-dns.example", 443, "u")

    async def fake_resolve(host):
        return {
            "one.example": "93.184.216.34",
            "two.example": "93.184.216.34",
            "no-dns.example": None,
        }.get(host)

    reader = _MMReader({"93.184.216.34": {"country": {"iso_code": "DE"}}})
    from unittest import mock

    with mock.patch.object(geoip, "_resolve_to_ip", fake_resolve):
        await geoip.enrich_configs_geoip_offline(
            [first, second, third],
            "unused.mmdb",
            reader_factory=lambda _path: reader,
        )

    assert first.country == "DE"
    assert second.country == "DE"
    assert third.country is None
    assert reader.closed


async def test_enrich_configs_geoip_offline_survives_bad_reader(tmp_path) -> None:
    cfg = Config("vless", "one.example", 443, "u")

    def _boom(_path: str):
        raise OSError("not an mmdb")

    await geoip.enrich_configs_geoip_offline(
        [cfg], str(tmp_path / "x.mmdb"), reader_factory=_boom
    )
    assert cfg.country is None


async def test_enrich_configs_geoip_offline_survives_bad_record(
    tmp_path, caplog
) -> None:
    """One exploding reader.get must not abandon the rest of the batch."""
    caplog.set_level("WARNING")
    first = Config("vless", "one.example", 443, "u")
    second = Config("vless", "two.example", 443, "u")

    async def fake_resolve(host):
        return {"one.example": "93.184.216.34", "two.example": "1.1.1.1"}.get(host)

    class _BoomReader:
        def get(self, ip: str):
            if ip == "93.184.216.34":
                raise ValueError("corrupt record")
            return {"country": {"iso_code": "US"}}

        def close(self) -> None:
            return None

    from unittest import mock

    with mock.patch.object(geoip, "_resolve_to_ip", fake_resolve):
        await geoip.enrich_configs_geoip_offline(
            [first, second],
            str(tmp_path / "x.mmdb"),
            reader_factory=lambda _path: _BoomReader(),
        )

    assert first.country is None
    assert second.country == "US"
    assert "GeoIP lookup failed for 93.184.216.34" in caplog.text


class TestLookupByteCap:
    """A response larger than the byte cap is discarded, not parsed."""

    def test_oversized_response_is_discarded(self, monkeypatch, caplog) -> None:
        import logging as _logging

        class _HugeResp:
            status_code = 200
            encoding = "utf-8"

            async def aiter_bytes(self):
                # One chunk just over the cap: read_limited_text must bail.
                yield b"x" * (geoip._API_RESPONSE_MAX_BYTES + 1)

        class _HugeClient:
            def __init__(self, *a, **kw):
                return None

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_exc):
                return False

            def stream(self, method: str, url: str):
                result = _HugeResp()

                class _Ctx:
                    async def __aenter__(self):
                        return result

                    async def __aexit__(self, *_exc):
                        return False

                return _Ctx()

        monkeypatch.setattr(
            "src.validators.geoip._url_is_safe_public",
            _public_yes,
        )
        monkeypatch.setattr(
            "src.validators.geoip.httpx.AsyncClient",
            _HugeClient,
        )
        caplog.set_level(_logging.WARNING)
        assert asyncio.run(geoip.lookup_country("8.8.8.8")) is None
        assert "byte cap" in caplog.text


class TestHttpsApiDefault:
    def test_module_default_is_https(self) -> None:
        assert geoip._DEFAULT_API_URL.startswith("https://")

    def test_403_warn_fires_once(self, monkeypatch, caplog) -> None:
        import logging as _logging

        geoip._403_state["warned"] = False
        monkeypatch.setattr(
            "src.validators.geoip.is_safe_public_url",
            _public_yes,
        )

        class _Forbidden:
            status_code = 403
            encoding = "utf-8"

            async def aiter_bytes(self):
                yield b""

        class _ForbiddenClient:
            def __init__(self, *a, **kw):
                return None

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_exc):
                return False

            def stream(self, method: str, url: str):
                result = _Forbidden()

                class _Ctx:
                    async def __aenter__(self):
                        return result

                    async def __aexit__(self, *_exc):
                        return False

                return _Ctx()

        monkeypatch.setattr(
            "src.validators.geoip.httpx.AsyncClient",
            _ForbiddenClient,
        )
        caplog.set_level(_logging.WARNING)
        assert asyncio.run(geoip.lookup_country("8.8.8.8")) is None
        assert asyncio.run(geoip.lookup_country("8.8.4.4")) is None
        warnings_403 = [r for r in caplog.records if "403" in r.getMessage()]
        assert len(warnings_403) == 1


def test_build_api_url_requires_https_and_rejects_credentials_and_bad_port() -> None:
    assert geoip._build_api_url("http://geo.example/{ip}", "8.8.8.8") is None
    assert geoip._build_api_url("https://user:pass@geo.example/{ip}", "8.8.8.8") is None
    assert geoip._build_api_url("https://geo.example:99999/{ip}", "8.8.8.8") is None
    assert geoip._build_api_url("https:///geo/{ip}", "8.8.8.8") is None
    assert geoip._build_api_url("https://geo.example/{ip}", "8.8.8.8") == (
        "https://geo.example/8.8.8.8"
    )


async def test_url_gate_cache_is_bounded(monkeypatch) -> None:
    calls: list[str] = []

    async def _gate(url: str, *, timeout: float = 5.0) -> bool:
        calls.append(url)
        return True

    monkeypatch.setattr(geoip, "is_safe_public_url", _gate)
    geoip.clear_gate_verdict_cache()
    try:
        for index in range(geoip._GATE_VERDICT_CACHE_MAX + 1):
            assert await geoip._url_is_safe_public(
                f"https://gate-{index}.example/{{ip}}", timeout=1.0
            )
    finally:
        geoip.clear_gate_verdict_cache()
    assert len(calls) == geoip._GATE_VERDICT_CACHE_MAX + 1


async def test_ensure_geoip_database_rejects_unsafe_path(tmp_path) -> None:
    path = tmp_path / ".." / "outside.mmdb"
    assert (
        await geoip.ensure_geoip_database(
            path=str(path), url="https://example/db.mmdb", sha256="00" * 32
        )
        is None
    )


@pytest.mark.parametrize(
    ("url", "max_bytes"),
    [
        ("https://example/db.mmdb", 0),
        ("https://[broken", 16),
        ("ftp://example/db.mmdb", 16),
        ("https:///db.mmdb", 16),
    ],
)
async def test_ensure_geoip_database_rejects_invalid_download_settings(
    tmp_path, url: str, max_bytes: int
) -> None:
    assert (
        await geoip.ensure_geoip_database(
            path=str(tmp_path / "db.mmdb"),
            url=url,
            sha256="00" * 32,
            max_bytes=max_bytes,
        )
        is None
    )


async def test_ensure_geoip_database_rejects_non_string_checksum(tmp_path) -> None:
    assert (
        await geoip.ensure_geoip_database(
            path=str(tmp_path / "db.mmdb"),
            url="https://example/db.mmdb",
            sha256=123,
        )
        is None
    )


async def test_ensure_geoip_database_refuses_unsafe_initial_hop(
    tmp_path, monkeypatch
) -> None:
    calls: list[str] = []

    async def _unsafe(url: str, *, timeout: float = 5.0) -> bool:
        calls.append(url)
        return False

    monkeypatch.setattr(geoip, "is_safe_public_url", _unsafe)
    monkeypatch.setattr(
        geoip.httpx,
        "AsyncClient",
        lambda **_kwargs: _MMClient(_MMResp(chunks=[b"data"])),
    )
    assert (
        await geoip.ensure_geoip_database(
            path=str(tmp_path / "db.mmdb"),
            url="https://example/db.mmdb",
            sha256="00" * 32,
        )
        is None
    )
    assert calls == ["https://example/db.mmdb"]


async def test_ensure_geoip_database_rejects_redirect_without_location(
    tmp_path, monkeypatch
) -> None:
    redirect = _MMResp(status_code=302)
    redirect.is_redirect = True

    async def _gate(url: str, *, timeout: float = 5.0) -> bool:
        return True

    monkeypatch.setattr(geoip, "is_safe_public_url", _gate)
    monkeypatch.setattr(
        geoip.httpx, "AsyncClient", lambda **_kwargs: _MMClient(redirect)
    )
    assert (
        await geoip.ensure_geoip_database(
            path=str(tmp_path / "db.mmdb"),
            url="https://example/db.mmdb",
            sha256="00" * 32,
        )
        is None
    )
    assert not (tmp_path / "db.mmdb").exists()


async def test_ensure_geoip_database_stops_after_redirect_budget(
    tmp_path, monkeypatch
) -> None:
    redirect = _MMResp(
        status_code=302,
        headers={"location": "https://cdn.example/db.mmdb"},
    )
    client = _MMClient(redirect)

    async def _gate(url: str, *, timeout: float = 5.0) -> bool:
        return True

    monkeypatch.setattr(geoip, "is_safe_public_url", _gate)
    monkeypatch.setattr(geoip.httpx, "AsyncClient", lambda **_kwargs: client)
    assert (
        await geoip.ensure_geoip_database(
            path=str(tmp_path / "db.mmdb"),
            url="https://example/db.mmdb",
            sha256="00" * 32,
        )
        is None
    )
    assert client._calls == geoip._MAX_DOWNLOAD_REDIRECTS + 1
    assert not (tmp_path / "db.mmdb").exists()


async def test_ensure_geoip_database_stream_failure_cleans_partial_file(
    tmp_path, monkeypatch
) -> None:
    class _BrokenStream(_MMResp):
        async def aiter_bytes(self, _n: int = 1):
            raise OSError("stream failed")
            yield b""

    monkeypatch.setattr(
        geoip,
        "is_safe_public_url",
        _public_yes,
    )
    monkeypatch.setattr(
        geoip.httpx,
        "AsyncClient",
        lambda **_kwargs: _MMClient(_BrokenStream(chunks=[b"data"])),
    )
    assert (
        await geoip.ensure_geoip_database(
            path=str(tmp_path / "db.mmdb"),
            url="https://example/db.mmdb",
            sha256="00" * 32,
        )
        is None
    )
    assert not (tmp_path / "db.mmdb").exists()
    assert not (tmp_path / "db.mmdb.part").exists()


async def test_ensure_geoip_database_uses_existing_pinned_file_without_download(
    tmp_path, monkeypatch
) -> None:
    import hashlib

    payload = b"already-valid"
    digest = hashlib.sha256(payload).hexdigest()
    db = tmp_path / "db.mmdb"
    db.write_bytes(payload)

    def _unexpected_client(**_kwargs: object) -> object:
        raise AssertionError("download must not start")

    monkeypatch.setattr(geoip.httpx, "AsyncClient", _unexpected_client)
    assert await geoip.ensure_geoip_database(
        path=str(db),
        url="https://example/new.mmdb",
        sha256=digest,
    ) == str(db)
    assert db.read_bytes() == payload


def test_open_mmdb_uses_maxmind_reader(monkeypatch) -> None:
    import maxminddb

    sentinel = object()
    monkeypatch.setattr(maxminddb, "open_database", lambda _path: sentinel)
    assert geoip._open_mmdb("database.mmdb") is sentinel


async def test_offline_geoip_empty_list_returns_without_opening_reader() -> None:
    assert await geoip.enrich_configs_geoip_offline([], "unused.mmdb") == []


async def test_offline_geoip_skips_records_without_country(monkeypatch) -> None:
    cfg = Config("vless", "one.example", 443, "u")

    async def _resolve(host: str) -> str:
        return "93.184.216.34"

    class _Reader:
        def get(self, _ip: str) -> None:
            return None

        def close(self) -> None:
            return None

    monkeypatch.setattr(geoip, "_resolve_to_ip", _resolve)
    await geoip.enrich_configs_geoip_offline(
        [cfg],
        "unused.mmdb",
        reader_factory=lambda _path: _Reader(),
    )
    assert cfg.country is None


async def test_enrich_rejects_invalid_budgets_fail_closed(monkeypatch, caplog) -> None:
    """Junk rate/concurrency fall back to defaults instead of raising."""
    import logging as _logging

    caplog.set_level(_logging.WARNING)
    cfg = Config("vless", "8.8.8.8", 443, "u")

    async def fake_resolve(host):
        return host

    async def fake_lookup(ip, **_kwargs):
        return None

    monkeypatch.setattr(geoip, "_resolve_to_ip", fake_resolve)
    monkeypatch.setattr(geoip, "lookup_country", fake_lookup)

    async def fake_sleep(_delay: float) -> None:
        return None

    for bad_rate in ("bad", None, True, 0, -5, float("nan"), float("inf")):
        await geoip.enrich_configs_geoip(
            [cfg],
            concurrency="bad",  # type: ignore[arg-type]
            requests_per_minute=bad_rate,  # type: ignore[arg-type]
            sleep=fake_sleep,
        )
    assert "Invalid GeoIP rate" in caplog.text
    assert "Invalid GeoIP concurrency" in caplog.text
    # The shared limiter still enforces the default budget afterwards.
    assert geoip._rate_limiter_state["limiter"] is not None
    assert geoip._rate_limiter_state["limiter"].interval == (
        60.0 / geoip._DEFAULT_REQUESTS_PER_MINUTE
    )


async def test_offline_enrich_rejects_invalid_concurrency(monkeypatch) -> None:
    """Offline DNS concurrency junk falls back to a single slot."""
    cfg = Config("vless", "one.example", 443, "u")

    async def _resolve(host: str) -> str:
        return "93.184.216.34"

    class _Reader:
        def get(self, _ip: str):
            return {"country": {"iso_code": "DE"}}

        def close(self) -> None:
            return None

    monkeypatch.setattr(geoip, "_resolve_to_ip", _resolve)
    await geoip.enrich_configs_geoip_offline(
        [cfg],
        "unused.mmdb",
        concurrency="bad",  # type: ignore[arg-type]
        reader_factory=lambda _path: _Reader(),
    )
    assert cfg.country == "DE"


async def test_enrich_rejects_nonfinite_online_concurrency(monkeypatch, caplog) -> None:
    """An infinite concurrency value must fall back instead of raising."""
    import logging as _logging

    caplog.set_level(_logging.WARNING)
    cfg = Config("vless", "8.8.8.8", 443, "u")

    async def fake_resolve(host):
        return host

    async def fake_lookup(ip, **_kwargs):
        return None

    async def fake_sleep(_delay: float) -> None:
        return None

    monkeypatch.setattr(geoip, "_resolve_to_ip", fake_resolve)
    monkeypatch.setattr(geoip, "lookup_country", fake_lookup)
    await geoip.enrich_configs_geoip(
        [cfg],
        concurrency=float("inf"),  # type: ignore[arg-type]
        requests_per_minute=40,
        sleep=fake_sleep,
    )
    assert cfg.country is None
    assert "Invalid GeoIP concurrency" in caplog.text


async def test_offline_enrich_rejects_nonfinite_concurrency(
    monkeypatch, caplog
) -> None:
    """The offline backend has the same total-input contract as the API path."""
    import logging as _logging

    caplog.set_level(_logging.WARNING)
    cfg = Config("vless", "one.example", 443, "u")

    async def _resolve(host: str) -> str:
        return "93.184.216.34"

    class _Reader:
        def get(self, _ip: str):
            return {"country": {"iso_code": "DE"}}

        def close(self) -> None:
            return None

    monkeypatch.setattr(geoip, "_resolve_to_ip", _resolve)
    await geoip.enrich_configs_geoip_offline(
        [cfg],
        "unused.mmdb",
        concurrency=float("inf"),  # type: ignore[arg-type]
        reader_factory=lambda _path: _Reader(),
    )
    assert cfg.country == "DE"
    assert "Invalid GeoIP concurrency" in caplog.text
