"""Tests for proxy pool fetching, parsing, and validation — 100% coverage."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

import src.validators.proxy_pool as proxy_pool_module
from src.validators.proxy_health import ProxyHealthHistory
from src.validators.proxy_pool import (
    _fetch_source,
    _is_public_ipv4,
    _normalize_proxy,
    _pin_public_target,
    _safe_source_url,
    fetch_proxy_candidates,
    load_proxy_pool,
    parse_proxy_candidates,
    proxy_connects,
    validate_proxy_candidates,
)

# ---------------------------------------------------------------------------
# _is_public_ipv4
# ---------------------------------------------------------------------------


def test_is_public_ipv4_valid() -> None:
    assert _is_public_ipv4("8.8.8.8") is True
    assert _is_public_ipv4("1.2.3.4") is True
    assert _is_public_ipv4("4.4.4.4") is True


def test_is_public_ipv4_private() -> None:
    assert _is_public_ipv4("192.168.1.1") is False
    assert _is_public_ipv4("10.0.0.1") is False
    assert _is_public_ipv4("172.16.0.1") is False


def test_is_public_ipv4_invalid() -> None:
    assert _is_public_ipv4("not-an-ip") is False
    assert _is_public_ipv4("") is False
    assert _is_public_ipv4("::1") is False  # IPv6


# ---------------------------------------------------------------------------
# _normalize_proxy
# ---------------------------------------------------------------------------


def test_normalize_proxy_valid() -> None:
    assert _normalize_proxy("1.2.3.4", "1080") == "socks5://1.2.3.4:1080"


def test_normalize_proxy_invalid_host() -> None:
    assert _normalize_proxy("192.168.1.1", "1080") is None
    assert _normalize_proxy("not-ip", "1080") is None


def test_normalize_proxy_bad_port() -> None:
    """Non-numeric port returns None."""
    assert _normalize_proxy("1.2.3.4", "not-a-port") is None


def test_normalize_proxy_port_out_of_range() -> None:
    """Port outside 1-65535 returns None."""
    assert _normalize_proxy("1.2.3.4", "0") is None
    assert _normalize_proxy("1.2.3.4", "65536") is None


# ---------------------------------------------------------------------------
# parse_proxy_candidates
# ---------------------------------------------------------------------------


def test_parse_proxy_candidates_empty_text() -> None:
    assert parse_proxy_candidates("") == []
    assert parse_proxy_candidates("   ") == []


def test_parse_proxy_candidates_no_matches() -> None:
    text = "this text has no proxy addresses"
    assert parse_proxy_candidates(text) == []


def test_parse_proxy_candidates_with_socks5_scheme() -> None:
    text = "socks5://1.2.3.4:1080"
    result = parse_proxy_candidates(text)
    assert result == ["socks5://1.2.3.4:1080"]


def test_parse_proxy_candidates_with_socks5h_scheme() -> None:
    text = "socks5h://1.2.3.4:1080"
    result = parse_proxy_candidates(text)
    assert result == ["socks5://1.2.3.4:1080"]


def test_parse_proxy_candidates_ip_port_only() -> None:
    """IP:port format without scheme is accepted."""
    text = "1.2.3.4:1080"
    result = parse_proxy_candidates(text)
    assert result == ["socks5://1.2.3.4:1080"]


def test_parse_proxy_candidates_ip_space_port() -> None:
    """IP space port format is accepted."""
    text = "1.2.3.4 1080"
    result = parse_proxy_candidates(text)
    assert result == ["socks5://1.2.3.4:1080"]


def test_parse_proxy_candidates_private_ip_skipped() -> None:
    text = "192.168.1.1:1080\n1.2.3.4:1080"
    result = parse_proxy_candidates(text)
    assert result == ["socks5://1.2.3.4:1080"]


def test_parse_proxy_candidates_dedup() -> None:
    text = "1.2.3.4:1080\n1.2.3.4:1080"
    result = parse_proxy_candidates(text)
    assert result == ["socks5://1.2.3.4:1080"]


def test_parse_proxy_candidates_mixed_lines() -> None:
    text = """# proxy list
1.2.3.4:1080
socks5://5.6.7.8:1080
# comment
9.10.11.12 3130"""
    result = parse_proxy_candidates(text)
    assert result == [
        "socks5://1.2.3.4:1080",
        "socks5://5.6.7.8:1080",
        "socks5://9.10.11.12:3130",
    ]


# ---------------------------------------------------------------------------
# _fetch_source
# ---------------------------------------------------------------------------


def _stream_client(
    responses: list[tuple[int, bytes, dict[str, str]]],
) -> AsyncMock:
    """Build an httpx.AsyncClient mock whose .stream() replays *responses*."""
    client = AsyncMock(spec=httpx.AsyncClient)
    calls = 0

    def stream(method: str, url: str, **kwargs: object) -> MagicMock:
        nonlocal calls
        status_code, body, headers = responses[min(calls, len(responses) - 1)]
        calls += 1
        response = MagicMock(spec=httpx.Response)
        response.status_code = status_code
        response.headers = headers

        async def aiter_bytes(chunk_size: int) -> AsyncIterator[bytes]:
            for start in range(0, len(body), chunk_size or 1):
                yield body[start : start + chunk_size]

        response.aiter_bytes = aiter_bytes
        ctx = MagicMock()
        ctx.__aenter__ = AsyncMock(return_value=response)
        ctx.__aexit__ = AsyncMock(return_value=False)
        return ctx

    client.stream = MagicMock(side_effect=stream)
    return client


@pytest.mark.asyncio
async def test_fetch_source_success(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fake_resolve(host: str) -> list[str]:
        return ["203.0.113.1"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    client = _stream_client([(200, b"1.2.3.4:1080", {})])

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text == "1.2.3.4:1080"
    client.stream.assert_called_once()


@pytest.mark.asyncio
async def test_fetch_source_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fake_resolve(host: str) -> list[str]:
        return ["203.0.113.1"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    client = AsyncMock(spec=httpx.AsyncClient)
    client.stream.side_effect = httpx.HTTPError("connection failed")

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text == ""


@pytest.mark.asyncio
async def test_fetch_source_non_200(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fake_resolve(host: str) -> list[str]:
        return ["203.0.113.1"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    client = _stream_client([(404, b"", {})])

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text == ""


@pytest.mark.asyncio
async def test_fetch_source_follows_safe_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A redirect to a hostname is resolved and pinned before following; the
    # connect goes to the approved address, not the (re-resolved) name.
    async def _fake_resolve(host: str) -> list[str]:
        return {
            "example.com": ["203.0.113.1"],
            "mirror.example.com": ["203.0.113.2"],
        }.get(host, [])

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    client = _stream_client(
        [
            (301, b"", {"location": "https://mirror.example.com/list.txt"}),
            (200, b"1.2.3.4:1080", {}),
        ],
    )

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text == "1.2.3.4:1080"
    # Second hop connects to the pinned, validated address (not the raw name).
    second_url = client.stream.call_args_list[1][0][1]
    assert second_url == "https://203.0.113.2/list.txt"
    # The original hostname is preserved via the Host header for virtual hosting.
    assert (
        client.stream.call_args_list[1].kwargs["headers"]["Host"]
        == "mirror.example.com"
    )


@pytest.mark.asyncio
async def test_fetch_source_refuses_internal_hostname_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A redirect to an internal hostname (resolved to a private IP) is refused.

    The pinning step resolves once and refuses when the name resolves to no
    public address, so the connect can never be aimed at an internal host.
    """

    async def _fake_resolve(host: str) -> list[str]:
        return [] if host == "intranet.corp.internal" else ["203.0.113.9"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    client = _stream_client(
        [(302, b"", {"location": "https://intranet.corp.internal/px.txt"})],
    )

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text == ""
    # Only the initial request was made — the internal hop was refused.
    assert client.stream.call_count == 1


@pytest.mark.asyncio
async def test_fetch_source_refuses_private_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _fake_resolve(host: str) -> list[str]:
        return ["203.0.113.1"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    client = _stream_client(
        [(302, b"", {"location": "http://169.254.169.254/latest/meta-data"})],
    )

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text == ""
    # Only the initial request was made — the private hop was refused.
    assert client.stream.call_count == 1


@pytest.mark.asyncio
async def test_fetch_source_refuses_https_downgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A https->http redirect is refused (no silent TLS downgrade)."""

    async def _fake_resolve(host: str) -> list[str]:
        return ["203.0.113.9"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    client = _stream_client(
        [(302, b"", {"location": "http://mirror.example.com/list.txt"})],
    )

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text == ""
    # Only the initial request was made — the downgrade was refused.
    assert client.stream.call_count == 1


@pytest.mark.asyncio
async def test_fetch_source_discards_oversized_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _fake_resolve(host: str) -> list[str]:
        return ["203.0.113.1"]

    # _fake_resolve must be applied first; the byte-cap override below uses
    # the same monkeypatch fixture and does not clobber it.
    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    monkeypatch.setattr(proxy_pool_module, "_MAX_SOURCE_BODY_BYTES", 10)
    # Two chunks of 64 KiB each: once the byte cap is exceeded the whole body
    # is discarded (None) — a truncated list would silently skew the pool.
    client = _stream_client([(200, b"a" * 65536 + b"b" * 65536, {})])

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text is None


@pytest.mark.asyncio
async def test_fetch_source_wall_clock_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A slow-drip stream must hit the overall deadline, not read-timeout forever.

    httpx restarts its read timer on every chunk; without a wall-clock budget
    one dripping source stalled sequential pool construction indefinitely.
    """
    import asyncio as _asyncio

    async def _fake_resolve(host: str) -> list[str]:
        return ["203.0.113.1"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    monkeypatch.setattr(proxy_pool_module, "_DOWNLOAD_BUDGET_FACTOR", 0.0)

    async def drip_forever(chunk_size: int):
        while True:
            yield b"x"
            await _asyncio.sleep(0.01)

    client = AsyncMock(spec=httpx.AsyncClient)
    response = MagicMock(spec=httpx.Response)
    response.status_code = 200
    response.headers = {}
    response.aiter_bytes = drip_forever
    ctx = MagicMock()
    ctx.__aenter__ = AsyncMock(return_value=response)
    ctx.__aexit__ = AsyncMock(return_value=False)
    client.stream = MagicMock(return_value=ctx)

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text is None


@pytest.mark.asyncio
async def test_fetch_source_redirect_without_location(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _fake_resolve(host: str) -> list[str]:
        return ["203.0.113.1"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    client = _stream_client([(301, b"", {})])

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text == ""
    assert client.stream.call_count == 1


# ---------------------------------------------------------------------------
# fetch_proxy_candidates
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fetch_proxy_candidates_empty_sources() -> None:
    result = await fetch_proxy_candidates([])
    assert result == []


@pytest.mark.asyncio
async def test_fetch_proxy_candidates_max_candidates_zero() -> None:
    result = await fetch_proxy_candidates(
        ["https://example.com/list.txt"], max_candidates=0
    )
    assert result == []


@pytest.mark.asyncio
async def test_fetch_proxy_candidates_with_mocked_source() -> None:
    with patch(
        "src.validators.proxy_pool._fetch_source", new_callable=AsyncMock
    ) as mock_fetch:
        mock_fetch.return_value = "1.2.3.4:1080\n5.6.7.8:1080"
        result = await fetch_proxy_candidates(
            ["https://example.com/list.txt"],
            max_candidates=10,
        )
        assert result == ["socks5://1.2.3.4:1080", "socks5://5.6.7.8:1080"]


@pytest.mark.asyncio
async def test_fetch_proxy_candidates_exception_on_fetch() -> None:
    with patch(
        "src.validators.proxy_pool._fetch_source", new_callable=AsyncMock
    ) as mock_fetch:
        mock_fetch.side_effect = Exception("unexpected error")
        result = await fetch_proxy_candidates(
            ["https://example.com/list.txt"],
            max_candidates=10,
        )
        assert result == []


@pytest.mark.asyncio
async def test_fetch_proxy_candidates_max_candidates_limit() -> None:
    text = "\n".join(f"{i}.{i}.{i}.{i}:1080" for i in range(1, 11))
    with patch(
        "src.validators.proxy_pool._fetch_source", new_callable=AsyncMock
    ) as mock_fetch:
        mock_fetch.return_value = text
        result = await fetch_proxy_candidates(
            ["https://example.com/list.txt"],
            max_candidates=3,
        )
        assert len(result) == 3


@pytest.mark.asyncio
async def test_fetch_proxy_candidates_max_per_source() -> None:
    text = "\n".join(f"{i}.{i}.{i}.{i}:1080" for i in range(1, 11))
    with patch(
        "src.validators.proxy_pool._fetch_source", new_callable=AsyncMock
    ) as mock_fetch:
        mock_fetch.return_value = text
        result = await fetch_proxy_candidates(
            ["https://example.com/list.txt"],
            max_candidates=10,
            max_candidates_per_source=3,
        )
        assert len(result) == 3


@pytest.mark.asyncio
async def test_fetch_proxy_candidates_dedup_across_sources() -> None:
    with patch(
        "src.validators.proxy_pool._fetch_source", new_callable=AsyncMock
    ) as mock_fetch:
        mock_fetch.return_value = "1.2.3.4:1080"
        result = await fetch_proxy_candidates(
            ["https://a.com/list.txt", "https://b.com/list.txt"],
            max_candidates=10,
        )
        assert result == ["socks5://1.2.3.4:1080"]


# ---------------------------------------------------------------------------
# proxy_connects
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_proxy_connects_success() -> None:
    with patch("python_socks.async_.asyncio.Proxy") as MockProxy:
        proxy_instance = MagicMock()
        MockProxy.from_url.return_value = proxy_instance
        mock_sock = MagicMock()
        proxy_instance.connect = AsyncMock(return_value=mock_sock)

        result = await proxy_connects("socks5://1.2.3.4:1080")
        assert result is True


@pytest.mark.asyncio
async def test_proxy_connects_failure() -> None:
    with patch("python_socks.async_.asyncio.Proxy") as MockProxy:
        proxy_instance = MagicMock()
        MockProxy.from_url.return_value = proxy_instance
        proxy_instance.connect = AsyncMock(side_effect=Exception("connection refused"))

        result = await proxy_connects("socks5://1.2.3.4:1080")
        assert result is False


# ---------------------------------------------------------------------------
# validate_proxy_candidates
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_validate_proxy_candidates_empty() -> None:
    result = await validate_proxy_candidates([])
    assert result == []


@pytest.mark.asyncio
async def test_validate_proxy_candidates_max_proxies_zero() -> None:
    result = await validate_proxy_candidates(["socks5://1.2.3.4:1080"], max_proxies=0)
    assert result == []


@pytest.mark.asyncio
async def test_validate_proxy_candidates_all_fail() -> None:
    with patch(
        "src.validators.proxy_pool.proxy_connects", new_callable=AsyncMock
    ) as mock_pc:
        mock_pc.return_value = False
        result = await validate_proxy_candidates(
            ["socks5://1.2.3.4:1080", "socks5://5.6.7.8:1080"],
            max_proxies=5,
        )
        assert result == []


@pytest.mark.asyncio
async def test_validate_proxy_candidates_some_pass() -> None:
    with patch(
        "src.validators.proxy_pool.proxy_connects", new_callable=AsyncMock
    ) as mock_pc:
        mock_pc.side_effect = [True, False, True]
        result = await validate_proxy_candidates(
            [
                "socks5://1.2.3.4:1080",
                "socks5://5.6.7.8:1080",
                "socks5://9.10.11.12:1080",
            ],
            max_proxies=5,
        )
        assert result == ["socks5://1.2.3.4:1080", "socks5://9.10.11.12:1080"]


@pytest.mark.asyncio
async def test_validate_proxy_candidates_with_history() -> None:
    history = ProxyHealthHistory()
    with patch(
        "src.validators.proxy_pool.proxy_connects", new_callable=AsyncMock
    ) as mock_pc:
        mock_pc.return_value = True
        result = await validate_proxy_candidates(
            ["socks5://1.2.3.4:1080"],
            max_proxies=5,
            history=history,
        )
        assert result == ["socks5://1.2.3.4:1080"]
        assert "socks5://1.2.3.4:1080" in history.records


@pytest.mark.asyncio
async def test_validate_proxy_candidates_max_proxies_reached() -> None:
    with patch(
        "src.validators.proxy_pool.proxy_connects", new_callable=AsyncMock
    ) as mock_pc:
        mock_pc.return_value = True
        result = await validate_proxy_candidates(
            [
                "socks5://1.2.3.4:1080",
                "socks5://5.6.7.8:1080",
                "socks5://9.10.11.12:1080",
            ],
            max_proxies=2,
        )
        assert len(result) == 2


# ---------------------------------------------------------------------------
# load_proxy_pool
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_load_proxy_pool_no_candidates() -> None:
    with patch(
        "src.validators.proxy_pool.fetch_proxy_candidates",
        new_callable=AsyncMock,
    ) as mock_fetch:
        mock_fetch.return_value = []
        result = await load_proxy_pool(sources=["https://example.com/list.txt"])
        assert result == []


@pytest.mark.asyncio
async def test_load_proxy_pool_unvalidated() -> None:
    with patch(
        "src.validators.proxy_pool.fetch_proxy_candidates",
        new_callable=AsyncMock,
    ) as mock_fetch:
        mock_fetch.return_value = [
            "socks5://1.2.3.4:1080",
            "socks5://5.6.7.8:1080",
        ]
        result = await load_proxy_pool(
            sources=["https://example.com/list.txt"],
            validate=False,
            max_proxies=1,
        )
        assert result == ["socks5://1.2.3.4:1080"]


@pytest.mark.asyncio
async def test_load_proxy_pool_validated() -> None:
    with (
        patch(
            "src.validators.proxy_pool.fetch_proxy_candidates",
            new_callable=AsyncMock,
        ) as mock_fetch,
        patch(
            "src.validators.proxy_pool.validate_proxy_candidates",
            new_callable=AsyncMock,
        ) as mock_validate,
    ):
        mock_fetch.return_value = [
            "socks5://1.2.3.4:1080",
            "socks5://5.6.7.8:1080",
        ]
        mock_validate.return_value = ["socks5://1.2.3.4:1080"]
        result = await load_proxy_pool(
            sources=["https://example.com/list.txt"],
            validate=True,
        )
        assert result == ["socks5://1.2.3.4:1080"]


@pytest.mark.asyncio
async def test_load_proxy_pool_with_history() -> None:
    history = ProxyHealthHistory()
    history.record("socks5://5.6.7.8:1080", True, latency_ms=50)
    with (
        patch(
            "src.validators.proxy_pool.fetch_proxy_candidates",
            new_callable=AsyncMock,
        ) as mock_fetch,
        patch(
            "src.validators.proxy_pool.validate_proxy_candidates",
            new_callable=AsyncMock,
        ) as mock_validate,
    ):
        mock_fetch.return_value = [
            "socks5://1.2.3.4:1080",
            "socks5://5.6.7.8:1080",
        ]
        mock_validate.return_value = ["socks5://1.2.3.4:1080", "socks5://5.6.7.8:1080"]
        result = await load_proxy_pool(
            sources=["https://example.com/list.txt"],
            validate=True,
            history=history,
        )
        # After validation, should be ranked - 5.6.7.8 has good history
        assert "socks5://5.6.7.8:1080" in result
        assert "socks5://1.2.3.4:1080" in result


@pytest.mark.asyncio
async def test_load_proxy_pool_min_proxies_readds_rank_dropped() -> None:
    """Validated proxies dropped by ranking re-enter when below min_proxies."""
    history = ProxyHealthHistory(ban_after_consecutive_failures=3, ban_seconds=3600.0)
    for _ in range(3):
        history.record("socks5://1.2.3.4:1080", False)
    # Ban it so rank() drops it after it "passes" validation.
    history.record("socks5://1.2.3.4:1080", False, latency_ms=None)
    validated = ["socks5://1.2.3.4:1080", "socks5://5.6.7.8:1080"]
    with (
        patch(
            "src.validators.proxy_pool.fetch_proxy_candidates",
            new_callable=AsyncMock,
        ) as mock_fetch,
        patch(
            "src.validators.proxy_pool.validate_proxy_candidates",
            new_callable=AsyncMock,
        ) as mock_validate,
    ):
        mock_fetch.return_value = list(validated)
        mock_validate.return_value = list(validated)
        result = await load_proxy_pool(
            sources=["https://example.com/list.txt"],
            validate=True,
            history=history,
            min_proxies=2,
            max_proxies=10,
        )
    assert "socks5://1.2.3.4:1080" in result
    assert "socks5://5.6.7.8:1080" in result


# ---------------------------------------------------------------------------
# validate_proxy_candidates — cancellation edge cases
# (coverage for lines 196, 227: done_event race + task cancellation)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_validate_candidates_cancels_remaining_tasks() -> None:
    """When max_proxies is reached early, remaining tasks hit done_event or get cancelled."""
    connect_count = 0

    async def _delayed_connect(proxy_url: str, **kwargs: object) -> bool:
        nonlocal connect_count
        connect_count += 1
        if connect_count == 1:
            # First task yields so other tasks can start and queue up
            await asyncio.sleep(0)
        return True

    with patch(
        "src.validators.proxy_pool.proxy_connects",
        side_effect=_delayed_connect,
    ):
        result = await validate_proxy_candidates(
            [f"socks5://{i}.{i}.{i}.{i}:1080" for i in range(1, 6)],
            max_proxies=1,
            concurrency=1,
        )
        assert len(result) == 1


# ---------------------------------------------------------------------------
# parse_proxy_candidates — edge: already-seen proxy skipped in second source
# (coverage for line 128: "if proxy in seen")
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fetch_proxy_candidates_duplicate_in_second_source() -> None:
    """When the same proxy appears in a second source, it's skipped (seen set)."""
    side_effect = ["1.2.3.4:1080", "1.2.3.4:1080"]
    with patch(
        "src.validators.proxy_pool._fetch_source", new_callable=AsyncMock
    ) as mock_fetch:
        mock_fetch.side_effect = side_effect
        result = await fetch_proxy_candidates(
            ["https://a.com/list.txt", "https://b.com/list.txt"],
            max_candidates=10,
        )
        assert result == ["socks5://1.2.3.4:1080"]


@pytest.mark.asyncio
async def test_load_proxy_pool_skips_banned_candidates_before_probing() -> None:
    """Banned proxies must never reach the self-check.

    Ranking after validation cannot drop them: a proxy only reaches the ranked
    list by passing the check, and passing resets ``consecutive_failures``. So
    every dead proxy was re-probed at full cost, run after run, while the
    settings promise "banned/dead proxies are skipped on the next run".
    """
    history = ProxyHealthHistory(ban_after_consecutive_failures=3)
    for _ in range(3):
        history.record("socks5://1.2.3.4:1080", False)
    history.record("socks5://5.6.7.8:1080", True, latency_ms=50)
    probed: list[list[str]] = []

    async def _fake_validate(proxies: list[str], **_kwargs: object) -> list[str]:
        probed.append(list(proxies))
        return list(proxies)

    with (
        patch(
            "src.validators.proxy_pool.fetch_proxy_candidates",
            new_callable=AsyncMock,
        ) as mock_fetch,
        patch(
            "src.validators.proxy_pool.validate_proxy_candidates",
            new=_fake_validate,
        ),
    ):
        mock_fetch.return_value = [
            "socks5://1.2.3.4:1080",
            "socks5://5.6.7.8:1080",
        ]
        result = await load_proxy_pool(
            sources=["https://example.com/list.txt"],
            validate=True,
            history=history,
        )

    assert probed == [["socks5://5.6.7.8:1080"]]
    assert result == ["socks5://5.6.7.8:1080"]


@pytest.mark.asyncio
async def test_load_proxy_pool_keeps_candidates_when_all_are_banned(caplog) -> None:
    """A history that bans everything must not leave the run without a pool."""
    caplog.set_level("WARNING")
    history = ProxyHealthHistory(ban_after_consecutive_failures=1)
    history.record("socks5://1.2.3.4:1080", False)
    probed: list[list[str]] = []

    async def _fake_validate(proxies: list[str], **_kwargs: object) -> list[str]:
        probed.append(list(proxies))
        # What the real self-check does for a proxy that answers.
        for proxy in proxies:
            history.record(proxy, True, latency_ms=50)
        return list(proxies)

    with (
        patch(
            "src.validators.proxy_pool.fetch_proxy_candidates",
            new_callable=AsyncMock,
        ) as mock_fetch,
        patch(
            "src.validators.proxy_pool.validate_proxy_candidates",
            new=_fake_validate,
        ),
    ):
        mock_fetch.return_value = ["socks5://1.2.3.4:1080"]
        result = await load_proxy_pool(
            sources=["https://example.com/list.txt"],
            validate=True,
            history=history,
        )

    assert probed == [["socks5://1.2.3.4:1080"]]
    assert result == ["socks5://1.2.3.4:1080"]
    assert "rejects all 1 candidate(s)" in caplog.text


# --- failover probe targets & network diversity ------------------------------


async def test_proxy_connects_fails_over_to_extra_target(monkeypatch) -> None:
    """A proxy that cannot reach GitHub still passes via gstatic."""
    from src.validators import proxy_pool

    attempted: list[str] = []

    class _Sock:
        def close(self) -> None:
            return None

    def _proxy_from_url(_url: str):
        class _Proxy:
            async def connect(self, *, dest_host, dest_port, timeout=1.0):
                attempted.append(dest_host)
                if dest_host == "api.github.com":
                    raise OSError("filtered")
                return _Sock()

        return _Proxy()

    import python_socks.async_.asyncio as psi

    monkeypatch.setattr(
        psi, "Proxy", type("P", (), {"from_url": staticmethod(_proxy_from_url)})
    )
    monkeypatch.setattr(
        "sys.modules",
        {**__import__("sys").modules},
    )
    ok = await proxy_pool.proxy_connects(
        "socks5://1.2.3.4:1080",
        extra_probe_targets=[("www.gstatic.com", 443)],
    )
    assert ok is True
    assert attempted == ["api.github.com", "www.gstatic.com"]


async def test_proxy_connects_all_targets_dead(monkeypatch) -> None:
    from src.validators import proxy_pool

    class _Nope:
        async def connect(self, **_kw):
            raise OSError("dead")

    import python_socks.async_.asyncio as psi

    monkeypatch.setattr(
        psi.Proxy,
        "from_url",
        staticmethod(lambda _url: _Nope()),
    )
    ok = await proxy_pool.proxy_connects(
        "socks5://1.2.3.4:1080",
        extra_probe_targets=[("www.gstatic.com", 443)],
    )
    assert ok is False


def test_count_proxy_networks_groups_by_prefix16() -> None:
    from src.validators.proxy_pool import count_proxy_networks

    urls = [
        "socks5://10.1.1.1:1080",
        "socks5://10.1.9.9:1080",  # same /16
        "socks5://10.2.0.1:1080",  # different /16
        "socks5://proxy.example:1080",  # hostname — its own bucket
        "socks5://[2001:db8:1::1]:1080",
        "socks5://[2001:db8:1::2]:1080",  # same /48
    ]
    assert count_proxy_networks(urls) == 4
    assert count_proxy_networks([]) == 0


def test_count_proxy_networks_skips_unparsable_urls() -> None:
    """A URL without a hostname contributes no network bucket."""
    from src.validators.proxy_pool import count_proxy_networks

    assert count_proxy_networks(["garbage-url"]) == 0
    assert count_proxy_networks(["garbage-url", "socks5://1.2.3.4:1080"]) == 1


# ---------------------------------------------------------------------------
# _safe_source_url / _pin_public_target — URL vetting edge cases
# ---------------------------------------------------------------------------


def test_safe_source_url_rejects_malformed_url() -> None:
    """A urlsplit() ValueError (invalid IPv6 literal) fails closed to None."""
    assert _safe_source_url("http://[::1") is None


def test_safe_source_url_rejects_unknown_scheme_and_empty_host() -> None:
    assert _safe_source_url("ftp://example.com/list.txt") is None
    assert _safe_source_url("https:///no-host") is None


async def test_pin_public_target_rebuilds_userinfo(monkeypatch) -> None:
    """Percent-encoded credentials ride along untouched (no re-quoting).

    Re-quoting turned "p%40ss" into "p%2540ss" and the proxy refused the auth
    it had originally given, so the raw urlsplit values are rebuilt as-is.
    """

    async def _fake_resolve(host: str) -> list[str]:
        return ["203.0.113.1", "203.0.113.2"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)

    pinned = await _pin_public_target("https://user:secret@example.com/list.txt")
    assert pinned is not None
    assert pinned.connect_urls == (
        "https://user:secret@203.0.113.1/list.txt",
        "https://user:secret@203.0.113.2/list.txt",
    )
    assert pinned.host_header == "example.com"
    assert pinned.extensions == {"sni_hostname": "example.com"}
    # The pool in the shared client is keyed on the rewritten origin (the
    # address), so a hostname request has to be told not to reuse a connection:
    # otherwise the next hostname on the same address rides this one's verified
    # TLS session and its own certificate is never checked.
    assert pinned.reuse_headers == {"Connection": "close"}
    assert pinned.logical_url == "https://user:secret@example.com/list.txt"

    # Username without password keeps the bare "user@" authority.
    token = await _pin_public_target("https://token@example.com/list.txt")
    assert token is not None
    assert token.connect_urls[0] == "https://token@203.0.113.1/list.txt"


async def test_pin_public_target_keeps_the_pool_for_an_ip_literal_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An IP host has no name to protect, so no close is added."""

    async def _fake_resolve(_host: str) -> list[str]:
        return ["203.0.113.1"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    pinned = await _pin_public_target("https://203.0.113.1/list.txt")
    assert pinned is not None
    assert pinned.reuse_headers == {}


# ---------------------------------------------------------------------------
# _fetch_source — connect-failure retry and redirect-hop budget
# ---------------------------------------------------------------------------


async def test_fetch_source_connect_failure_on_every_pinned_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every pinned address refused -> logged, empty string, no exception."""

    async def _fake_resolve(host: str) -> list[str]:
        return ["203.0.113.1", "203.0.113.2"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    client = AsyncMock(spec=httpx.AsyncClient)
    client.stream = MagicMock(
        side_effect=[httpx.ConnectError("refused"), httpx.ConnectTimeout("slow")]
    )

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text == ""
    assert client.stream.call_count == 2


async def test_fetch_source_exceeds_redirect_hops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A redirect loop is cut off after the hop budget and yields no body."""

    async def _fake_resolve(host: str) -> list[str]:
        return ["203.0.113.9"]

    monkeypatch.setattr(proxy_pool_module, "resolve_global_ips", _fake_resolve)
    # The mock replays the same 301 for every hop -> the loop runs out.
    client = _stream_client(
        [(301, b"", {"location": "https://example.com/list.txt"})],
    )

    text = await _fetch_source(client, "https://example.com/proxies.txt")
    assert text == ""
    assert client.stream.call_count == proxy_pool_module._MAX_REDIRECT_HOPS + 1


async def test_fetch_proxy_candidates_skips_source_returning_no_text() -> None:
    """An empty/oversized source body skips that source, not the whole sweep."""
    with patch(
        "src.validators.proxy_pool._fetch_source", new_callable=AsyncMock
    ) as mock_fetch:
        mock_fetch.side_effect = [None, "", "1.2.3.4:1080"]
        result = await fetch_proxy_candidates(
            ["https://a.com/l.txt", "https://b.com/l.txt", "https://c.com/l.txt"],
            max_candidates=10,
        )
        assert result == ["socks5://1.2.3.4:1080"]


# ---------------------------------------------------------------------------
# validate_proxy_candidates — done_event bookkeeping race
# ---------------------------------------------------------------------------


async def test_validate_candidates_sets_event_when_watcher_finishes_early(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A watcher that completes without the event must not leave it unset.

    ``done_task`` (waiting on ``done_event``) can be finished without the
    event being set; the defensive set keeps the bookkeeping consistent
    instead of leaving workers waiting on a never-set event.
    """

    class _InstantEvent(asyncio.Event):
        async def wait(self) -> bool:
            return True

    monkeypatch.setattr(asyncio, "Event", _InstantEvent)

    with patch(
        "src.validators.proxy_pool.proxy_connects", new_callable=AsyncMock
    ) as mock_pc:
        mock_pc.return_value = True
        result = await validate_proxy_candidates(
            ["socks5://1.2.3.4:1080", "socks5://5.6.7.8:1080"],
            max_proxies=5,
        )
    assert result == ["socks5://1.2.3.4:1080", "socks5://5.6.7.8:1080"]
    assert mock_pc.await_count == 2


def test_parse_proxy_candidates_rejects_embedded_garbage() -> None:
    """An unanchored regex minted pool candidates out of junk lines."""
    text = "token=1.2.3.4:8080&x=1\nuser:pass@5.6.7.8:1080"
    assert parse_proxy_candidates(text) == []


def test_parse_proxy_candidates_allows_trailing_comment() -> None:
    text = "1.2.3.4:1080 # fast exit\nsocks5://5.6.7.8:1080"
    assert parse_proxy_candidates(text) == [
        "socks5://1.2.3.4:1080",
        "socks5://5.6.7.8:1080",
    ]
