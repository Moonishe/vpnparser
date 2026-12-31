"""Health cache recovery, probe failover, and shutdown during early stop."""

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
import python_socks

from src.parsers.base import Config
from src.validators import proxy_pool, singbox_probe, xray_probe
from src.validators.proxy_health import ProxyHealthHistory

_PROXY = "socks5://proxy.test:1080"


def test_corrupt_latency_is_dropped_without_discarding_other_samples(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "history.json"
    path.write_text(
        json.dumps(
            {
                _PROXY: {"latency_ms": [20, 10**400, 40]},
                "socks5://other.test:1080": {"recent_results": "true"},
            }
        ),
        encoding="utf-8",
    )
    history = ProxyHealthHistory.load(path)
    assert list(history.records) == [_PROXY]
    assert history.average_latency(_PROXY) == 30


@pytest.mark.parametrize("window", [None, "invalid", float("inf")])
@pytest.mark.parametrize("existing", [True, False])
def test_invalid_history_window_also_falls_back_for_new_samples(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, window: object, existing: bool
) -> None:
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "history.json"
    if existing:
        path.write_text(json.dumps({_PROXY: {"latency_ms": [10]}}), encoding="utf-8")
    history = ProxyHealthHistory.load(path, window=window)
    assert history.window == ProxyHealthHistory().window
    assert history.average_latency(_PROXY) == (10 if existing else None)
    for latency in range(1, history.window + 2):
        history.record(_PROXY, True, latency)
    assert history.records[_PROXY]["latency_ms"] == list(range(2, history.window + 2))


def test_history_masks_invalid_port_and_ignores_blank_proxy() -> None:
    history = ProxyHealthHistory()
    history.record("   ", True)
    history.record("client:password@proxy.test:invalid", False)
    assert list(history.records) == ["//***@proxy.test:invalid"]


def test_unrepresentable_in_memory_latency_has_no_average() -> None:
    history = ProxyHealthHistory({_PROXY: {"latency_ms": [10**400]}})
    assert history.average_latency(_PROXY) is None


@pytest.mark.parametrize(
    "parsed",
    [
        (),
        (SimpleNamespace(name="UNKNOWN"), "proxy.test", 1080, "", ""),
        (SimpleNamespace(name="SOCKS5"), "proxy.test", None, "", ""),
    ],
)
def test_unusable_parser_result_is_not_a_dial_target(
    monkeypatch: pytest.MonkeyPatch, parsed: tuple[object, ...]
) -> None:
    monkeypatch.setattr(python_socks, "parse_proxy_url", lambda url: parsed)
    assert not proxy_pool.proxy_url_is_usable(_PROXY)


@pytest.mark.asyncio
async def test_ordinary_https_probe_retries_next_address_on_connect_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    addresses = ["192.0.2.1", "192.0.2.2"]
    monkeypatch.setattr(
        xray_probe, "_validated_probe_addresses", AsyncMock(return_value=addresses)
    )
    reader = asyncio.StreamReader()
    reader.feed_data(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    reader.feed_eof()
    writer = MagicMock(spec=asyncio.StreamWriter)
    connect = AsyncMock(side_effect=[TimeoutError(), (reader, writer)])
    monkeypatch.setattr(asyncio, "open_connection", connect)
    result = await xray_probe._https_probe_response_body(
        probe_url="https://probe.test/",
        timeout=5,
        socks_port=None,
        proxy_url=None,
        verify_tls=True,
    )
    assert result == (200, "ok")
    assert [call.args[0] for call in connect.await_args_list] == addresses
    writer.wait_closed.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("engine", ["xray", "singbox", "pool"])
async def test_shutdown_during_early_stop_allows_async_cleanup_to_finish(
    monkeypatch: pytest.MonkeyPatch, engine: str
) -> None:
    """A second cancellation must not interrupt an already running child cleanup."""
    entered = asyncio.Event()
    cleaned = asyncio.Event()
    protocol = "hysteria2" if engine == "singbox" else "vless"
    configs = [Config(protocol, "93.184.216.34", 443, key) for key in ("slow", "fast")]

    async def probe(target: Config | str, **kwargs: object) -> float:
        if target is configs[0] or target == _PROXY:
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                # Simulate shutdown once the cap has already cancelled this worker.
                stage.cancel()
                await asyncio.sleep(0)
                cleaned.set()
        await entered.wait()
        return 1.0

    if engine == "pool":
        monkeypatch.setattr(proxy_pool, "proxy_connects", probe)
        run = proxy_pool.validate_proxy_candidates(
            [_PROXY, "socks5://other.test:1080"], max_proxies=1
        )
    elif engine == "xray":
        monkeypatch.setattr(xray_probe, "xray_probe_check", probe)
        run = xray_probe.validate_configs_xray(configs, xray_path="/x", max_alive=1)
    else:
        monkeypatch.setattr(singbox_probe, "singbox_probe_check", probe)
        run = singbox_probe.validate_configs_singbox(
            configs, singbox_path="/x", max_alive=1
        )
    stage = asyncio.create_task(run)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(stage, timeout=10)
    assert cleaned.is_set()
