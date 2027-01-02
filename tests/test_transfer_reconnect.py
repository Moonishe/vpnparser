"""Batch verdicts when a complete tunnel attempt times out."""

from collections.abc import Awaitable, Callable
from functools import partial
from unittest.mock import AsyncMock

import pytest

from src.parsers.base import Config
from src.validators import singbox_probe, xray_probe
from src.validators.transfer_probe import TRANSFER_FALLBACK_URL, TRANSFER_PROBE_URL
from src.validators.xray_probe import (
    _NoVerdictError,
    _ProbeTimeoutError,
    _TransferReconnectError,
)

_RECONNECT = "https://www.gstatic.com/generate_204"
_TRANSFER = [TRANSFER_PROBE_URL, _RECONNECT]
_REGULAR = ["https://cp.cloudflare.com/generate_204", _RECONNECT]
_Batch = tuple[Config, Callable[..., Awaitable[list[Config]]], AsyncMock]


@pytest.fixture(params=["xray", "singbox"])
def batch(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> _Batch:
    attempt = AsyncMock()
    if request.param == "xray":
        engine = xray_probe
        cfg = Config("vless", "93.184.216.34", 443, "test")
        validate = partial(engine.validate_configs_xray, xray_path="/unused")
    else:
        engine = singbox_probe
        cfg = Config("hysteria2", "93.184.216.34", 443, "test")
        validate = partial(engine.validate_configs_singbox, singbox_path="/unused")
    monkeypatch.setattr(engine, "filter_public_configs", AsyncMock(return_value=[cfg]))
    monkeypatch.setattr(engine, f"{request.param}_probe_check", attempt)
    return cfg, validate, attempt


@pytest.mark.parametrize(
    ("targets", "outcomes", "expected"),
    [
        (_TRANSFER, [0.1, 0.2], True),
        (_TRANSFER, [None, 0.1, 0.2], True),
        (_TRANSFER, [_ProbeTimeoutError, 0.1, 0.2], True),
        (_TRANSFER, [0.1, _ProbeTimeoutError, 0.2], True),
        (_TRANSFER, [_ProbeTimeoutError, _ProbeTimeoutError], None),
        (_TRANSFER, [_ProbeTimeoutError, None], None),
        (_TRANSFER, [None, _ProbeTimeoutError], None),
        (_TRANSFER, [None, None], False),
        (_TRANSFER, [_TransferReconnectError, 0.1, 0.2], True),
        (_TRANSFER, [0.1, _TransferReconnectError, 0.2], True),
        (_TRANSFER, [_TransferReconnectError, _TransferReconnectError], None),
        (_TRANSFER, [_TransferReconnectError, None], None),
        (_TRANSFER, [None, _TransferReconnectError], None),
        (_TRANSFER, [None, 0.1, _TransferReconnectError], None),
        (_TRANSFER, [_NoVerdictError], None),
        # A stalled probe is retried inside the existing attempt budget on
        # ordinary targets too, without switching to the transfer fallback.
        (_REGULAR, [_ProbeTimeoutError, 0.1, 0.2], True),
        (_REGULAR, [_ProbeTimeoutError, _ProbeTimeoutError], None),
    ],
)
async def test_transfer_retry_verdict(
    batch: _Batch,
    targets: list[str],
    outcomes: list[object],
    expected: bool | None,
) -> None:
    cfg, validate, attempt = batch
    original = targets.copy()
    attempt.side_effect = outcomes
    alive = await validate(
        [cfg],
        probe_urls=targets,
        min_probe_successes=2,
        attempts_per_config=3,
        min_attempt_successes=2,
        probe_via_proxies=False,
    )
    assert attempt.await_count == len(outcomes)
    assert targets == original
    for index, call in enumerate(attempt.await_args_list):
        retry = targets == _TRANSFER and any(
            result is None or result is _ProbeTimeoutError
            for result in outcomes[:index]
        )
        expected_urls = [TRANSFER_FALLBACK_URL, _RECONNECT] if retry else original
        assert call.kwargs["probe_urls"] == expected_urls
        assert call.kwargs["min_probe_successes"] == 2
        assert call.kwargs["dial_proxy_url"] is None
    assert alive == ([cfg] if expected else [])
    assert cfg.is_alive is expected
    assert cfg.xray_was_checked is (expected is not None)
    if expected:
        assert cfg.xray_attempt_successes == 2
        assert cfg.xray_attempts_per_config == 3


@pytest.mark.parametrize("failure", [None, _ProbeTimeoutError])
async def test_transfer_retries_primary_after_fallback_fails(
    batch: _Batch, failure: object
) -> None:
    cfg, validate, attempt = batch
    attempt.side_effect = [failure, failure, 0.1, 0.2]

    alive = await validate(
        [cfg],
        probe_urls=_TRANSFER,
        min_probe_successes=2,
        attempts_per_config=4,
        min_attempt_successes=2,
        probe_via_proxies=False,
    )

    assert [call.kwargs["probe_urls"] for call in attempt.await_args_list] == [
        _TRANSFER,
        [TRANSFER_FALLBACK_URL, _RECONNECT],
        _TRANSFER,
        _TRANSFER,
    ]
    assert alive == [cfg]
    assert cfg.xray_attempt_successes == 2
