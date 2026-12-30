"""Regressions for the 2026-11-05 audit findings confirmed by Kimi k3.1 pro.

Each test names the production change that would make it pass. Written before
the fixes (RED), then the production code is changed minimally (GREEN).
"""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx
import pytest

from src.aggregator.output import _cap_vmess_ps, published_link
from src.parsers.base import Config, _strip_link_tail
from src.publisher.github import GitHubPublisher, GitHubPublishError
from src.scheduler.stats_history import run_stats_entry
from src.validators.xray_probe import _http_status_code

# ---------------------------------------------------------------------------
# 1. xray_probe._http_status_code: a truncated status line is not a status.
# ---------------------------------------------------------------------------


def test_truncated_http_status_line_is_not_a_status() -> None:
    assert _http_status_code(b"HTTP/1.1 2") is None
    assert _http_status_code(b"HTTP/1.1 20") is None
    assert _http_status_code(b"HTTP/1.1 999") is None
    assert _http_status_code(b"HTTP/1.1 204 No Content") == 204


# ---------------------------------------------------------------------------
# 2. liveness_pool._pool_degraded: a budget-capped healthy run is not degraded.
# ---------------------------------------------------------------------------


async def test_pool_watchdog_uses_checked_count_not_input_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A budget-capped run (30 alive of 30 checked, 200 input) is healthy."""
    from src.scheduler.stages.liveness import LivenessValidator

    validator = LivenessValidator.__new__(LivenessValidator)
    validator._health_update_seen = set()
    validator._source_health_pending = []
    validator._health_async_loaded = False
    validator._pool_refetch_count = 0
    validator._defer_source_health = False

    class _Settings:
        @staticmethod
        def as_bool(value: Any, default: bool = False) -> bool:
            return default if value is None else bool(value)

        @staticmethod
        def as_int(_value: Any, default: int = 0, **_kw: object) -> int:
            return default

        @staticmethod
        def as_float(_value: Any, default: float = 0.0, **_kw: object) -> float:
            return default

    validator.settings = _Settings()  # type: ignore[assignment]

    class _Ctx:
        liveness_stats: dict[str, Any] = {}

    validator.context = _Ctx()  # type: ignore[assignment]

    async def fake_load() -> None:
        return None

    monkeypatch.setattr(validator, "_load_health_async", fake_load)
    monkeypatch.setattr(validator, "_section", lambda _name: {"xray_enabled": True})
    monkeypatch.setattr(validator, "_proxy_pool_config", lambda: {})
    monkeypatch.setattr(validator, "_flush_source_health", lambda: None)

    cfgs = [
        Config(
            protocol="vless",
            address=f"h{i}.example",
            port=443,
            uuid_or_password="u",
            is_alive=True,
        )
        for i in range(30)
    ]
    watchdog_calls: list[dict[str, Any]] = []

    async def fake_validate(configs: list[Config], **_kw: object) -> list[Config]:
        validator.context.liveness_stats["lists"] = {
            "whitelist": {
                "alive": 30,
                "checked": 30,
                "tcp_alive": 30,
                "tcp_checked": 30,
            },
        }
        return configs[:30]

    async def fake_watchdog(label: str, **kw: object) -> None:
        watchdog_calls.append({"label": label, **kw})

    monkeypatch.setattr(validator, "validate_configs", fake_validate)
    monkeypatch.setattr(validator, "_call_pool_watchdog", fake_watchdog)

    result = await validator.validate_by_list({"whitelist": cfgs * 7})
    assert len(result["whitelist"]) == 30
    assert watchdog_calls == [], "watchdog fired on a healthy budget-capped run"


# ---------------------------------------------------------------------------
# 3. output._cap_vmess_ps: a non-string ps must still honour the 256 bound.
# ---------------------------------------------------------------------------


def test_vmess_numeric_ps_is_capped() -> None:
    payload = json.dumps(
        {"v": "2", "ps": int("9" * 300), "add": "a.example", "port": "443"},
        ensure_ascii=False,
    )
    link = "vmess://" + base64.b64encode(payload.encode()).decode()
    capped = _cap_vmess_ps(link)
    body = capped[len("vmess://") :]
    obj = json.loads(base64.b64decode(body + "=" * (-len(body) % 4)))
    assert isinstance(obj["ps"], str)
    assert len(obj["ps"]) <= 256


# ---------------------------------------------------------------------------
# 4. output.published_link: a control char must not survive the >256 cap path.
# ---------------------------------------------------------------------------


def _cfg_with_remark(remark: str) -> Config:
    link = (
        "vless://00000000-0000-0000-0000-000000000000@h.example:443?security=tls&type=ws#"
        + remark
    )
    return Config(
        protocol="vless",
        address="h.example",
        port=443,
        uuid_or_password="00000000-0000-0000-0000-000000000000",
        network="ws",
        security="tls",
        raw_link=link,
        remark=remark,
        country="DE",
        is_alive=True,
    )


def test_control_char_in_long_remark_is_withheld() -> None:
    short = published_link(_cfg_with_remark("\x01short"), warn=False)
    long = published_link(_cfg_with_remark("\x01" + "A" * 300), warn=False)
    assert short is None
    assert long is None, "quote() laundered \\x01 into %01 past _safe_raw_link"


# ---------------------------------------------------------------------------
# 5. stats_history.run_stats_entry: missing/empty final list keeps the fallback.
# ---------------------------------------------------------------------------


def test_run_stats_entry_keeps_alive_when_final_list_missing() -> None:
    liveness_stats: dict[str, Any] = {
        "alive_total": 41,
        "checked_total": 50,
        "lists": {
            "blacklist": {
                "alive": 41,
                "checked": 50,
                "tcp_alive": 41,
                "tcp_checked": 50,
            },
        },
    }
    for mapping in ({"whitelist": []}, {}):
        entry = run_stats_entry(liveness_stats, "ok", final_configs_by_list=mapping)
        assert entry["lists"]["blacklist"]["alive"] == 41, mapping


# ---------------------------------------------------------------------------
# 6. publisher._get_file_sha: an empty sha is not a valid optimistic-lock token.
# ---------------------------------------------------------------------------


class _Resp:
    def __init__(self, status_code: int, payload: object) -> None:
        self.status_code = status_code
        self._payload = payload
        self.headers: dict[str, str] = {}

    def json(self) -> object:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"HTTP {self.status_code}",
                request=None,  # type: ignore[arg-type]
                response=self,  # type: ignore[arg-type]
            )


async def test_empty_sha_is_not_returned(monkeypatch: pytest.MonkeyPatch) -> None:
    pub = GitHubPublisher("t", "o", "r")

    class _Client:
        async def get(self, *_a: object, **_kw: object) -> _Resp:
            return _Resp(200, {"sha": ""})

    async def fake_client() -> _Client:
        return _Client()

    monkeypatch.setattr(pub, "_get_client", fake_client)
    assert await pub._get_file_sha("output/x.txt") is None


# ---------------------------------------------------------------------------
# 7. publisher.publish_files: failed_paths are redacted and path-shaped.
# ---------------------------------------------------------------------------


async def test_failed_paths_are_redacted(monkeypatch: pytest.MonkeyPatch) -> None:
    pub = GitHubPublisher("AUDIT_SECRET_MARKER_123", "o", "r")

    async def raising(*_a: object, **_kw: object) -> Any:
        raise GitHubPublishError("auth failed")

    monkeypatch.setattr(pub, "_request_response", raising)
    outcome = await pub.publish_files(
        {"output/AUDIT_SECRET_MARKER_123.txt": "x"}, "msg"
    )
    joined = " ".join(outcome.failed_paths)
    assert "AUDIT_SECRET_MARKER_123" not in joined


async def test_invalid_entry_failed_path_is_path_shaped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pub = GitHubPublisher("t", "o", "r")
    outcome = await pub.publish_files(["not-a-pair"], "msg")  # type: ignore[list-item]
    assert outcome.failed
    assert outcome.failed_paths
    assert "not-a-pair" not in outcome.failed_paths[0]
    assert "[" in outcome.failed_paths[0] and "]" in outcome.failed_paths[0]


# ---------------------------------------------------------------------------
# 8. publisher.publish_file: non-recoverable errors must surface, not be swallowed.
# ---------------------------------------------------------------------------


async def test_publish_file_reraises_auth_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Client:
        async def patch(self, *_a: object, **_kw: object) -> _Resp:
            return _Resp(401, {"message": "Bad credentials"})

    pub = GitHubPublisher("t", "o", "r")

    async def fake_get_client() -> _Client:
        return _Client()

    monkeypatch.setattr(pub, "_get_client", fake_get_client)
    with pytest.raises(GitHubPublishError):
        await pub.publish_file("output/x.txt", "data", "msg")


# ---------------------------------------------------------------------------
# 9. ProxyError classification: a target refusal is a real verdict, not a
#    "proxy is broken / no verdict" (tcp_check + tls_check).
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "module_name",
    ["src.validators.tcp_check", "src.validators.tls_check"],
)
def test_target_refusal_is_not_a_proxy_failure(module_name: str) -> None:
    import importlib

    from python_socks import ProxyError

    mod = importlib.import_module(module_name)
    # error_code 0x05 = CONNECTION_REFUSED by the destination host.
    refusal = ProxyError("Connection refused by destination host", error_code=0x05)
    assert mod._is_proxy_failure(refusal) is False
    # A genuine proxy-side failure still carries no verdict about the target.
    from python_socks import ProxyTimeoutError

    assert mod._is_proxy_failure(ProxyTimeoutError("proxy hop timed out")) is True


# ---------------------------------------------------------------------------
# 10. xray_probe: one address must not consume the whole multi-address budget.
# ---------------------------------------------------------------------------


def test_probe_address_budget_is_per_address() -> None:
    from src.validators.xray_probe import _address_probe_budget

    # 3 addresses, 12s total: each gets a share, none gets the whole budget.
    budgets = _address_probe_budget(timeout=12.0, addresses=["a", "b", "c"])
    assert budgets == [pytest.approx(4.0), pytest.approx(4.0), pytest.approx(4.0)]
    assert _address_probe_budget(timeout=12.0, addresses=["a"]) == [pytest.approx(12.0)]
    assert _address_probe_budget(timeout=12.0, addresses=[]) == []


# ---------------------------------------------------------------------------
# 11. proxy_pool: unexpected gather exceptions are logged, not swallowed.
# ---------------------------------------------------------------------------


async def test_gather_exception_is_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    from src.validators import proxy_pool

    async def raising(*_a: object, **_kw: object) -> bool:
        raise RuntimeError("synthetic upstream fault")

    monkeypatch.setattr(proxy_pool, "proxy_connects", raising)
    caplog.set_level(logging.WARNING, logger="src.validators.proxy_pool")
    result = await proxy_pool.validate_proxy_candidates(
        ["socks5://127.0.0.1:1080"],
        max_proxies=1,
        timeout=1.0,
    )
    assert result == []
    assert "synthetic upstream fault" in caplog.text


# ---------------------------------------------------------------------------
# 12. publisher: a 404/409 right after bootstrap is eventual consistency,
#     not a hard failure — retry within a bounded window.
# ---------------------------------------------------------------------------


async def test_bootstrap_ref_eventual_consistency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pub = GitHubPublisher("t", "o", "r")
    ref_reads = 0

    async def fake_request(method: str, url: str, **_kw: object) -> _Resp:
        nonlocal ref_reads
        if "/git/ref/heads/" in url:
            ref_reads += 1
            if ref_reads <= 2:
                return _Resp(409, {})
            return _Resp(200, {"object": {"sha": "head-after-bootstrap"}})
        if url == "/repos/o/r":
            return _Resp(200, {"size": 0})
        return _Resp(200, {})

    async def fake_bootstrap() -> None:
        return None

    monkeypatch.setattr(pub, "_request_response", fake_request)
    monkeypatch.setattr(pub, "_bootstrap_empty_repository", fake_bootstrap)

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr("src.publisher.github.asyncio.sleep", no_sleep)
    assert await pub._git_ref_sha() == "head-after-bootstrap"


# ---------------------------------------------------------------------------
# 13. health_history: a concurrent write in the SAME second must win ties.
# ---------------------------------------------------------------------------


def test_same_second_disk_write_wins_tie(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    import json
    import time

    from src.scheduler.health_history import HealthHistory

    now = int(time.time())
    disk = {
        "updated_at": now,
        "updated_at_ns": time.time_ns(),
        "configs": {"h": {"last_seen": now + 5}},
        "sources": {},
    }
    target = tmp_path / "health-history.json"
    target.write_text(json.dumps(disk), encoding="utf-8")
    health = HealthHistory.__new__(HealthHistory)
    health._cache_loaded_at = now
    health._cache_loaded_ns = disk["updated_at_ns"] - 1_000_000_000
    health._cache = {"configs": {"h": {"last_seen": now - 10}}, "sources": {}}
    health._pruned_keys = set()
    health._cap_evicted_keys = set()

    class _Settings:
        @staticmethod
        def as_int(_v: Any, default: int = 0, **_kw: object) -> int:
            return default

        @staticmethod
        def section(_name: str) -> dict[str, Any]:
            return {}

    health.settings = _Settings()  # type: ignore[assignment]
    monkeypatch.setattr(health, "_retention_seconds", lambda: 3600)
    merged = health._merged_with_disk(target, {"updated_at": now})
    assert merged["configs"]["h"]["last_seen"] == now + 5


# ---------------------------------------------------------------------------
# 14. health_history: malformed merged records are actually reported.
# ---------------------------------------------------------------------------


def test_malformed_merge_record_is_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path
) -> None:
    import json
    import logging
    import time

    from src.scheduler.health_history import HealthHistory

    now = int(time.time())
    disk = {
        "updated_at": now,
        "configs": {"junk": "not-a-dict"},
        "sources": {},
    }
    target = tmp_path / "health-history.json"
    target.write_text(json.dumps(disk), encoding="utf-8")
    health = HealthHistory.__new__(HealthHistory)
    health._cache_loaded_at = now - 10
    health._cache_loaded_ns = 0
    health._pruned_keys = set()
    health._cap_evicted_keys = set()

    class _Settings:
        @staticmethod
        def as_int(_v: Any, default: int = 0, **_kw: object) -> int:
            return default

        @staticmethod
        def section(_name: str) -> dict[str, Any]:
            return {}

    health.settings = _Settings()  # type: ignore[assignment]
    monkeypatch.setattr(health, "_retention_seconds", lambda: 3600)
    caplog.set_level(logging.WARNING, logger="src.scheduler.health_history")
    health._merged_with_disk(target, {"updated_at": now, "configs": {}, "sources": {}})
    assert "malformed record" in caplog.text.lower()


# ---------------------------------------------------------------------------
# 15. runner: when the trend SVG fails, do not publish a stale-badge history.
# ---------------------------------------------------------------------------


async def test_failed_svg_withholds_history(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    from src.scheduler import runner as runner_mod
    from src.scheduler import stats_history
    from src.scheduler.stats_history import DEFAULT_STATS_HISTORY_FILE

    monkeypatch.setattr(stats_history, "render_trend_svg", lambda *_a, **_kw: None)
    inst = runner_mod.PipelineRunner.__new__(runner_mod.PipelineRunner)
    inst.project_root = tmp_path
    inst._liveness_stats = {"status": "enabled", "lists": {}}
    monkeypatch.setattr(inst, "_set_canonical_liveness_stats", lambda *_a: None)
    monkeypatch.setattr(
        inst, "_status_output_file", lambda: str(tmp_path / "run-summary.json")
    )
    monkeypatch.setattr(inst, "_resolve_project_path", lambda p, _r: tmp_path / p)
    monkeypatch.setattr(inst, "_repo_path_for", lambda p: str(p))
    monkeypatch.setattr(
        stats_history,
        "append_run_stats",
        lambda *_a, **_kw: ([], str(tmp_path / DEFAULT_STATS_HISTORY_FILE)),
    )
    paths = inst._write_stats_history("ok", final_configs_by_list={"whitelist": []})
    assert paths == []


# ---------------------------------------------------------------------------
# 16. base: trailing dot of a FQDN query value is not prose punctuation.
# ---------------------------------------------------------------------------


def test_fqdn_trailing_dot_in_query_is_kept() -> None:
    link = "vless://u@h.example:443?sni=cdn.example.com."
    assert _strip_link_tail(link) == link
    assert _strip_link_tail(link + ",") == link
