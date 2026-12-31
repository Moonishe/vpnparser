"""Offline checks for the shipped source selection."""

import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from src.sources.manager import (
    SourceConfigError,
    SourceManager,
    validate_source_definition,
)

_CONFIG = Path(__file__).resolve().parents[1] / "config"
_CHECKER = (
    "https://raw.githubusercontent.com/tiagorrg/vless-checker/main/docs/keys.json"
)
_VLESS = "vless://11111111-1111-4111-8111-111111111111@a.example:443"


def test_freegate_routes_only_the_verified_whitelist_to_whitelist() -> None:
    manager = SourceManager(_CONFIG / "sources.json", _CONFIG / "settings.yaml")
    prefix = "https://raw.githubusercontent.com/notsawadawa177/vpn-keys-checker/subs/"
    feeds = sorted(
        (source["url"].removeprefix(prefix), source["list_type"])
        for source in manager.enabled_sources()
        if source.get("url", "").startswith(prefix)
    )
    assert feeds == [("all.txt", "blacklist"), ("whitelist.txt", "whitelist")]


def _checker_manager(config: Path = _CONFIG) -> SourceManager:
    manager = SourceManager(config / "sources.json", config / "settings.yaml")
    manager.sources = [s for s in manager.enabled_sources() if s.get("url") == _CHECKER]
    assert sorted(s["list_type"] for s in manager.sources) == ["blacklist", "whitelist"]
    return manager


@pytest.mark.parametrize("config", [_CONFIG, _CONFIG / "rf"])
async def test_checker_reads_one_snapshot_per_run(
    config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = _checker_manager(config)
    a, b, c, d, e = (_VLESS + "?type=ws&path=/" + x for x in "abcde")
    doc = {
        "germany": {"best": a, "top10": [{"key": a}, {"key": b}]},
        "other_countries": {"Japan": {"top10": [{"key": c}]}},
        "w_other": {"top10": [{"key": e}]},
        "w_finland": {"best": d},
        "russia": {"best": a, "top10": [{"key": a}]},
    }
    fetch = AsyncMock(return_value=json.dumps(doc))
    monkeypatch.setattr(manager, "_fetch_direct_url", fetch)
    results = await manager.fetch_all()
    fetch.assert_awaited_once_with(_CHECKER)
    assert manager._run_budget.files_used == 1
    assert manager._run_budget.links_used == 8
    assert {r.list_type: r.files[0][1].splitlines() for r in results} == {
        "blacklist": [a, b, c],
        "whitelist": [d, e, a],
    }
    fetch.return_value = json.dumps({"poland": {"best": b}})
    second = {r.list_type: r for r in await manager.fetch_all()}
    assert fetch.await_count == 2
    assert second["blacklist"].files == [("blacklist.txt", b)]
    assert not second["whitelist"].ok


async def test_checker_ignores_metadata_and_embedded_links(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = _checker_manager()
    link = _VLESS + "?type=raw"
    doc = json.dumps(
        {
            "metadata": {"best": link},
            "russia": {"link": link, "top10": [None, {"key": "trojan://x@a.example"}]},
            "germany": {
                "best": _VLESS + "\n" + link,
                "top10": [
                    {"key": "https://example.com/index"},
                    {"key": "prefix " + link},
                    {"key": _VLESS + "#tag\nss://extra"},
                    {"key": _VLESS + "#broken\ud800"},
                    {"key": _VLESS + "#tag\x00"},
                    {"key": link},
                ],
            },
        }
    )
    monkeypatch.setattr(manager, "_fetch_direct_url", AsyncMock(return_value=doc))
    results = {r.list_type: r for r in await manager.fetch_all()}
    assert results["blacklist"].files == [("blacklist.txt", link)]
    assert not results["whitelist"].files
    plain = await manager.fetch_source(
        {"name": "plain", "type": "url", "url": _CHECKER}
    )
    assert plain.files == [("keys.json", doc)]


@pytest.mark.parametrize(
    "body",
    ["[]", '{"x":1,"x":2}', "{", " " * (1024 * 1024 + 1)],
    ids=["array", "duplicate", "malformed", "oversized"],
)
async def test_bad_checker_response_is_isolated(
    body: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = _checker_manager()
    fetch = AsyncMock(return_value=body)
    monkeypatch.setattr(manager, "_fetch_direct_url", fetch)
    assert all(not r.ok and not r.files for r in await manager.fetch_all())
    fetch.assert_awaited_once()


async def test_checker_charges_escaped_links(monkeypatch: pytest.MonkeyPatch) -> None:
    manager = _checker_manager()
    manager.settings["sources"]["max_links_per_source"] = 1
    doc = json.dumps({"germany": {"best": _VLESS}, "russia": {"best": _VLESS}})
    fetch = AsyncMock(return_value=doc.replace("/", r"\/"))
    monkeypatch.setattr(manager, "_fetch_direct_url", fetch)
    result = await manager.fetch_source(manager.sources[0])
    assert result.error and "budget" in result.error
    assert not result.files


@pytest.mark.parametrize(
    "override", [{"type": "raw"}, {"format": "typo"}, {"list_type": "mixed"}]
)
def test_checker_requires_a_direct_url_and_an_explicit_group(
    override: dict[str, str],
) -> None:
    source = _checker_manager().sources[0]
    with pytest.raises(SourceConfigError):
        validate_source_definition({**source, **override})
