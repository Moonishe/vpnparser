"""Tests for src/scheduler/stages/parse.py — 100% coverage of LinkParser."""

from __future__ import annotations

import logging
import types
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from src.parsers.base import Config
from src.parsers.subscription import SubscriptionParser
from src.scheduler.context import PipelineContext, PipelineState
from src.scheduler.settings import Settings
from src.scheduler.stages.filter import CountryFilter
from src.scheduler.stages.parse import (
    LinkParser,
    LLMFallbackParser,
    _result_default_country,
    _result_files,
    _result_name,
    _RetryLimitedClient,
)
from src.sources.github import SourceBudget

# Standard test UUID
_UUID = "11111111-1111-4111-8111-111111111111"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_context(settings_dict: dict | None = None) -> PipelineContext:
    return PipelineContext(
        settings=Settings(settings_dict or {}),
        github_token=None,
        sources_path="missing.json",
    )


def _ns(**kwargs: object) -> types.SimpleNamespace:
    """Shorthand for creating SimpleNamespace with arbitrary attrs."""
    return types.SimpleNamespace(**kwargs)


def _vless(host: str, port: int = 443, remark: str = "") -> str:
    frag = f"#{remark}" if remark else ""
    return f"vless://{_UUID}@{host}:{port}{frag}"


# ===========================================================================
# _result_files
# ===========================================================================


class TestResultFiles:
    """100% coverage of _result_files — lines 20-42."""

    def test_object_with_files_attr(self) -> None:
        """Has ``.files`` attribute — extracts from it."""
        obj = _ns(files=[("a.txt", "hello")])
        assert _result_files(obj) == [("a.txt", "hello")]

    def test_dict_with_files_key(self) -> None:
        """dict with ``files`` key — extracts from it."""
        obj: dict = {"files": [("b.txt", "world")]}
        assert _result_files(obj) == [("b.txt", "world")]

    def test_dict_without_files_key(self) -> None:
        """dict without ``files`` key — returns empty."""
        obj: dict = {"name": "foo"}
        assert _result_files(obj) == []

    def test_list_input(self) -> None:
        """list passed directly — returned as-is."""
        assert _result_files([("c.txt", "!")]) == [("c.txt", "!")]

    def test_none_input(self) -> None:
        """None — returns empty."""
        assert _result_files(None) == []

    def test_empty_list(self) -> None:
        """Empty list — returns empty."""
        assert _result_files([]) == []

    def test_list_of_dict_items(self) -> None:
        """list of dicts with name/filename + content keys."""
        items = [
            {"name": "x.txt", "content": "aaa"},
            {"filename": "y.txt", "content": "bbb"},
        ]
        result = _result_files(items)
        assert result == [("x.txt", "aaa"), ("y.txt", "bbb")]

    def test_list_of_dict_missing_keys(self) -> None:
        """list of dicts missing required keys — skipped."""
        items = [{"name": "x.txt"}]  # no "content"
        result = _result_files(items)
        assert result == []

    def test_list_of_mixed_items(self) -> None:
        """list of tuples shorter than 2 — skipped."""
        items: list = [("only-name",)]
        result = _result_files(items)
        assert result == []

    def test_non_list_iterable_returns_empty(self) -> None:
        """Non-iterable/strangely-typed — returns empty."""
        assert _result_files(42) == []

    def test_truthy_non_list_files_returns_empty(self) -> None:
        """Object with .files that is truthy but not a list -> empty. (line 42)"""
        obj = _ns(files="this is a string, not a list")
        assert _result_files(obj) == []

    def test_list_item_tuple_longer_than_2(self) -> None:
        """Tuple with more than 2 elements — first two used."""
        items = [("a.txt", "content", "extra")]
        assert _result_files(items) == [("a.txt", "content")]

    def test_list_item_dict_name_takes_precedence(self) -> None:
        """Dict with both name and filename — name wins."""
        items = [{"name": "primary", "filename": "secondary", "content": "data"}]
        assert _result_files(items) == [("primary", "data")]


# ===========================================================================
# _result_name
# ===========================================================================


class TestResultName:
    """100% coverage of _result_name — lines 45-57."""

    def test_object_with_name(self) -> None:
        """Object with .name attr."""
        assert _result_name(_ns(name="my-source")) == "my-source"

    def test_object_with_source_name(self) -> None:
        """Object with .source_name attr (fallback)."""
        assert _result_name(_ns(source_name="fallback")) == "fallback"

    def test_object_both_empty(self) -> None:
        """Object with empty .name and .source_name — unknown."""
        assert _result_name(_ns(name="", source_name="")) == "unknown"

    def test_dict_with_name_key(self) -> None:
        """dict with 'name' key."""
        assert _result_name({"name": "dict-src"}) == "dict-src"

    def test_dict_with_source_name_key(self) -> None:
        """dict with 'source_name' key (fallback)."""
        assert _result_name({"source_name": "dict-fallback"}) == "dict-fallback"

    def test_dict_missing_keys(self) -> None:
        """dict with neither key — unknown."""
        assert _result_name({"foo": "bar"}) == "unknown"

    def test_unknown_type(self) -> None:
        """int — unknown."""
        assert _result_name(42) == "unknown"


# ===========================================================================
# _result_default_country
# ===========================================================================


class TestResultDefaultCountry:
    """100% coverage of _result_default_country — lines 60-69."""

    def test_object_with_default_country(self) -> None:
        """Object with .default_country."""
        assert _result_default_country(_ns(default_country="DE")) == "DE"

    def test_object_country_none(self) -> None:
        """Object with .default_country=None returns None."""
        assert _result_default_country(_ns(default_country=None)) is None

    def test_object_country_empty_string(self) -> None:
        """Object with .default_country='' returns None."""
        assert _result_default_country(_ns(default_country="")) is None

    def test_dict_with_default_country(self) -> None:
        """dict with 'default_country' key."""
        assert _result_default_country({"default_country": "RU"}) == "RU"

    def test_dict_missing_key(self) -> None:
        """dict without 'default_country'."""
        assert _result_default_country({"name": "x"}) is None

    def test_no_attr(self) -> None:
        """Plain object without attr."""
        assert _result_default_country(_ns(foo="bar")) is None

    def test_lowercase_gets_uppercased(self) -> None:
        """Returns uppercased version."""
        assert _result_default_country(_ns(default_country="us")) == "US"

    def test_unsupported_code_returns_none(self) -> None:
        """A hint outside the supported ISO set must not reach Config.country."""
        assert _result_default_country(_ns(default_country="XX")) is None
        assert _result_default_country({"default_country": "USA"}) is None
        assert _result_default_country(_ns(default_country="12")) is None


# ===========================================================================
# LinkParser.run()
# ===========================================================================


class TestLinkParserRun:
    """Cover lines 79-92."""

    async def test_run_returns_state_with_parsed(self) -> None:
        """Happy path: parses sources and populates state.parsed."""
        lp = LinkParser(_make_context())
        result = await lp.run(
            PipelineState(
                sources=[
                    _ns(
                        list_type="blacklist",
                        files=[("sub.txt", _vless("x.com"))],
                        name="src1",
                    ),
                ],
            ),
        )
        assert "blacklist" in result.parsed
        assert len(result.parsed["blacklist"]) == 1
        assert result.parsed["blacklist"][0].address == "x.com"

    async def test_run_empty_sources(self) -> None:
        """No sources -> empty parsed."""
        lp = LinkParser(_make_context())
        result = await lp.run(PipelineState(sources=[]))
        assert result.parsed == {}


# ===========================================================================
# LinkParser.parse_all_by_list()
# ===========================================================================


class TestParseAllByList:
    """Cover parse_all_by_list — lines 94-161."""

    async def test_multiple_list_types(self) -> None:
        """Configs grouped by normalized list type."""
        lp = LinkParser(_make_context())
        black = _ns(
            list_type="blacklist",
            files=[("b.txt", _vless("b.example"))],
            name="black-src",
        )
        white = _ns(
            list_type="whitelist",
            files=[("w.txt", "trojan://pass@w.example:443")],
            name="white-src",
        )
        grouped = await lp.parse_all_by_list([black, white])
        assert set(grouped.keys()) == {"blacklist", "whitelist"}
        assert grouped["blacklist"][0].address == "b.example"
        assert grouped["whitelist"][0].address == "w.example"

    async def test_empty_content_skipped(self) -> None:
        """File with empty/whitespace content -> skipped."""
        lp = LinkParser(_make_context())
        result = _ns(
            list_type="mixed",
            files=[
                ("empty.txt", ""),
                ("spaces.txt", "   "),
                ("valid.txt", _vless("x.com")),
            ],
            name="src",
        )
        grouped = await lp.parse_all_by_list([result])
        assert len(grouped.get("mixed", [])) == 1

    async def test_no_links_found(self) -> None:
        """File with no extractable links -> skipped (debug log)."""
        lp = LinkParser(_make_context())
        result = _ns(
            list_type="mixed",
            files=[("nope.txt", "just some random text without links")],
            name="src",
        )
        grouped = await lp.parse_all_by_list([result])
        assert grouped == {}

    async def test_source_default_country_applied(self) -> None:
        """Source default_country is set on parsed configs."""
        lp = LinkParser(_make_context())
        result = _ns(
            list_type="blacklist",
            files=[("c.txt", _vless("c.example"))],
            name="src",
            default_country="RU",
        )
        grouped = await lp.parse_all_by_list([result])
        cfg = grouped["blacklist"][0]
        assert cfg.source_default_country == "RU"

    async def test_parse_one_link_returns_none(self) -> None:
        """parse_one_link returning None (bad link) -> not added."""
        lp = LinkParser(_make_context())
        result = _ns(
            list_type="mixed",
            files=[("bad.txt", "notaproxy://bad")],
            name="src",
        )
        grouped = await lp.parse_all_by_list([result])
        assert grouped == {}

    async def test_total_link_budget_stops_before_config_creation(self) -> None:
        lp = LinkParser(_make_context({"sources": {"max_total_links": 1}}))
        result = _ns(
            list_type="mixed",
            files=[
                ("one.txt", _vless("one.example")),
                ("two.txt", _vless("two.example")),
            ],
            name="src",
        )

        with patch.object(
            LinkParser, "parse_one_link", wraps=LinkParser.parse_one_link
        ) as parse_link:
            grouped = await lp.parse_all_by_list([result])

        assert sum(len(bucket) for bucket in grouped.values()) == 1
        assert parse_link.call_count == 1

    async def test_total_link_byte_budget_stops_before_config_creation(self) -> None:
        first = _vless("one.example")
        lp = LinkParser(
            _make_context(
                {"sources": {"max_total_link_bytes": len(first.encode("utf-8"))}}
            )
        )
        result = _ns(
            list_type="mixed",
            files=[("one.txt", first), ("two.txt", _vless("two.example"))],
            name="src",
        )

        grouped = await lp.parse_all_by_list([result])

        assert len(grouped["mixed"]) == 1
        assert grouped["mixed"][0].address == "one.example"

    async def test_oversized_link_is_rejected_before_parser(self) -> None:
        lp = LinkParser(_make_context({"sources": {"max_link_chars": 32}}))
        oversized = _vless("too-long.example") + "x" * 64

        async def fake_extract(*_args):
            return [oversized]

        with (
            patch.object(lp, "extract_links", side_effect=fake_extract),
            patch.object(
                LinkParser, "parse_one_link", wraps=LinkParser.parse_one_link
            ) as parse_link,
        ):
            grouped = await lp.parse_all_by_list(
                [_ns(list_type="mixed", files=[("f.txt", "x")], name="src")]
            )

        assert grouped == {}
        assert parse_link.call_count == 0

    async def test_geoip_enriched(self) -> None:
        """GeoIP enrichment runs when enabled."""
        ctx = _make_context(
            {
                "validator": {
                    "geoip_enabled": True,
                    "geoip_api_url": "https://ip-api.com/json/{ip}",
                }
            }
        )
        lp = LinkParser(ctx)

        async def fake_enrich(configs, api_url="", **_kw):
            for c in configs:
                c.country = "DE"

        # Patch at the source module so lazy import picks it up
        with patch(
            "src.validators.geoip.enrich_configs_geoip",
            side_effect=fake_enrich,
        ):
            result = _ns(
                list_type="blacklist",
                files=[("g.txt", _vless("g.example", remark="TEST"))],
                name="src",
            )
            grouped = await lp.parse_all_by_list([result])
        assert grouped["blacklist"][0].country == "DE"

    async def test_geoip_without_api_url_does_not_fall_back(self) -> None:
        """An empty API setting fails closed instead of using a stale URL."""
        ctx = _make_context({"validator": {"geoip_enabled": True}})
        lp = LinkParser(ctx)
        seen_urls: list[str] = []

        async def fake_enrich(configs, api_url=None, **kwargs):
            seen_urls.append(api_url)

        with patch(
            "src.validators.geoip.enrich_configs_geoip",
            side_effect=fake_enrich,
        ):
            result = _ns(
                list_type="blacklist",
                files=[("g.txt", _vless("g.example"))],
                name="src",
            )
            await lp.parse_all_by_list([result])
        assert seen_urls == []

    async def test_geoip_respects_per_run_lookup_cap(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A large batch is capped so a throttled API cannot stall the run."""
        caplog.set_level(logging.WARNING)
        ctx = _make_context(
            {
                "validator": {
                    "geoip_enabled": True,
                    "geoip_api_url": "https://ip-api.com/json/{ip}",
                    "geoip_max_lookups": 2,
                    "geoip_requests_per_minute": 40,
                },
            },
        )
        lp = LinkParser(ctx)
        seen: list[int] = []

        async def fake_enrich(configs, api_url=None, **kwargs):
            seen.append(len(configs))
            assert kwargs["requests_per_minute"] == 40.0

        files = [(f"g{i}.txt", _vless(f"g{i}.example")) for i in range(5)]
        with patch(
            "src.validators.geoip.enrich_configs_geoip",
            side_effect=fake_enrich,
        ):
            result = _ns(list_type="blacklist", files=files, name="src")
            grouped = await lp.parse_all_by_list([result])

        assert seen == [2]
        assert len(grouped["blacklist"]) == 5
        assert "skipping 3" in caplog.text

    async def test_geoip_cap_counts_unique_addresses(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The cap is a request budget, and one address costs one request.

        Capping configs instead of addresses dropped whole servers without
        saving a single lookup: geoip groups configs by address.
        """
        caplog.set_level(logging.WARNING)
        ctx = _make_context(
            {
                "validator": {
                    "geoip_enabled": True,
                    "geoip_api_url": "https://ip-api.com/json/{ip}",
                    "geoip_max_lookups": 2,
                },
            },
        )
        lp = LinkParser(ctx)
        seen: list[list[str]] = []

        async def fake_enrich(configs, api_url=None, **kwargs):
            seen.append([cfg.address for cfg in configs])

        # 3 hosts x 2 ports: 6 configs but only 3 lookups are needed.
        files = [
            (f"g{host}-{port}.txt", _vless(f"g{host}.example", port=port))
            for host in range(3)
            for port in (443, 8443)
        ]
        with patch(
            "src.validators.geoip.enrich_configs_geoip",
            side_effect=fake_enrich,
        ):
            result = _ns(list_type="blacklist", files=files, name="src")
            grouped = await lp.parse_all_by_list([result])

        assert len(grouped["blacklist"]) == 6
        # Two addresses fit the cap, and both of their configs are enriched.
        assert len(seen) == 1
        assert sorted(seen[0]) == [
            "g0.example",
            "g0.example",
            "g1.example",
            "g1.example",
        ]
        assert "3 addresses need a country" in caplog.text

    async def test_geoip_enrichment_fails_gracefully(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """GeoIP exception is caught and logged as warning."""
        caplog.set_level(logging.WARNING)
        ctx = _make_context(
            {
                "validator": {
                    "geoip_enabled": True,
                    "geoip_api_url": "https://ip-api.com/json/{ip}",
                }
            }
        )
        lp = LinkParser(ctx)

        with patch(
            "src.validators.geoip.enrich_configs_geoip",
            side_effect=RuntimeError("API down"),
        ):
            result = _ns(
                list_type="blacklist",
                files=[("g.txt", _vless("g.example"))],
                name="src",
            )
            grouped = await lp.parse_all_by_list([result])
        assert len(grouped["blacklist"]) == 1
        assert "GeoIP enrichment failed" in caplog.text

    async def test_geoip_disabled(self) -> None:
        """GeoIP enrichment does not run when disabled."""
        ctx = _make_context({"validator": {"geoip_enabled": False}})
        lp = LinkParser(ctx)
        result = _ns(
            list_type="blacklist",
            files=[("g.txt", _vless("g.example"))],
            name="src",
        )
        grouped = await lp.parse_all_by_list([result])
        assert grouped["blacklist"][0].country is None

    async def test_geoip_to_enrich_empty(self) -> None:
        """No configs to enrich — GeoIP not called when all already have country."""
        ctx = _make_context({"validator": {"geoip_enabled": True}})
        lp = LinkParser(ctx)

        result = _ns(
            list_type="whitelist",
            files=[("g.txt", _vless("g.example"))],
            name="src",
        )
        # Patch parse_one_link to return configs with country already set
        original = LinkParser.parse_one_link

        def patched_parse(link: str) -> Config | None:
            cfg = original(link)
            if cfg is not None:
                cfg.country = "DE"
            return cfg

        with patch.object(LinkParser, "parse_one_link", side_effect=patched_parse):
            grouped = await lp.parse_all_by_list([result])
        assert grouped["whitelist"][0].country == "DE"


# ===========================================================================
# LinkParser.extract_links()
# ===========================================================================


class TestExtractLinks:
    """Cover extract_links — lines 163-205."""

    async def test_subscription_extracts_links(self) -> None:
        """Subscription blob parsed by SubscriptionParser."""
        import base64

        from src.parsers.subscription import SubscriptionParser

        lp = LinkParser(_make_context())
        links = [
            _vless("x.com", remark="DE-01"),
            "trojan://pass@y.com:443",
        ]
        blob = base64.b64encode("\n".join(links).encode()).decode()
        result = await lp.extract_links(SubscriptionParser(), blob, "sub.txt", "src")
        assert len(result) == 2

    async def test_subscription_is_subscription_raises(self) -> None:
        """is_subscription raises -> treated as raw, links found."""
        lp = LinkParser(_make_context())
        sub_parser = MagicMock()
        sub_parser.is_subscription.side_effect = ValueError("boom")

        result = await lp.extract_links(sub_parser, _vless("x.com"), "f.txt", "src")
        assert len(result) == 1

    async def test_subscription_parse_falls_back(self) -> None:
        """parse_subscription raises -> falls back to find_all_links."""
        lp = LinkParser(_make_context())
        sub_parser = MagicMock()
        sub_parser.is_subscription.return_value = True
        sub_parser.parse_subscription.side_effect = RuntimeError("parse fail")

        result = await lp.extract_links(
            sub_parser,
            f"{_vless('x.com')}\ntrojan://pass@y.com:443",
            "f.txt",
            "src",
        )
        assert len(result) == 2

    async def test_not_a_subscription_falls_to_find_all_links(self) -> None:
        """Plain text -> find_all_links."""
        lp = LinkParser(_make_context())
        sub_parser = MagicMock()
        sub_parser.is_subscription.return_value = False

        result = await lp.extract_links(sub_parser, _vless("x.com"), "f.txt", "src")
        assert result == [_vless("x.com")]

    async def test_no_links_triggers_llm_fallback(self) -> None:
        """0 links from regex -> llm_fallback is tried."""
        lp = LinkParser(_make_context())
        sub_parser = MagicMock()
        sub_parser.is_subscription.return_value = False

        with patch.object(
            lp, "llm_fallback", new=AsyncMock(return_value=[_vless("x.com")])
        ):
            result = await lp.extract_links(
                sub_parser, "some long text without proxy links", "f.txt", "src"
            )
        assert result == [_vless("x.com")]

    async def test_subscription_filtered_non_string(self) -> None:
        """Non-string items in subscription result filtered out."""
        import base64

        from src.parsers.subscription import SubscriptionParser

        lp = LinkParser(_make_context())
        links = [_vless("x.com"), "trojan://pass@y.com:443"]
        blob = base64.b64encode("\n".join(links).encode()).decode()
        result = await lp.extract_links(SubscriptionParser(), blob, "sub.txt", "src")
        assert len(result) == 2
        assert all(isinstance(ln, str) for ln in result)


# ===========================================================================
# LinkParser.llm_fallback()
# ===========================================================================


class TestLlmFallback:
    """Cover llm_fallback — lines 207-261."""

    async def test_llm_disabled(self) -> None:
        """LLM not enabled in settings -> []."""
        lp = LinkParser(_make_context())
        result = await lp.llm_fallback("some text", "f.txt", "src")
        assert result == []

    async def test_no_api_key(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """LLM enabled but no API key in env -> []."""
        ctx = _make_context({"llm": {"enabled": True}})
        lp = LinkParser(ctx)
        monkeypatch.delenv("LLM_API_KEY", raising=False)
        result = await lp.llm_fallback("some text", "f.txt", "src")
        assert result == []

    async def test_text_too_short(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Text below min_text_length -> []."""
        ctx = _make_context({"llm": {"enabled": True}})
        lp = LinkParser(ctx)
        monkeypatch.setenv("LLM_API_KEY", "test-key")
        result = await lp.llm_fallback("short", "f.txt", "src")
        assert result == []

    async def test_should_use_llm_false(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """should_use_llm returns False -> []."""
        ctx = _make_context({"llm": {"enabled": True}})
        lp = LinkParser(ctx)
        monkeypatch.setenv("LLM_API_KEY", "test-key")
        with patch("src.scheduler.stages.parse.should_use_llm", return_value=False):
            result = await lp.llm_fallback("x" * 200, "f.txt", "src")
        assert result == []

    async def test_llm_extract_success(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """LLM extract returns links."""
        ctx = _make_context({"llm": {"enabled": True}})
        lp = LinkParser(ctx)
        monkeypatch.setenv("LLM_API_KEY", "test-key")
        fake_llm = MagicMock()
        fake_llm.extract_links = AsyncMock(return_value=[_vless("x.com")])
        with (
            patch(
                "src.scheduler.stages.parse.LLMFallbackParser",
                return_value=fake_llm,
            ),
            patch(
                "src.scheduler.stages.parse.should_use_llm",
                return_value=True,
            ),
        ):
            result = await lp.llm_fallback("x" * 200, "f.txt", "src")
        assert result == [_vless("x.com")]

    async def test_hard_call_budget_caps_retries(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        lp = LinkParser(
            _make_context(
                {
                    "llm": {
                        "enabled": True,
                        "min_text_length": 10,
                        "max_calls_per_run": 1,
                        "max_calls_per_source": 1,
                    }
                }
            )
        )
        monkeypatch.setenv("LLM_API_KEY", "test-key")
        calls = 0

        class _Client:
            async def post(self, url, **_kwargs):
                nonlocal calls
                calls += 1
                return httpx.Response(503, request=httpx.Request("POST", url))

            async def aclose(self) -> None:
                return None

        async def safe_url(_url: str, *, timeout: float = 5.0) -> bool:
            return True

        monkeypatch.setattr(
            "src.parsers.llm_fallback.httpx.AsyncClient", lambda *a, **kw: _Client()
        )
        monkeypatch.setattr("src.utils.net.is_safe_public_url", safe_url)

        result = await lp.llm_fallback("x" * 200, "f.txt", "src")

        assert result == []
        assert calls == 1
        assert lp._llm_calls_made == 1
        assert lp._llm_calls_per_source["src"] == 1

    async def test_llm_extract_exception(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """LLM extract raises exception -> []."""
        ctx = _make_context({"llm": {"enabled": True}})
        lp = LinkParser(ctx)
        monkeypatch.setenv("LLM_API_KEY", "test-key")
        fake_llm = MagicMock()
        fake_llm.extract_links = AsyncMock(side_effect=RuntimeError("API error"))
        with (
            patch(
                "src.scheduler.stages.parse.LLMFallbackParser",
                return_value=fake_llm,
            ),
            patch(
                "src.scheduler.stages.parse.should_use_llm",
                return_value=True,
            ),
        ):
            result = await lp.llm_fallback("x" * 200, "f.txt", "src")
        assert result == []

    async def test_custom_api_key_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Custom api_key_env supplies the key handed to the LLM parser."""
        ctx = _make_context({"llm": {"enabled": True, "api_key_env": "MY_KEY"}})
        lp = LinkParser(ctx)
        monkeypatch.delenv("LLM_API_KEY", raising=False)
        monkeypatch.setenv("MY_KEY", "custom-key")
        fake_llm = MagicMock()
        fake_llm.extract_links = AsyncMock(return_value=[])
        with (
            patch(
                "src.scheduler.stages.parse.LLMFallbackParser",
                return_value=fake_llm,
            ) as parser_cls,
            patch(
                "src.scheduler.stages.parse.should_use_llm",
                return_value=True,
            ),
        ):
            result = await lp.llm_fallback("x" * 200, "f.txt", "src")
        assert result == []
        assert parser_cls.call_args.kwargs["api_key"] == "custom-key"

    async def test_custom_api_key_env_missing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A populated LLM_API_KEY does not substitute for a custom api_key_env."""
        ctx = _make_context({"llm": {"enabled": True, "api_key_env": "MY_KEY"}})
        lp = LinkParser(ctx)
        monkeypatch.setenv("LLM_API_KEY", "default-key")
        monkeypatch.delenv("MY_KEY", raising=False)
        result = await lp.llm_fallback("x" * 200, "f.txt", "src")
        assert result == []


# ===========================================================================
# LinkParser.parse_one_link()
# ===========================================================================


class TestParseOneLink:
    """Cover parse_one_link — lines 263-277."""

    def test_valid_vless(self) -> None:
        """Valid vless link -> Config."""
        cfg = LinkParser.parse_one_link(_vless("x.com"))
        assert cfg is not None
        assert cfg.protocol == "vless"
        assert cfg.address == "x.com"

    def test_valid_trojan(self) -> None:
        """Valid trojan link -> Config."""
        cfg = LinkParser.parse_one_link("trojan://pass@x.com:443")
        assert cfg is not None
        assert cfg.protocol == "trojan"

    def test_no_scheme_separator(self) -> None:
        """No :// found -> None."""
        assert LinkParser.parse_one_link("just-text") is None

    def test_unknown_scheme(self) -> None:
        """Unknown scheme -> None."""
        assert LinkParser.parse_one_link("unknown://x") is None

    def test_parser_exception(self) -> None:
        """Parser raises -> None."""
        from src.parsers import PARSER_BY_SCHEME

        original = PARSER_BY_SCHEME["vmess"]
        parser_mock = MagicMock()
        parser_mock.parse.side_effect = ValueError("bad data")
        PARSER_BY_SCHEME["vmess"] = parser_mock
        try:
            result = LinkParser.parse_one_link("vmess://bad")
            assert result is None
        finally:
            PARSER_BY_SCHEME["vmess"] = original

    def test_empty_link(self) -> None:
        """Empty string -> None."""
        assert LinkParser.parse_one_link("") is None

    def test_whitespace_link(self) -> None:
        """Whitespace string -> None."""
        assert LinkParser.parse_one_link("   ") is None


# ===========================================================================
# Integration: LinkParser full pipeline
# ===========================================================================


class TestLinkParserIntegration:
    """End-to-end flow through LinkParser.run()."""

    async def test_full_pipeline_with_mixed_sources(self) -> None:
        """Multiple source results with different list types."""
        lp = LinkParser(_make_context())
        sources = [
            _ns(
                list_type="blacklist",
                files=[
                    ("bl1.txt", _vless("bl1.example", remark="DE-01")),
                    ("bl2.txt", "trojan://pass@bl2.example:443"),
                ],
                name="black-src",
            ),
            _ns(
                list_type="whitelist",
                files=[("wl.txt", _vless("wl.example", remark="FI-01"))],
                name="white-src",
            ),
            _ns(
                list_type="mixed",
                files=[("mx.txt", "ss://YWVzLTI1Ni1nY206cGFzcw@mx.example:8388")],
                name="mixed-src",
            ),
        ]
        state = await lp.run(PipelineState(sources=sources))
        assert "blacklist" in state.parsed
        assert "whitelist" in state.parsed
        assert "mixed" in state.parsed
        assert len(state.parsed["blacklist"]) == 2
        assert len(state.parsed["whitelist"]) == 1
        assert len(state.parsed["mixed"]) == 1

    async def test_invalid_list_type_falls_to_mixed(self) -> None:
        """Unknown list_type -> mixed group."""
        lp = LinkParser(_make_context())
        result = _ns(
            list_type="invalid-type",
            files=[("f.txt", _vless("x.com"))],
            name="src",
        )
        grouped = await lp.parse_all_by_list([result])
        assert "mixed" in grouped
        assert len(grouped["mixed"]) == 1


# ---------------------------------------------------------------------------
# GeoIP budget: only configs whose country nothing else can supply
# ---------------------------------------------------------------------------


class TestGeoIPCandidateSelection:
    """The lookup budget must go to the configs that really need it."""

    async def test_only_configs_without_a_detectable_country_are_enriched(
        self,
    ) -> None:
        """No parser sets Config.country, so "country is None" selected everyone.

        The budget was then spent on the first N addresses in parse order —
        usually servers whose remark already names the country — while the
        configs that only GeoIP can resolve were left behind.
        """
        ctx = _make_context(
            {
                "validator": {
                    "geoip_enabled": True,
                    "geoip_api_url": "https://ip-api.com/json/{ip}",
                    "geoip_max_lookups": 2,
                }
            },
        )
        lp = LinkParser(ctx)
        enriched: list[str] = []

        async def fake_enrich(configs, api_url=None, **kwargs):
            enriched.extend(cfg.address for cfg in configs)

        files = [
            ("a.txt", _vless("a1.example", remark="Germany-01")),
            ("b.txt", _vless("b1.example", remark="Finland-03")),
            ("c.txt", _vless("c1.example", remark="node-7")),
        ]
        with patch(
            "src.validators.geoip.enrich_configs_geoip",
            side_effect=fake_enrich,
        ):
            result = _ns(list_type="blacklist", files=files, name="src")
            grouped = await lp.parse_all_by_list([result])

        assert len(grouped["blacklist"]) == 3
        assert enriched == ["c1.example"]

    async def test_source_default_country_skips_the_lookup(self) -> None:
        """A source that declares its country needs no request either."""
        ctx = _make_context({"validator": {"geoip_enabled": True}})
        lp = LinkParser(ctx)
        enriched: list[str] = []

        async def fake_enrich(configs, api_url=None, **kwargs):
            enriched.extend(cfg.address for cfg in configs)

        with patch(
            "src.validators.geoip.enrich_configs_geoip",
            side_effect=fake_enrich,
        ):
            result = _ns(
                list_type="blacklist",
                files=[("a.txt", _vless("a1.example", remark="node-7"))],
                name="src",
                default_country="NL",
            )
            await lp.parse_all_by_list([result])

        assert enriched == []

    async def test_hostname_stamp_is_not_frozen_before_geoip(self) -> None:
        """A host-only match must stay correctable, not be stamped at parse.

        "de01.example.com" is a hostname inference — hostings stamp the
        fronting POP into the name, so a German-looking host can be anywhere.
        Assigning it in the parse stage set Config.country, which is exactly
        what made filter_countries skip the config and what the lookup was
        supposed to confirm. GeoIP's answer must win when it has one.
        """
        ctx = _make_context(
            {
                "validator": {
                    "geoip_enabled": True,
                    "geoip_api_url": "https://ip-api.com/json/{ip}",
                }
            }
        )
        lp = LinkParser(ctx)
        enriched: list[str] = []

        async def fake_enrich(configs, api_url=None, **kwargs):
            enriched.extend(cfg.address for cfg in configs)
            for cfg in configs:
                cfg.country = "NL"

        with patch(
            "src.validators.geoip.enrich_configs_geoip",
            side_effect=fake_enrich,
        ):
            result = _ns(
                list_type="blacklist",
                files=[("a.txt", _vless("de01.example.com", remark="node-7"))],
                name="src",
            )
            grouped = await lp.parse_all_by_list([result])

        assert enriched == ["de01.example.com"]
        assert grouped["blacklist"][0].country == "NL"

    async def test_remark_stamp_is_still_frozen_at_parse(self) -> None:
        """The opposite side of the same rule: an operator label is settled.

        Stamping it here is what keeps the country filter from re-running the
        same regex-heavy detection over the whole corpus a second time.
        """
        ctx = _make_context(
            {
                "validator": {
                    "geoip_enabled": True,
                    "geoip_api_url": "https://ip-api.com/json/{ip}",
                }
            }
        )
        lp = LinkParser(ctx)
        enriched: list[str] = []

        async def fake_enrich(configs, api_url=None, **kwargs):
            enriched.extend(cfg.address for cfg in configs)

        with patch(
            "src.validators.geoip.enrich_configs_geoip",
            side_effect=fake_enrich,
        ):
            result = _ns(
                list_type="blacklist",
                files=[("a.txt", _vless("de01.example.com", remark="DE-01"))],
                name="src",
            )
            grouped = await lp.parse_all_by_list([result])

        assert enriched == []
        assert grouped["blacklist"][0].country == "DE"

    async def test_hostname_only_stamp_still_reaches_the_country_filter(
        self,
    ) -> None:
        """Deferring the guess to the filter must not lose it.

        With GeoIP off there is no second opinion, so the country filter has to
        apply the same hostname rule itself — otherwise a host-only stamp
        would disappear entirely instead of merely being deferred.
        """
        ctx = _make_context({"validator": {"geoip_enabled": False}})
        lp = LinkParser(ctx)
        result = _ns(
            list_type="blacklist",
            files=[("a.txt", _vless("de01.example.com", remark="node-7"))],
            name="src",
        )
        grouped = await lp.parse_all_by_list([result])
        assert grouped["blacklist"][0].country is None

        stage = CountryFilter(ctx)
        kept = stage.filter_countries(grouped["blacklist"], list_type="blacklist")
        assert [c.country for c in kept] == ["DE"]


# ===========================================================================
# Unsupported-scheme links must not disable the LLM fallback (audit round 2)
# ===========================================================================


class TestUnsupportedSchemeFallback:
    async def test_wireguard_only_triggers_llm_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A wireguard-only file has no extractable links (wireguard:// was
        removed from the extraction schemes — there is no parser and no
        end-to-end support), so the LLM still gets its chance at the
        surrounding text via the unsupported-content fallback."""
        ctx = _make_context({"llm": {"enabled": True, "min_text_length": 10}})
        lp = LinkParser(ctx)
        monkeypatch.setenv("LLM_API_KEY", "test-key")
        fake_llm = MagicMock()
        fake_llm.extract_links = AsyncMock(return_value=[_vless("llm.example")])
        monkeypatch.setattr(
            "src.scheduler.stages.parse.LLMFallbackParser",
            lambda **kw: fake_llm,
        )
        content = (
            "wireguard://key12345678901234567890123456789012@1.2.3.4:51820 "
            "some messy proxy description text here"
        )
        result = await lp.extract_links(SubscriptionParser(), content, "f.txt", "src")
        assert _vless("llm.example") in result
        assert not any(link.startswith("wireguard://") for link in result)

    async def test_parseable_links_skip_llm_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Files with parseable links never burn LLM budget (as before)."""
        ctx = _make_context({"llm": {"enabled": True, "min_text_length": 10}})
        lp = LinkParser(ctx)
        monkeypatch.setenv("LLM_API_KEY", "test-key")
        fake_llm = MagicMock()
        fake_llm.extract_links = AsyncMock(
            side_effect=AssertionError("LLM must not run")
        )
        monkeypatch.setattr(
            "src.scheduler.stages.parse.LLMFallbackParser",
            lambda **kw: fake_llm,
        )
        result = await lp.extract_links(
            SubscriptionParser(), _vless("x.com"), "f.txt", "src"
        )
        assert result == [_vless("x.com")]

    async def test_llm_budget_charges_http_attempts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One budget unit per file understated paid retries: charge the
        actual HTTP attempts (up to _MAX_RETRIES per file on 429/5xx)."""
        ctx = _make_context({"llm": {"enabled": True, "max_calls_per_run": 50}})
        lp = LinkParser(ctx)
        monkeypatch.setenv("LLM_API_KEY", "test-key")
        fake_llm = MagicMock()
        fake_llm.http_attempts = 0

        async def _extract(_content: str) -> list[str]:
            fake_llm.http_attempts += 3
            return []

        fake_llm.extract_links = _extract
        monkeypatch.setattr(
            "src.scheduler.stages.parse.LLMFallbackParser",
            lambda **kw: fake_llm,
        )
        with patch(
            "src.scheduler.stages.parse.should_use_llm",
            return_value=True,
        ):
            assert await lp.llm_fallback("x" * 200, "f.txt", "src") == []
        assert lp._llm_calls_made == 3
        assert lp._llm_calls_per_source["src"] == 3


def test_geoip_priority_sorts_unsupported_iso_last() -> None:
    """Foreign-ISO remarks go last so the capped API budget serves
    keepable configs first (stable sort keeps parse order in-group)."""
    from src.parsers.base import Config
    from src.scheduler.stages.parse import _geoip_priority

    de = Config("vless", "a.example", 443, "id", remark="DE-01")
    no = Config("vless", "b.example", 443, "id", remark="NO-01")
    plain = Config("vless", "c.example", 443, "id", remark="server")
    cfgs = [no, de, plain]
    cfgs.sort(key=_geoip_priority)
    assert [c.address for c in cfgs] == ["a.example", "c.example", "b.example"]


class TestParserBudgetEdges:
    def test_prepare_links_reports_file_and_character_drops(self) -> None:
        lp = LinkParser(_make_context())
        budget = SourceBudget(max_bytes=100, max_links=10)
        links = [_vless("one.example"), "v" * 40, _vless("two.example")]
        prepared, dropped = lp._prepare_links(
            links,
            budget,
            max_links_per_file=2,
            max_link_chars=20,
        )
        assert prepared == []
        assert dropped == 3

    def test_prepare_links_stops_at_total_byte_boundary(self) -> None:
        lp = LinkParser(_make_context())
        first = "vless://one"
        second = "trojan://two"
        budget = SourceBudget(max_bytes=len(first), max_links=10)
        prepared, dropped = lp._prepare_links(
            [first, second],
            budget,
            max_links_per_file=2,
            max_link_chars=100,
        )
        assert prepared == [first]
        assert dropped == 1
        assert budget.remaining_bytes == 0

    async def test_total_link_budget_allows_exact_limit(self) -> None:
        link = _vless("exact.example")
        lp = LinkParser(
            _make_context(
                {
                    "sources": {
                        "max_total_links": 1,
                        "max_total_link_bytes": len(link.encode("utf-8")),
                    }
                }
            )
        )
        result = _ns(
            list_type="mixed",
            files=[("exact.txt", link), ("extra.txt", _vless("extra.example"))],
            name="src",
        )
        grouped = await lp.parse_all_by_list([result])
        assert len(grouped["mixed"]) == 1
        assert grouped["mixed"][0].address == "exact.example"

    async def test_oversized_link_is_dropped_before_budget_charge(self) -> None:
        lp = LinkParser(_make_context({"sources": {"max_link_chars": 8}}))
        budget = SourceBudget(max_bytes=100, max_links=10)
        prepared, dropped = lp._prepare_links(
            [_vless("large.example")],
            budget,
            max_links_per_file=10,
            max_link_chars=8,
        )
        assert prepared == []
        assert dropped == 1
        assert budget.remaining_bytes == 100


class TestLlmHardCaps:
    async def test_zero_run_budget_disables_calls(self, monkeypatch) -> None:
        monkeypatch.setenv("LLM_API_KEY", "key")
        lp = LinkParser(
            _make_context({"llm": {"enabled": True, "max_calls_per_run": 0}})
        )
        assert await lp.llm_fallback("x" * 200, "f.txt", "src") == []

    async def test_exhausted_run_budget_stops_before_parser(self, monkeypatch) -> None:
        monkeypatch.setenv("LLM_API_KEY", "key")
        lp = LinkParser(
            _make_context({"llm": {"enabled": True, "max_calls_per_run": 1}})
        )
        lp._llm_calls_made = 1
        assert await lp.llm_fallback("x" * 200, "f.txt", "src") == []

    async def test_exhausted_source_budget_stops_before_parser(
        self, monkeypatch
    ) -> None:
        monkeypatch.setenv("LLM_API_KEY", "key")
        lp = LinkParser(
            _make_context(
                {
                    "llm": {
                        "enabled": True,
                        "max_calls_per_run": 10,
                        "max_calls_per_source": 1,
                    }
                }
            )
        )
        lp._llm_calls_per_source["src"] = 1
        assert await lp.llm_fallback("x" * 200, "f.txt", "src") == []

    async def test_zero_source_cap_is_unlimited(self, monkeypatch) -> None:
        monkeypatch.setenv("LLM_API_KEY", "key")
        fake = MagicMock()
        fake.http_attempts = 1
        fake.extract_links = AsyncMock(return_value=[])
        monkeypatch.setattr(
            "src.scheduler.stages.parse.LLMFallbackParser",
            lambda **_kwargs: fake,
        )
        monkeypatch.setattr(
            "src.scheduler.stages.parse.should_use_llm",
            lambda *_args, **_kwargs: True,
        )
        lp = LinkParser(
            _make_context(
                {
                    "llm": {
                        "enabled": True,
                        "max_calls_per_run": 10,
                        "max_calls_per_source": 0,
                    }
                }
            )
        )
        assert await lp.llm_fallback("x" * 200, "f.txt", "src") == []
        assert lp._llm_calls_made == 1

    async def test_malformed_attempt_counter_is_charged_once(self, monkeypatch) -> None:
        monkeypatch.setenv("LLM_API_KEY", "key")

        class _BadAttempts:
            @property
            def http_attempts(self):
                raise TypeError("not numeric")

            async def extract_links(self, _text: str) -> list[str]:
                return []

        fake = _BadAttempts()
        monkeypatch.setattr(
            "src.scheduler.stages.parse.LLMFallbackParser",
            lambda **_kwargs: fake,
        )
        monkeypatch.setattr(
            "src.scheduler.stages.parse.should_use_llm",
            lambda *_args, **_kwargs: True,
        )
        lp = LinkParser(_make_context({"llm": {"enabled": True}}))
        lp._llm_parser = fake
        assert await lp.llm_fallback("x" * 200, "f.txt", "src") == []
        assert lp._llm_calls_made == 1

    async def test_exception_with_malformed_counter_is_still_charged(
        self, monkeypatch
    ) -> None:
        monkeypatch.setenv("LLM_API_KEY", "key")

        class _BadAttempts:
            @property
            def http_attempts(self):
                raise TypeError("not numeric")

            async def extract_links(self, _text: str) -> list[str]:
                raise RuntimeError("provider failed")

        fake = _BadAttempts()
        monkeypatch.setattr(
            "src.scheduler.stages.parse.LLMFallbackParser",
            lambda **_kwargs: fake,
        )
        monkeypatch.setattr(
            "src.scheduler.stages.parse.should_use_llm",
            lambda *_args, **_kwargs: True,
        )
        lp = LinkParser(_make_context({"llm": {"enabled": True}}))
        lp._llm_parser = fake
        assert await lp.llm_fallback("x" * 200, "f.txt", "src") == []
        assert lp._llm_calls_made == 1
        assert lp._llm_calls_per_source["src"] == 1


class TestLlmClientLifecycle:
    async def test_retry_limited_client_blocks_over_budget_request(self) -> None:
        owner = types.SimpleNamespace(
            _retry_attempts=2,
            max_retries=2,
            http_attempts=2,
        )
        underlying = MagicMock()
        limited = _RetryLimitedClient(underlying, owner)
        response = await limited.post("https://api.example")
        assert response.status_code == 400
        assert owner.http_attempts == 1
        underlying.post.assert_not_called()

    async def test_retry_limited_client_closes_underlying_client(self) -> None:
        owner = types.SimpleNamespace(_retry_attempts=0, max_retries=2, http_attempts=0)
        underlying = MagicMock()
        underlying.aclose = AsyncMock()
        limited = _RetryLimitedClient(underlying, owner)
        await limited.aclose()
        underlying.aclose.assert_awaited_once()

    async def test_link_parser_aclose_handles_missing_and_failing_closers(self) -> None:
        lp = LinkParser(_make_context())
        await lp.aclose()
        lp._llm_parser = object()
        await lp.aclose()

        class _FailingCloser:
            async def aclose(self) -> None:
                raise RuntimeError("close failed")

        lp._llm_parser = _FailingCloser()
        await lp.aclose()
        assert lp._llm_parser is None

    async def test_wrapped_llm_parser_clears_retry_client(self) -> None:
        parser = object.__new__(LLMFallbackParser)
        parser._retry_limited_client = object()
        parser._client = None
        await parser.aclose()
        assert parser._retry_limited_client is None


class TestOfflineGeoipFallback:
    async def test_offline_database_path_enriches_configs(self, monkeypatch) -> None:
        seen: dict[str, object] = {}

        async def ensure(**kwargs):
            seen.update(kwargs)
            return "geo.mmdb"

        async def enrich(configs, path):
            seen["path"] = path
            for config in configs:
                config.country = "DE"

        monkeypatch.setattr("src.validators.geoip.ensure_geoip_database", ensure)
        monkeypatch.setattr("src.validators.geoip.enrich_configs_geoip_offline", enrich)
        lp = LinkParser(
            _make_context(
                {
                    "validator": {
                        "geoip_enabled": True,
                        "geoip_mmdb_file": "geo.mmdb",
                        "geoip_mmdb_url": "https://example.com/geo",
                        "geoip_mmdb_sha256": "abc",
                    }
                }
            )
        )
        result = _ns(
            list_type="mixed",
            files=[("f.txt", _vless("offline.example"))],
            name="src",
        )
        grouped = await lp.parse_all_by_list([result])
        assert grouped["mixed"][0].country == "DE"
        assert seen["path"] == "geo.mmdb"
        assert seen["url"] == "https://example.com/geo"
        assert seen["sha256"] == "abc"

    async def test_offline_database_failure_falls_back(
        self, monkeypatch, caplog
    ) -> None:
        caplog.set_level("WARNING")

        async def fail(**_kwargs):
            raise RuntimeError("database unavailable")

        monkeypatch.setattr("src.validators.geoip.ensure_geoip_database", fail)
        lp = LinkParser(_make_context())
        assert await lp._ensure_offline_geoip({}, "geo.mmdb") is None
        assert "Offline GeoIP database unavailable" in caplog.text
