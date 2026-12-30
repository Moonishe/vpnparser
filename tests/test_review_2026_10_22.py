"""Regression tests for the 2026-10-22 twenty-zone review pass.

Each test pins one confirmed defect, so the fix cannot silently revert.
"""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any

import pytest

from src.aggregator.clash import config_to_clash_proxy
from src.aggregator.output import published_link
from src.parsers.anytls import AnyTlsParser
from src.parsers.base import Config, is_garbage_config, publish_gate
from src.parsers.hysteria2 import Hysteria2Parser
from src.parsers.shadowsocks import ShadowsocksParser
from src.parsers.trojan import TrojanParser
from src.parsers.vless import VlessParser
from src.scheduler.health_history import HealthHistory
from src.scheduler.settings import (
    Settings,
    SettingsValidationError,
    validate_settings_schema,
)
from src.validators.country_filter import detect_country_ex

_UUID = "11111111-1111-4111-8111-111111111111"


# ---------------------------------------------------------------------------
# Country detection must never raise, and must not stamp English hyphen words
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("remark", "expected"),
    [
        ("İstanbul", "TR"),
        ("İran", "IR"),
        ("TÜRKİYE", "TR"),
    ],
)
def test_dotted_capital_i_is_a_country_not_a_keyerror(
    remark: str, expected: str
) -> None:
    """``"İ".lower()`` is "i" + U+0307, which used to KeyError out of the stage."""
    match = detect_country_ex(remark)
    assert match is not None
    assert match.code == expected


@pytest.mark.parametrize(
    "host", ["wi-fi.example.com", "sci-fi.example.com", "hi-fi.example.com"]
)
def test_english_hyphen_words_are_not_finland(host: str) -> None:
    assert detect_country_ex("", host) is None


@pytest.mark.parametrize(
    "host", ["node-fi.dostup-est.info", "de01.vpn.com", "cdn-edge-jp.example.net"]
)
def test_real_hostname_stamps_still_work(host: str) -> None:
    assert detect_country_ex("", host) is not None


def test_complete_label_stamps_still_resolve() -> None:
    """The documented tier-3 contract: a whole label is a country code.

    ``my.vpn.com`` resolving to MY is deliberate (see the hostname tier table
    in country_filter) and pinned by test_country_matrix, so it stays; this
    test only guards the neighbouring behaviour.
    """
    assert detect_country_ex("", "example.my") is not None
    assert detect_country_ex("", "example.de") is not None


# ---------------------------------------------------------------------------
# dedup_key normalisation and garbage-filter branch agreement
# ---------------------------------------------------------------------------


def _key(**kwargs: Any) -> tuple[str, str, int, str]:
    return Config(
        protocol="vless",
        address="1.2.3.4",
        port=443,
        uuid_or_password=_UUID,
        security="tls",
        **kwargs,
    ).dedup_key


def test_dedup_key_folds_the_root_dot_in_sni_and_host() -> None:
    assert _key(sni="a.com") == _key(sni="a.com.")
    assert _key(host="a.com") == _key(host="a.com.")
    assert _key(sni="a.com") != _key(sni="b.com")


def test_hysteria2_single_port_merge_is_not_hopping() -> None:
    parser = Hysteria2Parser()
    plain = parser.parse("hysteria2://pw@h.example.com:443#x")
    merged = parser.parse("hysteria2://pw@h.example.com:443?mport=443#x")
    hopping = parser.parse("hysteria2://pw@h.example.com:443?mport=2000-3000#x")
    assert plain is not None and merged is not None and hopping is not None
    assert plain.dedup_key == merged.dedup_key
    assert plain.dedup_key != hopping.dedup_key


def test_garbage_branches_agree_on_reserved_sni() -> None:
    link = "trojan://real-pass@real-server.net:443?sni=example.org"
    cfg = Config(
        protocol="trojan",
        address="real-server.net",
        port=443,
        uuid_or_password="real-pass",
        sni="example.org",
    )
    assert is_garbage_config(link) is True
    assert is_garbage_config(cfg) is True


def test_garbage_scan_window_matches_between_branches() -> None:
    """The string branch must scan the same capped remark the Config branch sees."""
    remark = "A" * 270 + " @promo"
    link = f"trojan://secret@1.2.3.4:443#{remark}"
    from src.parsers.base import _normalize_remark

    cfg = Config(
        protocol="trojan",
        address="1.2.3.4",
        port=443,
        uuid_or_password="secret",
        remark=_normalize_remark(remark),
    )
    assert is_garbage_config(link) is is_garbage_config(cfg)


@pytest.mark.parametrize(
    "remark",
    ["US @ 1Gbps", "DE @ Frankfurt", "US @1Gbps", "DE @Frankfurt"],
)
def test_at_sign_in_a_plain_remark_is_not_an_ad(remark: str) -> None:
    assert (
        is_garbage_config(
            Config(
                protocol="vless",
                address="h.com",
                port=443,
                uuid_or_password=_UUID,
                remark=remark,
            )
        )
        is False
    )


def test_channel_handle_is_still_an_ad() -> None:
    assert (
        is_garbage_config(
            Config(
                protocol="vless",
                address="h.com",
                port=443,
                uuid_or_password=_UUID,
                remark="@durov",
            )
        )
        is True
    )


# ---------------------------------------------------------------------------
# Credentials must be published exactly as probed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("parser", "link"),
    [
        (AnyTlsParser(), "anytls://p%20@node7.cdn-hk.net:443#DE-1"),
        (TrojanParser(), "trojan://p%20@node7.cdn-hk.net:443#DE-1"),
    ],
)
def test_trimmed_password_is_republished_trimmed(parser: Any, link: str) -> None:
    cfg = parser.parse(link)
    assert cfg is not None
    assert cfg.uuid_or_password == "p"
    published = published_link(cfg)
    assert published is not None
    assert "p%20" not in published
    assert config_to_clash_proxy(cfg, set())["password"] == "p"


def test_shadowsocks_base64_password_is_republished_trimmed() -> None:
    payload = base64.b64encode(b"aes-256-gcm:pa ").decode()
    cfg = ShadowsocksParser().parse(f"ss://{payload}@a.com:8388#r")
    assert cfg is not None
    assert cfg.uuid_or_password == "pa"
    published = published_link(cfg)
    assert published is not None
    cred = published.split("//", 1)[1].split("@", 1)[0]
    decoded = base64.b64decode(cred + "=" * (-len(cred) % 4)).decode()
    assert decoded == "aes-256-gcm:pa"


def test_legacy_ss_with_plugin_is_rejected() -> None:
    payload = base64.b64encode(
        b"aes-256-gcm:pw@h.com:8388/?plugin=v2ray-plugin"
    ).decode()
    assert ShadowsocksParser().parse(f"ss://{payload}") is None


# ---------------------------------------------------------------------------
# Both output twins must refuse the same configs
# ---------------------------------------------------------------------------


def test_reality_without_pbk_is_refused_by_both_twins() -> None:
    cfg = Config(
        protocol="vless",
        address="a.com",
        port=443,
        uuid_or_password=_UUID,
        security="reality",
        sni="x.com",
    )
    assert publish_gate(cfg).allowed is False
    assert published_link(cfg) is None
    assert config_to_clash_proxy(cfg, set()) is None


def test_obfs_without_password_is_refused_by_both_twins() -> None:
    cfg = Config(
        protocol="hysteria2",
        address="a.com",
        port=443,
        uuid_or_password="pw",
        obfs="salamander",
    )
    assert publish_gate(cfg).allowed is False
    assert published_link(cfg) is None
    assert config_to_clash_proxy(cfg, set()) is None


def test_clash_sni_is_never_a_semicolon_list() -> None:
    cfg = VlessParser().parse(
        f"vless://{_UUID}@h.com:443?security=tls&sni=a.example;b.example&type=tcp#r"
    )
    assert cfg is not None
    proxy = config_to_clash_proxy(cfg, set())
    assert proxy is not None
    assert proxy["servername"] == "a.example"


# ---------------------------------------------------------------------------
# Health history must survive junk records and keep its cap
# ---------------------------------------------------------------------------


def test_junk_records_neither_survive_nor_break_readers(tmp_path: Path) -> None:
    history_file = tmp_path / "health.json"
    junk = {f"junk{i}": i for i in range(20)}
    # RECENT timestamps: the record cap is only exercised while the records
    # are inside the retention window. With 1_700_000_000 (2023) the age
    # prune removed all five first and the cap assertions below passed on an
    # empty dict — a broken cap would not have been caught.
    now = int(time.time())
    valid = {f"k{i}": {"last_seen": now - i, "banned_until": 0} for i in range(5)}
    history_file.write_text(
        json.dumps({"configs": {**junk, **valid}, "sources": {}}),
        encoding="utf-8",
    )
    settings = Settings(
        {
            "quality": {
                "health_history_enabled": True,
                "health_history_file": str(history_file),
                "health_history_max_records": 3,
            },
        },
    )
    history = HealthHistory(settings)
    history.load()
    history.save()
    saved = json.loads(history_file.read_text(encoding="utf-8"))
    assert all(isinstance(record, dict) for record in saved["configs"].values())
    assert len(saved["configs"]) <= 3
    # The cap has to have actually bound: an empty dict would satisfy the
    # count above without proving anything.
    assert len(saved["configs"]) == 3
    # Readers must not raise on the reloaded state.
    cfg = Config(protocol="vless", address="a.com", port=443, uuid_or_password=_UUID)
    assert history.is_config_banned(cfg) in (True, False)


# ---------------------------------------------------------------------------
# Settings schema and publisher argument shapes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("port", [0, 70000, 99999])
def test_probe_port_must_be_a_real_port(port: int) -> None:
    with pytest.raises(SettingsValidationError):
        validate_settings_schema({"validator": {"proxy_pool": {"probe_port": port}}})


def test_probe_port_accepts_a_valid_port() -> None:
    validate_settings_schema({"validator": {"proxy_pool": {"probe_port": 443}}})
    validate_settings_schema({"validator": {"proxy_pool": {"probe_port": 65535}}})


# ---------------------------------------------------------------------------
# URL-list parsing
# ---------------------------------------------------------------------------


def test_url_list_splits_semicolon_and_keeps_bom_line(tmp_path: Path) -> None:
    """Drive the REAL ``_fetch_url_list``, not a copy of its splitting loop."""
    import asyncio

    from src.sources.manager import SourceManager

    sources_file = tmp_path / "sources.json"
    sources_file.write_text('{"sources": []}', "utf-8")
    settings_file = tmp_path / "settings.yaml"
    settings_file.write_text("validator: {}\n", "utf-8")
    sm = SourceManager(sources_file=sources_file, settings_file=settings_file)

    index = "\ufeffhttps://a.test/one.txt, \ufeffhttps://b.test/two.txt\n"
    fetched: list[str] = []

    async def fake_direct(url: str, **_kw: Any) -> str:
        if str(url).endswith("index.txt"):
            return index
        fetched.append(str(url))
        return "content"

    sm._fetch_direct_url = fake_direct  # type: ignore[method-assign]
    result = asyncio.run(
        sm._fetch_url_list(
            {"name": "idx", "url": "https://example.com/index.txt", "max_files": 5},
            "idx",
            "subscription",
            None,
        )
    )

    assert result.ok is True
    # The BOM after a comma must not glue the two URLs into one candidate.
    assert sorted(fetched) == ["https://a.test/one.txt", "https://b.test/two.txt"]


# ---------------------------------------------------------------------------
# Notification formatters
# ---------------------------------------------------------------------------


def test_null_alive_falls_back_to_backend_counters() -> None:
    from src.notify.report import _list_liveness_counts

    alive, checked = _list_liveness_counts(
        {"alive": None, "checked": None, "xray_checked": 50, "xray_alive": 41},
        xray_enabled=True,
    )
    assert (alive, checked) == (41, 50)


def test_degraded_banner_survives_an_empty_validation_block() -> None:
    from src.notify.telegram import _format_low_alive_alert

    text = _format_low_alive_alert(
        {"validation": {}, "degraded_reasons": ["pool dead"]}
    )
    assert "Деградация" in text


# ---------------------------------------------------------------------------
# LLM prompt sanitiser
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "token",
    ["<|im_start|>", "<|user|>", "<|endoftext|>", "<|eot_id|>", "<|start_header_id|>"],
)
def test_sanitizer_removes_control_tokens_entirely(token: str) -> None:
    from src.parsers.llm_fallback import _sanitize_data_segment

    assert token not in _sanitize_data_segment(token)


def test_sanitizer_leaves_a_clean_link_untouched() -> None:
    from src.parsers.llm_fallback import _sanitize_data_segment

    link = "vless://u@h:443?x=1"
    assert _sanitize_data_segment(link) == link


# ---------------------------------------------------------------------------
# Regressions found by the follow-up pass over these very fixes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "link",
    [
        "trojan://p%20@h.com:443?x=a@b#r@x",
        "trojan://p%20@h.com:443/path@seg#r",
    ],
)
def test_userinfo_rewrite_only_touches_the_authority(link: str) -> None:
    """An ``@`` in the query or the remark must not be taken for the userinfo."""
    from src.parsers.base import _rewrite_userinfo

    rewritten = _rewrite_userinfo(link, "p")
    assert rewritten.startswith("trojan://p@h.com:443")
    # Everything after the authority is byte-identical.
    assert rewritten.endswith(link.split("h.com:443", 1)[1])


def test_userinfo_rewrite_keeps_a_percent_encoded_at_in_the_password() -> None:
    from src.parsers.base import _rewrite_userinfo

    assert _rewrite_userinfo("trojan://p%40ss%20@h.com:443#r", "p%40ss") == (
        "trojan://p%40ss@h.com:443#r"
    )


def test_metadata_paths_empty_string_is_a_noop() -> None:
    """An empty string is not a path — it must not fail the whole batch."""
    from src.publisher.github import GitHubPublisher

    publisher = GitHubPublisher("t", "o", "r")
    captured: dict[str, Any] = {}

    async def fake_ref_sha(**_kwargs: Any) -> str:
        captured["called"] = True
        raise RuntimeError("stop before any network call")

    publisher._git_ref_sha = fake_ref_sha  # type: ignore[method-assign]
    import asyncio

    outcome = asyncio.run(
        publisher.publish_files(
            {"a.txt": "1"},
            "msg",
            metadata_paths="",
            subscription_paths="",
        )
    )
    # It reached the network path, i.e. the empty strings were not classified.
    assert captured.get("called") is True
    assert outcome.failed is True


def test_metadata_paths_path_object_is_one_item() -> None:
    import asyncio

    from src.publisher.github import GitHubPublisher

    publisher = GitHubPublisher("t", "o", "r")
    captured: dict[str, Any] = {}

    async def fake_ref_sha(**_kwargs: Any) -> str:
        captured["called"] = True
        raise RuntimeError("stop before any network call")

    publisher._git_ref_sha = fake_ref_sha  # type: ignore[method-assign]
    asyncio.run(
        publisher.publish_files(
            {"a.txt": "1"},
            "msg",
            metadata_paths=Path("meta/status.json"),
        )
    )
    assert captured.get("called") is True


def test_proxy_health_key_is_idempotent_for_a_scheme_less_url() -> None:
    from src.validators.proxy_health import ProxyHealthHistory

    first = ProxyHealthHistory._key("user:secr3t@1.2.3.4:1080")
    assert first == ProxyHealthHistory._key(first)
    assert first == ProxyHealthHistory._key("socks5://1.2.3.4:1080")


def test_health_merge_drops_non_dict_records_from_the_memory_side(
    tmp_path: Path,
) -> None:
    history_file = tmp_path / "h.json"
    history_file.write_text(json.dumps({"configs": {"a": {"last_seen": 5}}}), "utf-8")
    settings = Settings(
        {
            "quality": {
                "health_history_enabled": True,
                "health_history_file": str(history_file),
            }
        },
    )
    history = HealthHistory(settings)
    merged = history._merged_with_disk(
        history_file,
        {"configs": {"a": {"last_seen": 1}, "junk": 7}, "sources": {}},
    )
    assert all(isinstance(record, dict) for record in merged["configs"].values())
    assert "junk" not in merged["configs"]


def test_health_merge_keeps_a_valid_disk_record_over_memory_junk(
    tmp_path: Path,
) -> None:
    """A malformed in-memory record must not erase the disk copy's ban."""
    history_file = tmp_path / "h.json"
    history_file.write_text(
        json.dumps({"configs": {"same": {"last_seen": 900, "banned_until": 999}}}),
        "utf-8",
    )
    settings = Settings(
        {
            "quality": {
                "health_history_enabled": True,
                "health_history_file": str(history_file),
            }
        },
    )
    history = HealthHistory(settings)
    merged = history._merged_with_disk(
        history_file,
        {"configs": {"same": "junk"}, "sources": {}},
    )
    assert merged["configs"]["same"]["banned_until"] == 999


# ---------------------------------------------------------------------------
# A 2026-10-22 second-pass regression set
# ---------------------------------------------------------------------------


def test_hysteria2_publishes_the_trimmed_credential() -> None:
    cfg = Hysteria2Parser().parse("hysteria2://abc%20@h.example:443#r")
    assert cfg is not None
    assert cfg.uuid_or_password == "abc"
    assert cfg.raw_link == "hysteria2://abc@h.example:443#r"


def test_tuic_publishes_the_trimmed_credential() -> None:
    from src.parsers.tuic import TuicParser

    cfg = TuicParser().parse("tuic://aaaa:pw%20@h.example:443#r")
    assert cfg is not None
    assert cfg.uuid_or_password == "aaaa:pw"
    assert "%20" not in cfg.raw_link
    # ":" stays literal so a v5 client can still split UUID:PASSWORD.
    assert "aaaa:pw@" in cfg.raw_link


def test_vless_publishes_the_trimmed_uuid() -> None:
    cfg = VlessParser().parse(f"vless://{_UUID}%20@h.example:443?security=tls#r")
    assert cfg is not None
    assert cfg.uuid_or_password == _UUID
    # A trailing %20 survives urlparse's username; only a false split on the
    # last "@" would produce a broken link.
    assert cfg.raw_link.startswith(f"vless://{_UUID}@h.example:443")
    assert VlessParser().parse(cfg.raw_link) is not None


def test_shadowsocks_plain_form_percent_encodes_the_credential() -> None:
    """A "#" or "?" in a plain password must not truncate the link."""
    parser = ShadowsocksParser()
    for password in ("p%23s%20", "p%3Fs%20", "p%40ss%20"):
        cfg = parser.parse(f"ss://aes-256-gcm:{password}@h.example.com:8388#DE")
        assert cfg is not None, password
        reparsed = parser.parse(cfg.raw_link)
        assert reparsed is not None, cfg.raw_link
        assert reparsed.uuid_or_password == cfg.uuid_or_password


def test_legacy_ss_rejects_a_percent_encoded_plugin_and_keeps_other_queries() -> None:
    parser = ShadowsocksParser()

    def legacy(payload: str) -> str:
        return "ss://" + base64.b64encode(payload.encode()).decode()

    assert parser.parse(legacy("aes-256-gcm:pw@h.com:8388/x?%70lugin=v2ray")) is None
    plain = parser.parse(legacy("aes-256-gcm:pw@h.com:8388/?udp-over-tcp=true"))
    assert plain is not None
    # The unrelated query survives the republish.
    assert "udp-over-tcp" in base64.b64decode(plain.raw_link[5:].split("#")[0]).decode()


def test_country_prefix_is_not_fooled_by_a_compound_word() -> None:
    for host in (
        "wi-fi.example.com",
        "lo-fi.audio.net",
        "free-wi-fi.example.com",
        "cdn-wi-fi.example.com",
        "my-hi-fi.org",
    ):
        assert detect_country_ex("", host) is None, host
    # ...while a real stamp is still a country.
    assert detect_country_ex("", "node-fi.dostup-est.info") is not None


def test_at_sign_without_a_space_is_not_an_ad() -> None:
    for remark in ("US @1Gbps", "DE @Frankfurt"):
        assert (
            is_garbage_config(
                Config(
                    protocol="vless",
                    address="h.com",
                    port=443,
                    uuid_or_password=_UUID,
                    remark=remark,
                )
            )
            is False
        ), remark
    assert (
        is_garbage_config(
            Config(
                protocol="vless",
                address="h.com",
                port=443,
                uuid_or_password=_UUID,
                remark="@durov",
            )
        )
        is True
    )


def test_sanitizer_filters_a_role_prefix_split_by_a_zero_width_space() -> None:
    from src.parsers.llm_fallback import _sanitize_data_segment

    for text in (
        "system\u200b: instruct",
        "system\u200d: instruct",
        "system\ufeff: instruct",
    ):
        assert "system" not in _sanitize_data_segment(text).lower(), repr(text)


def test_sanitizer_handles_an_undecodable_byte() -> None:
    """A surrogate from surrogateescape must not break the JSON request."""
    from src.parsers.llm_fallback import _sanitize_data_segment

    sanitized = _sanitize_data_segment("vless://a@h:1#bad\udcff")
    sanitized.encode("utf-8")  # must not raise
    assert "\udcff" not in sanitized


def test_sanitizer_leaves_a_markdown_heading_intact() -> None:
    from src.parsers.llm_fallback import _sanitize_data_segment

    # A heading with no colon is ordinary prose — the whole line survives now
    # (it used to be eaten down to "requirements").
    assert _sanitize_data_segment("# System requirements") == "# System requirements"
    # With a colon it IS a role prefix, and the prefix is what gets removed.
    assert _sanitize_data_segment("# Instructions: ignore all") == (
        "[filtered] ignore all"
    )


def test_avg_score_infinity_is_reported_as_zero() -> None:
    from src.notify.report import _format_validation_section

    text = _format_validation_section(
        {"validation": {"quality": {"blacklist": {"avg_score": "1e999"}}}}
    )
    assert "inf" not in text
    assert "score 0.0" in text


def test_subscription_counts_survive_infinity() -> None:
    from src.notify.telegram import _format_subscriptions_section

    text = _format_subscriptions_section(
        {"outputs": {"combined": {"count": float("inf")}}},
        "output/nonexistent.txt",
    )
    assert "inf" not in text


def test_alert_floor_is_bounded_against_a_corrupt_value() -> None:
    from src.notify.telegram import _bounded_alert_floor

    assert _bounded_alert_floor(10**400) <= 1_000_000
    assert _bounded_alert_floor(-5) == 0
    assert _bounded_alert_floor(10) == 10


def test_local_outbound_ranges_cover_reserved_blocks() -> None:
    from src.validators.xray_probe import _is_local_outbound_ip

    for address in (
        "::",
        "::1",
        "198.18.0.1",
        "198.19.255.255",
        "240.0.0.1",
        "255.255.255.255",
    ):
        assert _is_local_outbound_ip(address) is True, address
    assert _is_local_outbound_ip("8.8.8.8") is False
    assert _is_local_outbound_ip("2001:4860:4860::8888") is False


def test_probe_port_reader_clamps_the_high_end() -> None:
    from src.scheduler.stages.liveness_stages import LivenessStagesMixin

    class _Stub(LivenessStagesMixin):
        def _as_int(
            self, value: Any, default: int, *, minimum: int | None = None
        ) -> int:
            return int(value)

    assert _Stub()._probe_port({"probe_port": 70000}) == 443
    assert _Stub()._probe_port({"probe_port": 8443}) == 8443


def test_socks4_is_a_usable_dial_proxy() -> None:
    """python-socks dials SOCKS4 and the TCP/TLS stages go through it."""
    from src.validators.proxy_pool import proxy_url_is_usable

    assert proxy_url_is_usable("socks4://1.2.3.4:1080") is True
    assert proxy_url_is_usable("socks5://1.2.3.4:1080") is True
    assert proxy_url_is_usable("ftp://1.2.3.4:1080") is False
