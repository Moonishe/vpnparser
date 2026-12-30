"""Regressions for the 2026-09 full-project audit.

One test per fixed defect, named after what broke. Grouped by the module the
bug lived in so a failure points straight at the area.
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from src.parsers.base import Config
from src.parsers.hysteria2 import Hysteria2Parser
from src.parsers.trojan import TrojanParser
from src.parsers.vless import VlessParser
from src.scheduler.settings import Settings, SettingsValidationError
from src.scheduler.stages.liveness_stages import (
    LivenessStagesMixin,
    _ProbeLog,
)

UU = "11111111-1111-4111-8111-111111111111"


# ---------------------------------------------------------------------------
# parsers: dedup_key field boundaries
# ---------------------------------------------------------------------------
def test_dedup_key_distinguishes_empty_neighbour_fields() -> None:
    """An empty field must still anchor its slot in the dedup hash.

    The length prefix used to be emitted only for non-empty values, so
    host="a",sni=None hashed exactly like host=None,sni="a" and deduplicate()
    dropped a distinct live endpoint.
    """

    def cfg(**kw: Any) -> Config:
        return Config("vless", "h.example", 443, UU, **kw)

    assert cfg(host="a.example").dedup_key != cfg(sni="a.example").dedup_key
    assert (
        cfg(network="ws", path="/ws").dedup_key
        != cfg(network="ws", host="/ws").dedup_key
    )
    # A different host must still produce a different key.
    assert cfg(host="a.example").dedup_key != cfg(host="b.example").dedup_key


def test_dedup_key_ignores_obfs_password_when_obfs_inactive() -> None:
    """`?obfs=none` means no obfs, so its password must not split the key."""
    base = Config("hysteria2", "h", 443, "p", obfs=None)
    with_password = Config(
        "hysteria2", "h", 443, "p", obfs=None, obfs_password="ignored"
    )
    assert with_password.dedup_key == base.dedup_key
    # An ACTIVE obfs with a different password is a different endpoint.
    alpha = Config("hysteria2", "h", 443, "p", obfs="salamander", obfs_password="x")
    beta = Config("hysteria2", "h", 443, "p", obfs="salamander", obfs_password="y")
    assert alpha.dedup_key != beta.dedup_key


def test_dedup_key_merges_authority_port_with_mport() -> None:
    """Authority port + ``?mport=`` describe one port set, in parser and key.

    The parser used to let the authority port win and drop the range, and the
    dedup fallback agreed — so ``host:443?mport=2000-3000`` and ``host:443``
    hashed alike and deduplicate() kept the first-seen spelling, dropping the
    other. Both must now see the merged set.
    """
    p = Hysteria2Parser()
    with_mport = p.parse("hysteria2://pass@host.example:443?mport=2000-3000#r")
    without = p.parse("hysteria2://pass@host.example:443#r")
    assert with_mport is not None and without is not None
    assert with_mport.hopping_port_range == "443,2000-3000"
    assert with_mport.dedup_key != without.dedup_key
    # The merged spec is the endpoint selector, so the two spellings of it
    # (authority range vs mport) still dedup against each other.
    ranged = p.parse("hysteria2://pass@host.example?mport=2000-3000#r")
    assert ranged is not None
    assert ranged.hopping_port_range == "2000-3000"
    assert ranged.dedup_key != without.dedup_key
    assert (
        p.parse("hysteria2://pass@host.example:2000-3000#r").dedup_key
        == ranged.dedup_key  # type: ignore[union-attr]
    )
    # A redundant mport naming the same range adds nothing to the key.
    redundant = p.parse("hysteria2://pass@host.example:2000-3000?mport=2000-3000#r")
    assert redundant is not None
    assert redundant.hopping_port_range == "2000-3000"
    assert redundant.dedup_key == ranged.dedup_key
    # A hand-built Config (no hopping_port_range) reaches the same verdict
    # through the raw_link fallback. The remaining parser-set fields are
    # spelled out because the key hashes them.
    fallback = Config(
        "hysteria2",
        "host.example",
        443,
        "pass",
        network="quic",
        security="tls",
        tls_insecure=False,
        raw_link="hysteria2://pass@host.example:443?mport=2000-3000#r",
    )
    assert fallback.dedup_key == with_mport.dedup_key


def _hop_key(spec: str) -> str:
    """dedup_key of a Hysteria2 link whose endpoint is a hopping range."""
    cfg = Config(
        "hysteria2",
        "h.example",
        443,
        UU,
        raw_link=f"hysteria2://{UU}@h.example:{spec}?sni=s.example#r",
    )
    return cfg.dedup_key


@pytest.mark.parametrize(
    ("spec", "equivalent"),
    [
        # Overlapping spans describe one port set.
        ("1000-2000,1500-3000", "1000-3000"),
        ("1500-3000,1000-2000", "1000-3000"),
        # A port shared by two spans adds nothing.
        ("1000-1500,1500-2000", "1000-2000"),
        # Contiguous spans are the same set: 10..20 plus 21..30 is 10..30.
        # Without the +1 the merge missed these and deduplicate() kept both
        # spellings of one endpoint.
        ("10-20,21-30", "10-30"),
        ("443-450,451-500", "443-500"),
        # Unsorted and zero-padded spellings of the same set.
        ("100-200,50-60,300-400", "50-60,100-200,300-400"),
        ("00500,443-450", "443-450,500"),
    ],
)
def test_hopping_ranges_covering_the_same_ports_dedup(
    spec: str, equivalent: str
) -> None:
    """Two spellings of one Hysteria2 port set must produce one dedup key, or
    deduplicate() publishes the same endpoint twice."""
    assert _hop_key(spec) == _hop_key(equivalent)


@pytest.mark.parametrize(
    ("left", "right"),
    [
        # A real gap is a different port set, so it must stay distinct.
        ("10-20,22-30", "10-30"),
        ("1000-2000", "1000-2001"),
        ("10-20,30-40", "10-40"),
    ],
)
def test_hopping_ranges_with_a_real_gap_stay_distinct(left: str, right: str) -> None:
    assert _hop_key(left) != _hop_key(right)


@pytest.mark.parametrize("spec", ["443-500-600", "1-2,3-4,5-6-7", "30-10"])
def test_dedup_key_survives_malformed_hopping_specs(spec: str) -> None:
    """dedup_key is on the filter hot path and must be a total function:
    _HOPPING_RANGE_RE is loose enough to admit multi-hyphen and reversed
    entries, and int() used to raise ValueError on them. Unparseable specs
    fall back to their raw spelling, which still distinguishes endpoints.

    The first statement is the totality guard: reaching the comparison at all
    is the assertion, since a raising dedup_key fails the test outright.
    """
    key = _hop_key(spec)
    assert key
    assert key != _hop_key("443-500")


def test_country_code_underscore_is_a_word_character() -> None:
    """`_` must be inside the ambiguous-code word class, otherwise a remark
    like `server_US_01` lost its country and the config bypassed the
    blacklist. Deleting it from the class used to break nothing.
    """
    from src.validators.country_filter import detect_country

    # `_` is in the ambiguous-code word class, so the code is still found
    # behind an underscore and the blacklist can act on it.
    assert detect_country("US_01") == "US"
    assert detect_country("server_US_01") == "US"
    assert detect_country("TH_5") == "TH"
    assert detect_country("US-") == "US"
    # The neighbouring cases that motivated the class: a lettered suffix or a
    # preceding word must NOT be read as a country.
    assert detect_country("USx_01") is None


def test_country_filter_runs_before_dedup() -> None:
    """Order regression guard. dedup_key deliberately excludes remark while
    country detection reads it, so an opaque duplicate used to win dedup and
    the country filter then dropped the only link that would have shipped.
    Swapping the two steps back used to leave the suite green, because the
    existing order tests used either distinct countries or identical configs.

    The opaque copy must come FIRST: deduplicate() keeps the first-seen
    survivor, so with the country-bearing config first the test passes either
    way and the ordering is never exercised.
    """
    from src.scheduler.context import PipelineContext
    from src.scheduler.stages.filter import PreprocessFilter

    keep = Config("vmess", "a.example", 443, UU, remark="\U0001f1e9\U0001f1ea")
    drop = Config("vmess", "a.example", 443, UU, remark="opaque-duplicate")
    # Same dedup key (remark excluded), only the country-bearing one allowed.
    assert keep.dedup_key == drop.dedup_key

    stage = PreprocessFilter(
        PipelineContext(
            settings=Settings({"validator": {"allowed_countries": ["DE"]}}),
            github_token=None,
            sources_path="missing.json",
        )
    )
    result = stage.preprocess([drop, keep], label="test")
    assert [cfg.remark for cfg in result] == [keep.remark]


@pytest.mark.parametrize(
    "link",
    [
        f"vless://{UU}@h.example:443?allowInsecure=1",
        "trojan://pw@h.example:443?insecure=1",
    ],
)
def test_vless_trojan_read_insecure_like_every_other_protocol(link: str) -> None:
    """Every protocol records an explicit verification bypass, then refuses it.

    vmess read ``allowInsecure``/``pinSHA256`` and vless/trojan did not, so the
    same server was dropped as one link and published as the other — and the
    published one told the subscriber's client to skip verification. The L3
    policy (:data:`src.parsers.base.INSECURE_L3_POLICY`) is now decided from the
    parsed flag for every protocol, so the parser must record it everywhere.
    """
    parser = VlessParser() if link.startswith("vless") else TrojanParser()
    cfg = parser.parse(link)
    assert cfg is not None
    assert cfg.tls_insecure is True
    assert cfg.certificate_pin is None
    # A link that says nothing at all keeps the field unset, so it still hashes
    # like the same server reached through a link without the parameter.
    plain = parser.parse(
        f"vless://{UU}@h.example:443"
        if link.startswith("vless")
        else "trojan://pw@h.example:443"
    )
    assert plain is not None
    assert plain.tls_insecure is None
    assert plain.certificate_pin is None

    # ...and both twins refuse it, so no published working config can disagree
    # with the probe verdict.
    from src.aggregator.clash import config_to_clash_proxy
    from src.validators.xray_probe import _stream_settings

    assert _stream_settings(cfg) is None
    assert config_to_clash_proxy(cfg, set()) is None
    from src.aggregator.output import generate_plain

    assert link not in generate_plain([cfg])
    # A pin is the supported alternative and keeps the config in every twin.
    # (security=tls so the pinned digest is a thing the probe can enforce at
    # all — a pin on a plaintext link is not expressible anywhere.)
    pinned_link = (
        f"vless://{UU}@h.example:443?security=tls&pinSHA256="
        if link.startswith("vless")
        else "trojan://pw@h.example:443?pinSHA256="
    ) + ":".join(f"{value:02X}" for value in range(32))
    pinned = parser.parse(pinned_link)
    assert pinned is not None and pinned.certificate_pin is not None
    assert _stream_settings(pinned) is not None
    assert config_to_clash_proxy(pinned, set()) is not None
    assert pinned.raw_link in generate_plain([pinned])


def test_xray_probe_still_fails_closed_on_insecure() -> None:
    """The fail-closed policy the parsers rely on, pinned from the probe side."""
    from src.validators.xray_probe import _stream_settings

    cfg = Config("vless", "h.example", 443, UU, security="tls", tls_insecure=True)
    assert _stream_settings(cfg) is None
    # A pin is the supported way to accept a self-signed endpoint.
    pin = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    pinned = Config(
        "vless",
        "h.example",
        443,
        UU,
        security="tls",
        tls_insecure=True,
        certificate_pin=pin,
    )
    assert _stream_settings(pinned) is not None


# ---------------------------------------------------------------------------
# settings: schema
# ---------------------------------------------------------------------------
def test_allowed_countries_by_list_honours_alias_and_case() -> None:
    """The schema accepts list-type aliases but stored the raw key, so
    BLACKLIST:/black: passed validation and then silently did nothing."""
    from src.scheduler.stages.filter import CountryFilter

    cfg = Config("vless", "de.example", 443, "u", country="DE")
    for key in ("blacklist", "BLACKLIST", "black", "black-list", "bl"):
        settings = Settings(
            {
                "validator": {
                    "allowed_countries": ["US"],
                    "allowed_countries_by_list": {key: ["DE"]},
                }
            }
        )
        filt = CountryFilter(SimpleNamespace(settings=settings))
        assert len(filt.filter_countries([cfg], list_type="blacklist")) == 1, key
        # The global list (US) would have dropped the DE config.
        assert len(filt.filter_countries([cfg], list_type="whitelist")) == 0, key


def test_liveness_by_list_setting_honours_aliases() -> None:
    from src.scheduler.stages.liveness_stages import _by_list_setting

    for key in ("whitelist", "WHITELIST", "WL", "white-list"):
        assert _by_list_setting({key: False}) == {"whitelist": False}, key


@pytest.mark.parametrize(
    "value",
    [float("inf"), float("nan")],
)
def test_schema_rejects_non_finite_numbers(value: float) -> None:
    """`.inf` passed the number check, then int(inf) raised OverflowError
    inside as_int / SourceManager."""
    from src.scheduler.settings import validate_settings_schema

    with pytest.raises(SettingsValidationError):
        validate_settings_schema({"sources": {"max_concurrent_fetches": value}})


def test_as_int_survives_non_finite_value() -> None:
    # A huge *int* is a legitimate integer and int() handles it; the overflow
    # hazard is a non-finite float, which is what the guard covers.
    assert Settings.as_int(float("inf"), 7) == 7
    assert Settings.as_int(float("nan"), 7) == 7
    assert Settings.as_int(10**400, 7) == 10**400


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        # Junk: OverflowError (inf, out-of-range int) or ValueError/TypeError
        # falls back to the documented default.
        (float("inf"), 3),
        (float("-inf"), 3),
        (float("nan"), 3),
        ("1e400", 3),
        ("abc", 3),
        (None, 3),
        ([1], 3),
        (True, 3),
        # A huge but CONVERTIBLE int is clamped, not discarded.
        (10**400, 100),
        (str(10**400), 100),
        # Below the floor clamps up.
        (0, 1),
        (-5, 1),
        # Positive control: a plain value passes through untouched.
        (7, 7),
    ],
)
def test_source_option_int_coercion_never_raises(raw: Any, expected: int) -> None:
    """A source dict is external input, so a junk per-source number must fall
    back to the default. OverflowError is the case that used to escape:
    int(float("inf")) and int() of an out-of-range float both raise it, and
    only (TypeError, ValueError) was caught."""
    from src.sources.source_options import _int_source_value

    assert _int_source_value({"k": raw}, "k", 3, minimum=1, maximum=100) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (float("inf"), 2.5),
        (float("nan"), 2.5),
        (10**400, 2.5),
        ("1e400", 2.5),
        (str(10**400), 2.5),
        ("x", 2.5),
        (None, 2.5),
        # Positive control.
        ("7", 7.0),
    ],
)
def test_source_option_float_coercion_never_raises(raw: Any, expected: float) -> None:
    from src.sources.source_options import _float_source_value

    assert (
        _float_source_value({"k": raw}, "k", 2.5, minimum=0.5, maximum=30.0) == expected
    )


@pytest.mark.parametrize(
    ("raw", "use_default"),
    [
        (float("inf"), True),
        (float("nan"), True),
        ("1e400", True),
        (str(10**400), True),
        (10**400, True),
        (0, True),
        (-1, True),
        ("abc", True),
        (None, True),
        (7.5, False),
    ],
)
def test_raw_fetch_timeout_override_degrades(
    monkeypatch: pytest.MonkeyPatch,
    raw: Any,
    use_default: bool,
) -> None:
    """`_fetch_raw_text` is documented to return "" instead of raising, so a
    junk per-source timeout must fall back to the client default. The wall
    clock budget is `effective_timeout * 4 or 120` inside asyncio.timeout, so
    an accepted `inf` became an unbounded timeout that could hang the worker.
    """
    from src.sources.github import GitHubClient

    client = GitHubClient(timeout=20.0)
    seen: dict[str, float] = {}
    real_timeout = asyncio.timeout

    def _spy(delay: float) -> Any:
        seen["budget"] = delay
        return real_timeout(1.0 if not delay < 1e9 else 0.001)

    class _Response:
        status_code = 200
        headers: dict[str, str] = {}
        encoding = "utf-8"

        def raise_for_status(self) -> None:
            return None

        async def aiter_bytes(self, chunk_size: int = 0) -> Any:
            yield b"payload"

    class _Stream:
        async def __aenter__(self) -> _Response:
            return _Response()

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

    class _RawClient:
        def stream(self, *_a: Any, **_k: Any) -> _Stream:
            return _Stream()

    async def _get_raw_client() -> _RawClient:
        return _RawClient()

    monkeypatch.setattr(asyncio, "timeout", _spy)
    monkeypatch.setattr(client, "_get_raw_client", _get_raw_client, raising=False)
    monkeypatch.setattr(client, "_raw_headers", dict, raising=False)

    body = asyncio.run(
        client.fetch_raw_file(
            "https://raw.githubusercontent.com/o/r/main/s.txt",
            timeout=raw,
            attempts=1,
        )
    )
    expected = 20.0 * 4 if use_default else 7.5 * 4
    assert body == "payload"
    assert seen["budget"] == expected


@pytest.mark.parametrize(
    "attempts",
    [
        float("inf"),
        float("nan"),
        10**400,
        "1e400",
        "abc",
        None,
        [1],
        0,
        -5,
        1,
        "3",
        2.9,
    ],
)
def test_raw_fetch_attempts_override_degrades(
    monkeypatch: pytest.MonkeyPatch,
    attempts: Any,
) -> None:
    """The attempts override is coerced with the same defensive contract as
    the timeout: a junk value must fall back to the module default instead of
    raising out of a method documented to return "". int(float("inf")) and
    int() of an out-of-range float raise OverflowError, which only
    (TypeError, ValueError) used to catch."""
    from src.sources.github import _RAW_FETCH_ATTEMPTS, GitHubClient

    client = GitHubClient(timeout=5.0)
    calls: list[int] = []

    class _Response:
        status_code = 404  # stop after the first attempt
        headers: dict[str, str] = {}
        encoding = "utf-8"

        def raise_for_status(self) -> None:
            return None

        async def aiter_bytes(self, chunk_size: int = 0) -> Any:
            yield b""

    class _Stream:
        async def __aenter__(self) -> _Response:
            return _Response()

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

    class _RawClient:
        def stream(self, *_a: Any, **_k: Any) -> _Stream:
            calls.append(1)
            return _Stream()

    async def _get_raw_client() -> _RawClient:
        return _RawClient()

    monkeypatch.setattr(client, "_get_raw_client", _get_raw_client, raising=False)
    monkeypatch.setattr(client, "_raw_headers", dict, raising=False)

    body = asyncio.run(
        client.fetch_raw_file(
            "https://raw.githubusercontent.com/o/r/main/s.txt",
            timeout=5.0,
            attempts=attempts,
        )
    )
    # 404 returns "" on the first attempt whatever the coercion decided.
    assert body == ""
    assert len(calls) == 1
    # A junk value must not silently become zero attempts.
    assert _RAW_FETCH_ATTEMPTS >= 1


def test_bool_where_number_expected_warns_and_uses_default(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The 0-means-unlimited knobs made a `true` typo read as "no budget".

    Type-checking those keys in the schema was tried and reverted: a quoted
    "500" is a legitimate YAML spelling the strict loader used to accept, and
    as_int coerces it. Warning on the bool is what closes the real hole.
    """
    import logging

    with caplog.at_level(logging.WARNING):
        assert Settings.as_int(True, 0) == 0
    assert any("boolean" in record.message for record in caplog.records)


@pytest.mark.parametrize(
    "section_key",
    [
        ("validator", "geoip_mmdb_file"),
        ("quality", "health_history_file"),
        ("publisher", "output_file"),
        ("publisher", "clash_output_file"),
        ("publisher", "status_output_file"),
    ],
)
def test_optional_path_keys_accept_null(section_key: tuple[str, str]) -> None:
    """Every reader falls back to a default, so an explicit null must validate
    exactly like an absent key — the same spelling already accepted for the
    pre-existing optional keys ("" included, both mean "not configured")."""
    from src.scheduler.settings import validate_settings_schema

    for value in (None, ""):
        validate_settings_schema({section_key[0]: {section_key[1]: value}})

    # Positive control: without it this test cannot tell "correctly optional"
    # from "the validator accepts anything at all".
    with pytest.raises(SettingsValidationError):
        validate_settings_schema({section_key[0]: {section_key[1]: 42}})


def test_output_path_alias_is_rejected(tmp_path: Path) -> None:
    """output_file == clash_output_file replaced the base64 subscription with
    a `proxies:` document, and the publish validator then read it as valid."""
    from src.scheduler.settings import validate_settings_paths

    with pytest.raises(SettingsValidationError, match="same path"):
        validate_settings_paths(
            {
                "publisher": {
                    "output_file": "output/subscription.txt",
                    "clash_output_file": "./output/subscription.txt",
                }
            },
            base_dir=tmp_path,
        )


# ---------------------------------------------------------------------------
# aggregator / clash
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "host", ["one.example; two.example", "one.example,two.example"]
)
def test_clash_sni_and_host_split_on_both_delimiters(host: str) -> None:
    """base.py and the h2 branch treat , and ; as host-list separators; the
    TLS fallback and the ws/xhttp paths split on , only and emitted a literal
    "one.example; two.example" as the SNI / Host header."""
    from src.aggregator.clash import config_to_clash_proxy

    tcp = config_to_clash_proxy(
        Config("vless", "h.example", 443, UU, security="tls", host=host), set()
    )
    assert tcp is not None
    assert tcp["servername"] == "one.example"

    ws = config_to_clash_proxy(
        Config("vless", "h.example", 443, UU, network="ws", host=host), set()
    )
    assert ws is not None
    assert ws["ws-opts"]["headers"]["Host"] == "one.example"

    xhttp = config_to_clash_proxy(
        Config("vless", "h.example", 443, UU, network="xhttp", host=host), set()
    )
    assert xhttp is not None
    assert xhttp["xhttp-opts"]["host"] == "one.example"


def test_write_clash_propagates_write_failure(tmp_path: Path, monkeypatch) -> None:
    """A swallowed OSError became "0 proxies" + a publishable path, so the
    PREVIOUS run's Clash file was shipped as this run's output."""
    from src.aggregator import clash as clash_mod

    def _boom(*_a: object, **_k: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(clash_mod, "write_text_atomic", _boom)
    cfg = Config("vless", "h.example", 443, UU, security="tls", sni="s.example")
    with pytest.raises(OSError, match="disk full"):
        clash_mod.write_clash_subscription([cfg], str(tmp_path / "clash.yaml"))


def test_country_filter_rejects_sentence_final_period() -> None:
    """'.' was a valid delimiter after an ambiguous code, so prose like
    'CONTACT US.' classified as United States."""
    from src.validators.country_filter import detect_country

    assert detect_country("CONTACT US.") is None
    assert detect_country("PLEASE SIGN IN.") is None
    # The real delimiter forms still work.
    assert detect_country("US-01") == "US"
    assert detect_country("[US]") == "US"


def test_country_filter_uses_flag_position_not_dict_order() -> None:
    from src.validators.country_filter import detect_country

    assert detect_country("\U0001f1fa\U0001f1f8 via \U0001f1e9\U0001f1ea") == "US"


# ---------------------------------------------------------------------------
# output stamping
# ---------------------------------------------------------------------------
def test_vmess_country_stamp_survives_bom_noise() -> None:
    """Padding was computed from the noisy length, so a BOM-tainted vmess link
    failed to decode and lost its country label — the label the fast-track
    reparse depends on."""
    from src.aggregator.output import _vmess_with_country

    payload = json.dumps({"v": "2", "ps": "opaque", "add": "1.2.3.4", "port": "443"})
    import base64

    encoded = base64.b64encode(payload.encode()).decode()
    noisy = "vmess://" + encoded[:6] + "\ufeff" + encoded[6:] + "#frag"
    out = _vmess_with_country(noisy, "DE")
    assert out != noisy
    assert (
        base64.b64decode(out[len("vmess://") :].split("#")[0]).decode().count("-DE")
        == 1
    )


def test_vmess_country_stamp_caps_long_fragment() -> None:
    import base64

    from src.aggregator.output import _with_country_fragment

    payload = json.dumps({"v": "2", "ps": "opaque", "add": "1.2.3.4", "port": "443"})
    link = "vmess://" + base64.b64encode(payload.encode()).decode() + "#" + "x" * 300
    cfg = Config("vmess", "1.2.3.4", 443, UU, raw_link=link, country="DE")
    out = _with_country_fragment(cfg)
    assert len(out.partition("#")[2]) <= 256


def test_write_subscription_count_matches_emitted_links(tmp_path: Path) -> None:
    """The count and the file were two independent traversals of the same
    helpers; they now come from one list."""
    import base64

    from src.aggregator.output import write_subscription

    cfgs = [
        Config("vless", "a.example", 443, UU, raw_link=f"vless://{UU}@a.example:443#A"),
        Config("vless", "b.example", 443, UU, raw_link=f"vless://{UU}@b.example:443#B"),
    ]
    out = tmp_path / "sub.txt"
    written = write_subscription(cfgs, str(out), fmt="base64")
    lines = base64.b64decode(out.read_text(encoding="utf-8")).decode().splitlines()
    assert written == 2
    assert len(lines) - 1 == written  # minus the watermark


# ---------------------------------------------------------------------------
# persisted history: non-finite / overflow
# ---------------------------------------------------------------------------
def test_health_history_survives_infinite_record() -> None:
    """int(float("inf")) raised OverflowError, which the sanitizer did not
    catch — and save() re-read the raw file, so it failed forever."""
    from src.scheduler.health_history import HealthHistory

    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "health.json"
        f.write_text(
            json.dumps(
                {
                    "configs": {
                        "k": {"passes": float("inf"), "last_seen": float("inf")}
                    },
                    "sources": {"s": {"last_alive_rate": float("nan")}},
                }
            ),
            encoding="utf-8",
        )
        h = HealthHistory(Settings({"quality": {"health_history_file": str(f)}}))
        h.load()
        assert h.save() is not None


def test_proxy_health_survives_infinite_record() -> None:
    from src.validators.proxy_health import ProxyHealthHistory

    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "proxy.json"
        f.write_text(
            json.dumps(
                {
                    "socks5://p:1080": {
                        "attempts": float("inf"),
                        "successes": 1,
                        "consecutive_failures": 0,
                        "latency_ms": [float("inf")],
                        "last_seen": float("inf"),
                    }
                }
            ),
            encoding="utf-8",
        )
        assert ProxyHealthHistory.load(f) is not None


# ---------------------------------------------------------------------------
# validators
# ---------------------------------------------------------------------------
def test_non_ascii_probe_url_is_dropped_not_fatal() -> None:
    """The request line is .encode("ascii") outside every handler, so one
    non-ASCII probe URL reset every verdict and zeroed the L3 stage."""
    from src.validators.xray_probe import _normalize_probe_urls

    assert _normalize_probe_urls(None, ["https://example.com/\u00fc?x=\u2713"]) == [
        "https://www.gstatic.com/generate_204"
    ]


def test_probe_stderr_handle_is_opened_readable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The production handle was opened "wb" and then read back;
    io.UnsupportedOperation subclasses OSError, so the `except OSError` swallowed
    it and the startup diagnostics were never logged.

    Asserted on the MODE the production call site uses. A test that opened its
    own handle would pass with the fix reverted — which is exactly what a first
    version of this test did.
    """
    from unittest.mock import AsyncMock

    from src.validators import xray_probe

    recorded: list[str] = []
    real_open = Path.open

    def _spy(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        recorded.append(mode)
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(xray_probe.Path, "open", _spy)
    monkeypatch.setattr(
        xray_probe.asyncio,
        "create_subprocess_exec",
        AsyncMock(side_effect=OSError("spawn refused")),
    )

    async def _fake_addresses(_host: str, _timeout: float) -> list[str]:
        return ["203.0.113.7"]

    monkeypatch.setattr(xray_probe, "_validated_probe_addresses", _fake_addresses)

    # An IP literal, so the probe needs no DNS for the config's own address.
    cfg = Config("vless", "93.184.216.34", 443, UU)
    with pytest.raises(xray_probe._NoVerdictError):
        asyncio.run(
            xray_probe.xray_probe_check(
                cfg,
                xray_path=str(tmp_path / "xray.exe"),
                probe_url="https://probe.example/204",
            )
        )
    assert recorded, "the probe never opened a file"
    # The "+" is the whole fix: the handle has to be readable, because
    # _log_probe_stderr reads it back on a startup failure.
    assert any("+" in mode for mode in recorded), recorded


def test_probe_stderr_is_logged_when_readable(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The other half: a readable handle actually produces the log line."""
    import logging

    from src.validators.xray_probe import _log_probe_stderr

    # A genuinely write-only handle must not raise (the OSError branch).
    write_only = (tmp_path / "wo.log").open("wb")
    try:
        write_only.write(b"ignored")
        _log_probe_stderr(write_only, tool="Xray")
    finally:
        write_only.close()

    with caplog.at_level(logging.WARNING):
        readable = (tmp_path / "rw.log").open("w+b")
        try:
            readable.write(b"xray: config rejected")
            _log_probe_stderr(readable, tool="Xray")
        finally:
            readable.close()
    assert "config rejected" in caplog.text


def test_redaction_covers_decoded_and_plural_secret_names() -> None:
    from src.utils.net import redact_proxy_url

    for url in (
        "https://h/x?credentials=abc",
        "https://h/x?client_assertion=abc",
        "https://h/x?%74oken=abc",
        "https://h/x?access%5Ftoken=abc",
    ):
        assert "abc" not in redact_proxy_url(url), url
    # Lookalike words stay visible.
    for url in ("?monkey=value", "?keyboard=QWERTY", "https://h/x?page=2"):
        assert redact_proxy_url(url) == url, url


def test_nat64_extra_prefix_is_unwrapped(monkeypatch) -> None:
    """A network-specific NAT64 prefix embedding 127.0.0.1 was classified as a
    global address and walked past the SSRF guard."""
    from src.utils.net import is_private_address

    monkeypatch.setenv("VPNPARSER_NAT64_PREFIXES", "2001:db8:64::/96")
    assert is_private_address("2001:db8:64::7f00:1") is True
    assert is_private_address("2001:db8:64::808:808") is False
    # The well-known prefix keeps working.
    assert is_private_address("64:ff9b::7f00:1") is True


def test_rate_limiter_lock_survives_a_new_event_loop() -> None:
    """--continuous builds a fresh loop per iteration while the limiter is
    process-wide, so a lock created in __init__ was bound to a dead loop."""
    from src.validators.geoip import _RateLimiter

    limiter = _RateLimiter(6000.0, sleep=lambda _s: asyncio.sleep(0))

    async def contend() -> None:
        await asyncio.gather(limiter.acquire(), limiter.acquire(), limiter.acquire())

    asyncio.run(contend())
    # A second, independent run() = a new event loop.
    results = asyncio.run(_collect(limiter))
    assert results == [None, None, None]


async def _collect(limiter: Any) -> list[None]:
    return list(await asyncio.gather(*(limiter.acquire() for _ in range(3))))


def test_rate_limiter_is_reconfigured_not_replaced() -> None:
    """The limiter is process-wide on purpose: a fresh one per call reset the
    45 req/min free-tier budget. Replacing it on a rate change handed a second,
    faster limiter to an overlapping caller — two budgets at once (measured
    87 req/min). The rate is therefore adjusted in place.
    """
    from src.validators import geoip

    geoip.reset_rate_limiter()
    first = geoip._get_rate_limiter(60, None)
    assert geoip._get_rate_limiter(60, None) is first
    faster = geoip._get_rate_limiter(6000, None)
    assert faster is first, "a second limiter would mean a second budget"
    assert first.interval == pytest.approx(0.01)
    geoip.reset_rate_limiter()


def test_gate_cache_does_not_pin_a_transient_refusal(monkeypatch) -> None:
    """A False verdict is usually a DNS hiccup; caching it turned a momentary
    failure into a permanent refusal of the API host."""
    from src.validators import geoip

    geoip.clear_gate_verdict_cache()
    calls: list[int] = []

    async def _false(url: str, *, timeout: float) -> bool:
        calls.append(1)
        return False

    monkeypatch.setattr(geoip, "is_safe_public_url", _false)

    async def run() -> list[bool]:
        return [
            await geoip._url_is_safe_public("https://api.example/x", timeout=1.0),
            await geoip._url_is_safe_public("https://api.example/x", timeout=1.0),
        ]

    assert asyncio.run(run()) == [False, False]
    assert len(calls) == 2
    geoip.clear_gate_verdict_cache()


# ---------------------------------------------------------------------------
# stages
# ---------------------------------------------------------------------------
def test_singbox_respects_direct_probe_optout(monkeypatch) -> None:
    """The Xray stage threads probe_via_proxies through AND withholds the pool
    URLs, so a QUIC list that opted out can never be probed through a foreign
    SOCKS exit (a false negative by construction).

    Asserts on what the stage HANDS to the sing-box validator, not on the shape
    of the source line.
    """
    seen: list[tuple[list[str], Any]] = []

    async def _fake_xray(configs: list[Config], **kwargs: Any) -> list[Config]:
        # Keep the configs alive so the stage proceeds to the sing-box block.
        for cfg in configs:
            cfg.is_alive = True
        return list(configs)

    async def _fake_singbox(_configs: list[Config], **kwargs: Any) -> list[Config]:
        seen.append(
            (
                list(kwargs.get("probe_proxy_urls") or []),
                kwargs.get("probe_via_proxies"),
            )
        )
        for cfg in _configs:
            cfg.is_alive = True
        return list(_configs)

    monkeypatch.setattr("src.validators.xray_probe.validate_configs_xray", _fake_xray)
    monkeypatch.setattr(
        "src.validators.singbox_probe.validate_configs_singbox", _fake_singbox
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.find_xray_executable", lambda *_a, **_k: "xray"
    )
    monkeypatch.setattr(
        "src.validators.singbox_probe.find_singbox_executable",
        lambda *_a, **_k: "sing-box",
    )
    monkeypatch.setattr(
        "src.validators.xray_probe.is_xray_supported", lambda *_a, **_k: False
    )
    monkeypatch.setattr(
        "src.validators.singbox_probe.is_singbox_supported", lambda *_a, **_k: True
    )
    # Pool config off, so the stage takes the pre-built URL list as-is.
    monkeypatch.setattr(LivenessStagesMixin, "_proxy_pool_config", lambda *_a, **_k: {})

    # The mid-run recheck runs whenever pool probing is on; stub it to return
    # the pool untouched, so the URLs actually reach the sing-box call — which
    # is the thing under test.
    async def _all_alive(urls: list[str], **_kw: Any) -> list[str]:
        return list(urls)

    monkeypatch.setattr(
        "src.validators.proxy_pool.validate_proxy_candidates", _all_alive
    )

    pool = ["socks5://1.2.3.4:1080", "socks5://5.6.7.8:1080"]

    def _run(
        probe_via_proxies: bool,
        by_list: dict[str, Any] | None,
        label: str = "whitelist",
    ) -> tuple[list[str], Any, dict[str, Any]]:
        seen.clear()
        vcfg: dict[str, Any] = {
            "xray_enabled": False,
            "xray_required": False,
            "xray_probe_via_proxies": probe_via_proxies,
            "xray_probe_urls": ["https://probe.example/204"],
            "xray_proxy_probe_count": 2,
            # QUIC configs share the list's alive budget with Xray, so a
            # positive xray_max_alive is what lets the sing-box branch run at
            # all (0 means "unlimited" and takes the other branch).
            "xray_max_alive": 10,
            "singbox_timeout_seconds": 5,
        }
        if by_list is not None:
            vcfg["xray_probe_via_proxies_by_list"] = by_list
        stats: dict[str, Any] = {}
        harness = _StageHarness(vcfg)
        asyncio.run(
            harness._run_xray_stage(
                # Hysteria2 is Xray-unsupported, which is what routes the config
                # into the sing-box branch at all.
                [Config("hysteria2", "h.example", 443, UU, is_alive=True)],
                label=label,
                vcfg=vcfg,
                proxy_urls=pool,
                check_hostnames=False,
                resolve_timeout=1.0,
                # singbox_enabled is a FUNCTION PARAMETER, not a vcfg key:
                # liveness.py only reads the setting when the caller left the
                # parameter at its False default.
                singbox_enabled=True,
                list_key=label,
                list_stats=stats,
                probe_log=_ProbeLog(),
            )
        )
        return ((seen[0][0] if seen else []), seen[0][1] if seen else None, stats)

    # The per-list opt-out must withhold the pool from the sing-box probe: this
    # is the regression (QUIC whitelist candidates were probed through a foreign
    # SOCKS exit, a false negative by construction). The decision travels down
    # as well, so the validator ignores pool URLs a future caller may pass.
    handed, via_proxies, stats = _run(True, {"whitelist": False})
    assert handed == []
    assert via_proxies is False
    assert stats.get("xray_probe_via_proxies") is False

    # The global setting is honoured the same way.
    handed, via_proxies, stats = _run(False, None, label="blacklist")
    assert handed == []
    assert via_proxies is False
    assert stats.get("xray_probe_via_proxies") is False

    # A list WITHOUT an override keeps the global decision: the pool is handed
    # over unchanged. Without this the two assertions above would also hold if
    # the pool never reached sing-box at all (e.g. an exception on the recheck
    # path), i.e. they would prove nothing about the gate.
    handed, via_proxies, stats = _run(True, {"whitelist": False}, label="blacklist")
    assert handed == pool
    assert via_proxies is True
    assert stats.get("xray_probe_via_proxies") is True


class _StageHarness(LivenessStagesMixin):
    """Minimal concrete stage so the mixin's abstract helpers resolve."""

    def __init__(self, vcfg: dict[str, Any]) -> None:
        self.settings = Settings({"validator": vcfg})
        self.context = SimpleNamespace(settings=self.settings)
        # Attributes the pool mixin normally initialises; the stage reads them
        # on the pool-probing path.
        self._proxy_health_history = None
        self._validator_proxy_urls_cache: list[str] | None = None
        self._pool_refetch_count = 0
        self._pool_probe_health_trusted = False
        self._invalidate_calls = 0

    def _invalidate_pool_probe_health(self, *_a: Any, **_k: Any) -> None:
        self._invalidate_calls += 1

    def _restore_pool_probe_health(self, *_a: Any, **_k: Any) -> None:
        return None

    def _as_int(self, value: Any, default: int, **kw: Any) -> int:
        return Settings.as_int(value, default, **kw)

    def _as_float(self, value: Any, default: float, **kw: Any) -> float:
        return Settings.as_float(value, default, **kw)

    def _as_bool(self, value: Any, default: bool = False) -> bool:
        return Settings.as_bool(value, default)

    def _extra_probe_targets(self, pool_cfg: dict[str, Any]) -> list[tuple[str, int]]:
        # The pool mixin owns this parser; the stage only needs it for the
        # recheck call, and the harness has no proxy_pool section at all.
        return []


def test_tls_capped_tail_dropped_without_l3_stage(monkeypatch) -> None:
    """The capped tail carries no verdict. It is kept only so a following L3
    stage can judge it; with no L3 stage left it reached the writer, which
    deliberately publishes ``is_alive is None`` configs — so a TLS-only setup
    with a candidate cap published its unchecked tail as validated.
    """
    from src.scheduler.settings import Settings
    from src.scheduler.stages.liveness_stages import LivenessStagesMixin

    async def _fake_tls(configs: list[Config], **_kw: Any) -> list[Config]:
        for cfg in configs:
            cfg.is_alive = True
        return list(configs)

    monkeypatch.setattr(
        "src.validators.tls_check.validate_configs_tls",
        _fake_tls,
    )

    class _Harness(LivenessStagesMixin):
        def __init__(self) -> None:
            self.context = SimpleNamespace(
                settings=Settings({"validator": {"min_alive_to_filter": 0}}),
            )

        def _liveness_min_alive(self, *_a: Any, **_k: Any) -> int:
            return 0

        def _as_int(self, value: Any, default: int, **kw: Any) -> int:
            return Settings.as_int(value, default, **kw)

        def _as_float(self, value: Any, default: float, **kw: Any) -> float:
            return Settings.as_float(value, default, **kw)

        def _as_bool(self, value: Any, default: bool = False) -> bool:
            return Settings.as_bool(value, default)

    vcfg: dict[str, Any] = {"tls_candidate_limit": 2, "tls_enabled": True}
    checkable = [
        Config("vless", f"h{i}.example", 443, UU, security="tls") for i in range(5)
    ]
    stats: dict[str, Any] = {}

    # No L3 stage follows -> the three capped configs are dropped, and only the
    # two that were actually probed survive.
    current, early = asyncio.run(
        _Harness()._run_tls_stage(
            list(checkable),
            label="whitelist",
            vcfg=dict(vcfg),
            proxy_urls=[],
            check_hostnames=False,
            resolve_timeout=1.0,
            xray_enabled=False,  # the orchestrator's "an L3 stage follows"
            fail_open_on_low_alive=False,
            drop_unchecked_after_tls=False,
            fail_open_active=False,
            list_stats=stats,
            probe_log=_ProbeLog(),
        )
    )
    assert early is None
    assert len(current) == 2, "the unchecked tail must not be published"
    assert all(c.is_alive is not None for c in current)
    assert stats["tls_capped_dropped"] == 3

    # With an L3 stage configured the tail IS carried, for L3 to judge.
    stats2: dict[str, Any] = {}
    current2, _ = asyncio.run(
        _Harness()._run_tls_stage(
            list(checkable),
            label="whitelist",
            vcfg=dict(vcfg),
            proxy_urls=[],
            check_hostnames=False,
            resolve_timeout=1.0,
            xray_enabled=True,
            fail_open_on_low_alive=False,
            drop_unchecked_after_tls=False,
            fail_open_active=False,
            list_stats=stats2,
            probe_log=_ProbeLog(),
        )
    )
    assert len(current2) == 5
    assert "tls_capped_dropped" not in stats2


def test_sort_key_tolerates_non_numeric_latency() -> None:
    """sort() called float(latency_ms) unguarded, so junk raised TypeError
    inside a stage with no exception boundary."""
    from src.aggregator.merger import quality_sort_key

    good = Config("vless", "a", 443, "u", latency_ms=10.0, quality_score=5.0)
    junk = Config("vless", "b", 443, "u", latency_ms="fast")  # type: ignore[arg-type]
    assert quality_sort_key(good) < quality_sort_key(junk)
    missing = Config("vless", "c", 443, "u", latency_ms=None)
    # Junk and absent latency rank equally last (no TypeError in between).
    assert quality_sort_key(junk) == quality_sort_key(missing)


def test_quality_sort_is_actually_ordered() -> None:
    from src.aggregator.merger import quality_sort_key

    cfgs = [
        Config("vless", "a", 443, "u", latency_ms=50.0, quality_score=1.0),
        Config("vless", "b", 443, "u", latency_ms=10.0, quality_score=9.0),
        Config("vless", "c", 443, "u", latency_ms=20.0, quality_score=9.0),
    ]
    ordered = sorted(cfgs, key=quality_sort_key)
    # Highest score first, then lowest latency inside the score.
    assert [c.address for c in ordered] == ["b", "c", "a"]


# ---------------------------------------------------------------------------
# notify
# ---------------------------------------------------------------------------
def test_telegram_enabled_setting_is_honoured(monkeypatch) -> None:
    from src.notify import telegram as tg

    monkeypatch.delenv("VPNPARSER_SETTINGS", raising=False)
    assert tg._telegram_enabled({"telegram": {"enabled": True}}) is True
    assert tg._telegram_enabled({"telegram": {"enabled": False}}) is False
    # Absent key keeps the credential-driven behaviour.
    assert tg._telegram_enabled({}) is True


def test_health_history_list_shape_does_not_crash(tmp_path: Path) -> None:
    """data.get() ran outside the try, so a JSON list raised AttributeError."""
    from src.notify.report import _format_permanently_disabled_sources

    sibling = tmp_path / "health-history.json"
    sibling.write_text("[]", encoding="utf-8")
    summary = {"_status_file": str(tmp_path / "run-summary.json")}
    assert _format_permanently_disabled_sources(summary) == ""


def test_subscription_delta_decoder_tolerates_wrapped_urlsafe() -> None:
    """Strict decoding rejected MIME-wrapped / URL-safe / unpadded bodies, so
    the publish delta was reported as empty."""
    import base64

    from src.notify.report import _decode_subscription_lines

    body = f"vless://{UU}@a.example:443#A\n"
    std = base64.b64encode(body.encode()).decode()
    assert _decode_subscription_lines(std)
    wrapped = "\n".join(std[i : i + 16] for i in range(0, len(std), 16))
    assert _decode_subscription_lines(wrapped)
    urlsafe = base64.urlsafe_b64encode(body.encode()).decode().rstrip("=")
    assert _decode_subscription_lines(urlsafe)


# ---------------------------------------------------------------------------
# Coverage for the new helpers the first pass shipped untested
# ---------------------------------------------------------------------------
def test_xray_location_asset_is_applied(monkeypatch, tmp_path: Path) -> None:
    """`validator.xray_location_asset` was schema-valid and read by nobody."""
    from src.validators.xray_probe import apply_xray_location_asset

    monkeypatch.delenv("XRAY_LOCATION_ASSET", raising=False)
    assert apply_xray_location_asset(str(tmp_path)) == str(tmp_path)
    assert os.environ["XRAY_LOCATION_ASSET"] == str(tmp_path)

    # A relative path is anchored at the project root, like the executable.
    applied = apply_xray_location_asset("bin")
    assert applied is not None
    assert Path(applied).is_dir()

    # A non-directory falls through to the environment value rather than
    # crashing or silently exporting garbage.
    not_a_dir = tmp_path / "file.txt"
    not_a_dir.write_text("x", encoding="utf-8")
    assert apply_xray_location_asset(str(not_a_dir)) == str(tmp_path)
    monkeypatch.delenv("XRAY_LOCATION_ASSET", raising=False)


def test_singbox_location_asset_is_applied(monkeypatch, tmp_path: Path) -> None:
    from src.validators.singbox_probe import apply_singbox_location_asset

    monkeypatch.delenv("SINGBOX_LOCATION_ASSET", raising=False)
    assert apply_singbox_location_asset(str(tmp_path)) == str(tmp_path)
    assert os.environ["SINGBOX_LOCATION_ASSET"] == str(tmp_path)
    assert apply_singbox_location_asset(str(tmp_path / "missing")) == str(tmp_path)
    monkeypatch.delenv("SINGBOX_LOCATION_ASSET", raising=False)


def test_file_filter_predicate_matches_list_filter() -> None:
    """The pre-crawl predicate and the post-crawl list filter must agree, or a
    file is either fetched and then dropped, or dropped after eating the budget.
    """
    from src.sources.source_options import _file_filter_predicate, _filter_files

    cases: list[dict[str, Any]] = [
        {},
        {"exclude_files": ["junk.txt"]},
        {"include_files": ["/keep.txt"]},
        {"include_files": ["keep.txt"], "exclude_files": ["sub/keep.txt"]},
        {"exclude_files": "not-a-list"},
        {"exclude_files": [None, "  ", "a.txt"]},
    ]
    paths = ["a.txt", "sub/a.txt", "keep.txt", "sub\\keep.txt", "drop.txt"]
    for source in cases:
        keep = _file_filter_predicate(source)
        for path in paths:
            via_predicate = keep is None or keep(path)
            via_list = bool(_filter_files(source, [(path, "x")]))
            assert via_predicate == via_list, (source, path)
    assert _file_filter_predicate({}) is None


def test_retry_after_header_seconds_bounds() -> None:
    """Telegram sends Retry-After as delta-seconds; anything unparseable or
    absurd falls back to the JSON body's value."""
    from src.notify.telegram import _retry_after_header_seconds

    class _Headers:
        def __init__(self, value: str | None) -> None:
            self._value = value

        def get(self, _key: str) -> str | None:
            return self._value

    assert _retry_after_header_seconds(_Headers("7")) == 7.0
    assert _retry_after_header_seconds(_Headers("0")) == 0.0
    assert _retry_after_header_seconds(_Headers("300")) == 300.0
    for bad in ("301", "-1", "abc", "", None):
        assert _retry_after_header_seconds(_Headers(bad)) is None
    assert _retry_after_header_seconds(None) is None


def test_open_url_refuses_redirects() -> None:
    """The send URL embeds the bot token, so a followed 3xx would hand it to
    whatever host the response names."""
    import urllib.request

    from src.notify import telegram as tg

    handler = tg._NoRedirectHandler()
    # Returning None makes urllib raise HTTPError instead of following.
    assert (
        handler.redirect_request(None, None, 302, "Found", {}, "https://evil.test")
        is None
    )
    opener = urllib.request.build_opener(tg._NoRedirectHandler())
    assert any(isinstance(h, tg._NoRedirectHandler) for h in opener.handlers), (
        "the opener must carry the no-redirect handler"
    )


def test_telegram_enabled_reads_settings_from_project_root(
    monkeypatch, tmp_path: Path
) -> None:
    """A CWD-relative lookup made the flag ineffective from a subdirectory."""
    from src.notify import telegram as tg

    monkeypatch.delenv("VPNPARSER_SETTINGS", raising=False)
    (tmp_path / "config").mkdir()
    settings = tmp_path / "config" / "settings.yaml"
    settings.write_text("telegram:\n  enabled: false\n", encoding="utf-8")
    monkeypatch.setattr(tg, "project_root", lambda: tmp_path)
    subdir = tmp_path / "sub" / "dir"
    subdir.mkdir(parents=True)
    monkeypatch.chdir(subdir)  # the working directory must not matter
    assert tg._telegram_enabled({}) is False
    settings.write_text("telegram:\n  enabled: true\n", encoding="utf-8")
    assert tg._telegram_enabled({}) is True
    # An explicit VPNPARSER_SETTINGS still wins.
    override = tmp_path / "override.yaml"
    override.write_text("telegram:\n  enabled: false\n", encoding="utf-8")
    monkeypatch.setenv("VPNPARSER_SETTINGS", str(override))
    assert tg._telegram_enabled({}) is False
    # No settings file at all keeps the credential-driven behaviour.
    monkeypatch.delenv("VPNPARSER_SETTINGS", raising=False)
    monkeypatch.setattr(tg, "project_root", lambda: tmp_path / "nowhere")
    assert tg._telegram_enabled({}) is True


def test_stats_history_skips_svg_when_persist_fails(
    tmp_path: Path, monkeypatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A failed stats-history write used to still render and publish an SVG
    built from history that was never persisted."""
    import logging

    from src.scheduler import runner as runner_mod

    settings = tmp_path / "settings.yaml"
    status = tmp_path / "run-summary.json"
    settings.write_text(
        f"publisher:\n  status_output_file: {status}\n", encoding="utf-8"
    )
    r = runner_mod.PipelineRunner(
        settings_path=str(settings),
        sources_path=str(tmp_path / "none.json"),
    )
    # A temp dir outside the project root is rejected by path validation, so
    # point the status file at it directly.
    monkeypatch.setattr(r, "_status_output_file", lambda: str(status))
    # An empty _liveness_stats short-circuits before the append.
    r._liveness_stats = {"status": "ok", "checked": 1, "alive": 1}
    # append_run_stats is imported into the function body, so the source module
    # is the seam to patch (not the runner module attribute).
    monkeypatch.setattr(
        "src.scheduler.stats_history.append_run_stats",
        lambda *_a, **_k: ([{"ts": 1}], None),  # history returned, path NOT
    )
    with caplog.at_level(logging.WARNING):
        assert r._write_stats_history("ok") == []
    assert "not persisted" in caplog.text


def test_clash_alias_is_refused_before_writing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """An aliased output path must not clobber the subscription.

    The guard has to run BEFORE _write_clash_output: checking afterwards still
    let the `proxies:` document land on the base64 file, and the publish
    validator then classified the clobbered file as the Clash twin and
    accepted it.
    """
    import logging

    from src.scheduler import runner as runner_mod
    from src.scheduler.runner import _canonical_output_path, _PublishPlan

    scratch = tmp_path / "out"
    scratch.mkdir()
    sub = scratch / "subscription.txt"
    sub.write_text("ORIGINAL-BASE64", encoding="utf-8")
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        "publisher:\n"
        f"  output_file: {sub.as_posix()}\n"
        f"  clash_output_file: {sub.as_posix()}\n",
        encoding="utf-8",
    )
    r = runner_mod.PipelineRunner(
        settings_path=str(settings),
        sources_path=str(tmp_path / "none.json"),
        output_file=str(sub),
    )
    assert r._clash_output_target() is not None
    assert r._same_output_path(str(sub), str(sub))

    # The empty-run path must not write the Clash placeholder either.
    written: list[int] = []
    r._writer._write_empty_clash_output = lambda: written.append(1)  # type: ignore[method-assign]
    r._write_empty_output = lambda _f: None
    r._write_empty_secondary_outputs = lambda _f: []
    r._write_health_history = lambda: None
    r._save_proxy_health_history = lambda: None
    r._write_stats_history = lambda *_a: []
    with caplog.at_level(logging.ERROR):
        asyncio.run(r._finish_empty_run(str(sub), status="ok", publish=False))
    assert not written
    assert sub.read_text(encoding="utf-8") == "ORIGINAL-BASE64"

    # And the publish validator must refuse the aliased path.
    plan = _PublishPlan(
        paths=[str(sub)],
        subscription_paths={_canonical_output_path(str(sub))},
        requested=True,
        combined_output_file=str(sub),
    )
    r._validate_publish_plan(plan)
    assert plan.invalid, "an aliased output path must not validate"
    assert not plan.valid


@pytest.mark.parametrize(
    "value",
    [
        "2a00:1450::/32",  # not /96
        "2a00:1450:4000::/48",  # not /96
        "2a00:1450:4000:1::/64",  # not /96
        "2a00:1450:4000:1::",  # no explicit length
        "not-a-prefix",
    ],
)
def test_nat64_rejects_unusable_prefixes(monkeypatch, value: str) -> None:
    """Only /96 places the embedded IPv4 in the low 32 bits. Unwrapping a
    shorter prefix read the always-zero suffix as 0.0.0.0, which classified an
    operator's whole NAT64 network as private (pipeline emptied) while letting a
    hostile AAAA with public low bits through the SSRF guard."""
    from src.utils.net import _nat64_prefixes

    monkeypatch.setenv("VPNPARSER_NAT64_PREFIXES", value)
    # Only the well-known prefix stays registered.
    assert len(_nat64_prefixes()) == 1


def test_nat64_accepts_a_declared_96_prefix(monkeypatch) -> None:
    from src.utils.net import _nat64_prefixes, is_private_address

    monkeypatch.setenv("VPNPARSER_NAT64_PREFIXES", "2a00:1450:4000:1::/96")
    assert len(_nat64_prefixes()) == 2
    # The embedded loopback is unwrapped and judged private...
    assert is_private_address("2a00:1450:4000:1::7f00:1") is True
    # ...while a public one is not turned into a false positive.
    assert is_private_address("2a00:1450:4000:1::808:808") is False


def test_nat64_cache_follows_env_changes(monkeypatch) -> None:
    """The parsed-prefix cache is keyed on the raw env string, so a change is
    picked up (and an unset variable falls back to the well-known prefix)."""
    from src.utils.net import _nat64_prefixes

    monkeypatch.delenv("VPNPARSER_NAT64_PREFIXES", raising=False)
    assert len(_nat64_prefixes()) == 1
    monkeypatch.setenv("VPNPARSER_NAT64_PREFIXES", "2001:db8:64::/96")
    assert len(_nat64_prefixes()) == 2
    monkeypatch.setenv("VPNPARSER_NAT64_PREFIXES", "2001:db8:64::/96,2001:db9::/96")
    assert len(_nat64_prefixes()) == 3


def test_geoip_download_timeout_is_reported(
    tmp_path: Path, monkeypatch, caplog: pytest.LogCaptureFixture
) -> None:
    """str(TimeoutError()) is empty, so the catch-all logged a bare
    "download failed: " — with no reason at all — on the failure the new
    wall-clock budget is likeliest to produce.

    Drives the real download path (a pinned url+sha256 and an approved host),
    with the HTTP client raising TimeoutError exactly as asyncio.timeout does.
    """
    import logging

    from src.validators import geoip

    async def _approve(_url: str, *, timeout: float) -> bool:
        return True

    class _TimeoutClient:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        async def __aenter__(self) -> _TimeoutClient:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        def stream(self, *_a: object, **_k: object) -> Any:
            raise TimeoutError

    monkeypatch.setattr(geoip, "is_safe_public_url", _approve)
    monkeypatch.setattr(geoip.httpx, "AsyncClient", _TimeoutClient)

    with caplog.at_level(logging.WARNING):
        result = asyncio.run(
            geoip.ensure_geoip_database(
                path=str(tmp_path / "GeoLite2-Country.mmdb"),
                url="https://example.test/db.mmdb",
                sha256="0" * 64,
                timeout=1.0,
            )
        )
    assert result is None
    assert "wall-clock budget" in caplog.text
    # No partial database was left behind.
    assert not list(tmp_path.glob("*.part"))


def test_settings_rejects_out_of_int64_numbers() -> None:
    """A 400-digit integer literal decodes to a Python int fine, but no
    downstream consumer wants one — and `1.0e+19` bypassed a purely literal
    bound, so the check lives on the value."""
    from src.scheduler.settings import validate_settings_schema

    validate_settings_schema({"sources": {"max_concurrent_fetches": 2**63 - 1}})
    for huge in (2**63, 10**400):
        with pytest.raises(SettingsValidationError):
            validate_settings_schema({"sources": {"max_concurrent_fetches": huge}})


def test_github_directory_filter_runs_before_the_budget(monkeypatch) -> None:
    """include_files/exclude_files must be applied before the crawl charges its
    file budget, or excluded entries starve the files that were asked for."""
    from src.sources.github import GitHubClient

    fetched: list[str] = []

    async def _listing(_o: str, _r: str, path: str, *_a: Any, **_k: Any) -> list[dict]:
        return [
            {
                "name": "drop.txt",
                "path": f"{path}drop.txt" if path else "drop.txt",
                "type": "file",
                "download_url": "https://raw.githubusercontent.com/drop.txt",
            },
            {
                "name": "keep.txt",
                "path": f"{path}keep.txt" if path else "keep.txt",
                "type": "file",
                "download_url": "https://raw.githubusercontent.com/keep.txt",
            },
        ]

    async def _raw(url: str, **_kw: Any) -> str:
        fetched.append(url)
        return "x"

    client = GitHubClient()
    monkeypatch.setattr(client, "list_repo_contents", _listing)
    monkeypatch.setattr(client, "fetch_raw_file", _raw)

    # max_files=1: the excluded file must not consume the only slot.
    from src.sources.source_options import _file_filter_predicate

    keep_only = _file_filter_predicate({"exclude_files": ["drop.txt"]})
    result = asyncio.run(
        client.fetch_directory("o", "r", "", max_files=1, file_filter=keep_only)
    )
    assert [name for name, _ in result] == ["keep.txt"]
    assert all("drop.txt" not in url for url in fetched)
