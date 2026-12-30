"""Tests for src/aggregator/merger.py — dedup, sort, limit, merge_and_filter."""

from __future__ import annotations

import math

from src.aggregator.merger import (
    _latency_sort_key,
    _numeric_value,
    deduplicate,
    limit_per_country,
    merge_and_filter,
    quality_sort_key,
    sort_configs,
)
from src.parsers.base import Config

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_config(
    address: str = "host.example",
    port: int = 443,
    uuid: str = "11111111-1111-4111-8111-111111111111",
    country: str | None = "DE",
    latency_ms: float | None = 50.0,
    protocol: str = "vless",
) -> Config:
    return Config(
        protocol=protocol,
        address=address,
        port=port,
        uuid_or_password=uuid,
        country=country,
        latency_ms=latency_ms,
    )


# ---------------------------------------------------------------------------
# _latency_sort_key
# ---------------------------------------------------------------------------


def test_latency_sort_key_none() -> None:
    cfg = make_config(latency_ms=None)
    key = _latency_sort_key(cfg)
    assert key == (1, float("inf"))


def test_latency_sort_key_real() -> None:
    cfg = make_config(latency_ms=25.5)
    key = _latency_sort_key(cfg)
    assert key == (0, 25.5)


def test_latency_sort_key_integer_cast() -> None:
    cfg = make_config(latency_ms=10.0)
    key = _latency_sort_key(cfg)
    assert key == (0, 10.0)


# ---------------------------------------------------------------------------
# deduplicate
# ---------------------------------------------------------------------------


def test_deduplicate_empty() -> None:
    assert deduplicate([]) == []


def test_deduplicate_all_unique() -> None:
    a = make_config(address="a.com", latency_ms=10.0)
    b = make_config(address="b.com", latency_ms=20.0)
    result = deduplicate([a, b])
    assert result == [a, b]


def test_deduplicate_keeps_lower_latency() -> None:
    """Same key (addr/port/credential) — keep the one with lowest latency."""
    high = make_config(address="same.com", uuid="id-same", latency_ms=100.0)
    low = make_config(address="same.com", uuid="id-same", latency_ms=10.0)
    result = deduplicate([high, low])
    assert len(result) == 1
    assert result[0].uuid_or_password == "id-same"


def test_deduplicate_keeps_first_when_latency_equal() -> None:
    """Same key, same latency — keep first seen."""
    a = make_config(address="same.com", uuid="id-same", latency_ms=50.0)
    b = make_config(address="same.com", uuid="id-same", latency_ms=50.0)
    result = deduplicate([a, b])
    assert len(result) == 1
    assert result[0].uuid_or_password == "id-same"


def test_deduplicate_none_latency_replaced_by_real() -> None:
    """Config with None latency is replaced by one with real latency."""
    none_lat = make_config(address="host.com", uuid="id-same", latency_ms=None)
    real_lat = make_config(address="host.com", uuid="id-same", latency_ms=30.0)
    result = deduplicate([none_lat, real_lat])
    assert len(result) == 1
    assert result[0].uuid_or_password == "id-same"


def test_deduplicate_real_not_replaced_by_none() -> None:
    """Config with real latency is NOT replaced by one with None latency."""
    none_lat = make_config(address="host.com", uuid="id-same", latency_ms=None)
    real_lat = make_config(address="host.com", uuid="id-same", latency_ms=30.0)
    result = deduplicate([real_lat, none_lat])
    assert len(result) == 1
    assert result[0].uuid_or_password == "id-same"


def test_deduplicate_key_includes_protocol() -> None:
    """Same address:port over two protocols are independent configs.

    Pins the documented contract: dedup_key is (protocol, address, port), not
    (address, port).
    """
    vless = make_config(address="host.com", port=443, protocol="vless")
    trojan = make_config(address="host.com", port=443, protocol="trojan")
    result = deduplicate([vless, trojan])
    assert [cfg.protocol for cfg in result] == ["vless", "trojan"]


def test_deduplicate_keeps_different_credentials() -> None:
    """Different credentials on one server:port are distinct configs.

    The credential hash is part of dedup_key, so two accounts on the same node
    are both kept (collapsing them would silently drop a working config).
    """
    first = make_config(address="host.com", uuid="id-first", latency_ms=80.0)
    second = make_config(address="host.com", uuid="id-second", latency_ms=20.0)
    result = deduplicate([first, second])
    assert len(result) == 2
    assert {cfg.uuid_or_password for cfg in result} == {"id-first", "id-second"}


def test_deduplicate_keeps_same_credential_different_transport() -> None:
    """Same credential on one server:port but a different transport is kept.

    The transport fields (ws path here) are part of the dedup_key hash: two
    links sharing a credential but reaching different endpoints over it — a
    different ws path, another SNI — are different servers, and collapsing
    them kept only whichever arrived first.
    """
    first = make_config(address="host.com", uuid="id-same", latency_ms=80.0)
    first.path = "/websocket-one"
    second = make_config(address="host.com", uuid="id-same", latency_ms=20.0)
    second.path = "/websocket-two"
    result = deduplicate([first, second])
    assert len(result) == 2
    assert {cfg.path for cfg in result} == {"/websocket-one", "/websocket-two"}


def test_deduplicate_keeps_same_credential_different_sni() -> None:
    first = make_config(address="host.com", uuid="id-same", latency_ms=80.0)
    first.sni = "one.example.com"
    second = make_config(address="host.com", uuid="id-same", latency_ms=20.0)
    second.sni = "two.example.com"
    result = deduplicate([first, second])
    assert len(result) == 2
    assert {cfg.sni for cfg in result} == {"one.example.com", "two.example.com"}


def test_deduplicate_still_collapses_remark_only_difference() -> None:
    """Only the remark/raw_link differ: still the same config, still deduped."""
    first = make_config(address="host.com", uuid="id-same", latency_ms=80.0)
    first.remark = "Display Name One"
    second = make_config(address="host.com", uuid="id-same", latency_ms=20.0)
    second.remark = "Display Name Two"
    result = deduplicate([first, second])
    assert len(result) == 1
    assert result[0].uuid_or_password == "id-same"


def test_deduplicate_collapses_same_credentials() -> None:
    """Two identical credentials on one server:port collapse to one (best latency)."""
    first = make_config(address="host.com", uuid="id-same", latency_ms=80.0)
    second = make_config(address="host.com", uuid="id-same", latency_ms=20.0)
    result = deduplicate([first, second])
    assert len(result) == 1
    assert result[0].uuid_or_password == "id-same"


def test_deduplicate_preserves_order() -> None:
    """First occurrence of each unique key determines order."""
    a = make_config(address="a.com", uuid="id-a", latency_ms=10.0)
    b = make_config(address="b.com", uuid="id-b", latency_ms=20.0)
    c = make_config(address="c.com", uuid="id-c", latency_ms=30.0)
    result = deduplicate([c, a, b])
    assert [cfg.uuid_or_password for cfg in result] == ["id-c", "id-a", "id-b"]


# ---------------------------------------------------------------------------
# sort_configs
# ---------------------------------------------------------------------------


def test_sort_configs_empty() -> None:
    assert sort_configs([]) == []


def test_sort_configs_by_latency() -> None:
    a = make_config(address="a.com", uuid="id-a", latency_ms=100.0)
    b = make_config(address="b.com", uuid="id-b", latency_ms=10.0)
    c = make_config(address="c.com", uuid="id-c", latency_ms=None)
    result = sort_configs([a, b, c], sort_by="latency")
    assert result == [b, a, c]


def test_sort_configs_by_country() -> None:
    ru = make_config(address="ru.com", uuid="id-ru", country="RU", latency_ms=5.0)
    de = make_config(address="de.com", uuid="id-de", country="DE", latency_ms=50.0)
    us = make_config(address="us.com", uuid="id-us", country="US", latency_ms=100.0)
    result = sort_configs([us, ru, de], sort_by="country")
    assert [c.country for c in result] == ["DE", "RU", "US"]


def test_sort_configs_by_country_none_last() -> None:
    de = make_config(address="de.com", uuid="id-de", country="DE", latency_ms=50.0)
    none_cfg = make_config(
        address="none.com", uuid="id-none", country=None, latency_ms=10.0
    )
    result = sort_configs([none_cfg, de], sort_by="country")
    assert result == [de, none_cfg]


def test_sort_configs_by_country_latency_subsort() -> None:
    """Within each country, configs are sorted by latency."""
    de_fast = make_config(address="f.de.com", uuid="id-f", country="DE", latency_ms=5.0)
    de_slow = make_config(
        address="s.de.com", uuid="id-s", country="DE", latency_ms=50.0
    )
    us_fast = make_config(
        address="f.us.com", uuid="id-uf", country="US", latency_ms=1.0
    )
    result = sort_configs([de_slow, us_fast, de_fast], sort_by="country")
    assert result == [de_fast, de_slow, us_fast]


def test_sort_configs_unknown_sort_by() -> None:
    a = make_config(address="b.com", uuid="id-b", latency_ms=10.0)
    b = make_config(address="a.com", uuid="id-a", latency_ms=5.0)
    configs = [a, b]
    result = sort_configs(configs, sort_by="unknown")
    # Shallow copy with same order
    assert result == configs
    assert result is not configs


# ---------------------------------------------------------------------------
# limit_per_country
# ---------------------------------------------------------------------------


def test_limit_per_country_no_limit() -> None:
    configs = [make_config(address="a.com", country="DE")]
    result = limit_per_country(configs, max_per_country=0)
    assert result == configs


def test_limit_per_country_empty() -> None:
    assert limit_per_country([], max_per_country=5) == []


def test_limit_per_country_caps_per_country() -> None:
    de_configs = [
        make_config(address=f"de-{i}.com", uuid=f"id-{i}", country="DE")
        for i in range(5)
    ]
    us_configs = [
        make_config(address=f"us-{i}.com", uuid=f"id-us-{i}", country="US")
        for i in range(3)
    ]
    all_configs = de_configs + us_configs
    result = limit_per_country(all_configs, max_per_country=2)
    assert len(result) == 4  # 2 DE + 2 US
    assert [c.address for c in result] == [
        "de-0.com",
        "de-1.com",
        "us-0.com",
        "us-1.com",
    ]


def test_limit_per_country_none_country() -> None:
    configs = [
        make_config(address="a.com", uuid="id-a", country=None),
        make_config(address="b.com", uuid="id-b", country=None),
        make_config(address="c.com", uuid="id-c", country=None),
    ]
    result = limit_per_country(configs, max_per_country=2)
    assert len(result) == 2


def test_limit_per_country_negative_cap_fails_closed() -> None:
    """A negative quota is a configuration mistake, not "more than everything".

    ``0`` is the documented "unlimited" spelling and must keep working. A
    negative value used to share that branch, so ``max_per_country: -1`` — a
    typo — silently removed the per-country quota and published the whole
    candidate set. A bad cap has to fail in the safe direction.
    """
    configs = [make_config(address="a.com", country="DE")]

    assert limit_per_country(configs, max_per_country=0) == configs, (
        "0 must stay the documented 'unlimited' spelling"
    )
    assert limit_per_country(configs, max_per_country=-1) == []
    assert limit_per_country(configs, max_per_country=-50) == []
    # A negative cap outranks the input: it must not become "keep everything"
    # for a list that would otherwise have been trimmed.
    two = [
        make_config(address="a.com", country="DE"),
        make_config(address="b.com", country="DE"),
    ]
    assert limit_per_country(two, max_per_country=-1) == []


def test_merge_and_filter_negative_caps_fail_closed() -> None:
    """Same rule for the total cap: 0 is unlimited, negative publishes nothing."""
    configs = [
        make_config(address="a.com", uuid="id-a", country="DE", latency_ms=10.0),
        make_config(address="b.com", uuid="id-b", country="US", latency_ms=20.0),
    ]
    assert len(merge_and_filter(configs, max_total=0)) == 2
    assert merge_and_filter(configs, max_total=-1) == []
    assert merge_and_filter(configs, max_total=50, max_per_country=-1) == []


# ---------------------------------------------------------------------------
# merge_and_filter (full pipeline)
# ---------------------------------------------------------------------------


def test_merge_and_filter_empty() -> None:
    assert merge_and_filter([]) == []


def test_merge_and_filter_dedup_sort_limit() -> None:
    """Full pipeline: dedup by host, sort by latency, cap total."""
    configs = [
        make_config(address="same.com", uuid="id-1", country="DE", latency_ms=100.0),
        make_config(address="same.com", uuid="id-2", country="DE", latency_ms=10.0),
        make_config(address="us.com", uuid="id-us", country="US", latency_ms=50.0),
    ]
    result = merge_and_filter(configs, max_total=2)
    assert len(result) == 2
    # After dedup: id-2 (lower latency), id-us. After sort: id-2 (10), id-us (50). Cap at 2.
    assert result[0].uuid_or_password == "id-2"
    assert result[1].uuid_or_password == "id-us"


def test_merge_and_filter_sort_by_country() -> None:
    configs = [
        make_config(address="ru.com", uuid="id-ru", country="RU", latency_ms=5.0),
        make_config(address="de.com", uuid="id-de", country="DE", latency_ms=50.0),
    ]
    result = merge_and_filter(configs, sort_by="country", max_total=5)
    assert [c.country for c in result] == ["DE", "RU"]


def test_merge_and_filter_max_total_cap() -> None:
    configs = [
        make_config(address=f"h{i}.com", uuid=f"id{i}", country="DE") for i in range(10)
    ]
    result = merge_and_filter(configs, max_total=3)
    assert len(result) == 3


def test_merge_and_filter_max_total_zero_is_unlimited() -> None:
    configs = [
        make_config(address=f"h{i}.com", uuid=f"id{i}", country="DE") for i in range(10)
    ]
    result = merge_and_filter(configs, max_total=0)
    assert len(result) == 10


def test_merge_and_filter_per_country_cap() -> None:
    configs = [
        make_config(address=f"h{i}.com", uuid=f"id{i}", country="DE") for i in range(10)
    ]
    result = merge_and_filter(configs, max_total=50, max_per_country=3)
    assert len(result) == 3


def test_merge_and_filter_per_country_with_mixed_countries() -> None:
    configs = [
        make_config(address=f"de-{i}.com", uuid=f"id-de-{i}", country="DE")
        for i in range(5)
    ] + [
        make_config(address=f"us-{i}.com", uuid=f"id-us-{i}", country="US")
        for i in range(5)
    ]
    result = merge_and_filter(configs, max_total=50, max_per_country=2)
    assert len(result) == 4  # 2 DE + 2 US


# ---------------------------------------------------------------------------
# NaN latency
# ---------------------------------------------------------------------------


def test_deduplicate_nan_latency_treated_as_worst() -> None:
    """A NaN latency never wins dedup against a real one."""
    nan_first = make_config(address="x.com", uuid="id-same", latency_ms=float("nan"))
    real = make_config(address="x.com", uuid="id-same", latency_ms=10.0)
    result = deduplicate([nan_first, real])
    assert len(result) == 1
    assert result[0].latency_ms == 10.0


def test_sort_configs_nan_goes_last() -> None:
    fast = make_config(latency_ms=5.0)
    nan = make_config(address="n.com", latency_ms=float("nan"))
    result = sort_configs([nan, fast])
    assert result[0] is fast
    assert result[-1] is nan


# --- REALITY credentials keep duplicates apart -------------------------------


def _reality(uuid_or_password: str, pbk: str, latency_ms: float | None) -> Config:
    return Config(
        protocol="vless",
        address="cdn.example",
        port=443,
        uuid_or_password=uuid_or_password,
        security="reality",
        pbk=pbk,
        latency_ms=latency_ms,
    )


def test_deduplicate_keeps_reality_endpoints_on_one_hostport() -> None:
    """Independent Reality endpoints share address:port; the credential hash
    in dedup_key keeps them apart."""
    first = _reality("11111111-1111-4111-8111-111111111111", "pbk-one", 200.0)
    second = _reality("22222222-2222-4222-8222-222222222222", "pbk-two", 100.0)
    result = deduplicate([first, second])
    assert len(result) == 2
    assert {cfg.pbk for cfg in result} == {"pbk-one", "pbk-two"}


def test_deduplicate_collapses_same_reality_credentials() -> None:
    one = _reality("same-uuid", "same-pbk", None)
    two = _reality("same-uuid", "same-pbk", 50.0)
    result = deduplicate([one, two])
    assert len(result) == 1
    assert result[0].latency_ms == 50.0


def test_deduplicate_reality_same_uuid_different_pbk() -> None:
    """pbk identifies the endpoint; one server's many user uuids collapse."""
    one = _reality("same-uuid", "pbk-one", None)
    two = _reality("same-uuid", "pbk-two", 50.0)
    three = _reality("same-uuid", "pbk-one", 20.0)
    result = deduplicate([one, two, three])
    assert len(result) == 2
    assert {cfg.pbk for cfg in result} == {"pbk-one", "pbk-two"}
    assert min(cfg.latency_ms for cfg in result if cfg.pbk == "pbk-one") == 20.0


# ---------------------------------------------------------------------------
# Non-finite / non-float latency values
# ---------------------------------------------------------------------------


def test_latency_sort_key_survives_a_giant_int() -> None:
    """A huge int is finite but has no float form.

    ``math.isnan(10 ** 400)`` — and ``math.isfinite`` with it — raise
    ``OverflowError``, which escaped the key function and took the whole
    ``sorted()`` call down with it: no verdict at all for the entire batch.
    """
    cfg = make_config(address="giant.example", latency_ms=10**400)  # type: ignore[arg-type]
    assert _latency_sort_key(cfg) == (0, math.inf)
    # It still sorts by magnitude: nothing measurable outranks it.
    assert sort_configs([cfg, make_config(address="fast.example", latency_ms=1.0)]) == [
        make_config(address="fast.example", latency_ms=1.0),
        cfg,
    ]


def test_sorting_a_batch_with_a_giant_int_latency_keeps_every_config() -> None:
    configs = [
        make_config(address="a.example", latency_ms=10**400),  # type: ignore[arg-type]
        make_config(address="b.example", latency_ms=120.0),
        make_config(address="c.example", latency_ms=None),
        make_config(address="d.example", latency_ms=float("nan")),
    ]
    ordered = sort_configs(configs)
    assert [cfg.address for cfg in ordered] == [
        "b.example",
        "a.example",
        "c.example",
        "d.example",
    ]
    assert sort_configs(configs, sort_by="country")


def test_deduplicate_ranks_a_giant_int_latency() -> None:
    """The dedup comparison must not raise either."""
    slow = make_config(address="shared.example", latency_ms=10**400)  # type: ignore[arg-type]
    fast = make_config(address="shared.example", latency_ms=25.0)
    result = deduplicate([slow, fast])
    assert len(result) == 1
    assert result[0].latency_ms == 25.0


def test_quality_sort_key_survives_a_giant_score() -> None:
    cfg = make_config(address="q.example")
    cfg.quality_score = 10**400  # type: ignore[assignment]
    ordered = sorted(
        [cfg, make_config(address="plain.example")],
        key=quality_sort_key,
    )
    assert [c.address for c in ordered] == ["q.example", "plain.example"]


def test_numeric_value_rejects_junk_and_keeps_infinities() -> None:
    assert _numeric_value(None) is None
    assert _numeric_value("50") is None
    assert _numeric_value(True) is None
    assert _numeric_value(float("nan")) is None
    assert _numeric_value(float("inf")) == math.inf
    assert _numeric_value(-(10**400)) == -math.inf
    assert _numeric_value(0) == 0.0


def test_limit_per_country_survives_non_string_country() -> None:
    """A junk country type must not crash the quota (fail-closed bucket)."""
    junk = make_config(address="junk.example", country=123)  # type: ignore[arg-type]
    assert limit_per_country([junk], max_per_country=1) == [junk]
    assert limit_per_country([junk], max_per_country=0) == [junk]


def test_sort_configs_empty_country_sorts_last() -> None:
    """An empty country is unknown and sorts with None, not first."""
    empty = make_config(address="e.example", uuid="id-e", country="", latency_ms=10.0)
    de = make_config(address="d.example", uuid="id-d", country="DE", latency_ms=50.0)
    assert sort_configs([empty, de], sort_by="country") == [de, empty]


def test_limit_per_country_shares_quota_across_case() -> None:
    """The per-country bucket is case-insensitive: de/DE share one quota."""
    lower = make_config(address="a.example", uuid="id-a", country="de")
    upper = make_config(address="b.example", uuid="id-b", country="DE")
    assert limit_per_country([lower, upper], max_per_country=1) == [lower]


def test_limit_and_merge_reject_non_integer_caps_fail_closed() -> None:
    """A non-integer quota is a config mistake: empty, never an exception."""
    configs = [make_config(address="a.com", country="DE")]
    for bad in ("1", None, True, 2.5, float("nan")):
        assert limit_per_country(configs, max_per_country=bad) == []  # type: ignore[arg-type]
        assert merge_and_filter(configs, max_total=bad) == []  # type: ignore[arg-type]
        assert merge_and_filter(configs, max_per_country=bad) == []  # type: ignore[arg-type]
    # An integral float keeps its integer meaning.
    two = [
        make_config(address=f"h{i}.com", uuid=f"id{i}", country="DE") for i in range(3)
    ]
    assert len(merge_and_filter(two, max_total=2.0)) == 2  # type: ignore[arg-type]
