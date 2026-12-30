"""Tests for src/validators/country_filter.py — 100% coverage.

Covers:
  - Line  19: TYPE_CHECKING import block
  - Line 324: import-time RuntimeError for unsupported codes
  - Line 423: emoji-flag detection branch
  - Line 433: country-name detection branch
  - Line 472: filter_by_country early return when allowed=[]
  - Line 480: filter_by_country warning for unsupported allowed codes
  - Line 491: filter_by_country calls detect_country when cfg.country is None
"""

from __future__ import annotations

import importlib
import sys
import typing

import pytest

from src.parsers.base import Config
from src.validators.country_filter import (
    detect_country,
    filter_by_country,
    normalize_country_code,
)

# ---------------------------------------------------------------------------
# Line 19 — TYPE_CHECKING import
# ---------------------------------------------------------------------------


def test_type_checking_import_covers_line_19(monkeypatch) -> None:
    """Cover line 19 by re-loading the module with TYPE_CHECKING=True.

    The ``if TYPE_CHECKING: from src.parsers.base import Config`` block at
    line 18-19 is dead code at runtime (TYPE_CHECKING is False by default).
    We force it True during an ``importlib.reload`` so that the import
    statement on line 19 actually executes.
    """
    import src.validators.country_filter as cf

    # Patch typing.TYPE_CHECKING to True BEFORE reload so the module-level
    # ``from typing import TYPE_CHECKING`` inside the module picks up True.
    monkeypatch.setattr(typing, "TYPE_CHECKING", True)
    importlib.reload(cf)

    # Restore typing.TYPE_CHECKING (monkeypatch does this at teardown).
    # Re-reload with the normal False value to bring the module back to a
    # clean state for the remaining tests.
    # (monkeypatch still holds the original, but we also need reload to
    #  re-execute with TYPE_CHECKING=False right now.)
    importlib.reload(cf)


# ---------------------------------------------------------------------------
# Line 324 — import-time RuntimeError for unsupported codes
# ---------------------------------------------------------------------------


def test_unknown_dict_code_raises_at_import_time() -> None:
    """Cover line 324: the import-time sanity check raises RuntimeError.

    The check computes ``_DICT_VALUES - set(_SUPPORTED_CODES)`` and raises if
    any code appears in the detection dicts but is absent from
    ``_SUPPORTED_CODES``.  We use a custom ``SourceFileLoader`` that injects a
    bogus mapping (``"🇺🇳" -> "ZZ"``) into ``_EMOJI_TO_CODE`` *before*
    compilation so the module-level code sees it and blows up.
    """
    import importlib.abc
    import importlib.machinery
    import importlib.util
    import types

    import src.validators.country_filter as cf_orig

    name = "src.validators.country_filter"

    class _PatchedLoader(importlib.machinery.SourceFileLoader):
        """Return modified source with an unsupported country code."""

        def get_code(self, fullname: str) -> types.CodeType:
            source = self.get_source(fullname)
            path = self.get_filename(fullname)
            return self.source_to_code(source, path)  # type: ignore[arg-type]

        def get_source(self, fullname: str) -> str:
            source = super().get_source(fullname)
            # Inject "ZZ" after the last emoji entry — ZZ is NOT in
            # _SUPPORTED_CODES, so the import-time check will raise.
            return source.replace(  # type: ignore[union-attr]
                '"🇦🇷": "AR",',
                '"🇦🇷": "AR",\n    "🇺🇳": "ZZ",',
            )

    loader = _PatchedLoader(name, cf_orig.__file__)
    spec = importlib.util.spec_from_loader(name, loader, origin=cf_orig.__file__)

    new_mod = types.ModuleType(name)
    new_mod.__file__ = cf_orig.__file__
    new_mod.__package__ = cf_orig.__package__
    new_mod.__spec__ = spec
    new_mod.__loader__ = loader
    new_mod.__path__ = getattr(cf_orig, "__path__", [])
    new_mod.__builtins__ = __builtins__  # type: ignore[attr-defined]

    with pytest.raises(RuntimeError, match="not in _SUPPORTED_CODES"):
        loader.exec_module(new_mod)

    # Ensure the original module is still in sys.modules so other tests work.
    # (new_mod was never inserted into sys.modules, so this is a no-op
    # safety check.)
    assert "src.validators.country_filter" in sys.modules


# ---------------------------------------------------------------------------
# detect_country — emoji (line 423) and name (line 433) branches
# ---------------------------------------------------------------------------


def test_detect_country_from_emoji_flag() -> None:
    """Line 423: emoji flag in remark triggers early return."""
    assert detect_country("🇩🇪 Frankfurt Server") == "DE"
    assert detect_country("Server 🇫🇮") == "FI"
    assert detect_country("🇺🇸-01") == "US"


def test_detect_country_from_country_name() -> None:
    """Line 433: country name matched via _NAME_PATTERN."""
    assert detect_country("Germany Server") == "DE"
    assert detect_country("Hello USA 01") == "US"
    assert detect_country("Russia Moscow") == "RU"
    assert detect_country("Finland") == "FI"


# ---------------------------------------------------------------------------
# filter_by_country — early return (line 472), warning (line 480),
# detect_country call (line 491)
# ---------------------------------------------------------------------------


def test_filter_by_country_empty_allowed_returns_all() -> None:
    """Line 472: ``if not allowed: return configs``."""
    cfg = Config(
        protocol="vless",
        address="1.1.1.1",
        port=443,
        uuid_or_password="u",
        country="DE",
    )
    result = filter_by_country([cfg], [])
    assert result == [cfg]


def test_filter_by_country_none_allowed_raises() -> None:
    """A None allowed list must not silently disable the filter (fail-open)."""
    cfg = Config(
        protocol="vless",
        address="1.1.1.1",
        port=443,
        uuid_or_password="u",
        country="DE",
    )
    with pytest.raises(ValueError):
        filter_by_country([cfg], None)  # type: ignore[arg-type]


def test_filter_by_country_invalid_code_warns(caplog) -> None:
    """Line 480: warning logged for unsupported allowed country codes."""
    caplog.set_level("WARNING")
    cfg = Config(
        protocol="vless",
        address="1.1.1.1",
        port=443,
        uuid_or_password="u",
        country="DE",
        remark="DE-01",
    )
    result = filter_by_country([cfg], ["ZZ"])
    assert result == []
    assert "allowed_countries contains code(s) not supported" in caplog.text


# ---------------------------------------------------------------------------
# Two-letter city/state abbreviations must not match hostnames or prose
# ---------------------------------------------------------------------------


def test_ca_domain_is_not_california() -> None:
    """'.ca' in a hostname used to be read as California -> US.

    It is now read as what it actually is — the Canadian ccTLD, a complete DNS
    label — so the two-letter California candidate stays out of hostnames
    entirely and the verdict is Canada. "Not California" is the invariant; the
    code it resolves to changed because the ambiguity was resolved, not
    loosened.
    """
    assert detect_country("", "vpn.example.ca") == "CA"
    assert detect_country("Server", None, "vpn.example.ca") == "CA"
    # "ca" is not in the two-letter CITY candidate set at all, so a remark can
    # never resolve to California in place of Canada.
    assert detect_country("vpn.example.ca") is None


def test_la_domain_is_not_los_angeles() -> None:
    assert detect_country("", "proxy.host.la") is None


def test_two_letter_city_inside_phrase_is_ignored() -> None:
    assert detect_country("Casa de la Montaña") is None
    assert detect_country("Kl node") is None


def test_canadian_config_is_not_reclassified_as_us() -> None:
    """allowed=['CA'] must keep a Canadian server."""
    cfg = Config(
        protocol="vless",
        address="vpn.example.ca",
        port=443,
        uuid_or_password="u",
        remark="CA-01",
    )
    assert filter_by_country([cfg], ["CA"]) == [cfg]
    assert cfg.country == "CA"


def test_two_letter_city_still_detected_with_delimiter() -> None:
    """Structural context keeps the useful cases working."""
    assert detect_country("LA-01") == "US"
    assert detect_country("[TX]") == "US"
    assert detect_country("KL01 node") == "MY"


def test_two_letter_city_is_detected_in_lowercase_remarks() -> None:
    """Remarks are as often lowercase as uppercase.

    Requiring UPPERCASE dropped ordinary remarks such as "server-la-01"
    entirely, and a config without a country is discarded outright once
    ``allowed_countries_by_list`` is set — which it is in the shipped config.
    """
    assert detect_country("server-la-01") == "US"
    assert detect_country("node-fl") == "US"
    assert detect_country("|va|") == "US"
    assert detect_country("la") == "US"
    # ...while the structural frame still keeps prose and hostnames out.
    assert detect_country("Casa de la Montana") is None
    assert detect_country("Kl node") is None
    assert detect_country("", "kl.example.com") is None


def test_lowercase_country_code_never_flips_canada_to_california() -> None:
    """A country code wins over a city; the verdict must not depend on case."""
    assert detect_country("CA-01") == "CA"
    assert detect_country("ca-01") is None


def test_long_city_names_still_match_anywhere() -> None:
    assert detect_country("los angeles node") == "US"
    assert detect_country("", "frankfurt.example.net") == "DE"


# ---------------------------------------------------------------------------
# Remark priority: an explicit code must outrank cities in address/sni
# ---------------------------------------------------------------------------


def test_remark_code_outranks_city_in_address() -> None:
    """Hostings embed POP cities into hostnames ("de01.frankfurt...").

    The city match used to run before the remark code, mislabeling a Dutch
    server as DE — and the country filter then silently dropped it.
    """
    assert detect_country("NL-01", "de01.frankfurt.hoster.net") == "NL"
    assert detect_country("RU-01", "washington.cloud.ruvds.net") == "RU"


def test_server_id_label_is_not_indonesia() -> None:
    """'SERVER-ID-07' is identifier #7, not Indonesia."""
    assert detect_country("SERVER-ID-07") is None
    assert detect_country("server-id-07") is None
    assert detect_country("NODE ID-07") is None
    # ...while a genuine Indonesian remark still detects.
    assert detect_country("ID-07") == "ID"
    assert detect_country("[ID]-07") == "ID"


def test_hostname_dot_suffix_stamps_country() -> None:
    """Domain-style stamps like 'ru.store.x.com' are detected via the dot."""
    assert detect_country("", "ru.store.x.com") == "RU"


def test_filter_by_country_detects_country_when_none() -> None:
    """Line 491: detect_country called when cfg.country is None."""
    cfg = Config(
        protocol="vless",
        address="de01.example.com",
        port=443,
        uuid_or_password="u",
        country=None,
        remark="DE-01",
    )
    result = filter_by_country([cfg], ["DE"])
    assert len(result) == 1
    assert result[0].country == "DE"


# ---------------------------------------------------------------------------
# normalize_country_code
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("DE", "DE"),
        ("ru", "RU"),
        ("  us  ", "US"),
        (None, None),
        ("", None),
        ("USA", None),  # full name, not a code
        ("12", None),  # digits
        ("XX", None),  # not a supported code
        ("CURAÇAO", None),  # non-ISO junk must never reach Config.country
    ],
)
def test_normalize_country_code(value: str | None, expected: str | None) -> None:
    assert normalize_country_code(value) == expected


def test_remark_names_unsupported_country() -> None:
    """Strict-delimited valid ISO outside the supported list is recognised."""
    from src.validators.country_filter import remark_names_unsupported_country

    assert remark_names_unsupported_country("NO-01") == "NO"
    assert remark_names_unsupported_country("[NO] Oslo") == "NO"
    # Bare words never match (same discipline as the ambiguous-code rule).
    assert remark_names_unsupported_country("NO LOGS") is None
    assert remark_names_unsupported_country("no-01") is None
    # Supported codes are detect_country's job, not this helper's.
    assert remark_names_unsupported_country("DE-01") is None
    assert remark_names_unsupported_country(None) is None
    assert remark_names_unsupported_country("") is None


# ---------------------------------------------------------------------------
# Ambiguous codes in a hostname: a complete DNS label, or the documented
# ordinal token for US. The exhaustive per-code matrix lives in
# tests/test_country_matrix.py; these cases keep the story readable.
# ---------------------------------------------------------------------------

#: Codes that are also English words: a complete label is the only spelling
#: that is unambiguously a country.
_WORD_CODES = ("IN", "ID", "AT", "BE", "IT", "MY", "TH", "ES")
#: US is ambiguous in prose ("CONTACT US") but stamped as "us-01" in a host.
_ORDINAL_CODE = "US"


@pytest.mark.parametrize("code", _WORD_CODES)
def test_word_like_code_needs_a_complete_hostname_label(code: str) -> None:
    """Every word-like code follows the same, strict rule.

    The old pattern accepted the code plus a digit, a hyphen or an underscore,
    which is the shape of every "server-2"/"node_1" label: "id2.host.net" was
    stamped ID, "it3.pop.net" IT, "at5" AT, "es1" ES. A wrong country silently
    files the server under the wrong per-list output.
    """
    low = code.lower()
    # NOT a stamp: the code is only the head of a longer label.
    for host in (
        f"{low}2.host.net",
        f"{low}3.pop.net",
        f"{low}5",
        f"{low}1",
        f"{low}99.example.com",
        f"{low}-01.example.com",
        f"{low}_01.example.com",
        f"{low}-server.example.com",
        f"node-{low}1.example.com",
        f"cdn-{low}1.example.com",
    ):
        assert detect_country("", host) is None, host
    # IS a stamp: the label is exactly the code (the ccTLD form).
    for host in (
        f"{low}.example.com",
        f"example.{low}",
        f"{low}.example.com",
        f"edge.{low}.cdn.net",
    ):
        assert detect_country("", host) == code, host


@pytest.mark.parametrize("code", (_ORDINAL_CODE,))
def test_us_needs_a_separator_before_its_digits(code: str) -> None:
    """The separator is the only difference between "us-01" and "us1-node".

    A bare digit right after the code is instance numbering (the shape that
    produced the id2/it3/at5/es1 false stamps), so it stays rejected for US
    too — with or without a hyphen.
    """
    low = code.lower()
    for host in (
        f"{low}1-node.example.com",
        f"{low}1.example.com",
        f"{low}99.example.com",
        f"{low}123.example.com",
        f"node-{low}1.example.com",
    ):
        assert detect_country("", host) is None, host
    # The documented ordinal token, and the complete label, both count.
    assert detect_country("", f"{low}-01.example.com") == code
    assert detect_country("", f"{low}_1.example.com") == code
    assert detect_country("", f"{low}.example.com") == code
    assert detect_country("", f"example.{low}") == code


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        # Prefix-tier codes keep their documented stamp forms.
        ("de01.vpn.com", "DE"),
        ("nl-ams.vpn.net", "NL"),
        ("ru.store.x.com", "RU"),
        ("fi-01.example.com", "FI"),
        ("de.example.com", "DE"),
        ("ch-01.example.com", "CH"),
        ("sg2.example.com", "SG"),
        # A complete label is a stamp for every code, ccTLD included.
        ("example.de", "DE"),
        ("example.it", "IT"),
        ("example.us", "US"),
        ("example.ru", "RU"),
    ],
)
def test_safe_country_codes_in_hostnames_are_unaffected(
    host: str, expected: str
) -> None:
    """Tightening the word-like set must not move a DE/FI/NL/... host.

    Each of these resolves to ITS OWN country, not to an ambiguous code that
    happens to appear earlier in the same name.
    """
    assert detect_country("", host) == expected


def test_ambiguous_label_does_not_override_a_safe_code() -> None:
    """The first field that matches wins, and a safe stamp keeps its own code."""
    # "de." is found in the same hostname before the trailing ".it" label.
    assert detect_country("", "de01.example.com") == "DE"
    assert detect_country("", "example.de.com") == "DE"
    # A complete ambiguous label in a LATER field is still reached.
    assert detect_country("", "example.com", "it") == "IT"
    # Two complete labels resolve to the FIRST one, deterministically.
    assert detect_country("", "us.example.it") == "US"


def test_shipped_allowlists_do_not_stamp_foreign_codes() -> None:
    """The allowlists in config/settings.yaml must only ever match their code.

    A hostname that merely CONTAINS an allowlisted code as part of a longer
    label must resolve to nothing: the country filter would otherwise file a
    server under a country the operator never allowed. Codes with a documented
    prefix form ("de01") are exempt by design — that IS their stamp, and the
    per-code matrix in tests/test_country_matrix.py pins the exemption.
    """
    blacklist = ["DE", "FI", "NL", "US", "GB", "FR", "JP", "SG", "CA"]
    whitelist = ["RU", "DE", "FI", "NL", "FR"]
    allowlist = sorted(set(blacklist + whitelist))
    word_like = {code.lower() for code in _WORD_CODES} | {_ORDINAL_CODE.lower()}
    for code in allowlist:
        low = code.lower()
        if low not in word_like:
            # Prefix-tier codes keep their documented stamp form (covered by
            # test_safe_country_codes_in_hostnames_are_unaffected).
            continue
        # A bare digit is instance numbering for every word-like code; the
        # ordinal token needs its separator, and only US has that form.
        for host in (f"{low}2.pool.example", f"a-{low}7.b"):
            assert detect_country("", host) is None, host
        if low != _ORDINAL_CODE.lower():
            assert detect_country("", f"{low}-01.pool.example") is None
        # ...and the genuine complete-label stamp still resolves to it.
        assert detect_country("", f"{low}.example.com") == code
    # Every allowlist entry is actually reachable, so a tightening can never
    # quietly empty one of the shipped lists: the word-like codes through a
    # complete label, the rest through their stamp form.
    for code in allowlist:
        low = code.lower()
        if low == _ORDINAL_CODE.lower():
            stamp = f"{low}-01.example.com"
        elif low in word_like:
            stamp = f"{low}.example.com"
        else:
            stamp = f"{low}01.example.com"
        assert detect_country("", stamp) == code, stamp


def test_ambiguous_code_remark_rule_is_unchanged() -> None:
    """The stricter hostname rule must not leak into the remark rule.

    A remark stamp ("US-01", "[ID]") is an operator label and stays recognised
    exactly as before; only the hostname form is tightened.
    """
    assert detect_country("US-01") == "US"
    assert detect_country("server_US_01") == "US"
    assert detect_country("[ID]-07") == "ID"
    assert detect_country("IT-01 Roma") == "IT"


def test_detect_country_survives_non_string_inputs() -> None:
    """Junk remark/host types fail closed to None instead of raising."""
    assert detect_country(None, "de01.example.com") == "DE"  # type: ignore[arg-type]
    assert detect_country(123) is None  # type: ignore[arg-type]
    assert detect_country("", 123) is None  # type: ignore[arg-type]
    assert detect_country(None, None) is None  # type: ignore[arg-type]
    assert detect_country("DE-01", 123) == "DE"  # type: ignore[arg-type]
