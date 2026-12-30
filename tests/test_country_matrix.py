"""Exhaustive, table-driven matrix for the country-detection rule.

The rule is documented at the top of ``src/validators/country_filter.py`` and
repeated, per input class, in the comments next to the regexes. This module
pins it as DATA rather than as a handful of examples: every supported code is
run through every hostname shape and every remark shape, and the expectation
for each cell is derived from the tier the code belongs to.

Three code classes, each with its own rule:

* **prefix tier** — every supported code except the two sets below. The code
  heads a DNS label and is followed by ``-``, ``_``, a digit or a dot:
  ``de01.vpn.com``, ``nl-ams.vpn.net``, ``media-se.com``, ``de``,
  ``example.de``.
* **ordinal tier** — ``US`` only. The whole label is the code plus ``-``/``_``
  and 1-3 digits: ``us-01``. It is the one ambiguous code whose numbered label
  is still worth reading.
* **label tier** — ``IN ID AT BE IT MY TH ES``. The code is a complete DNS
  label, the ccTLD form: ``it``, ``example.it``, ``s5.db-link.in``.

The negative half matters as much as the positive half: a digit-suffixed
label (``id2``, ``it3``, ``at5``, ``es1``, ``us1-node``) is never a country
on its own, and a code that is only the head of a longer word (``its``,
``dex``) never matches at all. Those are the shapes that used to file a
server under a country the operator never allowed.
"""

from __future__ import annotations

import pytest

from src.parsers.base import Config
from src.scheduler.context import PipelineContext
from src.scheduler.settings import Settings
from src.scheduler.stages.filter import CountryFilter
from src.validators.country_filter import (
    _AMBIGUOUS_CODES,
    _HOST_ORDINAL_CODES,
    _HOST_PREFIX_CODES,
    _HOST_WORD_CODES,
    _SUPPORTED_CODES,
    detect_country,
    detect_country_ex,
    filter_by_country,
)

# ---------------------------------------------------------------------------
# The documented classes
# ---------------------------------------------------------------------------

#: Pinned membership: editing a tier in the module without updating the rule
#: documented for it fails here, which is the point of the exercise.
EXPECTED_WORD_CODES = frozenset({"IN", "ID", "AT", "BE", "IT", "MY", "TH", "ES"})
EXPECTED_ORDINAL_CODES = frozenset({"US"})
EXPECTED_REMARK_AMBIGUOUS_CODES = frozenset(
    {"US", "IN", "ID", "AT", "BE", "IT", "MY", "TH", "ES"}
)
#: Every supported code, spelled out, so a new country cannot join
#: _SUPPORTED_CODES without the matrix covering it.
EXPECTED_SUPPORTED_CODES = (
    "DE", "FI", "NL", "US", "GB", "FR", "JP", "SG", "CA", "AU", "KR", "HK",
    "TW", "IN", "RU", "TR", "IR", "PL", "SE", "CH", "AT", "BE", "ES", "IT",
    "CZ", "UA", "BR", "MX", "ID", "TH", "VN", "PH", "MY", "AE", "ZA", "AR",
)  # fmt: skip

ALL_CODES = sorted(_SUPPORTED_CODES)
WORD_CODES = sorted(_HOST_WORD_CODES)
ORDINAL_CODES = sorted(_HOST_ORDINAL_CODES)
PREFIX_CODES = sorted(_HOST_PREFIX_CODES)


def _tier(code: str) -> str:
    if code in _HOST_WORD_CODES:
        return "label"
    if code in _HOST_ORDINAL_CODES:
        return "ordinal"
    return "prefix"


# ---------------------------------------------------------------------------
# Class invariants
# ---------------------------------------------------------------------------


def test_supported_code_list_is_the_documented_one() -> None:
    assert sorted(EXPECTED_SUPPORTED_CODES) == ALL_CODES
    assert len(EXPECTED_SUPPORTED_CODES) == len(set(EXPECTED_SUPPORTED_CODES))


def test_word_tier_membership_is_the_documented_one() -> None:
    assert sorted(EXPECTED_WORD_CODES) == WORD_CODES


def test_ordinal_tier_membership_is_the_documented_one() -> None:
    assert sorted(EXPECTED_ORDINAL_CODES) == ORDINAL_CODES


def test_remark_ambiguous_class_is_the_documented_one() -> None:
    assert sorted(_AMBIGUOUS_CODES) == sorted(EXPECTED_REMARK_AMBIGUOUS_CODES)


def test_host_tiers_partition_the_supported_codes() -> None:
    """One class per code: two classes would let the tier order decide."""
    union = set(WORD_CODES) | set(ORDINAL_CODES) | set(PREFIX_CODES)
    assert union == set(ALL_CODES)
    assert not set(WORD_CODES) & set(ORDINAL_CODES)
    assert not set(WORD_CODES) & set(PREFIX_CODES)
    assert not set(ORDINAL_CODES) & set(PREFIX_CODES)
    assert len(PREFIX_CODES) + len(WORD_CODES) + len(ORDINAL_CODES) == len(ALL_CODES)


def test_the_ordinal_tier_is_the_remark_ambiguous_code_with_a_separator() -> None:
    """US is the only code that is ambiguous in prose and stamped in a host.

    That asymmetry is the whole reason the classes are separate: "CONTACT US"
    must not be a country, "us-01.example.com" must be.
    """
    assert {"US"} < _HOST_ORDINAL_CODES | _AMBIGUOUS_CODES
    assert {"US"} == _HOST_ORDINAL_CODES - _HOST_WORD_CODES
    assert _HOST_ORDINAL_CODES < _AMBIGUOUS_CODES


def _reload_with(source_edit: tuple[str, str]) -> str:
    """Re-execute the module with one source edit applied; return any error.

    The import-time guards are the only thing that can catch a tier that names
    a code outside ``_SUPPORTED_CODES``, and they are unreachable from the
    outside — so they are driven the same way the existing import-time test
    drives the dict-value check. ``get_code`` is overridden because the loader
    would otherwise serve the cached ``.pyc`` and never read the edited source.
    """
    import importlib.machinery
    import importlib.util
    import types

    import src.validators.country_filter as cf

    old, new = source_edit

    class _PatchedLoader(importlib.machinery.SourceFileLoader):
        def get_source(self, fullname: str) -> str:
            source = super().get_source(fullname)
            assert old in source, f"probe edit not found: {old!r}"
            return source.replace(old, new, 1)

        def get_code(self, fullname: str) -> types.CodeType:
            return self.source_to_code(
                self.get_source(fullname), self.get_filename(fullname)
            )  # type: ignore[arg-type,no-any-return]

    patched = _PatchedLoader("cf_probe", cf.__file__)
    spec = importlib.util.spec_from_loader("cf_probe", patched, origin=cf.__file__)
    module = types.ModuleType("cf_probe")
    module.__file__ = cf.__file__
    module.__package__ = cf.__package__
    module.__spec__ = spec
    module.__loader__ = patched
    try:
        patched.exec_module(module)
    except RuntimeError as exc:
        return str(exc)
    return ""


def test_import_time_guard_rejects_an_unsupported_tier_code() -> None:
    """A code outside _SUPPORTED_CODES in a tier must fail at import.

    It would be stamped onto ``Config.country`` and then silently dropped by
    the country filter — the same class of bug the dict-value guard catches.
    """
    error = _reload_with(
        (
            '    {"IN", "ID", "AT", "BE", "IT", "MY", "TH", "ES"},',
            '    {"IN", "ID", "AT", "BE", "IT", "MY", "TH", "ES", "NO"},',
        )
    )
    assert "must partition _SUPPORTED_CODES" in error
    assert "unsupported=['NO']" in error


def test_import_time_guard_rejects_a_miscased_tier_code() -> None:
    """A tier entry is matched by exact string, so the case has to be exact.

    ``"Us"`` still detects US (the match is upper-cased on the way out) but is
    no longer a code of this module, and the prefix set keeps the real ``US``
    — so a silent, near-duplicate entry is exactly what the guard is for.
    """
    error = _reload_with(
        (
            '    {"US"},',
            '    {"Us"},',
        )
    )
    assert "must partition _SUPPORTED_CODES" in error
    assert "unsupported=['Us']" in error


def test_import_time_guard_rejects_a_code_missing_from_the_iso_table() -> None:
    """A supported code absent from _ALL_ISO_CODES is a typo, not a country.

    The foreign-code helper (_FOREIGN_CODE_RE, used to deprioritize GeoIP
    lookups) is built from that table, so a code missing from it silently stops
    being recognised there.
    """
    error = _reload_with(
        (
            "_MISSING_ISO_CODES = set(_SUPPORTED_CODES) - set(_ALL_ISO_CODES)",
            '_MISSING_ISO_CODES = {"DE", "ZZ"}',
        )
    )
    assert "missing from _ALL_ISO_CODES" in error
    assert "['DE', 'ZZ']" in error


# ---------------------------------------------------------------------------
# Hostname matrix: every supported code x every documented label shape
# ---------------------------------------------------------------------------

#: shape -> (prefix tier, ordinal tier, label tier). ``"{code}"`` means "this
#: code", ``None`` means "no stamp". The tuple is the rule written out; the
#: test substitutes the code under test into the slot its tier selects.
HOSTNAME_MATRIX: dict[str, tuple[str | None, str | None, str | None]] = {
    # -- a complete DNS label: the ccTLD form, allowed for EVERY code -------
    "{code}.example.com": ("{code}", "{code}", "{code}"),
    "example.{code}": ("{code}", "{code}", "{code}"),
    "edge.{code}.cdn.net": ("{code}", "{code}", "{code}"),
    "{code}": ("{code}", "{code}", "{code}"),
    "www.genflix.co.{code}.r3xxe.eu.cc": ("{code}", "{code}", "{code}"),
    "example.{code}.": ("{code}", "{code}", "{code}"),
    "a.b.c.d.{code}": ("{code}", "{code}", "{code}"),
    # -- a digit-suffixed label: prefix tier only, never the ambiguous ones -
    "{code}01.example.com": ("{code}", None, None),
    "{code}99.example.com": ("{code}", None, None),
    "{code}1-node.example.com": ("{code}", None, None),
    "{code}1": ("{code}", None, None),
    "node-{code}1.example.com": ("{code}", None, None),
    "cdn-{code}1.example.com": ("{code}", None, None),
    # -- code + separator + digits: the ordinal token ------------------------
    "{code}-01.example.com": ("{code}", "{code}", None),
    "{code}_01.example.com": ("{code}", "{code}", None),
    "{code}-1.example.com": ("{code}", "{code}", None),
    "{code}-123.example.com": ("{code}", "{code}", None),
    "{code}-1234.example.com": ("{code}", None, None),
    # -- code + separator + word: a stamp for the prefix tier, a label for
    #    the word tier ("it-support" is a support desk, "nl-ams" is Amsterdam)
    "{code}-node.example.com": ("{code}", None, None),
    "{code}-server.example.com": ("{code}", None, None),
    "{code}_01x.example.com": ("{code}", None, None),
    # -- code closing a hyphenated label: the dot after it makes this the
    #    trailing-segment form ("media-se.com", "cdn-edge-jp.fgfw.qzz.io")
    "media-{code}.example.com": ("{code}", None, None),
    "cdn-edge-{code}.example.net": ("{code}", None, None),
    "node-{code}.dostup-est.info": ("{code}", None, None),
    # -- the code is only the head of a longer word: never a stamp ----------
    "{code}s.example.com": (None, None, None),
    "{code}x.example.com": (None, None, None),
    "{code}server.example.com": (None, None, None),
    "my-{code}server.example.com": (None, None, None),
}


def _host_matrix_cases() -> list[tuple[str, str, str | None]]:
    cases: list[tuple[str, str, str | None]] = []
    for code in ALL_CODES:
        for shape, expectations in HOSTNAME_MATRIX.items():
            slot = expectations[("prefix", "ordinal", "label").index(_tier(code))]
            expected = slot.format(code=code.lower()).upper() if slot else None
            cases.append((code, shape.format(code=code.lower()), expected))
    return cases


HOSTNAME_CASES = _host_matrix_cases()


def test_hostname_matrix_is_exhaustive() -> None:
    """36 codes x 27 shapes: a new code or shape must reach every cell."""
    assert len(HOSTNAME_CASES) == len(ALL_CODES) * len(HOSTNAME_MATRIX)
    assert len({(c, h) for c, h, _ in HOSTNAME_CASES}) == len(HOSTNAME_CASES)


@pytest.mark.parametrize(
    ("code", "host", "expected"),
    HOSTNAME_CASES,
    ids=[f"{c}|{h}|{e}" for c, h, e in HOSTNAME_CASES],
)
def test_hostname_matrix(code: str, host: str, expected: str | None) -> None:
    assert detect_country("", host) == expected


@pytest.mark.parametrize(
    ("code", "host", "expected"),
    HOSTNAME_CASES,
    ids=[f"{c}|{h}|{e}" for c, h, e in HOSTNAME_CASES],
)
def test_hostname_matrix_is_case_insensitive(
    code: str, host: str, expected: str | None
) -> None:
    """Hostnames are case-insensitive, so the verdict must not depend on it."""
    assert detect_country("", host.upper()) == expected


@pytest.mark.parametrize(
    ("code", "host", "expected"),
    HOSTNAME_CASES,
    ids=[f"{c}|{h}|{e}" for c, h, e in HOSTNAME_CASES],
)
def test_hostname_matrix_reaches_every_field(
    code: str, host: str, expected: str | None
) -> None:
    """address, sni and host are read by the same tiers, in that order."""
    for field in (host, None, None):
        assert detect_country("", field) == expected
        break
    assert detect_country("", None, host) == expected
    assert detect_country("", None, None, host) == expected


# ---------------------------------------------------------------------------
# Remark matrix: the two remark classes
# ---------------------------------------------------------------------------

#: remark shape -> (remark-safe code, remark-ambiguous code). ``"{code}"`` is
#: the code under test, ``None`` is "no stamp".
REMARK_MATRIX: dict[str, tuple[str | None, str | None]] = {
    # A standalone uppercased code: only the non-word class can do this.
    "{code}": ("{code}", None),
    "{code} server": ("{code}", None),
    "server {code}": ("{code}", None),
    # A structural delimiter after the code unlocks the word class.
    "{code}-01": ("{code}", "{code}"),
    "{code}_01": ("{code}", "{code}"),
    "{code}01": ("{code}", "{code}"),
    "[{code}]": ("{code}", "{code}"),
    "{code}|01": ("{code}", "{code}"),
    "{code}_01 server": ("{code}", "{code}"),
    # Prose is prose only for the word class: "CONTACT US." is the operator
    # talking to the reader, while "CONTACT AE." has no other reading (AE is
    # not an English word), so the loose boundary rule keeps it.
    "CONTACT {code}.": ("{code}", None),
    "PLEASE SIGN {code}.": ("{code}", None),
    "the 5{code} floor": ("{code}", None),
    # The code is only the head of a longer word: never a stamp.
    "{code}s": (None, None),
    "{code}x": (None, None),
    "{code}server": (None, None),
}


def _remark_matrix_cases() -> list[tuple[str, str, str | None]]:
    cases: list[tuple[str, str, str | None]] = []
    for code in ALL_CODES:
        for shape, (safe_slot, ambiguous_slot) in REMARK_MATRIX.items():
            slot = ambiguous_slot if code in _AMBIGUOUS_CODES else safe_slot
            expected = slot.format(code=code) if slot else None
            cases.append((code, shape.format(code=code), expected))
    return cases


REMARK_CASES = _remark_matrix_cases()


def test_remark_matrix_is_exhaustive() -> None:
    assert len(REMARK_CASES) == len(ALL_CODES) * len(REMARK_MATRIX)


@pytest.mark.parametrize(
    ("code", "remark", "expected"),
    REMARK_CASES,
    ids=[f"{c}|{r}|{e}" for c, r, e in REMARK_CASES],
)
def test_remark_matrix(code: str, remark: str, expected: str | None) -> None:
    assert detect_country(remark) == expected


# ---------------------------------------------------------------------------
# Conservative cases: the false positives the rule exists to prevent
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "us1-node.example.com",
        "us1.example.com",
        "us123.example.com",
        "id2.host.net",
        "id-2.example.com",
        "id_2.example.com",
        "it3.pop.net",
        "it3.example.com",
        "at5.example.com",
        "at-5.example.com",
        "es1.example.com",
        "be01.example.com",
        "my-server.example.com",
        "my2.example.com",
        "th-2.example.com",
        "in-house.example.com",
        "in1.example.com",
        "it-support.example.com",
        "in-addr.arpa",
        "cdn-in1.example.com",
        "node-id1.example.com",
    ],
)
def test_word_like_codes_never_stamp_a_digit_suffixed_host_label(host: str) -> None:
    """No host-only stamp for the word class, whatever the digits or separator.

    "id2.host.net" -> ID, "it3.pop.net" -> IT, "at5" -> AT and "es1" -> ES are
    exactly what this rejects: a wrong country silently files the server into
    the wrong per-list output.
    """
    assert detect_country("", host) is None
    assert detect_country("myserver", host) is None


@pytest.mark.parametrize(
    ("host", "code"),
    [
        ("us-01.example.com", "US"),
        ("us_01.example.com", "US"),
        ("us-1.example.com", "US"),
        ("us-123.example.com", "US"),
        ("us-01", "US"),
    ],
)
def test_ordinal_token_is_the_documented_us_exception(host: str, code: str) -> None:
    """The separator is the whole difference between "us-01" and "us1-node"."""
    assert detect_country("", host) == code
    # ...and the same label in a remark is a stamp too (unchanged rule).
    assert detect_country("US-01", host) == code


@pytest.mark.parametrize("code", sorted(_AMBIGUOUS_CODES))
def test_the_identifier_veto_applies_to_id_only(code: str) -> None:
    """A word-like code directly after another word is an identifier.

    "SERVER-ID-07" is identifier #7, not Indonesia — but "server-US_01" really
    is a US server, and vetoing that too would cost far more than the rare
    misread it saves. ID is therefore the one code with the extra rule, and it
    is pinned here per code so widening the veto is a deliberate change.
    """
    verdict = detect_country(f"server_{code}_01")
    if code == "ID":
        assert verdict is None
    else:
        assert verdict == code


@pytest.mark.parametrize(
    ("remark", "host", "expected"),
    [
        # An independent REMARK signal confirms a word-like host label.
        ("Jakarta-01", "id-2.example.com", "ID"),
        ("ID-07", "it3.pop.net", "ID"),
        ("🇺🇸 premium", "us1-node.example.com", "US"),
        ("United States", "us1.example.com", "US"),
        # An independent CITY signal does the same.
        ("", "id-jakarta.example.com", "ID"),
        ("", "it-milano.example.com", "IT"),
        ("", "at-wien.example.com", "AT"),
        ("", "th-bangkok.example.com", "TH"),
        ("", "es-madrid.example.com", "ES"),
        ("", "in-moscow.example.com", "RU"),
        ("", "us-newyork.example.com", "US"),
        # ...or a country NAME / a two-letter city abbreviation in the remark.
        ("Kuala Lumpur-01", "my-server.example.com", "MY"),
        ("[BE]-01", "be-server.example.com", "BE"),
    ],
)
def test_independent_signal_confirms_a_conservative_host_label(
    remark: str, host: str, expected: str
) -> None:
    """Without a second signal the host stays unstamped; with one it resolves."""
    assert detect_country(remark, host) == expected


def test_remark_stamp_outranks_every_hostname_candidate() -> None:
    assert detect_country("NL-01", "us1-node.example.com") == "NL"
    assert detect_country("RU-01", "example.de.com") == "RU"
    assert detect_country("US-01", "example.de.com") == "US"


def test_hostname_fields_are_read_in_order_address_sni_host() -> None:
    assert detect_country("", "example.de", "example.fr") == "DE"
    assert detect_country("", None, "example.fr", "example.de") == "FR"
    assert detect_country("", None, None, "example.de") == "DE"


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        # sni/host are CSV lists for the h2 transport.
        ("a.de,b.fr", "DE"),
        ("b.fr,a.de", "FR"),
        ("us-01.example.com,b.fr", "US"),
        ("example.de,b.fr", "DE"),
        ("example.de.", "DE"),
        ("a.de,", "DE"),
    ],
)
def test_csv_sni_and_host_lists(host: str, expected: str) -> None:
    assert detect_country("", None, host) == expected


def test_determinism_across_repeated_calls() -> None:
    """No dict-order or set-order leakage into the verdict."""
    hosts = [
        "de01.example.com",
        "us-01.example.com",
        "example.it",
        "id2.host.net",
        "us1-node.example.com",
    ]
    for host in hosts:
        verdicts = {detect_country("node", host) for _ in range(5)}
        assert len(verdicts) == 1, host


# ---------------------------------------------------------------------------
# remark_only: which inputs produced the match
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("remark", "extra", "code", "remark_only"),
    [
        ("🇩🇪 Frankfurt", ("de01.example.com",), "DE", True),
        ("Germany", ("example.it",), "DE", True),
        ("DE-01", ("example.it",), "DE", True),
        ("LA-01", ("example.de",), "US", True),
        ("Frankfurt", ("example.de",), "DE", True),
        ("", ("de01.example.com",), "DE", False),
        ("", ("us-01.example.com",), "US", False),
        ("", ("example.it",), "IT", False),
        ("node-7", ("id-jakarta.example.com",), "ID", False),
        ("", ("frankfurt.example.net",), "DE", False),
        ("node-7", None, None, None),
        # Nothing to search at all: no remark and no field.
        ("", (), None, None),
        ("", (None, "", None), None, None),
    ],
)
def test_detect_country_ex_reports_the_grade_of_the_match(
    remark: str, extra: tuple[str, ...] | None, code: str | None, remark_only: bool
) -> None:
    match = detect_country_ex(remark, *(extra or ()))
    if code is None:
        assert match is None
        return
    assert match is not None
    assert (match.code, match.remark_only) == (code, remark_only)


def test_detect_country_matches_detect_country_ex() -> None:
    """The public one-shot API is the same verdict, without the grade."""
    for remark, host in (
        ("Germany-01", "example.it"),
        ("node-7", "us-01.example.com"),
        ("node-7", "us1-node.example.com"),
        ("LA-01", "de01.example.com"),
    ):
        match = detect_country_ex(remark, host)
        assert detect_country(remark, host) == (match.code if match else None)


# ---------------------------------------------------------------------------
# The shipped allowlists
# ---------------------------------------------------------------------------

SHIPPED_BLACKLIST = ["DE", "FI", "NL", "US", "GB", "FR", "JP", "CA"]
SHIPPED_WHITELIST = ["RU", "DE", "FI", "NL", "FR"]
SHIPPED_EU = ["DE", "FI", "NL", "FR"]


def _shipped_stamps(code: str) -> dict[str, str]:
    """The documented stamp for *code* in each input class, per tier."""
    low = code.lower()
    if _tier(code) == "label":
        return {"remark": f"{code}-01", "host": f"example.{low}"}
    if _tier(code) == "ordinal":
        return {"remark": f"{code}-01", "host": f"{low}-01.example.com"}
    return {"remark": f"{code}-01", "host": f"{low}01.example.com"}


@pytest.mark.parametrize("code", sorted(set(SHIPPED_BLACKLIST + SHIPPED_WHITELIST)))
def test_every_shipped_allowlist_entry_stays_reachable(code: str) -> None:
    """A tightening must never quietly empty one of the shipped lists."""
    stamps = _shipped_stamps(code)
    assert detect_country(stamps["remark"]) == code
    assert detect_country("", stamps["host"]) == code
    cfg = Config(
        protocol="vless",
        address=stamps["host"],
        port=443,
        uuid_or_password="u",
        remark=stamps["remark"],
    )
    kept = filter_by_country([cfg], [code])
    assert [c.country for c in kept] == [code]


@pytest.mark.parametrize("code", sorted(set(SHIPPED_BLACKLIST + SHIPPED_WHITELIST)))
def test_shipped_allowlist_entry_never_matches_a_substring(code: str) -> None:
    """A host that merely CONTAINS an allowlisted code must not be filed there.

    A prefix-tier code legitimately stamps "de01.pool.example", but it must
    not stamp "des.pool.example" or "xdey.pool.example" — that is the shape
    of every unrelated hostname that happens to contain two letters.
    """
    low = code.lower()
    for host in (
        f"{low}s.example.com",
        f"x{low}y.example.com",
        f"{low}server.example.com",
        f"a-{low}7.b" if _tier(code) == "label" else f"a{low}7.b",
    ):
        assert detect_country("", host) is None, host


def test_shipped_ordinal_entry_never_matches_a_bare_numbered_label() -> None:
    """US is the one shipped ordinal-tier code, and the digit needs a separator."""
    assert detect_country("", "us2.pool.example") is None
    assert detect_country("", "a-us7.b") is None
    assert detect_country("", "us7-node.pool.example") is None
    # ...while the documented ordinal token still resolves.
    assert detect_country("", "us-01.pool.example") == "US"


def _country_filter(**validator: object) -> CountryFilter:
    return CountryFilter(
        PipelineContext(
            settings=Settings({"validator": validator}),
            github_token=None,
            sources_path="missing.json",
        )
    )


def _cfg(address: str, remark: str = "") -> Config:
    return Config(
        protocol="vless",
        address=address,
        port=443,
        uuid_or_password="u",
        remark=remark,
    )


@pytest.mark.parametrize("list_type", ["blacklist", "whitelist", "mixed"])
def test_shipped_per_list_semantics_are_preserved(list_type: str) -> None:
    """Each list keeps only ITS countries, and the two lists differ.

    Mirrors the shipped ``allowed_countries_by_list``: the same German server
    is in both lists, a US one only in the blacklist, and nothing lands in a
    list that does not allow its country.
    """
    by_list = {
        "blacklist": SHIPPED_BLACKLIST,
        "whitelist": SHIPPED_WHITELIST,
        "mixed": [],
    }
    stage = _country_filter(
        allowed_countries=[],
        allowed_countries_by_list={
            "blacklist": SHIPPED_BLACKLIST,
            "whitelist": SHIPPED_WHITELIST,
        },
    )
    kept = stage.filter_countries(
        [
            _cfg("de01.example.com", "DE-01"),
            _cfg("example.fr", "node-7"),
            _cfg("us-01.example.com", "node-7"),
            _cfg("id2.host.net", "node-7"),
            _cfg("example.ru", "node-7"),
        ],
        list_type=list_type,
    )
    kept_countries = [c.country for c in kept]
    allowed = by_list[list_type]
    if not allowed:
        # "mixed" has no override and the shipped global allowlist is empty, so
        # every config survives — including the one nothing can place.
        assert kept_countries == ["DE", "FR", "US", None, "RU"]
    else:
        assert all(c is not None and c in allowed for c in kept_countries)
        assert "DE" in kept_countries
        # A country only one list allows must not leak into the other.
        if list_type == "whitelist":
            assert "US" not in kept_countries
        else:
            assert "RU" not in kept_countries


def test_empty_allowlist_keeps_everything_including_unstamped_hosts() -> None:
    stage = _country_filter(allowed_countries=[])
    kept = stage.filter_countries([_cfg("id2.host.net", "node-7")], list_type="mixed")
    assert [c.country for c in kept] == [None]


def test_unsupported_allowlist_code_never_matches() -> None:
    """A typo in settings.yaml is warned about, never silently matched."""
    kept = filter_by_country([_cfg("example.de", "node-7")], ["ZZ"])
    assert kept == []


# ---------------------------------------------------------------------------
# Cross-checks against the shipped config file
# ---------------------------------------------------------------------------


def _shipped_settings() -> Settings:
    import pathlib

    import yaml

    path = pathlib.Path(__file__).resolve().parents[1] / "config" / "settings.yaml"
    return Settings(yaml.safe_load(path.read_text(encoding="utf-8")))


def test_shipped_settings_allowlists_match_this_module() -> None:
    """The lists the operator ships are the lists the matrix was built for."""
    validator = _shipped_settings().section("validator")
    assert validator.get("allowed_countries") == []
    by_list = validator.get("allowed_countries_by_list", {})
    assert by_list.get("blacklist") == SHIPPED_BLACKLIST
    assert by_list.get("whitelist") == SHIPPED_WHITELIST
    assert validator.get("whitelist_eu_countries") == SHIPPED_EU
    # Every shipped code is a supported code, i.e. reachable by the rule above.
    for code in set(SHIPPED_BLACKLIST + SHIPPED_WHITELIST + SHIPPED_EU):
        assert code in _SUPPORTED_CODES


def test_detect_country_ex_ignores_non_string_fields() -> None:
    """Non-string hostname fields are ignored, never crash the matrix."""
    assert detect_country_ex(None, 123, None) is None  # type: ignore[arg-type]
    assert detect_country_ex("", "de01.example.com", 123) == detect_country_ex(  # type: ignore[arg-type]
        "", "de01.example.com"
    )
