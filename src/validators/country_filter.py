"""Country detection from config remark/server name.

Many public VPN configs include country indicators in their display names:
- Flag emojis: 🇩🇪 🇫🇮 🇳🇱 🇺🇸
- Country codes: DE, FI, NL, US, DE-01, USA-02
- Country names: Germany, Finland, Netherlands, USA

This module extracts a 2-letter ISO country code from the remark string
**without any network calls** — instant for hundreds of thousands of configs.

The detection rule is deliberately split by *input class*, because a remark
and a hostname carry very different amounts of evidence:

============  ==========================================================
Input         Rule
============  ==========================================================
remark        free-form, written by the operator. A 2-letter code counts
              when it is (a) not a common English word, or (b) a
              word-like code followed by a structural delimiter
              (``US-01``, ``[ID]``, ``server_US_01``). ``CONTACT US.``,
              ``SERVER ID`` and ``5TH FLOOR`` are not stamps.
hostname      written by whoever registered the domain. Three tiers, in
              order: **prefix** (``de01.vpn.com``, ``nl-ams``, ``ru.``),
              **ordinal** (``us-01`` — whole label) and **complete label**
              (``example.de``, ``us.example.com``, ``s5.db-link.in``).
              The code classes differ per tier — see :data:`_HOST_WORD_CODES`
              and :data:`_HOST_ORDINAL_CODES`; the invariant is that a
              digit-suffixed label (``id2``, ``it3``, ``at5``, ``es1``,
              ``us1-node``) is NEVER a country on its own.
============  ==========================================================

A hostname match is also the *weak* kind of match: it is an inference about
where a domain points, not a label the operator wrote. Callers that can
confirm a country by other means (GeoIP) should use
:func:`detect_country_ex` and only trust a ``remark_only`` match up front —
see :func:`LinkParser._needs_geoip` in ``src/scheduler/stages/parse.py``.
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from src.parsers.base import Config

logger = logging.getLogger(__name__)

# --- emoji flag → ISO code map ---
# Flag emojis are built from regional indicator pairs. We map the common ones.
_EMOJI_TO_CODE: dict[str, str] = {
    "🇩🇪": "DE",  # Germany
    "🇫🇮": "FI",  # Finland
    "🇳🇱": "NL",  # Netherlands
    "🇺🇸": "US",  # USA
    "🇬🇧": "GB",  # UK
    "🇫🇷": "FR",  # France
    "🇯🇵": "JP",  # Japan
    "🇸🇬": "SG",  # Singapore
    "🇨🇦": "CA",  # Canada
    "🇦🇺": "AU",  # Australia
    "🇰🇷": "KR",  # Korea
    "🇭🇰": "HK",  # Hong Kong
    "🇹🇼": "TW",  # Taiwan
    "🇮🇳": "IN",  # India
    "🇷🇺": "RU",  # Russia
    "🇹🇷": "TR",  # Turkey
    "🇮🇷": "IR",  # Iran
    "🇵🇱": "PL",  # Poland
    "🇸🇪": "SE",  # Sweden
    "🇨🇭": "CH",  # Switzerland
    "🇦🇹": "AT",  # Austria
    "🇧🇪": "BE",  # Belgium
    "🇪🇸": "ES",  # Spain
    "🇮🇹": "IT",  # Italy
    "🇨🇿": "CZ",  # Czech Republic
    "🇺🇦": "UA",  # Ukraine
    "🇧🇷": "BR",  # Brazil
    "🇲🇽": "MX",  # Mexico
    "🇮🇩": "ID",  # Indonesia
    "🇹🇭": "TH",  # Thailand
    "🇻🇳": "VN",  # Vietnam
    "🇵🇭": "PH",  # Philippines
    "🇲🇾": "MY",  # Malaysia
    "🇦🇪": "AE",  # UAE
    "🇿🇦": "ZA",  # South Africa
    "🇦🇷": "AR",  # Argentina
}

# --- country name → ISO code ---
_NAME_TO_CODE: dict[str, str] = {
    "germany": "DE",
    "deutschland": "DE",
    "finland": "FI",
    "suomi": "FI",
    "netherlands": "NL",
    "holland": "NL",
    "nederland": "NL",
    "usa": "US",
    "united states": "US",
    "america": "US",
    # NOTE: "us" is NOT in this map — too many false positives ("contact us",
    # "about us"); US is detected via _CODE_RE (uppercase) and emoji flags.
    # "uk" IS mapped explicitly: a bare lowercase "uk" token in a remark is
    # unambiguous enough to be worth a GB match (the stale comment above it
    # used to claim both were removed while "uk" sat right below).
    "uk": "GB",
    "united kingdom": "GB",
    "england": "GB",
    "france": "FR",
    "japan": "JP",
    "canada": "CA",
    "australia": "AU",
    "korea": "KR",
    "south korea": "KR",
    "india": "IN",
    "russia": "RU",
    "россия": "RU",
    "turkey": "TR",
    "türkiye": "TR",
    "iran": "IR",
    "poland": "PL",
    "sweden": "SE",
    "switzerland": "CH",
    "austria": "AT",
    "belgium": "BE",
    "spain": "ES",
    "italy": "IT",
    "czech": "CZ",
    "ukraine": "UA",
    "brazil": "BR",
    "mexico": "MX",
    "indonesia": "ID",
    "thailand": "TH",
    "vietnam": "VN",
    "philippines": "PH",
    "malaysia": "MY",
    "uae": "AE",
    "united arab emirates": "AE",
    "emirates": "AE",
    "south africa": "ZA",
    "argentina": "AR",
}

# --- city name → ISO code ---
# VPN configs frequently use city names in remarks instead of country codes.
_CITY_TO_CODE: dict[str, str] = {
    # Germany
    "frankfurt": "DE",
    "munich": "DE",
    "munchen": "DE",
    "berlin": "DE",
    "hamburg": "DE",
    "cologne": "DE",
    "koln": "DE",
    "dusseldorf": "DE",
    "stuttgart": "DE",
    "nuremberg": "DE",
    "nurnberg": "DE",
    # Finland
    "helsinki": "FI",
    "tampere": "FI",
    "turku": "FI",
    "espoo": "FI",
    # Netherlands
    "amsterdam": "NL",
    "rotterdam": "NL",
    "the hague": "NL",
    "den haag": "NL",
    "eindhoven": "NL",
    "utrecht": "NL",
    # USA
    "new york": "US",
    "newyork": "US",
    "nyc": "US",
    "los angeles": "US",
    "la": "US",
    "miami": "US",
    "seattle": "US",
    "chicago": "US",
    "dallas": "US",
    "washington": "US",
    "san jose": "US",
    "san francisco": "US",
    "francisco": "US",
    "san diego": "US",
    "phoenix": "US",
    "denver": "US",
    "atlanta": "US",
    "houston": "US",
    "boston": "US",
    "philly": "US",
    "philadelphia": "US",
    "vegas": "US",
    "las vegas": "US",
    "new jersey": "US",
    "nj": "US",
    "virginia": "US",
    "va": "US",
    "oregon": "US",
    "ohio": "US",
    "texas": "US",
    "tx": "US",
    "california": "US",
    "ca": "US",
    "florida": "US",
    "fl": "US",
    # UK
    "london": "GB",
    "manchester": "GB",
    "glasgow": "GB",
    # France
    "paris": "FR",
    "marseille": "FR",
    "lyon": "FR",
    # Japan
    "tokyo": "JP",
    "osaka": "JP",
    # Singapore
    "singapore": "SG",
    # Canada
    "toronto": "CA",
    "montreal": "CA",
    "vancouver": "CA",
    # Australia
    "sydney": "AU",
    "melbourne": "AU",
    # Korea
    "seoul": "KR",
    # Hong Kong
    "hong kong": "HK",
    "hongkong": "HK",
    "hkg": "HK",
    # Taiwan
    "taipei": "TW",
    "taiwan": "TW",
    # Russia
    "moscow": "RU",
    "москва": "RU",
    "saint petersburg": "RU",
    "petersburg": "RU",
    "spb": "RU",
    # Turkey
    "istanbul": "TR",
    # Poland
    "warsaw": "PL",
    "warszawa": "PL",
    # Sweden
    "stockholm": "SE",
    # Switzerland
    "zurich": "CH",
    "geneva": "CH",
    # Austria
    "vienna": "AT",
    "wien": "AT",
    # Spain
    "madrid": "ES",
    "barcelona": "ES",
    # Italy
    "rome": "IT",
    "milan": "IT",
    "milano": "IT",
    # Czech
    "prague": "CZ",
    "praha": "CZ",
    # Indonesia
    "jakarta": "ID",
    # Thailand
    "bangkok": "TH",
    # Vietnam
    "hanoi": "VN",
    "ho chi minh": "VN",
    "saigon": "VN",
    # Philippines
    "manila": "PH",
    # Malaysia
    "kuala lumpur": "MY",
    "kl": "MY",
    # UAE
    "dubai": "AE",
    "abu dhabi": "AE",
    # South Africa
    "johannesburg": "ZA",
    # Argentina
    "buenos aires": "AR",
}

# --- single source of truth for supported country codes ---
# Every regex that lists country codes is auto-generated from this tuple: the
# remark pair (_CODE_RE / _AMBIGUOUS_CODE_RE) and the hostname tiers
# (_HOST_PREFIX_RE / _HOST_ORDINAL_RE / _HOST_LABEL_RE), plus the foreign-code
# helper below.
# _EMOJI_TO_CODE, _NAME_TO_CODE, _CITY_TO_CODE are independent hardcoded
# dicts — their values should be a subset of _SUPPORTED_CODES (verified
# at import time below).  Adding a new country means appending one line
# here AND adding entries to the relevant dicts above. It joins
# _HOST_PREFIX_CODES automatically; only a code that reads as an English word
# has to be filed under _HOST_WORD_CODES or _HOST_ORDINAL_CODES by hand.
_SUPPORTED_CODES: tuple[str, ...] = (
    "DE",
    "FI",
    "NL",
    "US",
    "GB",
    "FR",
    "JP",
    "SG",
    "CA",
    "AU",
    "KR",
    "HK",
    "TW",
    "IN",
    "RU",
    "TR",
    "IR",
    "PL",
    "SE",
    "CH",
    "AT",
    "BE",
    "ES",
    "IT",
    "CZ",
    "UA",
    "BR",
    "MX",
    "ID",
    "TH",
    "VN",
    "PH",
    "MY",
    "AE",
    "ZA",
    "AR",
)

# Codes that double as common English words / abbreviations when uppercased
# (US, IN, ID, AT, BE, IT, MY, ES) or as ordinal suffixes (TH → "5TH").
# These need a *structural delimiter* right after the code (hyphen, digit,
# bracket, pipe, slash) — otherwise "CONTACT US", "SERVER ID", "SIGN IN",
# "5TH FLOOR", "MY SERVER", "DO IT" are misread as countries.
#
# This is the REMARK class only. A hostname gets its own, per-tier classes
# (_HOST_WORD_CODES / _HOST_ORDINAL_CODES / _HOST_PREFIX_CODES below): US is
# ambiguous in prose but not in "us-01.example.com", and a word-like code
# that needs a delimiter after it in a remark may still be a ccTLD label in a
# hostname ("s5.db-link.in"). One list per input class, never one shared list.
_AMBIGUOUS_CODES: frozenset[str] = frozenset(
    {"US", "IN", "ID", "AT", "BE", "IT", "MY", "TH", "ES"},
)

#: Separator appended AFTER the country stamp, for the codes above only.
#: A stamp is written at the END of a remark (``#5777-US``), and an ambiguous
#: code needs a structural delimiter right after it — which end-of-string is
#: not. So the stamp of exactly those nine codes did not survive the publish →
#: reparse round-trip: ``detect_country("5777-US")`` was ``None``, the config
#: lost its country on the fast track and the country filter dropped it.
#: Padding the stamp with a trailing separator (``#5777-US-``) satisfies the
#: rule without changing what a reader sees. Safe codes keep the bare form, so
#: no existing remark gains noise.
_STAMP_TRAILING_SEPARATOR = "-"


def country_stamp(code: str) -> str:
    """The text to append to a remark fragment for *code*.

    Ambiguous codes get a trailing separator (see
    :data:`_STAMP_TRAILING_SEPARATOR`) so that :func:`detect_country` reads the
    stamp back; every other code is appended bare.
    """
    return f"{code}{_STAMP_TRAILING_SEPARATOR}" if code in _AMBIGUOUS_CODES else code


# Import-time sanity check: every value in the detection dicts must be a
# supported code, otherwise detect_country() could return a code that
# filter_by_country() would silently drop.  This makes the "subset of
# _SUPPORTED_CODES" promise enforced rather than merely documented.
_DICT_VALUES = (
    set(_EMOJI_TO_CODE.values())
    | set(_NAME_TO_CODE.values())
    | set(_CITY_TO_CODE.values())
)
_UNKNOWN_DICT_CODES = _DICT_VALUES - set(_SUPPORTED_CODES)
if _UNKNOWN_DICT_CODES:
    raise RuntimeError(
        "country_filter: detection dict maps to code(s) not in "
        f"_SUPPORTED_CODES: {sorted(_UNKNOWN_DICT_CODES)}",
    )

# Safe codes = supported minus ambiguous.  A 2-letter combo like "DE" or
# "JP" is never a common English word, so any standalone uppercased
# occurrence is the country and the loose non-alpha boundary rule is safe.
# Remark class only — the hostname tiers below use their own code classes.
_SAFE_CODES = tuple(c for c in _SUPPORTED_CODES if c not in _AMBIGUOUS_CODES)

# Regex: standalone 2-letter country code (DE, FI, NL, ...) surrounded by
# non-alpha boundaries. Matches "DE-01", "[DE]", "NL01", "JP server".
# Case-SENSITIVE (no IGNORECASE) — otherwise common English words match:
# "in" → IN, "at" → AT, "be" → BE, "es" → ES.  VPN remarks use UPPERCASE
# codes (DE-01, [FI]).  Only SAFE codes use this loose boundary rule.
_CODE_RE = re.compile(
    r"(?:^|[^A-Za-z])(" + "|".join(_SAFE_CODES) + r")(?:[^A-Za-z]|$)",
)

# Ambiguous codes: same case-sensitive boundaries, but the code MUST be
# immediately followed by a structural delimiter — hyphen, underscore, digit,
# closing bracket, pipe or slash.  Accepts "US-01", "US_01", "ID01", "[US]",
# "US|DE", "US/01" and rejects "CONTACT US", "SERVER ID", "SIGN IN",
# "5TH FLOOR", "MY SERVER", "DO IT" (code followed by space or end-of-string).
#
# "." is deliberately NOT a delimiter. A sentence-final period is
# indistinguishable from a decimal point here, and prose is far commoner than
# dotted codes in remarks: including it classified "PLEASE CONTACT US." and
# "SIGN IN." as United States/India, exactly what this rule exists to prevent.
# Nothing in the parsers emits a "CODE.NN" remark, so the only thing the dot
# bought was false positives. Use "US-01", "US_01" or "[US]".
_AMBIGUOUS_CODE_RE = re.compile(
    r"(?:^|[^A-Za-z])(" + "|".join(_AMBIGUOUS_CODES) + r")(?=[-\d\]/|_])",
)

# An ambiguous code that reads as a common word collides with its word
# meaning even behind a delimiter: "SERVER-ID-07" is *identifier #7*, not
# Indonesia.  When "ID" directly follows another bare word (separated by a
# delimiter), it is an ordinal label — skip that occurrence and keep looking.
# Only "ID" gets this treatment: "server-US-01" genuinely means a US server,
# and dropping it would cost far more than the rare misread costs.
_PRECEDING_WORD_TAIL_RE = re.compile(r"[A-Za-z]{2,}\Z")
_ID_DELIMITER_CHARS = " -_[|(/"

# Every ISO 3166-1 alpha-2 code (249). Used ONLY to recognise stamps of
# countries outside _SUPPORTED_CODES (e.g. "NO-01" on a Norwegian server):
# the country filter would drop such configs after a lookup anyway, so the
# capped API budget is spent on them last. Never assigned as a *kept*
# country — only detect_country() (supported codes) does that.
_ALL_ISO_CODES: tuple[str, ...] = (
    "AD",
    "AE",
    "AF",
    "AG",
    "AI",
    "AL",
    "AM",
    "AO",
    "AQ",
    "AR",
    "AS",
    "AT",
    "AU",
    "AW",
    "AX",
    "AZ",
    "BA",
    "BB",
    "BD",
    "BE",
    "BF",
    "BG",
    "BH",
    "BI",
    "BJ",
    "BL",
    "BM",
    "BN",
    "BO",
    "BQ",
    "BR",
    "BS",
    "BT",
    "BV",
    "BW",
    "BY",
    "BZ",
    "CA",
    "CC",
    "CD",
    "CF",
    "CG",
    "CH",
    "CI",
    "CK",
    "CL",
    "CM",
    "CN",
    "CO",
    "CR",
    "CU",
    "CV",
    "CW",
    "CX",
    "CY",
    "CZ",
    "DE",
    "DJ",
    "DK",
    "DM",
    "DO",
    "DZ",
    "EC",
    "EE",
    "EG",
    "EH",
    "ER",
    "ES",
    "ET",
    "FI",
    "FJ",
    "FK",
    "FM",
    "FO",
    "FR",
    "GA",
    "GB",
    "GD",
    "GE",
    "GF",
    "GG",
    "GH",
    "GI",
    "GL",
    "GM",
    "GN",
    "GP",
    "GQ",
    "GR",
    "GS",
    "GT",
    "GU",
    "GW",
    "GY",
    "HK",
    "HM",
    "HN",
    "HR",
    "HT",
    "HU",
    "ID",
    "IE",
    "IL",
    "IM",
    "IN",
    "IO",
    "IQ",
    "IR",
    "IS",
    "IT",
    "JE",
    "JM",
    "JO",
    "JP",
    "KE",
    "KG",
    "KH",
    "KI",
    "KM",
    "KN",
    "KP",
    "KR",
    "KW",
    "KY",
    "KZ",
    "LA",
    "LB",
    "LC",
    "LI",
    "LK",
    "LR",
    "LS",
    "LT",
    "LU",
    "LV",
    "LY",
    "MA",
    "MC",
    "MD",
    "ME",
    "MF",
    "MG",
    "MH",
    "MK",
    "ML",
    "MM",
    "MN",
    "MO",
    "MP",
    "MQ",
    "MR",
    "MS",
    "MT",
    "MU",
    "MV",
    "MW",
    "MX",
    "MY",
    "MZ",
    "NA",
    "NC",
    "NE",
    "NF",
    "NG",
    "NI",
    "NL",
    "NO",
    "NP",
    "NR",
    "NU",
    "NZ",
    "OM",
    "PA",
    "PE",
    "PF",
    "PG",
    "PH",
    "PK",
    "PL",
    "PM",
    "PN",
    "PR",
    "PS",
    "PT",
    "PW",
    "PY",
    "QA",
    "RE",
    "RO",
    "RS",
    "RU",
    "RW",
    "SA",
    "SB",
    "SC",
    "SD",
    "SE",
    "SG",
    "SH",
    "SI",
    "SJ",
    "SK",
    "SL",
    "SM",
    "SN",
    "SO",
    "SR",
    "SS",
    "ST",
    "SV",
    "SX",
    "SY",
    "SZ",
    "TC",
    "TD",
    "TF",
    "TG",
    "TH",
    "TJ",
    "TK",
    "TL",
    "TM",
    "TN",
    "TO",
    "TR",
    "TT",
    "TV",
    "TW",
    "TZ",
    "UA",
    "UG",
    "UM",
    "US",
    "UY",
    "UZ",
    "VA",
    "VC",
    "VE",
    "VG",
    "VI",
    "VN",
    "VU",
    "WF",
    "WS",
    "YE",
    "YT",
    "ZA",
    "ZM",
    "ZW",
)

# Import-time guard against typos in the table above: every supported code
# must be a real ISO code, otherwise _FOREIGN_CODE_RE silently misses it.
_MISSING_ISO_CODES = set(_SUPPORTED_CODES) - set(_ALL_ISO_CODES)
if _MISSING_ISO_CODES:
    raise RuntimeError(
        "country_filter: supported code(s) missing from _ALL_ISO_CODES: "
        f"{sorted(_MISSING_ISO_CODES)}",
    )

_FOREIGN_CODES: tuple[str, ...] = tuple(
    code for code in _ALL_ISO_CODES if code not in _SUPPORTED_CODES
)

# Unsupported-but-valid ISO stamps: the strict ambiguous-code discipline
# (case-sensitive uppercase, non-alpha left boundary, structural delimiter
# right after) — "NO-01", "[NO]", "NO|DE" match, "NO LOGS" does not.
_FOREIGN_CODE_RE = re.compile(
    r"(?:^|[^A-Za-z])(" + "|".join(_FOREIGN_CODES) + r")(?=[-\d\]/|._])",
)


def remark_names_unsupported_country(remark: str | None) -> str | None:
    """Return a valid ISO-3166 code outside ``_SUPPORTED_CODES`` from *remark*.

    Remark-only and delimiter-strict by design: bare words ("NO LOGS")
    never match, only stamps ("NO-01"). Hostname stamps are deliberately
    out of scope — reverse-DNS noise needs its own rule set, and a missed
    stamp only costs API-budget priority, never correctness.

    Callers use this to deprioritize (not skip) rate-limited GeoIP lookups
    the country filter would drop after the lookup anyway.
    """
    if not remark or not isinstance(remark, str):
        return None
    match = _FOREIGN_CODE_RE.search(remark)
    return match.group(1).upper() if match else None


# --- Hostname country stamps -----------------------------------------------
#
# A hostname is written by whoever registered the domain, not by the operator
# who placed the server, so a 2-letter code there has to clear a *structural*
# bar before it counts. Three tiers, tried per field (address, then sni, then
# host) in this order; the first match wins. The order keeps the historical
# precedence of an explicit `code+ordinal` prefix over a bare 2-letter label:
# "de1.it.example.com" is DE, because "de1" was written as a stamp while a
# bare "it" is more often inherited from the domain owner's ccTLD.
#
#   1. PREFIX   the code heads a label and is followed by "-", "_", a digit or
#               a dot ("de01.vpn.com", "nl-ams.vpn.net", "media-se.com",
#               "ru.store.x.com"). Prefix-tier codes only.
#   2. ORDINAL  the WHOLE label is the code plus "-" / "_" and 1-3 digits
#               ("us-01.example.com"). Ordinal-tier codes only.
#   3. LABEL    the code IS a complete DNS label, i.e. the ccTLD form
#               ("example.de", "us.example.com", "s5.db-link.in").
#               Every supported code, word-like ones included.
#
# Why the tiers differ: a code that is also an English word is instance
# numbering or a label far more often than it is a country — "id2" is a node
# id, "it3" and "at5" and "es1" are counters, "it-support" and "in-house"
# and "my-server" are words. Only a complete label separates "s5.db-link.in"
# (the Indonesian ccTLD) from "in-house" (a word), so word-like codes are
# limited to tier 3. US is the one word-like code whose numbered label is
# still worth reading, but only behind a separator: "us-01" is a stamp,
# "us1-node" is not. The separator is the only difference between them, so it
# is the rule.
#
# Left and right boundaries also accept "," because sni/host are CSV lists for
# the h2 transport ("a.de,b.fr"); without it a ccTLD in the middle of one is
# invisible.
#
# Case-insensitive throughout: hostnames are case-insensitive.
_HOST_WORD_CODES: frozenset[str] = frozenset(
    # Remark-ambiguous codes that are ALSO a word inside a DNS label.
    # A complete label only — see the tier table above.
    {"IN", "ID", "AT", "BE", "IT", "MY", "TH", "ES"},
)
_HOST_ORDINAL_CODES: frozenset[str] = frozenset(
    # "us-01" / "us_01" is accepted, "us1-node" is not. US is the only
    # word-like code with that asymmetry, which is why it is its own tier
    # instead of joining the prefix tier.
    {"US"},
)
_HOST_PREFIX_CODES: tuple[str, ...] = tuple(
    code
    for code in _SUPPORTED_CODES
    if code not in _HOST_WORD_CODES and code not in _HOST_ORDINAL_CODES
)

# The tiers must partition _SUPPORTED_CODES, and only ever name codes from it.
# _HOST_PREFIX_CODES is derived, so this cannot fail for a plain new country —
# it fails for the edits that actually go wrong: a mistyped or mis-cased code in
# an explicit tier (it would then be in two tiers and the tier ORDER would
# decide its verdict), and a code from outside the supported set (it would be
# stamped onto Config.country and then silently dropped by the country filter —
# the same class of bug the _DICT_VALUES check above guards against).
_HOST_TIER_OVERLAP = (
    (_HOST_WORD_CODES & _HOST_ORDINAL_CODES)
    | (_HOST_WORD_CODES & set(_HOST_PREFIX_CODES))
    | (_HOST_ORDINAL_CODES & set(_HOST_PREFIX_CODES))
)
_HOST_TIER_FOREIGN = (_HOST_WORD_CODES | _HOST_ORDINAL_CODES) - set(_SUPPORTED_CODES)
_HOST_TIER_UNCOVERED = set(_SUPPORTED_CODES) - (
    _HOST_WORD_CODES | _HOST_ORDINAL_CODES | set(_HOST_PREFIX_CODES)
)
if _HOST_TIER_OVERLAP or _HOST_TIER_UNCOVERED or _HOST_TIER_FOREIGN:
    raise RuntimeError(
        "country_filter: hostname tiers must partition _SUPPORTED_CODES; "
        f"overlap={sorted(_HOST_TIER_OVERLAP)} "
        f"uncovered={sorted(_HOST_TIER_UNCOVERED)} "
        f"unsupported={sorted(_HOST_TIER_FOREIGN)}"
    )

# Tier 1: code at the head of a label, followed by "-", "_", a digit or a dot.
# The dot keeps the common "trailing segment" stamps alive — "media-se.com",
# "cdn-edge-jp.fgfw.qzz.io", "node-fi.dostup-est.info" — where the code ends a
# hyphenated label instead of starting one. The digit is what makes this tier
# unsafe for a word-like code, hence the restricted code set: "id2" is a node
# id while "de2" is a host. A code at the very END of a field has nothing
# after it, so it is tier 3 instead.
_HOST_PREFIX_RE = re.compile(
    r"(?:^|[.,]|[-_])(" + "|".join(_HOST_PREFIX_CODES) + r")(?=[-_\d.])",
    re.IGNORECASE,
)

#: English hyphen compounds that end in a supported code. Matched as a whole
#: word, not by its last token: "wi-fi", "hi-fi" and "sci-fi" were read as
#: Finland, and a token-only check still stamped "free-wi-fi", "cdn-wi-fi" and
#: "lo-fi" because their last token before the code was "wi"/"lo" only in the
#: first case. The prefix tier exists for stamps like
#: "node-fi.dostup-est.info", which is not in this set and stays a country.
_HYPHEN_CODE_COMPOUNDS = frozenset(
    {
        "wi-fi",
        "hi-fi",
        "sci-fi",
        "lo-fi",
    }
)


def _first_host_prefix(field: str) -> re.Match[str] | None:
    """First prefix-tier match in *field* that is not an English hyphen word.

    The two tokens before the match are joined back into a compound and
    compared with :data:`_HYPHEN_CODE_COMPOUNDS`, so every spelling of the
    word is skipped ("wi-fi", "free-wi-fi", "cdn-lo-fi") while a stamp
    ("node-fi") is kept.
    """
    for match in _HOST_PREFIX_RE.finditer(field):
        head = field[: match.start()].rstrip("-_)., ").rsplit(".", 1)[-1]
        # A comma is a document boundary the module supports elsewhere
        # ("a.de,wi-fi.com" holds two fields), so it must not glue "de" onto
        # "wi" and hide the compound.
        tokens = [token for token in re.split(r"[-_,]", head) if token]
        if not tokens:
            return match
        # Any English word ending in "fi" is a compound whose LAST token is
        # "wi"/"hi"/"sci"/"lo" — a prefix in front of it ("free-", "cdn-") does
        # not change that, which is what a plain token check used to miss.
        if f"{tokens[-1]}-fi".lower() in _HYPHEN_CODE_COMPOUNDS:
            continue
        return match
    return None


# Tier 2: the entire label is CODE + "-" / "_" + 1-3 digits. Anchored on both
# sides of the label so "us-01-node" and "cdn-us-01" do not count — only the
# exact token does.
_HOST_ORDINAL_RE = re.compile(
    r"(?:^|[.,])(" + "|".join(sorted(_HOST_ORDINAL_CODES)) + r")[-_]\d{1,3}(?=[.,]|$)",
    re.IGNORECASE,
)
# Tier 3: the code is a whole DNS label. Built from _SUPPORTED_CODES, so
# "example.de" and "example.it" resolve the same way — a ccTLD is a ccTLD.
_HOST_LABEL_RE = re.compile(
    r"(?:^|[.,])(" + "|".join(_SUPPORTED_CODES) + r")(?=[.,]|$)",
    re.IGNORECASE,
)
# Ordered tiers, used by the hostname step of detect_country_ex().
_HOST_TIER_RES: tuple[re.Pattern[str], ...] = (
    _HOST_PREFIX_RE,
    _HOST_ORDINAL_RE,
    _HOST_LABEL_RE,
)


# Two-letter city/state abbreviations ("la", "tx", "nj", ...) are far too
# short for a case-insensitive \b-search over remark+address+sni+host: they hit
# hostname labels ("proxy.host.la" -> US, "edge.ca.cdn.net" -> California) and
# ordinary words ("Casa de la Montaña" -> US).  They are therefore matched
# separately: remark-only, and framed by structural delimiters on both sides.
# Keys that are also supported country codes ("ca" -> Canada) are excluded
# outright, so a remark like "CA-01" cannot flip between Canada and California
# depending on its case — and a hostname label "ca" is read as the ccTLD by
# _HOST_LABEL_RE above, never as California.
_SHORT_CITY_KEYS = tuple(
    sorted(
        key
        for key in _CITY_TO_CODE
        if len(key) <= 2 and key.upper() not in _SUPPORTED_CODES
    ),
)
_LONG_CITY_KEYS = tuple(
    sorted((key for key in _CITY_TO_CODE if len(key) > 2), key=len, reverse=True),
)

# Precompiled word-boundary regexes for city and country-name matching.
# Sorting alternatives by length (descending) ensures longer names are
# preferred when multiple could match at the same position (e.g.
# "los angeles" before "hong kong").  The ``\b`` anchors prevent substring
# false positives like "us" in "trust", "paris" in "parisian", or "rome" in
# "romero".
_CITY_PATTERN = re.compile(
    r"\b(" + "|".join(re.escape(city) for city in _LONG_CITY_KEYS) + r")\b",
    re.IGNORECASE,
)

# Delimiter-anchored on BOTH sides, case-insensitive: matches "LA-01", "[tx]",
# "server-la-01", "NJ01" and rejects ".ca", "de la", "kl.example.com", "Kl
# node".  Case matters far less than structure here — lowercase remarks like
# "server-la-01" are as common as uppercase ones, while a plain-prose "la"
# never carries a hyphen or bracket around it.
_SHORT_CITY_RE = re.compile(
    r"(?:^|[-|\[(/])("
    + "|".join(re.escape(key) for key in _SHORT_CITY_KEYS)
    + r")(?=[-\d\]/|)]|$)",
    re.IGNORECASE,
)

_NAME_PATTERN = re.compile(
    r"\b("
    + "|".join(re.escape(name) for name in sorted(_NAME_TO_CODE, key=len, reverse=True))
    + r")\b",
    re.IGNORECASE,
)


def _lookup_place(table: dict[str, str], matched: str) -> str | None:
    """Country code for a regex match against *table*, or ``None``.

    ``str.lower()`` is not a stable fold for every alphabet: Turkish
    ``"İ".lower()`` is ``"i"`` plus U+0307, which is not the ``"istanbul"``
    key the table holds, so the bare ``table[matched.lower()]`` raised
    ``KeyError`` and one remark took down the whole parse stage.  The regexes
    match case-insensitively, so a name that reaches here is a table entry in
    some casing — a plain lowercase lookup is the fast path, and the
    casefold / dot-stripped spellings cover the rest.
    """
    lowered = matched.lower()
    code = table.get(lowered)
    if code is not None:
        return code
    folded = lowered.casefold()
    code = table.get(folded)
    if code is not None:
        return code
    # A dotted capital I keeps its combining dot through casefolding.
    stripped = folded.replace("\u0307", "")
    return table.get(stripped)


class CountryMatch(NamedTuple):
    """A detected country code plus the inputs it was derived from.

    ``remark_only`` is ``True`` when the remark alone produced the match
    (emoji, remark code, city/country name inside the remark, two-letter
    remark abbreviation) and ``False`` when a hostname field (address, sni,
    host) contributed.

    The distinction matters because the two grades are not equally worth
    stamping: a remark is a label the operator wrote, while a hostname match
    is an inference about where a domain points and can be wrong even when
    the stamp is real ("de01.frankfurt.hoster.net" fronting a Dutch server).
    A caller with a way to confirm the country (GeoIP) should therefore treat
    only a ``remark_only`` match as settled.
    """

    code: str
    remark_only: bool


def detect_country(remark: str, *extra_fields: str | None) -> str | None:
    """Detect a 2-letter ISO country code from a remark and hostname fields.

    Thin wrapper over :func:`detect_country_ex` for callers that only want
    the code. See that function for the full rule and the field precedence.

    Returns ``None`` if no country could be determined.
    """
    match = detect_country_ex(remark, *extra_fields)
    return match.code if match is not None else None


def detect_country_ex(remark: str, *extra_fields: str | None) -> CountryMatch | None:
    """Detect a country code and report which inputs produced it.

    Tries in order:
    1. Flag emoji (🇩🇪 → DE)
    2. Explicit 2-letter code in the remark (DE, US-01, [FI])
    3. City names of 3+ characters (frankfurt, amsterdam, tokyo...)
    4. Full country names (germany, usa, russia...)
    5. Two-letter city/state abbreviation in the remark (LA-01, [TX])
    6. Hostname stamp (de01.vpn.com, us-01.example.com, example.de) — see
       the tier table above `_HOST_PREFIX_RE`

    The explicit remark code outranks city/name matches: hostings routinely
    embed their POP city into hostnames ("de01.frankfurt.hoster.net" fronting
    a Dutch server), so a city match in address/sni must never override an
    operator-stamped code in the remark.

    All non-empty text fields (remark + extra_fields) are combined into a
    single string so each regex runs **once** instead of once per field.
    A ``\\n`` separator prevents cross-field false positives (no city or
    country name spans a newline, and ``\\b`` word-boundaries treat ``\\n``
    as a non-word character).

    Args:
        remark: Display name of the config (the ``#`` fragment), or ``""``.
        *extra_fields: Hostname-bearing fields, most authoritative first:
            address, sni, host.  They are only consulted after every remark
            signal, and only through the hostname tiers.

    Returns:
        A :class:`CountryMatch`, or ``None`` when nothing was determined.
    """
    # Coerce junk input fail-closed: Config fields are str, but hand-built
    # configs and direct calls can carry None/int. A non-string remark or
    # hostname field must never raise TypeError inside "\n".join() or len()
    # and abort the whole filter stage for one bad config.
    remark_text = remark if isinstance(remark, str) else ""
    str_fields: list[str] = []
    for field in extra_fields:
        if isinstance(field, str) and field:
            str_fields.append(field)
    # Early exit only if there is nothing to search at all — both the remark
    # and all extra_fields are empty/None.  When the remark is empty but
    # extra_fields (e.g. address, sni) contain a country indicator, we must
    # still run the hostname-based detection below.
    if not remark_text and not str_fields:
        return None

    # Combine all non-empty text fields into one string.
    # "\n" separator: safe for \b-anchored regexes and substring checks.
    # Filter out None/empty to avoid TypeError in str.join().
    texts = [t for t in [remark_text, *str_fields] if t]
    combined = "\n".join(texts)
    # A match that starts inside the remark's own span came from the remark.
    # The remark is the FIRST element of ``texts``, so it occupies
    # [0, len(remark)); nothing after the join separator can land there.
    remark_end = len(remark_text)

    # 1. Emoji flags (highest confidence). Ordered by where the flag appears
    #    in the text, not by dict insertion order: "US via DE" used to resolve
    #    to whichever country happened to be inserted first, ignoring the
    #    remark's own leading flag. Ties keep the dict order (deterministic).
    for _pos, _emoji, code in sorted(
        (combined.find(emoji), emoji, code)
        for emoji, code in _EMOJI_TO_CODE.items()
        if emoji in combined
    ):
        return CountryMatch(code, _pos < remark_end)

    # 2. Explicit 2-letter codes in the remark — most reliable signal.
    #    Safe codes (DE, JP, NL ...) use the loose boundary rule; ambiguous
    #    codes (US, IN, ID, AT, BE, IT, MY, TH, ES) require a structural
    #    delimiter after, to avoid "CONTACT US" / "SERVER ID" / "5TH FLOOR".
    #    An "ID" directly following another word ("SERVER-ID-07") is an
    #    ordinal identifier, not Indonesia: skip that occurrence.
    if remark_text:
        m = _CODE_RE.search(remark_text)
        if m:
            return CountryMatch(m.group(1).upper(), True)
        for m in _AMBIGUOUS_CODE_RE.finditer(remark_text):
            if m.group(1).upper() == "ID":
                head = remark_text[: m.start()].rstrip(_ID_DELIMITER_CHARS)
                if head and _PRECEDING_WORD_TAIL_RE.search(head):
                    continue
            return CountryMatch(m.group(1).upper(), True)

    # 3. City names (3+ chars) — single regex search on combined text.
    m = _CITY_PATTERN.search(combined)
    if m:
        city_code = _lookup_place(_CITY_TO_CODE, m.group(1))
        if city_code is not None:
            return CountryMatch(city_code, m.start() < remark_end)

    # 4. Full country names — single regex search on combined text.
    m = _NAME_PATTERN.search(combined)
    if m:
        name_code = _lookup_place(_NAME_TO_CODE, m.group(1))
        if name_code is not None:
            return CountryMatch(name_code, m.start() < remark_end)

    # 5. Two-letter city/state abbreviations — remark only, uppercase, and
    #    delimiter-anchored.  Runs after the country codes so "CA-01" is read
    #    as Canada rather than California.
    if remark_text:
        m = _SHORT_CITY_RE.search(remark_text)
        if m:
            short_code = _lookup_place(_CITY_TO_CODE, m.group(1))
            if short_code is not None:
                return CountryMatch(short_code, True)

    # 6. Hostname stamp — address, then sni, then host, each through the three
    #    tiers in _HOST_TIER_RES. A hostname match is never remark_only: it is
    #    an inference, and a caller that can confirm the country (GeoIP) must
    #    still be able to override it.
    for field in str_fields:
        for pattern in _HOST_TIER_RES:
            m = (
                _first_host_prefix(field)
                if pattern is _HOST_PREFIX_RE
                else pattern.search(field)
            )
            if m:
                return CountryMatch(m.group(1).upper(), False)

    return None


def normalize_country_code(value: str | None) -> str | None:
    """Return *value* as an uppercased supported ISO code, or ``None``.

    Single source of truth for validating country hints that come from
    configuration (``sources.json`` ``default_country``) before they are
    stamped onto a :class:`Config`.  Only a 2-letter alphabetic code from
    :data:`_SUPPORTED_CODES` is accepted: anything else (``"USA"``,
    ``"CURACAO"``, ``"XX"``, ``"12"``) would otherwise leak into
    ``Config.country`` and produce bogus location files and filter verdicts.
    """
    if value is None:
        return None
    text = str(value).strip().upper()
    if len(text) == 2 and text.isalpha() and text in _SUPPORTED_CODES:
        return text
    return None


def filter_by_country(configs: list[Config], allowed: list[str] | None) -> list[Config]:
    """Filter configs to only those whose remark matches an allowed country.

    Args:
        configs: List of Config objects with a ``remark`` field.
        allowed: List of 2-letter country codes (e.g. ``["DE", "FI", "NL", "US"]``).
            Empty list = no filtering (return all). ``None`` is rejected — a
            missing list must not silently disable the filter (fail-open).

    Returns filtered list. Configs get ``country`` set when detected.

    Raises:
        ValueError: if ``allowed`` is ``None`` — callers must pass an explicit
            list (``[]`` disables filtering).

    Raises a warning (never an exception) if ``allowed`` contains codes not in
    :data:`_SUPPORTED_CODES` — such codes will never match because
    :func:`detect_country` only returns codes from that set.  This catches
    typos in ``settings.yaml`` (e.g. ``"UK"`` instead of ``"GB"``).
    """
    if allowed is None:
        raise ValueError(
            "filter_by_country requires an explicit allowed list; "
            "pass [] to disable filtering rather than None."
        )
    if not allowed:
        return configs

    allowed_upper = {str(c).strip().upper() for c in allowed}

    # Warn about unsupported codes — they silently never match, which is a
    # common misconfiguration (e.g. "UK" vs "GB", "USA" vs "US").
    invalid = allowed_upper - set(_SUPPORTED_CODES)
    if invalid:
        logger.warning(
            "allowed_countries contains code(s) not supported by "
            "detect_country: %s — these will never match any config. "
            "Supported codes: %s",
            ", ".join(sorted(invalid)),
            ", ".join(_SUPPORTED_CODES),
        )

    result = []
    for cfg in configs:
        if cfg.country is None:
            cfg.country = detect_country(
                cfg.remark,
                getattr(cfg, "address", None),
                getattr(cfg, "sni", None),
                getattr(cfg, "host", None),
            )
        if cfg.country and str(cfg.country).strip().upper() in allowed_upper:
            result.append(cfg)
    return result
