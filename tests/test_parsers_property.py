"""Property-based invariants for the concrete protocol parsers.

``tests/test_parsers_fuzz.py`` fuzzes the *shared helpers*
(:func:`~src.parsers.base.find_all_links`, :func:`safe_b64decode`). This file
covers the layer above it: the eight per-protocol parsers and the coercion
helpers they share. The two families of property are deliberately different:

* **Totality** — every parser is a partial function that must never raise and
  never return a malformed :class:`Config`, for *any* input. This is the class
  of bug that has actually bitten the pipeline (a lone surrogate from a vmess
  JSON payload reached ``dedup_key``'s ``.encode()`` and killed a whole run;
  a non-``str`` ``remark`` reached ``is_garbage_config``'s ``.upper()`` and did
  the same), so it is asserted over free text, not hand-picked examples.
* **Round-trip identity** — a link *built* from generated components must parse
  back to exactly those components. A parser that drops, rewrites or
  mis-decodes a field silently publishes a config the client cannot dial, and
  the example tables in ``test_parsers.py`` cannot enumerate that space.

Truncation is pinned separately for the base64 protocols: a *proper prefix* of
a valid payload must not yield a config for a different server. That is the
one place a partial decode could cross-contaminate, since a prefix is still
"valid base64" often enough to reach JSON parsing.

Settings mirror ``test_parsers_fuzz.py``: derandomized (CI reproducibility) and
a real per-example deadline, so a performance regression fails instead of being
absorbed.
"""

from __future__ import annotations

import base64
import json
import string
from collections.abc import Callable
from datetime import timedelta
from urllib.parse import quote

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from src.parsers.anytls import AnyTlsParser
from src.parsers.base import (
    LINE_BOUNDARY_CHARS,
    Config,
    _coerce_port,
    find_all_links,
    has_line_boundary,
    is_garbage_config,
    parse_certificate_pin,
    parse_qs_single,
    safe_b64decode,
)
from src.parsers.hysteria2 import Hysteria2Parser
from src.parsers.shadowsocks import ShadowsocksParser
from src.parsers.shadowtls import ShadowTlsParser
from src.parsers.trojan import TrojanParser
from src.parsers.tuic import TuicParser
from src.parsers.vless import VlessParser
from src.parsers.vmess import VmessParser

_DEADLINE = timedelta(milliseconds=500)
_COMMON = {"deadline": _DEADLINE, "derandomize": True}

#: Every parser under test, keyed by the link scheme that must reach it.
_PARSERS = {
    "vmess": VmessParser(),
    "vless": VlessParser(),
    "trojan": TrojanParser(),
    "ss": ShadowsocksParser(),
    "hysteria2": Hysteria2Parser(),
    "hy2": Hysteria2Parser(),
    "tuic": TuicParser(),
    "shadowtls": ShadowTlsParser(),
    "anytls": AnyTlsParser(),
}

#: Free text hostile to every decoder at once: no NUL (sources are text lines),
#: but lone surrogates, unpaired bidi controls, C1, and astral planes included.
_hostile_text = st.text(
    alphabet=st.characters(blacklist_characters="\x00"),
    max_size=256,
)

#: Remark/credential-shaped text that survives ``_normalize_remark`` and the
#: parsers' ``strip()`` unchanged: no ``&`` (HTML entity folding), no combining
#: marks (NFD folding), no leading/trailing/only whitespace. The last part is a
#: production rule, not a test convenience — a whitespace-only password or
#: remark is refused/emptied on purpose, which
#: :func:`test_whitespace_only_credentials_are_refused` pins separately.
_plain_text = st.text(
    alphabet=string.ascii_letters + string.digits + " .-_",
    min_size=1,
    max_size=24,
).filter(lambda text: bool(text.strip()) and text == text.strip())

#: Whitespace only — what an indented, CRLF-terminated source line carries
#: around a link. Non-whitespace padding is a DIFFERENT string (the scheme no
#: longer starts the link), so it is not what "padding" means here.
_whitespace = st.text(alphabet=" \t", max_size=4)

#: A DNS label that ``is_valid_host`` accepts (LDH, no leading/trailing hyphen).
_label = st.from_regex(r"[a-z][a-z0-9]{0,8}", fullmatch=True)
_host = st.builds(lambda a, b, c: f"{a}.{b}.{c}", _label, _label, _label)
_ipv4 = st.builds(
    lambda a, b, c, d: f"{a}.{b}.{c}.{d}",
    st.integers(1, 254),
    st.integers(0, 255),
    st.integers(0, 255),
    st.integers(1, 254),
)
_endpoint = st.one_of(_host, _ipv4)
_port = st.integers(1, 65535)
_uuid = st.uuids().map(str)
#: A fixed valid UUID for the link builders, which are plain lambdas and cannot
#: take a drawn value.
_VALID_UUID = "3b2f1a44-6c5d-4e8f-9a0b-1c2d3e4f5061"
_network = st.sampled_from(["tcp", "ws", "grpc", "h2", "http"])
_security = st.sampled_from(["none", "tls", "reality"])
_SS_METHODS = st.sampled_from(
    [
        "aes-256-gcm",
        "aes-128-gcm",
        "chacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
    ]
)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


#: A valid link per scheme, built from the components below. Free text cannot
#: produce one of these (a `uuid@host:port` authority out of `st.text()` is not a
#: thing hypothesis finds), so a totality property over junk alone never reaches
#: the "and the Config is well formed" half — these are what make the parsers
#: actually return a config.
_LINK_BUILDERS: dict[str, Callable[[str, str, int], str]] = {
    "vmess": lambda host, port, cred: (
        "vmess://"
        + _b64(
            json.dumps(
                {
                    "add": host,
                    "port": str(port),
                    "id": _VALID_UUID,
                    "ps": "n",
                    "net": "tcp",
                    "tls": "tls",
                },
            )
        )
    ),
    "vless": lambda host, port, cred: (
        f"vless://{_VALID_UUID}@{host}:{port}?type=tcp&security=tls"
    ),
    "trojan": lambda host, port, cred: f"trojan://{quote(cred, safe='')}@{host}:{port}",
    "ss": lambda host, port, cred: (
        f"ss://{quote(_b64(f'aes-256-gcm:{cred}'), safe='')}@{host}:{port}"
    ),
    "hysteria2": lambda host, port, cred: (
        f"hysteria2://{quote(cred, safe='')}@{host}:{port}"
    ),
    "hy2": lambda host, port, cred: f"hy2://{quote(cred, safe='')}@{host}:{port}",
    "tuic": lambda host, port, cred: (
        f"tuic://{_VALID_UUID}:{quote(cred, safe='')}@{host}:{port}"
    ),
    "shadowtls": lambda host, port, cred: (
        f"shadowtls://{quote(cred, safe='')}@{host}:{port}?version=3"
    ),
    "anytls": lambda host, port, cred: f"anytls://{quote(cred, safe='')}@{host}:{port}",
}

#: Where each scheme's parser reads a free-text field from, so a hostile value
#: put THERE has to survive (or be refused) without becoming a non-``str``.
#: Chosen per scheme because not every one reads the same keys, and for vmess
#: because it is the odd one out: its fields live in the base64 JSON payload, and
#: the ONLY keys it reads from a ``?query`` tail are the TLS-verification ones
#: (see ``_tls_verification_params`` in src/parsers/vmess.py).
_FIELD_SOURCE: dict[str, str] = {
    "vmess": "payload:sni",
    "vless": "query:sni",
    "trojan": "query:sni",
    "hysteria2": "query:obfs-password",
    "hy2": "query:obfs-password",
    # These three read nothing from the query, so the fragment is the only free
    # text that reaches a Config field (the remark).
    "ss": "fragment",
    "tuic": "fragment",
    "shadowtls": "fragment",
    "anytls": "fragment",
}


def _with_hostile_field(scheme: str, link: str, hostile: str) -> str:
    """Put *hostile* into the field :data:`_FIELD_SOURCE` names for *scheme*.

    Raises ``AssertionError`` for an unlisted scheme rather than silently
    appending to a place the parser never reads — that mistake made the vmess
    row of this property vacuous, since ``?sni=`` on a vmess link is ignored.
    """
    source = _FIELD_SOURCE[scheme]
    if source == "fragment":
        return f"{link}#{quote(hostile, safe='')}"
    where, _, key = source.partition(":")
    if where == "query":
        separator = "&" if "?" in link else "?"
        return f"{link}{separator}{key}={quote(hostile, safe='')}"
    # vmess: rebuild the payload with the hostile value in that JSON key.
    payload = json.loads(safe_b64decode(link[len("vmess://") :]))
    payload[key] = hostile
    return "vmess://" + _b64(json.dumps(payload))


def _assert_well_formed(cfg: Config) -> None:
    """A parsed config carries the field types every later stage assumes.

    The pipeline calls ``remark.upper()``, ``int(port)`` and ``hashlib`` on
    these without checking, so a parser that stored a non-``str`` here is a
    crash three stages later — which is exactly the failure the vmess/subscription
    non-``str`` fixes were about.
    """
    assert isinstance(cfg.protocol, str) and cfg.protocol
    assert isinstance(cfg.address, str) and cfg.address
    assert isinstance(cfg.port, int) and 1 <= cfg.port <= 65535
    assert isinstance(cfg.uuid_or_password, str) and cfg.uuid_or_password
    assert isinstance(cfg.network, str) and cfg.network
    assert isinstance(cfg.security, str)
    assert isinstance(cfg.remark, str)
    assert isinstance(cfg.raw_link, str)
    for optional in (
        cfg.path,
        cfg.host,
        cfg.sni,
        cfg.alpn,
        cfg.fp,
        cfg.pbk,
        cfg.sid,
        cfg.flow,
        cfg.ss_method,
        cfg.remark,
    ):
        assert optional is None or isinstance(optional, str)
    # The dedup key is computed by the filter stage for every config, and its
    # hashlib call is the documented crash site for unencodable text.
    assert len(cfg.dedup_key) == 4
    assert isinstance(is_garbage_config(cfg), bool)


# --------------------------------------------------------------------------
# A valid link first, then the hostile input: totality over junk alone never
# reaches a Config, so it proves only half of what it claims.
# --------------------------------------------------------------------------


@pytest.mark.parametrize("scheme", sorted(_LINK_BUILDERS))
@settings(max_examples=25, **_COMMON)
@given(host=_endpoint, port=_port, credential=_plain_text)
def test_every_parser_turns_a_valid_link_into_a_well_formed_config(
    scheme: str,
    host: str,
    port: int,
    credential: str,
) -> None:
    """Each of the nine schemes parses a well-formed link of its own shape.

    The totality properties below can only assert "did not raise" for a link
    made of free text — such a link is refused by every parser, so the Config
    half of the property would never run, and four parsers (hysteria2, tuic,
    shadowtls, anytls) would have no valid-link case at all.
    """
    cfg = _PARSERS[scheme].parse(_LINK_BUILDERS[scheme](host, port, credential))
    assert cfg is not None, f"{scheme} refused a well-formed link"
    assert cfg.address == host
    assert cfg.port == port
    _assert_well_formed(cfg)


@pytest.mark.parametrize("scheme", sorted(_LINK_BUILDERS))
@settings(max_examples=40, **_COMMON)
@given(host=_endpoint, port=_port, credential=_plain_text, hostile=_hostile_text)
def test_a_hostile_field_in_a_valid_link_stays_a_string_or_is_refused(
    scheme: str,
    host: str,
    port: int,
    credential: str,
    hostile: str,
) -> None:
    """Hostile text in one field never produces a Config with a non-``str`` field.

    This is the shape the real crashes had: a well-formed link with ONE poisoned
    field (a lone surrogate in ``ps``, a C1 control in ``sni``), which the parser
    must either refuse or store as text. Free-text totality cannot see it,
    because the rest of the link is never valid.
    """
    link = _LINK_BUILDERS[scheme](host, port, credential)
    cfg = _PARSERS[scheme].parse(_with_hostile_field(scheme, link, hostile))
    if cfg is not None:
        _assert_well_formed(cfg)


# --------------------------------------------------------------------------
# Totality: no input, however hostile, may raise out of a parser.
# --------------------------------------------------------------------------


@pytest.mark.parametrize("scheme", sorted(_PARSERS))
@settings(max_examples=60, **_COMMON)
@given(body=_hostile_text)
def test_parsers_are_total_over_hostile_text(scheme: str, body: str) -> None:
    """Every parser returns ``None`` or a well-formed config, never raises.

    The link is built so it *looks* like the scheme: the body is free text, so
    the authority, query and fragment are all junk. The parsers wrap their
    bodies in ``except Exception``; this property is what keeps that wrapper
    honest about *which* inputs reach it, and it is the cheapest possible
    detector for a missing guard on a newly added field. Free text is refused
    almost always, so the "well formed" half is carried by
    :func:`test_a_hostile_field_in_a_valid_link_stays_a_string_or_is_refused`.
    """
    link = f"{scheme}://{body}"
    cfg = _PARSERS[scheme].parse(link)
    if cfg is not None:
        _assert_well_formed(cfg)


@pytest.mark.parametrize("scheme", sorted(_LINK_BUILDERS))
@settings(max_examples=40, **_COMMON)
@given(host=_endpoint, port=_port, credential=_plain_text, padding=_whitespace)
def test_padding_around_a_link_changes_nothing(
    scheme: str,
    host: str,
    port: int,
    credential: str,
    padding: str,
) -> None:
    """Whitespace, a BOM or a stray CR around a link yields the SAME config.

    A source file routinely carries a BOM, a trailing ``\\r`` and an indent. The
    previous version of this test only re-asserted totality on the padded text,
    which every parser passes whether or not it strips anything — so a parser
    that stopped calling ``str.strip()`` would have kept it green. Compared by
    ``dedup_key``: it is the identity the filter stage acts on, so "the same
    config" means the same key, and it also covers the raw text.
    """
    link = _LINK_BUILDERS[scheme](host, port, credential)
    reference = _PARSERS[scheme].parse(link)
    assert reference is not None
    for padded in (
        f"  {link}  ",
        f"\n{link}\r\n",
        f"\t{padding}\n{link}",
    ):
        parsed = _PARSERS[scheme].parse(padded)
        assert parsed is not None, f"{scheme} refused a padded link"
        assert parsed.dedup_key == reference.dedup_key
        _assert_well_formed(parsed)


@pytest.mark.parametrize("scheme", sorted(_LINK_BUILDERS))
@settings(max_examples=30, **_COMMON)
@given(host=_endpoint, port=_port, credential=_plain_text, padding=_whitespace)
def test_the_link_scanner_normalises_what_the_parsers_do_not(
    scheme: str,
    host: str,
    port: int,
    credential: str,
    padding: str,
) -> None:
    """A BOM/CR/indent reaches the parser already stripped, and the parser agrees.

    ``str.strip()`` removes whitespace but not U+FEFF, so a BOM-prefixed link is
    refused by every parser — correctly: a parser's contract starts at the
    scheme. The scanner is the layer that has to drop it, and
    :func:`find_all_links` does (it matches from the scheme, so the BOM, the
    indent and the trailing CR are outside the hit). This is the seam that keeps
    a Windows-authored source file working, so it is asserted end to end rather
    than per parser.
    """
    link = _LINK_BUILDERS[scheme](host, port, credential)
    reference = _PARSERS[scheme].parse(link)
    assert reference is not None
    for scanned in (
        f"\ufeff{link}",
        f"   {link}  \r\n",
        f"\n{link}",
        f"\t{padding}\n{link}",
    ):
        found = find_all_links(scanned)
        assert found, f"{scheme}: the scanner found no link in padded text"
        for candidate in found:
            parsed = _PARSERS[scheme].parse(candidate)
            assert parsed is not None, f"{scheme}: scanner returned an unparsable link"
            assert parsed.dedup_key == reference.dedup_key


@pytest.mark.parametrize("scheme", sorted(_PARSERS))
def test_empty_and_bare_scheme_links_are_dropped(scheme: str) -> None:
    """A scheme with no body is not a config, for any protocol."""
    for link in (f"{scheme}://", f"{scheme}://#", f"{scheme}://?a=1", "   "):
        assert _PARSERS[scheme].parse(link) is None


# --------------------------------------------------------------------------
# Round-trip identity: a built link parses back to its own components.
# --------------------------------------------------------------------------


@settings(max_examples=60, **_COMMON)
@given(
    host=_endpoint,
    port=_port,
    token=_uuid,
    network=_network,
    security=_security,
    remark=_plain_text,
)
def test_vless_round_trips_its_components(
    host: str,
    port: int,
    token: str,
    network: str,
    security: str,
    remark: str,
) -> None:
    """A generated vless link parses back to exactly the generated parts.

    ``http`` and ``h2`` are the same transport under two spellings, so the
    assertion normalizes the way the parser documents it.
    """
    link = f"vless://{token}@{host}:{port}?type={network}&security={security}#{remark}"
    cfg = VlessParser().parse(link)
    assert cfg is not None
    assert cfg.protocol == "vless"
    assert cfg.address == host
    assert cfg.port == port
    assert cfg.uuid_or_password == token
    assert cfg.network == ("h2" if network == "http" else network)
    assert cfg.security == security
    assert cfg.remark == remark
    _assert_well_formed(cfg)


@settings(max_examples=60, **_COMMON)
@given(
    host=_endpoint,
    port=_port,
    password=_plain_text,
    security=_security,
    remark=_plain_text,
)
def test_trojan_round_trips_its_components(
    host: str,
    port: int,
    password: str,
    security: str,
    remark: str,
) -> None:
    """Trojan keeps the whole userinfo, colons included.

    ``quote`` is applied because the password is arbitrary text: an unquoted
    ``:`` or ``@`` in it would be a *different* link, and the parser would be
    right to read it as one.
    """
    link = f"trojan://{quote(password, safe='')}@{host}:{port}?security={security}#{remark}"
    cfg = TrojanParser().parse(link)
    assert cfg is not None
    assert cfg.protocol == "trojan"
    assert cfg.address == host
    assert cfg.port == port
    assert cfg.uuid_or_password == password
    assert cfg.security == security
    assert cfg.remark == remark
    _assert_well_formed(cfg)


@settings(max_examples=60, **_COMMON)
@given(
    host=_endpoint,
    port=_port,
    method=_SS_METHODS,
    password=_plain_text,
    remark=_plain_text,
)
def test_shadowsocks_sip002_round_trips(
    host: str,
    port: int,
    method: str,
    password: str,
    remark: str,
) -> None:
    """SIP002 (``BASE64(method:password)@host:port``) survives the round trip.

    The userinfo is percent-encoded on the way in, which is what the parser
    unquotes before the strict base64 check — a padding-bearing payload
    (``…fQ%3D%3D``) is the real-world case this covers.
    """
    userinfo = quote(_b64(f"{method}:{password}"), safe="")
    link = f"ss://{userinfo}@{host}:{port}#{remark}"
    cfg = ShadowsocksParser().parse(link)
    assert cfg is not None
    assert cfg.protocol == "ss"
    assert cfg.address == host
    assert cfg.port == port
    assert cfg.ss_method == method
    assert cfg.uuid_or_password == password
    assert cfg.remark == remark
    _assert_well_formed(cfg)


@settings(max_examples=40, **_COMMON)
@given(
    host=_endpoint,
    port=_port,
    method=_SS_METHODS,
    password=_plain_text,
)
def test_shadowsocks_legacy_and_plain_agree_with_sip002(
    host: str,
    port: int,
    method: str,
    password: str,
) -> None:
    """All three ``ss://`` shapes are one config, and hash alike.

    The legacy and plain spellings are the same endpoint written differently;
    if they produced different dedup keys the filter stage would publish the
    same server twice.
    """
    sip002 = ShadowsocksParser().parse(
        f"ss://{quote(_b64(f'{method}:{password}'), safe='')}@{host}:{port}"
    )
    legacy = ShadowsocksParser().parse(
        f"ss://{_b64(f'{method}:{password}@{host}:{port}')}"
    )
    plain = ShadowsocksParser().parse(f"ss://{method}:{password}@{host}:{port}")
    assert sip002 is not None and legacy is not None and plain is not None
    assert legacy.dedup_key == sip002.dedup_key
    assert plain.dedup_key == sip002.dedup_key


@settings(max_examples=60, **_COMMON)
@given(
    host=_endpoint,
    port=_port,
    token=_uuid,
    aid=st.integers(0, 65535),
    remark=_plain_text,
    path=_plain_text,
    host_header=_plain_text,
)
def test_vmess_round_trips_its_json_payload(
    host: str,
    port: int,
    token: str,
    aid: int,
    remark: str,
    path: str,
    host_header: str,
) -> None:
    """A generated vmess JSON payload parses back to exactly its fields.

    ``aid`` is asserted as an ``int`` because panels spell it three ways (int,
    numeric string, integral float) and the parser is responsible for folding
    them onto one value.
    """
    payload = json.dumps(
        {
            "add": host,
            "port": str(port),
            "id": token,
            "ps": remark,
            "net": "ws",
            "path": path,
            "host": host_header,
            "aid": aid,
            "tls": "tls",
        },
    )
    cfg = VmessParser().parse(f"vmess://{_b64(payload)}")
    assert cfg is not None
    assert cfg.protocol == "vmess"
    assert cfg.address == host
    assert cfg.port == port
    assert cfg.uuid_or_password == token
    assert cfg.alter_id == aid
    assert cfg.network == "ws"
    assert cfg.security == "tls"
    assert cfg.path == path
    assert cfg.host == host_header
    assert cfg.remark == remark
    _assert_well_formed(cfg)


#: A cut expressed as a FRACTION of the payload, so it is sampled over the
#: whole string. A fixed ``1..200`` range only ever cut the first ~90% of a
#: ~180-char payload; the ceiling is 0.999 rather than a round 0.99 because a
#: base64 payload's own length decides where a cut has to land to drop the
#: padding, and at 0.99 that position was still out of reach.
_CUT = st.floats(min_value=0.001, max_value=0.999)


def _prefix(text: str, fraction: float) -> str:
    """A proper prefix of *text*, never the whole string."""
    return text[: max(1, int(len(text) * fraction))][: len(text) - 1]


#: Cuts measured from the END, in characters. A random cut almost never produces
#: a prefix that still decodes as JSON (1 in 100 for the vmess payload), so the
#: interesting case — a prefix that survives the base64 decode and is then
#: rejected or accepted on its merits — would be exercised zero times in CI.
#: These positions are the ones where a prefix can still be a complete JSON
#: object, and they are asserted every run.
_TAIL_CUTS = (1, 2, 3, 8)


@settings(max_examples=60, **_COMMON)
@given(host=_endpoint, port=_port, token=_uuid, cut=_CUT)
def test_a_truncated_vmess_payload_never_names_another_server(
    host: str,
    port: int,
    token: str,
    cut: float,
) -> None:
    """A proper prefix of the payload is dropped, never half-decoded.

    A prefix of base64 is usually still valid base64, so it reaches JSON
    parsing; the point of this property is that a *surviving* config can only
    ever be the one the full payload described. The random cut is a fraction, so
    it covers the whole payload, and the deterministic tail cuts below guarantee
    that the surviving-prefix arm actually runs instead of being carried by
    hypothesis's budget.
    """
    payload = _b64(
        json.dumps({"add": host, "port": str(port), "id": token, "ps": "n", "aid": 0})
    )
    for truncated in (
        _prefix(payload, cut),
        *(payload[: len(payload) - n] for n in _TAIL_CUTS),
    ):
        assert truncated and len(truncated) < len(payload)
        cfg = VmessParser().parse(f"vmess://{truncated}")
        assert cfg is None or (
            cfg.address == host and cfg.port == port and cfg.uuid_or_password == token
        )


@settings(max_examples=60, **_COMMON)
@given(
    host=_endpoint,
    port=_port,
    token=_uuid,
    network=_network,
    cut=_CUT,
)
def test_a_truncated_vless_link_never_borrows_another_credential(
    host: str,
    port: int,
    token: str,
    network: str,
    cut: float,
) -> None:
    """A prefix of a vless link either drops or keeps the *same* credential.

    Cutting inside the authority can leave a shorter but still-valid port
    (``...:4`` of ``...:443``); what it must never do is attribute the link to
    a different uuid or a port *above* the one the source published. The
    deterministic tail cuts matter more here than the random one: a vless link
    survives a cut inside its authority, so ``tail == 1`` and ``tail == 2`` are
    the cases that can produce a config at all.
    """
    link = f"vless://{token}@{host}:{port}?type={network}"
    for prefix in (_prefix(link, cut), *(link[: len(link) - n] for n in _TAIL_CUTS)):
        assert prefix and len(prefix) < len(link)
        cfg = VlessParser().parse(prefix)
        assert cfg is None or (cfg.uuid_or_password == token and 1 <= cfg.port <= port)


# --------------------------------------------------------------------------
# Refusal: the properties above are worthless without the other direction.
# --------------------------------------------------------------------------


@settings(max_examples=50, **_COMMON)
@given(host=_endpoint, token=_uuid, port=st.sampled_from([0, 65536, -1, 99999, 2**31]))
def test_vless_refuses_out_of_range_ports(host: str, token: str, port: int) -> None:
    """A port outside 1-65535 is refused, however it is spelled."""
    assert VlessParser().parse(f"vless://{token}@{host}:{port}") is None


@settings(max_examples=50, **_COMMON)
@given(
    host=_endpoint,
    token=_uuid,
    port=_port,
    transport=st.sampled_from(["kcp", "quic", "h2/", "\x00", "tls", "w s", "h2h"]),
)
def test_vless_refuses_transports_no_writer_can_express(
    host: str, token: str, port: int, transport: str
) -> None:
    """An inexpressible transport is refused at parse time, with a reason."""
    link = f"vless://{token}@{host}:{port}?type={quote(transport, safe='')}"
    assert VlessParser().parse(link) is None


@settings(max_examples=50, **_COMMON)
@given(
    host=_endpoint,
    token=_uuid,
    port=_port,
    spelling=st.sampled_from(["TCP ", "  ws", "WS\t", "H2", "Http", " grpc "]),
)
def test_vless_normalizes_padded_and_uppercase_transports(
    host: str, token: str, port: int, spelling: str
) -> None:
    """Case and surrounding whitespace in ``type`` are normalized, not refused.

    The counterweight to the refusal test above: a panel that emits
    ``?type=TCP%20`` is not a broken link, and dropping it would lose a working
    server. ``http`` folds onto ``h2`` — the v2rayN spelling of the same
    transport, documented in the module docstring.
    """
    expected = {
        "TCP ": "tcp",
        "  ws": "ws",
        "WS\t": "ws",
        "H2": "h2",
        "Http": "h2",
        " grpc ": "grpc",
    }[spelling]
    link = f"vless://{token}@{host}:{port}?type={quote(spelling, safe='')}"
    cfg = VlessParser().parse(link)
    assert cfg is not None
    assert cfg.network == expected


@settings(max_examples=40, **_COMMON)
@given(host=_endpoint, port=_port, method=st.sampled_from(["none", "plain", "aes", ""]))
def test_shadowsocks_refuses_unknown_ciphers(host: str, port: int, method: str) -> None:
    """An unknown (or unencrypted) cipher never becomes a published config."""
    link = f"ss://{_b64(f'{method}:pw')}@{host}:{port}"
    assert ShadowsocksParser().parse(link) is None


@pytest.mark.parametrize("scheme", ["trojan", "ss"])
@settings(max_examples=40, **_COMMON)
@given(
    host=_endpoint,
    port=_port,
    credential=st.sampled_from(["", " ", "%20", "%09", "++"]),
)
def test_whitespace_only_credentials_are_refused(
    scheme: str, host: str, port: int, credential: str
) -> None:
    """A credential that decodes to nothing is dropped, not published as ``""``.

    A ghost credential is published in base64 and skipped by every client; the
    alternative — a config whose password is whitespace — never authenticates.
    Refusing is the only outcome that loses nothing.
    """
    body = {
        "trojan": f"trojan://{credential}@{host}:{port}",
        "ss": f"ss://{_b64(f'aes-256-gcm:{credential}')}@{host}:{port}",
    }[scheme]
    cfg = _PARSERS[scheme].parse(body)
    assert cfg is None or cfg.uuid_or_password.strip() != ""


# --------------------------------------------------------------------------
# Shared coercion helpers.
# --------------------------------------------------------------------------


@settings(max_examples=80, **_COMMON)
@given(
    value=st.one_of(
        st.integers(), st.floats(), st.text(max_size=12), st.none(), st.booleans()
    )
)
def test_coerce_port_is_total_and_bounded(value: object) -> None:
    """``_coerce_port`` returns a usable port or ``None`` — never anything else.

    The type-rejection side matters as much as the range: ``bool`` is an ``int``
    subclass, and ``int(True) == 1`` is a port no client can dial.
    """
    port = _coerce_port(value)
    assert port is None or (isinstance(port, int) and 1 <= port <= 65535)
    if isinstance(value, bool):
        assert port is None
    if isinstance(value, int) and not isinstance(value, bool):
        assert port == (value if 1 <= value <= 65535 else None)


@settings(max_examples=60, **_COMMON)
@given(text=st.text(max_size=16))
def test_coerce_port_rejects_unicode_digits_and_separators(text: str) -> None:
    """Only ASCII digits spell a port.

    ``int()`` accepts "٤٤٣" and "4_43"; a client dialing the port the pipeline
    published would not, so those are refused rather than normalized.
    """
    port = _coerce_port(text)
    assert port is None or (1 <= port <= 65535 and str(port) == text.strip())


@settings(max_examples=60, **_COMMON)
@given(
    query=st.text(
        alphabet=string.ascii_letters + string.digits + "=&%+-._", max_size=40
    )
)
def test_parse_qs_single_is_total_and_first_wins(query: str) -> None:
    """Query parsing is total, returns only text, and first occurrence wins.

    The first-wins rule and the literal ``+`` are both load-bearing (reality
    ``pbk`` is base64); they are documented, so they are pinned here rather than
    left to the example tables. No determinism assertion: the function is pure,
    so comparing its output with itself would prove nothing.
    """
    parsed = parse_qs_single(query)
    assert isinstance(parsed, dict)
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in parsed.items())
    assert all(k == k.strip().lower() for k in parsed)
    if "pbk=a+b" in query:
        assert parsed.get("pbk") == "a+b"


def test_parse_qs_single_keeps_the_first_occurrence() -> None:
    """A repeated key keeps its FIRST value, whatever the spelling of the key.

    The key is decoded and lowercased before the membership test, so the
    collision cases are the ones a naive ``dict`` build gets wrong: an encoded
    duplicate (``a%62``) and a case variant (``K``), not just a literal repeat.
    """
    assert parse_qs_single("k=1&k=2&k=3") == {"k": "1"}
    assert parse_qs_single("k=1&K=2") == {"k": "1"}
    assert parse_qs_single("K=1&k=2") == {"k": "1"}
    # A percent-encoded key is decoded BEFORE the membership test, so `a%62`
    # collides with an earlier `ab` instead of slipping past it as a second key.
    assert parse_qs_single("ab=1&a%62=2") == {"ab": "1"}
    assert parse_qs_single("k=1&a%62=2") == {"k": "1", "ab": "2"}


@settings(max_examples=60, **_COMMON)
@given(digest=st.binary(min_size=32, max_size=32))
def test_parse_certificate_pin_accepts_both_spellings(digest: bytes) -> None:
    """Hex and colon-hex forms of one SHA-256 pin normalize to the same value.

    The base64 spelling is checked against the same bytes, so a pin cannot mean
    two things depending on which form a panel emitted.
    """
    hexed = digest.hex()
    assert parse_certificate_pin(hexed) == hexed
    assert parse_certificate_pin(hexed.upper()) == hexed
    colon = ":".join(hexed[index : index + 2] for index in range(0, 64, 2))
    assert parse_certificate_pin(colon) == hexed
    b64 = base64.b64encode(digest).decode()
    assert parse_certificate_pin(b64) == hexed


@settings(max_examples=80, **_COMMON)
@given(text=st.text(max_size=80))
def test_parse_certificate_pin_is_total(text: str) -> None:
    """An unusable pin is ``None``, a usable one is 64 lowercase hex chars.

    ``int(pin, 16)`` is deliberately not asserted: it cannot fail once the
    length, case and alphabet are pinned, so it would only look like coverage.
    """
    pin = parse_certificate_pin(text)
    assert pin is None or (
        len(pin) == 64
        and pin == pin.lower()
        and all(char in "0123456789abcdef" for char in pin)
    )


@settings(max_examples=80, **_COMMON)
@given(text=st.text(max_size=200))
def test_has_line_boundary_agrees_with_splitlines(text: str) -> None:
    """No text without a boundary character can split into two lines.

    This is the invariant the published-artifact writers rely on: a remark
    carrying U+2028 would otherwise be emitted across two lines of a
    subscription file. Only the one direction is provable — a *trailing*
    boundary (``"a\\n"``) splits into one line — so that is the direction
    asserted, against the constant the production code uses rather than a second
    copy of the character list.
    """
    if has_line_boundary(text):
        return
    assert len(text.splitlines()) <= 1
    assert not any(char in LINE_BOUNDARY_CHARS for char in text)


#: Fields the garbage filter never scans for a placeholder (the credential and
#: the remark are judged by exact match instead) but that still reach the
#: pipeline. With a real address and a real UUID, hostile text in one of these
#: must leave the verdict at ``False`` — the value contract, not just ``bool``.
_NEVER_GARBAGE_FIELDS = ("path", "flow", "fp", "alpn", "ss_method", "remark")


@settings(max_examples=60, **_COMMON)
@given(
    protocol=st.sampled_from(["vmess", "vless", "trojan", "ss", "hysteria2", "tuic"]),
    field=st.sampled_from(
        [
            "remark",
            "path",
            "host",
            "sni",
            "alpn",
            "fp",
            "pbk",
            "sid",
            "flow",
            "ss_method",
            "address",
        ]
    ),
    value=_hostile_text,
)
def test_garbage_check_and_dedup_survive_hostile_fields(
    protocol: str, field: str, value: str
) -> None:
    """``is_garbage_config`` and ``dedup_key`` are total over hostile text.

    The historical crashes were both in this pair: a non-``str`` remark reached
    ``.upper()``, and a lone surrogate reached ``.encode()``. Both are one
    crafted link away from a dead pipeline, so totality is asserted per field.

    The verdict is asserted as a VALUE, not as ``bool``: a hard-coded
    ``return False`` satisfies ``isinstance(..., bool)`` while dropping every
    config the filter is there to drop. For the fields it never scans the
    verdict must stay ``False``, and the placeholder case is pinned separately
    so the filter is known to be able to say ``True`` at all.
    """
    kwargs: dict[str, object] = {
        "protocol": protocol,
        "address": "node.example-host.net",
        "port": 443,
        "uuid_or_password": "3b2f1a44-6c5d-4e8f-9a0b-1c2d3e4f5061",
    }
    kwargs[field] = value
    cfg = Config(**kwargs)  # type: ignore[arg-type]
    verdict = is_garbage_config(cfg)
    if field in _NEVER_GARBAGE_FIELDS:
        assert verdict is False, f"{field}={value!r} was judged garbage"
    # The dedup key is a 4-tuple, and computing it must not raise for text that
    # cannot be encoded.
    key = cfg.dedup_key
    assert isinstance(key, tuple) and len(key) == 4
    assert key[0] == protocol
    if field != "address":
        assert key[1] == "node.example-host.net"


@pytest.mark.parametrize("field", ["address", "sni", "host", "pbk", "sid", "remark"])
@pytest.mark.parametrize("value", ["SERVER_IP", "PUBLIC_KEY", "UUID", "example.com"])
def test_the_garbage_filter_can_still_say_yes(field: str, value: str) -> None:
    """The fields the filter DOES scan keep rejecting a placeholder value.

    The counterweight to the ``is False`` assertions above: a filter that always
    returned ``False`` would pass those, and the pipeline would publish template
    links. The watermark address and the exact-match placeholders are the
    documented cases. ``example-host.net`` is deliberately NOT in the list —
    ``is_reserved_hostname`` matches whole names and TLD-position labels, so that
    one is a real host.
    """
    kwargs: dict[str, object] = {
        "protocol": "vless",
        "address": "node.example-host.net",
        "port": 443,
        "uuid_or_password": "3b2f1a44-6c5d-4e8f-9a0b-1c2d3e4f5061",
    }
    kwargs[field] = value
    cfg = Config(**kwargs)  # type: ignore[arg-type]
    assert is_garbage_config(cfg) is True, f"{field}={value!r} was accepted"


def test_the_watermark_address_is_garbage_only_for_vmess() -> None:
    """``0.0.0.0`` is the watermark for vmess and a real literal for nothing else.

    A config on ``0.0.0.0`` mimics the display-only line the writer prepends, so
    a published vmess on it is dropped on the next fast-track reparse. The check
    is deliberately protocol-scoped, and both ends are asserted so a widened or
    narrowed guard is both visible.
    """
    common: dict[str, object] = {
        "address": "0.0.0.0",
        "port": 443,
        "uuid_or_password": "3b2f1a44-6c5d-4e8f-9a0b-1c2d3e4f5061",
    }
    assert is_garbage_config(Config(protocol="vmess", **common)) is True  # type: ignore[arg-type]
    assert is_garbage_config(Config(protocol="vless", **common)) is False  # type: ignore[arg-type]
