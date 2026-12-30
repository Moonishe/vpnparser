"""One total percent-decoder for every credential path (``_safe_unquote``).

A review finding worth recording: three ``try/except`` blocks wrapped
``urllib.parse.unquote`` around harmless query text, and were unreachable —
``unquote`` cannot raise for a ``str`` on 3.11-3.13, it decodes each escape with
``errors="replace"``. Meanwhile the sites that turn a *credential* into a
``Config`` field called ``unquote`` bare. The defence was in exactly the wrong
places, and duplicating it three times is what let the ungarded sites look
fine.

These tests pin the replacement rather than the impossibility: the helper is
total by construction (it returns the raw text on failure), and every credential
decode goes through it — including the ones that previously had no guard at all,
so a future ``unquote`` that *can* raise fails one test instead of one run.
"""

from __future__ import annotations

import pytest

from src.parsers.base import (
    _safe_unquote,
    extract_remark,
    is_garbage_config,
    parse_password_host_port,
    parse_qs_single,
)
from src.parsers.hysteria2 import Hysteria2Parser
from src.parsers.shadowsocks import ShadowsocksParser
from src.parsers.trojan import TrojanParser
from src.parsers.tuic import TuicParser
from src.parsers.vless import VlessParser

#: Inputs that a decoder must survive. None of them raise on CPython today —
#: that is the point: the guard exists so nobody has to re-derive that.
_HOSTILE = [
    "",
    "%",
    "%%",
    "%zz",
    "%2",
    "%C3%28",
    "%FF",
    "%ED%A0%80",
    "%00",
    "a%00b",
    "%%41",
    "100%",
    "+plus+",
    "\udcff",
    "a\ud800b",
    "\x00\x01",
    "путь",
    "x" * 200,
]


@pytest.mark.parametrize("value", _HOSTILE)
def test_safe_unquote_is_total(value: str) -> None:
    """Every input decodes to a string, and never raises.

    ``%FF`` is the interesting one: it decodes to a lone surrogate under
    ``errors="surrogateescape"`` (or to U+FFFD under the default) and is the
    credential shape that motivated R4 — a password byte the text cannot spell.
    """
    decoded = _safe_unquote(value)
    assert isinstance(decoded, str)
    # Idempotent in the sense that matters: decoding twice never raises either.
    assert isinstance(_safe_unquote(decoded), str)


def test_safe_unquote_matches_plain_unquote_on_real_input() -> None:
    """The helper is a pass-through, not a different decoder.

    A guard that changed the decoded value would silently alter every
    credential in the pipeline, so the ordinary cases are compared against
    :func:`urllib.parse.unquote` directly.
    """
    from urllib.parse import unquote

    for value in ("a%20b", "pa%3Ass", "%D0%94%D0%96-01", "a+b", "plain", "a%3Db"):
        assert _safe_unquote(value) == unquote(value)


def test_safe_unquote_returns_the_raw_text_when_decoding_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On failure the raw text is returned, not an empty credential.

    The failure branch is unreachable on CPython, so it is reached the only way
    it honestly can be: by making the decoder raise. A credential that cannot be
    decoded must reach the parser's own validation as the original text, which
    refuses it with a reason — an empty string would instead produce a config
    with no password, and that one probes and fails as "wrong credentials"
    rather than as "malformed link".
    """
    import src.parsers.base as base_module

    def _boom(_value: str) -> str:
        raise ValueError("cannot decode")

    monkeypatch.setattr(base_module, "unquote", _boom)
    assert _safe_unquote("pa%20ss") == "pa%20ss"
    # The call sites that used to be guarded still behave: no exception escapes.
    assert parse_qs_single("k=pa%20ss") == {"k": "pa%20ss"}
    assert extract_remark("pa%20ss") == "pa%20ss"
    assert (
        parse_password_host_port(
            "trojan://pa%20ss@node.example.net:443",
            "trojan",
        ).uuid_or_password
        == "pa%20ss"
    )


def test_query_parsing_keeps_raw_text_when_the_decoder_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A raising decoder costs the DECODE, not the parameter.

    This is the one behaviour change from the three removed ``try/except``
    blocks, and it is deliberate. They skipped a key it could not decode and
    kept a value raw; the helper instead always returns text, so a parameter is
    never silently dropped from the query. The old branches were unreachable on
    CPython, so nothing observable changed — but "unparseable input loses a
    setting" is a worse failure mode than "unparseable input is read as written",
    and a ``?insecure=1`` that disappears because of a decoder hiccup would
    publish a config the pipeline never checked.
    """
    import src.parsers.base as base_module

    monkeypatch.setattr(
        base_module,
        "unquote",
        lambda _value: (_ for _ in ()).throw(ValueError("decoder unavailable")),
    )
    assert parse_qs_single("insecure=1&path=%2Fws") == {
        "insecure": "1",
        "path": "%2Fws",
    }


@pytest.mark.parametrize(
    ("link", "parser", "credential"),
    [
        (
            "trojan://pa%20ss@node.example.net:443",
            TrojanParser(),
            "pa%20ss",
        ),
        (
            "hysteria2://pa%20ss@node.example.net:443",
            Hysteria2Parser(),
            "pa%20ss",
        ),
        ("tuic://uuid:pa%20ss@node.example.net:443", TuicParser(), "uuid:pa%20ss"),
        (
            "ss://aes-256-gcm:pa%20ss@node.example.net:443",
            ShadowsocksParser(),
            "pa%20ss",
        ),
    ],
    ids=["trojan", "hysteria2", "tuic", "shadowsocks"],
)
def test_a_credential_parser_survives_a_raising_decoder(
    link: str,
    parser: object,
    credential: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The credential parsers reach the decoder through the guard.

    Asserted by making the module-level ``unquote`` raise **in every module that
    has its own binding** — ``shadowsocks`` imports ``unquote`` directly, so
    patching ``base.unquote`` alone would not have reached it, and that is how it
    slipped through the first version of this file. Each parser wraps its body in
    ``except Exception`` and returns ``None``, so one calling ``unquote``
    directly would not crash — it would silently drop a valid link, the quieter
    and worse failure. The credential comes back as the RAW text (the helper's
    documented contract), so the link still parses and the config is still real.
    """
    import src.parsers.base as base_module
    import src.parsers.shadowsocks as ss_module

    boom = lambda _value: (_ for _ in ()).throw(ValueError("decoder unavailable"))  # noqa: E731
    for module in (base_module, ss_module):
        if hasattr(module, "unquote"):
            monkeypatch.setattr(module, "unquote", boom)
    cfg = parser.parse(link)  # type: ignore[attr-defined]
    assert cfg is not None, "a raising decoder must not drop a valid link"
    assert cfg.uuid_or_password == credential


@pytest.mark.parametrize(
    "link",
    [
        "vless://3b2f1a44-6c5d-4e8f-9a0b-1c2d3e4f5061@node.example.net:443",
    ],
)
def test_a_uuid_checked_parser_refuses_an_undecodable_uuid(
    link: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """vless additionally validates the uuid, so a raw-text credential is refused.

    The other half of the contract, and the reason the raw text is safe to
    return: ``%20`` in a uuid is not a uuid, so the link is dropped with the
    parser's own reason instead of becoming a config with a nonsense credential.
    A protocol without that check (trojan, hysteria2) keeps the raw text, which
    is the case the previous test covers.
    """
    import src.parsers.base as base_module

    monkeypatch.setattr(
        base_module,
        "unquote",
        lambda _value: (_ for _ in ()).throw(ValueError("decoder unavailable")),
    )
    encoded = (
        "vless://3b2f1a44%2D6c5d%2D4e8f%2D9a0b%2D1c2d3e4f5061@node.example.net:443"
    )
    assert VlessParser().parse(link) is not None, "the plain uuid is unaffected"
    assert VlessParser().parse(encoded) is None, "an undecodable uuid is refused"


def test_is_garbage_config_survives_a_raising_decoder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The garbage filter's credential decode is guarded like the parsers'.

    It was the site the review called out: ``unquote(userinfo).strip()`` bare,
    on the path that decides whether a config is a template. It has no
    ``except Exception`` of its own, so a decoder that raised here would escape
    into the filter stage and kill the run.
    """
    import src.parsers.base as base_module

    monkeypatch.setattr(
        base_module,
        "unquote",
        lambda _value: (_ for _ in ()).throw(ValueError("decoder unavailable")),
    )
    assert is_garbage_config("trojan://pa%20ss@node.example.net:443#DE-01") in (
        True,
        False,
    )
