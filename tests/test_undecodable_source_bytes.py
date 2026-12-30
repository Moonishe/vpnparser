"""R4: a source byte the encoding cannot represent must not become a dead link.

A subscription file is served as base64 and the Mihomo twin is a text file, so
neither can carry a character the source encoding did not represent — and
``str.encode("utf-8")`` raises on one. The decoder therefore cannot simply be
strict, and it used to be ``errors="replace"``, which is worse than either: the
undecodable byte became U+FFFD *inside the published link*, so a subscriber
received a config whose password was not the server's password. A config the
pipeline had verified, dead in every client.

What this file pins is the policy that replaced it — decide on the real bytes,
once, in the gate both twins apply:

* the source body is decoded with ``errors="surrogateescape"``, so the character
  survives and :func:`~src.parsers.base.publish_gate` can see it;
* a field a text artifact has to spell (credential, host, SNI, path) refuses the
  config from BOTH twins, with a logged reason;
* a remark is cosmetic, drops to U+FFFD, and is still published — losing a
  display character must not cost a working server;
* the two configs that differ only in such a byte stay distinct, instead of
  merging into one dedup key and losing a server silently.

Each half is asserted from both ends, including the cross-twin agreement, which
is what the first version of this change got wrong.
"""

from __future__ import annotations

import base64
import json
import logging

import pytest
import yaml

from src.aggregator.clash import configs_to_clash
from src.aggregator.output import generate_base64, published_link
from src.parsers.base import cap_remark, find_all_links
from src.parsers.shadowsocks import ShadowsocksParser
from src.parsers.trojan import TrojanParser
from src.parsers.vless import VlessParser
from src.parsers.vmess import VmessParser
from src.utils.http import read_limited_text
from src.validators.xray_probe import _rotated_proxy_urls_for_config

#: U+DCFF is what ``surrogateescape`` produces for the byte 0xFF.
_BAD = "pass" + chr(0xDCFF) + "word"
_RAW_BAD_BYTES = b"pass\xffword"


class _Response:
    """The minimum ``read_limited_text`` needs: an encoding and byte chunks."""

    def __init__(self, chunks: list[bytes], encoding: str = "utf-8") -> None:
        self._chunks = chunks
        self.encoding = encoding
        self.headers = {"Content-Length": str(sum(len(chunk) for chunk in chunks))}

    async def aiter_bytes(self, chunk_size: int = 0):  # type: ignore[no-untyped-def]
        for chunk in self._chunks:
            yield chunk


def _cfg(**kwargs: object):  # type: ignore[no-untyped-def]
    from src.parsers.base import Config

    defaults: dict[str, object] = {
        "protocol": "trojan",
        "address": "node.example-host.net",
        "port": 443,
        "uuid_or_password": "pw",
    }
    defaults.update(kwargs)
    return Config(**defaults)  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# The decoder keeps the byte.
# --------------------------------------------------------------------------


async def test_an_undecodable_byte_survives_the_decode() -> None:
    """The body comes back with the original byte, not a replacement character.

    The whole point of ``surrogateescape`` here: ``_BAD.encode("utf-8",
    "surrogateescape")`` is the source byte again, which is what makes a published
    link byte-exact. With ``errors="replace"`` this assertion fails on the
    character, not the length.
    """
    body = f"trojan://pw{_BAD}@node.example-host.net:443\n".encode(
        "utf-8",
        "surrogateescape",
    )
    text = await read_limited_text(_Response([body]), max_bytes=4096)  # type: ignore[arg-type]
    assert text is not None
    assert _BAD in text
    assert _BAD.encode("utf-8", "surrogateescape") == _RAW_BAD_BYTES
    assert "�" not in text


async def test_a_chunk_boundary_inside_the_bad_byte_does_not_corrupt_it() -> None:
    """The incremental decoder is fed the same way whatever the chunking.

    A source is read in 64 KiB chunks, so a multi-byte sequence can straddle
    one. Splitting the bad byte across two chunks must not produce a
    replacement character or lose it — the decoder is incremental precisely so
    this is not a special case, and it is the one place a hand-rolled decode
    would break.
    """
    body = f"trojan://pw{_BAD}@node.example-host.net:443\n".encode(
        "utf-8",
        "surrogateescape",
    )
    for size in (1, 2, 3, 7, 13, len(body)):
        chunks = [body[index : index + size] for index in range(0, len(body), size)]
        text = await read_limited_text(_Response(chunks), max_bytes=4096)  # type: ignore[arg-type]
        assert text is not None
        assert _BAD in text, f"chunk size {size} lost the byte"


async def test_a_declared_multi_byte_encoding_keeps_the_byte_too() -> None:
    """The declared encoding is not special: a Shift-JIS body keeps its bytes.

    Only a MULTI-byte codec can have an undecodable byte — cp1251 and every
    other single-byte codec map all 256 values, so a Russian source saved as
    cp1251 decodes cleanly and never reaches this path. Shift-JIS is the shape
    that does: 0xFF is not a valid lead byte, so the decoder has to decide what
    to do with it, and the answer must be the same as for UTF-8.
    """
    body = f"trojan://pw{_BAD}@node.example-host.net:443\n".encode(
        "utf-8",
        "surrogateescape",
    )
    text = await read_limited_text(
        _Response([body], encoding="shift_jis"),
        max_bytes=4096,  # type: ignore[arg-type]
    )
    assert text is not None
    assert _BAD in text
    assert _BAD.encode("utf-8", "surrogateescape") == _RAW_BAD_BYTES


async def test_an_unknown_declared_encoding_falls_back_without_losing_bytes() -> None:
    """A bogus ``Content-Type`` charset falls back to UTF-8, byte-exact.

    The fallback exists so a lying header cannot abort the fetch; it must not
    also cost the bytes, or the same link would be publishable under one header
    and not under another.
    """
    body = f"trojan://pw{_BAD}@node.example-host.net:443\n".encode(
        "utf-8",
        "surrogateescape",
    )
    text = await read_limited_text(
        _Response([body], encoding="totally-not-a-codec"),
        max_bytes=4096,  # type: ignore[arg-type]
    )
    assert text is not None
    assert _BAD in text


# --------------------------------------------------------------------------
# A remark is cosmetic: the config survives.
# --------------------------------------------------------------------------


def test_a_remark_with_an_undecodable_byte_is_published_anyway() -> None:
    """The link keeps its structure and only the display character is lost.

    Two ends, because the two halves of the policy are different decisions: a
    bad byte in the FRAGMENT is replaced, and the config is still published. A
    whole-config drop here would cost every config in a cp1251 source whose
    *name* is the only non-UTF-8 part.
    """
    cfg = _cfg(
        remark="DE" + _BAD, raw_link=f"trojan://pw@node.example-host.net:443#DE{_BAD}"
    )
    assert cap_remark(cfg.remark) == "DEpass�word"
    link = published_link(cfg)
    assert link is not None
    assert link.startswith("trojan://pw@node.example-host.net:443#DE")
    assert "�" in link
    # The artifact is writable UTF-8 text, which is the whole requirement here.
    link.encode("utf-8")


def test_a_clean_link_is_untouched() -> None:
    """No surrogate in, no replacement out — the cheap path stays cheap."""
    cfg = _cfg(remark="DE-01", raw_link="trojan://pw@node.example-host.net:443#DE-01")
    assert published_link(cfg) == "trojan://pw@node.example-host.net:443#DE-01"


def test_the_clash_twin_survives_a_remark_the_encoding_could_not_represent() -> None:
    """The Clash name is text, so a bad byte must not make the file unwritable.

    A remark carrying U+DCFF reaches the writer as U+FFFD (the parser
    canonicalises it), so the YAML dumps and the whole document stays valid. A
    strict encode anywhere on this path would raise and take the run's second
    artifact with it.
    """
    cfg = _cfg(
        remark=cap_remark("DE" + _BAD),
        security="tls",
        network="tcp",
        raw_link=f"trojan://pw@node.example-host.net:443#DE{_BAD}",
    )
    proxies = configs_to_clash([cfg])
    assert proxies, "the config must still be in the twin"
    text = yaml.safe_dump({"proxies": proxies}, allow_unicode=True, sort_keys=False)
    text.encode("utf-8")
    assert "DEpass�word" in text


# --------------------------------------------------------------------------
# A credential is the endpoint: the link is refused, with a reason.
# --------------------------------------------------------------------------


def test_a_credential_with_an_undecodable_byte_is_refused_with_a_reason(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Publishing it would hand subscribers a different password, so it is dropped.

    There is no third option: a text artifact cannot spell the byte, U+FFFD
    means something else, and the raw bytes are not portable. The reason is
    logged, because a silently shorter file is indistinguishable from a source
    that stopped shipping configs.
    """
    cfg = _cfg(raw_link=f"trojan://pw{_BAD}@node.example-host.net:443#DE-01")
    with caplog.at_level(logging.WARNING):
        assert published_link(cfg) is None
    assert published_link(cfg) is None, "the counting traversal must agree"
    assert "could not represent" in caplog.text
    assert "different password" in caplog.text


# --------------------------------------------------------------------------
# The two twins must agree. This is where the first version of the change was
# wrong: the refusal lived in the base64 writer, the Clash writer never asked,
# and the same config was published by one twin and withheld by the other.
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("uuid_or_password", "pw" + _BAD),
        ("sni", "x" + _BAD + "y.example-host.net"),
        ("host", "x" + _BAD + "y.example-host.net"),
        ("path", "/a" + _BAD + "b"),
        ("address", "x" + _BAD + "y.example-host.net"),
        ("alpn", "h2" + _BAD),
    ],
)
def test_both_twins_refuse_a_config_with_an_unencodable_field(
    field: str,
    value: str,
) -> None:
    """Every field a text artifact must spell is refused from BOTH twins.

    The invariant :class:`~src.parsers.base.PublishGate` documents is that a
    config one twin refuses can never be published by the other. Enforced by
    asserting BOTH answers for the same config, because a one-sided test passes
    whichever side happens to hold the rule — which is exactly how the first
    version of this policy shipped: the base64 twin logged "publishing it would
    hand subscribers a different password" while the Clash twin wrote
    ``password: "pass\\uDCFFword"`` for the same config.

    ``remark`` is not in the list: it is canonicalised at the extraction point,
    so it is always encodable, and it is the one field where losing a character
    is cosmetic.
    """
    cfg = _cfg(
        **{field: value},
        remark="DE-01",
        raw_link="trojan://pw@node.example-host.net:443#DE-01",
    )
    assert published_link(cfg) is None, "the base64 twin published it"
    assert configs_to_clash([cfg]) == [], "the Clash twin published it"


def test_a_clean_config_is_published_by_both_twins() -> None:
    """The other end: the gate must not refuse ordinary configs.

    An encoding check that fired on everything would empty both artifacts, and
    the ``min_publish_configs`` floor would then withhold the whole batch — a
    silent "no output" that looks like a source problem.
    """
    cfg = _cfg(
        remark="DE-01",
        security="tls",
        raw_link="trojan://pw@node.example-host.net:443#DE-01",
    )
    assert published_link(cfg) is not None
    assert len(configs_to_clash([cfg])) == 1


def test_the_clash_twin_refuses_even_without_a_raw_link() -> None:
    """The gate is on the CONFIG, so a hand-built one is covered too.

    ``raw_link`` is a convenience for the base64 twin; the Clash twin builds its
    entry from the fields. A test that only set ``raw_link`` would pass for the
    base64 side while the Clash side had nothing to key on.
    """
    cfg = _cfg(uuid_or_password="pw" + _BAD, raw_link="")
    assert published_link(cfg) is None
    assert configs_to_clash([cfg]) == []


def test_the_credential_refusal_survives_the_country_stamp() -> None:
    """Stamping the country first must not smuggle the link past the gate.

    ``published_link`` appends the country label before the safety check, so the
    checked string is the one that is actually written. Asserted on the stamped
    output rather than on ``raw_link``, because a check on the bare link would
    pass while the published line still carried the byte.
    """
    cfg = _cfg(
        raw_link=f"trojan://pw{_BAD}@node.example-host.net:443#DE-01",
        country="DE",
    )
    assert published_link(cfg) is None


# --------------------------------------------------------------------------
# End to end: the published base64 decodes back to the source bytes.
# --------------------------------------------------------------------------


async def test_a_link_with_a_bad_byte_still_parses_with_its_endpoint_intact() -> None:
    """End to end: read a body with a bad byte, and the link still yields a config.

    What the surrogate decode buys here is that the byte is still there when the
    decision is made, instead of a U+FFFD that reads as ordinary text. The
    endpoint survives, the port survives, the credential keeps the exact bytes,
    and the publish gate below is what decides the link's fate — so the outcome
    is a stated policy rather than silent corruption.
    """
    source = f"vless://3b2f1a44-6c5d-4e8f-9a0b-1c2d3e4f5061@node.example-host.net:443#DE{_BAD}\n"
    body = source.encode("utf-8", "surrogateescape")
    text = await read_limited_text(_Response([body]), max_bytes=4096)  # type: ignore[arg-type]
    assert text is not None

    links = find_all_links(text)
    assert len(links) == 1, "an undecodable byte must not hide the link"
    cfg = VlessParser().parse(links[0])
    assert cfg is not None, "a bad byte in a remark must not drop the link"
    assert cfg.port == 443
    assert cfg.address == "node.example-host.net"
    assert cfg.remark == "DEpass�word"

    # The published artifact is UTF-8 text and says so: the display name renders
    # as U+FFFD, exactly as it would in any client that reads the file as UTF-8.
    decoded = base64.b64decode(generate_base64([cfg])).decode("utf-8")
    assert "node.example-host.net" in decoded
    decoded.encode("utf-8")


async def test_two_configs_differing_only_in_a_raw_byte_do_not_collapse() -> None:
    """The dedup key keeps them apart, so neither is silently dropped.

    This is what the surrogate decode is really for. With ``errors="replace"``
    both passwords became the same U+FFFD text, both hashed to the same
    credential, and :func:`~src.parsers.base.Config.dedup_key` merged two
    different servers into one config — the filter stage then publishes only
    whichever arrived first, and the other disappears with no warning. The raw
    bytes are distinct, so the keys must be.
    """
    first = f"trojan://pw{chr(0xDCFF)}@node.example-host.net:443#DE-01"
    second = f"trojan://pw{chr(0xDCFE)}@node.example-host.net:443#DE-02"
    body = (f"{first}\n{second}\n").encode("utf-8", "surrogateescape")
    text = await read_limited_text(_Response([body]), max_bytes=4096)  # type: ignore[arg-type]
    assert text is not None
    configs = [TrojanParser().parse(link) for link in find_all_links(text)]
    assert all(config is not None for config in configs)
    keys = {config.dedup_key for config in configs if config is not None}
    assert len(keys) == 2, "two different passwords must not share a dedup key"
    assert len(configs) == 2


def test_a_non_utf8_credential_never_reaches_a_published_artifact() -> None:
    """Not one byte of it: the base64 output is free of the undecodable byte.

    The refusal is per config, so the sibling config on the same source must
    still be published — a source carrying one exotic link does not lose its
    whole list.
    """
    bad = _cfg(remark="DE-01", raw_link=f"trojan://pw{_BAD}@bad.example.net:443#DE-01")
    good = _cfg(
        address="good.example.net",
        remark="DE-02",
        raw_link="trojan://pw2@good.example.net:443#DE-02",
    )
    decoded = base64.b64decode(generate_base64([bad, good])).decode(
        "utf-8",
        "surrogateescape",
    )
    assert "bad.example.net" not in decoded
    assert "good.example.net" in decoded


def test_a_vmess_payload_survives_the_round_trip_unchanged() -> None:
    """vmess carries its fields base64-encoded, so the payload is already ASCII.

    The counterweight: the surrogate policy can only bite a link whose TEXT
    carries the byte, and a vmess link's text is ``base64(json)`` — pure ASCII by
    construction. Asserted so a future change to the payload encoding (a
    percent-encoded field, say) cannot quietly make every vmess credential
    subject to the encoding refusal.
    """
    import json

    payload = json.dumps(
        {
            "add": "node.example-host.net",
            "port": "443",
            "id": "3b2f1a44-6c5d-4e8f-9a0b-1c2d3e4f5061",
            "ps": "DE-01",
            "net": "tcp",
        },
    )
    link = "vmess://" + base64.b64encode(payload.encode()).decode()
    cfg = VmessParser().parse(link)
    assert cfg is not None
    assert published_link(cfg) is not None
    assert link.isascii()


def _vmess_link(payload: dict[str, object]) -> str:
    import json

    return (
        "vmess://"
        + base64.b64encode(
            json.dumps(payload).encode("utf-8", "surrogatepass"),
        ).decode()
    )


def test_two_vmess_configs_differing_only_in_a_surrogate_do_not_collapse() -> None:
    """The vmess payload route keeps its identity too.

    ``_json_str_or_none`` used to "repair" a lone surrogate by dropping it with
    ``errors="ignore"``, which is not injective: ``a\\udcffb`` and ``ab`` became
    the same SNI, so two different servers hashed to one dedup key and one of
    them was silently dropped by ``deduplicate()``. ``dedup_key`` was fixed to
    encode with ``surrogatepass``; the parser has to stop destroying the
    distinction on the way in, or the fix is undone upstream.
    """
    base = {
        "add": "node.example-host.net",
        "port": "443",
        "id": "3b2f1a44-6c5d-4e8f-9a0b-1c2d3e4f5061",
        "ps": "DE-01",
        "net": "tcp",
    }
    first = VmessParser().parse(_vmess_link({**base, "sni": "a\udcffb.example.net"}))
    second = VmessParser().parse(_vmess_link({**base, "sni": "ab.example.net"}))
    third = VmessParser().parse(_vmess_link({**base, "sni": "a\udcfe b.example.net"}))
    assert first is not None and second is not None and third is not None
    keys = {first.dedup_key, second.dedup_key, third.dedup_key}
    assert len(keys) == 3, "three different SNIs must stay three configs"
    # And the one carrying the surrogate is refused from publication, not
    # published as a mangled endpoint.
    assert published_link(first) is None
    assert published_link(second) is not None


def test_a_vmess_ps_with_a_surrogate_keeps_its_country_stamp() -> None:
    """The country suffix survives an unencodable ``ps``.

    The suffix is the label the fast-track reparse depends on. The stamping code
    re-reads the payload and re-encodes it with ``ensure_ascii=False``, which
    raised ``UnicodeEncodeError`` — a ``ValueError`` subclass, so the surrounding
    handler swallowed it and returned the link with **no** suffix. Silent: the
    link still published, and the country label vanished with it.

    The name deliberately carries no country word, so the stamp is really added
    (``detect_country`` on a name like "Berlin" short-circuits the whole block
    and would make this test pass for the wrong reason).
    """
    link = _vmess_link(
        {
            "add": "node.example-host.net",
            "port": "443",
            "id": "3b2f1a44-6c5d-4e8f-9a0b-1c2d3e4f5061",
            "ps": "Fast\udcff",
            "net": "tcp",
        },
    )
    cfg = VmessParser().parse(link)
    assert cfg is not None
    cfg.country = "DE"
    stamped = published_link(cfg, warn=False)
    assert stamped is not None
    payload = json.loads(
        base64.b64decode(stamped[len("vmess://") :].split("?")[0]).decode("utf-8"),
    )
    assert payload["ps"] == "Fast�-DE", f"country label lost: {payload['ps']!r}"


def test_a_plain_shadowsocks_password_with_the_byte_is_refused() -> None:
    """The plain ``ss://`` format takes arbitrary bytes, so it is the real case.

    SIP002 percent-encodes the userinfo and vmess is base64, so a raw undecodable
    byte in a *credential* essentially only arrives through the plain shadowsocks
    form (or a panel that forgot to encode). Pinned from the parser down to the
    publish gate, because that is the one end-to-end shape that reaches it.
    """
    link = f"ss://aes-256-gcm:{_BAD}@node.example-host.net:443#DE-01"
    cfg = ShadowsocksParser().parse(link)
    assert cfg is not None, "the parser must still read it"
    assert cfg.uuid_or_password == _BAD, "the parsed credential keeps the bytes"
    assert published_link(cfg) is None


# --------------------------------------------------------------------------
# The probe: a surrogate credential must not kill the run.
# --------------------------------------------------------------------------


def test_the_proxy_rotation_key_survives_an_undecodable_credential() -> None:
    """The rotation cache key is a hash input, so it can never be the crash.

    ``f"{address}:{port}:{credential}".encode()`` raised ``UnicodeEncodeError`` on
    a lone surrogate, taking the whole liveness stage down over one config. Both
    ends: no raise, and two configs whose credentials differ only in the raw byte
    still rotate differently (so the key is not collapsed into one value).
    """
    urls = ["socks5://a:1080", "socks5://b:1080", "socks5://c:1080"]
    first = _cfg(uuid_or_password=_BAD)
    second = _cfg(uuid_or_password="pass" + chr(0xDCFE) + "word")
    assert _rotated_proxy_urls_for_config(
        first, urls
    ) != _rotated_proxy_urls_for_config(
        second,
        urls,
    )
    # Deterministic, and a full rotation rather than a reordering.
    assert _rotated_proxy_urls_for_config(
        first, urls
    ) == _rotated_proxy_urls_for_config(
        first,
        urls,
    )
    assert sorted(_rotated_proxy_urls_for_config(first, urls)) == sorted(urls)
