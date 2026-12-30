"""Tests for subscription parsing of compressed (zlib/gzip/raw-deflate) payloads.

The decompressor tries several wrappers; a regression that silently killed the
zlib/raw-deflate candidates (passing an unsupported ``max_length`` kwarg that
``zlib.decompress`` rejects) must stay red, so each flavour is covered here.

The decompression cap is a memory guard, so the tests that cover it must
themselves be bounded: they lower the cap and feed a small real bomb, never a
32 MiB buffer, which is what used to make this module MemoryError under a
memory-loaded suite. ``_MEMORY_BUDGET_BYTES`` keeps that honest.
"""

import base64
import contextlib
import gc
import gzip
import tracemalloc
import zlib
from collections.abc import Iterator

import pytest

from src.parsers.base import find_all_links
from src.parsers.subscription import (
    _DECOMPRESS_CHUNK_BYTES,
    SubscriptionParser,
    _stream_decompress,
)

#: Stand-in for the shipped 32 MiB cap, so the drop-on-oversize invariant can be
#: proven without a 32 MiB buffer. What is under test is "output past the cap is
#: refused", not "32 MiB is a magic number" — the real value is asserted
#: separately in :func:`test_production_cap_is_still_32_mib`.
_TEST_CAP_BYTES = 256 * 1024

#: Peak traced allocation one bounded drop may take. The measured peak of the
#: test below is ~0.5 MiB; the 32 MiB-bomb version of this test peaked at
#: ~267 MiB. Generous enough to absorb interpreter and coverage noise, far
#: below the bomb it replaces: reintroducing a huge buffer now fails the test
#: instead of MemoryError-ing somewhere else in a memory-loaded suite.
_MEMORY_BUDGET_BYTES = 8 * 1024 * 1024


@contextlib.contextmanager
def _peak_allocations(holder: list[int]) -> Iterator[None]:
    """Record the peak traced allocation of the block into *holder*, in bytes.

    ``tracemalloc`` is the only lever that sees the *intermediate* buffers a
    decompressor builds while expanding a stream. ``sys.getsizeof`` misses
    them, and missing them is precisely what let a 32 MiB bomb into the suite.
    Tracing already running (something outside the test started it) is left on.
    """
    outer = tracemalloc.is_tracing()
    if not outer:
        tracemalloc.start()
    tracemalloc.reset_peak()
    try:
        yield
    finally:
        holder.append(tracemalloc.get_traced_memory()[1])
        if not outer:
            tracemalloc.stop()


def _b64(payload: bytes | str) -> str:
    # Text is accepted too: the nested-wrapper cases base64 a base64 STRING.
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    return base64.b64encode(payload).decode()


def _raw_deflate(payload: bytes) -> bytes:
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    return co.compress(payload) + co.flush()


_SAMPLE = "vless://u@1.2.3.4:443?type=tcp#A\nvmess://eyJ9@5.6.7.8:443#B\n"


def test_plain_text_subscription() -> None:
    assert len(SubscriptionParser().parse_subscription(_SAMPLE)) == 2


def test_subscription_scheme_prefix_stripped() -> None:
    assert len(SubscriptionParser().parse_subscription("subscription:" + _SAMPLE)) == 2


def test_zlib_wrapped_subscription() -> None:
    assert (
        len(
            SubscriptionParser().parse_subscription(
                _b64(zlib.compress(_SAMPLE.encode()))
            )
        )
        == 2
    )


def test_gzip_wrapped_subscription() -> None:
    assert (
        len(
            SubscriptionParser().parse_subscription(
                _b64(gzip.compress(_SAMPLE.encode()))
            )
        )
        == 2
    )


def test_raw_deflate_wrapped_subscription() -> None:
    assert (
        len(
            SubscriptionParser().parse_subscription(
                _b64(_raw_deflate(_SAMPLE.encode()))
            )
        )
        == 2
    )


def test_empty_subscription_yields_no_links() -> None:
    assert SubscriptionParser().parse_subscription("") == []
    assert SubscriptionParser().parse_subscription(None) == []


def test_percent_encoded_base64_padding_still_decodes() -> None:
    """``%3D`` padding must not cost the whole subscription.

    The single-link decoder in base.py unquotes the payload before decoding;
    the subscription decoder used to decode strictly and lost the entire blob
    when the padding was percent-encoded.
    """
    links = [
        "vless://u@real-server.net:443?type=tcp#A",
        "trojan://secret@real-server.net:443#CD",
    ]
    blob = base64.b64encode("\n".join(links).encode()).decode("ascii")
    assert blob.endswith("==")  # the sample must actually carry padding
    quoted = blob[:-2] + "%3D%3D"

    parser = SubscriptionParser()
    assert parser.is_subscription(quoted) is True
    assert parser.parse_subscription(quoted) == links


def _oversized_bomb_blob() -> str:
    """base64 of a real zlib stream whose output outgrows the test cap.

    Sized past ``_TEST_CAP_BYTES`` by a full decompress chunk, so the reader is
    still mid-accumulation — with an unconsumed tail to re-feed — when the cap
    check fires. Zeros keep the compressed form a few hundred bytes.
    """
    return _b64(zlib.compress(b"\x00" * (_TEST_CAP_BYTES + _DECOMPRESS_CHUNK_BYTES)))


def test_oversized_decompress_is_dropped_not_crashing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A zlib stream whose output exceeds the safety cap must not raise out of
    # parse_subscription; the oversized candidate is dropped and we fall back
    # to plain-text decoding (which yields no links here).
    # The cap is lowered instead of allocating past it. The production
    # invariant is "output past the cap is refused", and a genuine >32 MiB
    # buffer proved it only the expensive way: that test peaked at ~267 MiB and
    # MemoryError-ed whenever the suite ran memory-loaded. _TEST_CAP_BYTES is
    # deliberately LARGER than the real chunk size, so the real inflate call
    # still spans several chunks against a shrinking budget and trips the
    # ``len(chunk) > remaining`` check mid-accumulation — not one instant
    # refusal, and not a fake decompressor standing in for zlib.
    monkeypatch.setattr(
        "src.parsers.subscription._MAX_DECOMPRESSED_BYTES", _TEST_CAP_BYTES
    )
    peaks: list[int] = []
    with _peak_allocations(peaks):
        blob = _oversized_bomb_blob()
        links = SubscriptionParser().parse_subscription(blob)

    # Dropped outright: no crash, and no partial data leaking through the
    # dropped candidate or the plain-text fallback (the payload is NUL bytes).
    assert links == []
    assert peaks[0] <= _MEMORY_BUDGET_BYTES, f"peak {peaks[0]} B over budget"


def test_oversized_decompress_is_gc_stable_across_repeats(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Repeatedly dropping an oversized candidate must leave nothing behind.

    A leak on this path would only surface as a MemoryError minutes into a
    memory-loaded suite run, long after the test that caused it, so repeat the
    drop and compare traced peaks across iterations rather than trusting a
    single run. The bomb is built once: the point is the steady state of the
    parse, not the fixture.
    """
    monkeypatch.setattr(
        "src.parsers.subscription._MAX_DECOMPRESSED_BYTES", _TEST_CAP_BYTES
    )
    blob = _oversized_bomb_blob()

    peaks: list[int] = []
    for _ in range(8):
        gc.collect()
        with _peak_allocations(peaks):
            assert SubscriptionParser().parse_subscription(blob) == []
        gc.collect()

    assert max(peaks) <= _MEMORY_BUDGET_BYTES, f"peaks {peaks} over budget"
    # Iteration 1 may absorb lazy imports; a real leak scales with the count, so
    # 8 repeats of one is ~8x. A 2x band separates "warm-up" from "leaking".
    assert max(peaks[1:]) <= peaks[0] * 2, f"peak grew across repeats: {peaks}"


def test_decompress_never_requests_unbounded_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The reader must always hand the inflate call a bounded ``max_length``.

    This is the memory contract itself, and it is what keeps the guard above
    honest. The fake can only ever materialise ``max_length`` bytes, so it stays
    cheap — but it takes ``max_length`` as an OPTIONAL argument, so a reader
    that regressed to ``decompress(data)`` hits the trip-wire and fails loudly
    instead of quietly asking zlib for an unbounded expansion.
    """
    limits: list[int] = []

    class _BoundedDec:
        eof = False
        unconsumed_tail = b""

        def decompress(self, _data: bytes, max_length: int = -1) -> bytes:
            # zlib treats max_length=0 as "expand without limit", and -1 is
            # this fake's stand-in for an omitted argument. One assert covers
            # both: any unbounded request trips the trip-wire.
            assert max_length > 0, "unbounded decompress() request"
            limits.append(max_length)
            return b"\x00" * max_length

    monkeypatch.setattr("src.parsers.subscription._MAX_DECOMPRESSED_BYTES", 128)
    monkeypatch.setattr(
        "src.parsers.subscription.zlib.decompressobj",
        lambda _wbits: _BoundedDec(),
    )
    with pytest.raises(ValueError):
        _stream_decompress(b"compressed", 15)

    # The peek is cap+1 — the smallest request that can still prove overflow.
    assert limits, "the bounded decompress path never ran"
    assert max(limits) <= 129, f"requested more than the cap: {limits}"


def test_production_cap_is_still_32_mib() -> None:
    """The shipped cap the tests above monkeypatch away is still 32 MiB.

    Asserted as a constant rather than by feeding 32 MiB through the reader:
    the overflow guard is fully covered by the lowered-cap tests, and this is
    the part that cannot be proven without the allocation they exist to avoid.
    """
    from src.parsers.subscription import _MAX_DECOMPRESSED_BYTES

    assert _MAX_DECOMPRESSED_BYTES == 32 * 1024 * 1024
    # A chunk at or under the cap is what keeps the reader's request bounded.
    assert 0 < _DECOMPRESS_CHUNK_BYTES <= _MAX_DECOMPRESSED_BYTES


def test_decompression_rejects_output_before_flush(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b"x" * 4096
    monkeypatch.setattr("src.parsers.subscription._MAX_DECOMPRESSED_BYTES", 128)
    with pytest.raises(ValueError):
        _stream_decompress(zlib.compress(payload), 15)


def test_decompression_fallback_checks_bounded_flush(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Dec:
        def decompress(self, _data: bytes, _limit: int) -> bytes:
            return b"ok"

        def flush(self, _length: int) -> bytes:
            return b""

    monkeypatch.setattr(
        "src.parsers.subscription.zlib.decompressobj",
        lambda _wbits: _Dec(),
    )
    assert _stream_decompress(b"compressed", 15) == b"ok"


def test_decompression_rejects_idle_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Dec:
        eof = False
        unconsumed_tail = b""

        def decompress(self, _data: bytes, _limit: int) -> bytes:
            return b""

    monkeypatch.setattr(
        "src.parsers.subscription.zlib.decompressobj",
        lambda _wbits: _Dec(),
    )
    with pytest.raises(ValueError):
        _stream_decompress(b"compressed", 15)


# --- nested base64 wrappers -------------------------------------------------


def test_double_base64_wrapped_subscription() -> None:
    """base64(base64(links)) must decode, not report an empty subscription.

    Providers hand out an HTTP body that is base64, whose decoded content is
    ANOTHER base64 subscription. A single decode produced bytes with no links
    and the whole subscription was lost.
    """
    links = [
        "vless://11111111-1111-4111-8111-111111111111@real-server.net:443#DE-01",
        "trojan://secret@real-server.net:443#FR-01",
    ]
    inner = _b64("\n".join(links).encode("utf-8").replace(b"=", b""))
    outer = _b64(inner)
    parser = SubscriptionParser()
    assert parser.is_subscription(outer) is True
    assert parser.parse_subscription(outer) == links


@pytest.mark.parametrize("wrapper", ["zlib", "gzip", "deflate"])
def test_nested_base64_around_a_compressed_body(wrapper: str) -> None:
    """The extra layer also works around a compressed body."""
    payload = _SAMPLE.encode("utf-8")
    if wrapper == "zlib":
        compressed = zlib.compress(payload)
    elif wrapper == "gzip":
        compressed = gzip.compress(payload)
    else:
        compressed = _raw_deflate(payload)
    blob = _b64(_b64(compressed))
    assert SubscriptionParser().parse_subscription(blob) == find_all_links(_SAMPLE)


def test_nested_base64_recursion_is_bounded() -> None:
    """Only ONE extra layer is unwrapped, so nesting cannot run away.

    The bound is what keeps a crafted blob from nesting indefinitely; the blob
    below is genuine base64 all the way down and needs a third unwrap.
    """
    from src.parsers.subscription import _MAX_EXTRA_B64_LAYERS, _links_from_layers

    assert _MAX_EXTRA_B64_LAYERS == 1
    deep = _b64(_b64(_b64(_SAMPLE.encode("utf-8"))))
    assert _links_from_layers(deep, 0) == []


# ===========================================================================
# A base64 body behind a plain-text wrapper
# ===========================================================================


def test_comment_line_before_the_blob_does_not_lose_the_subscription() -> None:
    """A comment line made the strict decode fail and dropped the whole body.

    Repro: ``parse_subscription("# my sub\\n" + blob)`` returned ``[]`` — the
    strict base64 decode rejected the mixed text and the plain-text fallback
    found no proxy scheme, so the source silently contributed zero configs.
    """
    blob = _b64(_SAMPLE.encode("utf-8"))
    parser = SubscriptionParser()
    assert parser.parse_subscription(f"# my subscription\n{blob}") == find_all_links(
        _SAMPLE
    )
    assert parser.is_subscription(f"# my subscription\n{blob}") is True


def test_markdown_fence_around_the_blob_is_unwrapped() -> None:
    blob = _b64(_SAMPLE.encode("utf-8"))
    fenced = f"```\n{blob}\n```"
    assert SubscriptionParser().parse_subscription(fenced) == find_all_links(_SAMPLE)


def test_wrapped_blob_split_over_several_lines() -> None:
    """Providers wrap the body at 76 characters; the run is joined first."""
    blob = _b64(_SAMPLE.encode("utf-8"))
    wrapped = "\n".join(blob[i : i + 40] for i in range(0, len(blob), 40))
    assert SubscriptionParser().parse_subscription(wrapped) == find_all_links(_SAMPLE)


def test_mixed_body_keeps_the_plain_links_and_the_blob() -> None:
    """A body holding both kinds used to keep only the plain links."""
    plain = "vless://11111111-1111-4111-8111-111111111111@plain.example:443#P"
    blob = _b64(_SAMPLE.encode("utf-8"))
    result = SubscriptionParser().parse_subscription(f"{plain}\n{blob}")
    assert plain in result
    assert set(find_all_links(_SAMPLE)).issubset(set(result))
    # The blob's links are not repeated.
    assert len(result) == len(set(result))


def test_a_short_word_is_not_probed_as_base64() -> None:
    """The run floor keeps ordinary prose out of the decoder."""
    text = "see https://t.me/channel for updates\nabc"
    assert SubscriptionParser().parse_subscription(text) == []


def test_plain_link_text_is_not_re_decoded() -> None:
    """A single proxy link is still not a subscription and must survive."""
    link = "vless://11111111-1111-4111-8111-111111111111@real-server.net:443#DE-01"
    parser = SubscriptionParser()
    assert parser.is_subscription(link) is False
    assert parser.parse_subscription(link) == [link]


def test_subscription_parser_is_total_on_non_str_input() -> None:
    """Non-str blobs must degrade to []/False, not raise.

    Repro: ``parse_subscription(123)`` raised ``AttributeError`` via
    ``data.strip()``; ``is_subscription(b'abc')`` raised ``TypeError``.
    Untrusted source data must fail closed.
    """
    parser = SubscriptionParser()
    for bad in (123, b"abc", ["a"], {"a": 1}, 3.14):
        assert parser.parse_subscription(bad) is not None  # type: ignore[arg-type]
        assert parser.parse_subscription(bad) == []  # type: ignore[arg-type]
        assert parser.is_subscription(bad) is False  # type: ignore[arg-type]
