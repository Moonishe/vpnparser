"""HTTP body-reading helpers shared by the fetchers.

Both fetch paths pull text from hosts the pipeline does not control: the
``url-list`` sources point at arbitrary URLs, and even the trusted raw hosts can
serve a file far larger than anything worth parsing. Reading such a body with
``response.text`` buffers and decodes all of it before any limit can be
checked, so a single oversized (or slow-drip, endless) response is enough to
exhaust memory. Streaming with a byte budget is the only way to bound that.
"""

from __future__ import annotations

import codecs
from collections.abc import Mapping

import httpx

_READ_CHUNK_BYTES = 64 * 1024


def response_content_length(response: httpx.Response) -> int | None:
    headers: Mapping[str, str] | None = getattr(response, "headers", None)
    if headers is None:
        return None
    value = headers.get("Content-Length")
    if value is None:
        value = headers.get("content-length")
    if value is None:
        return None
    try:
        length = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return length if length >= 0 else None


async def read_limited_text(
    response: httpx.Response,
    *,
    max_bytes: int,
) -> str | None:
    """Read an open streaming response, giving up past ``max_bytes``.

    The budget is enforced per chunk, so the read stops as soon as the limit is
    crossed instead of after the whole body has arrived.

    Args:
        response: Streaming :class:`httpx.Response` whose body is not read yet.
        max_bytes: Byte budget for the body.

    Returns:
        The decoded body, or ``None`` when the budget was exceeded (the caller
        discards the response and logs it).
    """
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool):
        return None
    if max_bytes < 0:
        return None
    declared = response_content_length(response)
    if declared is not None and declared > max_bytes:
        return None
    encoding = response.encoding or "utf-8"
    # ``codecs.lookup`` succeeds for NON-TEXT codecs as well: ``zlib`` and
    # ``bz2`` resolve to transforms, and asking one for an incremental decoder
    # raises AssertionError — not LookupError, which is all the old guard
    # caught. A server answering ``charset=zlib`` therefore aborted the whole
    # read instead of falling back. Constructing the decoder is the only check
    # that covers every codec the registry advertises.
    try:
        decoder = codecs.getincrementaldecoder(encoding)(errors="surrogateescape")
    except (LookupError, TypeError, AssertionError, ValueError):
        encoding = "utf-8"
        decoder = codecs.getincrementaldecoder(encoding)(errors="surrogateescape")
    # ``surrogateescape``, not ``replace``: a character the declared encoding
    # cannot represent becomes U+DC80-U+DCFF, which is the pipeline's proof that
    # the source byte was not really decodable. ``replace`` destroyed that proof,
    # turning every such byte into U+FFFD — a character that reads as ordinary
    # text, so the difference between "the source is UTF-8 and this is a name"
    # and "the source is cp1251 and this is a different password" was invisible
    # by the time anything could decide about it. What the pipeline then does
    # with the character is one policy, in one place:
    # :func:`~src.parsers.base.publish_gate` refuses the config from both output
    # twins, and a display name drops it to U+FFFD
    # (:func:`~src.parsers.base._normalize_remark`).
    parts: list[str] = []
    total = 0
    try:
        chunks = response.aiter_bytes(chunk_size=_READ_CHUNK_BYTES)
    except TypeError:
        chunks = response.aiter_bytes()
    async for chunk in chunks:
        total += len(chunk)
        if total > max_bytes:
            return None
        parts.append(decoder.decode(chunk))
    # ``final=True`` flushes the decoder's buffered tail, and a TRUNCATED
    # multibyte sequence raises UnicodeDecodeError there — ``surrogateescape``
    # only covers whole undecodable bytes, not the odd byte count a cut-off
    # utf-16/utf-32 body leaves behind. The body had already been read inside
    # the budget, so losing it to an exception discarded a usable prefix over
    # the last two bytes; the tail is emitted escaped instead.
    try:
        parts.append(decoder.decode(b"", final=True))
    except UnicodeDecodeError:
        parts.append(decoder.decode(b"", final=False))
    return "".join(parts)
