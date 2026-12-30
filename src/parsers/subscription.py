"""Subscription parser — decodes base64 subscription blobs into proxy links.

A *subscription* is NOT a single proxy link. It is a base64-encoded text
file containing multiple proxy links, one per line::

    subscription:BASE64_DATA
    BASE64_DATA            (raw blob, no scheme prefix — most common)

``SubscriptionParser`` does **not** extend :class:`BaseParser` because it
does not parse a single link into a :class:`Config`. Instead it decodes
the blob (handling optional zlib/gzip compression and one nested base64
layer) and returns a list of individual proxy link strings, which are then
handled by the protocol-specific parsers (vmess/vless/trojan/ss).
"""

from __future__ import annotations

import base64
import contextlib
import re
import zlib
from urllib.parse import unquote

from src.parsers.base import find_all_links

# Schemes that mark a single proxy link (not a subscription blob).
# Kept in sync with PROTOCOL_PATTERN in base.py.
_PROXY_SCHEMES: tuple[str, ...] = (
    "vmess://",
    "vless://",
    "trojan://",
    "ss://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "shadowtls://",
    "anytls://",
    "wireguard://",
)

_B64_NOISE_RE = re.compile(
    r"[\s\ufeff\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060]+"
)

#: Bound decompressed output so a malicious/crafted blob cannot OOM the
#: process. Subscription payloads are tiny; 32 MiB is far beyond any legit use.
_MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024
_DECOMPRESS_CHUNK_BYTES = 64 * 1024

#: How many EXTRA base64 layers are unwrapped. Providers double-wrap: an HTTP
#: body is base64, and its decoded content is ANOTHER base64 (optionally
#: gzipped) subscription — decoding once yielded bytes that hold no links and
#: the whole subscription was lost. One extra layer covers the wrapper forms
#: seen in the wild; the bound keeps a crafted blob from nesting forever (each
#: layer also shrinks, and a non-base64 layer is rejected outright by the
#: strict decode).
_MAX_EXTRA_B64_LAYERS = 1


def _b64_to_bytes(data: str | None) -> bytes | None:
    """Best-effort base64 (incl. URL-safe, padded) decode to raw bytes."""
    # Percent-encoding is normalized before decoding (most visibly the
    # padding: "…fQ%3D%3D"), exactly like safe_b64decode in base.py handles
    # it.  Without this a percent-encoded padding made the strict decode
    # reject the WHOLE subscription, while the same body decoded fine as a
    # single link.  unquote() is safe here: the base64 alphabet contains no
    # "%", and unlike unquote_plus it does not turn "+" into a space.
    if data is None:
        return b""
    try:
        text = unquote(data)
    except Exception:
        return b""
    cleaned = _B64_NOISE_RE.sub("", text).replace("-", "+").replace("_", "/")
    padding = 4 - (len(cleaned) % 4)
    if padding != 4:
        cleaned += "=" * padding
    try:
        # validate=True rejects anything outside the base64 alphabet, so a
        # plain-text payload (links, not base64) is refused here and falls
        # through to the plain-text decode instead of yielding garbage bytes.
        return base64.b64decode(cleaned, validate=True)
    except Exception:
        return None


def _stream_decompress(raw: bytes, wbits: int) -> bytes:
    """Decompress with :class:`zlib.decompressobj`, capped at the safety limit."""
    out = bytearray()
    dec = zlib.decompressobj(wbits)
    data = raw
    idle = 0
    if not hasattr(dec, "eof"):
        remaining = _MAX_DECOMPRESSED_BYTES
        chunk = dec.decompress(data, min(_DECOMPRESS_CHUNK_BYTES, remaining + 1))
        if len(chunk) > remaining:
            raise ValueError
        out.extend(chunk)
        tail = dec.flush(1)
        if len(tail) > _MAX_DECOMPRESSED_BYTES - len(out):
            raise ValueError
        out.extend(tail)
        return bytes(out)
    while not dec.eof:
        remaining = _MAX_DECOMPRESSED_BYTES - len(out)
        if remaining < 0:
            raise ValueError
        previous = data
        chunk = dec.decompress(
            data,
            min(_DECOMPRESS_CHUNK_BYTES, remaining + 1),
        )
        data = dec.unconsumed_tail
        if len(chunk) > remaining:
            raise ValueError
        out.extend(chunk)
        if chunk or data != previous:
            idle = 0
        else:
            idle += 1
            if idle > 1:
                raise ValueError
    return bytes(out)


def _decompress_candidates(raw: bytes) -> list[bytes]:
    """Return ``raw`` plus gzip/zlib/raw-deflate decompressions, in order.

    Subscription payloads arrive in several wrapper flavours (plain, zlib,
    raw deflate, gzip). Trying each in turn avoids silently dropping a
    whole compressed subscription as "no links". Output is capped so a
    crafted payload cannot OOM the process: decompression is streamed with
    ``decompressobj(max_length=...)`` and aborts past the limit.
    """
    candidates: list[bytes] = [raw]
    for wbits in (15, -15, 31):  # zlib header, raw deflate, gzip
        with contextlib.suppress(Exception):
            candidates.append(_stream_decompress(raw, wbits))
    return candidates


def _links_from_bytes(raw: bytes) -> list[str]:
    """Decode (and, if needed, decompress) bytes, returning any proxy links."""
    best: list[str] = []
    for candidate in _decompress_candidates(raw):
        # ``surrogateescape``, not ``replace``: one stray non-utf-8 byte (a
        # latin-1 remark byte is enough) must not abort the candidate, but a
        # byte in a CREDENTIAL must not become U+FFFD either — that is ordinary
        # text, so the pipeline published a config whose password no client can
        # ever send. The surrogate is the pipeline's proof that the source byte
        # was undecodable, and publish_gate refuses such a config from both
        # output twins (this is the same contract the HTTP reader keeps).
        # find_all_links() below is still the real gate — garbage that decodes
        # simply yields no links. Keep the candidate with the most links: a
        # single false positive in raw must not shadow a hundred real links in
        # gzip.
        text = candidate.decode("utf-8", errors="surrogateescape")
        links = find_all_links(text)
        if len(links) > len(best):
            best = links
    return best


def _dedup_links(links: list[str]) -> list[str]:
    """Drop repeated links, keeping first-seen order.

    A mixed body that carries both plain links and a blob holding the same
    links would otherwise return every config twice, and the later dedup stages
    exist to remove exactly this kind of duplication.
    """
    seen: dict[str, None] = {}
    for link in links:
        seen.setdefault(link, None)
    return list(seen)


#: A line that could belong to a base64 body: nothing but the alphabet (plus
#: the URL-safe spellings and padding) once surrounding whitespace is gone.
_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
#: Shortest run worth decoding. Real subscriptions are far longer; the floor
#: keeps a stray word such as ``abcd`` from being probed as base64.
_MIN_B64_RUN_CHARS = 16


def _base64_chunks(text: str) -> list[str]:
    """Yield the base64-looking runs a plain-text wrapper left behind.

    A subscription body is preceded by a comment line, wrapped in a markdown
    fence or published next to a channel URL often enough that treating any
    deviation from "the whole body is base64" as "no links" silently dropped
    the entire source: the strict decode rejects the mixed text, the plain-text
    fallback finds no proxy scheme, and the fetch stage reports zero configs
    with no error. Grouping consecutive base64 lines recovers the blob while a
    line that cannot be base64 (a link, a comment, a fence) ends the run and is
    never decoded as part of it.
    """
    chunks: list[str] = []
    run: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if _B64_LINE_RE.match(stripped) and len(stripped) >= _MIN_B64_RUN_CHARS:
            run.append(stripped)
            continue
        if run:
            chunks.append("".join(run))
            run = []
    if run:
        chunks.append("".join(run))
    return chunks


def _links_from_layers(text: str, depth: int) -> list[str]:
    """Decode *text* as base64 and return any proxy links, unwrapping nesting.

    Providers hand out a base64 body whose content is itself a base64 (and/or
    gzip-wrapped) subscription. A single decode therefore produced bytes with no
    links and the entire subscription was reported as empty, so one extra
    layer is unwrapped — bounded by :data:`_MAX_EXTRA_B64_LAYERS` so a crafted
    blob cannot nest indefinitely.
    """
    raw = _b64_to_bytes(text)
    if not raw:
        return []
    links = _links_from_bytes(raw)
    if links or depth >= _MAX_EXTRA_B64_LAYERS:
        return links
    # Nothing found in this layer: the payload may be one more base64 wrapper
    # (the decoded text is pure base64, so find_all_links saw nothing). Use
    # replacement decoding so a stray non-utf-8 byte cannot abort the probe.
    return _links_from_layers(raw.decode("utf-8", errors="replace"), depth + 1)


class SubscriptionParser:
    """Decode base64 (optionally compressed) subscription blobs into links."""

    def parse_subscription(self, data: str | None) -> list[str]:
        """Decode a subscription blob and return individual proxy links.

        Strategy:

        1. Strip an optional ``subscription:`` scheme prefix.
        2. Base64-decode the input to raw bytes (twice, for a double-wrapped
           body — see :func:`_links_from_layers`).
        3. Try the raw bytes and gzip/zlib/raw-deflate decompressions; the
           first candidate that decodes to text containing proxy links wins.
        4. If decoding yields nothing, treat the input as plain text
           containing proxy links directly.

        Args:
            data: Raw subscription content — base64 (possibly compressed or
                   double-wrapped) or plain text holding one or more proxy
                   links.

        Returns:
            List of proxy link strings (``vmess://``, ``vless://``,
            ``trojan://``, ``ss://``). Empty list if none found.
        """
        if not isinstance(data, str) or not data.strip():
            return []

        text = data.strip()

        # Strip optional "subscription:" scheme prefix.
        if text.lower().startswith("subscription:"):
            text = text[len("subscription:") :].strip()
            if not text:
                return []

        # 1. Base64 decode → try raw + each decompression for proxy links.
        links = _links_from_layers(text, 0)
        if links:
            return links

        # 2. Plain text holding at least one base64 blob: a comment line, a
        #    markdown fence or a channel URL around the body used to make the
        #    strict decode fail and take the whole subscription with it. Decode
        #    each blob and keep whatever it yields.
        decoded: list[str] = []
        for chunk in _base64_chunks(text):
            decoded.extend(_links_from_layers(chunk, 0))
        if decoded:
            # A mixed body's plain links matter too: dropping them because the
            # blob decoded successfully would lose half the source. They come
            # first because that is the order they appear in the body.
            return _dedup_links(find_all_links(text) + decoded)

        # 3. Fall back: input may already be plain text with proxy links.
        return find_all_links(text)

    def is_subscription(self, data: str | None) -> bool:
        """Detect whether a blob is likely a base64 subscription.

        A subscription blob starts with *non-scheme* characters (i.e. it
        is base64, not a direct proxy link) and decodes (possibly after
        decompression) to text containing proxy schemes.

        Args:
            data: Raw input string to inspect.

        Returns:
            ``True`` if the data looks like a base64 subscription blob
            (or plain text holding multiple proxy links without a leading
            scheme).
        """
        if not isinstance(data, str) or not data.strip():
            return False

        text = data.strip()
        lowered = text.lower()

        # A single proxy link is not a subscription.
        if lowered.startswith(_PROXY_SCHEMES):
            return False

        # Strip optional "subscription:" prefix before decoding.
        if lowered.startswith("subscription:"):
            text = text[len("subscription:") :].strip()
            if not text:
                return False

        # If base64-decoding (incl. decompression and one nested base64 layer)
        # reveals proxy links, treat as subscription.
        if _links_from_layers(text, 0):
            return True

        # The body may be a base64 blob behind a comment line or a fence; the
        # same recovery parse_subscription applies decides this too, so the
        # detector never disagrees with the parser that would handle the input.
        if any(_links_from_layers(chunk, 0) for chunk in _base64_chunks(text)):
            return True

        # Last resort: plain text with multiple proxy links and no
        # leading scheme — also treat as a subscription-style blob.
        return len(find_all_links(text)) > 1
