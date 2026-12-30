"""Tests for the shared HTTP body-reading helper (src.utils.http)."""

from __future__ import annotations

from collections.abc import AsyncIterator

from src.utils.http import read_limited_text, response_content_length


class _FakeResponse:
    """Minimal streaming response: chunked body plus a fixed encoding."""

    def __init__(
        self,
        chunks: list[bytes],
        encoding: str | None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._chunks = chunks
        self.encoding = encoding
        self.headers = headers or {}

    async def aiter_bytes(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk


async def test_read_limited_text_decodes_within_budget() -> None:
    response = _FakeResponse([b"hel", b"lo"], encoding=None)
    assert await read_limited_text(response, max_bytes=100) == "hello"


async def test_read_limited_text_returns_none_over_budget() -> None:
    """The read stops as soon as the budget is crossed, not after the body."""
    response = _FakeResponse([b"abc", b"def"], encoding="utf-8")
    assert await read_limited_text(response, max_bytes=4) is None


async def test_read_limited_text_unknown_encoding_falls_back_to_utf8() -> None:
    """A bogus codec name from the response headers must not lose the body."""
    response = _FakeResponse(["héllo".encode()], encoding="not-a-codec")
    assert await read_limited_text(response, max_bytes=100) == "héllo"


async def test_read_limited_text_rejects_declared_oversize_before_reading() -> None:
    started = False

    class _Response(_FakeResponse):
        async def aiter_bytes(self, chunk_size: int = 1):
            nonlocal started
            started = True
            yield b"body"

    response = _Response([b"body"], encoding="utf-8", headers={"Content-Length": "5"})
    assert await read_limited_text(response, max_bytes=4) is None
    assert started is False


async def test_read_limited_text_uses_bounded_chunks() -> None:
    sizes: list[int] = []

    class _Response(_FakeResponse):
        async def aiter_bytes(self, chunk_size: int = 1):
            sizes.append(chunk_size)
            yield b"ok"

    response = _Response([b"ok"], encoding="utf-8")
    assert await read_limited_text(response, max_bytes=10) == "ok"
    assert sizes == [64 * 1024]


async def test_read_limited_text_rejects_negative_budget() -> None:
    response = _FakeResponse([b"body"], encoding="utf-8")
    assert await read_limited_text(response, max_bytes=-1) is None


async def test_read_limited_text_ignores_invalid_content_length() -> None:
    response = _FakeResponse(
        [b"body"],
        encoding="utf-8",
        headers={"Content-Length": "invalid"},
    )
    assert await read_limited_text(response, max_bytes=4) == "body"


def test_response_content_length_accepts_exact_and_lowercase_headers() -> None:
    assert (
        response_content_length(_FakeResponse([], None, {"Content-Length": "4"})) == 4
    )
    assert (
        response_content_length(_FakeResponse([], None, {"content-length": " 5 "})) == 5
    )
    assert (
        response_content_length(_FakeResponse([], None, {"Content-Length": "-1"}))
        is None
    )
    assert response_content_length(_FakeResponse([], None, {})) is None


async def test_read_limited_text_allows_exact_budget_and_empty_body() -> None:
    exact = _FakeResponse([b"1234"], encoding="utf-8")
    assert await read_limited_text(exact, max_bytes=4) == "1234"
    empty = _FakeResponse([], encoding=None)
    assert await read_limited_text(empty, max_bytes=4) == ""


async def test_read_limited_text_rejects_bool_budget() -> None:
    response = _FakeResponse([b"body"], encoding="utf-8")
    assert await read_limited_text(response, max_bytes=True) is None  # type: ignore[arg-type]
    assert await read_limited_text(response, max_bytes=False) is None  # type: ignore[arg-type]
