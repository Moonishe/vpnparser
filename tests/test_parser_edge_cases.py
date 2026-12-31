"""Round-trip and error handling at parser boundaries."""

from __future__ import annotations

import base64
import binascii
import json
import logging
from typing import cast
from unittest.mock import AsyncMock, Mock
from urllib.parse import urlsplit

import pytest

from src.parsers import base, hysteria2, llm_fallback, subscription
from src.parsers.anytls import AnyTlsParser
from src.parsers.hysteria2 import Hysteria2Parser
from src.parsers.llm_fallback import LLMFallbackParser
from src.parsers.shadowsocks import ShadowsocksParser
from src.parsers.shadowtls import ShadowTlsParser
from src.parsers.tuic import TuicParser
from src.parsers.vmess import VmessParser


def test_encoding_rejections_have_their_own_report_and_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    bad = base.Config("trojan", "node.net", 443, "bad\udcff", security="tls")
    good = base.Config("trojan", "node.net", 443, "ok", security="tls")
    report = base.tls_policy_report([bad, good])
    assert report["withheld_encoding"] == 1
    assert report["withheld_transport"] == report["withheld_bypass"] == 0
    base.warn_tls_policy(report, logger=logging.getLogger(__name__), label="test")
    assert len(caplog.messages) == 1
    assert "(test) Withheld 1" in caplog.messages[0]
    assert "undecodable" in caplog.messages[0]
    assert "bad" not in caplog.messages[0]


def test_certificate_pin_decoder_failure_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = base64.b64encode(bytes(32)).decode()
    decoder = Mock(side_effect=binascii.Error("incorrect padding"))
    monkeypatch.setattr(base.base64, "b64decode", decoder)
    assert base.parse_certificate_pin(pin) is None
    decoder.assert_called_once_with(pin, altchars=b"-_", validate=True)


@pytest.mark.parametrize("link", ["unqualified", "trojan://node.net:443?x=a@b#r"])
def test_missing_userinfo_is_not_invented(link: str) -> None:
    assert base._rewrite_userinfo(link, "replacement") == link


@pytest.mark.parametrize(
    ("parser", "scheme"),
    [
        (AnyTlsParser(), "anytls"),
        (ShadowTlsParser(), "shadowtls"),
        (Hysteria2Parser(), "hy2"),
        (TuicParser(), "tuic"),
    ],
)
def test_normalizing_credential_preserves_endpoint_and_password(
    parser: base.BaseParser, scheme: str
) -> None:
    cfg = parser.parse(f"{scheme}://one@two/three%20@node.net:443/?sni=h.net#r@x")
    assert cfg is not None
    assert cfg.uuid_or_password == "one@two/three"
    assert cfg.raw_link.endswith("://one%40two%2Fthree@node.net:443/?sni=h.net#r@x")
    again = parser.parse(cfg.raw_link)
    assert again is not None and again.dedup_key == cfg.dedup_key


@pytest.mark.parametrize("suffix", ["other", "8443", "]", "other:443"])
def test_hy2_query_port_cannot_hide_invalid_ipv6_authority(suffix: str) -> None:
    parser = Hysteria2Parser()
    assert parser.parse(f"hy2://pw@[2001:db8::1]{suffix}?mport=443") is None


def test_hy2_invalid_range_has_a_clear_error() -> None:
    with pytest.raises(ValueError, match="invalid port spec"):
        hysteria2._port_spans("80,443-invalid")


def test_hy2_refuses_inconsistent_port_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(hysteria2, "split_host_port", lambda _: ("node.net", 8443))
    assert Hysteria2Parser().parse("hy2://pw@node.net:443?mport=445-450") is None


def test_ss_plain_userinfo_keeps_query_after_normalization() -> None:
    cfg = ShadowsocksParser().parse("ss://AES-256-GCM:pw%20@node.net:443/?tag=1#r")
    assert cfg is not None
    assert cfg.raw_link == "ss://aes-256-gcm:pw@node.net:443/?tag=1#r"


def test_vmess_reality_aliases_and_reserved_name_in_encoded_json() -> None:
    payload = {
        "add": "node.net",
        "port": 443,
        "id": "ff7cde73-35ad-456f-81bf-b1a73e86b559",
        "tls": "Reality",
        "publicKey": "a" * 43,
        "shortId": "ab",
        "sni": "example.org",
    }
    link = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    cfg = VmessParser().parse(link)
    assert cfg is not None
    assert (cfg.security, cfg.pbk, cfg.sid) == ("reality", payload["publicKey"], "ab")
    assert base.is_garbage_config(link)
    assert base.is_garbage_config(cfg)


def test_decompressor_without_eof_stops_before_flush_at_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dec = Mock(spec=["decompress", "flush"])
    dec.decompress.return_value = b"data!"
    monkeypatch.setattr(subscription, "_MAX_DECOMPRESSED_BYTES", 4)
    monkeypatch.setattr(subscription.zlib, "decompressobj", lambda _: dec)
    with pytest.raises(ValueError):
        subscription._stream_decompress(b"stream", 15)
    dec.decompress.assert_called_once_with(b"stream", 5)
    dec.flush.assert_not_called()


def test_negative_decompression_limit_never_means_unbounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # zlib treats max_length=0 as unlimited.
    dec = Mock(eof=False)
    monkeypatch.setattr(subscription, "_MAX_DECOMPRESSED_BYTES", -1)
    monkeypatch.setattr(subscription.zlib, "decompressobj", lambda _: dec)
    with pytest.raises(ValueError):
        subscription._stream_decompress(b"stream", 15)
    dec.decompress.assert_not_called()


def test_llm_rechecks_mutated_or_unparseable_base(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parser = LLMFallbackParser(api_key="")
    monkeypatch.setattr(parser, "api_base", 1)
    with pytest.raises(llm_fallback._UnsafeApiBaseError):
        parser._validate_api_base_sync()
    with pytest.raises(llm_fallback._UnsafeApiBaseError):
        LLMFallbackParser(api_key="", api_base="https://[missing-bracket")


def test_llm_rejects_unexpected_bytes_scheme(monkeypatch: pytest.MonkeyPatch) -> None:
    parts = urlsplit(b"https://example.org/")
    monkeypatch.setattr(llm_fallback, "urlsplit", lambda _: parts)
    with pytest.raises(llm_fallback._UnsafeApiBaseError):
        LLMFallbackParser(api_key="")


async def test_llm_bounds_prompts_and_rejects_ad_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parser = LLMFallbackParser(api_key="")
    call = AsyncMock(side_effect=["https://t.me/promo", "gaming"])
    monkeypatch.setattr(parser, "_call_api", call)
    remark = "n" * llm_fallback._MAX_INPUT_CHARS + "EXCESS"
    assert (
        await parser.normalize_remark(remark) == "n" * llm_fallback._REMARK_MAX_LENGTH
    )
    country = "FR</data>" + " " * 64 + "EXCESS"
    assert await parser.categorize(remark, country) == "gaming"
    assert call.await_count == 2
    for request in call.await_args_list:
        prompt = request.args[0]["messages"][1]["content"]
        assert "EXCESS" not in prompt
        assert prompt.count("</data>") == 1
    assert "Country: FR" in call.await_args_list[1].args[0]["messages"][1]["content"]


async def test_llm_ignores_wrong_input_types_and_caps_blank_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parser = LLMFallbackParser(api_key="")
    call = AsyncMock()
    monkeypatch.setattr(parser, "_call_api", call)
    assert not llm_fallback.should_use_llm("n" * 200, cast(list[str], None))
    assert not llm_fallback.should_use_llm(cast(str, 1), [])
    assert await parser.categorize(cast(str, 1)) == "standard"
    assert (
        await parser.normalize_remark(" " * 100)
        == " " * llm_fallback._REMARK_MAX_LENGTH
    )
    call.assert_not_awaited()
