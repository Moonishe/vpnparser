"""Tests for src/validators/tls_check.py — 100% coverage."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import ssl
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from conftest import ManualClock

from src.parsers.base import Config
from src.validators import address_guard
from src.validators import tls_check as tls_check_module
from src.validators.tls_check import (
    _alpn_protocols,
    _clean_server_name,
    _is_ip_address,
    _is_tls_security,
    _open_connection_direct,
    _open_connection_via_socks,
    _split_server_names,
    _tls_server_names,
    tls_check,
    validate_configs_tls,
)


@pytest.fixture(autouse=True)
def _no_real_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve every hostname to a public IP so no test touches real DNS."""

    async def _resolve(host: str, *, timeout: float = 5.0) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(address_guard, "resolve_host_addresses", _resolve)


# ===========================================================================
# Helper: _is_tls_security
# ===========================================================================


class TestIsTlsSecurity:
    """Cover _is_tls_security — lines 66-67."""

    def test_tls(self) -> None:
        assert _is_tls_security("tls") is True

    def test_reality(self) -> None:
        assert _is_tls_security("reality") is True

    def test_none(self) -> None:
        assert _is_tls_security("none") is False

    def test_none_value(self) -> None:
        assert _is_tls_security(None) is False

    def test_case_insensitive(self) -> None:
        assert _is_tls_security("TLS") is True
        assert _is_tls_security("ReAlItY") is True

    def test_empty_string(self) -> None:
        assert _is_tls_security("") is False


# ===========================================================================
# Helper: _is_ip_address
# ===========================================================================


class TestIsIpAddress:
    """Cover _is_ip_address — lines 70-75."""

    def test_ipv4(self) -> None:
        assert _is_ip_address("1.2.3.4") is True

    def test_ipv6_bracketed(self) -> None:
        assert _is_ip_address("[::1]") is True

    def test_hostname(self) -> None:
        assert _is_ip_address("example.com") is False

    def test_empty(self) -> None:
        assert _is_ip_address("") is False

    def test_ipv6(self) -> None:
        assert _is_ip_address("2001:db8::1") is True


# ===========================================================================
# Helper: _clean_server_name
# ===========================================================================


class TestCleanServerName:
    """Cover _clean_server_name — lines 78-100."""

    def test_basic_hostname(self) -> None:
        assert _clean_server_name("example.com") == "example.com"

    def test_empty_returns_none(self) -> None:
        assert _clean_server_name("") is None

    def test_whitespace_trimmed(self) -> None:
        assert _clean_server_name("  example.com  ") == "example.com"

    def test_empty_values_return_none(self) -> None:
        for val in ("none", "null", "false", "0", "-"):
            assert _clean_server_name(val) is None, f"failed for {val!r}"

    def test_quote_stripping(self) -> None:
        assert _clean_server_name('"example.com"') == "example.com"
        assert _clean_server_name("'example.com'") == "example.com"

    def test_url_parsing(self) -> None:
        """URL-like value extracts hostname."""
        assert _clean_server_name("https://cdn.example.com/path") == "cdn.example.com"

    def test_path_stripping(self) -> None:
        """Value with path strips path."""
        assert _clean_server_name("example.com/some/path") == "example.com"

    def test_host_port_stripped(self) -> None:
        """Value with host:port strips port."""
        assert _clean_server_name("example.com:443") == "example.com"

    def test_wildcard_prefix_removed(self) -> None:
        assert _clean_server_name("*.example.com") == "example.com"

    def test_ipv6_bracket_stripped(self) -> None:
        """Bracketed IPv6 is an IP literal, not SNI (RFC 6066) -> None."""
        assert _clean_server_name("[::1]") is None

    def test_cleaned_empty_after_processing(self) -> None:
        """Value that becomes empty after cleaning -> None."""
        # "[::1]:bad" used to strip to "::1]:bad" garbage (strip("[]")
        # removes the leading "[" only); bracket leftovers are now None.
        assert _clean_server_name("[::1]:bad") is None

    def test_only_colon_port_valid(self) -> None:
        """host:port only when exactly 1 colon and port is digit."""
        assert _clean_server_name("example.com:abc") == "example.com:abc"
        assert _clean_server_name("example.com:443") == "example.com"

    def test_bracketed_host_with_port(self) -> None:
        """Bracketed IPv6 with port is an IP literal, not SNI -> None."""
        assert _clean_server_name("[2001:db8::1]:443") is None

    def test_multiple_colons_bare_ipv6(self) -> None:
        """Bare IPv6 (multiple colons, no brackets) is an IP literal -> None."""
        assert _clean_server_name("2001:db8::1") is None

    def test_value_becomes_empty_after_processing(self) -> None:
        """Value that becomes empty after processing -> None. (line 99)"""
        # "*.none" -> strip wildcard -> "none" which is in EMPTY_SERVER_NAMES
        assert _clean_server_name("*.none") is None

    def test_value_becomes_empty_after_path_strip(self) -> None:
        """Value with path that becomes empty after processing -> None. (line 99)"""
        # "//none" -> has "/" -> split -> "" -> stripped -> "" -> None
        assert _clean_server_name("//none") is None


# ===========================================================================
# Helper: _split_server_names
# ===========================================================================


class TestSplitServerNames:
    """Cover _split_server_names — lines 103-111."""

    def test_none_input(self) -> None:
        assert _split_server_names(None) == []

    def test_empty_input(self) -> None:
        assert _split_server_names("") == []

    def test_single_name(self) -> None:
        assert _split_server_names("example.com") == ["example.com"]

    def test_comma_separated(self) -> None:
        assert _split_server_names("a.com,b.com") == ["a.com", "b.com"]

    def test_semicolon_separated(self) -> None:
        assert _split_server_names("a.com;b.com") == ["a.com", "b.com"]

    def test_mixed_separators(self) -> None:
        assert _split_server_names("a.com,b.com;c.com") == [
            "a.com",
            "b.com",
            "c.com",
        ]

    def test_invalid_names_filtered(self) -> None:
        """Invalid/empty names after cleaning are excluded."""
        assert _split_server_names("a.com,,none") == ["a.com"]

    def test_all_invalid(self) -> None:
        assert _split_server_names("none,null") == []


# ===========================================================================
# Helper: _tls_server_names
# ===========================================================================


class TestTlsServerNames:
    """Cover _tls_server_names — lines 114-140."""

    def test_explicit_sni_used(self) -> None:
        """sni field provides server names."""
        cfg = Config("vless", "1.2.3.4", 443, "uuid", sni="sni.example.com")
        names = _tls_server_names(cfg)
        assert "sni.example.com" in names

    def test_host_used_when_no_sni(self) -> None:
        """host field used when sni is empty."""
        cfg = Config("vless", "1.2.3.4", 443, "uuid", host="host.example.com")
        names = _tls_server_names(cfg)
        assert "host.example.com" in names

    def test_address_used_when_no_explicit_names(self) -> None:
        """address used when sni and host are empty."""
        cfg = Config("vless", "server.example.com", 443, "uuid")
        names = _tls_server_names(cfg)
        assert "server.example.com" in names

    def test_ip_address_adds_none(self) -> None:
        """IP address results in None being added."""
        cfg = Config("vless", "1.2.3.4", 443, "uuid")
        names = _tls_server_names(cfg)
        assert None in names

    def test_duplicates_deduplicated(self) -> None:
        """Same name from sni and host is deduplicated."""
        cfg = Config(
            "vless",
            "1.2.3.4",
            443,
            "uuid",
            sni="same.com",
            host="same.com",
        )
        names = _tls_server_names(cfg)
        assert len(names) == 1
        assert names == ["same.com"]

    def test_explicit_names_prevent_address_fallback(self) -> None:
        """When explicit names exist, address is not added."""
        cfg = Config(
            "vless",
            "1.2.3.4",
            443,
            "uuid",
            sni="mysni.com",
        )
        names = _tls_server_names(cfg)
        assert "mysni.com" in names
        # should not add "1.2.3.4" or None since explicit names exist
        assert len(names) == 1

    def test_multiple_names_from_sni_and_host(self) -> None:
        """Combines sni and host into name list."""
        cfg = Config(
            "vless",
            "1.2.3.4",
            443,
            "uuid",
            sni="sni.com",
            host="host.com",
        )
        names = _tls_server_names(cfg)
        assert names == ["sni.com", "host.com"]

    def test_sni_list_from_a_link_is_capped(self) -> None:
        """One link must not be able to demand hundreds of handshakes.

        ``sni`` is attacker-controlled and comma-separated, and the stage tries
        every name (times every proxy attempt) inside a single semaphore slot
        with no early stop, so an unbounded list stalls the whole TLS stage.
        """
        cfg = Config(
            "vless",
            "1.2.3.4",
            443,
            "uuid",
            sni=",".join(f"h{i}.example.com" for i in range(200)),
        )
        names = _tls_server_names(cfg)
        assert names == [f"h{i}.example.com" for i in range(4)]

    @pytest.mark.asyncio
    async def test_check_one_tries_at_most_the_capped_names(self, monkeypatch) -> None:
        calls: list[str | None] = []

        async def _fake_tls_check(_host, _port, sni=None, **_kwargs) -> bool:
            calls.append(sni)
            return False

        monkeypatch.setattr(tls_check_module, "tls_check", _fake_tls_check)
        cfg = Config(
            "vless",
            "server.example.com",
            443,
            "uuid",
            security="tls",
            sni=",".join(f"h{i}.example.com" for i in range(50)),
        )
        result = await validate_configs_tls([cfg], check_hostnames=False)
        assert result == []
        assert len(calls) == 4


# ===========================================================================
# Helper: _alpn_protocols
# ===========================================================================


class TestAlpnProtocols:
    """Cover _alpn_protocols — lines 143-147."""

    def test_none(self) -> None:
        assert _alpn_protocols(None) is None

    def test_empty(self) -> None:
        assert _alpn_protocols("") is None

    def test_single(self) -> None:
        assert _alpn_protocols("h2") == ["h2"]

    def test_comma_separated(self) -> None:
        assert _alpn_protocols("h2,http/1.1") == ["h2", "http/1.1"]

    def test_semicolon_separated(self) -> None:
        assert _alpn_protocols("h2;http/1.1") == ["h2", "http/1.1"]

    def test_whitespace_stripped(self) -> None:
        assert _alpn_protocols("  h2 , http/1.1  ") == ["h2", "http/1.1"]


# ===========================================================================
# _open_connection_direct
# ===========================================================================


class TestOpenConnectionDirect:
    """Cover line 37."""

    @pytest.mark.asyncio
    async def test_direct_calls_open_connection(self) -> None:
        """Delegates to asyncio.open_connection with SSL context."""
        mock_reader = MagicMock()
        mock_writer = MagicMock()
        ctx = ssl.create_default_context()

        with patch(
            "src.validators.tls_check.asyncio.open_connection",
            new=AsyncMock(return_value=(mock_reader, mock_writer)),
        ) as mock_open:
            reader, writer = await _open_connection_direct(
                "example.com", 443, ctx, "example.com"
            )
            mock_open.assert_called_once_with(
                "example.com", 443, ssl=ctx, server_hostname="example.com"
            )
            assert reader is mock_reader
            assert writer is mock_writer


# ===========================================================================
# _open_connection_via_socks
# ===========================================================================


class TestOpenConnectionViaSocks:
    """Cover lines 53-63."""

    @pytest.mark.asyncio
    async def test_via_socks(self) -> None:
        """TLS connection routed through SOCKS5 proxy via mocked python_socks."""
        mock_reader = MagicMock()
        mock_writer = MagicMock()
        mock_sock = MagicMock()

        mock_proxy_instance = MagicMock()
        mock_proxy_instance.connect = AsyncMock(return_value=mock_sock)

        with (
            patch(
                "python_socks.async_.asyncio.Proxy.from_url",
                return_value=mock_proxy_instance,
            ),
            patch(
                "src.validators.tls_check.asyncio.open_connection",
                new=AsyncMock(return_value=(mock_reader, mock_writer)),
            ) as mock_open,
        ):
            result = await tls_check(
                "example.com",
                443,
                proxy_url="socks5://proxy:1080",
            )
        assert result is True
        # Verify open_connection was called with the mock sock (SSL wrapped)
        call_kwargs = mock_open.call_args.kwargs
        assert call_kwargs["sock"] is mock_sock


# ===========================================================================
# tls_check()
# ===========================================================================


class TestTlsCheck:
    """Cover tls_check — lines 150-200."""

    @pytest.mark.asyncio
    async def test_success_direct(self) -> None:
        """Successful direct TLS handshake -> True."""
        mock_writer = MagicMock()

        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(return_value=(MagicMock(), mock_writer)),
        ):
            result = await tls_check("example.com", 443)
        assert result is True

    @pytest.mark.asyncio
    async def test_success_via_proxy(self) -> None:
        """Successful proxy TLS handshake -> True."""
        mock_writer = MagicMock()

        with patch(
            "src.validators.tls_check._open_connection_via_socks",
            new=AsyncMock(return_value=(MagicMock(), mock_writer)),
        ):
            result = await tls_check(
                "example.com", 443, proxy_url="socks5://proxy:1080"
            )
        assert result is True

    @pytest.mark.asyncio
    async def test_timeout_error(self) -> None:
        """TimeoutError -> False."""
        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(side_effect=TimeoutError("timed out")),
        ):
            result = await tls_check("example.com", 443)
        assert result is False

    @pytest.mark.asyncio
    async def test_asyncio_timeout(self) -> None:
        """asyncio.TimeoutError -> False."""
        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(side_effect=asyncio.TimeoutError),
        ):
            result = await tls_check("example.com", 443)
        assert result is False

    @pytest.mark.asyncio
    async def test_ssl_error(self) -> None:
        """ssl.SSLError -> False."""
        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(side_effect=ssl.SSLError("handshake failed")),
        ):
            result = await tls_check("example.com", 443)
        assert result is False

    @pytest.mark.asyncio
    async def test_connection_refused(self) -> None:
        """ConnectionRefusedError -> False."""
        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(side_effect=ConnectionRefusedError),
        ):
            result = await tls_check("example.com", 443)
        assert result is False

    @pytest.mark.asyncio
    async def test_os_error(self) -> None:
        """OSError -> False."""
        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(side_effect=OSError("connection reset")),
        ):
            result = await tls_check("example.com", 443)
        assert result is False

    @pytest.mark.asyncio
    async def test_generic_exception(self) -> None:
        """Generic Exception -> False."""
        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(side_effect=RuntimeError("unexpected")),
        ):
            result = await tls_check("example.com", 443)
        assert result is False

    @pytest.mark.asyncio
    async def test_ssl_context_creation_fails(self) -> None:
        """A failing context factory -> False (and the cache stays empty)."""
        tls_check_module._tls_context.cache_clear()
        with patch(
            "src.validators.tls_check.ssl.create_default_context",
            side_effect=RuntimeError("SSL unavailable"),
        ):
            result = await tls_check("example.com", 443)
        assert result is False

    @pytest.mark.asyncio
    async def test_writer_close_exception_suppressed(self) -> None:
        """Exception on writer.close() is suppressed."""
        mock_writer = MagicMock()
        mock_writer.close.side_effect = OSError("close failed")
        mock_writer.wait_closed = AsyncMock(side_effect=ssl.SSLError("wait failed"))

        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(return_value=(MagicMock(), mock_writer)),
        ):
            result = await tls_check("example.com", 443)
        assert result is True

    @pytest.mark.asyncio
    async def test_alpn_protocols_applied(self) -> None:
        """ALPN protocols set on SSL context (per-alpn cache entry)."""
        tls_check_module._tls_context.cache_clear()
        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(return_value=(MagicMock(), MagicMock())),
        ):
            result = await tls_check("example.com", 443, alpn="h2,http/1.1")
        assert result is True
        # The cached entry for this (verify, alpn) key must exist afterwards:
        # cache_clear() before the call, and the factory is the only builder.
        assert tls_check_module._tls_context.cache_info().currsize == 1
        tls_check_module._tls_context.cache_clear()

    @pytest.mark.asyncio
    async def test_sni_passed_as_server_hostname(self) -> None:
        """SNI is passed as server_hostname to asyncio.open_connection."""
        mock_writer = MagicMock()

        # Mock asyncio.open_connection directly to capture server_hostname
        with patch(
            "src.validators.tls_check.asyncio.open_connection",
            new=AsyncMock(return_value=(MagicMock(), mock_writer)),
        ) as mock_open:
            result = await tls_check("1.2.3.4", 443, sni="sni.example.com")
        assert result is True
        call_kwargs = mock_open.call_args.kwargs
        assert call_kwargs["server_hostname"] == "sni.example.com"


class TestVerifyTls:
    """Cover the verify_tls flag — optional certificate validation."""

    @pytest.mark.asyncio
    async def test_verify_false_disables_verification(self) -> None:
        """Default liveness mode: CERT_NONE + no hostname check.

        The context comes from the cached ``_tls_context`` factory (one
        blocking trust-store read per combination instead of per handshake),
        so the flag semantics are asserted on the factory directly.
        """
        tls_check_module._tls_context.cache_clear()
        try:
            ctx = tls_check_module._tls_context(False, None)
            assert ctx.verify_mode == ssl.CERT_NONE
            assert ctx.check_hostname is False
        finally:
            tls_check_module._tls_context.cache_clear()

    @pytest.mark.asyncio
    async def test_verify_true_keeps_default_verification(self) -> None:
        """verify_tls=True (opt-in) keeps certificate + hostname checks."""
        tls_check_module._tls_context.cache_clear()
        mock_writer = MagicMock()
        real_ctx = ssl.create_default_context()
        assert real_ctx.verify_mode == ssl.CERT_REQUIRED

        try:
            with patch(
                "src.validators.tls_check._open_connection_direct",
                new=AsyncMock(return_value=(MagicMock(), mock_writer)),
            ):
                result = await tls_check("example.com", 443, verify_tls=True)
            assert result is True
            ctx = tls_check_module._tls_context(True, None)
            assert ctx.verify_mode == ssl.CERT_REQUIRED
            assert ctx.check_hostname is True
        finally:
            tls_check_module._tls_context.cache_clear()

    @pytest.mark.asyncio
    async def test_validate_configs_tls_forwards_verify_tls(self) -> None:
        """validate_configs_tls passes verify_tls through to tls_check."""
        cfg = Config(
            protocol="vless",
            address="example.com",
            port=443,
            uuid_or_password="test-uuid",
            security="tls",
        )
        received: dict[str, bool] = {}

        async def fake_tls_check(
            host: str,
            port: int,
            sni: str | None = None,
            alpn: str | None = None,
            timeout: float = 5.0,
            proxy_url: str | None = None,
            verify_tls: bool = False,
            resolve_timeout: float = 5.0,
            pin_address: bool = True,
            certificate_pin: str | None = None,
            **_kw: object,
        ) -> bool | None:
            received["verify_tls"] = verify_tls
            return True

        with patch("src.validators.tls_check.tls_check", new=fake_tls_check):
            result = await validate_configs_tls([cfg], verify_tls=True)

        assert result == [cfg]
        assert received.get("verify_tls") is True

    @pytest.mark.asyncio
    async def test_source_insecure_overrides_stage_default(self) -> None:
        secure = Config(
            "anytls",
            "example.com",
            443,
            "password",
            security="tls",
            tls_insecure=False,
        )
        insecure = Config(
            "anytls",
            "example.com",
            443,
            "password",
            security="tls",
            tls_insecure=True,
        )
        probe = AsyncMock(return_value=True)
        with patch("src.validators.tls_check.tls_check", new=probe):
            await validate_configs_tls([secure], verify_tls=False)
            assert probe.await_args.kwargs["verify_tls"] is True
            # A link's insecure flag used to CANCEL the operator's
            # verify_tls=True, so the same config passed L2 unverified while
            # the Xray probe refused it as unsupported and publish_gate
            # withheld it. The operator's requirement is a floor now.
            await validate_configs_tls([insecure], verify_tls=True)
            assert probe.await_args.kwargs["verify_tls"] is True
            # With the operator silent, the link's own bypass still applies.
            await validate_configs_tls([insecure], verify_tls=False)
            assert probe.await_args.kwargs["verify_tls"] is False

    @pytest.mark.asyncio
    async def test_certificate_pin_is_checked(self) -> None:
        certificate = b"pinned-certificate"
        pin = hashlib.sha256(certificate).hexdigest()
        ssl_object = MagicMock()
        ssl_object.getpeercert.return_value = certificate
        writer = MagicMock()
        writer.get_extra_info.return_value = ssl_object
        writer.wait_closed = AsyncMock()
        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(return_value=(MagicMock(), writer)),
        ):
            assert await tls_check("example.com", 443, certificate_pin=pin) is True
            assert (
                await tls_check("example.com", 443, certificate_pin="0" * 64) is False
            )
        ssl_object.getpeercert.assert_called_with(binary_form=True)

    @pytest.mark.asyncio
    async def test_invalid_pin_fails_before_connect(self) -> None:
        opener = AsyncMock()
        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=opener,
        ):
            assert await tls_check("example.com", 443, certificate_pin="abcd") is False
        opener.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_colon_pin_is_normalized(self) -> None:
        certificate = b"pinned-certificate"
        digest = hashlib.sha256(certificate).hexdigest()
        colon_pin = ":".join(digest[index : index + 2] for index in range(0, 64, 2))
        ssl_object = MagicMock()
        ssl_object.getpeercert.return_value = certificate
        writer = MagicMock()
        writer.get_extra_info.return_value = ssl_object
        writer.wait_closed = AsyncMock()
        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(return_value=(MagicMock(), writer)),
        ):
            assert (
                await tls_check("example.com", 443, certificate_pin=colon_pin) is True
            )


# ===========================================================================
# validate_configs_tls()
# ===========================================================================


class TestValidateConfigsTls:
    """Cover validate_configs_tls — lines 203-283."""

    @pytest.mark.asyncio
    async def test_empty_configs(self) -> None:
        """Empty configs list -> []."""
        result = await validate_configs_tls([])
        assert result == []

    @pytest.mark.asyncio
    async def test_security_none_passes_through(self) -> None:
        """Configs with security='none' pass through unchanged."""
        cfg = Config("vless", "a.example", 443, "uuid", security="none")
        result = await validate_configs_tls([cfg])
        assert result == [cfg]
        assert cfg.is_alive is None  # not checked

    @pytest.mark.asyncio
    async def test_shadowtls_passes_to_singbox_stage(self) -> None:
        cfg = Config(
            "shadowtls",
            "a.example",
            443,
            "password",
            security="tls",
            shadowtls_version=3,
        )
        probe = AsyncMock(return_value=False)
        with patch("src.validators.tls_check.tls_check", new=probe):
            result = await validate_configs_tls([cfg])
        assert result == [cfg]
        probe.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_tls_config_checked_and_alive(self) -> None:
        """TLS config is checked and passes."""
        cfg = Config("vless", "a.example", 443, "uuid", security="tls")

        with patch(
            "src.validators.tls_check.tls_check",
            new=AsyncMock(return_value=True),
        ):
            result = await validate_configs_tls([cfg])
        assert result == [cfg]
        assert cfg.is_alive is True

    @pytest.mark.asyncio
    async def test_tls_config_fails(self) -> None:
        """TLS config checked and fails -> excluded."""
        cfg = Config("vless", "a.example", 443, "uuid", security="tls")

        with patch(
            "src.validators.tls_check.tls_check",
            new=AsyncMock(return_value=False),
        ):
            result = await validate_configs_tls([cfg])
        assert result == []
        assert cfg.is_alive is False

    @pytest.mark.asyncio
    async def test_invalid_tls_fields_fail_closed(self) -> None:
        bad_bool = Config("vless", "a.example", 443, "uuid", security="tls")
        bad_bool.tls_insecure = "false"
        bad_pin = Config(
            "vless",
            "a.example",
            443,
            "uuid",
            security="tls",
            certificate_pin="abcd",
        )
        probe = AsyncMock(return_value=True)
        with patch("src.validators.tls_check.tls_check", new=probe):
            result = await validate_configs_tls([bad_bool, bad_pin])
        assert result == []
        assert bad_bool.is_alive is False
        assert bad_pin.is_alive is False
        probe.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_reality_config_checked(self) -> None:
        """REALITY config is also checked."""
        cfg = Config("vless", "a.example", 443, "uuid", security="reality")

        with patch(
            "src.validators.tls_check.tls_check",
            new=AsyncMock(return_value=True),
        ):
            result = await validate_configs_tls([cfg])
        assert result == [cfg]
        assert cfg.is_alive is True

    @pytest.mark.asyncio
    async def test_mixed_security_types(self) -> None:
        """Mix of tls, reality, and none configs."""
        tls_cfg = Config("vless", "tls.example", 443, "uuid", security="tls")
        reality_cfg = Config(
            "vless", "reality.example", 443, "uuid", security="reality"
        )
        none_cfg = Config("vless", "none.example", 443, "uuid", security="none")

        with patch(
            "src.validators.tls_check.tls_check",
            new=AsyncMock(return_value=True),
        ):
            result = await validate_configs_tls([tls_cfg, reality_cfg, none_cfg])
        assert len(result) == 3  # all should be in result
        assert tls_cfg.is_alive is True
        assert reality_cfg.is_alive is True
        assert none_cfg.is_alive is None  # not checked

    @pytest.mark.asyncio
    async def test_proxy_url_passed(self) -> None:
        """proxy_url is passed through to tls_check."""
        cfg = Config("vless", "a.example", 443, "uuid", security="tls")

        with patch(
            "src.validators.tls_check.tls_check",
            new=AsyncMock(return_value=True),
        ) as mock_check:
            result = await validate_configs_tls([cfg], proxy_url="socks5://proxy:1080")
        assert len(result) == 1
        _, kwargs = mock_check.call_args
        assert kwargs["proxy_url"] == "socks5://proxy:1080"

    @pytest.mark.asyncio
    async def test_proxy_urls_preferred(self) -> None:
        """proxy_urls takes precedence over proxy_url."""
        cfg = Config("vless", "a.example", 443, "uuid", security="tls")

        with patch(
            "src.validators.tls_check.tls_check",
            new=AsyncMock(return_value=True),
        ) as mock_check:
            result = await validate_configs_tls(
                [cfg],
                proxy_url="socks5://fallback:1080",
                proxy_urls=["socks5://primary:1080"],
            )
        assert len(result) == 1
        _, kwargs = mock_check.call_args
        assert kwargs["proxy_url"] == "socks5://primary:1080"

    @pytest.mark.asyncio
    async def test_proxy_attempts_per_config_zero(self) -> None:
        """proxy_attempts_per_config=0 tries all proxies."""
        cfg = Config("vless", "a.example", 443, "uuid", security="tls")
        proxy_urls = [
            "socks5://p1:1080",
            "socks5://p2:1080",
            "socks5://p3:1080",
        ]
        used_proxies = []

        async def fake_tls_check(
            host,
            port,
            sni=None,
            alpn=None,
            timeout=5.0,
            proxy_url=None,
            verify_tls=False,
            resolve_timeout=5.0,
            **_kw,
        ):
            used_proxies.append(proxy_url)
            # Fail on first two, succeed on last
            return proxy_url == "socks5://p3:1080"

        with patch(
            "src.validators.tls_check.tls_check",
            new=fake_tls_check,
        ):
            result = await validate_configs_tls(
                [cfg], proxy_urls=proxy_urls, proxy_attempts_per_config=0
            )
        assert len(result) == 1
        assert len(used_proxies) == 3  # tried all 3

    @pytest.mark.asyncio
    async def test_proxy_attempts_per_config_zero_has_no_hidden_cap(self) -> None:
        cfg = Config("vless", "a.example", 443, "uuid", security="tls")
        proxy_urls = [f"socks5://p{index}:1080" for index in range(15)]
        used_proxies: list[str | None] = []

        async def fake_tls_check(
            host,
            port,
            sni=None,
            alpn=None,
            timeout=5.0,
            proxy_url=None,
            verify_tls=False,
            resolve_timeout=5.0,
            **_kw,
        ):
            used_proxies.append(proxy_url)
            return proxy_url == proxy_urls[-1]

        with patch(
            "src.validators.tls_check.tls_check",
            new=fake_tls_check,
        ):
            result = await validate_configs_tls(
                [cfg],
                proxy_urls=proxy_urls,
                proxy_attempts_per_config=0,
            )
        assert result == [cfg]
        assert used_proxies == proxy_urls

    @pytest.mark.asyncio
    async def test_proxy_pool_zero_has_wall_deadline(self, monkeypatch) -> None:
        monkeypatch.setattr("src.validators.tls_check._POOL_WALL_MIN_SECONDS", 0.01)
        monkeypatch.setattr("src.validators.tls_check._POOL_WALL_GRACE_SECONDS", 0.0)
        cfg = Config(
            "vless",
            "a.example",
            443,
            "uuid",
            security="tls",
        )
        proxy_urls = [f"socks5://p{index}:1080" for index in range(1000)]
        clock = ManualClock(1000.0)
        monkeypatch.setattr(tls_check_module, "time", clock)
        calls = 0

        async def _slow(*_args, **_kwargs):
            nonlocal calls
            calls += 1
            # The clock the deadline is measured against is moved by hand, so
            # "how many attempts fit in the budget" is an exact number instead
            # of a race against the host's clock resolution — ``await
            # asyncio.sleep(0.001)`` advanced nothing on a 15.6 ms-resolution
            # Windows clock, so the count depended on the platform.
            # 3 ms steps against a 10 ms budget: four attempts start inside it
            # and the fifth finds it spent. The step is a third of the budget,
            # not a fifth of it, so the verdict cannot hinge on float dust.
            clock.advance(0.003)
            return False

        with patch("src.validators.tls_check.tls_check", new=_slow):
            result = await validate_configs_tls(
                [cfg],
                proxy_urls=proxy_urls,
                proxy_attempts_per_config=0,
                timeout=0.001,
            )
        assert result == []
        assert calls == 4
        assert cfg.is_alive is None

    @pytest.mark.asyncio
    async def test_sni_cap_does_not_cap_the_proxy_pool(self) -> None:
        cfg = Config(
            "vless",
            "a.example",
            443,
            "uuid",
            security="tls",
            sni="a.example,b.example,c.example,d.example",
        )
        proxy_urls = [f"socks5://p{index}:1080" for index in range(5)]
        calls: list[tuple[str | None, str | None]] = []

        async def fake_tls_check(
            _host,
            _port,
            sni=None,
            _alpn=None,
            _timeout=5.0,
            proxy_url=None,
            **_kw,
        ):
            calls.append((proxy_url, sni))
            return False

        with patch("src.validators.tls_check.tls_check", new=fake_tls_check):
            result = await validate_configs_tls(
                [cfg],
                proxy_urls=proxy_urls,
                proxy_attempts_per_config=0,
            )
        assert result == []
        assert calls == [
            (proxy, sni)
            for proxy in proxy_urls
            for sni in ("a.example", "b.example", "c.example", "d.example")
        ]

    @pytest.mark.asyncio
    async def test_first_proxy_succeeds(self) -> None:
        """First proxy succeeds -> no retry."""
        cfg = Config("vless", "a.example", 443, "uuid", security="tls")
        proxy_urls = ["socks5://p1:1080", "socks5://p2:1080"]
        used = []

        async def fake_tls_check(
            host,
            port,
            sni=None,
            alpn=None,
            timeout=5.0,
            proxy_url=None,
            verify_tls=False,
            resolve_timeout=5.0,
            **_kw,
        ):
            used.append(proxy_url)
            return proxy_url == "socks5://p1:1080"

        with patch(
            "src.validators.tls_check.tls_check",
            new=fake_tls_check,
        ):
            result = await validate_configs_tls(
                [cfg], proxy_urls=proxy_urls, proxy_attempts_per_config=2
            )
        assert len(result) == 1
        assert used == ["socks5://p1:1080"]

    @pytest.mark.asyncio
    async def test_exception_during_check_logged(self, caplog) -> None:
        """Exception in _check_one is caught and logged."""
        caplog.set_level(logging.DEBUG)
        cfg = Config("vless", "a.example", 443, "uuid", security="tls")

        with patch(
            "src.validators.tls_check.tls_check",
            new=AsyncMock(side_effect=RuntimeError("probe crashed")),
        ):
            result = await validate_configs_tls([cfg])
        assert len(result) == 0
        assert cfg.is_alive is False
        assert "TLS check failed" in caplog.text

    @pytest.mark.asyncio
    async def test_multiple_server_names(self) -> None:
        """Tries multiple SNI names until one succeeds."""
        cfg = Config(
            "vless",
            "1.2.3.4",
            443,
            "uuid",
            security="tls",
            sni="sni1.com,sni2.com",
        )
        tried_names = []

        async def fake_tls_check(
            host,
            port,
            sni=None,
            alpn=None,
            timeout=5.0,
            proxy_url=None,
            verify_tls=False,
            resolve_timeout=5.0,
            **_kw,
        ):
            tried_names.append(sni)
            # First SNI fails, second succeeds
            return sni == "sni2.com"

        with patch(
            "src.validators.tls_check.tls_check",
            new=fake_tls_check,
        ):
            result = await validate_configs_tls([cfg])
        assert len(result) == 1
        assert cfg.is_alive is True
        assert tried_names == ["sni1.com", "sni2.com"]

    @pytest.mark.asyncio
    async def test_no_proxy_choices(self) -> None:
        """No proxy_url and no proxy_urls -> direct connection."""
        cfg = Config("vless", "a.example", 443, "uuid", security="tls")

        with patch(
            "src.validators.tls_check.tls_check",
            new=AsyncMock(return_value=True),
        ) as mock_check:
            result = await validate_configs_tls([cfg])
        assert len(result) == 1
        _, kwargs = mock_check.call_args
        assert kwargs["proxy_url"] is None

    @pytest.mark.asyncio
    async def test_private_literals_never_reach_open_connection(self) -> None:
        """SSRF guard: internal literals are dropped, whatever their security."""
        configs = [
            Config("vless", "10.0.0.5", 22, "uuid", security="tls"),
            Config("vless", "127.0.0.1", 5432, "uuid", security="none"),
            Config("vless", "169.254.169.254", 80, "uuid", security="reality"),
        ]

        with patch(
            "src.validators.tls_check.asyncio.open_connection",
            new=AsyncMock(return_value=(MagicMock(), MagicMock())),
        ) as mock_open:
            result = await validate_configs_tls(configs)
        assert result == []
        mock_open.assert_not_called()

    @pytest.mark.asyncio
    async def test_public_literal_reaches_open_connection(self) -> None:
        cfg = Config("vless", "93.184.216.34", 443, "uuid", security="tls")
        mock_writer = MagicMock()
        mock_writer.wait_closed = AsyncMock()

        with patch(
            "src.validators.tls_check.asyncio.open_connection",
            new=AsyncMock(return_value=(MagicMock(), mock_writer)),
        ) as mock_open:
            result = await validate_configs_tls([cfg])
        assert result == [cfg]
        assert mock_open.call_args.args[:2] == ("93.184.216.34", 443)

    @pytest.mark.asyncio
    async def test_tls_check_refuses_private_literal_without_dns(self) -> None:
        with patch(
            "src.validators.tls_check._open_connection_direct",
            new=AsyncMock(return_value=(MagicMock(), MagicMock())),
        ) as mock_open:
            assert await tls_check("192.168.1.1", 8443) is False
        mock_open.assert_not_called()

    @pytest.mark.asyncio
    async def test_tls_check_connects_to_pinned_ip_keeps_sni(self) -> None:
        """Socket goes to the resolved literal; SNI stays the hostname."""
        with (
            patch.object(
                address_guard,
                "resolve_host_addresses",
                AsyncMock(return_value=["93.184.216.34"]),
            ),
            patch(
                "src.validators.tls_check._open_connection_direct",
                new=AsyncMock(return_value=(MagicMock(), MagicMock())),
            ) as mock_open,
        ):
            assert await tls_check("example.com", 443, sni="sni.example.com") is True
        args = mock_open.call_args.args
        assert args[:2] == ("93.184.216.34", 443)
        # server_hostname (4th positional arg) is the SNI name, not the IP.
        assert args[3] == "sni.example.com"

    @pytest.mark.asyncio
    async def test_tls_check_unpinnable_host_is_dead(self) -> None:
        opener = AsyncMock()
        with (
            patch.object(
                address_guard,
                "resolve_host_addresses",
                AsyncMock(return_value=None),
            ),
            patch("src.validators.tls_check._open_connection_direct", new=opener),
        ):
            assert await tls_check("example.com", 443) is None
        opener.assert_not_awaited()


# ===========================================================================
# pin_address=False: check_hostnames=false skips DNS entirely
# ===========================================================================


class TestTlsCheckPinAddressFalse:
    @pytest.mark.asyncio
    async def test_pin_address_false_dials_the_hostname(self) -> None:
        """pin_address=False must not resolve or pin: dial the name as-is."""
        opener = AsyncMock(
            return_value=(MagicMock(), MagicMock(wait_closed=AsyncMock()))
        )
        with (
            patch(
                "src.validators.tls_check.resolve_pinned_addresses",
                new=AsyncMock(side_effect=AssertionError("DNS pin must not run")),
            ),
            patch("src.validators.tls_check._open_connection_direct", new=opener),
        ):
            assert await tls_check("host.example", 443, pin_address=False) is True
        opener.assert_awaited_once()
        assert opener.await_args.args[0] == "host.example"

    @pytest.mark.asyncio
    async def test_validate_configs_tls_threads_check_hostnames(self) -> None:
        """check_hostnames reaches tls_check as pin_address."""
        cfg = Config("vless", "host.example", 443, "uuid", security="tls")
        probe = AsyncMock(return_value=True)
        with (
            patch("src.validators.tls_check.tls_check", new=probe),
            patch(
                "src.validators.tls_check.filter_public_configs",
                new=AsyncMock(return_value=[cfg]),
            ),
        ):
            await validate_configs_tls([cfg], check_hostnames=False)
            assert probe.await_args.kwargs["pin_address"] is False
            await validate_configs_tls([cfg], check_hostnames=True)
            assert probe.await_args.kwargs["pin_address"] is True


# ===========================================================================
# SNI cleaning — bracketed IPv6 / IP literals (audit round 2)
# ===========================================================================


class TestCleanServerNameIpBrackets:
    def test_bracketed_ipv6_with_port_is_dropped(self) -> None:
        """[::1]:443 stripped to "::1]:443" garbage — must be None, not SNI."""
        from src.validators.tls_check import _clean_server_name

        assert _clean_server_name("[::1]:443") is None
        assert _clean_server_name("[::1]") is None

    def test_ip_literal_is_not_sni(self) -> None:
        """RFC 6066 forbids IP literals in server_name; handshake w/o SNI."""
        from src.validators.tls_check import _clean_server_name

        assert _clean_server_name("93.184.216.34") is None

    def test_hostname_sni_survives(self) -> None:
        from src.validators.tls_check import _clean_server_name

        assert _clean_server_name("example.com:443") == "example.com"
        assert _clean_server_name("*.example.com") == "example.com"

    def test_tls_server_names_drops_bracketed_ipv6(self) -> None:
        """A bracketed-IPv6 SNI must not become handshake garbage (false dead).

        It cleans to None, so the dial falls back to the host (or no SNI).
        """
        from src.validators.tls_check import _tls_server_names

        cfg = Config(
            "vless", "93.184.216.34", 443, "uuid", security="tls", sni="[::1]:443"
        )
        assert _tls_server_names(cfg) == [None]


@pytest.mark.asyncio
async def test_tls_socks_wrap_failure_closes_raw_socket() -> None:
    raw_socket = MagicMock()
    proxy = MagicMock()
    proxy.connect = AsyncMock(return_value=raw_socket)
    with (
        patch(
            "python_socks.async_.asyncio.Proxy.from_url",
            return_value=proxy,
        ),
        patch(
            "src.validators.tls_check.asyncio.open_connection",
            new=AsyncMock(side_effect=ssl.SSLError("wrap failed")),
        ),
    ):
        with pytest.raises(ssl.SSLError, match="wrap failed"):
            await _open_connection_via_socks(
                "example.com",
                443,
                ssl.create_default_context(),
                "example.com",
                "socks5://proxy.example:1080",
            )
    raw_socket.close.assert_called_once()


@pytest.mark.asyncio
async def test_tls_check_tries_every_pinned_address() -> None:
    attempts: list[str] = []

    async def _direct(
        address: str, _port: int, _context: ssl.SSLContext, _hostname: str
    ) -> tuple[MagicMock, MagicMock]:
        attempts.append(address)
        if address == "192.0.2.1":
            raise ssl.SSLError("first address unavailable")
        return MagicMock(), MagicMock()

    with (
        patch(
            "src.validators.tls_check.resolve_pinned_addresses",
            new=AsyncMock(return_value=["192.0.2.1", "93.184.216.34"]),
        ),
        patch(
            "src.validators.tls_check._open_connection_direct",
            new=_direct,
        ),
    ):
        assert await tls_check("dual.example", 443, sni="dual.example") is True
    assert attempts == ["192.0.2.1", "93.184.216.34"]


@pytest.mark.asyncio
async def test_tls_check_rejects_non_boolean_verification_flag() -> None:
    opener = AsyncMock()
    with patch("src.validators.tls_check._open_connection_direct", new=opener):
        assert await tls_check("example.com", 443, verify_tls="false") is False
    opener.assert_not_awaited()


@pytest.mark.asyncio
async def test_tls_pool_deadline_expiry_produces_no_verdict(monkeypatch) -> None:
    monkeypatch.setattr("src.validators.tls_check._POOL_WALL_MIN_SECONDS", 0.0)
    monkeypatch.setattr("src.validators.tls_check._POOL_WALL_GRACE_SECONDS", 0.0)
    cfg = Config("vless", "a.example", 443, "uuid", security="tls")
    calls = 0

    async def _never_called(*_args: object, **_kwargs: object) -> bool:
        nonlocal calls
        calls += 1
        return True

    with patch("src.validators.tls_check.tls_check", new=_never_called):
        result = await validate_configs_tls(
            [cfg],
            timeout=0.0,
            proxy_urls=["socks5://p1:1080", "socks5://p2:1080"],
            proxy_attempts_per_config=0,
        )
    assert result == []
    assert calls == 0
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_validate_configs_tls_preserves_no_verdict(monkeypatch) -> None:
    cfg = Config("vless", "a.example", 443, "uuid", security="tls")
    probe = AsyncMock(return_value=None)
    monkeypatch.setattr("src.validators.tls_check.tls_check", probe)
    assert await validate_configs_tls([cfg], proxy_url="socks5://p1:1080") == []
    assert cfg.is_alive is None
    assert probe.await_count == 1


@pytest.mark.asyncio
async def test_validate_configs_tls_resets_cancelled_config() -> None:
    cfg = Config("vless", "a.example", 443, "uuid", security="tls")
    probe = AsyncMock(side_effect=asyncio.CancelledError())
    with patch("src.validators.tls_check.tls_check", new=probe):
        assert await validate_configs_tls([cfg]) == []
    assert cfg.is_alive is None


def test_tls_refusal_summary_reports_and_resets_counts(caplog) -> None:
    tls_check_module.reset_refusal_counters()
    tls_check_module._log_refusal("non-public", "10.0.0.1", 443)
    tls_check_module._log_refusal("unpinnable", "dead.example", 443)
    with caplog.at_level("INFO"):
        tls_check_module.log_refusal_summary()
    assert "TLS stage refused 2 address(s)" in caplog.text
    assert "non-public: 1" in caplog.text
    assert "unpinnable: 1" in caplog.text
    tls_check_module.log_refusal_summary()
    assert caplog.text.count("TLS stage refused") == 1


# ===========================================================================
# Per-config wall-clock ceiling (probe hardening)
# ===========================================================================


def test_per_config_ceiling_prefers_the_operator_value() -> None:
    """An explicit ceiling wins; without one it is derived from the timeout."""
    assert tls_check_module._per_config_ceiling_seconds(10.0, 90.0) == 90.0
    assert tls_check_module._per_config_ceiling_seconds(10.0, None) == 90.0
    assert tls_check_module._per_config_ceiling_seconds(10.0, 0.0) == 90.0
    # A tiny timeout still buys the floor, never less than one handshake.
    assert tls_check_module._per_config_ceiling_seconds(0.0, None) == (
        tls_check_module._CEILING_COMBOS * tls_check_module._POOL_WALL_GRACE_SECONDS
    )
    assert (
        tls_check_module._per_config_ceiling_seconds(0.001, None)
        >= tls_check_module._POOL_WALL_MIN_SECONDS
    )


@pytest.mark.asyncio
async def test_tls_per_config_ceiling_bounds_the_proxy_sni_matrix(monkeypatch) -> None:
    """An ordinary proxy pool no longer multiplies out to minutes per config.

    3 proxies x 4 attacker-chosen SNI names x up to 4 pinned addresses x the
    handshake timeout is what used to hold a TLS semaphore slot for ~12
    minutes; the derived ceiling stops the matrix long before that.
    """
    clock = ManualClock(1000.0)
    monkeypatch.setattr(tls_check_module, "time", clock)
    cfg = Config(
        "vless",
        "a.example",
        443,
        "uuid",
        security="tls",
        sni="a.example,b.example,c.example,d.example",
    )
    proxy_urls = [f"socks5://p{index}:1080" for index in range(3)]
    calls: list[tuple[str | None, str | None]] = []

    async def _burning_probe(_host, _port, *, sni=None, proxy_url=None, **_kw) -> bool:
        calls.append((proxy_url, sni))
        # Each attempt costs a full handshake budget.
        clock.advance(20.0)
        return False

    with patch("src.validators.tls_check.tls_check", new=_burning_probe):
        result = await validate_configs_tls(
            [cfg],
            proxy_urls=proxy_urls,
            proxy_attempts_per_config=3,
            timeout=1.0,
        )
    assert result == []
    # Derived ceiling: 6 combos x (1s timeout + 5s grace) = 36s.
    assert len(calls) == 2
    assert calls[0] == ("socks5://p0:1080", "a.example")
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_tls_per_config_ceiling_exhaustion_is_no_verdict(monkeypatch) -> None:
    """A spent ceiling is no verdict, never a dead mark."""
    clock = ManualClock(1000.0)
    monkeypatch.setattr(tls_check_module, "time", clock)
    cfg = Config("vless", "a.example", 443, "uuid", security="tls", sni="a.example")
    probe = AsyncMock(return_value=False)

    async def _burning_probe(*_args, **_kw) -> bool:
        clock.advance(4.0)
        return await probe()

    with patch("src.validators.tls_check.tls_check", new=_burning_probe):
        result = await validate_configs_tls(
            [cfg],
            proxy_urls=["socks5://p1:1080", "socks5://p2:1080", "socks5://p3:1080"],
            proxy_attempts_per_config=3,
            per_config_timeout=5.0,
        )
    assert result == []
    # The third combo never starts: the ceiling is the whole check's budget.
    assert probe.await_count == 2
    assert cfg.is_alive is None


@pytest.mark.asyncio
async def test_tls_check_skips_a_spent_deadline_without_connecting(monkeypatch) -> None:
    """No resolve and no handshake once the ceiling is gone."""
    resolve = AsyncMock(return_value=["93.184.216.34"])
    opener = AsyncMock()
    monkeypatch.setattr("src.validators.tls_check.resolve_pinned_addresses", resolve)
    monkeypatch.setattr("src.validators.tls_check._open_connection_direct", opener)
    deadline = tls_check_module.time.monotonic() - 1.0
    assert await tls_check("example.com", 443, deadline=deadline) is None
    resolve.assert_not_awaited()
    opener.assert_not_awaited()


@pytest.mark.asyncio
async def test_tls_check_stops_the_address_loop_when_the_budget_is_gone(
    monkeypatch,
) -> None:
    """A budget spent mid-list leaves the remaining addresses unprobed.

    Falling through to ``False`` here would mark a server dead purely because
    the pipeline ran out of time on its own list.
    """
    clock = ManualClock(1000.0)
    monkeypatch.setattr(tls_check_module, "time", clock)
    attempts: list[str] = []

    async def _resolve(_host, *, timeout=5.0) -> list[str]:
        return ["192.0.2.1", "192.0.2.2"]

    async def _direct(address, _port, _context, _hostname):
        attempts.append(address)
        # Burn far more than the whole ceiling on the first address.
        clock.advance(10.0)
        raise ssl.SSLError("handshake failed")

    monkeypatch.setattr("src.validators.tls_check.resolve_pinned_addresses", _resolve)
    monkeypatch.setattr("src.validators.tls_check._open_connection_direct", _direct)
    assert (
        await tls_check("dual.example", 443, deadline=clock.monotonic() + 1.0) is None
    )
    assert attempts == ["192.0.2.1"]


@pytest.mark.asyncio
async def test_tls_check_reports_no_verdict_when_the_resolve_overspends(
    monkeypatch,
    caplog,
) -> None:
    """A DNS pin that never finishes inside the ceiling is no verdict."""
    opener = AsyncMock()

    async def _hanging_resolve(_host, *, timeout=5.0) -> list[str]:
        await asyncio.sleep(1)
        return ["93.184.216.34"]

    monkeypatch.setattr(
        "src.validators.tls_check.resolve_pinned_addresses", _hanging_resolve
    )
    monkeypatch.setattr("src.validators.tls_check._open_connection_direct", opener)
    with caplog.at_level(logging.DEBUG):
        assert (
            await tls_check(
                "example.com", 443, deadline=tls_check_module.time.monotonic() + 0.01
            )
            is None
        )
    opener.assert_not_awaited()
    assert "ran out of the per-config budget" in caplog.text


@pytest.mark.asyncio
async def test_tls_check_last_address_cut_by_the_budget_is_no_verdict(
    monkeypatch,
) -> None:
    """A ceiling spent on the final pinned address is no verdict, not dead."""
    clock = ManualClock(1000.0)
    monkeypatch.setattr(tls_check_module, "time", clock)

    async def _resolve(_host, *, timeout=5.0) -> list[str]:
        return ["192.0.2.1"]

    async def _direct(address, _port, _context, _hostname):
        attempts.append(address)
        clock.advance(30.0)
        raise ssl.SSLError("handshake failed")

    attempts: list[str] = []
    monkeypatch.setattr("src.validators.tls_check.resolve_pinned_addresses", _resolve)
    monkeypatch.setattr("src.validators.tls_check._open_connection_direct", _direct)
    assert (
        await tls_check("single.example", 443, deadline=clock.monotonic() + 5.0) is None
    )
    assert attempts == ["192.0.2.1"]


@pytest.mark.asyncio
async def test_tls_check_clamps_attempts_to_the_remaining_budget(monkeypatch) -> None:
    """The per-attempt timeout never exceeds what is left of the ceiling."""
    clock = ManualClock(1000.0)
    monkeypatch.setattr(tls_check_module, "time", clock)
    seen: list[float] = []

    async def _resolve(_host, *, timeout=5.0) -> list[str]:
        seen.append(timeout)
        return ["93.184.216.34"]

    async def _never_answers(*_args, **_kwargs):
        return MagicMock(), MagicMock()

    monkeypatch.setattr("src.validators.tls_check.resolve_pinned_addresses", _resolve)
    monkeypatch.setattr(
        "src.validators.tls_check._open_connection_direct", _never_answers
    )
    assert await tls_check("example.com", 443, resolve_timeout=30.0) is True
    assert seen == [30.0]

    seen.clear()
    clock.advance(1.0)
    assert (
        await tls_check(
            "example.com", 443, resolve_timeout=30.0, deadline=clock.monotonic() + 2.0
        )
        is True
    )
    assert seen == [2.0]


# ===========================================================================
# Review 2026-10-23: the five fixes in this module
# ===========================================================================


def test_a_malformed_url_sni_is_dropped_without_killing_the_config() -> None:
    """``urlparse`` raises ValueError on a malformed authority.

    ``sni`` comes straight from an untrusted link and takes a comma-separated
    list, so one junk element (``https://[::1``) raised out of
    ``_tls_server_names`` into the per-config handler and marked the whole
    config DEAD — every valid name in the same list was never tried.
    """
    for bad in ("https://[::1", "x://[a:b]", "http://["):
        assert _clean_server_name(bad) is None, bad
    cfg = Config(
        "vless",
        "h.example",
        443,
        "u",
        security="tls",
        sni="good.example,https://[::1",
    )
    assert _tls_server_names(cfg) == ["good.example"]


def test_the_stage_and_the_validator_agree_about_shadowtls() -> None:
    """Two predicates decided "is this a TLS candidate" and disagreed.

    ``liveness_stages._is_tls_checkable`` said yes, ``tls_check._is_tls_config``
    said no: the validator returned the config untouched with its previous TCP
    verdict ``is_alive=True`` and the run reported it as having passed TLS
    without a handshake being attempted.
    """
    from src.scheduler.stages.liveness_stages import _is_tls_checkable

    shadowtls = Config(
        "shadowtls", "h.example", 443, "pw", security="tls", shadowtls_version=3
    )
    assert tls_check_module._is_tls_config(shadowtls) is False
    assert _is_tls_checkable(shadowtls) is False
    # Every other TLS protocol still agrees in the other direction.
    for protocol in ("vless", "trojan", "vmess", "anytls"):
        cfg = Config(protocol, "h.example", 443, "cred", security="tls")
        assert tls_check_module._is_tls_config(cfg) is True, protocol
        assert _is_tls_checkable(cfg) is True, protocol


def test_alpn_keeps_the_link_order_and_unknown_tokens() -> None:
    """ALPN is a preference list; sorting it changed what was negotiated.

    ``_alpn_cache_key`` used to keep only h2/http1.1/h3 and sort them, so a
    link asking for ``spdy/3`` was probed with NO ALPN extension while the
    Xray stage sent ``["spdy/3"]``, and ``http/1.1,h2`` was offered in the
    opposite order to what the subscriber's client would send.
    """
    key = tls_check_module._alpn_cache_key
    assert key("spdy/3") == ("spdy/3",)
    assert key("http/1.1,h2") == ("http/1.1", "h2")
    assert key("h2,http/1.1") == ("h2", "http/1.1")
    # De-duplication keeps the key canonical where it is safe to do so.
    assert key("h2,h2,HTTP/1.1") == ("h2", "http/1.1")
    # ...and the key stays bounded however long the attacker's list is.
    assert (
        len(key(",".join(["h2"] * 1 + ["http/1.1", "h3", "spdy/3", "h2c"])) or ()) <= 4
    )
    assert key("made-up-protocol") is None


def test_a_broken_peer_certificate_read_is_no_verdict_not_dead() -> None:
    """The pin block was outside the cleanup guard.

    An exception from ``getpeercert`` escaped ``tls_check`` after a successful
    handshake; the per-config handler turned that into ``is_alive=False``, so a
    server that had just proved it was alive was recorded dead — and the
    writer was never closed. It must report "no verdict" and still clean up.
    """
    certificate = b"whatever"
    pin = hashlib.sha256(certificate).hexdigest()
    ssl_object = MagicMock()
    ssl_object.getpeercert.side_effect = RuntimeError("boom")
    writer = MagicMock()
    writer.get_extra_info.return_value = ssl_object
    writer.wait_closed = AsyncMock()
    with patch(
        "src.validators.tls_check._open_connection_direct",
        new=AsyncMock(return_value=(MagicMock(), writer)),
    ):
        verdict = asyncio.run(tls_check("example.com", 443, certificate_pin=pin))
    assert verdict is None
    writer.close.assert_called_once()


def test_an_unencodable_sni_falls_back_to_no_sni() -> None:
    """A name the TLS layer cannot encode used to be reported as a dead server.

    ``open_connection`` raises UnicodeError for an empty DNS label, a 64-byte
    label or a leading dot; the per-config handler recorded that as
    ``is_alive=False`` while the server itself was perfectly alive. Such a
    candidate is dropped, and with none left the handshake runs without SNI.
    """
    for bad in (".example.com", "bad..name", "a" * 64 + ".com"):
        assert _clean_server_name(bad) is None, bad
    # An IDN name is not "unencodable": it has a valid IDNA form, so it stays a
    # usable candidate rather than being silently dropped.
    assert _clean_server_name(" пример.рф ") == "пример.рф"
    cfg = Config("vless", "93.184.216.34", 443, "u", security="tls", sni=bad)
    assert _tls_server_names(cfg) == [None]
