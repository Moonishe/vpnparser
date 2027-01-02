"""L3 validator: real outbound probe through Xray-core.

TCP and TLS checks only prove that a server is reachable and speaks something
TLS-like. This validator starts Xray with a single outbound config and a local
SOCKS inbound, then performs a small HTTPS request through that SOCKS listener.
If the request succeeds, the VPN config is much closer to what an actual client
can use.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import shutil
import socket
import ssl
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import unquote, urlparse

from src.parsers.base import (
    Config,
    _coerce_port,
    config_transport,
    resolve_verification,
    tcp_http_obfuscated,
    transport_verdict,
)
from src.utils.net import redact_proxy_url
from src.utils.paths import project_root
from src.utils.win_job import ProcessJob
from src.validators.address_guard import (
    classify_host,
    filter_public_configs,
    is_blocked_literal,
    resolve_pinned_addresses,
)
from src.validators.transfer_probe import (
    RECONNECT_FALLBACK_URL,
    TRANSFER_FALLBACK_URL,
    TRANSFER_PROBE_URLS,
    TRANSFER_RANGE,
    is_transfer_reconnect,
    read_reconnect_response,
    read_transfer_response,
    transfer_attempt_urls,
)

logger = logging.getLogger(__name__)

_SUPPORTED_PROTOCOLS = {"vless", "trojan", "vmess", "ss"}
_SUPPORTED_NETWORKS = {"tcp", "ws", "grpc", "httpupgrade", "xhttp"}
#: REALITY is implemented over RAW (tcp), gRPC and XHTTP only; any other
#: combination makes Xray refuse the whole config at load time
#: ("REALITY only supports RAW, XHTTP and gRPC for now").
_REALITY_NETWORKS = {"tcp", "grpc", "xhttp"}
_DEFAULT_PROBE_URLS = ["https://www.gstatic.com/generate_204"]
_DEFAULT_IDENTITY_PROBE_URLS = [
    "https://api.ipify.org",
    "https://www.cloudflare.com/cdn-cgi/trace",
]
_DEFAULT_ACCEPTED_STATUS_CODES = set(range(200, 300))
#: Cap on how much of a probe response is buffered before giving up on EOF.
_MAX_PROBE_RESPONSE_BYTES = 64 * 1024
#: Statuses defined to carry no body, so the response ends with its headers.
_BODILESS_STATUS_CODES = frozenset({204, 304})
#: Terminator of a chunked body.
_LAST_CHUNK = b"0\r\n\r\n"
#: How long a body no header framed may still keep the probe waiting.
_UNFRAMED_BODY_IDLE_SECONDS = 2.0
#: Interval of the stage heartbeat ("X checked, Y alive") in long probe runs.
_PROBE_HEARTBEAT_SECONDS = 60
#: Share of the per-URL budget a failure has to burn to count as "the tunnel
#: never answered" instead of a definitive rejection. See
#: :func:`_raise_if_timeout_only`.
_PROBE_TIMEOUT_FRACTION = 0.9
#: How many back-to-back full timeouts abort the rest of the URL chain.
_PROBE_TIMEOUTS_TO_BAIL = 2
#: Grace period a terminated probe child gets before it is killed.
_TERMINATE_GRACE_SECONDS = 2.0
#: Bounded wait for the killed child to be reaped. A child that outlives it is
#: treated as possibly still listening, so its port number is never released.
_KILL_GRACE_SECONDS = 2.0
#: Bytes read back from a captured probe output file. The child keeps writing
#: for the whole probe, so only the head of the file is ever read.
_PROBE_LOG_READ_BYTES = 8192
#: Tail length actually logged.
_PROBE_LOG_TAIL_CHARS = 2000
#: Secrets shorter than this are left alone when masking probe output: a
#: one-character password would otherwise shred every unrelated word.
_MIN_REDACTED_SECRET_LENGTH = 4
_CHILD_ENV_NAMES = (
    "COMSPEC",
    "PATH",
    "PATHEXT",
    "SSL_CERT_DIR",
    "SSL_CERT_FILE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "WINDIR",
    "XRAY_LOCATION_ASSET",
)


def _child_env() -> dict[str, str]:
    return {name: os.environ[name] for name in _CHILD_ENV_NAMES if name in os.environ}


class _NoVerdictError(Exception):
    """Probe reached no verdict (infra/timeout), not a dead server.

    Raised for per-config ceiling timeouts, DNS-pin failures, port
    exhaustion, spawn failures and startup timeouts. Callers convert
    it to ``xray_was_checked=False, is_alive=None`` so health history
    records nothing instead of a false failure.
    """

    def __init__(self, message: str = "", *, reason: str = "unknown") -> None:
        super().__init__(message)
        self.reason = reason


class _ProbeTimeoutError(_NoVerdictError):
    """A tunnel started, but its failed HTTPS requests all timed out."""

    def __init__(self, message: str = "") -> None:
        super().__init__(message, reason="timeout")


class _TransferReconnectError(_NoVerdictError):
    """The tunnel transferred data, but neither reconnect endpoint verified."""

    def __init__(self, message: str = "") -> None:
        super().__init__(message, reason="reconnect")


# Bounded retries are only safe for failures that say nothing about the
# server itself. A broken link, unsupported transport or exhausted budget
# must keep its immediate no-verdict outcome.
_RETRYABLE_NO_VERDICT_REASONS = frozenset(
    {
        "timeout",
        "dns",
        "port",
        "startup",
        "process_exited",
        "process_cleanup",
    }
)


class _MalformedDialProxyError(Exception):
    """The dial-proxy URL cannot be expressed as an outbound.

    Distinct from a plain "config unsupported" no-verdict on purpose: a pool
    entry that no builder can use says nothing about the config under test, so
    the stage skips that entry and tries the next proxy instead of abandoning
    every remaining attempt. With no other proxy left it degrades to a logged
    no-verdict.
    """

    def __init__(self, proxy_url: str, reason: str) -> None:
        super().__init__(reason)
        self.proxy_url = proxy_url
        self.reason = reason


def _is_rooted_path(candidate: str) -> bool:
    """Return ``True`` when *candidate* never resolves against the current dir.

    ``os.path.isabs`` is not enough on Windows, where a leading separator is
    drive-relative rather than absolute — still rooted, just not at a drive.
    """
    return os.path.isabs(candidate) or candidate.startswith(("/", "\\"))


def _which_in_path(name: str) -> str | None:
    """Resolve *name* through PATH, ignoring hits in the current directory.

    On Windows :func:`shutil.which` searches ``.`` first, so a stray
    ``xray.exe`` next to the working directory would shadow the real
    installation. Such a hit comes back as a path relative to the current
    directory and is rejected here; PATH entries stay.
    """
    resolved = shutil.which(name)
    if resolved and _is_rooted_path(resolved):
        return resolved
    return None


def _resolve_configured_path(candidate: str) -> str | None:
    """Resolve an operator-supplied Xray path without consulting the CWD.

    Rooted paths are taken as given. A relative path is anchored at the project
    root — the CI layout is ``bin/xray/xray`` (see update.yml), the local
    Windows checkout ships the flat ``bin/xray.exe`` — so the binary that gets
    executed does not depend on the directory the runner was started from, and
    a stray ``xray.exe`` sitting in that directory can never win. PATH is the
    last resort; there is NO implicit ``bin/`` scan.

    Args:
        candidate: Path or program name from settings or the environment.

    Returns:
        A usable path, or ``None`` when the candidate resolves to nothing
        outside the current directory.
    """
    if _is_rooted_path(candidate):
        return candidate if Path(candidate).is_file() else None
    anchored = project_root() / candidate
    if anchored.is_file():
        return str(anchored)
    return _which_in_path(candidate)


def apply_xray_location_asset(explicit_asset: str | None = None) -> str | None:
    """Point ``XRAY_LOCATION_ASSET`` at the configured asset directory.

    ``validator.xray_location_asset`` is a schema-valid setting that used to be
    read by nobody: only the ``XRAY_LOCATION_ASSET`` env var reached the child
    process, so an operator who set the key got a silently ignored knob while
    the identically named env var worked. Resolved the same way as the
    executable (rooted as given, relative anchored at the project root), and
    only an existing directory is exported.
    """
    for candidate in (explicit_asset, os.environ.get("XRAY_LOCATION_ASSET")):
        if not candidate:
            continue
        text = str(candidate).strip()
        if not text:
            continue
        resolved = text if _is_rooted_path(text) else str(project_root() / text)
        if Path(resolved).is_dir():
            os.environ["XRAY_LOCATION_ASSET"] = resolved
            return resolved
        logger.warning("Xray location asset %r is not a directory — ignored.", text)
    # No candidate resolved, and the environment value — if there was one — was
    # just evaluated above and rejected. Handing it back anyway returned a path
    # that does not exist, un-stripped and unresolved, to a caller that had just
    # been told to distrust it; `None` is the honest answer. The variable itself
    # is left alone: it is the operator's, and the child process inherits it
    # either way (an explicitly exported bad path fails loudly in Xray, which is
    # more debuggable than a silently removed knob).
    return None


def find_xray_executable(explicit_path: str | None = None) -> str | None:
    """Return an executable Xray path from config/env/PATH, if available.

    Configured paths (``explicit_path``, then ``XRAY_EXECUTABLE``) are trusted
    at the same level as the settings file they come from, but are never
    resolved against the current working directory — see
    :func:`_resolve_configured_path`. Bare names fall back to PATH only.
    """
    for candidate in (explicit_path, os.environ.get("XRAY_EXECUTABLE")):
        if not candidate:
            continue
        resolved = _resolve_configured_path(str(candidate))
        if resolved:
            return resolved
    for name in ("xray", "xray.exe"):
        resolved = _which_in_path(name)
        if resolved:
            return resolved
    return None


def _first_csv(value: str | None) -> str | None:
    if not value:
        return None
    for part in str(value).replace(";", ",").split(","):
        cleaned = part.strip().strip("\"'")
        if cleaned:
            return cleaned
    return None


def _is_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


#: Allowed characters in a server name passed to Xray. SNI/serverName comes
#: from an untrusted subscription link, so anything outside DNS characters is
#: rejected instead of being handed to the probe verbatim; a weird value would
#: otherwise just fail the probe with an opaque Xray error.
_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9._*-]+$")
_MAX_SERVER_NAME_LENGTH = 253


def _valid_server_name(value: str | None) -> bool:
    """Return ``True`` when *value* is a sane DNS-style server name."""
    if not value or len(value) > _MAX_SERVER_NAME_LENGTH:
        return False
    return _SERVER_NAME_RE.match(value) is not None


def _server_name(cfg: Config) -> str | None:
    for candidate in (_first_csv(cfg.sni), _first_csv(cfg.host), cfg.address):
        if candidate and not _is_ip(candidate) and _valid_server_name(candidate):
            return candidate
    return None


def _alpn(value: str | None) -> list[str] | None:
    if not value:
        return None
    protocols = [part.strip() for part in value.replace(";", ",").split(",")]
    protocols = [part for part in protocols if part]
    return protocols or None


def _clean_transport_field(value: str | None) -> bool:
    """Return ``True`` when *value* holds no control characters (CR/LF incl.).

    ``path``/``host`` come from untrusted subscription links and are placed
    verbatim into Xray settings (ws Host header, grpc serviceName,
    httpupgrade host, xhttp path); SNI is regex-validated separately, these
    fields only get the cheapest safe check. Anything with a control
    character makes the probe fail — the value is never transformed.
    """
    if not value:
        return True
    return not any(ord(char) < 0x20 or char == "\x7f" for char in value)


def _http_request_headers(cfg: Config) -> dict[str, list[str]]:
    """Host headers for the HTTP-request header obfuscation.

    Xray's ``HTTPRequest.headers`` is a ``map[string][]string``: a single
    ``"Host": "a"`` made the core reject the whole config, so every value is
    a one-element list.
    """
    host = _first_csv(cfg.host) or cfg.host
    return {"Host": [host]} if host else {}


def _tcp_http_header(cfg: Config) -> dict[str, Any] | None:
    """Xray ``tcpSettings.header`` for ``net=tcp, type=http``, or ``None``.

    The standard HTTP request obfuscation: a plain-TCP stream whose first
    bytes are an HTTP/1.1 request. ``request.path`` is a LIST in Xray (a bare
    string is rejected) and defaults to ``/`` — the same default the Clash
    twin emits, so the probe dials exactly what subscribers get.
    """
    if not tcp_http_obfuscated(cfg):
        return None
    request: dict[str, Any] = {
        "version": "1.1",
        "method": "GET",
        "path": [str(cfg.path or "").strip() or "/"],
    }
    headers = _http_request_headers(cfg)
    if headers:
        request["headers"] = headers
    return {"type": "http", "request": request}


def _stream_settings(
    cfg: Config,
    *,
    allow_insecure_tls: bool = False,
) -> dict[str, Any] | None:
    network = config_transport(cfg)
    security = str(cfg.security or "").lower()
    if cfg.tls_insecure is not None and not isinstance(cfg.tls_insecure, bool):
        return None
    verification = resolve_verification(
        cfg,
        supports_pin=True,
        allow_insecure_tls=allow_insecure_tls,
    )
    certificate_pin = verification.pin
    if not verification.allowed:
        logger.debug(
            "Refusing to probe %s:%s: %s.",
            cfg.address,
            cfg.port,
            verification.reason,
        )
        return None
    if security not in ("tls", "reality") and (
        verification.bypass or certificate_pin is not None
    ):
        return None
    # The old H2 transport ("h2" and v2rayN's ``net=http``/``type=http`` alias,
    # which normalize_transport folds onto "h2") was removed from Xray-core in
    # v24.12.18, and a TCP header obfuscation Xray cannot express is probed as
    # something it is not. Both are refused here through transport_verdict() —
    # the same rule the twins apply — so a config can never be reported alive
    # here and published there as something else. ``splithttp`` is the old
    # name of xhttp and is folded onto it above; both spellings still load.
    transport = transport_verdict(cfg)
    if not transport.allowed:
        logger.debug(
            "Refusing to probe %s:%s: %s.",
            cfg.address,
            cfg.port,
            transport.reason,
        )
        return None
    if network not in _SUPPORTED_NETWORKS:
        return None
    if not _clean_transport_field(cfg.path) or not _clean_transport_field(cfg.host):
        return None

    stream: dict[str, Any] = {"network": network}

    header = _tcp_http_header(cfg)
    if header is not None:
        stream["tcpSettings"] = {"header": header}
    elif network == "ws":
        ws: dict[str, Any] = {}
        if cfg.path:
            ws["path"] = cfg.path
        if cfg.host:
            ws["headers"] = {"Host": _first_csv(cfg.host) or cfg.host}
        stream["wsSettings"] = ws
    elif network == "grpc":
        grpc: dict[str, Any] = {}
        if cfg.path:
            grpc["serviceName"] = cfg.path.lstrip("/")
        if cfg.host:
            grpc["authority"] = _first_csv(cfg.host) or cfg.host
        stream["grpcSettings"] = grpc
    elif network == "httpupgrade":
        upgrade: dict[str, Any] = {}
        if cfg.path:
            upgrade["path"] = cfg.path
        if cfg.host:
            upgrade["host"] = _first_csv(cfg.host) or cfg.host
        stream["httpupgradeSettings"] = upgrade
    elif network == "xhttp":
        xhttp: dict[str, Any] = {}
        if cfg.path:
            xhttp["path"] = cfg.path
        if cfg.host:
            xhttp["host"] = _first_csv(cfg.host) or cfg.host
        stream["xhttpSettings"] = xhttp

    if security == "reality":
        if network not in _REALITY_NETWORKS or certificate_pin is not None:
            return None
        if not cfg.pbk:
            return None
        reality: dict[str, Any] = {
            "fingerprint": cfg.fp or "chrome",
            "serverName": _server_name(cfg) or "",
            "publicKey": cfg.pbk,
            "shortId": cfg.sid or "",
            "spiderX": "/",
        }
        stream["security"] = "reality"
        stream["realitySettings"] = reality
    elif security == "tls":
        # Fail closed by default — see INSECURE_L3_POLICY. With the shipped
        # ``allow_insecure_tls: false`` resolve_verification above already
        # refused every config that asked to skip certificate verification
        # without a usable pin, so the flag never becomes Xray's
        # allowInsecure. An earlier attempt honoured it and marked such servers
        # alive without ever checking the certificate — a silent downgrade of
        # the trust posture. Keep the pin as the only way to accept a
        # self-signed endpoint.
        #
        # ``allowInsecure`` is NOT emitted. Xray-core removed the option
        # (26.x exits 23: 'The feature "allowInsecure" has been removed and
        # migrated to "pinnedPeerCertSha256"'), so a config carrying it never
        # starts and every such bypass config came back with no verdict at all
        # — silently unprobed. There is no way to reproduce "skip verification"
        # in the current core without a pin, so the probe cannot make the
        # handshake a subscriber's client will make: _xray_probe_check_body
        # returns NO VERDICT for such a config rather than letting a
        # self-signed endpoint read as dead and feed the ban history.
        # A pinned config is verified by chain AND digest, and
        # ``verification.bypass`` is False for it.
        tls: dict[str, Any] = {}
        if verification.bypass:
            logger.debug(
                "Probing %s:%s with certificate verification ENABLED: this Xray "
                "core no longer supports allowInsecure (validator.allow_insecure_tls).",
                cfg.address,
                cfg.port,
            )
        server_name = _server_name(cfg)
        if server_name:
            tls["serverName"] = server_name
        if cfg.fp:
            tls["fingerprint"] = cfg.fp
        alpn = _alpn(cfg.alpn)
        if alpn:
            tls["alpn"] = alpn
        if certificate_pin is not None:
            tls["pinnedPeerCertSha256"] = certificate_pin
        stream["security"] = "tls"
        stream["tlsSettings"] = tls
    elif security != "none":
        return None

    return stream


def _proxy_outbound(proxy_url: str) -> dict[str, Any] | None:
    try:
        parsed = urlparse(proxy_url)
        # Reading .port validates it and raises ValueError on garbage like
        # "socks5://h:notaport" — one bad operator URL must not crash the
        # probe phase for every config. Port 0 is compared against None, not
        # truthiness: a literal 0 is invalid for a listener but is a valid
        # parse result, and `or` silently turned it into the default.
        port = parsed.port
        if port is None:
            port = 1080 if parsed.scheme.lower() in {"socks", "socks5"} else 8080
        port = int(port)
    except ValueError:
        logger.warning(
            "Skipping invalid proxy url (bad port): %r",
            redact_proxy_url(proxy_url),
        )
        return None
    scheme = parsed.scheme.lower()
    if scheme not in {"socks", "socks5", "http"} or not parsed.hostname:
        logger.warning(
            "Skipping unusable proxy url (unsupported scheme or no host): %r",
            redact_proxy_url(proxy_url),
        )
        return None

    server: dict[str, Any] = {
        "address": parsed.hostname,
        "port": port,
    }
    if parsed.username or parsed.password:
        server["users"] = [
            {
                "user": unquote(parsed.username) if parsed.username else "",
                "pass": unquote(parsed.password) if parsed.password else "",
            },
        ]
    return {
        "tag": "dial-proxy",
        "protocol": "socks" if scheme in {"socks", "socks5"} else "http",
        "settings": {"servers": [server]},
    }


#: Malformed dial-proxy entries already reported this process, with how many
#: configs they cost. The pool is small but every candidate walks it, so one
#: operator typo would otherwise print the same WARNING thousands of times.
_malformed_proxies_reported: dict[str, int] = {}


def _note_malformed_dial_proxy(proxy_url: str, reason: str) -> None:
    """Report a dial-proxy entry no builder can use — once per URL."""
    key = redact_proxy_url(proxy_url)
    count = _malformed_proxies_reported.get(key, 0)
    _malformed_proxies_reported[key] = count + 1
    if count == 0:
        logger.warning("Skipping unusable probe proxy %s: %s.", key, reason)
    else:
        logger.debug(
            "Skipping unusable probe proxy %s again (%s, %d time(s) so far).",
            key,
            reason,
            count + 1,
        )


def _reject_malformed_dial_proxy(
    dial_proxy_url: str | None,
    *,
    check: Callable[[str], Any] | None = None,
) -> None:
    """Fail fast when *dial_proxy_url* cannot be turned into an outbound.

    Called before the port is reserved and the child is spawned: an unusable
    proxy must cost a warning and a skipped attempt, not a subprocess.

    Args:
        dial_proxy_url: The URL the attempt would dial through, if any.
        check: Builder-specific probe for the URL (sing-box passes its own);
            defaults to the Xray outbound builder.
    """
    if not dial_proxy_url:
        return
    usable = (_proxy_outbound if check is None else check)(dial_proxy_url)
    if usable is None:
        _note_malformed_dial_proxy(dial_proxy_url, "no outbound could be built from it")
        raise _MalformedDialProxyError(
            dial_proxy_url, "no outbound could be built from it"
        )


def build_xray_config(
    cfg: Config,
    socks_port: int,
    *,
    dial_proxy_url: str | None = None,
    pinned_address: str | None = None,
    allow_insecure_tls: bool = False,
) -> dict[str, Any] | None:
    """Build a minimal Xray config for one outbound.

    ``pinned_address`` (a validated public IP literal) replaces the address
    in the *connect* fields while SNI/Host keep the hostname: handing the
    raw hostname to Xray lets the core resolve it itself, reopening the
    resolve-then-connect window the TCP/TLS stages close via
    :func:`resolve_pinned_addresses`.

    ``allow_insecure_tls`` is the operator's
    :data:`~src.parsers.base.ALLOW_INSECURE_TLS_SETTING` value. With it set, a
    link that asks to skip certificate verification stops being an
    unsupported config and is built, but the core receives NO bypass flag:
    Xray-core 26.x removed ``allowInsecure`` and exits 23 on a config that
    carries it. No attempt is made to reproduce the bypass, so
    :func:`_xray_probe_check_body` returns NO VERDICT for such a config
    instead of letting it read as dead — the probe cannot make the handshake
    the subscriber's client will make, and a false "dead" also feeds the
    health history that bans configs.
    """
    connect_address = pinned_address or cfg.address
    protocol = str(cfg.protocol or "").lower()
    if protocol not in _SUPPORTED_PROTOCOLS:
        return None
    port = _coerce_port(cfg.port)
    if port is None:
        return None

    stream = _stream_settings(cfg, allow_insecure_tls=allow_insecure_tls)
    if stream is None:
        return None

    outbound: dict[str, Any] = {
        "tag": "vpn",
        # Xray's outbound registry only knows "shadowsocks"; the link scheme
        # and the internal protocol id stay "ss".
        "protocol": "shadowsocks" if protocol == "ss" else protocol,
        "streamSettings": stream,
    }
    if protocol == "vless":
        user: dict[str, Any] = {
            "id": cfg.uuid_or_password,
            "encryption": "none",
        }
        if cfg.flow:
            user["flow"] = cfg.flow
        outbound["settings"] = {
            "vnext": [
                {
                    "address": connect_address,
                    "port": port,
                    "users": [user],
                },
            ],
        }
    elif protocol == "trojan":
        outbound["settings"] = {
            "servers": [
                {
                    "address": connect_address,
                    "port": port,
                    "password": cfg.uuid_or_password,
                },
            ],
        }
    elif protocol == "vmess":
        user = {
            "id": cfg.uuid_or_password,
            # Ignored by Xray >= 1.8.5 (legacy MD5 auth removed, client is
            # AEAD-only); older cores still need the panel's real value.
            "alterId": int(cfg.alter_id or 0),
            "security": "auto",
        }
        outbound["settings"] = {
            "vnext": [
                {
                    "address": connect_address,
                    "port": port,
                    "users": [user],
                },
            ],
        }
    elif protocol == "ss":
        if not cfg.ss_method:
            return None
        outbound["settings"] = {
            "servers": [
                {
                    "address": connect_address,
                    "port": port,
                    "method": cfg.ss_method,
                    "password": cfg.uuid_or_password,
                },
            ],
        }

    outbounds = [outbound]
    if dial_proxy_url:
        proxy = _proxy_outbound(dial_proxy_url)
        if proxy is None:
            return None
        # A tag-only proxySettings bypasses internet.Dial in Xray, skipping
        # the configured transport and REALITY. Chain only the underlying socket.
        stream.setdefault("sockopt", {})["dialerProxy"] = "dial-proxy"
        outbounds.append(proxy)

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            },
        ],
        "outbounds": outbounds,
    }


def is_xray_supported(cfg: Config, *, allow_insecure_tls: bool = False) -> bool:
    """Whether *cfg* can be expressed as an Xray outbound (and probed).

    ``allow_insecure_tls`` is the operator's
    :data:`~src.parsers.base.ALLOW_INSECURE_TLS_SETTING` value: without it a
    link asking to skip certificate verification is unsupported here, exactly
    as it is at publication.
    """
    return build_xray_config(cfg, 1, allow_insecure_tls=allow_insecure_tls) is not None


#: Port numbers already handed out by _free_local_port() and not released yet.
_reserved_ports: set[int] = set()
#: Numbers whose probe child could not be confirmed dead, in the order they
#: were quarantined. This order IS the reaper's cursor: a number that is still
#: listening is moved to the back by
#: :func:`_reclaim_quarantined_ports`, so a permanently live entry cannot
#: occupy the re-proving window forever. They stay in
#: :data:`_reserved_ports` — the number must not reach another probe — and are
#: retired only once an exclusive bind shows the listener is gone.
_quarantined_ports: dict[int, None] = {}
#: How many quarantined numbers one reservation re-proves at most. Each proof
#: is one loopback bind, so a probe pays a bounded price for the retry and the
#: reaper still makes progress on a long --continuous process.
_QUARANTINE_CHECK_BUDGET = 8
#: Upper bound on quarantined numbers. An ambiguous termination burns one
#: number per probe, so a long-lived process would otherwise leak them until
#: the reservation set covered the whole ephemeral range. At the cap a probe is
#: refused a number (NO verdict, retried next run) rather than handed one whose
#: owner is still unconfirmed — that is what makes the set bounded instead of
#: merely "usually reclaimed". The rotating re-proving window is what keeps the
#: set shrinking well before this cap on a long --continuous run.
_MAX_QUARANTINED_PORTS = 64


def _port_is_free(port: int) -> bool:
    """Whether *port* can be bound exclusively on loopback right now.

    A proof, not a guess: while an unconfirmed child still listens, a second
    bind of the number fails (neither side opts into address reuse, on Windows
    or Linux), so only a *successful* bind retires a quarantined number. The
    bind is released immediately, which is the same hand-over the OS-assigned
    numbers get.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", port))
    except OSError:
        return False
    finally:
        sock.close()
    return True


def _quarantine_local_port(port: int) -> None:
    """Keep *port* out of circulation: its child was never confirmed gone.

    The caller discards the verdict; this is the other half. A number whose
    owner may still be listening must not be handed to the next probe, which
    would read the old child's answers as its own. The record is what makes the
    number reclaimable later: :func:`_reclaim_quarantined_ports` retires it as
    soon as a bind proves the listener gone, and never otherwise.
    """
    _reserved_ports.add(port)
    # setdefault, so a number that somehow arrives twice keeps its place in the
    # queue instead of moving to the back — it has been waiting longer.
    _quarantined_ports.setdefault(port, None)


def _reclaim_quarantined_ports(
    *,
    budget: int = _QUARANTINE_CHECK_BUDGET,
) -> list[int]:
    """Re-prove a rotating window of quarantined numbers; return the free ones.

    Bounded by *budget* because it runs on the reservation path of every
    probe and each proof is a syscall. A number whose listener is still up
    fails the bind and stays quarantined — nothing here can race a live
    listener, because a live listener is exactly what makes the bind fail.
    Retiring a number removes it from both the quarantine and the reservation
    set; reusing it is the caller's decision.

    The window rotates: a number that is still live is moved to the BACK of
    :data:`_quarantined_ports` and is therefore not examined again until every
    number behind it has had a turn. The reaper used to leave the head in
    place, so the first ``budget`` permanently live children (a probe process
    that outlives every kill attempt) consumed the entire window for the rest
    of the process: nothing behind them was ever re-proved, the quarantine only
    shrank at :data:`_MAX_QUARANTINED_PORTS`, and from there every reservation
    failed closed with no verdict at all.
    """
    reclaimed: list[int] = []
    for port in list(_quarantined_ports)[: max(0, budget)]:
        if _port_is_free(port):
            del _quarantined_ports[port]
            _reserved_ports.discard(port)
            reclaimed.append(port)
            continue
        # The rotation: re-inserting at the back is the cursor advancing. The
        # oldest queue entry is checked first within every turn, so a number
        # whose child has had the most time to exit is still favoured.
        _quarantined_ports[port] = _quarantined_ports.pop(port)
    if reclaimed:
        logger.info(
            "Reclaimed %d SOCKS port(s) whose probe process was unconfirmed.",
            len(reclaimed),
        )
    return reclaimed


def _free_local_port(*, attempts: int = 20) -> int:
    """Reserve a free loopback port number for an Xray instance.

    The probing socket is closed before Xray binds the number, so the OS may
    hand the same port to a second concurrent probe. Numbers handed out in this
    process are tracked until :func:`_release_local_port`, which removes the
    in-process half of that race, or until :func:`_quarantine_local_port` takes
    them over for good.

    Raises:
        OSError: When no *unreserved* port could be bound, when binding itself
            failed, or when the quarantine is full and no quarantined number
            could be proved free. Returning an unreserved number instead would
            hand out a port another probe is still using — and the caller's
            ``_release_local_port`` would then drop that probe's reservation,
            leaving a third probe free to collide with it.
    """
    # Quarantined numbers first: they are the only ones that need proving, and
    # a number re-proved here was bound by this process moments ago, so taking
    # it costs no OS attempt.
    reclaimed = _reclaim_quarantined_ports()
    if reclaimed:
        port = reclaimed[0]
        _reserved_ports.add(port)
        return port
    if len(_quarantined_ports) >= _MAX_QUARANTINED_PORTS:
        # Fail closed instead of growing: an unconfirmed listener must never be
        # probed through, and burning the whole ephemeral range would stop
        # every later probe too.
        msg = (
            f"{len(_quarantined_ports)} SOCKS port(s) quarantined after "
            "unconfirmed probe terminations, none of them provably free"
        )
        logger.debug("Cannot reserve a local SOCKS port: %s.", msg)
        raise OSError(msg)
    for _ in range(max(1, attempts)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        finally:
            sock.close()
        if port not in _reserved_ports:
            _reserved_ports.add(port)
            return port
    msg = f"no unreserved loopback port after {max(1, attempts)} attempt(s)"
    raise OSError(msg)


def _release_local_port(port: int) -> None:
    """Give a reserved port number back to the pool.

    A quarantine record is dropped with it: the two are mutually exclusive, and
    a live reservation that kept one would let the reaper retire the number
    under the probe that is about to bind it.
    """
    _quarantined_ports.pop(port, None)
    _reserved_ports.discard(port)


_PROBE_DIR_PREFIXES = ("vpnparser-xray-", "vpnparser-singbox-")

#: A directory younger than this belongs to a live probe of another pipeline
#: process (manual run next to --continuous): rmtree-ing it would unlink that
#: probe's config.json mid-run. Older than this, the owner is gone.
_SWEEP_MIN_AGE_SECONDS = 600.0


def _sweep_stale_probe_dirs(
    prefixes: tuple[str, ...] = _PROBE_DIR_PREFIXES,
    *,
    min_age_seconds: float = _SWEEP_MIN_AGE_SECONDS,
) -> int:
    """Best-effort delete leftover probe temp directories from earlier runs.

    ``ignore_cleanup_errors=True`` keeps a cleanup failure from corrupting a
    verdict, but on Windows the failed rmtree left the directory behind —
    each one carrying ``config.json`` with the probe's credentials. A short
    sweep at stage start reclaims them once the owning processes are gone.
    Fresh directories are skipped: two pipeline processes on one host would
    otherwise delete each other's live probe configs.
    """
    removed = 0
    now = time.time()
    with contextlib.suppress(OSError):
        for entry in Path(tempfile.gettempdir()).iterdir():
            if not entry.is_dir() or not entry.name.startswith(prefixes):
                continue
            try:
                if now - entry.stat().st_mtime < min_age_seconds:
                    continue
            except OSError:
                continue
            try:
                shutil.rmtree(entry, ignore_errors=False)
            except OSError:
                continue
            removed += 1
    if removed:
        logger.info("Reclaimed %d leftover probe temp director(y/ies).", removed)
    return removed


async def _wait_for_port(
    port: int,
    timeout: float,
    *,
    proc: asyncio.subprocess.Process | None = None,
) -> bool:
    """Wait until *port* accepts connections on loopback.

    ``proc`` is polled while waiting: if Xray died during startup (typically
    "address already in use"), the probe must fail right away. Otherwise the
    connect could succeed against another probe's listener on the same port
    number and report that config's liveness instead of this one's.
    """
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if proc is not None and proc.returncode is not None:
            logger.warning(
                "Xray exited with code %s before its SOCKS port %d was ready.",
                proc.returncode,
                port,
            )
            return False
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            await asyncio.sleep(0.05)
            continue
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        return True
    return False


async def _wait_probe_exit(proc: asyncio.subprocess.Process, timeout: float) -> bool:
    """Bounded wait for *proc*; ``True`` only when it is known to be gone.

    ``False`` covers both "still running" and a failing ``wait()``: an ordinary
    wait failure leaves the exit state unknown, which is exactly the case that
    must not be treated as a clean shutdown. A cancellation is *not* swallowed
    here (``CancelledError`` is a ``BaseException``) — the caller re-raises it
    after still issuing the kill.
    """
    try:
        await asyncio.wait_for(proc.wait(), timeout)
    except TimeoutError:
        pass
    except Exception as exc:
        # Any other wait failure (transport error, closed transport) leaves
        # the exit state unknown, which is what the caller must act on.
        logger.debug("Probe process wait() failed: %s: %s", type(exc).__name__, exc)
    else:
        return True
    # A recorded exit code is proof even when wait() itself misbehaved.
    return proc.returncode is not None


async def _terminate_probe_process(
    proc: asyncio.subprocess.Process,
) -> tuple[bool, bool]:
    """Stop a probe child, escalating to a kill. Returns ``(exited, cancelled)``.

    ``exited=False`` means the child could not be confirmed dead and may still
    be holding the SOCKS listener it was bound to. The caller must then keep
    the reserved port number and discard the verdict: handing the number back
    would let a later probe bind it and read this child's answers as its own.
    Burning one port number is the cheap side of that trade.

    ``cancelled=True`` means a cancellation landed inside the wait; the kill
    was still issued and re-raised by the caller, which keeps its own
    cancellation semantics.
    """
    if proc.returncode is not None:
        return (True, False)
    with contextlib.suppress(OSError, ProcessLookupError):
        proc.terminate()
    try:
        if await _wait_probe_exit(proc, _TERMINATE_GRACE_SECONDS):
            return (True, False)
        with contextlib.suppress(OSError, ProcessLookupError):
            proc.kill()
        return (await _wait_probe_exit(proc, _KILL_GRACE_SECONDS), False)
    except asyncio.CancelledError:
        with contextlib.suppress(OSError, ProcessLookupError):
            proc.kill()
        exited = await _wait_probe_exit(proc, _KILL_GRACE_SECONDS)
        return (exited, True)


def _attach_probe_to_job(
    job: ProcessJob,
    proc: asyncio.subprocess.Process,
) -> None:
    """Put *proc* in *job* so the OS kills it when THIS process dies.

    The net under :func:`_terminate_probe_process`, never a replacement for it:
    terminate/kill/wait and the port quarantine decide a probe's outcome while
    this process is still alive, and only the job covers the interrupt that
    removes this process before it can run any of that (an interrupted run
    used to leave every in-flight ``xray.exe`` running and holding its port).

    Fail-safe by construction. Off Windows there is no job and nothing is
    reported — the cleanup above is the whole story there, as it always was.
    On Windows a refusal (a child already in a job that does not allow nesting,
    a child that exited before it could be reached) leaves the process running
    with exactly the protection it had before and is reported ONCE per reason
    by :mod:`src.utils.win_job`; a run with thousands of probes must not print
    thousands of identical warnings.

    A process object without a usable ``pid`` is left unprotected rather than
    reported: the only such object is a test double, and the real
    :class:`asyncio.subprocess.Process` always has one.
    """
    pid = getattr(proc, "pid", None)
    if isinstance(pid, int) and pid > 0:
        job.assign(pid)


def _http_status_code(chunk: bytes) -> int | None:
    if not chunk.startswith(b"HTTP/"):
        return None
    parts = chunk.split(maxsplit=2)
    if len(parts) < 2:
        return None
    code = parts[1]
    # A truncated status line ("HTTP/1.1 2") is not a verdict: int() would
    # happily accept it as status 2 and the caller would treat a hung tunnel
    # as an answered probe. HTTP statuses are exactly three digits, 100..599.
    if len(code) != 3 or not code.isdigit():
        return None
    value = int(code)
    return value if 100 <= value <= 599 else None


def _content_length(header: bytes) -> int | None:
    """Return the ``Content-Length`` a response header block states, if any."""
    for line in header.split(b"\r\n")[1:]:
        name, separator, value = line.partition(b":")
        if separator and name.strip().lower() == b"content-length":
            try:
                length = int(value.strip())
            except ValueError:
                return None
            return length if length >= 0 else None
    return None


def _is_chunked_transfer(header: bytes) -> bool:
    """Return ``True`` when the response header block announces chunking."""
    for line in header.split(b"\r\n")[1:]:
        name, separator, value = line.partition(b":")
        if separator and name.strip().lower() == b"transfer-encoding":
            return b"chunked" in value.lower()
    return False


def _probe_response_is_complete(chunk: bytes) -> bool:
    """Return ``True`` when *chunk* already holds the whole probe response.

    The request asks for ``Connection: close``, but a keep-alive server or a
    transparent proxy on the path through the VPN may ignore it. Reading to EOF
    then burns the full timeout on every single probe, even though the status
    and body arrived in the first read.
    """
    header, separator, body = chunk.partition(b"\r\n\r\n")
    if not separator:
        return False
    if _http_status_code(header) in _BODILESS_STATUS_CODES:
        return True
    if _is_chunked_transfer(header):
        return body.endswith(_LAST_CHUNK)
    length = _content_length(header)
    return length is not None and len(body) >= length


def _probe_response_is_unframed(chunk: bytes) -> bool:
    """Return ``True`` when the headers are in but nothing bounds the body.

    Neither ``Content-Length`` nor chunking means the body ends at EOF — which
    a server ignoring ``Connection: close`` never sends. Such a response is
    otherwise complete on arrival, so it must not cost the whole probe timeout.
    """
    header, separator, _body = chunk.partition(b"\r\n\r\n")
    if not separator:
        return False
    if _http_status_code(header) in _BODILESS_STATUS_CODES:
        return False
    return not _is_chunked_transfer(header) and _content_length(header) is None


#: Explicitly local answer ranges for the identity-probe verdict. Deliberately
#: NOT ``ipaddress``'s ``is_private``: that flag also covers documentation
#: ranges (TEST-NET-1/2/3), which the pipeline's fixtures and logs treat as
#: public addresses. What must be rejected is space no routable server lives
#: in: RFC1918, loopback, link-local (incl. the cloud metadata endpoint),
#: CGNAT, this-host, broadcast, and the benchmark/reserved blocks a hostile
#: body can name just as easily.
_LOCAL_OUTBOUND_V4_NETWORKS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    # RFC 2544 benchmarking space: never a real subscriber egress.
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    # 240/4 — reserved, "this network" class E (includes the broadcast
    # address 255.255.255.255 this tuple used to list separately).
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_LOCAL_OUTBOUND_V6_NETWORKS = (
    # "::" is the unspecified address: a body answering it (or "::0") is not
    # an identity, and ``addr in ::1/128`` does not catch it.
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("fc00::/7"),
)


def _is_local_outbound_ip(ip_text: str) -> bool:
    """Return ``True`` for RFC1918/loopback/link-local/CGNAT/metadata answers.

    The identity-probe body arrives *through the server under test*, so the
    reported IP is attacker-controlled: a hostile endpoint answering
    ``10.0.0.1`` would otherwise satisfy ``require_distinct_outbound_ip``
    (which only compares the value against the known-rejected set) without
    ever proxying anything.
    """
    try:
        addr = ipaddress.ip_address(ip_text.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv6Address):
        return any(addr in net for net in _LOCAL_OUTBOUND_V6_NETWORKS)
    return any(addr in net for net in _LOCAL_OUTBOUND_V4_NETWORKS)


def _extract_probe_ip(body: str) -> str | None:
    """Return the first parseable IP an identity endpoint reported."""
    text = body.strip()
    if not text:
        return None

    candidates: list[str] = [text]
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip().lower() in {"ip", "ip_addr", "query"}:
            candidates.append(value.strip())
        else:
            candidates.append(line.strip())

    for candidate in candidates:
        cleaned = candidate.strip().strip("[]")
        try:
            return str(ipaddress.ip_address(cleaned))
        except ValueError:
            continue
    return None


@functools.cache
def _probe_ssl_context(verify_tls: bool) -> ssl.SSLContext:
    """Build the TLS context used for probe requests.

    Probe traffic goes *through* the untrusted server under test, so a hostile
    endpoint can terminate TLS itself. With verification on, its self-signed
    certificate fails and it can neither fake a 204 nor fake the outbound IP
    seen by the identity probe. Verification is only skipped when the caller
    opts out via ``verify_probe_tls=False``, which is not the default.

    Cached because ``ssl.create_default_context()`` re-reads the system trust
    store — ~15ms of *blocking* work on Windows — and this runs once per probe
    URL per attempt, inside the event loop shared by every concurrent probe.
    An ``SSLContext`` is reusable and thread-safe as long as nobody mutates it,
    which nothing here does.
    """
    if verify_tls:
        return ssl.create_default_context()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


async def _validated_probe_addresses(host: str, timeout: float) -> list[str]:
    if await classify_host(host, timeout=timeout) != "public":
        return []
    return await resolve_pinned_addresses(host, timeout=timeout)


async def _safe_probe_host(host: str, timeout: float = 5.0) -> bool:
    return bool(await _validated_probe_addresses(host, timeout))


def _http_host_header(host: str, port: int) -> str:
    wire_host = f"[{host}]" if ":" in host else host
    return wire_host if port == 443 else f"{wire_host}:{port}"


def _is_https_probe_url(url: str) -> bool:
    """Return ``True`` when *url* is something :func:`_https_probe_response` can use."""
    try:
        parsed = urlparse(url)
        # ``.port`` is read here, not just in the caller: it raises ValueError
        # on ``:99999``/``:abc``, and in _https_probe_response that raise sits
        # outside the try block — one typo in probe_urls aborted the whole
        # liveness stage instead of dropping the entry.
        if parsed.scheme != "https" or not parsed.hostname or parsed.port == 0:
            return False
    except ValueError:
        return False
    # The request line is built as an HTTP/1.1 ASCII string and .encode("ascii")
    # happens OUTSIDE every handler on the probe path, so a non-ASCII path or
    # query raised UnicodeEncodeError that no `except _NoVerdictError` caught:
    # the whole L3 pass reset every verdict and returned zero configs. The
    # contract in _normalize_probe_urls is that one typo cannot abort the stage.
    try:
        url.encode("ascii")
    except UnicodeEncodeError:
        return False
    return True


def _normalize_probe_urls(
    probe_url: str | None = None,
    probe_urls: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Return the probe targets to use, in order.

    ``probe_urls`` is authoritative when it holds anything usable: appending
    ``probe_url`` to an operator-supplied list would let a config that fails
    every configured probe pass on the built-in one instead. Non-HTTPS and
    host-less entries are dropped with a warning rather than raising, so one
    typo in the settings cannot abort the liveness stage.

    Args:
        probe_url: Single fallback target, used only when ``probe_urls`` is
            empty.
        probe_urls: Configured targets.
    """
    candidates = [str(url) for url in (probe_urls or [])]
    if not any(url.strip() for url in candidates):
        candidates = [str(probe_url)] if probe_url else list(_DEFAULT_PROBE_URLS)

    normalized: list[str] = []
    seen: set[str] = set()
    for url in candidates:
        cleaned = url.strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        if not _is_https_probe_url(cleaned):
            logger.warning(
                "Ignoring probe URL %r: not a usable HTTPS probe target "
                "(wrong scheme, no host, unusable port, or non-ASCII text "
                "that cannot go on an HTTP request line).",
                cleaned,
            )
            continue
        normalized.append(cleaned)
    return normalized or list(_DEFAULT_PROBE_URLS)


async def _https_probe_response(
    *,
    probe_url: str,
    timeout: float,
    socks_port: int | None = None,
    proxy_url: str | None = None,
    verify_tls: bool = True,
    strict_reconnect: bool = False,
) -> tuple[int | None, str]:
    try:
        async with asyncio.timeout(timeout):
            return await _https_probe_response_body(
                probe_url=probe_url,
                timeout=timeout,
                socks_port=socks_port,
                proxy_url=proxy_url,
                verify_tls=verify_tls,
                strict_reconnect=strict_reconnect,
            )
    except TimeoutError:
        logger.warning(
            "HTTPS probe of %s exceeded its %.3fs wall-clock budget.",
            redact_proxy_url(proxy_url or probe_url),
            timeout,
        )
        return (None, "")


async def _https_transfer_reconnect(
    *, socks_port: int, probe_url: str, timeout: float, verify_tls: bool
) -> float | None:
    """Try two independent reconnect endpoints within one URL budget."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    for url, divisor in ((probe_url, 2), (RECONNECT_FALLBACK_URL, 1)):
        started = loop.time()
        remaining = deadline - started
        if remaining <= 0:
            break
        try:
            result = await _https_probe_response(
                socks_port=socks_port,
                probe_url=url,
                timeout=remaining / divisor,
                verify_tls=verify_tls,
                strict_reconnect=True,
            )
        except _ProbeTimeoutError:
            continue
        if result[0] == 204:
            return loop.time() - started
    return None


def _address_probe_budget(timeout: float, addresses: Sequence[str]) -> list[float]:
    """Split the wall-clock budget across known probe addresses.

    One deadline shared by every address let the first dead IP (usually AAAA)
    consume the entire budget; every later address got ``remaining <= 0`` and
    was never dialled. A per-address share keeps the total bounded by the
    caller's timeout while giving each address a real chance.
    """
    count = len(addresses)
    if count <= 0:
        return []
    share = timeout / count
    return [share] * count


async def _wait_transfer_closed(writer: asyncio.StreamWriter, deadline: float) -> None:
    """Do not lose a verified body waiting for a peer's TLS close_notify."""
    remaining = deadline - asyncio.get_running_loop().time()
    try:
        # Leave room for the outer deadline, including on the last address.
        async with asyncio.timeout(max(0.0, min(0.1, remaining / 2))):
            await writer.wait_closed()
    except (TimeoutError, asyncio.CancelledError):
        with contextlib.suppress(Exception):
            writer.transport.abort()
        raise


async def _https_probe_response_body(
    *,
    probe_url: str,
    timeout: float,
    socks_port: int | None,
    proxy_url: str | None,
    verify_tls: bool,
    strict_reconnect: bool = False,
) -> tuple[int | None, str]:
    parsed = urlparse(probe_url)
    host = parsed.hostname
    if parsed.scheme != "https" or not host:
        raise ValueError(f"probe_url must be HTTPS: {probe_url!r}")
    try:
        port = parsed.port or 443
    except ValueError:
        logger.warning("Ignoring probe URL %r: invalid port.", probe_url)
        return (None, "")

    loop = asyncio.get_running_loop()
    url_deadline = loop.time() + timeout
    addresses = await _validated_probe_addresses(host, timeout)
    if not addresses:
        logger.warning(
            "Refusing probe to non-public host %s (SSRF guard).",
            redact_proxy_url(host),
        )
        return (None, "")

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_header = _http_host_header(host, port)
    transfer = probe_url in TRANSFER_PROBE_URLS
    encoding = "Accept-Encoding: identity\r\n" if transfer else ""
    if probe_url == TRANSFER_FALLBACK_URL:
        encoding += f"Range: {TRANSFER_RANGE}\r\n"
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        "User-Agent: vpn-config-parser/1.0\r\n"
        f"{encoding}"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    strict_probe = transfer or strict_reconnect
    context = _probe_ssl_context(verify_tls or strict_probe)
    budgets = [] if strict_probe else _address_probe_budget(timeout, addresses)

    async def probe_address(address: str, deadline: float) -> tuple[int | None, str]:
        writer: asyncio.StreamWriter | None = None
        sock: Any | None = None
        phase = "TLS"
        try:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return (None, "")
            if socks_port is not None or proxy_url:
                from python_socks.async_.asyncio import Proxy

                phase = "SOCKS"
                proxy = Proxy.from_url(proxy_url or f"socks5://127.0.0.1:{socks_port}")
                sock = await proxy.connect(
                    dest_host=address,
                    dest_port=port,
                    timeout=remaining,
                )
                if strict_probe:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        return (None, "")
                phase = "TLS"
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        sock=sock,
                        ssl=context,
                        server_hostname=host,
                    ),
                    timeout=remaining,
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        address,
                        port,
                        ssl=context,
                        server_hostname=host,
                    ),
                    timeout=remaining,
                )
            if writer is None:
                return (None, "")
            phase = "HTTP request"
            writer.write(request)
            await writer.drain()
            phase = "HTTP response"
            if transfer:
                # The status alone cannot distinguish a usable tunnel from one
                # that stalls after its first packets. Do not decode binary data.
                complete = await read_transfer_response(reader, probe_url=probe_url)
                return (200 if complete else None, "")
            if strict_reconnect:
                complete = await read_reconnect_response(reader, probe_url=probe_url)
                return (204 if complete else None, "")
            buffer = bytearray()
            while len(buffer) < _MAX_PROBE_RESPONSE_BYTES:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                if _probe_response_is_unframed(bytes(buffer)):
                    remaining = min(remaining, _UNFRAMED_BODY_IDLE_SECONDS)
                try:
                    piece = await asyncio.wait_for(reader.read(4096), timeout=remaining)
                except TimeoutError:
                    break
                if not piece:
                    break
                buffer += piece
                if _probe_response_is_complete(bytes(buffer)):
                    break
            header, _, body = bytes(buffer).partition(b"\r\n\r\n")
            return (
                _http_status_code(header),
                body.decode("utf-8", errors="ignore"),
            )
        except TimeoutError:
            if strict_probe:
                raise
            return (None, "")
        except Exception as exc:
            logger.warning(
                "Tunnel probe failed during %s for %s via %s (%s)",
                phase,
                redact_proxy_url(probe_url),
                address,
                type(exc).__name__,
            )
            return (None, "")
        finally:
            if writer is None and sock is not None:
                with contextlib.suppress(Exception):
                    sock.close()
            with contextlib.suppress(Exception):
                if writer is not None:
                    writer.close()
                    if strict_probe:
                        await _wait_transfer_closed(writer, deadline)
                    else:
                        await writer.wait_closed()

    timed_out = 0
    for index, address in enumerate(addresses):
        now = loop.time()
        if strict_probe:
            # DNS and prior attempts count against one URL deadline. Redistribute
            # unused time from fast failures among all remaining pinned addresses.
            if now >= url_deadline:
                break
            deadline = now + (url_deadline - now) / (len(addresses) - index)
            try:
                # Includes SOCKS, TLS, drain and the entire body, even when a
                # transport's own connect timeout does not cover every phase.
                async with asyncio.timeout_at(deadline):
                    result = await probe_address(address, deadline)
            except TimeoutError:
                timed_out += 1
                continue
        else:
            result = await probe_address(address, now + budgets[index])
        if result != (None, ""):
            return result
    if socks_port is not None and timed_out == len(addresses):
        raise _ProbeTimeoutError("all tunnel probe addresses timed out")
    return (None, "")


async def _https_probe_via_socks(
    socks_port: int,
    *,
    probe_url: str,
    timeout: float,
    verify_tls: bool = True,
) -> int | None:
    status_code, _body = await _https_probe_response(
        probe_url=probe_url,
        timeout=timeout,
        socks_port=socks_port,
        verify_tls=verify_tls,
    )
    return status_code


async def discover_public_ip(
    *,
    probe_urls: list[str] | tuple[str, ...] | None = None,
    proxy_url: str | None = None,
    timeout: float = 12.0,
    verify_tls: bool = True,
) -> str | None:
    """Return the public IP seen by an identity endpoint."""
    urls = _normalize_probe_urls(None, probe_urls or _DEFAULT_IDENTITY_PROBE_URLS)
    for url in urls:
        status_code, body = await _https_probe_response(
            probe_url=url,
            timeout=timeout,
            proxy_url=proxy_url,
            verify_tls=verify_tls,
        )
        if status_code not in _DEFAULT_ACCEPTED_STATUS_CODES:
            continue
        found = _extract_probe_ip(body)
        if found and _is_ip(found) and not _is_local_outbound_ip(found):
            return found
    return None


def _rotated_proxy_urls_for_config(
    cfg: Config,
    proxy_urls: list[str] | tuple[str, ...],
) -> list[str]:
    """Rotate proxy order per config so one bad proxy prefix cannot poison a run."""
    urls = [str(url).strip() for url in proxy_urls if str(url).strip()]
    if len(urls) <= 1:
        return urls
    # errors="surrogatepass": a credential can carry a byte the source encoding
    # could not represent (it survives as U+DC80-U+DCFF, see
    # src.utils.http.read_limited_text), and a strict encode of that raises
    # UnicodeEncodeError — a cache key must never be the thing that kills a run.
    # surrogatepass keeps it encodable AND distinct, so two configs with
    # different raw bytes still rotate differently.
    key = f"{cfg.address}:{cfg.port}:{cfg.uuid_or_password}".encode(
        "utf-8",
        errors="surrogatepass",
    )
    offset = int.from_bytes(hashlib.sha256(key).digest()[:4], "big") % len(urls)
    return [*urls[offset:], *urls[:offset]]


def _close_probe_logs(*handles: BinaryIO | None) -> None:
    """Close captured output handles, ignoring a handle that is already gone."""
    for handle in handles:
        with contextlib.suppress(Exception):
            if handle is not None:
                handle.close()


def _redact_probe_output(text: str, secrets: Sequence[str]) -> str:
    """Mask proxy userinfo and known credentials in a probe's own output.

    The child echoes the generated config back when it rejects it, and that
    config holds the config's password/uuid plus the dial-proxy credentials.
    URL-shaped secrets go through :func:`redact_proxy_url`; anything else is
    masked literally. Very short secrets are left alone so a two-character
    password cannot shred every unrelated word in the message.
    """
    redacted = redact_proxy_url(text)
    for secret in secrets:
        if len(secret) >= _MIN_REDACTED_SECRET_LENGTH:
            redacted = redacted.replace(secret, "***")
    return redacted


def _probe_output_secrets(cfg: Config, dial_proxy_url: str | None) -> tuple[str, ...]:
    """Credentials the child could echo back in its startup output."""
    secrets: list[str] = []
    credential = str(cfg.uuid_or_password or "").strip()
    if credential:
        # ``user:password`` shapes are masked in both halves: a partial echo of
        # the pair must not leak the password half.
        secrets.extend(part.strip() for part in credential.split(":") if part.strip())
    # Hysteria2's salamander obfuscation password is written into the child's
    # config too (``obfs-password``). The probe output is captured and logged
    # on a startup failure, so leaving it out of this list printed the secret
    # in the clear — the same class of leak the credential masking above
    # exists to prevent.
    obfs_password = str(getattr(cfg, "obfs_password", None) or "").strip()
    if obfs_password:
        secrets.append(obfs_password)
    if dial_proxy_url:
        try:
            parsed = urlparse(dial_proxy_url)
        except ValueError:
            parsed = None
        if parsed is not None:
            secrets.extend(
                part
                for part in (parsed.username, parsed.password)
                if part and unquote(part)
            )
            secrets.extend(
                unquote(part) for part in (parsed.username, parsed.password) if part
            )
    return tuple(secret for secret in secrets if secret)


def _log_probe_output(
    fh: BinaryIO | None,
    *,
    tool: str,
    stream: str,
    secrets: Sequence[str] = (),
) -> None:
    """Log a bounded, redacted tail of one captured stream of a probe process.

    DEVNULL made a startup failure undiagnosable: the exit code was logged,
    but WHY the generated config was rejected (bad inbound, port clash,
    unsupported option) lived in the child's output. Both streams are captured
    because Xray reports config errors on **stdout** at loglevel warning, so a
    stderr-only capture dropped exactly the useful line. The file handle stays
    open for the whole probe — reading via the same handle avoids Windows
    sharing issues — and no pipe is involved, so a chatty process cannot
    deadlock.

    Reading is best effort: a handle that is not seekable/readable (or already
    closed) must never turn a diagnostic into a probe failure.
    """
    if fh is None:
        return
    try:
        fh.seek(0)
        data = fh.read(_PROBE_LOG_READ_BYTES)
    except (OSError, ValueError):
        return
    text = _redact_probe_output(
        data.decode("utf-8", errors="replace").strip(), secrets
    ).strip()
    if text:
        logger.warning("%s %s: %s", tool, stream, text[-_PROBE_LOG_TAIL_CHARS:])


def _log_probe_stderr(
    fh: BinaryIO | None,
    *,
    tool: str,
    secrets: Sequence[str] = (),
) -> None:
    """Log a bounded tail of a probe process's stderr capture."""
    _log_probe_output(fh, tool=tool, stream="stderr", secrets=secrets)


def _log_probe_stdout(
    fh: BinaryIO | None,
    *,
    tool: str,
    secrets: Sequence[str] = (),
) -> None:
    """Log a bounded tail of a probe process's stdout capture."""
    _log_probe_output(fh, tool=tool, stream="stdout", secrets=secrets)


def _raise_if_timeout_only(
    *,
    failures: int,
    saw_definitive_failure: bool,
    tool: str,
    url: str,
) -> None:
    """Turn a dead verdict earned by nothing but timeouts into a no-verdict.

    Every failure of the attempt burned the whole per-URL budget and no
    response ever came back, so nothing in the exchange said the server is
    gone. Recording that as a failure poisons the health history of a config
    that may well be alive (a saturated runner, a burst of free proxies dying),
    and with three or more probe URLs it takes only two stalled requests to do
    it. A definitive non-timeout failure (a status code, a refused connection,
    a rejected certificate) is real evidence and still reads as dead.

    Raises:
        _NoVerdictError: when every failure was a full-budget timeout.
    """
    if failures <= 0 or saw_definitive_failure:
        return
    raise _ProbeTimeoutError(f"{tool} probe timed out on every URL (last: {url})")


async def xray_probe_check(
    cfg: Config,
    *,
    xray_path: str,
    probe_url: str | None = "https://www.gstatic.com/generate_204",
    probe_urls: list[str] | tuple[str, ...] | None = None,
    min_probe_successes: int = 1,
    accepted_status_codes: set[int] | None = None,
    dial_proxy_url: str | None = None,
    require_distinct_outbound_ip: bool = False,
    reject_outbound_ips: set[str] | None = None,
    verify_probe_tls: bool = True,
    timeout: float = 12.0,
    startup_timeout: float = 4.0,
    pin_address: bool = True,
    pinned_offset: int = 0,
    resolve_timeout: float = 5.0,
    per_config_timeout: float | None = None,
    allow_insecure_tls: bool = False,
) -> float | None:
    """Run real HTTPS probes through one Xray outbound.

    Args:
        pin_address: Resolve ``cfg.address`` once and connect to the
            validated literal (DNS rebinding guard, same as the TCP/TLS
            stages). ``False`` keeps the legacy hostname connect — the
            operator's explicit ``check_hostnames: false`` opt-out.
        pinned_offset: Start at the next validated address when retrying
            a transfer that timed out before trying the other addresses.
        per_config_timeout: Hard wall-clock ceiling for the whole probe of
            THIS config, covering every URL attempt and the subprocess.
            Without it a slow chain holds one of the stage's concurrency
            slots for up to ``attempts x (startup + urls x timeout)``
            seconds, starving every other candidate. A timeout leaves no
            verdict (the caller's ``xray_was_checked`` bookkeeping treats
            the config as not-yet-probed, so it retries first next run).
        allow_insecure_tls: The operator's
            ``validator.allow_insecure_tls`` value. Only with it set does a
            link that asks to skip certificate verification reach this
            function; the default ``False`` keeps such a config unsupported.
            Even then it gets NO VERDICT: Xray-core 26.x removed
            ``allowInsecure``, so the child would verify the chain while the
            subscriber's client skips it, and a self-signed endpoint — the
            reason the link carries the flag — would be reported dead.

    Returns:
        Latency in seconds of the successful probe request, or ``None``
        when the config did not pass. Only the successful request is
        timed: time burned on failed probe URLs before it (or on Xray
        startup) says nothing about how fast the config serves traffic,
        and the quality stage drops "slow" configs on exactly this
        number.
    """
    if per_config_timeout is None or per_config_timeout <= 0:
        return await _xray_probe_check_body(
            cfg,
            xray_path=xray_path,
            probe_url=probe_url,
            probe_urls=probe_urls,
            min_probe_successes=min_probe_successes,
            accepted_status_codes=accepted_status_codes,
            dial_proxy_url=dial_proxy_url,
            require_distinct_outbound_ip=require_distinct_outbound_ip,
            reject_outbound_ips=reject_outbound_ips,
            verify_probe_tls=verify_probe_tls,
            timeout=timeout,
            startup_timeout=startup_timeout,
            pin_address=pin_address,
            pinned_offset=pinned_offset,
            resolve_timeout=resolve_timeout,
            allow_insecure_tls=allow_insecure_tls,
        )
    try:
        async with asyncio.timeout(per_config_timeout):
            return await _xray_probe_check_body(
                cfg,
                xray_path=xray_path,
                probe_url=probe_url,
                probe_urls=probe_urls,
                min_probe_successes=min_probe_successes,
                accepted_status_codes=accepted_status_codes,
                dial_proxy_url=dial_proxy_url,
                require_distinct_outbound_ip=require_distinct_outbound_ip,
                reject_outbound_ips=reject_outbound_ips,
                verify_probe_tls=verify_probe_tls,
                timeout=timeout,
                startup_timeout=startup_timeout,
                pin_address=pin_address,
                pinned_offset=pinned_offset,
                resolve_timeout=resolve_timeout,
                allow_insecure_tls=allow_insecure_tls,
            )
    except TimeoutError:
        logger.warning(
            "Xray probe of %s:%s exceeded the %ss per-config ceiling — "
            "treated as not probed.",
            cfg.address,
            cfg.port,
            per_config_timeout,
        )
        raise _NoVerdictError(
            f"per-config ceiling {per_config_timeout}s exceeded",
            reason="budget",
        ) from None


async def _xray_probe_check_body(
    cfg: Config,
    *,
    xray_path: str,
    probe_url: str | None = "https://www.gstatic.com/generate_204",
    probe_urls: list[str] | tuple[str, ...] | None = None,
    min_probe_successes: int = 1,
    accepted_status_codes: set[int] | None = None,
    dial_proxy_url: str | None = None,
    require_distinct_outbound_ip: bool = False,
    reject_outbound_ips: set[str] | None = None,
    verify_probe_tls: bool = True,
    timeout: float = 12.0,
    startup_timeout: float = 4.0,
    pin_address: bool = True,
    pinned_offset: int = 0,
    resolve_timeout: float = 5.0,
    allow_insecure_tls: bool = False,
) -> float | None:
    """Single-config probe body: spawn Xray, run the probe URLs, clean up."""
    if is_blocked_literal(cfg.address):
        logger.warning(
            "Refusing Xray probe of non-public address %s:%s.",
            cfg.address,
            cfg.port,
        )
        return None
    # A config that asks to skip certificate verification (operator opt-in, no
    # pin) cannot be judged here: Xray-core 26.x removed allowInsecure, so the
    # child would dial with the chain verified while the subscriber's client
    # dials with skip-cert-verify. A self-signed endpoint — the whole reason
    # the link carries the flag — then fails the handshake, and reporting that
    # as a verdict marks a live server dead AND records a health failure that
    # can ban it. No verdict is the honest answer: nothing was proven about
    # the handshake the subscriber will actually make.
    if resolve_verification(
        cfg, supports_pin=True, allow_insecure_tls=allow_insecure_tls
    ).bypass:
        logger.warning(
            "Xray probe of %s:%s skipped: the link asks to skip certificate "
            "verification and Xray-core can no longer do that, so the probe "
            "cannot reproduce the subscriber's handshake. No verdict recorded.",
            cfg.address,
            cfg.port,
        )
        raise _NoVerdictError(
            "Xray-core cannot skip certificate verification",
            reason="unsupported",
        )

    pinned_addresses: list[str | None] = []
    if pin_address:
        pinned_addresses.extend(
            await resolve_pinned_addresses(
                cfg.address,
                timeout=resolve_timeout,
            )
        )
        if not pinned_addresses:
            logger.warning(
                "Xray probe of %s:%s skipped — no validated public address "
                "(DNS pin failed).",
                cfg.address,
                cfg.port,
            )
            raise _NoVerdictError("DNS pin failed", reason="dns")
    else:
        pinned_addresses = [None]

    offset = pinned_offset % len(pinned_addresses)
    for pinned_address in pinned_addresses[offset:] + pinned_addresses[:offset]:
        result = await _xray_probe_pinned(
            cfg,
            xray_path=xray_path,
            probe_url=probe_url,
            probe_urls=probe_urls,
            min_probe_successes=min_probe_successes,
            accepted_status_codes=accepted_status_codes,
            dial_proxy_url=dial_proxy_url,
            require_distinct_outbound_ip=require_distinct_outbound_ip,
            reject_outbound_ips=reject_outbound_ips,
            verify_probe_tls=verify_probe_tls,
            timeout=timeout,
            startup_timeout=startup_timeout,
            pinned_address=pinned_address,
            # Forwarded, not dropped: the child runs the outbound this builds,
            # so an opt-in accepted by is_xray_supported() but not handed on
            # here produced a config the builder refuses — the probe died on
            # "cannot build xray config" and the config got NO verdict at all
            # instead of the dial the operator asked for.
            allow_insecure_tls=allow_insecure_tls,
        )
        if result is not None:
            return result
    return None


async def _xray_probe_pinned(
    cfg: Config,
    *,
    xray_path: str,
    probe_url: str | None,
    probe_urls: list[str] | tuple[str, ...] | None,
    min_probe_successes: int,
    accepted_status_codes: set[int] | None,
    dial_proxy_url: str | None,
    require_distinct_outbound_ip: bool,
    reject_outbound_ips: set[str] | None,
    verify_probe_tls: bool,
    timeout: float,
    startup_timeout: float,
    pinned_address: str | None,
    allow_insecure_tls: bool = False,
) -> float | None:
    # An unusable dial proxy is not this config's fault and must not abort the
    # caller's whole attempt loop, so it is rejected before anything is
    # reserved: the cost is a warning and a skipped attempt, nothing else.
    _reject_malformed_dial_proxy(dial_proxy_url)
    try:
        socks_port = _free_local_port()
    except OSError as exc:
        logger.warning("Cannot reserve a local SOCKS port for the Xray probe: %s", exc)
        raise _NoVerdictError("no free local port", reason="port") from exc

    # Set when the child could not be confirmed gone: the verdict is then
    # discarded and the port number stays reserved (see _terminate_probe_process).
    exit_ambiguous = False
    try:
        xray_config = build_xray_config(
            cfg,
            socks_port,
            dial_proxy_url=dial_proxy_url,
            pinned_address=pinned_address,
            # The operator's explicit opt-in, applied to the outbound the child
            # actually runs: without it a link asking to skip certificate
            # verification yields None here and the config is reported as
            # "no verdict" rather than probed with the bypass the twins would
            # publish it under.
            allow_insecure_tls=allow_insecure_tls,
        )
        if xray_config is None:
            raise _NoVerdictError("cannot build xray config", reason="unsupported")

        urls = _normalize_probe_urls(probe_url, probe_urls)
        required_successes = min(len(urls), max(1, min_probe_successes))
        accepted = accepted_status_codes or _DEFAULT_ACCEPTED_STATUS_CODES
        rejected_ips = {
            str(ip).strip() for ip in (reject_outbound_ips or set()) if str(ip).strip()
        }
        secrets = _probe_output_secrets(cfg, dial_proxy_url)

        with tempfile.TemporaryDirectory(
            prefix="vpnparser-xray-",
            ignore_cleanup_errors=True,
        ) as tmpdir:
            config_path = Path(tmpdir) / "config.json"
            config_path.write_text(json.dumps(xray_config), encoding="utf-8")
            # "w+b", not "wb": the diagnostic readers below read these handles
            # back, and read() on a write-only BufferedWriter raises
            # io.UnsupportedOperation — a subclass of OSError, so an `except
            # OSError` around it swallows the failure and every startup
            # diagnostic is silently dropped, leaving only an undiagnosable
            # "xray startup failed". Both streams are captured: Xray reports
            # config errors on stdout at loglevel warning.
            err_fh = (Path(tmpdir) / "stderr.log").open("w+b")
            out_fh = (Path(tmpdir) / "stdout.log").open("w+b")
            # Opened before the spawn so the child can be in it from the
            # moment it exists. Inert (and free) off Windows.
            job = ProcessJob()
            try:
                proc = await asyncio.create_subprocess_exec(
                    xray_path,
                    "run",
                    "-config",
                    str(config_path),
                    stdout=out_fh,
                    stderr=err_fh,
                    env=_child_env(),
                    cwd=tmpdir,
                )
            except OSError as exc:
                job.close()
                _close_probe_logs(err_fh, out_fh)
                logger.warning("Cannot start Xray from %s: %s", xray_path, exc)
                raise _NoVerdictError("cannot start xray", reason="startup") from exc
            except BaseException:
                # Cancellation / any non-OSError here used to leak the handles
                # (and with them the temp dir on Windows) because the closing
                # `finally` belongs to the block below.
                job.close()
                _close_probe_logs(err_fh, out_fh)
                raise
            _attach_probe_to_job(job, proc)
            verdict: float | None = None
            try:
                if not await _wait_for_port(socks_port, startup_timeout, proc=proc):
                    _log_probe_stderr(err_fh, tool="Xray", secrets=secrets)
                    _log_probe_stdout(out_fh, tool="Xray", secrets=secrets)
                    raise _NoVerdictError("xray startup failed", reason="startup")
                successes = 0
                failures_allowed = len(urls) - required_successes
                failures = 0
                identity_ok = False
                success_latency: float | None = None
                consecutive_full_timeouts = 0
                # At least one URL answering (a status code, a refusal) is
                # what separates a dead server from a stalled tunnel; without
                # one, the verdict is a no-verdict (see _raise_if_timeout_only).
                saw_definitive_failure = False
                for url in urls:
                    probe_started = time.monotonic()
                    strict_reconnect = is_transfer_reconnect(url, urls)
                    after_transfer = (
                        strict_reconnect
                        and len(urls) == 2
                        and urls[0] in TRANSFER_PROBE_URLS
                        and successes == 1
                    )
                    reconnect_latency = None
                    if after_transfer:
                        reconnect_latency = await _https_transfer_reconnect(
                            socks_port=socks_port,
                            probe_url=url,
                            timeout=timeout,
                            verify_tls=verify_probe_tls,
                        )
                        status_code, body = (
                            204 if reconnect_latency is not None else None,
                            "",
                        )
                    else:
                        status_code, body = await _https_probe_response(
                            socks_port=socks_port,
                            probe_url=url,
                            timeout=timeout,
                            verify_tls=verify_probe_tls,
                            strict_reconnect=strict_reconnect,
                        )
                    if proc.returncode is not None:
                        # The child died mid-request: log what it said before
                        # the temp dir and its output go away.
                        _log_probe_stderr(err_fh, tool="Xray", secrets=secrets)
                        _log_probe_stdout(out_fh, tool="Xray", secrets=secrets)
                        raise _NoVerdictError(
                            "xray exited during probe",
                            reason="process_exited",
                        )
                    if after_transfer and reconnect_latency is None:
                        raise _TransferReconnectError(
                            "Xray transfer succeeded but neither reconnect verified"
                        )
                    elapsed = time.monotonic() - probe_started
                    if status_code in accepted:
                        consecutive_full_timeouts = 0
                        successes += 1
                        success_latency = (
                            reconnect_latency if after_transfer else elapsed
                        )
                        outbound_ip = _extract_probe_ip(body)
                        if (
                            outbound_ip
                            and outbound_ip not in rejected_ips
                            and not _is_local_outbound_ip(outbound_ip)
                        ):
                            identity_ok = True
                        if successes >= required_successes and (
                            not require_distinct_outbound_ip or identity_ok
                        ):
                            verdict = success_latency
                            break
                        continue

                    failures += 1
                    if elapsed >= timeout * _PROBE_TIMEOUT_FRACTION:
                        consecutive_full_timeouts += 1
                        if consecutive_full_timeouts >= _PROBE_TIMEOUTS_TO_BAIL:
                            _raise_if_timeout_only(
                                failures=failures,
                                saw_definitive_failure=saw_definitive_failure,
                                tool="Xray",
                                url=url,
                            )
                            break
                    else:
                        consecutive_full_timeouts = 0
                        saw_definitive_failure = True
                    if failures > failures_allowed:
                        _raise_if_timeout_only(
                            failures=failures,
                            saw_definitive_failure=saw_definitive_failure,
                            tool="Xray",
                            url=url,
                        )
                        break
                else:
                    # The URLs ran out below the required successes (a success
                    # that meets the bar breaks out of the loop above). An empty
                    # list means there was nothing to probe at all.
                    _raise_if_timeout_only(
                        failures=failures,
                        saw_definitive_failure=saw_definitive_failure,
                        tool="Xray",
                        url=urls[-1] if urls else "<no probe url>",
                    )
            finally:
                try:
                    exited, cancelled = await _terminate_probe_process(proc)
                    exit_ambiguous = not exited
                    _close_probe_logs(err_fh, out_fh)
                    with contextlib.suppress(Exception):
                        config_path.unlink()
                    with contextlib.suppress(Exception):
                        shutil.rmtree(tmpdir, ignore_errors=True)
                    if cancelled:
                        raise asyncio.CancelledError
                finally:
                    # Last resort, and deliberately after everything above: the
                    # explicit kill ran first and its result already decided
                    # the port quarantine. Handing the job back is what makes
                    # an interrupted run leave nothing behind on Windows — the
                    # OS terminates whatever the job still holds as the handle
                    # goes away, which it does even when this process is
                    # killed outright and none of the above could run.
                    job.close()
        if exit_ambiguous:
            logger.warning(
                "Xray probe of %s:%s could not be confirmed dead after kill(); "
                "keeping the SOCKS port %d reserved and discarding the verdict.",
                cfg.address,
                cfg.port,
                socks_port,
            )
            raise _NoVerdictError(
                "xray process did not confirm termination",
                reason="process_cleanup",
            )
        return verdict
    finally:
        # Never hand a number back that the child may still be listening on:
        # quarantine it instead, so a later probe cannot read this child's
        # answers as its own until a bind proves the listener gone.
        if exit_ambiguous:
            _quarantine_local_port(socks_port)
        else:
            _release_local_port(socks_port)


def _collect_no_verdict_stats(
    stats: dict[str, Any] | None,
    configs: list[Config],
) -> None:
    if stats is None:
        return
    counts: dict[str, int] = {}
    for cfg in configs:
        if cfg.xray_was_checked:
            continue
        reason = getattr(cfg, "xray_no_verdict_reason", "unknown") or "unknown"
        counts[reason] = counts.get(reason, 0) + 1
    # A shared stats dict spans fresh/retry/stale passes: keep every pass's
    # no-verdict outcome instead of overwriting the previous counts.
    existing = stats.get("no_verdict_reasons")
    merged = dict(existing) if isinstance(existing, dict) else {}
    for reason, count in counts.items():
        merged[reason] = int(merged.get(reason, 0)) + count
    stats["no_verdict_reasons"] = dict(sorted(merged.items()))


async def validate_configs_xray(
    configs: list[Config],
    *,
    xray_path: str,
    probe_url: str = "https://www.gstatic.com/generate_204",
    probe_urls: list[str] | tuple[str, ...] | None = None,
    min_probe_successes: int = 1,
    attempts_per_config: int = 1,
    min_attempt_successes: int = 1,
    probe_proxy_urls: list[str] | tuple[str, ...] | None = None,
    min_proxy_successes: int = 0,
    probe_via_proxies: bool = False,
    proxy_latency_ms: dict[str, float] | None = None,
    require_distinct_outbound_ip: bool = False,
    verify_probe_tls: bool = True,
    check_hostnames: bool = True,
    resolve_timeout: float = 5.0,
    timeout: float = 12.0,
    startup_timeout: float = 4.0,
    concurrency: int = 6,
    max_alive: int = 0,
    progress_label: str = "",
    time_budget_seconds: float = 0.0,
    deadline: float | None = None,
    per_config_timeout: float | None = None,
    per_config_deadlines: dict[int, float] | None = None,
    allow_insecure_tls: bool = False,
    stats: dict[str, Any] | None = None,
) -> list[Config]:
    """Return configs that can pass a real HTTPS probe through Xray.

    ``probe_urls`` is the authoritative list of probe targets; ``probe_url`` is
    a fallback used only when that list is empty — see
    :func:`_normalize_probe_urls`.

    With ``probe_via_proxies`` the *primary* attempts dial the VPN server
    through the SOCKS pool (rotated per attempt): runners in GitHub Actions
    data centers are exactly the traffic RU servers block or drop, so a
    direct probe from there marks living configs dead. The direct path stays
    in use whenever the pool is empty.

    Args:
        time_budget_seconds: Wall-clock budget measured from THIS call
            (0 = off). Kept for standalone callers.
        deadline: Absolute ``time.monotonic()`` deadline shared across the
            fresh/retry/stale passes of one list. When given it wins over
            ``time_budget_seconds`` — without it, three passes each starting
            their own clock meant up to 3x the configured stage budget.
        per_config_deadlines: Mutable deadlines keyed by config identity. The
            orchestrator reuses one mapping across its fresh/retry calls so a
            config cannot receive a fresh ceiling for every pass.
        allow_insecure_tls: The operator's ``validator.allow_insecure_tls``
            value. It decides whether a link asking to skip certificate
            verification reaches the probe at all. The child gets no bypass
            flag — Xray-core 26.x removed ``allowInsecure`` — so such a config
            gets no verdict instead of a false "dead".
        stats: Optional mutable aggregate for attempt, retry and no-verdict
            outcomes. Every config without a verdict also carries its reason
            on ``cfg.xray_no_verdict_reason`` for the caller's summary.
    """
    if not configs:
        return []

    input_configs = configs
    for cfg in input_configs:
        cfg.xray_was_checked = False
        # None = no verdict yet. False here used to turn every
        # budget-skipped/cancelled candidate into a health-history
        # failure via the shared probe_log (which holds references).
        cfg.is_alive = None
        # Default for a task that never starts; every path that knows a more
        # specific cause overwrites it below.
        cfg.xray_no_verdict_reason = "early_stop"
    public_configs = await filter_public_configs(
        input_configs,
        stage="Xray probe",
        check_hostnames=check_hostnames,
        resolve_timeout=resolve_timeout,
    )
    if len(public_configs) != len(input_configs):
        kept_ids = {id(cfg) for cfg in public_configs}
        for cfg in input_configs:
            if id(cfg) not in kept_ids:
                cfg.xray_no_verdict_reason = "address_filtered"
    configs = public_configs
    if not configs:
        _collect_no_verdict_stats(stats, input_configs)
        return []
    # Blocking filesystem scan — off the event loop.
    await asyncio.to_thread(_sweep_stale_probe_dirs)

    def _bump(section: str, key: str) -> None:
        if stats is not None:
            bucket = stats.setdefault(section, {})
            bucket[key] = bucket.get(key, 0) + 1

    def _count_attempt() -> None:
        if stats is not None:
            stats["attempts"] = stats.get("attempts", 0) + 1

    semaphore = asyncio.Semaphore(max(1, concurrency))
    alive: list[Config] = []
    alive_lock = asyncio.Lock()
    done_event = asyncio.Event()
    # Heartbeat counters: the stage used to be "silent by design", which left
    # operators unable to tell a healthy grind from a dead-proxy spiral during
    # a 1-3h run. done_count increments are plain int ops — asyncio keeps
    # them race-free within one loop. no_verdict_count tracks infra/timeout
    # skips separately so the finished line does not misread them as
    # early-stop remainder.
    done_count = 0
    no_verdict_count = 0
    total_count = len(configs)
    # Configs that got no verdict purely because every pool entry they could
    # use was malformed. Reported as one aggregate line: the per-config warning
    # would otherwise repeat the same operator typo once per candidate.
    unusable_proxy_no_verdict = 0
    # Time budget (0 = off): a deadline past which no NEW candidate starts —
    # a runaway stage stops gracefully instead of grinding for hours. An
    # explicit absolute ``deadline`` (shared across the list's passes) wins
    # over the per-call duration so N passes cannot multiply the budget.
    budget_deadline: float | None
    if deadline is not None:
        budget_deadline = deadline
    else:
        budget_deadline = (
            time.monotonic() + time_budget_seconds if time_budget_seconds > 0 else None
        )
    budget_skipped = 0
    proxy_urls = [
        str(url).strip() for url in (probe_proxy_urls or []) if str(url).strip()
    ]
    if probe_via_proxies and not proxy_urls:
        logger.info(
            "probe_via_proxies requested but the proxy pool is empty; "
            "probing directly.",
        )
    elif probe_via_proxies and min_proxy_successes > 0:
        logger.warning(
            "probe_via_proxies routes every attempt through the pool; "
            "min_proxy_successes=%d is not enforced separately in this mode.",
            min_proxy_successes,
        )
    reject_ips: set[str] = set()
    proxy_reject_ips: dict[str, set[str]] = {}
    proxy_identity_known: dict[str, bool] = {}
    probe_targets = _normalize_probe_urls(probe_url, probe_urls)
    if require_distinct_outbound_ip:
        identity_urls = [
            url
            for url in probe_targets
            if url in _DEFAULT_IDENTITY_PROBE_URLS
            or "ipify" in url
            or "cdn-cgi/trace" in url
        ]
        identity_urls = identity_urls or list(_DEFAULT_IDENTITY_PROBE_URLS)
        # The distinct-IP verdict reads the outbound IP out of a probe body, so
        # the probes themselves must hit an identity endpoint. A status-only
        # target (generate_204) has an empty body and would fail every config.
        probe_targets = [
            *probe_targets,
            *[url for url in identity_urls if url not in probe_targets],
        ]
        try:
            direct_ip = await discover_public_ip(
                probe_urls=identity_urls,
                timeout=timeout,
                verify_tls=verify_probe_tls,
            )
        except Exception as exc:
            logger.warning(
                "Cannot determine direct public IP: %s.",
                type(exc).__name__,
            )
            direct_ip = None
        if not isinstance(direct_ip, str) or not direct_ip.strip():
            logger.warning(
                "require_distinct_outbound_ip is True but cannot determine "
                "direct public IP — failing closed (no configs pass).",
            )
            return []
        reject_ips.add(direct_ip.strip())
        if proxy_urls:
            proxy_results = await asyncio.gather(
                *[
                    discover_public_ip(
                        probe_urls=identity_urls,
                        proxy_url=proxy_url,
                        timeout=timeout,
                        verify_tls=verify_probe_tls,
                    )
                    for proxy_url in proxy_urls
                ],
                return_exceptions=True,
            )
            for proxy_url, found in zip(proxy_urls, proxy_results, strict=False):
                proxy_identity_known[proxy_url] = False
                proxy_reject_ips[proxy_url] = set(reject_ips)
                if isinstance(found, BaseException):
                    logger.warning(
                        "Cannot determine public IP for proxy %s: %s.",
                        redact_proxy_url(proxy_url),
                        type(found).__name__,
                    )
                    continue
                if isinstance(found, str) and found.strip():
                    proxy_identity_known[proxy_url] = True
                    proxy_reject_ips[proxy_url].add(found.strip())
                else:
                    logger.warning(
                        "Cannot determine public IP for proxy %s.",
                        redact_proxy_url(proxy_url),
                    )

    eligible_proxy_urls = [
        proxy_url
        for proxy_url in proxy_urls
        if not require_distinct_outbound_ip
        or proxy_identity_known.get(proxy_url, False)
    ]

    async def _check_one(cfg: Config) -> None:
        nonlocal done_count, budget_skipped, no_verdict_count
        nonlocal unusable_proxy_no_verdict
        if done_event.is_set():
            return
        async with semaphore:
            if done_event.is_set():
                return
            # Time budget: candidates arriving after the deadline get no
            # verdict (xray_was_checked stays False), so the health history
            # counts nothing against them and the next run probes them
            # first — a safety net against a runaway stage, not a verdict.
            if budget_deadline is not None and time.monotonic() >= budget_deadline:
                budget_skipped += 1
                cfg.xray_was_checked = False
                cfg.is_alive = None
                cfg.xray_no_verdict_reason = "budget"
                return
            config_deadline: float | None = None
            if per_config_deadlines is not None:
                config_deadline = per_config_deadlines.get(id(cfg))
            if (
                per_config_timeout is not None
                and per_config_timeout > 0
                and config_deadline is None
            ):
                config_deadline = time.monotonic() + per_config_timeout
                if per_config_deadlines is not None:
                    per_config_deadlines[id(cfg)] = config_deadline

            def remaining_budget() -> float | None:
                if config_deadline is None:
                    return None
                return config_deadline - time.monotonic()

            cfg.xray_was_checked = True
            attempts = max(1, attempts_per_config)
            required_attempts = min(attempts, max(1, min_attempt_successes))
            failures_allowed = attempts - required_attempts
            attempt_successes = 0
            attempt_failures = 0
            download_failures = 0
            timeout_attempts = 0
            no_verdict_attempts = 0
            inconclusive_reason = ""
            reconnect_unverified = False
            successful_latencies: list[float] = []
            cfg.xray_attempt_successes = 0
            cfg.xray_attempts_per_config = attempts
            cfg.xray_proxy_successes = 0
            cfg.xray_proxy_checks = len(eligible_proxy_urls)
            # In via-proxy mode each retry moves to the next rotated proxy:
            # retrying through the same dead proxy would prove nothing.
            attempt_proxies = (
                _rotated_proxy_urls_for_config(cfg, eligible_proxy_urls)
                if probe_via_proxies and eligible_proxy_urls
                else []
            )
            if probe_via_proxies and proxy_urls and not attempt_proxies:
                logger.warning(
                    "No proxy with a known public identity is available for "
                    "the Xray probe; recording no verdict.",
                )
                cfg.xray_was_checked = False
                cfg.is_alive = None
                cfg.xray_no_verdict_reason = "proxy_identity"
                no_verdict_count += 1
                return
            # Pool entries no builder can use. They are collected here instead of
            # aborting the loop: one typo in the operator's pool must not strip
            # every remaining attempt (and every other proxy) of a verdict.
            unusable_proxies: set[str] = set()
            malformed_skips = 0

            def _next_dial_proxy(attempt_index: int) -> str | None:
                if not attempt_proxies:
                    return None
                for offset in range(len(attempt_proxies)):
                    candidate = attempt_proxies[
                        (attempt_index + offset) % len(attempt_proxies)
                    ]
                    if candidate not in unusable_proxies:
                        return candidate
                return None

            for attempt_index in range(attempts):
                if done_event.is_set():
                    # Enough configs are alive already. Stopping between two
                    # attempts saves a full Xray startup per remaining attempt;
                    # the config goes back to "not checked" so the health
                    # history records no verdict it never earned.
                    cfg.xray_was_checked = False
                    cfg.is_alive = None
                    cfg.xray_no_verdict_reason = "early_stop"
                    return
                if budget_deadline is not None and time.monotonic() >= budget_deadline:
                    cfg.xray_was_checked = False
                    cfg.is_alive = None
                    cfg.xray_no_verdict_reason = "budget"
                    no_verdict_count += 1
                    return
                remaining = remaining_budget()
                if remaining is not None and remaining <= 0:
                    cfg.xray_was_checked = False
                    cfg.is_alive = None
                    cfg.xray_no_verdict_reason = "budget"
                    no_verdict_count += 1
                    return
                dial_proxy_url = _next_dial_proxy(attempt_index)
                if attempt_proxies and dial_proxy_url is None:
                    # Every entry this config could use is malformed. That is a
                    # pool problem, not a verdict about the config: report it as
                    # no verdict (aggregated once per stage below).
                    logger.debug(
                        "Xray probe of %s:%s has no usable proxy left in the pool "
                        "(%d malformed entr(y/ies) skipped).",
                        cfg.address,
                        cfg.port,
                        len(unusable_proxies),
                    )
                    cfg.xray_was_checked = False
                    cfg.is_alive = None
                    cfg.xray_no_verdict_reason = "malformed_proxy"
                    no_verdict_count += 1
                    unusable_proxy_no_verdict += 1
                    return
                _count_attempt()
                try:
                    probe_latency = await xray_probe_check(
                        cfg,
                        xray_path=xray_path,
                        probe_url=None,
                        probe_urls=transfer_attempt_urls(
                            probe_targets, download_failures
                        ),
                        min_probe_successes=min_probe_successes,
                        dial_proxy_url=dial_proxy_url,
                        require_distinct_outbound_ip=require_distinct_outbound_ip,
                        # A proxied attempt must also reject the proxy's own
                        # exit IP: a "VPN" whose outbound equals the SOCKS
                        # proxy's exit is just the proxy itself.
                        reject_outbound_ips=(
                            proxy_reject_ips[dial_proxy_url]
                            if dial_proxy_url and require_distinct_outbound_ip
                            else reject_ips
                        ),
                        verify_probe_tls=verify_probe_tls,
                        timeout=timeout,
                        startup_timeout=startup_timeout,
                        pin_address=check_hostnames,
                        pinned_offset=timeout_attempts,
                        resolve_timeout=resolve_timeout,
                        # A per-config ceiling keeps one slow URL chain from
                        # holding a stage semaphore slot for minutes; the
                        # docstring of xray_probe_check carries the arithmetic.
                        per_config_timeout=remaining,
                        allow_insecure_tls=allow_insecure_tls,
                    )
                except _MalformedDialProxyError as exc:
                    # The dial proxy itself is unusable: skip it and try the
                    # next one instead of abandoning the remaining attempts.
                    _bump("attempt_results", "malformed_proxy")
                    unusable_proxies.add(exc.proxy_url)
                    malformed_skips += 1
                    continue
                except _TransferReconnectError:
                    _bump("attempt_results", "reconnect_unverified")
                    reconnect_unverified = True
                    attempt_failures += 1
                    if attempt_failures > failures_allowed:
                        break
                    continue
                except _NoVerdictError as exc:
                    _bump("attempt_results", "no_verdict")
                    if exc.reason not in _RETRYABLE_NO_VERDICT_REASONS:
                        cfg.xray_was_checked = False
                        cfg.is_alive = None
                        cfg.xray_no_verdict_reason = exc.reason
                        no_verdict_count += 1
                        return
                    # One timeout or startup/DNS hiccup says nothing about the
                    # server. Spend another bounded attempt through the next
                    # rotated proxy; the loop and budget checks cap the total.
                    inconclusive_reason = exc.reason
                    no_verdict_attempts += 1
                    if exc.reason == "timeout":
                        timeout_attempts += 1
                        # A stalled download keeps the transfer semantics: it
                        # switches to the fallback server and spends the dead
                        # attempt allowance, so a run of timeouts still stops
                        # inside the existing attempt budget.
                        download_failures += 1
                        attempt_failures += 1
                        if attempt_failures > failures_allowed:
                            break
                    continue
                if probe_latency is not None:
                    _bump("attempt_results", "success")
                    raw_ms = float(probe_latency) * 1000.0
                    # A via-proxy latency includes the proxy's own dial hop;
                    # subtracting its health baseline keeps the quality stage
                    # from slow-dropping configs that are only as slow as the
                    # free proxy they were probed through. A corrupt baseline
                    # must not crash the stage: fail closed to zero.
                    try:
                        baseline = (
                            float(proxy_latency_ms.get(str(dial_proxy_url), 0.0))
                            if dial_proxy_url and proxy_latency_ms
                            else 0.0
                        )
                    except (TypeError, ValueError, OverflowError):
                        baseline = 0.0
                    if not math.isfinite(baseline) or baseline < 0:
                        baseline = 0.0
                    successful_latencies.append(max(raw_ms - baseline, 1.0))
                    attempt_successes += 1
                    if attempt_successes >= required_attempts:
                        break
                    continue

                _bump("attempt_results", "dead")
                attempt_failures += 1
                download_failures += 1
                if attempt_failures > failures_allowed:
                    break

            if (
                no_verdict_attempts or reconnect_unverified
            ) and attempt_successes < required_attempts:
                # Inconclusive attempts must never poison the health history.
                cfg.xray_was_checked = False
                cfg.is_alive = None
                cfg.xray_no_verdict_reason = (
                    inconclusive_reason if no_verdict_attempts else "reconnect"
                )
                no_verdict_count += 1
                return
            if malformed_skips >= attempts:
                # Every attempt of this config was skipped for the same reason —
                # the pool entries it could use are malformed. The config was
                # never probed, so it gets no verdict instead of a failure.
                logger.debug(
                    "Xray probe of %s:%s had no usable proxy among %d attempt(s).",
                    cfg.address,
                    cfg.port,
                    attempts,
                )
                cfg.xray_was_checked = False
                cfg.is_alive = None
                cfg.xray_no_verdict_reason = "malformed_proxy"
                no_verdict_count += 1
                unusable_proxy_no_verdict += 1
                return

            ok = attempt_successes >= required_attempts
            proxy_successes = 0
            proxy_inconclusive_reason = ""
            required_proxy_successes = max(0, min_proxy_successes)
            # With required_proxy_successes == 0 the requirement is already met,
            # so the loop would only burn one Xray startup per dead proxy.
            # In via-proxy mode the attempts above already ran through the
            # pool, so extra direct-mode proxy checks are redundant.
            if (
                ok
                and not probe_via_proxies
                and proxy_urls
                and required_proxy_successes > 0
            ):
                if (
                    require_distinct_outbound_ip
                    and len(eligible_proxy_urls) < required_proxy_successes
                ):
                    cfg.xray_was_checked = False
                    cfg.is_alive = None
                    cfg.xray_no_verdict_reason = "proxy_identity"
                    no_verdict_count += 1
                    return
                for proxy_url in _rotated_proxy_urls_for_config(
                    cfg,
                    eligible_proxy_urls,
                ):
                    if (
                        budget_deadline is not None
                        and time.monotonic() >= budget_deadline
                    ):
                        cfg.xray_was_checked = False
                        cfg.is_alive = None
                        cfg.xray_no_verdict_reason = "budget"
                        no_verdict_count += 1
                        return
                    remaining = remaining_budget()
                    if remaining is not None and remaining <= 0:
                        cfg.xray_was_checked = False
                        cfg.is_alive = None
                        cfg.xray_no_verdict_reason = "budget"
                        no_verdict_count += 1
                        return
                    _count_attempt()
                    try:
                        proxy_ok = (
                            await xray_probe_check(
                                cfg,
                                xray_path=xray_path,
                                probe_url=None,
                                probe_urls=probe_targets,
                                min_probe_successes=min_probe_successes,
                                dial_proxy_url=proxy_url,
                                require_distinct_outbound_ip=require_distinct_outbound_ip,
                                reject_outbound_ips=(
                                    proxy_reject_ips[proxy_url]
                                    if require_distinct_outbound_ip
                                    else reject_ips
                                ),
                                verify_probe_tls=verify_probe_tls,
                                timeout=timeout,
                                startup_timeout=startup_timeout,
                                # Same verdict path as the primary attempt: with
                                # check_hostnames=false this check used to re-pin
                                # via DNS while the main probe skipped it.
                                pin_address=check_hostnames,
                                resolve_timeout=resolve_timeout,
                                per_config_timeout=remaining,
                                allow_insecure_tls=allow_insecure_tls,
                            )
                            is not None
                        )
                    except _MalformedDialProxyError as exc:
                        # A pool entry no builder can use: skip it, the
                        # remaining proxies can still satisfy
                        # min_proxy_successes.
                        _bump("attempt_results", "malformed_proxy")
                        unusable_proxies.add(exc.proxy_url)
                        continue
                    except _NoVerdictError as exc:
                        _bump("attempt_results", "no_verdict")
                        if exc.reason not in _RETRYABLE_NO_VERDICT_REASONS:
                            cfg.xray_was_checked = False
                            cfg.is_alive = None
                            cfg.xray_no_verdict_reason = exc.reason
                            no_verdict_count += 1
                            return
                        # A transient failure through one proxy says nothing
                        # about the config; try the next rotated proxy while
                        # attempts and the per-config budget allow it.
                        proxy_inconclusive_reason = exc.reason
                        continue
                    if proxy_ok:
                        _bump("attempt_results", "success")
                        proxy_successes += 1
                        if proxy_successes >= required_proxy_successes:
                            break
                    else:
                        _bump("attempt_results", "dead")
                else:
                    # The pool held nothing but malformed entries: the config
                    # itself was never judged, so no verdict (not a failure).
                    if unusable_proxies and all(
                        candidate in unusable_proxies
                        for candidate in _rotated_proxy_urls_for_config(
                            cfg,
                            eligible_proxy_urls,
                        )
                    ):
                        logger.debug(
                            "Xray probe of %s:%s: every pool proxy was malformed "
                            "— recording no verdict.",
                            cfg.address,
                            cfg.port,
                        )
                        cfg.xray_was_checked = False
                        cfg.is_alive = None
                        cfg.xray_no_verdict_reason = "malformed_proxy"
                        no_verdict_count += 1
                        unusable_proxy_no_verdict += 1
                        return
                if (
                    proxy_successes < required_proxy_successes
                    and proxy_inconclusive_reason
                ):
                    cfg.xray_was_checked = False
                    cfg.is_alive = None
                    cfg.xray_no_verdict_reason = proxy_inconclusive_reason
                    no_verdict_count += 1
                    return
                ok = proxy_successes >= required_proxy_successes

            cfg.xray_attempt_successes = attempt_successes
            cfg.xray_attempts_per_config = attempts
            cfg.xray_proxy_successes = proxy_successes
            cfg.xray_proxy_checks = len(eligible_proxy_urls)
            if successful_latencies:
                successful_latencies.sort()
                mid = len(successful_latencies) // 2
                cfg.latency_ms = successful_latencies[mid]
            cfg.is_alive = ok
            cfg.xray_no_verdict_reason = None
            if (
                ok
                and (
                    timeout_attempts or no_verdict_attempts or proxy_inconclusive_reason
                )
                and stats is not None
            ):
                stats["recovered_after_inconclusive"] = (
                    stats.get("recovered_after_inconclusive", 0) + 1
                )
            done_count += 1
            if not ok:
                return
            async with alive_lock:
                alive.append(cfg)
                if max_alive > 0 and len(alive) >= max_alive:
                    done_event.set()

    async def _report_progress() -> None:
        # Heartbeat: one line per interval instead of 96 minutes of silence.
        # Small candidate sets skip it — tests and tiny lists gain nothing.
        if not progress_label or total_count < 50:
            return
        while True:
            await asyncio.sleep(_PROBE_HEARTBEAT_SECONDS)
            logger.info(
                "%s progress: %d/%d checked, %d alive.",
                progress_label,
                done_count,
                total_count,
                len(alive),
            )

    progress_task = asyncio.create_task(_report_progress())
    tasks = [asyncio.create_task(_check_one(cfg)) for cfg in configs]

    try:
        if max_alive > 0:
            # Same early stop as the TCP stage: without cancelling the
            # in-flight probes the stage still waits for the slowest one — up
            # to attempts * (startup + probes) seconds — after its goal is
            # reached. Raced via gather() so the whole pending set does not
            # get re-registered into asyncio.wait on every completion, and so
            # an outer cancellation cannot orphan in-flight probes.
            gather_task: asyncio.Future[Any] = asyncio.gather(
                *tasks, return_exceptions=True
            )
            done_task = asyncio.ensure_future(done_event.wait())
            try:
                await asyncio.wait(
                    [gather_task, done_task],
                    return_when=asyncio.FIRST_COMPLETED,
                )
            except asyncio.CancelledError:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                done_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await gather_task
                with contextlib.suppress(asyncio.CancelledError):
                    await done_task
                raise
            finally:
                if done_task.done() and not done_event.is_set():
                    done_event.set()
                for task in tasks:
                    if not task.done():
                        task.cancel()
                done_task.cancel()
            # Pending workers are already unwinding. Keep shutdown from
            # cancelling them again while they terminate their child process.
            try:
                results = await asyncio.shield(gather_task)
            except asyncio.CancelledError:
                await gather_task
                raise
            finally:
                await asyncio.gather(done_task, return_exceptions=True)
        else:
            # With no prior early stop, gather cancels and reaps its own workers.
            results = await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        # An external cancellation (runner shutdown) must not strand the
        # heartbeat task: it would keep sleeping until the loop closes.
        progress_task.cancel()
        await asyncio.gather(progress_task, return_exceptions=True)
    logger.info(
        "%s finished: %d/%d checked, %d alive%s%s.",
        progress_label or "Xray stage",
        done_count,
        total_count,
        len(alive),
        f", {no_verdict_count} no-verdict" if no_verdict_count else "",
        (
            ""
            if done_count + budget_skipped + no_verdict_count >= total_count
            else " (remainder skipped by early stop)"
        ),
    )
    if budget_skipped:
        logger.warning(
            "%s time budget (%.0fs) hit: %d candidate(s) left unprobed "
            "(no verdict recorded, they retry first next run).",
            progress_label or "Xray stage",
            time_budget_seconds,
            budget_skipped,
        )
    if unusable_proxy_no_verdict:
        # One aggregate line for the whole stage: the per-proxy warning above
        # says which entry is broken, this says how much of the run it cost.
        logger.warning(
            "%s: %d candidate(s) got no verdict because every probe proxy they "
            "could use was malformed — fix the proxy pool (see the 'Skipping "
            "unusable probe proxy' warning).",
            progress_label or "Xray stage",
            unusable_proxy_no_verdict,
        )
    for cfg, result in zip(configs, results, strict=False):
        if isinstance(result, asyncio.CancelledError):
            # A cancelled probe reached no verdict, so it must not leave the
            # config marked as attempted: the health history would count the
            # early stop as a failed probe and move the config towards a ban.
            cfg.xray_was_checked = False
            cfg.is_alive = None
            cfg.xray_no_verdict_reason = "cancelled"
            continue
        if isinstance(result, BaseException):
            # Without this the real reason (missing binary, permission error)
            # is swallowed and the whole stage just returns no configs.
            #
            # A probe that raised reached no verdict, so it must not leave the
            # config marked as attempted: the health history would count it as
            # a failed probe and move the config towards a ban (the same rule
            # as the CancelledError branch above).
            cfg.xray_was_checked = False
            cfg.is_alive = None
            cfg.xray_no_verdict_reason = "exception"
            logger.warning(
                "Xray probe of %s:%s raised %s: %s",
                cfg.address,
                cfg.port,
                type(result).__name__,
                result,
            )
    _collect_no_verdict_stats(stats, input_configs)
    if max_alive > 0 and len(alive) > max_alive:
        # Probes already under way when the limit was reached still append
        # their result, so the stage could return more configs than it was
        # asked for and report xray_alive > xray_max_alive in run-summary.json.
        # ``is_alive`` stays truthful — the health history reads it, and these
        # configs did pass their probe, they are simply surplus.
        del alive[max_alive:]
    return alive
