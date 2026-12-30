"""L2 validator: TLS handshake check.

For configs that use TLS or REALITY security, performs a real TLS
handshake against the server to confirm it is reachable and responds.
Configs with security='none' pass through unchanged.

Supports **SOCKS5 proxy**: when a proxy URL is provided, TLS handshakes
are routed through it (same rationale as TCP check).
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import functools
import hashlib
import ipaddress
import logging
import re
import ssl
import time
from typing import Any
from urllib.parse import urlparse

from src.parsers.base import Config, parse_certificate_pin
from src.validators.address_guard import (
    filter_public_configs,
    is_blocked_literal,
    resolve_pinned_addresses,
)

logger = logging.getLogger(__name__)

#: Floor and grace of the DERIVED per-config ceiling (see
#: :func:`_per_config_ceiling_seconds`): at least this long, and one handshake
#: timeout plus this much on top of it.
_POOL_WALL_MIN_SECONDS = 1.0
_POOL_WALL_GRACE_SECONDS = 5.0
#: How many (proxy, SNI) combos the derived ceiling pays for. Every combo can
#: cost a resolve plus up to :data:`_MAX_PINNED_ADDRESSES` handshakes, so an
#: unbounded product is what let one config hold a semaphore slot for minutes.
_CEILING_COMBOS = 6
#: Socks handshake grace: the inner connect timeout stays on ``timeout`` (an
#: outer-only wait_for leaked the SOCKS socket on every mass-timeout wave).
_SOCKS_CONNECT_GRACE_SECONDS = 5.0

_NO_VERDICT_PROXY = "proxy"
_last_proxy_failure: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "tls_check_proxy_failure", default=False
)


@functools.lru_cache(maxsize=1)
def _proxy_error_types() -> tuple[type[BaseException], ...]:
    """SOCKS failures that prove nothing about the target TLS endpoint."""
    try:
        from python_socks import ProxyConnectionError, ProxyError, ProxyTimeoutError
    except Exception:  # pragma: no cover - python-socks is a hard dependency
        return ()
    return (ProxyTimeoutError, ProxyConnectionError, ProxyError)


#: SOCKS5 reply codes that describe the DESTINATION, not the proxy hop.
#: python-socks wraps every ReplyError in a generic ProxyError; reading it as
#: "proxy is broken" produced a no-verdict for a definitively dead target.
_TARGET_REFUSAL_CODES = frozenset({0x03, 0x04, 0x05, 0x06})


def _is_proxy_failure(exc: BaseException) -> bool:
    if not (_proxy_error_types() and isinstance(exc, _proxy_error_types())):
        return False
    from python_socks import ProxyError

    return not (
        isinstance(exc, ProxyError)
        and getattr(exc, "error_code", None) in _TARGET_REFUSAL_CODES
    )


_TLS_SECURITY_VALUES = {"tls", "reality"}

#: Protocols that run over TCP but whose TLS is not theirs to terminate:
#: shadowtls relays the handshake to a shadow host, so a plain handshake here
#: proves nothing about the server. The stage decides which configs to send
#: here and this module decides which to probe, and the two MUST agree — see
#: :func:`src.scheduler.stages.liveness_stages._is_tls_checkable`, which
#: imports this set for exactly that reason.
TLS_PASSTHROUGH_PROTOCOLS = frozenset({"shadowtls"})
_EMPTY_SERVER_NAMES = {"", "none", "null", "false", "0", "-"}
#: Cap on the SNI candidates one config may cost. ``sni``/``host`` come from an
#: untrusted subscription link and take a comma-separated list, so a single
#: config could otherwise demand hundreds of handshakes — each up to the full
#: TLS timeout, all inside one slot of the stage semaphore. Real links carry a
#: handful of names; the rest is either a typo or a deliberate stall.
_MAX_SERVER_NAME_CANDIDATES = 4
#: RFC 1035 limits: the whole name is at most 253 characters and one label at
#: most 63. A name outside them cannot be encoded into a ClientHello — the TLS
#: layer raises UnicodeError instead of negotiating, which reads as a dead
#: server.
_MAX_SERVER_NAME_LENGTH = 253
_MAX_LABEL_LENGTH = 63

#: Per-stage counters for the refusal log (see tcp_check._log_refusal): one
#: aggregate line per stage instead of thousands of WARNINGs per run.
_refusals: dict[str, int] = {"non-public": 0, "unpinnable": 0}


def _log_refusal(kind: str, host: str, port: int) -> None:
    """Count a refused address; full detail goes to DEBUG only."""
    _refusals[kind] = _refusals.get(kind, 0) + 1
    logger.debug("Refusing %s TLS check of %s:%s.", kind, host, port)


def log_refusal_summary() -> None:
    """Emit one aggregate line for the refused addresses of this stage."""
    refused = sum(_refusals.values())
    if not refused:
        return
    logger.info(
        "TLS stage refused %d address(s) (%s).",
        refused,
        ", ".join(f"{kind}: {count}" for kind, count in _refusals.items()),
    )
    for kind in _refusals:
        _refusals[kind] = 0


def reset_refusal_counters() -> None:
    """Start a fresh refusal count — each stage invocation counts its own."""
    for kind in _refusals:
        _refusals[kind] = 0


async def _open_connection_direct(
    host: str,
    port: int,
    ssl_context: ssl.SSLContext,
    server_hostname: str | None,
) -> tuple[Any, Any]:
    """Direct TLS connection."""
    return await asyncio.open_connection(
        host,
        port,
        ssl=ssl_context,
        server_hostname=server_hostname,
    )


async def _open_connection_via_socks(
    host: str,
    port: int,
    ssl_context: ssl.SSLContext,
    server_hostname: str | None,
    proxy_url: str,
    timeout: float | None = None,
) -> tuple[Any, Any]:
    """TLS connection routed through a SOCKS5 proxy."""
    from python_socks.async_.asyncio import Proxy

    proxy = Proxy.from_url(proxy_url)
    # Timeout inside Proxy.connect (see tcp_check): an outer-only wait_for
    # leaked the SOCKS socket FD on every mass-timeout wave.
    sock = await proxy.connect(dest_host=host, dest_port=port, timeout=timeout)
    # Wrap the raw socket into an SSL-wrapped asyncio connection.
    # Close the raw socket if the wrap raises (see tcp_check).
    try:
        reader, writer = await asyncio.open_connection(
            sock=sock,
            ssl=ssl_context,
            server_hostname=server_hostname,
        )
    except BaseException:
        with contextlib.suppress(Exception):
            sock.close()
        raise
    return reader, writer


def _is_tls_security(security: str | None) -> bool:
    return str(security or "").strip().lower() in _TLS_SECURITY_VALUES


def _is_tls_config(cfg: Config) -> bool:
    return str(
        cfg.protocol or ""
    ).lower() not in TLS_PASSTHROUGH_PROTOCOLS and _is_tls_security(cfg.security)


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def _is_valid_server_name(value: str) -> bool:
    """Whether *value* is a name the TLS layer can put in a ClientHello.

    Deliberately structural rather than a charset check: the bytes that break
    the handshake are the ones the DNS wire format cannot carry — an empty
    label (``bad..name``, a leading or trailing dot), a label over 63 bytes,
    a name over 253 — plus anything non-ASCII, which Python encodes to IDNA
    only if the name happens to be valid. Total length is measured on the
    IDNA form (``len(value.encode("idna"))``) so that a name of many short
    Unicode labels is judged by what actually goes on the wire, and any name
    IDNA itself rejects is refused.
    """
    if not value or len(value) > _MAX_SERVER_NAME_LENGTH:
        return False
    labels = value.split(".")
    if any(not label or len(label) > _MAX_LABEL_LENGTH for label in labels):
        return False
    try:
        wire = value.encode("idna")
    except UnicodeError:
        return False
    return len(wire) <= _MAX_SERVER_NAME_LENGTH


def _clean_server_name(value: str) -> str | None:
    cleaned = value.strip().strip("\"'")
    if not cleaned or cleaned.lower() in _EMPTY_SERVER_NAMES:
        return None

    if "://" in cleaned:
        # urlparse raises ValueError on a malformed authority ("https://[::1",
        # "x://[a:b]"): those come straight from an untrusted ``sni=`` query
        # parameter, and the exception used to escape _tls_server_names into
        # the per-config handler, which marked the config DEAD — one junk entry
        # in a comma-separated sni list killed every valid name beside it.
        # A name that cannot be parsed is dropped like any other unusable
        # candidate; the remaining candidates still get their handshake.
        try:
            parsed = urlparse(cleaned)
        except ValueError:
            return None
        cleaned = parsed.hostname or cleaned

    if "/" in cleaned:
        cleaned = cleaned.split("/", 1)[0]
    cleaned = cleaned.strip().strip("[]").strip()

    cleaned = cleaned.removeprefix("*.")

    if cleaned.count(":") == 1:
        host, port = cleaned.rsplit(":", 1)
        if port.isdigit():
            cleaned = host.strip()

    # A bracketed IPv6 literal with a port ("[::1]:443") strips to garbage
    # ("::1]:443") via strip("[]"): anything bracket-shaped left is not a
    # hostname. Bare IP literals are not valid SNI either (RFC 6066 forbids
    # IP literals in server_name) — without SNI the handshake still proves
    # liveness, while garbage fails it (false dead). Mirrors xray's
    # _server_name, which drops the same inputs.
    if "[" in cleaned or "]" in cleaned:
        return None
    if _is_ip_address(cleaned):
        return None

    if not cleaned or cleaned.lower() in _EMPTY_SERVER_NAMES:
        return None
    # A name the TLS layer cannot even encode is not a candidate: an empty DNS
    # label (``bad..name``), a leading dot, a 64-char label or a stray
    # character made ``open_connection`` raise UnicodeError, which the
    # per-config handler reported as DEAD — the server was alive, it was the
    # SNI that was unusable. Mirrors xray's ``_valid_server_name``; with no
    # usable candidate the caller falls back to "no SNI", which still proves
    # liveness.
    if not _is_valid_server_name(cleaned):
        return None
    return cleaned


def _split_server_names(value: str | None) -> list[str]:
    if not value:
        return []
    names: list[str] = []
    for part in re.split(r"[,;]", str(value)):
        cleaned = _clean_server_name(part)
        if cleaned:
            names.append(cleaned)
    return names


def _tls_server_names(cfg: Config) -> list[str | None]:
    """Return SNI candidates matching how clients commonly interpret links.

    At most :data:`_MAX_SERVER_NAME_CANDIDATES` names are returned, in the order
    the link listed them.
    """
    names: list[str | None] = []
    seen: set[str | None] = set()

    def add(candidate: str | None) -> None:
        key = candidate.lower() if isinstance(candidate, str) else candidate
        if key in seen:
            return
        seen.add(key)
        names.append(candidate)

    explicit_names = [
        name for raw in (cfg.sni, cfg.host) for name in _split_server_names(raw) if name
    ]
    for name in explicit_names:
        add(name)

    if explicit_names:
        return names[:_MAX_SERVER_NAME_CANDIDATES]

    address = _clean_server_name(cfg.address)
    if address and not _is_ip_address(address):
        add(address)
    else:
        add(None)
    return names


def _alpn_protocols(value: str | None) -> list[str] | None:
    if not value:
        return None
    protocols = [part.strip() for part in re.split(r"[,;]", value) if part.strip()]
    return protocols or None


#: ALPN names the cache accepts. ``cfg.alpn`` comes straight out of an
#: untrusted subscription link, and _tls_context is a process-lifetime
#: functools.cache keyed on it: an attacker-controlled source minting a
#: distinct alpn=... per config would otherwise hold one SSLContext (with a
#: loaded trust store, ~15ms of blocking work each) per key for the life of a
#: --continuous process. Anything outside this set is treated as "no ALPN".
#:
#: The set covers the tokens real links actually carry, not just HTTP ones: a
#: link advertising only ``spdy/3`` used to be probed with NO ALPN extension
#: while the Xray stage sent ``["spdy/3"]``, so the two stages negotiated
#: different things for the same server.
_KNOWN_ALPN = frozenset(
    {
        "h2",
        "h2c",
        "http/1.0",
        "http/1.1",
        "h3",
        "spdy/2",
        "spdy/3",
        "spdy/3.1",
    }
)
#: Cache-key width. The key is bounded by construction (a finite token set),
#: but the ORDER of a long list is still attacker-chosen, so the product of
#: candidate orderings has to be capped too.
_MAX_ALPN_KEY = 4


def _alpn_cache_key(value: str | None) -> tuple[str, ...] | None:
    """Normalize an untrusted alpn string into a bounded cache key.

    The link's ORDER is preserved. ALPN is a preference list — the server
    picks the first token it supports — so sorting it (a previous attempt to
    make "h2,http/1.1" and "http/1.1,h2" share a cache entry) made both stages
    offer a different preference order than the subscriber's client would, and
    a server that only speaks the second token negotiated something else.
    De-duplication keeps the canonicalisation that actually matters.
    """
    protocols = _alpn_protocols(value)
    if not protocols:
        return None
    ordered: list[str] = []
    for protocol in protocols:
        lowered = protocol.lower()
        if lowered in _KNOWN_ALPN and lowered not in ordered:
            ordered.append(lowered)
    return tuple(ordered[:_MAX_ALPN_KEY]) or None


@functools.cache
def _tls_context(verify_tls: bool, alpn_key: tuple[str, ...] | None) -> ssl.SSLContext:
    """Build (and cache) the TLS context for one verify/alpn combination.

    ``ssl.create_default_context()`` re-reads the system trust store — about
    15ms of *blocking* work on Windows — and this sits on the hot path of a
    stage running at concurrency 100: one context per attempt stalled the
    event loop for minutes over a large sweep. xray_probe caches the same
    call for the same reason. Contexts are immutable after setup, so the
    cache is safe; ALPN is part of the key because it mutates the context.
    The key cardinality is bounded (see ``_KNOWN_ALPN``): the input is
    attacker-controlled and a raw ``cfg.alpn`` would mint unlimited keys.
    """
    ssl_context = ssl.create_default_context()
    if not verify_tls:
        # Liveness-only mode: accept any certificate and any hostname.
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
    if alpn_key:
        ssl_context.set_alpn_protocols(list(alpn_key))
    return ssl_context


def _budget_left(deadline: float | None) -> float | None:
    """Seconds left before *deadline*, or ``None`` when it is unbounded."""
    if deadline is None:
        return None
    return deadline - time.monotonic()


def _clamped(limit: float, remaining: float | None) -> float:
    """Return *limit* shrunk to the *remaining* per-config budget."""
    if remaining is None:
        return limit
    return max(0.0, min(limit, remaining))


def _per_config_ceiling_seconds(
    timeout: float,
    per_config_timeout: float | None,
) -> float:
    """Wall-clock ceiling for ONE config's whole TLS check.

    An explicit ``per_config_timeout`` wins. Without one the ceiling is derived
    from the handshake timeout and the number of (proxy, SNI) combos worth of
    work, so it is never absent: the combination of a proxy pool, an
    attacker-chosen ``sni`` list and up to four pinned addresses multiplied out
    to minutes of semaphore-slot time per config, and every minute of that is
    a minute no other candidate gets probed.

    Args:
        timeout: Per-handshake timeout configured for the stage.
        per_config_timeout: Operator override in seconds; ``None`` or a
            non-positive value means "derive it".
    """
    if per_config_timeout is not None and per_config_timeout > 0:
        return float(per_config_timeout)
    return max(
        _POOL_WALL_MIN_SECONDS,
        _CEILING_COMBOS * (float(timeout) + _POOL_WALL_GRACE_SECONDS),
    )


async def tls_check(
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
    deadline: float | None = None,
) -> bool | None:
    """TLS handshake to host:port, optionally through a SOCKS5 proxy.

    By default the handshake only proves that the server completes one — most
    VPN servers use self-signed certificates, so certificate validation would
    mark every one of them dead. Pass ``verify_tls=True`` to additionally
    require a certificate valid for the connection target; only meaningful
    when the checked servers are known to hold trusted certificates.

    ``pin_address=False`` honours the operator's ``check_hostnames: false``
    opt-out: the hostname is dialled as-is (OS/proxy resolves it) and no DNS
    query is made here, mirroring tcp_check and the Xray stage.

    ``deadline`` is an absolute ``time.monotonic()`` value covering the whole
    check — the resolve, the handshake and every pinned-address retry. It is
    what keeps a proxy x SNI x address product from holding a stage semaphore
    slot for minutes; once it passes, no further attempt is started and the
    check reports no verdict rather than dead.

    Returns True on success, False on dead, None on no verdict (transient
    DNS-pin failure, an exhausted budget, or a peer certificate that could not
    be read for a pin comparison — none of these must count toward health
    bans).
    """
    if is_blocked_literal(host):
        _log_refusal("non-public", host, port)
        return False
    _last_proxy_failure.set(False)
    if not isinstance(verify_tls, bool):
        return False
    normalized_pin: str | None = None
    if certificate_pin is not None:
        normalized_pin = parse_certificate_pin(certificate_pin)
        if normalized_pin is None:
            return False

    remaining = _budget_left(deadline)
    if remaining is not None and remaining <= 0:
        # Budget spent before any work: no verdict, not a dead server.
        return None

    # Pin the connect target to the addresses the guard validated (DNS
    # rebinding); SNI/certificate identity still comes from server_hostname.
    # The list is walked in order: a dual-stack host whose first answer is an
    # unroutable AAAA used to die when only the first address survived.
    if pin_address:
        try:
            async with asyncio.timeout(remaining):
                pinned_addresses = await resolve_pinned_addresses(
                    host,
                    timeout=_clamped(float(resolve_timeout), remaining),
                )
        except TimeoutError:
            logger.debug(
                "TLS resolve of %s:%s ran out of the per-config budget.",
                host,
                port,
            )
            return None
        if not pinned_addresses:
            _log_refusal("unpinnable", host, port)
            return None
    else:
        # check_hostnames=false skips DNS entirely (same contract as the
        # Xray stage's pin_address): no resolve, no pin, dial the name.
        pinned_addresses = [host]

    server_hostname = sni or host
    try:
        # Bounded key: untrusted ALPN input must not mint unlimited contexts.
        ssl_context = _tls_context(verify_tls, _alpn_cache_key(alpn))
    except Exception:
        return False

    writer = None
    for address in pinned_addresses:
        remaining = _budget_left(deadline)
        if remaining is not None and remaining <= 0:
            # The remaining addresses stay unprobed, which is no verdict: a
            # budget that ran out says nothing about the server.
            return None
        handshake_timeout = _clamped(float(timeout), remaining)
        if proxy_url:
            # Inner timeout drives the handshake; outer is safety +grace.
            outer_timeout = min(
                handshake_timeout + _SOCKS_CONNECT_GRACE_SECONDS,
                remaining if remaining is not None else handshake_timeout,
            )
        else:
            outer_timeout = handshake_timeout
        try:
            if proxy_url:
                reader, writer = await asyncio.wait_for(
                    _open_connection_via_socks(
                        address,
                        port,
                        ssl_context,
                        server_hostname,
                        proxy_url,
                        timeout=handshake_timeout,
                    ),
                    timeout=outer_timeout,
                )
            else:
                reader, writer = await asyncio.wait_for(
                    _open_connection_direct(
                        address,
                        port,
                        ssl_context,
                        server_hostname,
                    ),
                    timeout=outer_timeout,
                )
            break
        except (TimeoutError, ssl.SSLError, ConnectionRefusedError, OSError) as exc:
            writer = None
            if _is_proxy_failure(exc):
                _last_proxy_failure.set(True)
                return None
            continue
        except Exception as exc:
            writer = None
            if _is_proxy_failure(exc):
                _last_proxy_failure.set(True)
                return None
            continue
    if writer is None:
        # A handshake that ran into the ceiling is unproven, not failed.
        remaining = _budget_left(deadline)
        if remaining is not None and remaining <= 0:
            return None
        return False

    # The pin check runs INSIDE the cleanup guard: an exception here (a
    # transport whose getpeercert raises, a patched or unusual ssl_object)
    # used to escape tls_check after a successful handshake, and the
    # per-config handler in validate_configs_tls turned that into
    # is_alive=False. The server had just proved it was alive, so a
    # verification failure must be reported as "unproven", never as "dead" —
    # and the writer must still be closed on that path.
    pin_matches: bool | None = True
    try:
        if normalized_pin is not None:
            ssl_object = writer.get_extra_info("ssl_object")
            certificate = (
                ssl_object.getpeercert(binary_form=True)
                if ssl_object is not None
                else None
            )
            pin_matches = (
                isinstance(certificate, bytes)
                and hashlib.sha256(certificate).hexdigest() == normalized_pin
            )
    except Exception:
        logger.debug(
            "Could not read the peer certificate of %s:%s to check its pin; "
            "reporting no verdict instead of a dead server.",
            host,
            port,
        )
        pin_matches = None
    finally:
        with contextlib.suppress(Exception):
            writer.close()
            await writer.wait_closed()

    return pin_matches


async def validate_configs_tls(
    configs: list[Config],
    timeout: float = 5.0,
    concurrency: int = 100,
    proxy_url: str | None = None,
    proxy_urls: list[str] | None = None,
    proxy_attempts_per_config: int = 1,
    check_hostnames: bool = True,
    resolve_timeout: float = 5.0,
    verify_tls: bool = False,
    per_config_timeout: float | None = None,
) -> list[Config]:
    """Filter configs by TLS handshake.

    Only checks configs with security='tls' or 'reality'. Configs with
    security='none' pass through unchanged.

    Every candidate runs under ONE absolute per-config deadline covering all of
    its (proxy, SNI) combos and, inside each, the resolve and every pinned
    address. Without it a 3-proxy pool times four attacker-chosen ``sni`` names
    times four pinned addresses times the handshake timeout held a stage
    semaphore slot for minutes. An exhausted budget leaves no verdict: the
    config is retried first next run instead of being recorded dead.

    Args:
        configs: List of Config objects.
        timeout: TLS handshake timeout.
        concurrency: Max concurrent checks.
        proxy_url: Optional SOCKS5 proxy URL.
        proxy_urls: Optional SOCKS5 proxy pool. When provided, configs are
            checked through the pool in round-robin order. Takes precedence
            over ``proxy_url``.
        proxy_attempts_per_config: Number of different proxies to try per
            config before marking it dead. ``0`` means try the whole pool.
        check_hostnames: Resolve hostnames to reject configs pointing at
            internal addresses. IP literals are rejected either way.
        verify_tls: Require a certificate valid for the connection target in
            the handshake probes. ``False`` (default) only checks that a
            handshake completes — see :func:`tls_check`.
        per_config_timeout: Hard wall-clock ceiling for one config's whole TLS
            check. ``None`` or a non-positive value derives it from ``timeout``
            (see :func:`_per_config_ceiling_seconds`).
    """
    configs = await filter_public_configs(
        configs,
        stage="TLS check",
        check_hostnames=check_hostnames,
        resolve_timeout=resolve_timeout,
    )
    if not configs:
        return []

    reset_refusal_counters()
    proxy_choices = [p for p in (proxy_urls or []) if p]
    if not proxy_choices and proxy_url:
        proxy_choices = [proxy_url]

    def _proxies_for(index: int) -> list[str | None]:
        if not proxy_choices:
            return [None]
        if proxy_attempts_per_config <= 0:
            attempts = len(proxy_choices)
        else:
            attempts = min(max(1, proxy_attempts_per_config), len(proxy_choices))
        start = index % len(proxy_choices)
        return [
            proxy_choices[(start + offset) % len(proxy_choices)]
            for offset in range(attempts)
        ]

    semaphore = asyncio.Semaphore(max(1, int(concurrency)))

    async def _check_one(index: int, cfg: Config) -> None:
        if not _is_tls_config(cfg):
            return
        if cfg.tls_insecure is not None and not isinstance(cfg.tls_insecure, bool):
            cfg.is_alive = False
            return
        if (
            cfg.certificate_pin is not None
            and parse_certificate_pin(cfg.certificate_pin) is None
        ):
            cfg.is_alive = False
            return
        async with semaphore:
            try:
                ok: bool | None = False
                combos = [
                    (candidate_proxy, server_name)
                    for candidate_proxy in _proxies_for(index)
                    for server_name in _tls_server_names(cfg)
                ]
                # The operator's ``verify_tls: true`` is a FLOOR a link cannot
                # lower. It used to be an either/or: ``tls_insecure=True`` in
                # the link turned verification off even when the operator had
                # demanded it, so the same config got "alive but unverified"
                # here while the Xray probe refused it as unsupported and
                # publish_gate withheld it from both twins. A link may still
                # ASK for verification when the operator has not (``->
                # False`` is a request, not a refusal); it may not overrule the
                # operator's requirement.
                if verify_tls:
                    effective_verify = True
                elif cfg.tls_insecure is not None:
                    effective_verify = not cfg.tls_insecure
                else:
                    effective_verify = False
                # One absolute ceiling for the whole check, shared by every
                # combo and by the address retries inside each of them.
                config_deadline = time.monotonic() + _per_config_ceiling_seconds(
                    timeout, per_config_timeout
                )
                for candidate_proxy, server_name in combos:
                    if config_deadline - time.monotonic() <= 0:
                        # Budget gone: start no further attempt and leave the
                        # config unjudged rather than dead.
                        ok = None
                        break
                    ok = await tls_check(
                        cfg.address,
                        cfg.port,
                        sni=server_name,
                        alpn=cfg.alpn,
                        timeout=timeout,
                        proxy_url=candidate_proxy,
                        verify_tls=effective_verify,
                        resolve_timeout=resolve_timeout,
                        pin_address=check_hostnames,
                        certificate_pin=cfg.certificate_pin,
                        deadline=config_deadline,
                    )
                    if ok is None:
                        # A failed proxy says nothing about the target: another
                        # pool entry may reach it. Pin/budget failures stop here.
                        if _last_proxy_failure.get():
                            _last_proxy_failure.set(False)
                            continue
                        break
                    if ok:
                        break
                cfg.is_alive = ok
            except asyncio.CancelledError:
                # Early-stop cancel reached no verdict: keep no TCP True as
                # a false TLS pass (see xray/singbox reset).
                cfg.is_alive = None
                raise
            except Exception:
                # An unexpected per-config failure marks the config dead, so a
                # genuine bug here silently deleted configs with no trace at
                # normal log levels (tcp_check uses logger.exception for the
                # same path). Keep the message and the traceback.
                logger.exception(
                    "TLS check failed for %s:%d — marking as dead.",
                    cfg.address,
                    cfg.port,
                )
                cfg.is_alive = False

    results = await asyncio.gather(
        *(_check_one(i, c) for i, c in enumerate(configs)),
        return_exceptions=True,
    )
    for cfg, result in zip(configs, results, strict=False):
        # Cancelled mid-handshake: no TLS verdict was reached.
        if isinstance(result, asyncio.CancelledError) and _is_tls_config(cfg):
            cfg.is_alive = None
    log_refusal_summary()

    return [c for c in configs if not _is_tls_config(c) or c.is_alive is True]
