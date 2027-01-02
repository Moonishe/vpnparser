"""L3 validator for protocols supported by sing-box but not Xray.

sing-box handles Hysteria2, TUIC, AnyTLS and ShadowTLS with the same
one-process-per-config SOCKS probe used by :mod:`src.validators.xray_probe`.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import os
import shutil
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import unquote, urlparse

from src.parsers.base import (
    Config,
    _coerce_port,
    parse_tuic_credential,
    resolve_verification,
    transport_verdict,
)
from src.utils.net import redact_proxy_url
from src.utils.paths import project_root
from src.utils.win_job import ProcessJob
from src.validators.address_guard import (
    filter_public_configs,
    is_blocked_literal,
    resolve_pinned_addresses,
)
from src.validators.transfer_probe import (
    TRANSFER_PROBE_URLS,
    is_transfer_reconnect,
    transfer_attempt_urls,
)
from src.validators.xray_probe import (
    _DEFAULT_ACCEPTED_STATUS_CODES,
    _PROBE_TIMEOUT_FRACTION,
    _PROBE_TIMEOUTS_TO_BAIL,
    _RETRYABLE_NO_VERDICT_REASONS,
    _attach_probe_to_job,
    _child_env,
    _close_probe_logs,
    _collect_no_verdict_stats,
    _free_local_port,
    _https_probe_response,
    _https_transfer_reconnect,
    _is_rooted_path,
    _log_probe_output,
    _MalformedDialProxyError,
    _normalize_probe_urls,
    _NoVerdictError,
    _probe_output_secrets,
    _quarantine_local_port,
    _raise_if_timeout_only,
    _reject_malformed_dial_proxy,
    _release_local_port,
    _resolve_configured_path,
    _rotated_proxy_urls_for_config,
    _server_name,
    _sweep_stale_probe_dirs,
    _terminate_probe_process,
    _TransferReconnectError,
    _wait_for_port,
    _which_in_path,
)

logger = logging.getLogger(__name__)

_SUPPORTED_PROTOCOLS = {"hysteria2", "tuic", "anytls", "shadowtls"}


def _hysteria_server_ports(spec: str) -> list[str] | None:
    if not isinstance(spec, str):
        return None
    ports: list[str] = []
    for entry in spec.split(","):
        bounds = entry.split("-")
        if len(bounds) > 2 or any(
            not bound or len(bound) > 5 or not bound.isascii() or not bound.isdigit()
            for bound in bounds
        ):
            return None
        start = int(bounds[0])
        end = int(bounds[-1])
        if not (1 <= start <= end <= 65535):
            return None
        ports.append(f"{start}:{end}")
    return ports or None


def apply_singbox_location_asset(explicit_asset: str | None = None) -> str | None:
    """Point the sing-box child process at the configured asset directory.

    Counterpart of xray_probe.apply_xray_location_asset: the schema accepted
    ``validator.singbox_location_asset`` but nothing read it, so the key was a
    silent no-op while only the env var had any effect.
    """
    for candidate in (explicit_asset, os.environ.get("SINGBOX_LOCATION_ASSET")):
        if not candidate:
            continue
        text = str(candidate).strip()
        if not text:
            continue
        resolved = text if _is_rooted_path(text) else str(project_root() / text)
        if Path(resolved).is_dir():
            os.environ["SINGBOX_LOCATION_ASSET"] = resolved
            return resolved
        logger.warning("sing-box location asset %r is not a directory — ignored.", text)
    # No candidate resolved. The environment value, if any, was evaluated above
    # and rejected, so returning it would hand back a path that does not exist
    # (see apply_xray_location_asset for the full reasoning).
    return None


def find_singbox_executable(explicit_path: str | None = None) -> str | None:
    """Return a usable sing-box path from config/env/PATH, if available."""
    for candidate in (explicit_path, os.environ.get("SINGBOX_EXECUTABLE")):
        if not candidate:
            continue
        resolved = _resolve_configured_path(str(candidate))
        if resolved:
            return resolved
    for name in ("sing-box", "sing-box.exe"):
        # Same rooted-path guard as the Xray lookup (_which_in_path): bare
        # os.path.isabs lets drive-relative paths like "C:sing-box.exe"
        # resolve against the current directory.
        resolved = _which_in_path(name)
        if resolved:
            return resolved
    return None


def _socks_dial_proxy(proxy_url: str) -> dict[str, Any] | None:
    """Build a sing-box socks/http outbound used as the VPN outbound's detour."""
    try:
        parsed = urlparse(proxy_url)
        # Port 0 is compared against None, not truthiness (see xray
        # _proxy_outbound): `or` silently turned an explicit :0 into default.
        port = parsed.port
        if port is None:
            port = 1080 if parsed.scheme.lower() != "http" else 8080
        port = int(port)
    except ValueError:
        logger.warning(
            "Skipping invalid proxy url (bad port): %r",
            redact_proxy_url(proxy_url),
        )
        return None
    scheme = parsed.scheme.lower()
    # ``http`` is accepted for parity with xray_probe._proxy_outbound: the pool
    # mixes both kinds, and rejecting http here silently failed every QUIC probe
    # behind an http proxy while the Xray stage dialled it fine.
    if scheme not in {"socks", "socks5", "http"} or not parsed.hostname:
        logger.warning(
            "Skipping unusable proxy url (unsupported scheme or no host): %r",
            redact_proxy_url(proxy_url),
        )
        return None
    outbound: dict[str, Any] = {
        "tag": "dial-proxy",
        "type": "http" if scheme == "http" else "socks",
        "server": parsed.hostname,
        "server_port": port,
    }
    if scheme != "http":
        outbound["version"] = "5"
    # Credentials must be forwarded, as xray_probe._proxy_outbound does: without
    # them an authenticated pool entry was dialled anonymously, the proxy
    # answered 407/refused, and every hysteria2/tuic config behind it was
    # recorded dead. urlsplit returns them percent-encoded.
    if parsed.username or parsed.password:
        outbound["username"] = unquote(parsed.username) if parsed.username else ""
        outbound["password"] = unquote(parsed.password) if parsed.password else ""
    return outbound


def build_singbox_config(
    cfg: Config,
    socks_port: int,
    *,
    dial_proxy_url: str | None = None,
    pinned_address: str | None = None,
    allow_insecure_tls: bool = False,
) -> dict[str, Any] | None:
    """Build a minimal sing-box config with one outbound and a SOCKS inbound.

    ``pinned_address`` (a validated public IP literal) replaces the connect
    address while ``tls.server_name`` keeps the hostname — the same DNS
    rebinding guard as the Xray builder.

    ``None`` means "not expressible / not trustworthy enough to probe" and the
    caller reports the config as unsupported. Certificate verification is the
    one thing this stage relaxes only on an explicit operator opt-in: see
    :data:`~src.parsers.base.INSECURE_L3_POLICY` and
    :data:`~src.parsers.base.ALLOW_INSECURE_TLS_SETTING`.

    ``allow_insecure_tls`` is the operator's
    ``validator.allow_insecure_tls`` value. It must be the same value the
    output twins are given: a config probed with verification on and published
    with it off (or the reverse) is not a config anybody verified.
    """
    connect_address = pinned_address or cfg.address
    protocol = str(cfg.protocol or "").lower()
    if protocol not in _SUPPORTED_PROTOCOLS:
        return None
    port = _coerce_port(cfg.port)
    if port is None:
        return None
    if cfg.tls_insecure is not None and not isinstance(cfg.tls_insecure, bool):
        return None
    # sing-box has no certificate-pinning option, so it cannot enforce a pin:
    # a pinned config is unsupported here (a capability gap that fails closed).
    # An explicit bypass is refused by default and honoured only with the
    # operator's setting — the same contract the Xray probe applies. See
    # src.parsers.base.INSECURE_L3_POLICY.
    verification = resolve_verification(
        cfg,
        supports_pin=False,
        allow_insecure_tls=allow_insecure_tls,
    )
    if not verification.allowed:
        logger.debug(
            "Refusing sing-box probe of %s:%s: %s.",
            cfg.address,
            cfg.port,
            verification.reason,
        )
        return None
    # A TCP header obfuscation is meaningless for the four protocols this stage
    # serves: hysteria2/tuic run over QUIC and anytls/shadowtls carry their own
    # TLS framing, so there is no stream for a header to obfuscate. Probing the
    # bare endpoint anyway would certify something a subscriber's client never
    # dials, so an inexpressible header is refused here as well (the twins
    # refuse it with the same reason).
    transport = transport_verdict(cfg)
    if not transport.allowed:
        logger.debug(
            "Refusing sing-box probe of %s:%s: %s.",
            cfg.address,
            cfg.port,
            transport.reason,
        )
        return None

    # Reuse xray's SNI validation so an attacker-controlled SNI cannot inject
    # unexpected characters into the sing-box tls server_name field.
    server_name = _server_name(cfg)
    tls: dict[str, Any] = {
        "enabled": True,
        # True ONLY with the operator's allow_insecure_tls, and then only for a
        # link that asked for the bypass and carries no pin (a pin cannot be
        # enforced here at all, so verification.bypass and a pin are mutually
        # exclusive). The default keeps the shipped "never true" invariant: an
        # explicit verification bypass was refused above.
        "insecure": verification.bypass,
    }
    if server_name:
        tls["server_name"] = server_name
    if cfg.alpn:
        alpn = [
            part.strip()
            for part in str(cfg.alpn).replace(";", ",").split(",")
            if part.strip()
        ]
        if alpn:
            tls["alpn"] = alpn

    outbound: dict[str, Any] = {
        "tag": "vpn",
        "type": protocol,
        "server": connect_address,
        "server_port": port,
        "tls": tls,
    }
    if protocol == "hysteria2" and cfg.hopping_port_range:
        server_ports = _hysteria_server_ports(cfg.hopping_port_range)
        if server_ports is None:
            return None
        outbound.pop("server_port")
        outbound["server_ports"] = server_ports
    if protocol == "hysteria2":
        outbound["password"] = cfg.uuid_or_password
        obfs = str(getattr(cfg, "obfs", None) or "").strip().lower()
        if obfs and obfs != "salamander":
            return None
        if obfs:
            obfs_password = str(getattr(cfg, "obfs_password", None) or "").strip()
            if not obfs_password:
                return None
            outbound["obfs"] = {"type": obfs, "password": obfs_password}
    elif protocol == "anytls":
        if not cfg.uuid_or_password:
            return None
        outbound["password"] = cfg.uuid_or_password
    elif protocol == "shadowtls":
        version = cfg.shadowtls_version
        if version not in (1, 2, 3):
            return None
        outbound["version"] = version
        if version in (2, 3):
            if not cfg.uuid_or_password:
                return None
            outbound["password"] = cfg.uuid_or_password
    else:
        credential = parse_tuic_credential(cfg.uuid_or_password)
        # A v4 opaque token (one credential that may contain ':') is not
        # expressible as a sing-box v5 pair; the credential rule itself — the
        # verbatim uuid/password split, shared with the Clash writer via
        # src.parsers.base.parse_tuic_credential — decides that, so a password
        # really ending in %20/%09 is dialled as stored instead of silently
        # re-stripped into a different one.
        if credential is None or not credential.is_v5:
            return None
        outbound["uuid"] = credential.uuid
        outbound["password"] = credential.secret
        cc = str(getattr(cfg, "congestion_control", None) or "cubic").strip().lower()
        if cc not in ("bbr", "cubic", "new_reno"):
            return None
        outbound["congestion_control"] = cc
        urm = str(getattr(cfg, "udp_relay_mode", None) or "").strip().lower()
        if urm and urm not in ("native", "quic"):
            return None
        if urm:
            outbound["udp_relay_mode"] = urm

    outbounds: list[dict[str, Any]] = [outbound]
    if dial_proxy_url:
        proxy = _socks_dial_proxy(dial_proxy_url)
        if proxy is None:
            return None
        outbound["detour"] = "dial-proxy"
        outbounds.append(proxy)

    return {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "socks",
                "tag": "in",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
            },
        ],
        # No route block: sing-box routes everything through the first
        # outbound, which is the one under test.
        "outbounds": outbounds,
    }


def is_singbox_supported(cfg: Config, *, allow_insecure_tls: bool = False) -> bool:
    """Whether *cfg* can be expressed as a sing-box outbound (and probed).

    ``allow_insecure_tls`` is the operator's
    :data:`~src.parsers.base.ALLOW_INSECURE_TLS_SETTING` value: without it a
    link asking to skip certificate verification is unsupported here, exactly
    as it is at publication.
    """
    return (
        build_singbox_config(cfg, 1, allow_insecure_tls=allow_insecure_tls) is not None
    )


def _log_probe_stderr(
    fh: BinaryIO | None,
    *,
    tool: str,
    secrets: Sequence[str] = (),
) -> None:
    """Log a bounded tail of a probe process's stderr capture.

    Mirrors xray_probe._log_probe_stderr: DEVNULL made a startup failure
    undiagnosable (the exit code was logged, but not WHY the generated
    config was rejected). A temp file cannot deadlock like an unread PIPE.
    """
    _log_probe_output(fh, tool=tool, stream="stderr", secrets=secrets)


def _log_probe_stdout(
    fh: BinaryIO | None,
    *,
    tool: str,
    secrets: Sequence[str] = (),
) -> None:
    """Log a bounded tail of a probe process's stdout capture."""
    _log_probe_output(fh, tool=tool, stream="stdout", secrets=secrets)


async def singbox_probe_check(
    cfg: Config,
    *,
    singbox_path: str,
    probe_urls: list[str] | tuple[str, ...] | None = None,
    min_probe_successes: int = 1,
    accepted_status_codes: set[int] | None = None,
    dial_proxy_url: str | None = None,
    verify_probe_tls: bool = True,
    timeout: float = 12.0,
    startup_timeout: float = 4.0,
    pin_address: bool = True,
    pinned_offset: int = 0,
    resolve_timeout: float = 5.0,
    per_config_timeout: float | None = None,
    allow_insecure_tls: bool = False,
) -> float | None:
    """Public wrapper: applies the optional per-config ceiling (see body).

    ``allow_insecure_tls`` is the operator's
    ``validator.allow_insecure_tls`` value (see
    :data:`~src.parsers.base.ALLOW_INSECURE_TLS_SETTING`); it must match what
    the output twins are given.
    """
    if per_config_timeout is None or per_config_timeout <= 0:
        return await _singbox_probe_check_body(
            cfg,
            singbox_path=singbox_path,
            probe_urls=probe_urls,
            min_probe_successes=min_probe_successes,
            accepted_status_codes=accepted_status_codes,
            dial_proxy_url=dial_proxy_url,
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
            return await _singbox_probe_check_body(
                cfg,
                singbox_path=singbox_path,
                probe_urls=probe_urls,
                min_probe_successes=min_probe_successes,
                accepted_status_codes=accepted_status_codes,
                dial_proxy_url=dial_proxy_url,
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
            "sing-box probe of %s:%s exceeded the %ss per-config ceiling — "
            "treated as not probed.",
            cfg.address,
            cfg.port,
            per_config_timeout,
        )
        raise _NoVerdictError(
            f"per-config ceiling {per_config_timeout}s exceeded",
            reason="budget",
        ) from None


async def _singbox_probe_check_body(
    cfg: Config,
    *,
    singbox_path: str,
    probe_urls: list[str] | tuple[str, ...] | None = None,
    min_probe_successes: int = 1,
    accepted_status_codes: set[int] | None = None,
    dial_proxy_url: str | None = None,
    verify_probe_tls: bool = True,
    timeout: float = 12.0,
    startup_timeout: float = 4.0,
    pin_address: bool = True,
    pinned_offset: int = 0,
    resolve_timeout: float = 5.0,
    allow_insecure_tls: bool = False,
) -> float | None:
    """Run real HTTPS probes through one sing-box outbound."""
    if is_blocked_literal(cfg.address):
        logger.warning(
            "Refusing sing-box probe of non-public address %s:%s.",
            cfg.address,
            cfg.port,
        )
        return None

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
                "sing-box probe of %s:%s skipped — no validated public "
                "address (DNS pin failed).",
                cfg.address,
                cfg.port,
            )
            raise _NoVerdictError("DNS pin failed", reason="dns")
    else:
        pinned_addresses = [None]

    offset = pinned_offset % len(pinned_addresses)
    for pinned_address in pinned_addresses[offset:] + pinned_addresses[:offset]:
        result = await _singbox_probe_pinned(
            cfg,
            singbox_path=singbox_path,
            probe_urls=probe_urls,
            min_probe_successes=min_probe_successes,
            accepted_status_codes=accepted_status_codes,
            dial_proxy_url=dial_proxy_url,
            verify_probe_tls=verify_probe_tls,
            timeout=timeout,
            startup_timeout=startup_timeout,
            pinned_address=pinned_address,
            allow_insecure_tls=allow_insecure_tls,
        )
        if result is not None:
            return result
    return None


async def _singbox_probe_pinned(
    cfg: Config,
    *,
    singbox_path: str,
    probe_urls: list[str] | tuple[str, ...] | None,
    min_probe_successes: int,
    accepted_status_codes: set[int] | None,
    dial_proxy_url: str | None,
    verify_probe_tls: bool,
    timeout: float,
    startup_timeout: float,
    pinned_address: str | None,
    allow_insecure_tls: bool = False,
) -> float | None:
    # An unusable dial proxy says nothing about the config under test, so it is
    # rejected before anything is reserved: the caller skips the entry and
    # tries the next proxy instead of losing every remaining attempt.
    _reject_malformed_dial_proxy(dial_proxy_url, check=_socks_dial_proxy)
    try:
        socks_port = _free_local_port()
    except OSError as exc:
        logger.warning("Cannot reserve a local SOCKS port for sing-box: %s", exc)
        raise _NoVerdictError("no free local port", reason="port") from exc

    # Set when the child could not be confirmed gone: the verdict is discarded
    # and the port number stays reserved (see _terminate_probe_process).
    exit_ambiguous = False
    try:
        sb_config = build_singbox_config(
            cfg,
            socks_port,
            dial_proxy_url=dial_proxy_url,
            pinned_address=pinned_address,
            allow_insecure_tls=allow_insecure_tls,
        )
        if sb_config is None:
            raise _NoVerdictError(
                "cannot build sing-box config",
                reason="unsupported",
            )

        urls = _normalize_probe_urls(None, probe_urls)
        required_successes = min(len(urls), max(1, min_probe_successes))
        accepted = accepted_status_codes or _DEFAULT_ACCEPTED_STATUS_CODES
        secrets = _probe_output_secrets(cfg, dial_proxy_url)

        with tempfile.TemporaryDirectory(
            prefix="vpnparser-singbox-",
            ignore_cleanup_errors=True,
        ) as tmpdir:
            config_path = Path(tmpdir) / "config.json"
            config_path.write_text(json.dumps(sb_config), encoding="utf-8")
            # "w+b", not "wb": the diagnostic readers below read these handles
            # back and read() on a write-only BufferedWriter raises
            # io.UnsupportedOperation (an OSError subclass), which its
            # `except OSError` swallowed — so the startup diagnostics were
            # never logged. Both streams are captured: a startup error lands in
            # either of them depending on the build.
            err_fh = (Path(tmpdir) / "stderr.log").open("w+b")
            out_fh = (Path(tmpdir) / "stdout.log").open("w+b")
            # Opened before the spawn so the child can be in it from the
            # moment it exists. Inert (and free) off Windows.
            job = ProcessJob()
            try:
                proc = await asyncio.create_subprocess_exec(
                    singbox_path,
                    "run",
                    "-c",
                    str(config_path),
                    stdout=out_fh,
                    stderr=err_fh,
                    env=_child_env(),
                    cwd=tmpdir,
                )
            except OSError as exc:
                job.close()
                _close_probe_logs(err_fh, out_fh)
                logger.warning("Cannot start sing-box from %s: %s", singbox_path, exc)
                raise _NoVerdictError(
                    "cannot start sing-box", reason="startup"
                ) from exc
            except BaseException:
                # Cancellation / non-OSError leaked the handles (and the temp dir
                # on Windows): the closing `finally` belongs to the next block.
                job.close()
                _close_probe_logs(err_fh, out_fh)
                raise
            _attach_probe_to_job(job, proc)
            verdict: float | None = None
            try:
                if not await _wait_for_port(socks_port, startup_timeout, proc=proc):
                    _log_probe_stderr(err_fh, tool="sing-box", secrets=secrets)
                    _log_probe_stdout(out_fh, tool="sing-box", secrets=secrets)
                    raise _NoVerdictError("sing-box startup failed", reason="startup")
                successes = 0
                failures_allowed = len(urls) - required_successes
                failures = 0
                success_latency: float | None = None
                consecutive_full_timeouts = 0
                # Distinguishes "the tunnel never answered" from "the server
                # answered and refused" — see _raise_if_timeout_only.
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
                        status_code = 204 if reconnect_latency is not None else None
                    else:
                        status_code, _body = await _https_probe_response(
                            socks_port=socks_port,
                            probe_url=url,
                            timeout=timeout,
                            verify_tls=verify_probe_tls,
                            strict_reconnect=strict_reconnect,
                        )
                    if proc.returncode is not None:
                        # The child died mid-request: log what it said before
                        # the temp dir and its output go away.
                        _log_probe_stderr(err_fh, tool="sing-box", secrets=secrets)
                        _log_probe_stdout(out_fh, tool="sing-box", secrets=secrets)
                        raise _NoVerdictError(
                            "sing-box exited during probe",
                            reason="process_exited",
                        )
                    if after_transfer and reconnect_latency is None:
                        raise _TransferReconnectError(
                            "sing-box transfer succeeded but neither reconnect verified"
                        )
                    elapsed = time.monotonic() - probe_started
                    if status_code in accepted:
                        consecutive_full_timeouts = 0
                        successes += 1
                        success_latency = (
                            reconnect_latency if after_transfer else elapsed
                        )
                        if successes >= required_successes:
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
                                tool="sing-box",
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
                            tool="sing-box",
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
                        tool="sing-box",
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
                    # Last resort, and deliberately after everything above: see
                    # the same block in xray_probe. Closing the job terminates
                    # whatever it still holds, which is what keeps an
                    # interrupted run from leaving sing-box children behind.
                    job.close()
        if exit_ambiguous:
            logger.warning(
                "sing-box probe of %s:%s could not be confirmed dead after "
                "kill(); keeping the SOCKS port %d reserved and discarding the "
                "verdict.",
                cfg.address,
                cfg.port,
                socks_port,
            )
            raise _NoVerdictError(
                "sing-box process did not confirm termination",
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


async def validate_configs_singbox(
    configs: list[Config],
    *,
    singbox_path: str,
    probe_urls: list[str] | tuple[str, ...] | None = None,
    min_probe_successes: int = 1,
    attempts_per_config: int = 1,
    min_attempt_successes: int = 1,
    probe_proxy_urls: list[str] | tuple[str, ...] | None = None,
    probe_via_proxies: bool = True,
    proxy_latency_ms: dict[str, float] | None = None,
    verify_probe_tls: bool = True,
    check_hostnames: bool = True,
    resolve_timeout: float = 5.0,
    timeout: float = 12.0,
    startup_timeout: float = 4.0,
    concurrency: int = 6,
    max_alive: int = 0,
    deadline: float | None = None,
    per_config_timeout: float | None = None,
    per_config_deadlines: dict[int, float] | None = None,
    allow_insecure_tls: bool = False,
    stats: dict[str, Any] | None = None,
) -> list[Config]:
    """Return QUIC configs that pass a real HTTPS probe through sing-box.

    Probes dial through the SOCKS pool when one is given — QUIC endpoints
    face the same datacenter-egress filtering the Xray stage works around —
    with the direct path as the empty-pool fallback. ``probe_via_proxies``
    carries the caller's effective decision (the Xray stage resolves
    ``xray_probe_via_proxies`` plus its per-list override before calling):
    when it is false the pool is ignored and every probe is direct, so a
    caller that still hands over pool URLs cannot force a foreign-SOCKS
    probe on a list that opted out of it. The Xray bookkeeping fields
    (``xray_was_checked`` & co) are reused so health history, run-summary
    and the Telegram reporter treat this as the same L3 verdict.

    ``deadline`` (absolute ``time.monotonic()``) past which no NEW candidate
    starts: without it this stage was unbounded — ``xray_stage_budget_minutes``
    only reached the Xray pass, so the QUIC stage could outlive the whole
    budget on its own. ``per_config_deadlines`` can carry one absolute
    per-config ceiling across repeated calls for the same config.

    ``allow_insecure_tls`` is the operator's ``validator.allow_insecure_tls``
    value; it must match what the output twins are given.
    """
    if not configs:
        return []

    input_configs = configs
    for cfg in input_configs:
        cfg.xray_was_checked = False
        # None = no verdict yet (see xray_probe: False turned
        # budget-skipped candidates into health-history failures).
        cfg.is_alive = None
        # Default for a task that never starts; every path that knows a more
        # specific cause overwrites it below.
        cfg.xray_no_verdict_reason = "early_stop"
    public_configs = await filter_public_configs(
        input_configs,
        stage="sing-box probe",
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
    # Blocking filesystem scan — off the event loop (see xray_probe).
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
    # The caller's decision wins over the URLs it handed over: an opted-out
    # list must be probed directly, never through the pool.
    proxy_urls = (
        [url for url in (probe_proxy_urls or []) if str(url).strip()]
        if probe_via_proxies
        else []
    )
    probe_targets = _normalize_probe_urls(None, probe_urls)
    budget_skipped = 0
    done_count = 0
    no_verdict_count = 0
    total_count = len(configs)
    # One aggregate line for the whole stage: the per-URL warning already says
    # which pool entry is broken, this says how much of the run it cost.
    unusable_proxy_no_verdict = 0

    async def _check_one(cfg: Config) -> None:
        nonlocal budget_skipped, done_count, no_verdict_count
        nonlocal unusable_proxy_no_verdict
        if done_event.is_set():
            return
        async with semaphore:
            if done_event.is_set():
                return
            # Same budget gate as the Xray stage: candidates arriving after
            # the deadline get no verdict (xray_was_checked stays False), so
            # the health history records nothing against them and the next
            # run probes them first.
            if deadline is not None and time.monotonic() >= deadline:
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
            attempt_proxies = (
                _rotated_proxy_urls_for_config(cfg, proxy_urls) if proxy_urls else []
            )
            # Pool entries no builder can use: collected so the attempt moves on
            # to the next proxy instead of losing the whole attempt loop.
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
                    cfg.xray_was_checked = False
                    cfg.is_alive = None
                    cfg.xray_no_verdict_reason = "early_stop"
                    return
                if deadline is not None and time.monotonic() >= deadline:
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
                    # Nothing left in the pool this config could use: a pool
                    # problem, not a verdict about the config.
                    logger.debug(
                        "sing-box probe of %s:%s has no usable proxy left in the "
                        "pool (%d malformed entr(y/ies) skipped).",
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
                    probe_latency = await singbox_probe_check(
                        cfg,
                        singbox_path=singbox_path,
                        probe_urls=transfer_attempt_urls(
                            probe_targets, download_failures
                        ),
                        min_probe_successes=min_probe_successes,
                        dial_proxy_url=dial_proxy_url,
                        verify_probe_tls=verify_probe_tls,
                        timeout=timeout,
                        startup_timeout=startup_timeout,
                        pin_address=check_hostnames,
                        pinned_offset=timeout_attempts,
                        resolve_timeout=resolve_timeout,
                        per_config_timeout=remaining,
                        allow_insecure_tls=allow_insecure_tls,
                    )
                except _MalformedDialProxyError as exc:
                    # The dial proxy itself is unusable: try the next one.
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
                    # Match Xray: a transient timeout or startup/DNS hiccup
                    # spends another bounded attempt through the next proxy.
                    inconclusive_reason = exc.reason
                    no_verdict_attempts += 1
                    if exc.reason == "timeout":
                        timeout_attempts += 1
                        download_failures += 1
                        attempt_failures += 1
                        if attempt_failures > failures_allowed:
                            break
                    continue
                if probe_latency is not None:
                    _bump("attempt_results", "success")
                    raw_ms = float(probe_latency) * 1000.0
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
                cfg.xray_was_checked = False
                cfg.is_alive = None
                cfg.xray_no_verdict_reason = (
                    inconclusive_reason if no_verdict_attempts else "reconnect"
                )
                no_verdict_count += 1
                return
            if malformed_skips >= attempts:
                # Every attempt was skipped because the pool entries it could
                # use are malformed: the config itself was never probed, so it
                # gets no verdict instead of a failure.
                logger.debug(
                    "sing-box probe of %s:%s had no usable proxy among %d attempt(s).",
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

            cfg.xray_attempt_successes = attempt_successes
            cfg.xray_attempts_per_config = attempts
            # Same proxy-search bookkeeping the Xray stage writes: the QUIC
            # stage dials the pool inside the attempt loop and has no separate
            # direct-mode proxy check, so the numbers mirror xray_probe's
            # via-proxy mode (successes 0, checks = pool size) instead of
            # staying unset — the report showed 0/0 for every hysteria2/tuic
            # config otherwise.
            cfg.xray_proxy_successes = 0
            cfg.xray_proxy_checks = len(proxy_urls)
            if successful_latencies:
                successful_latencies.sort()
                mid = len(successful_latencies) // 2
                cfg.latency_ms = successful_latencies[mid]
            cfg.is_alive = attempt_successes >= required_attempts
            cfg.xray_no_verdict_reason = None
            if (
                cfg.is_alive
                and (timeout_attempts or no_verdict_attempts)
                and stats is not None
            ):
                stats["recovered_after_inconclusive"] = (
                    stats.get("recovered_after_inconclusive", 0) + 1
                )
            done_count += 1
            if not cfg.is_alive:
                return
            async with alive_lock:
                alive.append(cfg)
                if max_alive > 0 and len(alive) >= max_alive:
                    done_event.set()

    tasks = [asyncio.create_task(_check_one(cfg)) for cfg in configs]

    # Race gather against the max_alive event (same shape as tcp_check): the
    # old re-registration loop was O(n²) in done-callbacks and orphaned every
    # in-flight probe — subprocess and reserved port included — when outer
    # cancellation landed during the loop.
    gather_task: asyncio.Future[Any] = asyncio.gather(*tasks, return_exceptions=True)
    if max_alive > 0:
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
            # Outer cancellation during the wait must still reap in-flight
            # probes (subprocess and reserved port included).
            if done_task.done() and not done_event.is_set():
                done_event.set()
            for task in tasks:
                if not task.done():
                    task.cancel()
            done_task.cancel()
        # A second cancellation during early-stop cleanup can interrupt
        # process termination and leak an occupied port.
        try:
            results = await asyncio.shield(gather_task)
        except asyncio.CancelledError:
            await gather_task
            raise
        finally:
            await asyncio.gather(done_task, return_exceptions=True)
    else:
        # With no prior early stop, gather cancels and reaps its own workers.
        results = await gather_task
    for cfg, result in zip(configs, results, strict=False):
        if isinstance(result, BaseException):
            cfg.xray_was_checked = False
            cfg.is_alive = None
            if isinstance(result, asyncio.CancelledError):
                cfg.xray_no_verdict_reason = "cancelled"
            else:
                cfg.xray_no_verdict_reason = "exception"
                logger.warning(
                    "sing-box probe of %s:%s raised %s: %s",
                    cfg.address,
                    cfg.port,
                    type(result).__name__,
                    result,
                )
    _collect_no_verdict_stats(stats, input_configs)
    logger.info(
        "sing-box stage finished: %d/%d checked, %d alive%s%s.",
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
        logger.info(
            "sing-box stage budget exceeded: %d candidate(s) not started "
            "(no verdict recorded, they retry first next run).",
            budget_skipped,
        )
    if unusable_proxy_no_verdict:
        logger.warning(
            "sing-box stage: %d candidate(s) got no verdict because every "
            "probe proxy they could use was malformed — fix the proxy pool "
            "(see the 'Skipping unusable probe proxy' warning).",
            unusable_proxy_no_verdict,
        )
    if max_alive > 0 and len(alive) > max_alive:
        del alive[max_alive:]
    return alive
