"""Require two direct HTTPS witnesses of Russian egress for a validation run."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
from contextvars import ContextVar
from io import BytesIO
from typing import Any

import maxminddb

from src.utils.net import is_private_address
from src.utils.paths import resolve_safe_config_path
from src.validators import xray_probe
from src.validators.geoip import _DEFAULT_MMDB_MAX_BYTES

_WITNESSES = (
    "https://api.ipify.org",
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://checkip.amazonaws.com",
)
_BAD_PROXY = "RU network check requires direct access without a validator proxy."
_BAD_DATABASE = "RU network check requires a valid pinned local GeoIP database."
_BAD_RESPONSE = "RU network check could not confirm both direct public addresses."
_NOT_RU = "RU network check could not confirm Russian egress with both services."


def _read_database(path: str, pin: str) -> bytes:
    if not isinstance(pin, str) or len(pin) != 64:
        raise RuntimeError(_BAD_DATABASE)
    target = resolve_safe_config_path(path, must_exist=True)
    if not target.is_file():
        raise RuntimeError(_BAD_DATABASE)
    with target.open("rb") as stream:
        data = stream.read(_DEFAULT_MMDB_MAX_BYTES + 1)
    if (
        len(data) > _DEFAULT_MMDB_MAX_BYTES
        or hashlib.sha256(data).hexdigest() != pin.lower()
    ):
        raise RuntimeError(_BAD_DATABASE)
    return data


async def _direct_addresses() -> list[str]:
    # The shared HTTPS helper logs connection endpoints on failures. Suppress
    # those records for this coroutine only, including its child tasks.
    checking = ContextVar("checking_ru_network", default=False)

    def keep_other_probes(_record: logging.LogRecord) -> bool:
        return not checking.get()

    token = checking.set(True)
    xray_probe.logger.addFilter(keep_other_probes)
    try:
        addresses = []
        for url in _WITNESSES:
            # Retry a missing response once, always against the same service.
            for _ in range(2):
                address = await xray_probe.discover_public_ip(
                    probe_urls=[url], proxy_url=None, verify_tls=True, timeout=12.0
                )
                if address is not None:
                    break
            if address is None:
                continue
            if "%" in address or is_private_address(address):
                raise RuntimeError(_BAD_RESPONSE)
            addresses.append(address)
            if len(addresses) == 2:
                return addresses
        raise RuntimeError(_BAD_RESPONSE)
    finally:
        xray_probe.logger.removeFilter(keep_other_probes)
        checking.reset(token)


def _require_ru_record(record: object) -> None:
    # registered_country describes the allocation, not the network's location.
    country = record.get("country") if isinstance(record, dict) else None
    if not isinstance(country, dict) or country.get("iso_code") != "RU":
        raise RuntimeError(_NOT_RU)


async def verify_ru_network(vcfg: dict[str, Any]) -> None:
    """Fail closed unless each direct IP independently maps to RU."""
    if vcfg.get("proxy_url") or os.environ.get("VALIDATOR_PROXY"):
        raise RuntimeError(_BAD_PROXY)
    failure = _BAD_DATABASE
    try:
        data = await asyncio.to_thread(
            _read_database,
            vcfg.get("geoip_mmdb_file", ""),
            vcfg.get("geoip_mmdb_sha256", ""),
        )
        # MODE_FD parses precisely the bytes whose digest was checked.
        with maxminddb.open_database(BytesIO(data), mode=maxminddb.MODE_FD) as reader:
            failure = _BAD_RESPONSE
            addresses = await _direct_addresses()
            failure = _NOT_RU
            # A dual-stack operator can use two different egress addresses.
            for address in addresses:
                _require_ru_record(reader.get(address))
    except Exception:
        # Transport and MMDB exceptions can carry the observed IP.
        raise RuntimeError(failure) from None
