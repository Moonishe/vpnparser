"""Network-address safety helpers (SSRF guard).

The pipeline consumes two kinds of fully untrusted input:

- **Source indexes** — ``url-list`` sources hold arbitrary URLs written by a
  third party; every one of them gets fetched.
- **Proxy configs** — ``address``/``port`` pairs parsed out of public
  subscriptions; every one of them gets connected to by the validators.

Both must be filtered before a socket is opened, otherwise the runner becomes
an internal-network scanner (and, with the LLM fallback enabled, an
exfiltration channel) on behalf of whoever controls the upstream file.

All predicates here **fail closed**: an address that cannot be parsed or a
hostname that cannot be resolved is reported as unsafe.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import os
import re
import socket
import threading
from collections.abc import Awaitable, Callable
from concurrent.futures import Future
from itertools import count
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx

logger = logging.getLogger(__name__)

#: Userinfo masking, strict form: the ``@`` must sit inside the authority,
#: before any ``/``, ``?`` or ``#``.  Web URLs (jsDelivr, unpkg, GitHub raw)
#: pin versions with ``@`` in the path (``/gh/owner/repo@main/file``); an
#: unanchored pattern rewrote those to ``//***@main/...``, hiding the very
#: host the log line was about.
_WEB_USERINFO_RE = re.compile(r"//[^\s/?#]*@")

#: Userinfo masking, greedy form for everything that is not ``http(s)://``.
#: Proxy URLs carry no path worth protecting, and a credential there is
#: allowed to keep raw special characters (``socks5://u:pa/ss@host:1080``),
#: so mask all the way up to the ``@``.  The lookbehind keeps this pattern
#: off ``https:``/``http:`` URLs so a mixed string (exception text carrying
#: both a proxy URL and a source URL) gets the right treatment per scheme.
_PROXY_USERINFO_RE = re.compile(r"(?<!https:)(?<!http:)//[^\s]*?@", re.IGNORECASE)

#: Credentials whose password contains whitespace.
#:
#: Both patterns above stop at whitespace, so ``socks5://u:pa ss@host:1080``
#: (a password copied verbatim from a provider panel) was logged in full.  A
#: whitespace-bearing credential is only recognised in the unambiguous
#: ``user:password`` form, and the run stops at sentence punctuation, so
#: ``socks5://h:1080 refused; user@example.com`` still keeps the host and the
#: diagnostic.  The greedy run plus the lookahead makes the mask end at the
#: LAST ``@`` that is followed by a host character, so a password that itself
#: contains ``@`` is masked completely instead of only up to the first one.
_SPACED_USERINFO_RE = re.compile(
    r"//[^\s/?#:@]+:[^/?#,;)\]}'\"<>\n]*@(?=[A-Za-z0-9\[])"
)

#: Query parameters whose values are credentials in source/download URLs:
#: GitHub raw ``download_url``s carry ``?token=`` for private repos, CDN and
#: API urls use ``?key=``/``?sig=``.  The parameter name stays visible so the
#: log line still says what kind of secret was there.
#:
#: The secret word is matched as a whole *name token*: it must sit on a token
#: boundary — the start of the name, a ``_``/``-``/``.`` separator, a
#: case transition (either direction: ``AWSAccessKeyId``, ``XToken``) — and end
#: on one as well.  That covers vendor spellings with any number of separated
#: affixes (``license_key``, ``access-token``, ``X-Amz-Signature``,
#: ``x-amz-credential``), camel-cased glued names, and glued lowercase
#: suffixes (``sessionid``, ``sessiontoken``, ``sigv4``, ``passwd2``,
#: ``token2``) — the earlier boundary set silently leaked those, and the
#: first regex revision (2026-09-12) regressed them relative to the 0.1.x
#: affix form.  The standalone word ``pass`` is also a credential name.
#: Unrelated words that merely *contain* a secret word (``monkey``,
#: ``keyboard``, ``passport``, ``signal``) keep their values visible: the
#: suffix set after a secret word is limited to digits and credential-ish
#: tokens (``id``/``token``/``sig``/versioned ``sigv4``).  A credential is
#: never made safer by the prefix in front of it, but a false positive hides
#: a diagnostic that had nothing to do with secrets. ``passphrase`` and
#: ``ssh_passphrase`` are explicit credential names, not lookalikes.
#:
#: The token check runs in a lookahead over the parameter name so the name is
#: still consumed (and captured) as a whole; both the lookahead scan and the
#: name match are single, non-nested quantifiers, so there is no catastrophic
#: backtracking.
#: Query-parameter name shape: separator, then a name and ``=`` value. The
#: separator class MUST stay identical to the one in _SECRET_QUERY_RE: when the
#: two disagreed, a ``;``-delimited ``?a=1;%74oken=SECRET`` slipped past the
#: decoded-name pass and leaked, because only the literal pass accepted ``;``.
_QUERY_SEPARATORS = "?&#;"
_SECRET_QUERY_RE = re.compile(
    r"([?&#;](?=[A-Za-z0-9_.-]*?"
    r"(?:(?<=[?&#;])|(?<=[_.-])|(?<=[A-Za-z0-9])(?=[A-Z]))"
    r"(?i:token|api[_-]?key|apikey|key|secret|password|passwd|pass|"
    r"pwd|passphrase|ssh[_-]?passphrase|signature|sig|credentials?|session|jwt|"
    r"auth(?:orization)?|authentication|client[_-]?assertion)"
    r"(?:(?==)|(?=[_.-])|(?<=[a-z0-9])(?=[A-Z])|(?i:(?:\d+|id|token|sig|v\d+))))"
    r"[A-Za-z0-9_.-]*=)"
    r"[^&#\s]*",
)
_QUERY_PART_RE = re.compile(
    # The name and the value must BOTH stop at a separator, otherwise the
    # first parameter swallows the rest of the string: with `;` allowed inside
    # a value, `?a=1;%74oken=SECRET` parsed as name="a" value="1;%74oken=SECRET"
    # and the secret was never inspected.
    f"([{re.escape(_QUERY_SEPARATORS)}])([^=&#;\\s]+)(=)([^?&#;\\s]*)",
)


def _redact_decoded_query_names(url: str) -> str:
    """Redact query values whose DECODED parameter name looks like a secret.

    The literal pass can only see what is written, so a name spelled
    ``%74oken`` or ``access%5Ftoken`` kept its value verbatim in logs and in
    the published ``run-summary.json``. The name is decoded (never the value)
    and then handed to the SAME structural regex, so the deliberate
    lookarounds still hold: ``monkey`` and ``keyboard`` contain "key" as part
    of an ordinary word and stay visible.
    """

    def _fully_decoded(name: str) -> str:
        # Double (or triple) encoding must not smuggle a secret name past the
        # single unquote this helper used to do: ``%2574oken`` decodes once to
        # ``%74oken`` (still encoded) and only the second pass reveals
        # ``token``. Loop until stable, bounded so a hostile ``%25%25...``
        # chain cannot spin.
        current = name
        for _ in range(3):
            decoded = unquote(current)
            if decoded == current:
                break
            current = decoded
        return current

    def _sub(match: re.Match[str]) -> str:
        name, equals = match.group(2), match.group(3)
        decoded = _fully_decoded(name)
        if decoded != name and _SECRET_QUERY_RE.search(f"?{decoded}=") is not None:
            return f"{match.group(1)}{name}{equals}***"
        return match.group(0)

    return _QUERY_PART_RE.sub(_sub, url)


def redact_proxy_url(url: str) -> str:
    """Mask a URL's secrets — userinfo and credential query values — for logs.

    Proxy URLs such as ``socks5://user:pass@host:1080`` carry credentials and
    GitHub raw ``download_url``s end in ``?token=...`` for private repos;
    logging either raw leaks the secret into log files and, via error strings,
    into the published ``run-summary.json``.  The scheme, host, port and
    non-secret query parameters stay intact so diagnostics remain useful.
    """
    if not url:
        return url
    # The spaced form runs first: the greedy patterns below stop at the first
    # ``@`` and would leave the tail of a password that contains one exposed.
    redacted = _SPACED_USERINFO_RE.sub("//***@", url)
    redacted = _WEB_USERINFO_RE.sub("//***@", redacted)
    redacted = _PROXY_USERINFO_RE.sub("//***@", redacted)
    redacted = _SECRET_QUERY_RE.sub(r"\1***", redacted)
    return _redact_decoded_query_names(redacted)


#: URL schemes the fetchers are allowed to touch.
SAFE_URL_SCHEMES = frozenset({"http", "https"})

#: Well-known NAT64 prefix (RFC 6052): the low 32 bits carry the IPv4 address
#: the synthesized answer stands for.
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")

#: Env var holding extra NAT64 prefixes (comma-separated CIDRs) whose embedded
#: IPv4 must be judged. RFC 6052 also allows network-specific prefixes of
#: /32../64, and one of those embedding a loopback or link-local target is
#: otherwise a "global" IPv6 address — so a hostname resolving into it walks
#: straight past the SSRF guard below. An operator on such a network declares
#: the prefix here (e.g. ``VPNPARSER_NAT64_PREFIXES=2001:db8:64::/96``).
#: Deliberately not inferred from the RFC 6052 bit layouts for arbitrary IPv6:
#: a legitimate address can carry private-looking bits by coincidence, and
#: misreading one as internal empties the pipeline of every IPv6 config.
_NAT64_EXTRA_ENV = "VPNPARSER_NAT64_PREFIXES"


def _nat64_prefixes() -> tuple[ipaddress.IPv6Network, ...]:
    """Return the well-known NAT64 prefix plus any operator-declared ones.

    Only ``/96`` prefixes are accepted, and that restriction is load-bearing:
    RFC 6052 also allows network-specific ``/32``..``/64`` prefixes, but only
    ``/96`` places the embedded IPv4 in the low 32 bits. Unwrapping a shorter
    prefix with ``int(addr) & 0xFFFFFFFF`` reads the always-zero suffix as
    ``0.0.0.0`` — which classifies the operator's ENTIRE NAT64 network as
    private and empties the pipeline, while a hostile AAAA inside the prefix
    whose low 32 bits happen to be public would sail past the guard. Rejecting
    is the safe failure mode; the correct per-length bit layout is not
    something to guess at inside an SSRF check.

    Cached on the raw env string: this runs on the address-guard hot path.
    """
    raw = os.environ.get(_NAT64_EXTRA_ENV, "")
    cached = _nat64_prefix_cache.get("raw")
    if cached is not None and cached[0] == raw:
        return cached[1]
    extra: list[ipaddress.IPv6Network] = []
    for part in raw.split(","):
        text = part.strip()
        if not text:
            continue
        try:
            network = ipaddress.IPv6Network(text, strict=False)
        except ValueError:
            logger.warning("Ignoring invalid %s entry %r.", _NAT64_EXTRA_ENV, text)
            continue
        if "/" not in text:
            logger.warning(
                "Ignoring %s entry %r: write the prefix length explicitly "
                "(only /96 can be unwrapped correctly).",
                _NAT64_EXTRA_ENV,
                text,
            )
            continue
        if network.prefixlen != 96:
            logger.warning(
                "Ignoring NAT64 prefix %r: only /96 is supported, because only "
                "/96 places the embedded IPv4 in the low 32 bits.",
                text,
            )
            continue
        extra.append(network)
    result = (_NAT64_WELL_KNOWN, *extra)
    _nat64_prefix_cache["raw"] = (raw, result)
    return result


_nat64_prefix_cache: dict[str, tuple[str, tuple[ipaddress.IPv6Network, ...]]] = {}


#: Non-public ranges no standard predicate reports: deprecated IPv6 site-local
#: space (RFC 3879) is neither private nor reserved to Python, and ``is_global``
#: still calls it global.
_EXTRA_NON_PUBLIC = (ipaddress.IPv6Network("fec0::/10"),)

#: Deprecated 6to4 relay anycast (RFC 3068/7526): ``192.88.99.0/24`` was
#: handed back to IANA and is neither private nor reserved to Python, so
#: ``is_global`` calls it global. Nothing legitimate routes through the
#: anycast relays any more, so a config pointing there is either stale or
#: hostile.
_6TO4_ANYCAST = ipaddress.IPv4Network("192.88.99.0/24")

#: How many lookups a caller is expected to keep in flight at once.
RESOLVER_CONCURRENCY = 50

#: Hard cap on lookup threads alive at once, including the ones a caller has
#: already given up on. Reaching it means DNS is black-holed rather than slow;
#: further lookups then wait for a thread instead of being submitted.
_MAX_LOOKUP_THREADS = 4 * RESOLVER_CONCURRENCY

#: How often a lookup re-checks for a free thread once the cap is reached.
_LOOKUP_SLOT_POLL_SECONDS = 0.05

_IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class _LookupSlots:
    """Process-wide count of threads currently inside ``getaddrinfo``.

    A slot is held for as long as the *thread* is busy, not for as long as the
    awaiting coroutine is: a lookup nobody waits for any more still occupies an
    OS thread until the resolver gives up on it.
    """

    def __init__(self, capacity: int) -> None:
        self._capacity = capacity
        self._lock = threading.Lock()
        self._active = 0

    def acquire(self) -> bool:
        """Claim a slot; ``False`` when every thread is already taken."""
        with self._lock:
            if self._active >= self._capacity:
                return False
            self._active += 1
            return True

    def release(self) -> None:
        """Give a slot back once its thread has left ``getaddrinfo``."""
        with self._lock:
            self._active = max(0, self._active - 1)

    @property
    def active(self) -> int:
        with self._lock:
            return self._active


_lookup_slots = _LookupSlots(_MAX_LOOKUP_THREADS)


def active_lookup_count() -> int:
    """Return how many lookup threads are still inside ``getaddrinfo``."""
    return _lookup_slots.active


def _start_lookup(host: str) -> Future[list[Any]]:
    """Run one blocking ``getaddrinfo`` on a thread of its own.

    A shared pool cannot be used here. ``getaddrinfo`` is not interruptible, so
    a lookup the caller timed out on keeps its worker until the resolver's own
    timeout expires (10-30s against a black-holed nameserver). With a pool, the
    next lookups queue behind those workers, time out *without ever asking
    DNS*, and are then read as "unresolved" — which the SSRF guard lets through
    (see :func:`src.validators.address_guard.classify_host`). One thread per
    lookup keeps :func:`asyncio.wait_for` timing DNS alone, and the thread is a
    daemon so a stuck lookup can never delay interpreter exit either.
    """
    future: Future[list[Any]] = Future()

    def _run() -> None:
        try:
            if not future.set_running_or_notify_cancel():
                return
            try:
                infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM, 0, 0)
            except Exception as exc:
                # Whatever the resolver raised belongs to the awaiter, which
                # knows that OSError/UnicodeError mean "did not resolve".
                future.set_exception(exc)
            else:
                future.set_result(infos)
        finally:
            _lookup_slots.release()

    thread = threading.Thread(target=_run, name="net-resolve", daemon=True)
    try:
        thread.start()
    except RuntimeError:
        _lookup_slots.release()
        raise
    return future


def _nat64_embedded(addr: _IpAddress) -> _IpAddress:
    """Return the IPv4 address a NAT64 answer stands for.

    In a DNS64/NAT64 network every A record comes back as ``64:ff9b::<ipv4>``.
    Python files that prefix under ``::/8`` and therefore calls it *reserved*,
    so judging it as-is marks every hostname internal and empties the pipeline;
    the embedded IPv4 address is what a connection would actually reach.
    Network-specific prefixes (see :func:`_nat64_prefixes`) are unwrapped too.
    """
    if isinstance(addr, ipaddress.IPv6Address):
        for prefix in _nat64_prefixes():
            if addr in prefix:
                return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def is_private_address(value: str) -> bool:
    """Return ``True`` when *value* is not a routable public IP address.

    Covers private (RFC 1918), loopback, link-local (including the cloud
    metadata endpoint ``169.254.169.254``), carrier-grade NAT (RFC 6598),
    reserved, multicast, unspecified and deprecated site-local ranges, for both
    IPv4 and IPv6. NAT64 answers are judged by the IPv4 address they embed.

    Unparseable input returns ``True`` (fail-closed) — callers pass hostnames
    and attacker-controlled strings here, and "not an IP literal" must never
    read as "safe".
    """
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return True
    addr = _nat64_embedded(addr)
    return (
        # is_global covers CGNAT (100.64.0.0/10), which none of the predicates
        # below classifies; the explicit ones cover what is_global still calls
        # global, such as multicast and the deprecated 6to4 anycast relay.
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
        or any(addr in network for network in _EXTRA_NON_PUBLIC)
        or (isinstance(addr, ipaddress.IPv4Address) and addr in _6TO4_ANYCAST)
    )


def _strip_brackets(host: str) -> str:
    """Remove the brackets around an IPv6 literal (``[::1]`` -> ``::1``)."""
    host = host.strip()
    if host.startswith("[") and host.endswith("]"):
        return host[1:-1].strip()
    return host


#: Host names that can only denote the local machine. RFC 6761 §6.3 reserves
#: ``localhost`` and ``*.localhost`` for this, and ``ip6-loopback`` is the
#: IPv6 counterpart some systemd setups resolve alongside ``ip6-localhost``.
#: Such a name resolves to loopback on every resolver, so a connect target
#: naming one is an SSRF attempt, not a server.
_LOOPBACK_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
    }
)

#: Host names reserved for documentation and never resolvable to anything real
#: worth connecting to: the RFC 2606 example names, the RFC 6761 ``.test`` /
#: ``.invalid`` TLDs, and the bare ``example`` name. ``example.ru`` /
#: ``example.edu`` are NOT IANA-reserved (RFC 2606 lists only
#: ``.com``/``.net``/``.org``); they are listed because they are only ever seen
#: as template hosts, and no public VPN server lives on one.
_DOCUMENTATION_HOSTNAMES = frozenset(
    {
        "example",
        "example.com",
        "example.net",
        "example.org",
        "example.ru",
        "example.edu",
    }
)

#: TLDs reserved for special use (RFC 6761 §6). Checked in every label position
#: except the leftmost, so "host.test" and "a.invalid" are refused while a bare
#: single-label host is left to the address guard. The ``example`` TLD is
#: deliberately NOT here: a config under it is caught by the garbage filter
#: through its template fields, and refusing the name outright would also
#: reject an operator's own probe target for no security gain.
_RESERVED_TLDS = frozenset({"test", "invalid", "localhost"})


def _normalized_host(host: str | None) -> str:
    """Lowercase *host*, without IPv6 brackets and without a trailing root dot."""
    return _strip_brackets(str(host or "")).strip().rstrip(".").lower()


def is_loopback_hostname(host: str | None) -> bool:
    """Return ``True`` for a name that cannot denote a public server.

    Two name-only rules, both decided before any lookup and therefore still
    applying when an operator opts out of hostname validation
    (``check_hostnames: false``), where an IP-literal-only guard would happily
    hand ``localhost`` to a real connect:

    * :data:`_LOOPBACK_HOSTNAMES` — the local machine itself;
    * :data:`_RESERVED_TLDS` in any label position but the leftmost, so
      ``host.test`` and ``a.invalid`` are refused alongside ``localhost``.

    The name covers both, the *behaviour* is deliberately fail-closed: a
    reserved name resolves to loopback (RFC 6761 §6.3) or to nothing at all
    (RFC 2606), so dialling one is an SSRF attempt rather than a server, and
    refusing it by name also saves a resolver slot. Note that this is stricter
    than the garbage filter needs — :func:`is_reserved_hostname` is the
    predicate that decides "a template, not a server" and is the one to use
    for that question.
    """
    name = _normalized_host(host)
    if not name:
        return False
    if name in _LOOPBACK_HOSTNAMES:
        return True
    labels = name.split(".")
    return len(labels) > 1 and any(label in _RESERVED_TLDS for label in labels[1:])


def is_reserved_hostname(host: str | None) -> bool:
    """Return ``True`` for a loopback or documentation host *name*.

    Used by the garbage filter: a config whose address (or SNI/Host header)
    names documentation space is a template, not a server. Both sets are matched
    as whole NAMES and as TLD-position LABELS, never as substrings, so
    legitimate public domains are unaffected — "myexample.com",
    "example-host.net" and "test.myserver.com" all stay real.
    """
    name = _normalized_host(host)
    if not name:
        return False
    if name in _DOCUMENTATION_HOSTNAMES:
        return True
    return is_loopback_hostname(name)


async def resolve_host_addresses(
    host: str,
    *,
    timeout: float = 5.0,
) -> list[str] | None:
    """Resolve *host* once and return every address it answers with.

    Args:
        host: Hostname to look up; IP literals are the caller's business.
        timeout: Total lookup timeout in seconds, including waiting for a slot
            and starting the resolver thread.

    Returns:
        The distinct addresses ``getaddrinfo`` returned, or ``None`` when the
        lookup itself failed. "Did not resolve" and "resolved to nothing
        public" lead to opposite verdicts in the SSRF guard, so they must stay
        distinguishable — see
        :func:`src.validators.address_guard.classify_host`.
    """

    try:
        timeout_value = float(timeout)
    except (TypeError, ValueError, OverflowError):
        # OverflowError: ``float(10 ** 400)`` has no representation, so a
        # caller-supplied giant int is unusable input, not a resolvable one.
        return None
    if not math.isfinite(timeout_value) or timeout_value <= 0:
        return None
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_value

    async def _resolve_with_slot() -> list[Any]:
        for _ in count():
            if _lookup_slots.acquire():
                break
            await asyncio.sleep(_LOOKUP_SLOT_POLL_SECONDS)
        # From here the slot is ours until _start_lookup hands it to its own
        # thread, which gives it back in a ``finally``.  Every raise BEFORE
        # that hand-off must release it: a leaked slot is never reclaimed, so
        # each one eats a process-wide thread until later lookups wait
        # forever for a thread that can no longer be created.  The explicit
        # TimeoutError below does not pass through the enclosing
        # asyncio.timeout either, so nothing else would give the slot back.
        if loop.time() >= deadline:
            _lookup_slots.release()
            raise TimeoutError
        infos = await asyncio.wrap_future(_start_lookup(host))
        if loop.time() >= deadline:
            # Late answer, but the lookup thread — not this coroutine — owns
            # the slot now: releasing here would hand out a slot the thread is
            # still using, and _LookupSlots' count is process-wide.
            raise TimeoutError
        return infos

    try:
        async with asyncio.timeout(timeout_value):
            infos = await _resolve_with_slot()
    except (OSError, TimeoutError, UnicodeError, RuntimeError):
        return None

    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        candidate = sockaddr[0]
        if not isinstance(candidate, str):
            continue
        if candidate not in addresses:
            addresses.append(candidate)
    return addresses


async def resolve_global_ips(
    host: str,
    *,
    timeout: float = 5.0,
) -> list[str] | None:
    """Resolve *host* and return only its globally routable IP addresses.

    Accepts IPv4/IPv6 literals (returned as-is when public) and hostnames
    (resolved via ``getaddrinfo``, IPv4 and IPv6 alike).

    Three outcomes are deliberately distinguishable:

    - a list — the validated public addresses;
    - ``[]`` — a terminal verdict: the host resolved into non-public space,
      or an IP literal is private. The caller must never retry this;
    - ``None`` — a *transient* lookup failure (timeout, resolver outage,
      NXDOMAIN moment). Callers that treat a dropped URL as final for the
      whole run should retry a ``None`` once, exactly like
      :func:`is_public_host` does.
    """
    bare = _strip_brackets(host)
    if not bare:
        return []

    # IP literal: no DNS needed.
    try:
        ipaddress.ip_address(bare)
    except ValueError:
        pass
    else:
        return [] if is_private_address(bare) else [bare]

    answers = await resolve_host_addresses(bare, timeout=timeout)
    if answers is None:
        return None
    if not answers:
        return []

    public: list[str] = []
    for candidate in answers:
        if is_private_address(candidate):
            # A single internal answer is enough to distrust the whole name:
            # a hostname resolving to 127.0.0.1 is an SSRF attempt, not a
            # partially healthy host.
            return []
        public.append(candidate)
    return public


async def is_public_host(
    host: str,
    *,
    timeout: float = 5.0,
    attempts: int = 2,
    retry_delay: float = 0.25,
) -> bool:
    """Return ``True`` only if *host* resolves exclusively to public addresses.

    Fail-closed: unresolvable hosts, timeouts, and hosts with any private,
    loopback, link-local or reserved answer all return ``False``.

    A *failed* lookup is retried, a successful one never is. The verdict is
    final for the whole run — the source manager drops the URL and does not
    retry a ``ValueError`` — so one slow answer used to cost an entire upstream
    index. Retrying cannot loosen the guard: a name that resolves into private
    space answers on the first try and is rejected without a second lookup.

    Args:
        host: Hostname or IP literal taken from an untrusted index.
        timeout: Per-lookup resolution timeout in seconds.
        attempts: How many times a failed lookup is repeated.
        retry_delay: Pause between two lookups of the same host, in seconds.
    """
    bare = _strip_brackets(host)
    if not bare:
        return False

    try:
        ipaddress.ip_address(bare)
    except ValueError:
        pass
    else:
        return not is_private_address(bare)

    for attempt in range(max(1, attempts)):
        answers = await resolve_host_addresses(bare, timeout=timeout)
        if answers is not None:
            return bool(answers) and not any(
                is_private_address(answer) for answer in answers
            )
        if attempt + 1 < max(1, attempts):
            await asyncio.sleep(max(0.0, retry_delay))
    return False


async def is_safe_public_url(url: str, *, timeout: float = 5.0) -> bool:
    """Return ``True`` when *url* is an http(s) URL pointing at a public host.

    Intended for URLs harvested from untrusted indexes. Rejects unknown
    schemes, missing hosts, and any host that resolves into a non-public
    range. Note that this validates a *single* hop — a client following
    redirects must re-validate every hop (see
    :func:`src.sources.manager.SourceManager._fetch_direct_url`).
    """
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    if parts.scheme.lower() not in SAFE_URL_SCHEMES:
        return False
    # Userinfo in a guard-checked URL is never legitimate (api_base with
    # embedded credentials would leak the token model); reject outright.
    if parts.username or parts.password:
        return False
    try:
        port = parts.port
    except ValueError:
        return False
    if port is not None and not 1 <= port <= 65535:
        return False
    host = parts.hostname
    if not host:
        return False
    # Publication preflight runs once per client and a single resolver blip
    # used to abort the whole batch after two quick attempts. Retry only
    # failed lookups (resolved private answers stay terminal in is_public_host).
    return await is_public_host(
        host,
        timeout=timeout,
        attempts=4,
        retry_delay=0.5,
    )


_MAX_PINNED_ADDRESSES = 4
_PinnedResolver = Callable[..., Awaitable[list[str] | None]]

#: Value of the ``Connection`` request header that makes httpcore close the
#: connection after the response instead of returning it to its pool.
_CONNECTION_CLOSE = "close"


def is_ip_literal(host: str) -> bool:
    """Return ``True`` when *host* is an IP address rather than a name.

    IPv6 brackets are tolerated (``httpx`` keeps them on a URL host), because
    "is this an address" must not depend on how the caller spelled it: the
    pinned-reuse decision below keys on the answer.
    """
    try:
        ipaddress.ip_address(_strip_brackets(host))
    except ValueError:
        return False
    return True


def pinned_reuse_headers(host: str) -> dict[str, str]:
    """Headers that stop a pinned request from reusing another host's session.

    httpcore keys its connection pool on the URL ORIGIN, and the origin of a
    pinned request is the validated ADDRESS, not the logical host.
    ``sni_hostname`` only steers a handshake that has not happened yet: it is
    not part of the pool key, so the second of two hostnames sharing one
    address is served over the TLS session the first one negotiated — and a
    server holding only the first hostname's certificate is then trusted for
    the second, with no handshake and therefore no verification at all.

    ``Connection: close`` is the bounded fix: one connection per pinned
    request, so every hostname is verified on its own handshake. It costs a
    handshake and a CA parse per request and changes nothing else — Host, SNI,
    streaming, timeouts and address failover are untouched. An IP-literal host
    keeps the pool: there the origin already IS the identity, so no second
    hostname can be laundered through it.

    Args:
        host: The LOGICAL host of the request (the name TLS must verify).
    """
    if is_ip_literal(host):
        return {}
    return {"Connection": _CONNECTION_CLOSE}


class PinnedAsyncTransport(httpx.AsyncBaseTransport):
    """Resolve each logical request and connect only to its public answers.

    A hostname request is pinned by rewriting the URL origin to a validated
    address, which is what closes the DNS-rebinding window — and which is also
    why the connection must never be shared: the rewritten origin is the pool
    key, so pooling would carry one hostname's verified TLS session to another.
    :func:`pinned_reuse_headers` is the single place that decision is made, and
    it is shared with the two manual pinning paths.
    """

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        *,
        max_addresses: int = _MAX_PINNED_ADDRESSES,
        resolve_timeout: float = 5.0,
        resolver: _PinnedResolver | None = None,
    ) -> None:
        if max_addresses < 1:
            msg = "max_addresses must be positive"
            raise ValueError(msg)
        try:
            timeout_finite = math.isfinite(resolve_timeout)
        except OverflowError:
            # An int too large for a float makes isfinite() raise instead of
            # returning False; the contract is a ValueError either way.
            timeout_finite = False
        if not timeout_finite or resolve_timeout <= 0:
            msg = "resolve_timeout must be positive and finite"
            raise ValueError(msg)
        self._transport = (
            transport if transport is not None else httpx.AsyncHTTPTransport()
        )
        self._max_addresses = max_addresses
        self._resolve_timeout = resolve_timeout
        self._resolver = resolver

    def _request_resolve_timeout(self, request: httpx.Request) -> float:
        timeout = request.extensions.get("timeout")
        if isinstance(timeout, dict):
            value = timeout.get("connect")
            if value is None:
                value = timeout.get("pool")
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                try:
                    candidate = float(value)
                except (OverflowError, ValueError):
                    return self._resolve_timeout
                if math.isfinite(candidate) and candidate > 0:
                    return candidate
        return self._resolve_timeout

    @staticmethod
    def _refusal(host: str) -> httpx.ConnectError:
        return httpx.ConnectError(
            f"refusing to connect to non-public or unresolvable host {host!r}"
        )

    async def _addresses_for(
        self,
        request: httpx.Request,
        host: str,
    ) -> list[str]:
        resolver = self._resolver or resolve_global_ips
        answers = await resolver(
            host,
            timeout=self._request_resolve_timeout(request),
        )
        if answers is None:
            raise self._refusal(host)

        validated: list[str] = []
        for address in answers:
            if not isinstance(address, str):
                raise self._refusal(host)
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                raise self._refusal(host) from None
            canonical = str(parsed)
            if is_private_address(canonical):
                raise self._refusal(host)
            if canonical not in validated:
                validated.append(canonical)
        return validated[: self._max_addresses]

    @staticmethod
    def _host_header(request: httpx.Request, host: str, scheme: str) -> str:
        existing = request.headers.get("Host")
        if isinstance(existing, str):
            return existing
        authority = f"[{host}]" if ":" in host else host
        port = request.url.port
        default_port = 443 if scheme == "https" else 80
        if port is not None and port != default_port:
            authority = f"{authority}:{port}"
        return authority

    @staticmethod
    def _request_copy(
        request: httpx.Request,
        url: httpx.URL,
        headers: httpx.Headers,
        extensions: dict[str, Any],
        body: bytes | None,
    ) -> httpx.Request:
        if body is None:
            return httpx.Request(
                request.method,
                url,
                headers=headers,
                stream=request.stream,
                extensions=extensions,
            )
        return httpx.Request(
            request.method,
            url,
            headers=headers,
            content=body,
            extensions=extensions,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        scheme = request.url.scheme.lower()
        if scheme not in SAFE_URL_SCHEMES:
            msg = "pinned transport requires an HTTP(S) URL"
            raise httpx.InvalidURL(msg)
        host = request.url.host
        if not host:
            msg = "pinned transport requires a host"
            raise httpx.InvalidURL(msg)

        addresses = await self._addresses_for(request, host)
        host_header = self._host_header(request, host, scheme)
        headers = request.headers.copy()
        headers["Host"] = host_header
        # Applied AFTER the caller's headers, so a client that asked for
        # ``Connection: keep-alive`` cannot re-enable reuse: the pinned origin
        # is the address, and reuse across origins is the defect being closed.
        headers.update(pinned_reuse_headers(host))
        extensions = dict(request.extensions)
        if scheme == "https":
            extensions["sni_hostname"] = host

        try:
            body: bytes | None = request.content
        except httpx.RequestNotRead:
            body = None

        last_error: httpx.TransportError | None = None
        for index, address in enumerate(addresses):
            connect_url = request.url.copy_with(host=address)
            try:
                return await self._transport.handle_async_request(
                    self._request_copy(request, connect_url, headers, extensions, body),
                )
            except httpx.TransportError as exc:
                last_error = exc
                if body is None and index + 1 < len(addresses):
                    raise
        if last_error is not None:
            raise last_error
        # A resolver can return an empty list without raising a DNS error.
        raise self._refusal(host)

    async def aclose(self) -> None:
        await self._transport.aclose()
