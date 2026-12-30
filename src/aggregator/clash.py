"""Clash/Mihomo YAML subscription output.

The base64 link list serves v2rayN-style clients; the Clash family
(Clash.Meta / Mihomo / Stash) consumes a YAML ``proxies:`` document. This
module converts validated Configs into Mihomo proxy entries — same input
pool, same order, so the YAML twin never publishes a config the base64
subscription does not.

**The emitted document is a subscription payload, not a standalone profile.**
It carries ``proxies:`` and nothing else: no ``proxy-groups`` and no
``rules``. That is the shape Mihomo expects from a *proxy provider* file
(``proxy-providers: {providers: {…: {type: http, format: yaml}}}``) and the
shape this output is published under (``output/subscription-clash.yaml``), and
it is deliberate: a ruleset is a policy decision this parser has no business
making, and the group names a real profile would need depend on that profile.
Users who want a runnable profile point a provider at this file; the note is
repeated as a comment inside the file so it cannot be missed by someone who
downloads it directly.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any

import yaml

from src.parsers.base import (
    LINE_BOUNDARY_CHARS,
    Config,
    PublishGate,
    _coerce_port,
    config_transport,
    parse_tuic_credential,
    publish_gate,
    tcp_http_obfuscated,
)
from src.utils.paths import write_text_atomic

logger = logging.getLogger(__name__)

#: Networks Mihomo expresses via <network>-opts; anything else falls back to
#: plain TCP transport. httpupgrade is translated to ws with
#: ``v2ray-http-upgrade`` (Mihomo has no network of its own for it).
#:
#: The allowed set is per protocol, per the Mihomo proxy docs
#: (wiki.metacubex.one/en/config/proxies/{vless,vmess,trojan}): vless rides
#: ws/grpc/xhttp/http, vmess ws/grpc/http (no xhttp), trojan only ws/grpc. An
#: unsupported value is silently ignored by Mihomo ("TCP is used"), i.e. a dead
#: entry — so it must be skipped here. httpupgrade is listed wherever the ws
#: transport it compiles to is allowed.
#:
#: ``h2`` and ``http`` are absent on purpose: both spell the HTTP/2 TRANSPORT,
#: which nothing here can verify (see
#: :data:`~src.parsers.base.UNPROBEABLE_TRANSPORTS`), so it is refused by
#: :func:`~src.parsers.base.publish_gate` before this table is consulted. The
#: TCP-HTTP *header* obfuscation (``net=tcp, type=http``) is a different
#: feature and IS emitted — as ``network: http`` + ``http-opts``, see
#: :func:`_tcp_http_header_fields`.
_SUPPORTED_NETWORKS_BY_PROTOCOL: dict[str, set[str]] = {
    "vless": {"ws", "grpc", "xhttp", "httpupgrade"},
    "vmess": {"ws", "grpc", "httpupgrade"},
    "trojan": {"ws", "grpc", "httpupgrade"},
}

#: Protocols Mihomo can carry over the HTTP-request header obfuscation
#: (``network: http`` + ``http-opts``, i.e. ``net=tcp, type=http``). Trojan is
#: not among them: its ``TrojanOption`` only carries ws/grpc, so a trojan link
#: with this header is skipped from the YAML twin (the base64 twin still
#: publishes it — a v2rayN client applies the header itself).
_HTTP_OBFUSCATION_PROTOCOLS = frozenset({"vless", "vmess"})


def _host_list(value: object) -> list[str]:
    """Split a host field into its members.

    Both ``,`` and ``;`` separate hosts everywhere else in the codebase
    (``Config.dedup_key``, the xray/sing-box config builders, the h2 branch
    below). Splitting on ``,`` alone handed Mihomo a literal
    ``one.example; two.example`` as the SNI or the ``Host`` header, which
    never matches anything — a dead entry for a config that the same
    subscription publishes as working in its base64 form.
    """
    return [
        part.strip()
        for part in str(value or "").replace(";", ",").split(",")
        if part.strip()
    ]


def _first_host(value: object) -> str:
    """Return the first host of a host list, or an empty string."""
    hosts = _host_list(value)
    return hosts[0] if hosts else ""


def _first_sni(value: object) -> str:
    """The single SNI name a Mihomo option can carry, out of a ``;`` list.

    Mihomo takes one name; a literal ``a.example;b.example`` never matches a
    certificate. The L3 probe already reads the same field through the same
    first-member rule, so an entry published with the raw list claimed a
    server the probe had verified under a different name.
    """
    return _first_host(value)


#: Longest proxy name this writer emits. Remarks are capped at 256 characters
#: upstream (an unbounded ``#fragment`` would ride into every published
#: artifact), and a 256-character proxy name is unreadable in a client's
#: subscription list while still being a perfectly legal YAML scalar.
#: Trimming is deterministic: a digest of the FULL name is appended, so two
#: long remarks sharing a prefix keep distinct names instead of both becoming
#: the same proxy (or both becoming "name #2").
_MAX_CLASH_NAME_CHARS = 128
_NAME_DIGEST_CHARS = 8


def _bounded_name(base: str) -> str:
    """Trim *base* to :data:`_MAX_CLASH_NAME_CHARS`, keeping it unique.

    The digest is computed from the full (trimmed-whitespace) name, so the
    result depends only on the name itself — the same remark yields the same
    proxy name on every run, on every machine.
    """
    if len(base) <= _MAX_CLASH_NAME_CHARS:
        return base
    digest = hashlib.sha256(
        base.encode("utf-8", errors="replace"),
        usedforsecurity=False,
    ).hexdigest()[:_NAME_DIGEST_CHARS]
    keep = _MAX_CLASH_NAME_CHARS - _NAME_DIGEST_CHARS - 1
    return f"{base[:keep]}-{digest}"


def _name(cfg: Config, used: set[str]) -> str:
    base = str(cfg.remark or "").strip() or f"{cfg.address}:{cfg.port}"
    # Remarks come from untrusted subscription links: a line break would break
    # the YAML line (or inject a second key) via safe_dump. Every boundary
    # str.splitlines() knows is replaced, not just CR/LF: PyYAML treats U+0085,
    # U+2028 and U+2029 as line breaks too, so a remark carrying one used to be
    # emitted across two lines of the published document — and a NEL, which
    # round-trips as a folded line break, silently came back as a space, so the
    # name the user saw was not the name that was published.
    base = "".join(" " if char in LINE_BOUNDARY_CHARS else char for char in base)
    # The OTHER C0 controls and DEL — exactly the set the base64 twin refuses
    # a link over (:data:`~src.aggregator.output._UNSAFE_LINK_CHARS`). Leaving
    # them was the one place the twins disagreed: the base64 file dropped the
    # config and the Clash file published it with an unprintable name. They
    # are not line boundaries, so replacing is enough here — the entry is
    # otherwise sound and the writer's own gate still decides membership.
    base = "".join(
        " "
        if (char < " " or char == "\x7f") and char not in LINE_BOUNDARY_CHARS
        else char
        for char in base
    )
    base = _bounded_name(base)
    name = base
    suffix = 2
    while name in used:
        # Keep the numbered duplicate inside the documented cap: a capped base
        # plus " #N" used to exceed _MAX_CLASH_NAME_CHARS, breaking the
        # "longest name" promise for exactly the long remarks that need it.
        suffix_text = f" #{suffix}"
        keep = _MAX_CLASH_NAME_CHARS - len(suffix_text)
        if len(base) + len(suffix_text) > _MAX_CLASH_NAME_CHARS:
            name = f"{base[:keep]}{suffix_text}"
        else:
            name = f"{base}{suffix_text}"
        suffix += 1
    used.add(name)
    return name


def _write_tls_verification(
    cfg: Config,
    proxy: dict[str, Any],
    gate: PublishGate,
) -> None:
    """Write the TLS verification fields of an already-allowed *gate*.

    Mihomo can enforce a certificate pin (``fingerprint``), so the gate is
    taken with the pin supported and the twin gets the same answer the Xray L3
    probe gets. A config whose *gate* is not allowed was already dropped by
    :func:`config_to_clash_proxy`, so this only fills in what an entry may
    carry:

    * ``skip-cert-verify`` mirrors the link's own flag ONLY when there is no
      pin. A pinned entry is published with ``skip-cert-verify: false``: the
      pin is only enforced by a client that actually verifies the chain, and
      handing out a bypass next to a pin would ship exactly the unchecked
      config the L3 stage refused. The same is true when the operator enabled
      ``validator.allow_insecure_tls`` — the pin still wins, because a client
      that skips verification never checks the digest.
    * ``fingerprint`` carries the normalized pin digest, so the subscriber's
      client pins the same certificate the probe did.
    """
    proxy["skip-cert-verify"] = gate.bypass and gate.pin is None
    if gate.pin is not None:
        proxy["fingerprint"] = gate.pin


def _tls_fields(
    cfg: Config,
    proxy: dict[str, Any],
    gate: PublishGate,
    *,
    sni_key: str = "servername",
) -> bool:
    """Fill TLS/Reality fields; ``False`` = not expressible (skip the config).

    Reality without a public key cannot be expressed in Mihomo: publishing
    it as plain TLS would hand out an entry that can never handshake, while
    the Xray probe fail-closes the same case.

    ``sni_key`` names the SNI field of the target Mihomo option: vless/vmess
    use ``servername``, while trojan uses ``sni`` (its ``TrojanOption`` has no
    ``servername``; unknown keys are silently dropped, which used to lose the
    SNI for every trojan entry).
    """
    security = str(cfg.security or "").lower()
    if security not in ("tls", "reality"):
        return True
    if security == "reality" and not cfg.pbk:
        return False
    proxy["tls"] = True
    sni_value = _first_sni(cfg.sni)
    if sni_value:
        proxy[sni_key] = sni_value
    else:
        fallback_host = _first_host(cfg.host)
        if fallback_host:
            proxy[sni_key] = fallback_host
    if cfg.alpn:
        alpn = _host_list(cfg.alpn)
        if alpn:
            proxy["alpn"] = alpn
    _write_tls_verification(cfg, proxy, gate)
    if security == "reality":
        reality: dict[str, Any] = {"public-key": cfg.pbk}
        if cfg.sid:
            reality["short-id"] = cfg.sid
        proxy["reality-opts"] = reality
        proxy["client-fingerprint"] = cfg.fp or "chrome"
    return True


def _tcp_http_header_fields(cfg: Config, proxy: dict[str, Any], protocol: str) -> bool:
    """Emit the HTTP-request header obfuscation; ``False`` = inexpressible.

    ``net=tcp, type=http`` is plain TCP whose first bytes are an HTTP/1.1
    request. Mihomo spells exactly that ``network: http`` with ``http-opts``
    (it is NOT the HTTP/2 transport, which is a different network and is
    refused before this point). The documented shapes are a ``method`` string,
    a ``path`` LIST and ``headers`` as a list of ``"Name: value"`` strings, so
    a bare path string — what this writer emitted while ``network: http``
    meant the H2 transport — is not emitted here either.
    """
    if not tcp_http_obfuscated(cfg):
        return True
    if str(protocol or "").lower() not in _HTTP_OBFUSCATION_PROTOCOLS:
        return False
    proxy["network"] = "http"
    proxy["http-opts"] = _http_obfuscation_opts(cfg)
    return True


def _http_obfuscation_opts(cfg: Config) -> dict[str, Any]:
    """The ``http-opts`` mapping for an HTTP-header-obfuscated TCP stream.

    ``headers`` is a ``map[string][]string`` in Mihomo's ``HTTPOptions``, not
    a list of ``"Name: value"`` strings. Emitting the list made the YAML
    decoder fail with ``'headers' expected a map`` and ``ParseProxy`` reject
    the whole provider — one HTTP-obfuscated TCP config broke every entry in
    the subscription, not just its own.
    """
    opts: dict[str, Any] = {"method": "GET", "path": [_http_request_path(cfg)]}
    hosts = _host_list(cfg.host)
    if hosts:
        opts["headers"] = {"Host": list(hosts)}
    return opts


def _http_request_path(cfg: Config) -> str:
    """The request path of the obfuscation, defaulting to ``/``.

    Xray's ``HTTPRequest`` sends an empty ``path`` list as a malformed request
    line, and Mihomo defaults to ``GET /`` only when the key is absent. One
    helper, so the probe and the published entry frame the same request.
    """
    path = str(cfg.path or "").strip()
    return path or "/"


def _transport_fields(cfg: Config, proxy: dict[str, Any], protocol: str) -> bool:
    """Fill transport opts; ``False`` = not expressible (skip the config).

    Plain ``tcp`` needs no key (Mihomo default) unless the link asks for the
    HTTP-request header obfuscation, which is a ``network: http`` entry. The
    HTTP/2 transport never reaches here (:func:`publish_gate` refuses it with
    an explicit reason: nothing in this pipeline can verify it).
    Unknown non-TCP networks (legacy ``kcp``, ``quic``) fall through as plain
    TCP and hand out dead entries — skip them instead. The same holds for a
    network the protocol does not carry (``xhttp`` on vmess/trojan, any
    non-ws/grpc transport on trojan): Mihomo ignores the value and dials plain
    TCP, so publishing it hands out a dead entry.
    """
    network = config_transport(cfg)
    if not _tcp_http_header_fields(cfg, proxy, protocol):
        return False
    if network == "tcp":
        return True
    allowed = _SUPPORTED_NETWORKS_BY_PROTOCOL.get(str(protocol or "").lower())
    # A protocol missing from the table has no known-good network, and an
    # inexpressible transport (config_transport's empty answer) is in none of
    # them: skip rather than guess, which is also what
    # :func:`config_to_clash_proxy`'s gate already decided.
    if allowed is None or network not in allowed:
        return False
    if network == "httpupgrade":
        # Mihomo rides httpupgrade on the ws transport behind a flag.
        proxy["network"] = "ws"
        opts: dict[str, Any] = {"v2ray-http-upgrade": True}
        path = str(cfg.path or "").strip()
        if path:
            opts["path"] = path
        first_host = _first_host(cfg.host)
        if first_host:
            opts["headers"] = {"Host": first_host}
        proxy["ws-opts"] = opts
        return True
    proxy["network"] = network
    if network == "ws":
        opts = {}
        path = str(cfg.path or "").strip()
        if path:
            opts["path"] = path
        first_host = _first_host(cfg.host)
        if first_host:
            opts["headers"] = {"Host": first_host}
        proxy["ws-opts"] = opts
    elif network == "grpc":
        opts = {}
        if cfg.path and str(cfg.path).lstrip("/").strip():
            opts["grpc-service-name"] = str(cfg.path).lstrip("/").strip()
        proxy["grpc-opts"] = opts
    elif network == "xhttp":
        opts = {}
        path = str(cfg.path or "").strip()
        if path:
            opts["path"] = path
        first_host = _first_host(cfg.host)
        if first_host:
            opts["host"] = first_host
        proxy["xhttp-opts"] = opts
    return True


def config_to_clash_proxy(
    cfg: Config,
    used_names: set[str],
    *,
    allow_insecure_tls: bool = False,
) -> dict[str, Any] | None:
    """Convert one Config into a Mihomo proxy entry, or ``None``.

    ``None`` means "not expressible" — the config is skipped in the YAML
    output instead of corrupting the whole document for every other entry.

    ``allow_insecure_tls`` is the operator's
    :data:`~src.parsers.base.ALLOW_INSECURE_TLS_SETTING` value. With it off
    (the shipped default) a config that asks to skip certificate verification
    is withheld, exactly as in the base64 twin; with it on the entry is
    published and carries ``skip-cert-verify: true``, which is the only way a
    Mihomo client can reproduce the link's own flag.
    """
    if not cfg.address or not cfg.port or not cfg.uuid_or_password:
        return None
    port = _coerce_port(cfg.port)
    if port is None:
        return None
    # ONE gate for EVERY protocol, every ``security`` value and every
    # transport, checked before any branch below: a config the pipeline
    # cannot verify (an explicit certificate-verification bypass, an
    # inexpressible transport or TCP header) is not expressible here. The
    # reason is the same one the base64 twin records, so the two twins can
    # never disagree about what may be published — and the L3 probe refusing
    # the same config (:data:`~src.parsers.base.INSECURE_L3_POLICY`) is no
    # longer the only thing standing between a bypass and a subscriber.
    gate = publish_gate(cfg, allow_insecure_tls=allow_insecure_tls)
    if not gate.allowed:
        logger.debug(
            "Omitting %s:%s from the Clash twin: %s.",
            cfg.address,
            cfg.port,
            gate.reason,
        )
        return None
    protocol = str(cfg.protocol or "").lower()
    # "name" is reserved LAST, at the return sites below: an inexpressible
    # config must not burn a name — skipped proxies used to leave holes in
    # the "base #2, #3, …" numbering.
    proxy: dict[str, Any] = {
        "server": cfg.address,
        "port": port,
    }
    if protocol == "vless":
        proxy["type"] = "vless"
        proxy["uuid"] = cfg.uuid_or_password
        if cfg.flow:
            proxy["flow"] = cfg.flow
        if cfg.fp:
            proxy["client-fingerprint"] = cfg.fp
    elif protocol == "vmess":
        proxy["type"] = "vmess"
        proxy["uuid"] = cfg.uuid_or_password
        raw_aid = cfg.alter_id
        if isinstance(raw_aid, bool):
            # A bool is not a numeric alterId: int(True) == 1 would publish
            # a working-looking entry for junk input instead of skipping it.
            # Checked before `== 0` because False == 0 in Python.
            return None
        if raw_aid is None or raw_aid in (0, "0"):
            proxy["alterId"] = 0
        elif isinstance(raw_aid, int):
            proxy["alterId"] = raw_aid
        elif isinstance(raw_aid, float):
            if not raw_aid.is_integer():
                return None
            proxy["alterId"] = int(raw_aid)
        else:
            try:
                text = str(raw_aid).strip()
                if not text:
                    proxy["alterId"] = 0
                else:
                    digits = text.lstrip("+-")
                    if not digits or not digits.isascii() or not digits.isdigit():
                        return None
                    proxy["alterId"] = int(digits)
            except (TypeError, ValueError):
                return None
        proxy["cipher"] = "auto"
        if cfg.fp:
            # The probe validated the config with this uTLS fingerprint;
            # dropping it would change the JA3 handshake for picky servers.
            proxy["client-fingerprint"] = cfg.fp
    elif protocol == "trojan":
        proxy["type"] = "trojan"
        proxy["password"] = cfg.uuid_or_password
        if cfg.fp:
            proxy["client-fingerprint"] = cfg.fp
    elif protocol == "ss":
        if not cfg.ss_method:
            return None
        proxy["type"] = "ss"
        proxy["cipher"] = cfg.ss_method
        proxy["password"] = cfg.uuid_or_password
        # NOTE: a non-tcp `network` falls through to _transport_fields, which
        # has no "ss" row — on purpose. Mihomo's ShadowsocksOption carries no
        # `network` field (ws/grpc ride the `plugin` v2ray-plugin instead, a
        # different Config shape), so any transport value would be silently
        # ignored and the entry would dial plain TCP: skip rather than publish
        # a dead entry. The base64 twin keeps the link untouched.
    elif protocol in ("hysteria2", "hy2"):
        proxy["type"] = "hysteria2"
        proxy["password"] = cfg.uuid_or_password
        # Hysteria2Option/TuicOption take "sni"; they have no "tls"/
        # "servername" fields (unknown keys are silently dropped, which
        # used to lose the SNI for every QUIC entry).
        sni_value = _first_sni(cfg.sni)
        if sni_value:
            proxy["sni"] = sni_value
        # Salamander obfuscation fields: without them a server that requires
        # obfs rejects every client packet, i.e. the entry is dead on arrival.
        obfs = str(getattr(cfg, "obfs", None) or "").strip().lower()
        obfs_password = getattr(cfg, "obfs_password", None)
        if obfs == "none":
            obfs = ""
        if obfs and obfs != "salamander":
            return None
        if obfs:
            if not str(obfs_password or "").strip():
                return None
            proxy["obfs"] = obfs
            proxy["obfs-password"] = str(obfs_password).strip()
        if cfg.alpn:
            alpn = _host_list(cfg.alpn)
            if alpn:
                proxy["alpn"] = alpn
        if cfg.hopping_port_range:
            # Passed through verbatim: the parser normalizes the spec and
            # tests/test_clash.py pins the emitted `ports` value.
            proxy["ports"] = cfg.hopping_port_range
        _write_tls_verification(cfg, proxy, gate)
        return {"name": _name(cfg, used_names), **proxy}
    elif protocol == "tuic":
        credential = parse_tuic_credential(cfg.uuid_or_password)
        proxy["type"] = "tuic"
        if credential is None:
            return None
        if credential.is_v5:
            proxy["uuid"] = credential.uuid
            proxy["password"] = credential.secret
        else:
            proxy["token"] = credential.secret
        sni_value = _first_sni(cfg.sni)
        if sni_value:
            proxy["sni"] = sni_value
        # Mihomo TuicOption accepts alpn; the parser stores it (tuic.py) and
        # dropping it here made the tuic entry the only one losing ALPN.
        if cfg.alpn:
            alpn = _host_list(cfg.alpn)
            if alpn:
                proxy["alpn"] = alpn
        # Mihomo TuicOption carries both; parse stores them since 0.2.0.
        cc = str(getattr(cfg, "congestion_control", None) or "cubic").strip().lower()
        if cc not in ("bbr", "cubic", "new_reno"):
            return None
        urm = str(getattr(cfg, "udp_relay_mode", None) or "native").strip().lower()
        if urm not in ("native", "quic"):
            return None
        proxy["congestion-controller"] = cc
        proxy["udp-relay-mode"] = urm
        _write_tls_verification(cfg, proxy, gate)
        return {"name": _name(cfg, used_names), **proxy}
    elif protocol == "shadowtls":
        # No standalone `shadowtls` proxy type in Mihomo: ShadowTLS there is
        # `type: ss + plugin: shadow-tls` (needs an inner SS cipher/password
        # this Config does not carry) or `shadow-tls-opts`. Emitting
        # `type: shadowtls` produced entries Mihomo drops (or a broken file),
        # so skip like other inexpressible protocols (wireguard, ...).
        return None
    elif protocol == "anytls":
        proxy["type"] = "anytls"
        proxy["password"] = cfg.uuid_or_password
        sni_value = _first_sni(cfg.sni)
        if sni_value:
            proxy["sni"] = sni_value
        if cfg.alpn:
            alpn = _host_list(cfg.alpn)
            if alpn:
                proxy["alpn"] = alpn
        _write_tls_verification(cfg, proxy, gate)
        return {"name": _name(cfg, used_names), **proxy}
    else:
        return None

    # trojan's Mihomo option names the SNI ``sni``; vless/vmess use
    # ``servername``. The QUIC-family branches above return early and write
    # ``sni`` themselves.
    sni_key = "sni" if protocol == "trojan" else "servername"
    # NOTE: trojan + ``security=none`` is a real divergence — Mihomo's
    # TrojanOption always runs TLS (there is no field to disable it) while the
    # base64 twin and the Xray probe honour the flag. It is NOT fixed by
    # skipping here: ``Config.security`` defaults to ``"none"``, so a
    # hand-built config (and TrojanParser's own output before it resolves the
    # default) would be dropped wholesale. TrojanParser normalises a parsed
    # link to ``"tls"``, so the published path is unaffected; the mismatch is
    # recorded in the review notes instead of guessed at here.
    if not _tls_fields(cfg, proxy, gate, sni_key=sni_key):
        return None
    if not _transport_fields(cfg, proxy, protocol):
        return None
    return {"name": _name(cfg, used_names), **proxy}


def configs_to_clash(
    configs: list[Config],
    *,
    allow_insecure_tls: bool = False,
) -> list[dict[str, Any]]:
    """Convert configs to Mihomo proxy entries, skipping inexpressible ones.

    Dead configs (``is_alive is False``) are skipped for the same reason
    ``write_subscription`` skips them: the base64 twin must never publish a
    config the YAML twin refuses, and vice versa.
    """
    used: set[str] = set()
    proxies: list[dict[str, Any]] = []
    for cfg in configs:
        if not cfg.raw_link or cfg.is_alive is False:
            continue
        try:
            proxy = config_to_clash_proxy(
                cfg,
                used,
                allow_insecure_tls=allow_insecure_tls,
            )
        except (ValueError, TypeError, AttributeError) as exc:
            logger.warning(
                "Skipping Clash-inexpressible config %s:%s (%s).",
                cfg.address,
                cfg.port,
                exc,
            )
            continue
        if proxy is not None:
            proxies.append(proxy)
    return proxies


#: Header written above ``proxies:``. The document has no ``proxy-groups`` and
#: no ``rules``, so it cannot be loaded as a full profile — saying so inside the
#: file is what keeps a user who downloads it from concluding that Mihomo
#: "silently drops" the proxies. YAML comments keep the document valid for a
#: provider file, which is what this output is.
_CLASH_DOCUMENT_NOTE = (
    "# vpnparser — Mihomo/Clash proxy list (subscription payload).\n"
    "# This file carries 'proxies:' only: it has no proxy-groups and no rules,\n"
    "# so it is not a standalone profile. Use it as a proxy-provider:\n"
    "#   proxy-providers:\n"
    "#     vpnparser:\n"
    "#       type: http\n"
    "#       format: yaml\n"
    "#       url: <this file>\n"
)


def write_clash_subscription(
    configs: list[Config],
    output_file: str,
    *,
    allow_insecure_tls: bool = False,
) -> int:
    """Write the Mihomo YAML proxy list; returns the proxy count.

    The document is a **subscription payload**: ``proxies:`` plus the header
    comment above, with no ``proxy-groups`` and no ``rules`` (see the module
    docstring). It is meant to be referenced from a ``proxy-providers`` entry
    of a real profile — the filename (``subscription-clash.yaml``) and the
    in-file note say so. No ruleset is invented: a group name and a routing
    policy belong to the profile that imports this file, not to the parser
    that produced the proxies.

    ``allow_insecure_tls`` is the operator's
    :data:`~src.parsers.base.ALLOW_INSECURE_TLS_SETTING` value; it reaches
    :func:`config_to_clash_proxy` and decides whether a link asking to skip
    certificate verification is published with ``skip-cert-verify: true`` or
    withheld. The base64 twin is given the same value by the write stage, so
    the two artifacts can never disagree.

    Serialization and write failures propagate. They used to be swallowed and
    reported as ``0`` proxies, which the caller cannot distinguish from a
    legitimately empty result: the stage logged "Wrote 0 proxies", returned
    the path as a success, and the runner added it to the publish set — so a
    disk-full or permission error shipped the PREVIOUS run's Clash document
    as if it were this run's output. Letting the exception reach the stage
    makes it empty the file and drop the path from publication instead.
    """
    proxies = configs_to_clash(configs, allow_insecure_tls=allow_insecure_tls)
    document: dict[str, Any] = {"proxies": proxies}
    # Serialize then delegate to the atomic writer so a crash mid-write cannot
    # publish a broken YAML file.
    payload = _CLASH_DOCUMENT_NOTE + yaml.safe_dump(
        document,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
    )
    write_text_atomic(output_file, payload, encoding="utf-8")
    return len(proxies)
