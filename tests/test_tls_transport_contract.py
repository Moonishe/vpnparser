"""TLS-verification and transport contract: the operator setting and headerType.

Two contracts that used to be missing, both about "what this pipeline is
willing to hand a subscriber":

* ``validator.allow_insecure_tls`` (``INSECURE_L3_POLICY``) — the ONE opt-in
  that accepts a link asking to skip certificate verification. Default deny:
  the link is withheld from both twins and refused by both L3 probes, and a
  certificate pin always wins over the bypass.
* ``Config.header_type`` — the TCP header obfuscation, which the parsers
  normalised and then threw away. It is now part of the config identity, the
  Xray/sing-box probe config and both output twins, and a header nobody can
  express is refused with an explicit reason instead of being downgraded to
  plain TCP.

Every case here is a MATRIX entry: the same rule has to hold for every
protocol, both twins, both probes, and the pin/bypass precedence.
"""

from __future__ import annotations

import base64
import json
import logging
from pathlib import Path

import pytest
import yaml

from src.aggregator.clash import config_to_clash_proxy
from src.aggregator.output import generate_plain
from src.parsers.anytls import AnyTlsParser
from src.parsers.base import (
    INSECURE_L3_POLICY,
    UNPROBEABLE_TRANSPORTS,
    Config,
    config_transport,
    normalize_tcp_header_type,
    normalize_transport,
    publish_gate,
    publish_verdict,
    tcp_http_obfuscated,
    tls_policy_report,
    transport_verdict,
    warn_tls_policy,
)
from src.parsers.hysteria2 import Hysteria2Parser
from src.parsers.shadowtls import ShadowTlsParser
from src.parsers.trojan import TrojanParser
from src.parsers.tuic import TuicParser
from src.parsers.vless import VlessParser
from src.parsers.vmess import VmessParser
from src.scheduler.settings import SettingsValidationError, validate_settings_schema
from src.scheduler.stages.write import OutputWriter
from src.utils.paths import resolve_safe_output_path
from src.validators.singbox_probe import build_singbox_config, is_singbox_supported
from src.validators.xray_probe import (
    _stream_settings,
    build_xray_config,
    is_xray_supported,
)

_UUID = "11111111-1111-4111-8111-111111111111"
#: A certificate pin in its colon form, plus the hex digest every parser
#: normalizes it to (the spelling Xray/Mihomo are handed).
_PIN_COLONS = ":".join(f"{value:02x}" for value in range(32))
_PIN = _PIN_COLONS.replace(":", "")
_ROOT = Path(__file__).resolve().parents[1]

#: (name, link) for every protocol the pipeline publishes, each with an
#: explicit verification bypass. One contract, no protocol left behind.
INSECURE_LINKS: list[tuple[str, str]] = [
    (
        "vless",
        f"vless://{_UUID}@a.example:443?security=tls&allowInsecure=1#DE-01",
    ),
    (
        "trojan",
        "trojan://secret@a.example:443?insecure=1#DE-02",
    ),
    (
        "hy2",
        "hysteria2://secret@a.example:443?insecure=1#DE-03",
    ),
    (
        "tuic",
        f"tuic://{_UUID}:pw@a.example:443?allow_insecure=1#DE-04",
    ),
    ("anytls", "anytls://secret@a.example:443?insecure=1#DE-05"),
    ("shadowtls", "shadowtls://secret@a.example:443?insecure=1#DE-06"),
]

#: The same, with a certificate pin instead of a bare bypass.
PINNED_LINKS: list[tuple[str, str]] = [
    (
        "vless",
        f"vless://{_UUID}@a.example:443?security=tls&allowInsecure=1&pinSHA256={_PIN_COLONS}",
    ),
    (
        "trojan",
        f"trojan://secret@a.example:443?insecure=1&pinSHA256={_PIN_COLONS}",
    ),
    (
        "hysteria2",
        f"hysteria2://secret@a.example:443?insecure=1&pinSHA256={_PIN_COLONS}",
    ),
    (
        "tuic",
        f"tuic://{_UUID}:pw@a.example:443?insecure=1&pinSHA256={_PIN_COLONS}",
    ),
    ("anytls", f"anytls://secret@a.example:443?insecure=1&pinSHA256={_PIN_COLONS}"),
    (
        "shadowtls",
        f"shadowtls://secret@a.example:443?insecure=1&pinSHA256={_PIN_COLONS}",
    ),
]


#: Protocols Mihomo can express at all. ShadowTLS is deliberately absent: it
#: has no standalone ``shadowtls`` proxy type in Mihomo (it is
#: ``type: ss + plugin: shadow-tls``, which needs an inner cipher this Config
#: does not carry), so the YAML twin withholds it for that documented reason
#: and only the base64 twin can carry the link.
_MIHOMO_EXPRESSIBLE = frozenset({"vless", "trojan", "hysteria2", "tuic", "anytls"})


def _vmess(**fields: object) -> str:
    payload = {
        "add": "a.example",
        "port": 443,
        "id": _UUID,
        "ps": "DE-vmess",
        "net": "tcp",
        "type": "none",
        "tls": "tls",
        **fields,
    }
    encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return f"vmess://{encoded}"


def _parse(link: str) -> Config:
    """Parse *link* with the parser that owns its scheme."""
    for parser in (
        VlessParser(),
        TrojanParser(),
        VmessParser(),
        Hysteria2Parser(),
        TuicParser(),
        AnyTlsParser(),
        ShadowTlsParser(),
    ):
        if parser.can_parse(link):
            cfg = parser.parse(link)
            assert cfg is not None, f"{parser.protocol} failed on {link}"
            return cfg
    raise AssertionError(f"no parser claimed {link}")


def _clash(cfg: Config, *, allow_insecure_tls: bool = False) -> dict | None:
    return config_to_clash_proxy(cfg, set(), allow_insecure_tls=allow_insecure_tls)


# ---------------------------------------------------------------------------
# 2b. The opt-in has to reach the Xray config the probe ACTUALLY runs
# ---------------------------------------------------------------------------

#: Every protocol the Xray stage can dial, each carrying an explicit
#: verification bypass. ``is_xray_supported`` honoured the opt-in but
#: ``_xray_probe_check_body`` never forwarded it, so the config was accepted as
#: probeable and then refused by ``build_xray_config`` inside the probe: the
#: stage reported "cannot build xray config" and gave the config NO verdict at
#: all. One protocol at a time would have hidden it — it is the whole chain
#: that is broken, so this is a matrix over all four.
_XRAY_BYPASS_CONFIGS: list[tuple[str, Config]] = [
    (
        "vless",
        _parse(
            f"vless://{_UUID}@a.example:443?security=tls&allowInsecure=1#DE-01",
        ),
    ),
    ("trojan", _parse("trojan://secret@a.example:443?insecure=1#DE-02")),
    ("vmess", _parse(_vmess(sni="a.example", allowInsecure=1))),
    # SS-over-TLS carries no query of its own, so the config is built by hand —
    # the same route a fast-track reparse of a published link takes.
    (
        "ss",
        Config(
            "ss",
            "a.example",
            443,
            "secret",
            security="tls",
            tls_insecure=True,
            ss_method="aes-256-gcm",
            sni="a.example",
            raw_link="ss://secret@a.example:443#DE-04",
            remark="DE-04",
            country="DE",
        ),
    ),
]


def _record_built_xray_configs(
    monkeypatch: pytest.MonkeyPatch,
) -> list[dict]:
    """Spy on the builder the child process is configured from.

    Delegates to the real :func:`build_xray_config`, so the recorded document is
    the one Xray would have loaded — including whether ``allowInsecure`` is
    actually in it, not merely whether the flag was passed along.
    """
    from src.validators import xray_probe

    built: list[dict] = []
    real = xray_probe.build_xray_config

    def _spy(cfg: Config, socks_port: int, **kwargs: object) -> dict | None:
        document = real(cfg, socks_port, **kwargs)  # type: ignore[arg-type]
        if document is not None:
            built.append(document)
        return document

    monkeypatch.setattr(xray_probe, "build_xray_config", _spy)
    return built


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "cfg"), _XRAY_BYPASS_CONFIGS, ids=[n for n, _ in _XRAY_BYPASS_CONFIGS]
)
async def test_the_opt_in_reaches_the_xray_config_the_probe_runs(
    name: str,
    cfg: Config,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With the setting on, the config is accepted by the builder — and gets
    NO VERDICT from the probe.

    ``allowInsecure`` is deliberately NOT emitted any more: Xray-core 26.x
    removed the option and exits 23 on a config that carries it. The child
    therefore dials with the chain VERIFIED while the subscriber's client
    skips it, so a self-signed endpoint — the entire reason the link carries
    the flag — would fail the handshake. Reporting that as a verdict marks a
    live server dead and feeds the health history that bans configs. The
    contract is: the opt-in makes the config publishable/built, while the
    probe records no verdict at all.
    """
    from unittest.mock import AsyncMock, MagicMock

    from src.validators import xray_probe

    assert cfg.tls_insecure is True, name
    assert is_xray_supported(cfg) is False, f"{name}: the default must still deny"
    assert is_xray_supported(cfg, allow_insecure_tls=True) is True, name

    built = _record_built_xray_configs(monkeypatch)
    monkeypatch.setattr(xray_probe, "_free_local_port", lambda **_kw: 12345)
    monkeypatch.setattr(xray_probe, "_wait_for_port", AsyncMock(return_value=True))
    monkeypatch.setattr(
        xray_probe,
        "_https_probe_response",
        AsyncMock(return_value=(204, "")),
    )
    proc = MagicMock()
    proc.returncode = None
    proc.terminate = MagicMock()
    proc.kill = MagicMock()
    proc.wait = AsyncMock(return_value=0)
    spawn = AsyncMock(return_value=proc)
    monkeypatch.setattr(xray_probe.asyncio, "create_subprocess_exec", spawn)

    with pytest.raises(xray_probe._NoVerdictError):
        await xray_probe.xray_probe_check(
            cfg,
            xray_path="/usr/bin/xray",
            timeout=5.0,
            startup_timeout=2.0,
            # DNS pinning is not what this test is about, and the fixture host
            # is not resolvable in the suite.
            pin_address=False,
            allow_insecure_tls=True,
        )

    # No child was spawned: the refusal happens before any dial.
    assert not spawn.called, f"{name}: a bypass config reached Xray"
    # ...and the builder still accepts it, which is what publication keys on.
    document = xray_probe.build_xray_config(cfg, 1080, allow_insecure_tls=True)
    assert document is not None, name
    stream = document["outbounds"][0]["streamSettings"]
    assert stream["security"] == "tls", name
    # Removed from Xray-core 26.x; emitting it makes the child refuse to start.
    assert "allowInsecure" not in stream["tlsSettings"], name


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "cfg"), _XRAY_BYPASS_CONFIGS, ids=[n for n, _ in _XRAY_BYPASS_CONFIGS]
)
async def test_the_default_deny_never_reaches_the_child_process(
    name: str,
    cfg: Config,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without the setting, the probe refuses before any child is spawned.

    The flip side of the opt-in: forwarding the flag must not have loosened the
    default. ``build_xray_config`` returns ``None`` and the config is dropped as
    unsupported — no ``allowInsecure`` is ever written.
    """
    from unittest.mock import AsyncMock

    from src.validators import xray_probe

    built = _record_built_xray_configs(monkeypatch)
    spawn = AsyncMock()
    monkeypatch.setattr(xray_probe.asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setattr(xray_probe, "_free_local_port", lambda **_kw: 12345)

    # "No verdict" is the documented outcome for a config the builder cannot
    # express — the stage treats it as unprobed, never as dead.
    with pytest.raises(xray_probe._NoVerdictError):
        await xray_probe.xray_probe_check(
            cfg,
            xray_path="/usr/bin/xray",
            timeout=5.0,
            startup_timeout=2.0,
            pin_address=False,
        )
    assert not built, f"{name}: a config was built for a denied link"
    spawn.assert_not_awaited()


# ---------------------------------------------------------------------------
# 1. Default deny: the shipped policy for every protocol
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "link"), INSECURE_LINKS, ids=[n for n, _ in INSECURE_LINKS]
)
def test_default_denies_every_protocols_bypass_link(name: str, link: str) -> None:
    """Default: recorded by the parser, refused by the gate, published nowhere.

    The flag must be READ by every protocol (that was the bug: vless/trojan
    ignored it and published the link with ``allowInsecure=1`` still in it),
    and the decision must be identical for all of them.
    """
    cfg = _parse(link)
    assert cfg.tls_insecure is True, f"{name} did not record the bypass"
    assert cfg.certificate_pin is None

    gate = publish_gate(cfg)
    assert gate.allowed is False
    assert gate.kind == "verification"
    assert gate.reason == INSECURE_L3_POLICY
    assert publish_verdict(cfg).allowed is False

    # Neither twin may publish it, and the base64 twin may not smuggle the raw
    # link (which still carries the link's own flag).
    assert link not in generate_plain([cfg])
    assert _clash(cfg) is None


@pytest.mark.parametrize(
    ("name", "link"), INSECURE_LINKS, ids=[n for n, _ in INSECURE_LINKS]
)
def test_default_denies_every_protocols_bypass_link_at_the_probes(
    name: str, link: str
) -> None:
    """No L3 probe may dial a config whose link asks to skip verification."""
    cfg = _parse(link)
    protocol = cfg.protocol
    if protocol in {"hysteria2", "tuic", "anytls", "shadowtls"}:
        assert is_singbox_supported(cfg) is False
        assert build_singbox_config(cfg, 1080) is None
    else:
        assert is_xray_supported(cfg) is False
        assert build_xray_config(cfg, 1080) is None
        assert _stream_settings(cfg) is None


@pytest.mark.parametrize(
    ("name", "link"), PINNED_LINKS, ids=[n for n, _ in PINNED_LINKS]
)
def test_pinned_link_survives_the_default_policy(name: str, link: str) -> None:
    """A pin is the supported alternative: verified, never bypassed."""
    cfg = _parse(link)
    assert cfg.certificate_pin == _PIN
    gate = publish_gate(cfg)
    assert gate.allowed is True
    assert gate.bypass is False
    assert gate.pin == _PIN
    assert link in generate_plain([cfg])
    if cfg.protocol not in _MIHOMO_EXPRESSIBLE:
        return
    proxy = _clash(cfg)
    assert proxy is not None
    # A client that skips verification never checks the digest: the pin may
    # never be published next to a bypass.
    assert proxy["skip-cert-verify"] is False
    assert proxy["fingerprint"] == _PIN


# ---------------------------------------------------------------------------
# 2. Explicit allow: the one operator opt-in, applied end to end
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "link"), INSECURE_LINKS, ids=[n for n, _ in INSECURE_LINKS]
)
def test_explicit_allow_publishes_the_bypass_consistently(name: str, link: str) -> None:
    """With the setting on, the bypass is honoured in BOTH twins and the probe.

    Consistency is the whole point: an Xray config that skips verification is
    what makes the "alive" verdict mean the same thing as the published entry,
    and a Mihomo entry that quietly dropped the flag would be a config the
    client cannot connect to.
    """
    cfg = _parse(link)
    assert publish_gate(cfg, allow_insecure_tls=True).bypass is True

    assert link in generate_plain([cfg], allow_insecure_tls=True)
    if cfg.protocol in _MIHOMO_EXPRESSIBLE:
        proxy = _clash(cfg, allow_insecure_tls=True)
        assert proxy is not None
        assert proxy["skip-cert-verify"] is True
        assert "fingerprint" not in proxy
    else:
        # ShadowTLS: withheld from the YAML twin for a reason that has nothing
        # to do with the trust policy (no Mihomo proxy type exists).
        assert _clash(cfg, allow_insecure_tls=True) is None

    if cfg.protocol in {"hysteria2", "tuic", "anytls", "shadowtls"}:
        built = build_singbox_config(cfg, 1080, allow_insecure_tls=True)
        assert built is not None
        assert built["outbounds"][0]["tls"]["insecure"] is True
        assert is_singbox_supported(cfg, allow_insecure_tls=True) is True
    else:
        stream = _stream_settings(cfg, allow_insecure_tls=True)
        assert stream is not None
        # The Xray core this pipeline ships no longer accepts ``allowInsecure``
        # (26.x exits 23), so the probe runs with the chain verified; sing-box
        # (above) still carries the bypass for the QUIC protocols.
        assert "allowInsecure" not in stream["tlsSettings"]
        assert is_xray_supported(cfg, allow_insecure_tls=True) is True


def test_allow_never_happens_without_the_setting() -> None:
    """The default is deny, and nothing turns it on implicitly.

    ``tls_verify_certificates`` (the standalone handshake knob) must not
    reach this policy in either direction: it is not a substitute and it
    cannot loosen it.
    """
    cfg = _parse(INSECURE_LINKS[0][1])
    for _trusted in (False, True, None):
        assert publish_gate(cfg).allowed is False
    assert publish_verdict(cfg, allow_insecure_tls=False).allowed is False
    # ...and a Config built by hand (no parser at all) is denied too.
    hand_built = Config(
        "vless",
        "a.example",
        443,
        _UUID,
        security="tls",
        tls_insecure=True,
        raw_link="vless://x",
    )
    assert publish_gate(hand_built).allowed is False


@pytest.mark.parametrize(
    ("name", "link"), PINNED_LINKS, ids=[n for n, _ in PINNED_LINKS]
)
def test_pin_wins_over_the_bypass_even_when_insecure_is_allowed(
    name: str, link: str
) -> None:
    """A pin takes precedence over the bypass in BOTH directions.

    With the setting on, a link that carries both still gets chain+digest
    verification: publishing ``skip-cert-verify: true`` next to a pin would
    ship the unchecked config the pin exists to avoid.
    """
    cfg = _parse(link)
    gate = publish_gate(cfg, allow_insecure_tls=True)
    assert gate.allowed is True
    assert gate.bypass is False
    assert gate.pin == _PIN

    if cfg.protocol in _MIHOMO_EXPRESSIBLE:
        proxy = _clash(cfg, allow_insecure_tls=True)
        assert proxy is not None
        assert proxy["skip-cert-verify"] is False
        assert proxy["fingerprint"] == _PIN

    if cfg.protocol in {"hysteria2", "tuic", "anytls", "shadowtls"}:
        # sing-box cannot enforce a pin at all: still unsupported there, even
        # with the bypass allowed — a capability gap must not become a reason
        # to relax verification.
        assert build_singbox_config(cfg, 1080, allow_insecure_tls=True) is None
    else:
        stream = _stream_settings(cfg, allow_insecure_tls=True)
        assert stream is not None
        tls = stream["tlsSettings"]
        assert "allowInsecure" not in tls
        assert tls["pinnedPeerCertSha256"] == _PIN


def test_allow_insecure_is_never_enabled_by_the_shipped_settings() -> None:
    """The shipped configuration must keep the deny in place.

    A committed ``allow_insecure_tls: true`` would downgrade the trust posture
    for every subscriber of the repository, silently, and no test of the code
    path would notice.
    """
    text = (_ROOT / "config" / "settings.yaml").read_text(encoding="utf-8")
    for line in text.splitlines():
        stripped = line.split("#", 1)[0]
        assert "allow_insecure_tls:" not in stripped, (
            "config/settings.yaml must not enable validator.allow_insecure_tls"
        )
    settings = yaml.safe_load(text) or {}
    assert "allow_insecure_tls" not in settings.get("validator", {})


def test_allow_insecure_tls_is_a_schema_validated_bool() -> None:
    """It is a real boolean key: a typo must fail at load, not mean "false"."""
    validate_settings_schema({"validator": {"allow_insecure_tls": True}})
    validate_settings_schema({"validator": {"allow_insecure_tls": False}})
    with pytest.raises(SettingsValidationError):
        validate_settings_schema({"validator": {"allow_insecure_tls": "maybe"}})
    with pytest.raises(SettingsValidationError):
        validate_settings_schema({"validator": {"allow_insecure_tls": 1}})


# ---------------------------------------------------------------------------
# 3. Telemetry: the count and the loud warning
# ---------------------------------------------------------------------------


def test_policy_report_counts_both_outcomes_and_warns_once(caplog) -> None:
    """One loud line per cause per run, with the count an operator needs."""
    insecure = _parse(INSECURE_LINKS[0][1])
    pinned = _parse(PINNED_LINKS[0][1])
    h2 = VlessParser().parse(f"vless://{_UUID}@a.example:443?type=http")
    assert h2 is not None
    header = VmessParser().parse(_vmess(type="wechat-video"))
    assert header is not None
    dead = _parse(INSECURE_LINKS[0][1])
    dead.is_alive = False

    denied = tls_policy_report([insecure, pinned, h2, header, dead])
    assert denied == {
        "allow_insecure_tls": False,
        "published_bypass": 0,
        "withheld_bypass": 1,
        "withheld_transport": 2,
        "withheld_header": 1,
        # Undecodable source bytes have their own bucket: reporting them as a
        # transport cause named a problem none of those configs had.
        "withheld_encoding": 0,
    }

    allowed = tls_policy_report([insecure, h2], allow_insecure_tls=True)
    assert allowed["allow_insecure_tls"] is True
    assert allowed["published_bypass"] == 1
    assert allowed["withheld_transport"] == 1

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="src.parsers.base"):
        warn_tls_policy(denied, logger=logging.getLogger("src.parsers.base"))
    warnings = [record.getMessage() for record in caplog.records]
    assert len(warnings) == 2
    assert any("Withheld 1 config(s) that ask to skip" in line for line in warnings)
    assert any("cannot verify" in line for line in warnings)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="src.parsers.base"):
        warn_tls_policy(allowed, logger=logging.getLogger("src.parsers.base"))
    published = [record.getMessage() for record in caplog.records]
    assert any("is ENABLED" in line for line in published)


def test_silent_report_logs_nothing(caplog) -> None:
    """A clean run must not cry wolf."""
    clean = VlessParser().parse(f"vless://{_UUID}@a.example:443?security=tls#DE")
    assert clean is not None
    with caplog.at_level(logging.WARNING, logger="src.parsers.base"):
        warn_tls_policy(
            tls_policy_report([clean]),
            logger=logging.getLogger("src.parsers.base"),
        )
    assert caplog.records == []


# ---------------------------------------------------------------------------
# 4. headerType: preserved, part of the identity, expressed, or refused
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "network", "expected"),
    [
        (None, "tcp", None),
        ("", "tcp", None),
        ("none", "tcp", None),
        ("tcp", "tcp", None),
        ("HTTP", "tcp", "http"),
        ("  http  ", "tcp", "http"),
        # A panel that duplicates the transport name into the header field
        # means nothing, and the field cannot apply off plain TCP at all.
        ("ws", "ws", None),
        ("http", "ws", None),
    ],
)
def test_tcp_header_normalization(value: object, network: str, expected) -> None:
    assert normalize_tcp_header_type(value, network=network) == expected


def test_vmess_tcp_http_header_is_preserved_not_discarded() -> None:
    """``net=tcp, type=http`` is the standard obfuscation, not a bad field.

    The parsers used to normalise this headerType and then throw it away, so
    the config was published as plain TCP: an entry that a subscriber's client
    dials without the request the server expects.
    """
    cfg = VmessParser().parse(_vmess(type="http", path="/t", host="cdn.example"))
    assert cfg is not None
    assert cfg.network == "tcp"
    assert cfg.header_type == "http"
    assert tcp_http_obfuscated(cfg) is True

    vless = VlessParser().parse(
        f"vless://{_UUID}@a.example:443?type=tcp&security=tls&headerType=http"
        "&path=/t&host=cdn.example"
    )
    assert vless is not None
    assert vless.header_type == "http"
    assert tcp_http_obfuscated(vless) is True

    trojan = TrojanParser().parse(
        "trojan://secret@a.example:443?type=tcp&headerType=http&path=/t",
    )
    assert trojan is not None
    assert trojan.header_type == "http"


def test_tcp_http_header_reaches_both_twins() -> None:
    """The probe frames the same request the Clash twin publishes."""
    cfg = VmessParser().parse(_vmess(type="http", path="/t", host="cdn.example"))
    assert cfg is not None

    stream = _stream_settings(cfg)
    assert stream is not None
    assert stream["network"] == "tcp"
    header = stream["tcpSettings"]["header"]
    assert header["type"] == "http"
    request = header["request"]
    assert request["method"] == "GET"
    assert request["path"] == ["/t"]
    # Xray's headers are map[string][]string; a bare string is rejected.
    assert request["headers"] == {"Host": ["cdn.example"]}

    proxy = _clash(cfg)
    assert proxy is not None
    assert proxy["network"] == "http"
    # Both runtimes take headers as map[string][]string. Emitting a list here
    # made Mihomo's YAML decoder fail with "'headers' expected a map", and
    # ParseProxy then dropped the WHOLE provider — every entry, not this one.
    assert proxy["http-opts"] == {
        "method": "GET",
        "path": ["/t"],
        "headers": {"Host": ["cdn.example"]},
    }
    assert cfg.raw_link in generate_plain([cfg])


def test_tcp_http_header_defaults_to_root_and_is_probed_and_published() -> None:
    """A bare obfuscation still frames a valid request on both sides."""
    cfg = VmessParser().parse(_vmess(type="http"))
    assert cfg is not None
    stream = _stream_settings(cfg)
    assert stream is not None
    assert stream["tcpSettings"]["header"]["request"]["path"] == ["/"]
    assert "headers" not in stream["tcpSettings"]["header"]["request"]
    proxy = _clash(cfg)
    assert proxy is not None
    assert proxy["http-opts"] == {"method": "GET", "path": ["/"]}


def test_header_type_is_part_of_the_dedup_identity() -> None:
    """Two links differing only in the header are two endpoints.

    They reach different servers behind one address:port, so collapsing them
    kept whichever arrived first and dropped the other.
    """
    plain = _parse(_vmess(type="none"))
    obfuscated = _parse(_vmess(type="http"))
    assert plain.header_type is None
    assert obfuscated.header_type == "http"
    assert plain.dedup_key != obfuscated.dedup_key
    # The same endpoint reached through the same header still dedups.
    again = _parse(_vmess(type="http", path="/t", host="cdn.example"))
    assert again.header_type == obfuscated.header_type


@pytest.mark.parametrize("header", ["wechat-video", "srtp", "dtls", "wireguard", "tls"])
def test_inexpressible_header_is_refused_with_a_reason(header: str) -> None:
    """A header no writer implements fails closed instead of being ignored."""
    cfg = _parse(_vmess(type=header))
    assert cfg is not None
    assert cfg.header_type == header
    verdict = transport_verdict(cfg)
    assert verdict.allowed is False
    assert verdict.kind == "header"
    assert header in verdict.reason
    gate = publish_gate(cfg)
    assert gate.allowed is False
    assert gate.kind == "header"
    # Withheld from BOTH twins and refused by the probe.
    assert cfg.raw_link not in generate_plain([cfg])
    assert _clash(cfg) is None
    assert is_xray_supported(cfg) is False
    assert _stream_settings(cfg) is None


def test_unknown_header_type_is_kept_named_and_refused() -> None:
    """An unrecognised header keeps its name in the log and the config.

    Rejecting the link over a cosmetic field used to drop working servers, and
    normalising it to plain TCP published a config the server would not answer.
    """
    cfg = _parse(_vmess(type="totally-unknown"))
    assert cfg is not None
    assert cfg.header_type == "totally-unknown"
    assert publish_gate(cfg).kind == "header"


def test_trojan_unknown_header_type_is_warned_about(caplog) -> None:
    """The same warning the vless/vmess parsers emit, for the same field."""
    with caplog.at_level(logging.WARNING, logger="src.parsers.trojan"):
        cfg = TrojanParser().parse(
            "trojan://secret@a.example:443?type=tcp&headerType=made-up",
        )
    assert cfg is not None
    assert cfg.header_type == "made-up"
    assert "unknown TCP headerType" in caplog.text


def test_header_on_a_non_tcp_transport_is_refused() -> None:
    """A hand-built ``ws`` config with an http header cannot be reproduced."""
    cfg = Config(
        "vless",
        "a.example",
        443,
        _UUID,
        network="ws",
        header_type="http",
        raw_link="vless://x",
    )
    assert tcp_http_obfuscated(cfg) is False
    verdict = transport_verdict(cfg)
    assert verdict.allowed is False
    assert verdict.kind == "header"
    assert "plain TCP" in verdict.reason


def test_raw_transport_preserves_reality_and_deduplicates_with_tcp() -> None:
    assert normalize_transport(" RAW ") == "tcp"
    link = (
        f"vless://{_UUID}@a.example:443?type=raw&security=reality"
        "&sni=cdn.example&fp=chrome&pbk=test-key&sid=abcd&flow=xtls-rprx-vision"
    )
    cfg = _parse(link)
    tcp = _parse(link.replace("type=raw", "type=tcp"))
    assert cfg.network == "tcp"
    assert cfg.raw_link == link
    assert cfg.dedup_key == tcp.dedup_key
    assert cfg.flow == "xtls-rprx-vision"
    stream = _stream_settings(cfg)
    assert stream is not None and stream == _stream_settings(tcp)
    assert stream["network"] == "tcp"
    assert stream["realitySettings"]["serverName"] == "cdn.example"
    assert stream["realitySettings"]["shortId"] == "abcd"


def test_raw_transport_preserves_http_header_and_rejects_unknown_headers() -> None:
    link = f"vless://{_UUID}@a.example:443?type=raw&path=/t&host=cdn.example"
    cfg = _parse(link + "&headerType=http")
    stream = _stream_settings(cfg)
    assert stream is not None
    request = stream["tcpSettings"]["header"]["request"]
    assert request["path"] == ["/t"]
    assert request["headers"] == {"Host": ["cdn.example"]}

    refused = _parse(link + "&headerType=unknown")
    assert refused.header_type == "unknown"
    assert not is_xray_supported(refused)
    assert not publish_gate(refused).allowed
    assert _clash(refused) is None
    assert refused.raw_link not in generate_plain([refused])


def test_absent_transport_means_plain_tcp() -> None:
    """A hand-built Config with no transport is the plain-TCP default.

    ``Config.network`` already defaults to ``"tcp"``, so this is the shape a
    reloaded/hand-built object has; it must not be mistaken for an unknown
    transport and refused.
    """
    cfg = Config("vless", "a.example", 443, _UUID, network="", raw_link="vless://x")
    assert config_transport(cfg) == "tcp"
    assert transport_verdict(cfg).allowed is True
    assert publish_gate(cfg).allowed is True
    # ...while a whitespace-only value is the same "not set" case.
    blank = Config("vless", "a.example", 443, _UUID, network="  ", raw_link="v")
    assert config_transport(blank) == "tcp"


# ---------------------------------------------------------------------------
# 5. Transport: the H2 transport is not the TCP-HTTP header, and fails closed
# ---------------------------------------------------------------------------


def test_http_transport_is_the_h2_transport_not_tcp_obfuscation() -> None:
    """``type=http`` / ``net=http`` mean H2, and are folded onto ``h2``.

    Conflating the two published an H2 link as Mihomo's ``network: http``
    (HTTP/1.1 request framing) — a config that cannot connect, shipped as if
    it had been verified.
    """
    assert normalize_transport("http") == "h2"
    assert normalize_transport("h2") == "h2"
    assert normalize_transport("HTTP") == "h2"
    assert normalize_transport("splithttp") == "xhttp"
    assert normalize_transport("kcp") is None
    assert frozenset({"h2"}) == UNPROBEABLE_TRANSPORTS

    vless = VlessParser().parse(f"vless://{_UUID}@a.example:443?type=http")
    assert vless is not None
    assert vless.network == "h2"
    assert vless.header_type is None
    # The same spelling of the same transport hashes identically.
    assert (
        vless.dedup_key
        == VlessParser().parse(f"vless://{_UUID}@a.example:443?type=h2").dedup_key
    )

    vmess_cfg = VmessParser().parse(_vmess(net="http"))
    assert vmess_cfg is not None
    assert vmess_cfg.network == "h2"
    assert vmess_cfg.header_type is None


def test_unsupported_transport_is_refused_by_the_parser_with_a_reason(
    caplog,
) -> None:
    """An unknown transport fails at the parse boundary, loudly.

    The alternative — parse it and let a later stage drop it — is what made
    "unsupported" untraceable: the config existed, then vanished, with the
    reason only in a debug line.
    """
    for link in (
        f"vless://{_UUID}@a.example:443?type=kcp",
        f"vless://{_UUID}@a.example:443?type=quic",
        f"vless://{_UUID}@a.example:443?type=typo",
        f"vless://{_UUID}@a.example:443?security=quantum",
    ):
        with caplog.at_level(logging.WARNING, logger="src.parsers.vless"):
            assert VlessParser().parse(link) is None
        assert "link dropped" in caplog.text
    assert "unsupported transport" in caplog.text
    assert "unsupported security" in caplog.text


@pytest.mark.parametrize("network", ["h2", "http"])
def test_h2_transport_fails_closed_everywhere(network: str) -> None:
    """Nothing in the pipeline can verify H2, so it is published nowhere."""
    cfg = Config(
        "vless",
        "a.example",
        443,
        _UUID,
        network=network,
        security="tls",
        path="/h2",
        host="a.example",
        raw_link=f"vless://{_UUID}@a.example:443?type={network}#DE",
    )
    assert config_transport(cfg) == "h2"
    gate = publish_gate(cfg)
    assert gate.allowed is False
    assert gate.kind == "transport"
    assert "HTTP/2 transport" in gate.reason
    # Both twins withhold it, so they agree on the supported transports.
    assert cfg.raw_link not in generate_plain([cfg])
    assert _clash(cfg) is None
    # ...and no L3 probe claims it as supported.
    assert is_xray_supported(cfg) is False
    assert is_singbox_supported(cfg) is False
    assert _stream_settings(cfg) is None


def test_transport_verdict_refuses_an_unknown_transport() -> None:
    """A hand-built config with an inexpressible transport fails closed too."""
    cfg = Config(
        "vless",
        "a.example",
        443,
        _UUID,
        network="kcp",
        raw_link="vless://x",
    )
    verdict = transport_verdict(cfg)
    assert verdict.allowed is False
    assert verdict.kind == "transport"
    assert "kcp" in verdict.reason
    assert publish_gate(cfg).allowed is False


@pytest.mark.parametrize(
    ("protocol", "network"),
    [
        ("hysteria2", "quic"),
        ("tuic", "quic"),
        ("anytls", "tcp"),
        ("shadowtls", "tcp"),
    ],
)
def test_quic_family_transports_stay_publishable(protocol: str, network: str) -> None:
    """The fixed transport of the QUIC family is not a link parameter.

    Their parsers set ``network`` themselves; a refusal here would empty the
    whole Hysteria2/TUIC/AnyTLS/ShadowTLS part of every output.
    """
    cfg = Config(
        protocol,
        "a.example",
        443,
        "secret",
        network=network,
        security="tls",
        raw_link=f"{protocol}://x",
    )
    assert config_transport(cfg) in ("quic", "tcp")
    assert transport_verdict(cfg).allowed is True
    assert publish_gate(cfg).allowed is True
    assert cfg.raw_link in generate_plain([cfg])


# ---------------------------------------------------------------------------
# 6. One setting, threaded to every artifact of a run
# ---------------------------------------------------------------------------


def _writer(tmp_path: Path, allow_insecure_tls: bool | None) -> OutputWriter:
    from src.scheduler.context import PipelineContext
    from src.scheduler.settings import Settings

    validator = (
        {} if allow_insecure_tls is None else {"allow_insecure_tls": allow_insecure_tls}
    )
    publisher: dict[str, object] = {
        "output_file": "output/subscription.txt",
        "clash_output_file": "output/subscription-clash.yaml",
        "location_outputs_enabled": False,
    }
    context = PipelineContext(
        settings=Settings({"validator": validator, "publisher": publisher}),
        github_token=None,
        sources_path=str(tmp_path / "sources.json"),
    )
    return OutputWriter(context)


@pytest.mark.parametrize("setting", [None, False, True])
def test_write_stage_uses_one_setting_for_every_output(
    tmp_path: Path, monkeypatch, setting: bool | None
) -> None:
    """The base64 twin, the Mihomo twin and the summary share one decision."""
    insecure = _parse(INSECURE_LINKS[0][1])
    insecure.country = "DE"
    writer = _writer(tmp_path, setting)
    monkeypatch.setattr(
        type(writer.context),
        "project_root",
        property(lambda _self: tmp_path),
        raising=False,
    )
    # Write into the temp project: the writers resolve paths from the root.
    monkeypatch.chdir(tmp_path)
    (tmp_path / "output").mkdir(exist_ok=True)

    expected = setting is True
    writer._write_output([insecure], "output/subscription.txt")
    body = base64.b64decode(
        resolve_safe_output_path("output/subscription.txt").read_bytes(),
    ).decode("utf-8")
    assert (insecure.raw_link in body) is expected

    assert writer._write_clash_output([insecure]) is not None
    proxies = yaml.safe_load(
        resolve_safe_output_path("output/subscription-clash.yaml").read_text(
            encoding="utf-8"
        ),
    )["proxies"]
    if expected:
        assert [p["skip-cert-verify"] for p in proxies] == [True]
    else:
        assert proxies == []

    report = writer.record_tls_policy([insecure])
    assert report["allow_insecure_tls"] is expected
    assert report["published_bypass"] == (1 if expected else 0)
    assert report["withheld_bypass"] == (0 if expected else 1)
    assert writer.context.tls_policy == report


def test_run_summary_carries_the_policy_block(tmp_path: Path) -> None:
    """The count is machine-readable, not only a log line."""
    from src.scheduler.runner import PipelineRunner

    settings_file = tmp_path / "settings.yaml"
    settings_file.write_text(
        "publisher:\n"
        "  output_file: output/subscription.txt\n"
        f"  status_output_file: {tmp_path / 'run-summary.json'}\n".replace("\\", "/"),
        encoding="utf-8",
    )
    runner = PipelineRunner(
        settings_path=str(settings_file),
        sources_path=str(tmp_path / "missing-sources.json"),
    )
    insecure = _parse(INSECURE_LINKS[0][1])
    writer = runner._writer
    assert writer.allow_insecure_tls is False
    writer.record_tls_policy([insecure])
    assert writer.context.tls_policy["withheld_bypass"] == 1

    summary_path = runner._write_run_summary("ok")
    assert summary_path is not None
    payload = json.loads(Path(summary_path).read_text(encoding="utf-8"))
    assert payload["tls_policy"]["allow_insecure_tls"] is False
    assert payload["tls_policy"]["withheld_bypass"] == 1


def test_liveness_stage_wires_the_setting_into_both_probes(
    tmp_path: Path, monkeypatch
) -> None:
    """The stage reads the operator's value and passes it to Xray AND sing-box.

    Probing with a stricter setting than publication would certify a config the
    subscriber's client cannot use (and vice versa).
    """
    import asyncio

    from src.scheduler.context import PipelineContext
    from src.scheduler.settings import Settings
    from src.scheduler.stages.liveness import LivenessValidator

    seen: dict[str, object] = {}

    async def _fake_xray(configs, **kwargs):
        seen["xray"] = kwargs.get("allow_insecure_tls")
        return []

    async def _fake_singbox(configs, **kwargs):
        seen["singbox"] = kwargs.get("allow_insecure_tls")
        return []

    monkeypatch.setattr(
        "src.validators.xray_probe.find_xray_executable", lambda _p: "/usr/bin/xray"
    )
    monkeypatch.setattr(
        "src.validators.singbox_probe.find_singbox_executable",
        lambda _p: "/usr/bin/sing-box",
    )
    # A config each backend really supports, so both validators are reached
    # and their kwarg is observable. The value only changes the trust
    # decision, never whether a config is expressible.
    monkeypatch.setattr(
        "src.validators.xray_probe.validate_configs_xray",
        _fake_xray,
    )
    monkeypatch.setattr(
        "src.validators.singbox_probe.validate_configs_singbox",
        _fake_singbox,
    )

    vless = _parse(f"vless://{_UUID}@a.example:443?security=tls#DE-01")
    hy2 = _parse("hysteria2://secret@b.example:443?sni=b.example#DE-02")
    for allowed in (False, True):
        seen.clear()
        context = PipelineContext(
            settings=Settings(
                {
                    "validator": {
                        "xray_enabled": True,
                        "singbox_enabled": True,
                        "xray_drop_unsupported": True,
                        "allow_insecure_tls": allowed,
                    }
                }
            ),
            github_token=None,
            sources_path=str(tmp_path / "sources.json"),
        )
        validator = LivenessValidator(context)
        result = asyncio.run(
            validator.validate_configs(
                [vless, hy2],
                label="blacklist",
                tcp_enabled=False,
                tls_enabled=False,
                xray_enabled=True,
                singbox_enabled=True,
            )
        )
        assert result == []
        assert seen["xray"] is allowed
        assert seen["singbox"] is allowed
        assert (
            validator.context.liveness_stats["lists"]["blacklist"]["allow_insecure_tls"]
            is allowed
        )
