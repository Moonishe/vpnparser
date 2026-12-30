"""Tests for src.aggregator.output — generate_output, generate_plain, write_subscription."""

from __future__ import annotations

import base64

import pytest

from src.aggregator.clash import configs_to_clash
from src.aggregator.output import (
    _cap_link_fragment,
    _watermark_link,
    _with_country_fragment,
    generate_output,
    generate_plain,
    is_watermark_vmess,
    write_subscription,
)
from src.parsers.base import Config, extract_remark
from src.validators.country_filter import detect_country


def test_generate_output_default_is_base64() -> None:
    """line 89: generate_output default (and 'base64') yields base64."""
    result = generate_output([], fmt="base64")
    decoded = base64.b64decode(result).decode("utf-8")
    assert decoded.startswith("vmess://")


def test_generate_output_plain_format() -> None:
    """line 87: generate_output with fmt='plain' returns plain text."""
    cfg = Config(
        protocol="vless",
        address="example.com",
        port=443,
        uuid_or_password="uuid",
        raw_link="vless://uuid@example.com:443#remark",
    )
    result = generate_output([cfg], fmt="plain")
    assert result.startswith("vmess://")
    assert "vless://uuid@example.com:443#remark" in result


def test_generate_output_unknown_format_falls_back_to_base64() -> None:
    """line 89: unknown format falls back to base64."""
    result = generate_output([], fmt="unknown")
    assert isinstance(result, str)


def test_insecure_link_never_reaches_the_base64_twin(tmp_path) -> None:
    """A verification bypass is not published, liveness state notwithstanding.

    The raw link still carries the link's own ``allowInsecure=1``, so emitting
    it hands the subscriber a config the pipeline never verified — the twin-side
    half of INSECURE_L3_POLICY (the Clash document applies the same rule). The
    gate is deliberately independent of ``is_alive``: a run with the L3 stage
    off (``xray_enabled: false``), a fast-track reparse, or a hand-built list
    must not become the way around it. A pin keeps the link publishable.
    """
    from src.parsers.vless import VlessParser

    insecure_link = (
        "vless://11111111-1111-4111-8111-111111111111@a.example:443"
        "?security=tls&allowInsecure=1"
    )
    cfg = VlessParser().parse(insecure_link)
    assert cfg is not None and cfg.tls_insecure is True

    for alive in (None, True, False):
        cfg.is_alive = alive
        assert insecure_link not in generate_plain([cfg])
    # Both twins, both formats: nothing escapes.
    assert configs_to_clash([cfg]) == []
    out = tmp_path / "subscription.txt"
    assert write_subscription([cfg], str(out)) == 0
    assert insecure_link not in base64.b64decode(out.read_bytes()).decode("utf-8")

    # The reported count and the file agree (both come from _plain_links).
    keep = Config(
        protocol="vless",
        address="b.example",
        port=443,
        uuid_or_password="uuid",
        raw_link="vless://uuid@b.example:443",
    )
    assert write_subscription([cfg, keep], str(out)) == 1

    # A pinned config is published, pin included, and stays verifiable.
    pinned = VlessParser().parse(
        insecure_link + "&pinSHA256=" + ":".join(f"{value:02X}" for value in range(32))
    )
    assert pinned is not None and pinned.certificate_pin is not None
    assert pinned.raw_link in generate_plain([pinned])


def test_generate_base64_decodes_to_plain_text() -> None:
    """The base64 form is the plain form, encoded: it decodes to real links."""
    result = generate_output([], fmt="base64")
    decoded = base64.b64decode(result).decode("utf-8")
    assert decoded.startswith("vmess://")


def test_generate_plain_empty_returns_watermark_only() -> None:
    """Empty config list returns just the watermark link."""
    result = generate_plain([])
    assert result.startswith("vmess://")
    assert "\n" not in result


def test_generate_plain_skips_empty_raw_link() -> None:
    """Configs with empty raw_link are excluded from output."""
    cfg_with_link = Config(
        protocol="vless",
        address="a.com",
        port=443,
        uuid_or_password="uuid",
        raw_link="vless://uuid@a.com:443",
    )
    cfg_no_link = Config(
        protocol="trojan",
        address="b.com",
        port=443,
        uuid_or_password="pass",
        raw_link="",
    )
    result = generate_plain([cfg_no_link, cfg_with_link])
    lines = result.split("\n")
    assert len(lines) == 2  # watermark + cfg_with_link
    assert "vless://uuid@a.com:443" in lines


def test_generate_plain_skips_dead_configs() -> None:
    """Configs marked dead by validation are never published."""
    alive = Config(
        protocol="vless",
        address="a.com",
        port=443,
        uuid_or_password="uuid",
        raw_link="vless://uuid@a.com:443",
        is_alive=True,
    )
    dead = Config(
        protocol="vless",
        address="b.com",
        port=443,
        uuid_or_password="uuid",
        raw_link="vless://uuid@b.com:443",
        is_alive=False,
    )
    unchecked = Config(
        protocol="vless",
        address="c.com",
        port=443,
        uuid_or_password="uuid",
        raw_link="vless://uuid@c.com:443",
        is_alive=None,
    )
    result = generate_plain([alive, dead, unchecked])
    lines = result.split("\n")
    assert "vless://uuid@a.com:443" in lines
    assert "vless://uuid@b.com:443" not in lines  # dropped (dead)
    assert "vless://uuid@c.com:443" in lines  # kept (unchecked passthrough)


def test_write_subscription_creates_file_and_returns_count(tmp_path) -> None:
    """lines 105-113: write_subscription writes file, returns config count."""
    cfg = Config(
        protocol="vless",
        address="example.com",
        port=443,
        uuid_or_password="uuid",
        raw_link="vless://uuid@example.com:443",
    )
    filepath = str(tmp_path / "subscription.txt")
    count = write_subscription([cfg], filepath, fmt="plain")
    assert count == 1
    assert tmp_path.joinpath("subscription.txt").exists()
    content = tmp_path.joinpath("subscription.txt").read_text(encoding="utf-8")
    assert cfg.raw_link in content


def test_write_subscription_empty_creates_file_with_watermark(tmp_path) -> None:
    """Empty config list still writes watermark-only output."""
    filepath = str(tmp_path / "empty_sub.txt")
    count = write_subscription([], filepath, fmt="plain")
    assert count == 0
    assert tmp_path.joinpath("empty_sub.txt").exists()
    content = tmp_path.joinpath("empty_sub.txt").read_text(encoding="utf-8")
    assert content.startswith("vmess://")


def test_write_subscription_creates_parent_dirs(tmp_path) -> None:
    """line 109: write_subscription creates parent directories when absent."""
    filepath = str(tmp_path / "nested" / "deep" / "sub.txt")
    cfg = Config(
        protocol="vless",
        address="a.com",
        port=443,
        uuid_or_password="uuid",
        raw_link="vless://uuid@a.com:443",
    )
    count = write_subscription([cfg], filepath, fmt="plain")
    assert count == 1
    assert tmp_path.joinpath("nested", "deep", "sub.txt").exists()
    content = tmp_path.joinpath("nested", "deep", "sub.txt").read_text(encoding="utf-8")
    assert cfg.raw_link in content


def test_write_subscription_cleans_temp_on_a_base_exception(
    tmp_path, monkeypatch
) -> None:
    """A Ctrl-C mid-write must not leave a ``.tmp`` next to the subscription.

    The published subscription is the pipeline's main artifact and the temp
    file is created in the very directory the publisher uploads from, so a
    stranded ``.tmp`` is both a stale artifact and something the next
    run's cleanup has to recognise.  ``except Exception`` skipped exactly the
    cancellation paths that make this window likely.
    """

    class _Interrupt(BaseException):
        """Not an ``Exception``: the branch ``except Exception`` never sees."""

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise _Interrupt("interrupted mid-write")

    monkeypatch.setattr("src.aggregator.output.os.replace", _boom)
    filepath = tmp_path / "subscription.txt"
    with pytest.raises(_Interrupt):
        write_subscription([], str(filepath), fmt="plain")
    assert list(tmp_path.iterdir()) == []


def test_generate_plain_drops_raw_link_with_newline():
    """A raw_link carrying \\n cannot inject lines into the subscription."""
    good = Config(
        protocol="vless",
        address="a.com",
        port=443,
        uuid_or_password="11111111-1111-4111-8111-111111111111",
        raw_link="vless://u@a.com:443",
    )
    evil = Config(
        protocol="vless",
        address="b.com",
        port=443,
        uuid_or_password="22222222-2222-4222-8222-222222222222",
        raw_link="vless://u@b.com:443\nevil://x@evil.com:1",
    )
    out = generate_plain([good, evil])
    assert "evil://x@evil.com:1" not in out
    assert out.count("\n") == 1  # watermark + the one safe link


def test_generate_plain_drops_raw_link_with_control_chars():
    cfg = Config(
        protocol="vless",
        address="c.com",
        port=443,
        uuid_or_password="33333333-3333-4333-8333-333333333333",
        raw_link="vless://u@c.com:443\x00",
    )
    out = generate_plain([cfg])
    assert "\x00" not in out


# --- country stamping (_with_country_fragment) ---
# The hourly fast-track revalidation reparses the published subscription,
# where remarks are often opaque numbers. Without a country label in the
# link, the country filter drops the config before it is even probed and
# every fast-track run shrank the published set (observed: 167 → 33).


def _cfg(raw_link: str, country: str | None, remark: str = "") -> Config:
    return Config(
        protocol="vless",
        address="a.com",
        port=443,
        uuid_or_password="uuid",
        remark=remark,
        raw_link=raw_link,
        country=country,
    )


def test_country_stamped_into_link_without_fragment() -> None:
    link = _with_country_fragment(_cfg("vless://u@a.com:443", "RU"))
    assert link == "vless://u@a.com:443#RU"


def test_country_appended_to_opaque_numeric_fragment() -> None:
    """The observed real-world case: published remarks like '5777'."""
    link = _with_country_fragment(_cfg("ss://YWVz@a.com:443#5777", "NL"))
    assert link == "ss://YWVz@a.com:443#5777-NL"
    # The stamped label must be detectable after a publish → reparse cycle.
    assert detect_country(extract_remark(link.split("#", 1)[1])) == "NL"


def test_country_not_duplicated_when_remark_already_detectable() -> None:
    link = _with_country_fragment(
        _cfg("vless://u@a.com:443#Frankfurt-01", "DE", remark="Frankfurt-01")
    )
    assert link == "vless://u@a.com:443#Frankfurt-01"


def test_no_country_keeps_raw_link_untouched() -> None:
    raw = "vless://u@a.com:443#5777"
    assert _with_country_fragment(_cfg(raw, None)) == raw


def test_encoded_fragment_keeps_encoding_before_suffix() -> None:
    raw = "ss://YWVz@a.com:443#%D0%A4%D0%BB%D0%B0%D0%B3"
    link = _with_country_fragment(_cfg(raw, "FI"))
    assert link == raw + "-FI"


def test_vmess_ps_field_stamped_with_country() -> None:
    payload = base64.b64encode(
        b'{"v":"2","ps":"5777","add":"a.com","port":"443"}'
    ).decode()
    link = _with_country_fragment(_cfg(f"vmess://{payload}", "RU"))
    body = link[len("vmess://") :]
    obj = __import__("json").loads(base64.b64decode(body + "=" * (-len(body) % 4)))
    assert obj["ps"] == "5777-RU"


def test_vmess_garbage_payload_returned_unchanged() -> None:
    raw = "vmess://!!!not-base64!!!"
    assert _with_country_fragment(_cfg(raw, "RU")) == raw


def test_vmess_query_survives_the_country_stamp() -> None:
    """``vmess://BASE64?query`` must keep BOTH its query and its stamp.

    "?" is not in the base64 alphabet, so the payload failed to decode and the
    link was returned unstamped — losing the label the fast-track reparse
    depends on exactly for the links a panel appended a query to.
    """
    from src.parsers.vmess import VmessParser

    payload = base64.b64encode(
        b'{"v":"2","ps":"5777","add":"a.com","port":"443",'
        b'"id":"11111111-1111-4111-8111-111111111111","allowInsecure":true}'
    ).decode()
    raw = f"vmess://{payload}?allowInsecure=1"
    link = _with_country_fragment(_cfg(raw, "RU"))
    body = link[len("vmess://") :].split("?", 1)
    assert len(body) == 2 and body[1] == "allowInsecure=1"
    obj = __import__("json").loads(
        base64.b64decode(body[0] + "=" * (-len(body[0]) % 4))
    )
    assert obj["ps"] == "5777-RU"
    # The stamped link still parses, and the query flag still reaches Config.
    reparsed = VmessParser().parse(link)
    assert reparsed is not None and reparsed.tls_insecure is True


def test_generate_plain_uses_stamped_links() -> None:
    cfg = _cfg("vless://u@a.com:443", "DE")
    out = generate_plain([cfg])
    assert "vless://u@a.com:443#DE" in out


def test_country_stamp_caps_decoded_unicode_without_cutting_an_escape() -> None:
    """The encoded fragment must not be sliced in the middle of ``%XX``."""
    from urllib.parse import quote

    remark = "я" * 300
    cfg = Config(
        protocol="vless",
        address="a.com",
        port=443,
        uuid_or_password="u",
        remark=remark,
        raw_link="vless://u@a.com:443#" + quote(remark),
        country="DE",
    )
    link = _with_country_fragment(cfg)
    assert link is not None
    assert extract_remark(link.partition("#")[2]) == "я" * 253 + "-DE"
    assert "%-DE" not in link


# ---------------------------------------------------------------------------
# is_watermark_vmess — structural detection, slug-independent
# ---------------------------------------------------------------------------


def test_watermark_detected_regardless_of_slug(monkeypatch) -> None:
    """The remark embeds the publishing environment's repo slug.

    A fast-track run elsewhere (fork, local clone) used to compare against
    its OWN slug and miss the watermark — revalidating the 0.0.0.0 dummy as
    a real config. Detection must be structural.
    """
    monkeypatch.setenv("GITHUB_OWNER", "someone-else")
    monkeypatch.setenv("GITHUB_REPO", "some-fork")
    foreign = _watermark_link()
    assert is_watermark_vmess(foreign)


def test_watermark_detection_rejects_real_configs() -> None:
    assert not is_watermark_vmess("vless://u@a.com:443#DE")
    payload = base64.b64encode(
        b'{"v":"2","ps":"x","add":"1.2.3.4","port":"443"}'
    ).decode()
    assert not is_watermark_vmess(f"vmess://{payload}")
    assert not is_watermark_vmess("vmess://!!!not-base64!!!")
    assert not is_watermark_vmess("")
    assert not is_watermark_vmess("ss://YWVz@a.com:443")


def test_generate_plain_skips_none_config_without_crashing() -> None:
    """A stray None must be dropped fail-closed, not abort the batch."""
    good = Config(
        protocol="vless",
        address="a.com",
        port=443,
        uuid_or_password="uuid",
        raw_link="vless://uuid@a.com:443",
    )
    out = generate_plain([None, good])  # type: ignore[list-item]
    assert "vless://uuid@a.com:443" in out
    assert out.count("\n") == 1


def test_non_string_links_are_dropped_fail_closed() -> None:
    """Non-string raw_link values never reach the file and never raise."""
    from src.aggregator.output import _cap_link_fragment, _safe_raw_link

    assert _safe_raw_link(123) is None  # type: ignore[arg-type]
    assert _cap_link_fragment(123) is None  # type: ignore[arg-type]
    assert not is_watermark_vmess(None)  # type: ignore[arg-type]
    junk = Config(
        protocol="vless",
        address="a.com",
        port=443,
        uuid_or_password="uuid",
        raw_link=123,  # type: ignore[arg-type]
        country="DE",
    )
    assert _with_country_fragment(junk) is None
    assert generate_plain([junk]).count("\n") == 0


def test_vmess_long_ps_is_capped_without_a_fragment() -> None:
    """A vmess name lives in ``ps``, so there is no ``#`` to bound it on.

    Every other scheme's remark is the link fragment and ``_cap_link_fragment``
    bounds it at 256. A vmess link with no fragment took the early return, so a
    400-character ``ps`` rode into the published artifact untouched.
    """
    import json

    payload = {
        "v": "2",
        "ps": "X" * 400,
        "add": "1.2.3.4",
        "port": "443",
        "id": "u",
        "net": "tcp",
        "tls": "none",
    }
    link = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    out = _cap_link_fragment(link)
    assert out is not None
    body = json.loads(base64.b64decode(out[len("vmess://") :]).decode())
    assert len(body["ps"]) == 256
    # Everything else survives.
    assert body["add"] == "1.2.3.4"
    assert body["id"] == "u"


def test_vmess_short_ps_is_left_byte_for_byte() -> None:
    import json

    payload = {"v": "2", "ps": "short", "add": "1.2.3.4", "port": "443", "id": "u"}
    link = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    assert _cap_link_fragment(link) == link


def test_vmess_undecodable_payload_is_returned_unchanged() -> None:
    """A corrupt payload must not be rewritten: that would lose the server."""
    assert _cap_link_fragment("vmess://not-base64!!") == "vmess://not-base64!!"


def test_unsupported_country_is_never_stamped() -> None:
    """Only a supported ISO code becomes a '#XX' label in the file."""
    for bad in ("XX", "123", "", "  "):
        cfg = _cfg("vless://u@a.com:443", bad)  # type: ignore[arg-type]
        assert _with_country_fragment(cfg) == "vless://u@a.com:443"
    # A supported code still stamps.
    assert _with_country_fragment(_cfg("vless://u@a.com:443", "de")) == (
        "vless://u@a.com:443#DE"
    )
