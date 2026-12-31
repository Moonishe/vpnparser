"""Regression tests for subscription output and stage boundaries."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import yaml

from src.aggregator import clash, output
from src.aggregator.merger import limit_per_country, sort_configs
from src.parsers.base import Config, PublishGate
from src.parsers.vmess import VmessParser
from src.scheduler.context import PipelineContext, PipelineState
from src.scheduler.settings import Settings
from src.scheduler.stages.fetch import SourceFetcher
from src.scheduler.stages.filter import CountryFilter
from src.scheduler.stages.write import OutputWriter

_ID = "299745c3-c01b-4a50-a7b0-68a62ea3dc5b"


def _config(protocol: str = "vless", **fields: Any) -> Config:
    fields.setdefault("raw_link", f"{protocol}://{_ID}@example.org:443")
    return Config(protocol, "example.org", 443, _ID, **fields)


def _context(**settings: Any) -> PipelineContext:
    return PipelineContext(Settings(settings), None, "unused.json")


def _vmess(**fields: Any) -> str:
    payload = {"v": "2", "add": "example.org", "port": 443, "id": _ID, **fields}
    return "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()


def _payload(link: str) -> dict[str, Any]:
    encoded = link.removeprefix("vmess://").partition("#")[0].partition("?")[0]
    return json.loads(base64.b64decode(encoded, validate=True))


async def test_fetch_without_context_fails_before_opening_sources() -> None:
    with pytest.raises(RuntimeError, match="requires a PipelineContext"):
        await SourceFetcher().run(PipelineState())


def test_scalar_country_override_cannot_disable_filtering(
    caplog: pytest.LogCaptureFixture,
) -> None:
    context = _context(
        validator={
            "allowed_countries": ["DE"],
            "allowed_countries_by_list": {"whitelist": 0},
        }
    )
    stage = CountryFilter(context)
    configs = [_config(country="DE")]
    assert stage.filter_countries(configs, list_type="whitelist") == []
    assert "not supported" in caplog.text
    assert stage.filter_countries(configs, list_type="blacklist") == configs


def test_empty_slots_never_consume_country_quota() -> None:
    entries: list[Any] = [None, None]
    assert sort_configs(entries) == []
    assert limit_per_country(entries, 1) == []
    assert entries == [None, None]


def test_clash_conversion_still_requires_protocol_fields_after_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Check the serializer's own invariants independently of the shared gate.
    monkeypatch.setattr(
        clash, "publish_gate", Mock(return_value=PublishGate(True, "", None, False))
    )
    used: set[str] = set()
    assert clash.config_to_clash_proxy(_config(security="reality"), used) is None
    assert clash.config_to_clash_proxy(_config("hy2", obfs="salamander"), used) is None
    assert used == set()


def test_clash_blank_vmesses_default_to_aead() -> None:
    entry = clash.config_to_clash_proxy(_config("vmess", alter_id="  "), set())
    assert entry is not None and entry["alterId"] == 0


@pytest.mark.parametrize(
    "aid",
    [-1, 65536, -2.0, "-64", "++5", "9" * 5000],
    ids=["negative", "large", "float", "minus", "signs", "huge"],
)
def test_clash_rejects_invalid_alter_ids(aid: object) -> None:
    assert clash.config_to_clash_proxy(_config("vmess", alter_id=aid), set()) is None


def test_vmess_without_name_is_preserved_exactly() -> None:
    link = _vmess() + "?extra=1"
    assert output.published_link(_config("vmess", raw_link=link)) == link


def test_long_vmess_name_keeps_country_after_reparse() -> None:
    link = _vmess(PS="1" * 300) + "?extra=1#label"
    result = output.published_link(_config("vmess", raw_link=link, country="DE"))
    assert result is not None and result.endswith("?extra=1#label")
    assert _payload(result)["PS"] == "1" * 253 + "-DE"
    reparsed = VmessParser().parse(result)
    assert reparsed and reparsed.remark == _payload(result)["PS"]


def test_vmess_name_is_capped_even_with_a_fragment() -> None:
    link = _vmess(ps="1" * 500) + "?extra=1#short"
    result = output.published_link(_config("vmess", raw_link=link))
    assert result is not None and result.endswith("?extra=1#short")
    assert _payload(result)["ps"] == "1" * 256


def test_vmess_nested_metadata_survives_name_rewrite() -> None:
    link = _vmess(ps="1" * 300, extra={"value": "\ud800"})
    result = output.published_link(_config("vmess", raw_link=link, country="DE"))
    assert result is not None
    payload = _payload(result)
    assert payload["ps"] == "1" * 253 + "-DE"
    assert payload["extra"] == {"value": "\ud800"}


def test_vmess_country_format_failure_keeps_original_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    link = _vmess(ps="123")
    monkeypatch.setattr(output, "country_stamp", Mock(side_effect=ValueError))
    result = output.published_link(
        _config("vmess", raw_link=link + "#" + "a" * 400, country="DE")
    )
    assert result == link + "#" + "a" * 256


def test_country_detection_failure_still_caps_fragment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _config(country="DE")
    original = cfg.raw_link
    cfg.raw_link += "#" + "a" * 400
    monkeypatch.setattr(output, "detect_country", Mock(side_effect=RuntimeError))
    assert output.published_link(cfg) == original + "#" + "a" * 256


def test_location_cleanup_ignores_candidate_resolving_outside_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    directory = tmp_path / "locations"
    directory.mkdir()
    stale = directory / "subscription-FR.txt"
    stale.write_text("stale", encoding="utf-8")
    foreign = tmp_path / "subscription-DE.txt"
    foreign.write_text("keep", encoding="utf-8")
    monkeypatch.setattr("src.utils.paths.project_root", lambda *_: tmp_path)
    writer = OutputWriter(_context(publisher={"location_output_dir": str(directory)}))
    # Simulate a directory entry replaced between enumeration and resolution.
    monkeypatch.setattr(Path, "glob", Mock(return_value=[foreign, stale]))
    assert writer._clear_location_outputs() == [str(stale)]
    assert not stale.exists()
    assert foreign.read_text(encoding="utf-8") == "keep"


def test_clash_rejects_unsafe_path_for_data_and_placeholder(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    target = tmp_path / "clash.yaml"
    target.write_text("keep", encoding="utf-8")
    path = tmp_path / "output" / ".." / target.name
    writer = OutputWriter(_context(publisher={"clash_output_file": str(path)}))
    assert writer._write_clash_output([_config()]) is None
    writer._write_empty_clash_output()
    assert "Unsafe Clash output path" in caplog.text
    assert "Could not write empty Clash output" in caplog.text
    assert writer.context.output_stats == {}
    assert target.read_text(encoding="utf-8") == "keep"


def test_no_empty_clash_write_when_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    write = Mock()
    monkeypatch.setattr("src.scheduler.stages.write.write_text_atomic", write)
    OutputWriter(_context())._write_empty_clash_output()
    write.assert_not_called()


def test_failed_clash_write_reports_no_countries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "clash.yaml"
    writer = OutputWriter(_context(publisher={"clash_output_file": str(path)}))
    monkeypatch.setattr(
        clash, "write_text_atomic", Mock(side_effect=OSError("disk full"))
    )
    assert writer._write_clash_output([_config(country="DE")]) is None
    assert yaml.safe_load(path.read_text(encoding="utf-8")) == {"proxies": []}
    stats = writer.context.output_stats["clash"]
    assert stats["count"] == 0 and stats["countries"] == {}


def test_skipped_clash_entry_cannot_break_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "clash.yaml"
    writer = OutputWriter(_context(publisher={"clash_output_file": str(path)}))
    invalid, valid = _config(country="FR"), _config(country="DE")
    convert = clash.config_to_clash_proxy

    def convert_supported(
        cfg: Config, *args: Any, **kwargs: Any
    ) -> dict[str, Any] | None:
        if cfg is invalid:
            raise ValueError("malformed entry")
        return convert(cfg, *args, **kwargs)

    monkeypatch.setattr(clash, "config_to_clash_proxy", convert_supported)
    assert writer._write_clash_output([invalid, valid]) == str(path)
    assert len(yaml.safe_load(path.read_text(encoding="utf-8"))["proxies"]) == 1
    stats = writer.context.output_stats["clash"]
    assert stats["count"] == 1 and stats["countries"] == {"DE": 1}
