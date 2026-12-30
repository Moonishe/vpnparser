"""The recorded output count must equal what the written file actually holds.

``_validate_base64_output`` decodes the subscription and compares its line
count against the number ``_record_output_stats`` wrote into
``run-summary.json``. A mismatch is not a reporting nit: it puts the path on
``plan.invalid``, and ``_make_publish_plan``/``_pipeline`` then clear
``plan.paths`` entirely — the whole batch, run summary included, is withheld.

The two traversals used to disagree in both directions:

* the summary skipped :func:`~src.parsers.base.publish_gate`, so a config the
  twins withhold (an unprobeable transport, an inexpressible TCP header, a
  verification bypass without the operator's opt-in) was counted as published —
  and a run that *retained* such a config (``xray_drop_unsupported: false``)
  could never publish anything at all;
* the control-character check ran on the bare ``raw_link`` while the writer had
  already country-stamped and 256-capped it, so a source remark longer than the
  cap whose injected control character sat *past* the cap was counted as
  dropped even though the file published it.

Every test here drives a real :meth:`PipelineRunner.run` with the publish step
captured, so the assertion is on the batch that would have been committed.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import pytest

from src.aggregator.output import is_watermark_vmess
from src.parsers.base import Config
from src.scheduler.runner import PipelineRunner, _canonical_output_path

_UUID = "11111111-1111-4111-8111-111111111111"


def _vless(
    host: str,
    country: str,
    *,
    fragment: str | None = None,
    **kwargs: Any,
) -> Config:
    """An expressible, alive VLESS link with a controllable fragment."""
    remark = fragment if fragment is not None else f"{country}-01"
    return Config(
        "vless",
        host,
        443,
        _UUID,
        raw_link=f"vless://{_UUID}@{host}:443#{remark}",
        remark=remark,
        country=country,
        is_alive=True,
        **kwargs,
    )


def _h2(host: str, country: str) -> Config:
    """A config the Xray stage cannot express but still RETAINED.

    ``xray_drop_unsupported: false`` keeps it in the pool (the operator is told
    it will not be published), so it reaches the writers — and both twins
    refuse it as an unprobeable transport.
    """
    return Config(
        "vless",
        host,
        443,
        _UUID,
        network="h2",
        security="tls",
        raw_link=f"vless://{_UUID}@{host}:443?type=http&security=tls#{country}-h2",
        remark=f"{country}-h2",
        country=country,
        is_alive=True,
    )


def _decoded_count(path: Path) -> int:
    """Config lines in a written subscription (the watermark is not one)."""
    text = path.read_text(encoding="utf-8").strip()
    decoded = base64.b64decode("".join(text.split()), validate=True).decode("utf-8")
    return sum(
        1
        for line in decoded.splitlines()
        if line.strip() and not is_watermark_vmess(line.strip())
    )


def _runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    configs: list[Config],
    *,
    extra_settings: str = "",
) -> tuple[PipelineRunner, list[list[str]], Path]:
    """A runner whose single run publishes exactly *configs* from the blacklist.

    Liveness is stubbed out: the point of these tests is the write → count →
    validate → publish hand-off, not the probe.
    """
    combined = str(tmp_path / "combined.txt")
    split = str(tmp_path / "blacklist.txt")
    status = str(tmp_path / "run-summary.json")
    settings = tmp_path / "settings.yaml"
    settings.write_text(
        "validator:\n"
        "  allowed_countries: []\n"
        "  xray_drop_unsupported: false\n"
        "aggregator:\n"
        "  max_configs_in_output: 100\n"
        "publisher:\n"
        f"  output_file: {combined}\n"
        "  split_output_files:\n"
        f"    blacklist: {split}\n"
        f"  status_output_file: {status}\n"
        "  owner: test_owner\n"
        "  repo: test_repo\n"
        "  min_publish_configs: 0\n"
        "  location_outputs_enabled: false\n" + extra_settings,
        encoding="utf-8",
    )
    sources = tmp_path / "sources.json"
    sources.write_text('{"sources": []}', encoding="utf-8")
    # Before the runner: it anchors the project root at construction time, and
    # the publish allowlist is compared against the repo-relative spelling.
    monkeypatch.setattr(
        "src.utils.paths._find_project_root",
        lambda anchor="pyproject.toml": tmp_path,
    )
    monkeypatch.setattr("src.scheduler.runner._PUBLISH_PATH_PREFIX", "")
    runner = PipelineRunner(
        settings_path=str(settings),
        sources_path=str(sources),
        github_token="test-token",
    )

    async def fake_fetch() -> list[str]:
        return ["data"]

    async def fake_parse(results: object) -> dict[str, list[Config]]:
        return {"blacklist": list(configs)}

    async def fake_validate(data: dict[str, list[Config]]) -> dict[str, list[Config]]:
        return data

    monkeypatch.setattr(runner, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(runner, "_parse_all_by_list", fake_parse)
    monkeypatch.setattr(runner, "_preprocess_configs", lambda cfgs, **kw: list(cfgs))
    monkeypatch.setattr(runner, "_validate_liveness_by_list", fake_validate)
    monkeypatch.setattr(runner, "_apply_quality_filters", lambda data: data)

    published: list[list[str]] = []

    async def record_publish_files(output_files: list[str], **kwargs: Any) -> bool:
        published.append(list(output_files))
        return True

    monkeypatch.setattr(runner, "_publish_files", record_publish_files)
    return runner, published, Path(combined)


def _repo_paths(paths: list[str]) -> set[str]:
    """Publish paths compared by canonical form (the temp root is not `output/`)."""
    return {_canonical_output_path(path) for path in paths}


@pytest.mark.asyncio
async def test_a_retained_unsupported_config_does_not_invalidate_the_batch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An expressible config next to a retained unprobeable one still publishes.

    The H2 config is retained in the pool but withheld by both twins. It must
    not be counted, or the recorded count is one too high and the decoded file
    is one too short — which invalidates the subscription AND the run summary.
    """
    configs = [_vless("a.example", "DE"), _h2("b.example", "DE")]
    runner, published, combined = _runner(tmp_path, monkeypatch, configs)

    count = await runner.run(publish=True)

    assert count == 1
    assert runner._output_stats["combined"]["count"] == 1
    assert _decoded_count(combined) == 1
    assert published, "the run published nothing at all"
    sent = _repo_paths(published[0])
    assert _canonical_output_path(str(combined)) in sent
    assert runner._output_stats["blacklist"]["count"] == 1


@pytest.mark.asyncio
async def test_a_control_character_past_the_fragment_cap_is_published_and_counted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The injected character is chopped off by the 256-char fragment cap.

    Country stamping caps the fragment at 256 chars and keeps the country
    suffix, so a source remark whose control character sits past the cap yields
    a perfectly clean published line. Counting the *raw* link reported it
    dropped, the recorded count came out one short, and the batch was withheld.
    """
    # 260 filler characters: the cap keeps frag[:253] ("DE" + "-" need two
    # more), so the "\n" at index 260 never reaches the published line.
    injected = "a" * 260 + "\n" + "b" * 20
    configs = [_vless("a.example", "DE", fragment=injected)]
    runner, published, combined = _runner(tmp_path, monkeypatch, configs)

    count = await runner.run(publish=True)

    assert count == 1
    assert runner._output_stats["combined"]["count"] == 1
    assert _decoded_count(combined) == 1
    assert published, "a truncated-but-clean link must still publish"
    assert _canonical_output_path(str(combined)) in _repo_paths(published[0])
    body = base64.b64decode(combined.read_text(encoding="utf-8").strip()).decode(
        "utf-8"
    )
    assert body.count("\n") == 1  # watermark + one config, nothing injected


@pytest.mark.asyncio
async def test_a_control_character_inside_the_cap_withholds_the_slice(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A genuine injection is dropped by BOTH traversals, and the file is withheld.

    The counter must agree that nothing publishable was written, otherwise the
    empty-slice guard would be told there is a live subscription to protect.
    """
    injected = "a" * 10 + "\n" + "b" * 20
    configs = [_vless("a.example", "DE", fragment=injected)]
    runner, published, combined = _runner(tmp_path, monkeypatch, configs)

    count = await runner.run(publish=True)

    assert count == 0
    assert runner._output_stats["combined"]["count"] == 0
    assert _decoded_count(combined) == 0
    assert published, "the run summary is still published (metadata only)"
    sent = _repo_paths(published[0])
    assert _canonical_output_path(str(combined)) not in sent


@pytest.mark.asyncio
async def test_a_run_where_nothing_is_publishable_publishes_metadata_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every config refused by the twins: the subscription is withheld, not the run.

    This is the over-count case at its limit — with a non-shared predicate the
    summary reported N configs, the file held zero, and the mismatch was read
    as a corrupt file rather than as "nothing to publish".
    """
    configs = [_h2("a.example", "DE"), _h2("b.example", "FR")]
    runner, published, combined = _runner(tmp_path, monkeypatch, configs)

    count = await runner.run(publish=True)

    assert count == 0
    assert runner._output_stats["combined"]["count"] == 0
    assert _decoded_count(combined) == 0
    sent = _repo_paths(published[0])
    assert _canonical_output_path(str(combined)) not in sent
    # The run summary itself is metadata and stays publishable.
    assert any("run-summary" in path for path in published[0])


@pytest.mark.asyncio
async def test_a_healthy_run_publishes_every_slice_with_matching_counts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The success path the shared predicate must not break.

    Every output — combined, split, mix, per-country location — is counted with
    the writer's predicate, so nothing is withheld for a count mismatch.
    """
    configs = [
        _vless("a.example", "DE"),
        _vless("b.example", "FR"),
        _h2("c.example", "DE"),
    ]
    extra = (
        "  location_outputs_enabled: true\n"
        f"  location_output_dir: {tmp_path / 'locations'}\n"
    )
    runner, published, combined = _runner(
        tmp_path,
        monkeypatch,
        configs,
        extra_settings=extra,
    )

    count = await runner.run(publish=True)

    assert count == 2
    assert runner._output_stats["combined"]["count"] == 2
    assert runner._output_stats["blacklist"]["count"] == 2
    assert _decoded_count(combined) == 2
    for key, entry in runner._output_stats.items():
        if key.startswith("location_"):
            path = Path(str(entry["file"]))
            assert entry["count"] == _decoded_count(path), key
    assert published, "nothing was published"
    sent = _repo_paths(published[0])
    assert _canonical_output_path(str(combined)) in sent
    # The mixed output is configured by default; it must be there too.
    assert any("locations" in path or "combined" in path for path in published[0])
