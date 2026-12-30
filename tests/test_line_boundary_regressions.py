"""A published link must stay ONE line for every reader of the published file.

Every consumer of a published artifact splits it with ``str.splitlines()``: the
publish validator (``_validate_base64_output``, ``_publishable_link_count``),
the fast-track reparse (``_published_source_results``) and the publisher's own
line handling. ``str.splitlines()`` is not an ASCII notion — it also breaks on
U+0085 NEL, U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR, which look
like ordinary text in a remark.

The shared link predicate (``_safe_raw_link``, reached through
``published_link``/``is_publishable``) used to refuse C0 controls and DEL only.
A link carrying one of those three characters was written, and the consequences
were paid all at once on the publish path:

* ``_validate_base64_output`` decoded the file, found the second half of the
  link as "a non-link line", and rejected the path — a rejection that clears
  ``plan.paths``, so the run summary was dropped with the subscription and the
  batch never published;
* the fast-track reparse split the same link, kept the half that still had a
  scheme and threw away the half carrying the country fragment, so the
  revalidated config lost the label the revalidation itself depends on;
* the Mihomo twin wrote a remark containing U+0085/U+2028 straight into the
  YAML: PyYAML treats all three as line breaks, so the name was emitted across
  two lines and a NEL silently came back as a space.

The percent-encoded spelling is the reachable one from a source file (a literal
one is cut by ``find_all_links``, which stops at ``\\s``): the file itself stays
clean, so the link must be PUBLISHED — the point of these tests is that neither
form injects a line and neither loses the batch.
"""

from __future__ import annotations

import ast
import base64
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from src.aggregator.output import is_publishable, is_watermark_vmess, published_link
from src.parsers.base import LINE_BOUNDARY_CHARS, Config, has_line_boundary
from src.scheduler.runner import PipelineRunner, _canonical_output_path
from src.scheduler.stages.write import OutputWriter

_UUID = "11111111-1111-4111-8111-111111111111"

#: The three boundaries ``str.splitlines()`` knows and a C0-control check does
#: not. ``\v``/``\f``/``\x1c``-``\x1e`` are covered by the old check; these are
#: the ones that used to reach a published artifact.
_UNICODE_BOUNDARIES = [
    pytest.param("\u2028", id="u2028-line-separator"),
    pytest.param("\u2029", id="u2029-paragraph-separator"),
    pytest.param("\x85", id="u0085-nel"),
]

#: The percent-encoded spelling of the same three, which is what a source file
#: actually carries and what survives ``find_all_links``.
_ENCODED_BOUNDARIES = [
    pytest.param("%E2%80%A8", "\u2028", id="pct-u2028-line-separator"),
    pytest.param("%E2%80%A9", "\u2029", id="pct-u2029-paragraph-separator"),
    pytest.param("%C2%85", "\x85", id="pct-u0085-nel"),
]


def _vless(
    host: str,
    country: str,
    *,
    fragment: str | None = None,
    is_alive: bool | None = True,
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
        is_alive=is_alive,
        **kwargs,
    )


def _decoded(path: Path) -> str:
    """The plain text behind a written base64 subscription."""
    text = path.read_text(encoding="utf-8").strip()
    return base64.b64decode("".join(text.split()), validate=True).decode("utf-8")


def _config_lines(path: Path) -> list[str]:
    """Config lines in a written subscription (the watermark is not one)."""
    return [
        line.strip()
        for line in _decoded(path).splitlines()
        if line.strip() and not is_watermark_vmess(line.strip())
    ]


def _boundaries_in(text: str) -> set[str]:
    """Which line-boundary characters *text* actually contains."""
    return {char for char in text if char in LINE_BOUNDARY_CHARS}


def _vless_link(host: str, fragment: str) -> str:
    return f"vless://{_UUID}@{host}:443#{fragment}"


def _make_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    combined: Path,
    split: Path,
    status: Path,
    extra_settings: str = "",
) -> PipelineRunner:
    """A runner whose outputs, publish allowlist and repo live under ``tmp_path``."""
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

    async def fake_validate(data: dict[str, list[Config]]) -> dict[str, list[Config]]:
        return data

    # Liveness and quality are not what these tests are about: the point is the
    # write -> count -> validate -> publish hand-off.
    monkeypatch.setattr(runner, "_validate_liveness_by_list", fake_validate)
    monkeypatch.setattr(runner, "_apply_quality_filters", lambda data: data)
    return runner


def _capture_publish(
    runner: PipelineRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> list[list[str]]:
    """Record every batch the run hands to the publisher."""
    published: list[list[str]] = []

    async def record_publish_files(output_files: list[str], **kwargs: Any) -> bool:
        published.append(list(output_files))
        return True

    monkeypatch.setattr(runner, "_publish_files", record_publish_files)
    return published


def _capture_liveness(
    runner: PipelineRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> list[Config]:
    """Collect every config the liveness stage is asked to validate.

    The stage is still stubbed out — no probe is what these tests are about —
    but the list it receives is the pipeline's own, post-parse and
    post-preprocess, which is what makes it worth asserting on.
    """
    seen: list[Config] = []

    async def capture(data: dict[str, list[Config]]) -> dict[str, list[Config]]:
        seen.extend(config for configs in data.values() for config in configs)
        return data

    monkeypatch.setattr(runner, "_validate_liveness_by_list", capture)
    return seen


def _feed_source_text(
    runner: PipelineRunner,
    monkeypatch: pytest.MonkeyPatch,
    text: str,
) -> None:
    """Serve *text* as one source file, through the REAL parse stage."""
    results = [
        SimpleNamespace(
            name="source-one",
            list_type="blacklist",
            files=[("source.txt", text)],
            default_country=None,
        )
    ]

    async def fake_fetch() -> list[Any]:
        return list(results)

    monkeypatch.setattr(runner, "_fetch_sources", fake_fetch)


def _stub_configs(
    runner: PipelineRunner,
    monkeypatch: pytest.MonkeyPatch,
    configs: list[Config],
) -> None:
    """Hand the pipeline ready-made configs, bypassing link extraction.

    Only for links source text cannot express: ``find_all_links`` stops at
    ``\\s``, so a LITERAL U+2028 never reaches a ``Config`` that way. The
    percent-encoded form is covered end to end through the real parse stage.
    """

    async def fake_parse(results: object) -> dict[str, list[Config]]:
        return {"blacklist": list(configs)}

    async def fake_fetch() -> list[str]:
        return ["data"]

    monkeypatch.setattr(runner, "_fetch_sources", fake_fetch)
    monkeypatch.setattr(runner, "_parse_all_by_list", fake_parse)
    monkeypatch.setattr(runner, "_preprocess_configs", lambda cfgs, **kw: list(cfgs))


def _sent(paths: list[str]) -> set[str]:
    return {_canonical_output_path(path) for path in paths}


# ---------------------------------------------------------------------------
# The shared definition
# ---------------------------------------------------------------------------


def test_line_boundary_chars_cover_every_splitlines_boundary() -> None:
    """The constant is exactly what ``str.splitlines()`` breaks on.

    Scans the whole Unicode range: a character Python splits on that the
    predicate does not know about is a link the writers will happily emit and
    every consumer will read as two lines.
    """
    scanned = [
        chr(code) for code in range(0x110000) if len(f"a{chr(code)}b".splitlines()) > 1
    ]
    assert sorted(scanned) == sorted(LINE_BOUNDARY_CHARS)
    for char in scanned:
        assert has_line_boundary(char) is True, f"U+{ord(char):04X}"
    assert has_line_boundary("vless://id@host:443#Berlin-01-02") is False


@pytest.mark.parametrize("boundary", _UNICODE_BOUNDARIES)
def test_published_link_refuses_a_unicode_line_boundary(boundary: str) -> None:
    """The shared predicate refuses the boundaries a C0 check misses."""
    config = _vless("8.8.8.8", "DE", fragment=f"Berlin-01{boundary}-02")
    assert published_link(config) is None
    assert is_publishable(config) is False


def test_a_boundary_past_the_fragment_cap_is_still_published() -> None:
    """The cap still decides, exactly as it does for ``\\n``.

    Country stamping caps the fragment at 256 characters and keeps the country
    suffix, so a character that the cap chops off is not in the published line
    and the link is published — and counted, because both sides run the same
    predicate on the stamped text.
    """
    config = _vless("8.8.8.8", "DE", fragment="a" * 260 + "\u2028" + "b" * 20)
    link = published_link(config)
    assert link is not None
    assert has_line_boundary(link) is False
    assert is_publishable(config) is True


# ---------------------------------------------------------------------------
# End to end: a full run must publish, not be invalidated by the injection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("boundary", _UNICODE_BOUNDARIES)
async def test_a_literal_line_boundary_is_dropped_and_the_batch_publishes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    boundary: str,
) -> None:
    """One injected link, one healthy link: the healthy one still publishes.

    The injected config is dropped by the writer and by the count, so the
    decoded line count matches the recorded one, the validator finds nothing to
    complain about, and the batch (subscription, split and run summary) is
    published. Before the fix the file held the link's second half as a line of
    its own, ``plan.paths`` was cleared, and nothing at all was published.
    """
    combined = tmp_path / "combined.txt"
    split = tmp_path / "blacklist.txt"
    status = tmp_path / "run-summary.json"
    runner = _make_runner(
        tmp_path,
        monkeypatch,
        combined=combined,
        split=split,
        status=status,
    )
    published = _capture_publish(runner, monkeypatch)
    _stub_configs(
        runner,
        monkeypatch,
        [
            _vless("8.8.8.8", "DE"),
            _vless("1.1.1.1", "DE", fragment=f"Berlin-01{boundary}-02"),
        ],
    )

    count = await runner.run(publish=True)

    assert count == 1
    assert runner._output_stats["combined"]["count"] == 1
    assert runner._output_stats["blacklist"]["count"] == 1
    for written in (combined, split):
        assert len(_config_lines(written)) == 1
        # Only the newlines the writer itself emitted: nothing injected.
        assert _boundaries_in(_decoded(written)) == {"\n"}
    assert published, "the run published nothing at all"
    assert _canonical_output_path(str(combined)) in _sent(published[0])
    assert any("run-summary" in path for path in published[0])


@pytest.mark.asyncio
@pytest.mark.parametrize(("encoded", "boundary"), _ENCODED_BOUNDARIES)
async def test_a_percent_encoded_line_boundary_publishes_as_one_line(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    encoded: str,
    boundary: str,
) -> None:
    """The reachable spelling is published, and as exactly one line.

    A source file carries ``%E2%80%A8``, which ``find_all_links`` does not cut;
    the parsed remark holds a real U+2028 while ``raw_link`` stays a single
    line. The file must therefore hold the link (dropping it would lose a
    working server over a display name), the line must not be split, and the
    count must still match so the batch publishes.
    """
    combined = tmp_path / "combined.txt"
    split = tmp_path / "blacklist.txt"
    status = tmp_path / "run-summary.json"
    runner = _make_runner(
        tmp_path,
        monkeypatch,
        combined=combined,
        split=split,
        status=status,
    )
    published = _capture_publish(runner, monkeypatch)
    _feed_source_text(
        runner,
        monkeypatch,
        _vless_link("8.8.8.8", f"Berlin-01{encoded}-02"),
    )
    parsed = _capture_liveness(runner, monkeypatch)

    count = await runner.run(publish=True)

    # The character really did reach the pipeline: decoded OUT of the fragment
    # into the remark, while the link the writers emit stays one line.
    assert count == 1
    assert [boundary in config.remark for config in parsed] == [True]
    assert [boundary in config.raw_link for config in parsed] == [False]
    lines = _config_lines(combined)
    assert len(lines) == 1
    assert encoded in lines[0]
    assert _boundaries_in(_decoded(combined)) == {"\n"}
    assert runner._output_stats["combined"]["count"] == 1
    assert published, "the run published nothing at all"
    assert _canonical_output_path(str(combined)) in _sent(published[0])


# ---------------------------------------------------------------------------
# End to end: publish -> fast-track reparse round trip
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_published_split_round_trips_through_the_fast_track(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whatever the writer publishes, a revalidation must get back unchanged.

    The fast-track reads the published split with ``str.splitlines()`` and feeds
    the lines to the real parse stage; the country it recovers is the one the
    writer stamped into the fragment, which is the only source of a country
    there. A link that had been split on a U+2028 came back as a link with no
    country label, and the country filter then dropped it — the subscription
    shrank on every hourly run.
    """
    combined = tmp_path / "combined.txt"
    split = tmp_path / "blacklist.txt"
    status = tmp_path / "run-summary.json"
    runner = _make_runner(
        tmp_path,
        monkeypatch,
        combined=combined,
        split=split,
        status=status,
    )
    published = _capture_publish(runner, monkeypatch)
    _feed_source_text(
        runner,
        monkeypatch,
        "\n".join(
            [
                _vless_link("8.8.8.8", "Berlin-01"),
                _vless_link("1.1.1.1", "Berlin-01%E2%80%A8-02"),
            ]
        ),
    )

    assert await runner.run(publish=True) == 2
    assert _boundaries_in(_decoded(split)) == {"\n"}

    # A second runner so the fast-track runs the REAL parse stage over what the
    # first one published (the first runner's parse stage is stubbed out).
    reparse = _make_runner(
        tmp_path,
        monkeypatch,
        combined=combined,
        split=split,
        status=status,
    )
    republished = _capture_publish(reparse, monkeypatch)
    revalidated = _capture_liveness(reparse, monkeypatch)

    count = await reparse.rerun_published(output_file=str(combined), publish=True)

    assert count == 2
    # Every revalidated config came back with the country the writer stamped
    # into the fragment — the only source of a country there. A link split on a
    # U+2028 came back with no label, and the country filter then dropped it.
    assert sorted(f"{cfg.address}:{cfg.port}" for cfg in revalidated) == [
        "1.1.1.1:443",
        "8.8.8.8:443",
    ]
    assert {cfg.country for cfg in revalidated} == {"DE"}
    assert republished, "the fast-track published nothing at all"
    assert _canonical_output_path(str(combined)) in _sent(republished[0])


# ---------------------------------------------------------------------------
# The degraded writer shares the same membership rule
# ---------------------------------------------------------------------------


def test_the_plain_fallback_never_writes_a_dead_or_injected_config(
    tmp_path: Path,
) -> None:
    """A dead config and a U+2028 link stay out; the count matches the file.

    The fallback used to ask :func:`~src.parsers.base.publish_gate` and nothing
    else, so it wrote ``is_alive=False`` configs and links carrying a line
    boundary — a way around the publication contract for the one writer that
    runs when the real one could not, and a count the run summary (which uses
    the strict predicate) could not agree with.
    """
    out = tmp_path / "fallback.txt"
    healthy = _vless("8.8.8.8", "DE")
    dead = _vless("1.1.1.1", "DE", is_alive=False)
    injected = _vless("9.9.9.9", "DE", fragment="Berlin-01\u2028-02")

    count = OutputWriter._write_plain_fallback([healthy, dead, injected], str(out))

    body = out.read_text(encoding="utf-8")
    assert count == 1
    assert len([line for line in body.splitlines() if line.strip()]) == count
    assert _boundaries_in(body) == {"\n"}
    assert dead.raw_link not in body
    assert injected.raw_link not in body
    # The line is the writer's own: country-stamped, exactly as the real writer
    # would have emitted it for this config.
    assert body.splitlines() == [published_link(healthy)]


def test_the_fallback_count_agrees_with_the_shared_predicate(
    tmp_path: Path,
) -> None:
    """Every refusal the shared predicate makes is the fallback's refusal."""
    configs = [
        _vless("8.8.8.8", "DE"),
        _vless("1.1.1.1", "DE", is_alive=False),
        _vless("9.9.9.9", "DE", fragment="Berlin-01\u2029-02"),
        _vless("4.4.4.4", "FR", network="h2", security="tls"),
    ]
    out = tmp_path / "fallback.txt"

    count = OutputWriter._write_plain_fallback(configs, str(out))

    assert count == sum(1 for config in configs if is_publishable(config)) == 1
    assert count == len(out.read_text(encoding="utf-8").splitlines())


# ---------------------------------------------------------------------------
# The Mihomo twin names proxies on the same rule
# ---------------------------------------------------------------------------


def test_a_remark_with_a_unicode_line_boundary_stays_one_yaml_line(
    tmp_path: Path,
) -> None:
    """PyYAML breaks on U+0085/U+2028/U+2029 too, so the name must not.

    The Clash writer replaced CR/LF and nothing else, so a remark carrying a
    Unicode boundary was emitted across two lines of the published document —
    and a NEL round-tripped as a space, so the name the user saw was not the
    name that had been published.
    """
    from src.aggregator.clash import write_clash_subscription

    out = tmp_path / "clash.yaml"
    # Distinct remarks on purpose: _name() disambiguates proxies that share a
    # name with a " #2" suffix, and all three of these collapse to the same base
    # once the boundary becomes a space. Distinct bases keep this test about the
    # boundary and not about the collision suffix.
    configs = [
        _vless("8.8.8.8", "DE", fragment="Berlin-01\u2028-02"),
        _vless("1.1.1.1", "DE", fragment="Berlin-03\u2029-04"),
        _vless("9.9.9.9", "DE", fragment="Berlin-05\x85-06"),
    ]

    count = write_clash_subscription(configs, str(out))

    document = out.read_text(encoding="utf-8")
    assert count == 3
    # The newlines are the document's own; a boundary inside a name would show
    # up as a boundary that is not one of them.
    assert _boundaries_in(document) == {"\n"}
    proxies = yaml.safe_load(document)["proxies"]
    # Every boundary became the single space PyYAML would have folded the name
    # across, and nothing else in the name changed.
    assert [proxy["name"] for proxy in proxies] == [
        "Berlin-01 -02",
        "Berlin-03 -04",
        "Berlin-05 -06",
    ]
    # The same three configs with boundary-free remarks, written for comparison:
    # a name that got folded onto a line of its own would make this document
    # longer than its twin, whatever the arithmetic.
    clean = tmp_path / "clean.yaml"
    write_clash_subscription(
        [
            _vless("8.8.8.8", "DE", fragment="Berlin-01 -02"),
            _vless("1.1.1.1", "DE", fragment="Berlin-03 -04"),
            _vless("9.9.9.9", "DE", fragment="Berlin-05 -06"),
        ],
        str(clean),
    )
    assert len(document.splitlines()) == len(
        clean.read_text(encoding="utf-8").splitlines()
    )


# ---------------------------------------------------------------------------
# One membership rule, spelled one way
# ---------------------------------------------------------------------------


def test_no_alias_forwards_the_publication_predicate() -> None:
    """No function in ``src/`` exists only to call the shared predicate.

    ``_is_countable`` was exactly that: a second spelling of ``is_publishable``
    in the write stage that no caller used. Every writer and every count now
    calls the predicate itself, so the two cannot drift — and a future alias
    fails here instead of quietly becoming the second rule.
    """
    root = Path(__file__).resolve().parents[1] / "src"
    offenders: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            body = [
                stmt
                for stmt in node.body
                if not (
                    isinstance(stmt, ast.Expr)
                    and isinstance(stmt.value, ast.Constant)
                    and isinstance(stmt.value.value, str)
                )
            ]
            if len(body) != 1 or not isinstance(body[0], ast.Return):
                continue
            call = body[0].value
            if not isinstance(call, ast.Call):
                continue
            name = call.func
            target = name.attr if isinstance(name, ast.Attribute) else name
            if isinstance(target, ast.Name) and target.id in {
                "is_publishable",
                "published_link",
            }:
                offenders.append(f"{path.name}:{node.lineno} {node.name}")
    assert not offenders, f"predicate aliases found: {offenders}"


def test_the_write_stage_exposes_no_count_alias() -> None:
    """The removed alias is gone for good, not merely unused."""
    from src.scheduler.stages import write as write_module

    assert not hasattr(write_module, "_is_countable")
    assert write_module.is_publishable is is_publishable
    assert write_module.published_link is published_link
