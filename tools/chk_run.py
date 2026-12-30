"""End-to-end PipelineRunner proof with mocked source fetch (network mocked).

Run it with ``--offline`` (what CI does) to get the hard guarantee: no name
resolution, no outbound connect, and no unexpected ``WARNING`` from ``src``.
See ``tools/_harness.py``.
"""

from __future__ import annotations

import asyncio
import base64
import json
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

# Two bootstraps, both explicit: the harness lives next to this script and
# `src` lives one level up. A test may load this module by path, where neither
# directory is on sys.path yet.
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from _harness import Session, build_parser, start_session

from src.scheduler.runner import PipelineRunner
from src.sources.manager import SourceManager, SourceResult


def _vmess_link() -> str:
    payload = json.dumps(
        {
            "v": "2",
            "ps": "DE-01",
            "add": "de.server.net",
            "port": "443",
            "id": "11111111-1111-4111-8111-111111111111",
            "aid": "0",
            "net": "tcp",
            "type": "none",
            "host": "",
            "path": "",
            "tls": "tls",
        },
        separators=(",", ":"),
    )
    return "vmess://" + base64.b64encode(payload.encode()).decode()


LINKS = [
    _vmess_link(),
    "vless://11111111-1111-4111-8111-111111111111@de.server.net:443#DE-02",
    "ss://YWVzLTI1Ni1nY206cGFzcw@fi.server.net:8388#FI-01",
]
CONTENT = "\n".join(LINKS) + "\n"


def _fake_fetch_all(self):
    async def _impl():
        return [
            SourceResult(
                source_name="mocked",
                files=[("proxies.txt", CONTENT)],
                list_type="mixed",
                default_country=None,
            )
        ]

    return _impl()


@contextmanager
def _mocked_source_fetch() -> Iterator[None]:
    """Replace ``SourceManager.fetch_all`` for the duration of one proof.

    Scoped, not a module-level assignment: importing this script (a test loads
    it by path) used to leave the class patched for the rest of the process, so
    every later ``fetch_all`` in the same interpreter returned this fixture
    instead of fetching. Under a serial run the damage was invisible — the
    importing test file sorts after ``test_sources_manager.py`` — and a parallel
    run put them in one worker and failed loudly.
    """
    original = SourceManager.fetch_all
    SourceManager.fetch_all = _fake_fetch_all  # type: ignore[method-assign]
    try:
        yield
    finally:
        SourceManager.fetch_all = original  # type: ignore[method-assign]


def main() -> int:
    args = build_parser(__doc__ or "").parse_args()
    session = start_session(args, "chk_run")
    try:
        ok = _check(session)
    except AssertionError as exc:
        print("FAILURE:", exc)
        ok = False
    return session.finish(ok)


def _check(session: Session) -> bool:
    # Inside the repo on purpose: strict settings validation resolves every
    # configured output path against the project root and REFUSES an absolute
    # path outside it ("path escapes base directory"), so a scratch dir under
    # the system temp made this proof fail at load_settings_strict before it
    # reached the pipeline. The harness removes it — including after a failure.
    tmp = session.scratch_dir("chk_run_")
    settings = tmp / "settings.yaml"
    sources = tmp / "sources.json"
    # Every history file is pointed into the scratch directory, not left at its
    # project-relative default: the runner saves both of them at the end of a
    # run (the health history is saved even with `health_history_enabled:
    # false`, which is only the read switch), so a proof that did not override
    # them wrote `output/health-history.json` and
    # `output/proxy-health-history.json` into the checkout on every invocation.
    settings.write_text(
        """
sources:
  max_concurrent_fetches: 2
validator:
  allowed_countries: []
  tcp_enabled: false
  tls_enabled: false
  xray_enabled: false
  max_configs_to_validate: 0
  proxy_pool:
    health:
      health_history_file: "%s"
quality:
  health_history_enabled: false
  health_history_file: "%s"
  min_consecutive_passes: 1
  drop_slow_configs: false
aggregator:
  max_configs_in_output: 500
publisher:
  output_file: "%s"
  clash_output_file: "%s"
  status_output_file: "%s"
  split_output_files: {}
  location_output_dir: "%s"
  min_publish_configs: 0
"""
        % (
            str(tmp / "proxy-health-history.json").replace("\\", "/"),
            str(tmp / "health-history.json").replace("\\", "/"),
            str(tmp / "subscription.txt").replace("\\", "/"),
            str(tmp / "subscription-clash.yaml").replace("\\", "/"),
            str(tmp / "run-summary.json").replace("\\", "/"),
            str(tmp / "locations").replace("\\", "/"),
        ),
        encoding="utf-8",
    )
    sources.write_text(json.dumps({"sources": []}), encoding="utf-8")

    runner = PipelineRunner(
        settings_path=str(settings),
        sources_path=str(sources),
    )

    # All validators are off in this fixture settings: fail-closed liveness
    # would mark everything dead (is_alive=False) and the proof would always
    # FAIL. Mock the liveness gate to alive so the script proves the
    # fetch->parse->aggregate->write->publish plumbing, not the probes.
    async def _fake_validate_by_list(configs_by_list, **_kwargs):
        for configs in configs_by_list.values():
            for cfg in configs:
                cfg.is_alive = True
        return dict(configs_by_list)

    runner._liveness.validate_by_list = _fake_validate_by_list  # type: ignore[method-assign]

    out = str(tmp / "subscription.txt")
    with _mocked_source_fetch():
        count = asyncio.run(runner.run(output_file=out, publish=False))

    produced = count
    sub_file = Path(out)
    written = sub_file.exists()
    decoded_links = 0
    decode_ok = False
    if written:
        raw = sub_file.read_text(encoding="utf-8").strip()
        try:
            text = base64.b64decode(raw).decode("utf-8")
            decoded_links = sum(1 for ln in text.splitlines() if "://" in ln)
            decode_ok = decoded_links >= 3
        except Exception:
            decode_ok = False

    print("=== PIPELINE RUNNER E2E ===")
    print("produced_count:", produced)
    print("subscription_written:", written)
    print("decoded_link_count:", decoded_links)
    print("decode_ok(>=3):", decode_ok)
    print("verdict:", "PASS" if produced >= 3 and written and decode_ok else "FAIL")
    return produced >= 3 and written and decode_ok


if __name__ == "__main__":
    sys.exit(main())
