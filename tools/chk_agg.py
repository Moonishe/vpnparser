"""Functional check: aggregate configs and emit plain (base64) + clash (yaml).

Lives in ``tools/`` next to the other functional proofs. It used to sit in the
workspace root above the checkout, where it had no ``sys.path`` bootstrap and
therefore died with ``ModuleNotFoundError: src`` unless the project happened to
be installed editable first — the one file in this family that could not be run
from a fresh clone. ``tests/test_tooling_config.py`` now imports/compiles every
module under ``tools/`` so that class of breakage fails in CI instead.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

# Two bootstraps, both explicit: the harness lives next to this script and
# `src` lives one level up. A test may load this module by path, where neither
# directory is on sys.path yet.
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import yaml
from _harness import build_parser, start_session

from src.aggregator.clash import write_clash_subscription
from src.aggregator.output import write_subscription
from src.parsers.base import Config
from src.scheduler.context import PipelineContext
from src.scheduler.settings import Settings
from src.scheduler.stages.aggregate import Aggregator
from src.scheduler.stages.filter import DedupFilter


def _vmess_link(addr: str, cred: str, remark: str) -> str:
    """A REAL vmess link (base64 JSON body): a vless-shaped string under the
    vmess scheme used to sit here, which the vmess parser rejects outright."""
    payload = {
        "v": "2",
        "ps": remark,
        "add": addr,
        "port": "443",
        "id": cred,
        "aid": 0,
        "scy": "auto",
        "net": "tcp",
        "type": "none",
        "tls": "none",
    }
    return "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()


def make_cfg(proto, addr, port, cred, country, remark, raw):
    return Config(
        protocol=proto,
        address=addr,
        port=port,
        uuid_or_password=cred,
        country=country,
        remark=remark,
        raw_link=raw,
    )


def main() -> int:
    args = build_parser(__doc__ or "").parse_args()
    session = start_session(args, "chk_agg")
    try:
        _check(session.scratch_dir("chk_agg_"))
    except AssertionError as exc:
        print("FAILURE:", exc)
        return session.finish(False)
    return session.finish(True)


def _check(tmp: str) -> None:
    plain_file = os.path.join(tmp, "chk_agg_plain.txt")
    clash_file = os.path.join(tmp, "chk_agg_clash.yaml")

    # 5 configs across 2 countries (RU, DE); one duplicate to exercise dedup.
    configs = [
        make_cfg(
            "vless",
            "ru1.example.com",
            443,
            "uuid-ru1",
            "RU",
            "RU-1",
            "vless://uuid-ru1@ru1.example.com:443?type=tcp#RU-1",
        ),
        make_cfg(
            "vmess",
            "ru2.example.com",
            443,
            "22222222-2222-4222-8222-222222222222",
            "RU",
            "RU-2",
            _vmess_link(
                "ru2.example.com", "22222222-2222-4222-8222-222222222222", "RU-2"
            ),
        ),
        make_cfg(
            "trojan",
            "ru3.example.com",
            443,
            "pw-ru3",
            "RU",
            "RU-3",
            "trojan://pw-ru3@ru3.example.com:443#RU-3",
        ),
        make_cfg(
            "vless",
            "de1.example.com",
            443,
            "uuid-de1",
            "DE",
            "DE-1",
            "vless://uuid-de1@de1.example.com:443?type=ws#DE-1",
        ),
        make_cfg(
            "vless",
            "ru1.example.com",
            443,
            "uuid-ru1",
            "RU",
            "RU-1-dup",
            "vless://uuid-ru1@ru1.example.com:443?type=tcp#RU-1-dup",
        ),
    ]

    # Dedup filter (aggregate stage core)
    deduped = DedupFilter.dedup_only(configs)
    assert len(deduped) == 4, f"dedup expected 4 got {len(deduped)}"

    # Aggregator stage (country-balanced limit). The generic run(state)
    # form is not part of this stage's contract (PipelineStage.run raises
    # NotImplementedError) — the runner calls the explicit methods.
    settings = Settings({"aggregator": {"max_configs_in_output": 500}})
    ctx = PipelineContext(settings=settings, github_token=None, sources_path=".")
    agg = Aggregator(ctx)
    aggregated = agg._sort_and_limit(deduped)

    # Plain base64 output
    write_subscription(aggregated, plain_file, fmt="base64")
    with open(plain_file, encoding="utf-8") as fh:
        b64 = fh.read()
    decoded = base64.b64decode(b64).decode("utf-8")
    lines = [ln for ln in decoded.splitlines() if ln]
    assert lines[0].startswith("vmess://"), "first line must be watermark"
    assert len(lines) == 5, f"expected 5 lines got {len(lines)}"
    assert all(ln.startswith(("vless://", "vmess://", "trojan://")) for ln in lines[1:])

    # Clash yaml output
    clash_count = write_clash_subscription(aggregated, clash_file)
    with open(clash_file, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    assert "proxies" in doc, "clash yaml missing 'proxies'"
    assert isinstance(doc["proxies"], list)
    assert clash_count == len(doc["proxies"]) == 4, (
        f"clash proxy count mismatch {clash_count} vs {len(doc['proxies'])}"
    )

    print("VERDICT: PASS")
    print(f"deduped={len(deduped)} aggregated={len(aggregated)}")
    print(
        f"plain lines (incl watermark)={len(lines)} "
        f"countries={{RU:{sum(1 for c in aggregated if c.country == 'RU')},"
        f"DE:{sum(1 for c in aggregated if c.country == 'DE')}}}"
    )
    print(f"clash proxies={clash_count}")
    print(f"plain_file={plain_file} (scratch, removed on exit)")
    print(f"clash_file={clash_file} (scratch, removed on exit)")


if __name__ == "__main__":
    sys.exit(main())
