"""E2E test run: real pipeline stages (fetch→parse→quality→aggregate→write),
liveness stubbed at the single runner seam (network dials cannot reach
127.0.0.1 through the SSRF guard by design). Exercises: base64+plain
subscriptions from two "sources", dedup across lists, country filter,
whitelist RU/EU balance, mix, clash yaml, per-location outputs, run-summary.

Run it with ``--offline`` (what CI does) to get the hard guarantee: no name
resolution, no outbound connect, and no unexpected ``WARNING`` from ``src``.
See ``tools/_harness.py``.

The fixture is sized to FILL every budget the aggregate stage computes
(``max_configs_in_output: 100`` with 60 RU + 40 EU whitelist candidates and a
6-config blacklist), which is what makes the run quiet: the whitelist balance
reaches its 60/40 quota with no shortfall to borrow for, and the mix reaches
both of its configured counts. A fixture that cannot fill the budget it
configures is not a smaller proof, it is a proof whose output is decided by the
shortfall warning instead of by the code under test.
"""

from __future__ import annotations

import asyncio
import base64
import json
import sys
from pathlib import Path

# Two bootstraps, both explicit: the harness lives next to this script and
# `src` lives one level up. A test may load this module by path, where neither
# directory is on sys.path yet.
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import yaml
from _harness import Session, build_parser, start_session

from src.scheduler.runner import PipelineRunner

UUID = "11111111-1111-4111-8111-111111111111"

#: Output budget. The whitelist fixture below is sized to fill it exactly:
#: ``whitelist_ru_ratio: 0.6`` of 100 is 60 RU / 40 EU.
MAX_CONFIGS = 100
RU_TARGET = 60
EU_TARGET = 40
#: Blacklist survivors after the in-list duplicate collapses.
BLACKLIST_COUNT = 6
#: Mix counts are set to what each list can actually contribute: the blacklist
#: whole, and the whitelist minus the entry the blacklist already took
#: (RU-02 is the cross-list pair), so neither side reports a shortfall.
MIX_BLACKLIST = BLACKLIST_COUNT
MIX_WHITELIST = RU_TARGET + EU_TARGET - 1


def vless(ip: str, port: int, remark: str, sni: str | None = "sni.myvds.net") -> str:
    q = f"?sni={sni}" if sni else ""
    return f"vless://{UUID}@{ip}:{port}{q}#{remark}"


def trojan(ip: str, port: int, remark: str) -> str:
    return f"trojan://trojanpass@{ip}:{port}?sni=sni.myvds.net#{remark}"


def ss(ip: str, port: int, remark: str) -> str:
    import base64 as b

    cred = b.b64encode(b"aes-256-gcm:secretpw").decode().rstrip("=")
    return f"ss://{cred}@{ip}:{port}#{remark}"


def vmess(ip: str, port: int, remark: str) -> str:
    obj = {
        "v": "2",
        "ps": remark,
        "add": ip,
        "port": str(port),
        "id": UUID,
        "aid": "0",
        "net": "ws",
        "host": "cdn.myvds.net",
        "path": "/ws",
        "tls": "tls",
    }
    return "vmess://" + base64.b64encode(json.dumps(obj).encode()).decode()


def _host(pool: int, index: int) -> str:
    """A distinct, publicly routable address for fixture link ``index``.

    NOT the RFC 5737 documentation ranges (198.51.100.0/24, 203.0.113.0/24,
    192.0.2.0/24): the pipeline's own parse-time guard
    (GarbageFilter -> is_blocked_literal) drops those as non-public, so a
    fixture built from them silently loses entries.
    """
    return f"45.9.{pool}.{index}"


def blacklist_links() -> list[str]:
    """Six distinct endpoints plus the in-list and cross-list duplicates."""
    return [
        vless("93.184.216.34", 443, "DE-01"),
        vless("93.184.216.34", 443, "DE-01-DUP"),  # same addr:port -> dedup
        trojan("104.21.7.7", 8443, "US-01"),
        ss("172.67.10.10", 8388, "US-02"),
        vmess("91.198.174.55", 2053, "US-03"),
        vless("104.21.99.99", 443, "FR-01"),
        # Cross-list dedup: same dedup_key as whitelist RU-02, different remark.
        trojan("141.98.6.1", 8443, "RU-02-DUP"),
    ]


def whitelist_links() -> list[str]:
    """60 RU + 40 EU, plus one in-list duplicate and one rejected country.

    The EU spread over four countries on purpose: the balance takes one server
    per country in repeated rounds, so a single-country fixture would exercise
    a different path than a real whitelist.
    """
    links = [
        vless(_host(148, 1), 443, "RU-01"),
        vless(_host(148, 1), 443, "RU-01-DUP"),  # in-list dup
    ]
    for index in range(1, RU_TARGET + 1):
        host = _host(148, index)
        # RU-02 is the whitelist half of the cross-list pair.
        if index == 2:
            links.append(trojan("141.98.6.1", 8443, "RU-02"))
        elif index % 3 == 0:
            links.append(ss(host, 8388, f"RU-{index:02d}"))
        elif index % 3 == 1:
            links.append(vless(host, 443, f"RU-{index:02d}"))
        else:
            links.append(trojan(host, 8443, f"RU-{index:02d}"))
    for pool, code in ((1, "DE"), (2, "FI"), (3, "NL"), (4, "FR")):
        for index in range(1, EU_TARGET // 4 + 1):
            host = _host(pool, index)
            if index % 3 == 0:
                links.append(ss(host, 8388, f"{code}-{index:02d}"))
            elif index % 3 == 1:
                links.append(vless(host, 443, f"{code}-{index:02d}"))
            else:
                links.append(trojan(host, 8443, f"{code}-{index:02d}"))
    # Out-of-set country for the country filter to reject.
    links.append(ss("104.21.77.77", 8388, "US-04"))
    return links


def _settings(tmp: Path) -> str:
    return f"""
sources:
  max_concurrent_fetches: 4
validator:
  allowed_countries_by_list:
    blacklist: []
    whitelist: [RU, DE, FI, NL, FR]
  whitelist_ru_ratio: 0.6
  whitelist_eu_countries: [DE, FI, NL, FR]
  tcp_enabled: false
  tls_enabled: false
  xray_enabled: false
  max_configs_to_validate: 0
  proxy_pool:
    health:
      health_history_file: {tmp / "proxy-health-history.json"}
aggregator:
  max_configs_in_output: {MAX_CONFIGS}
  max_per_country: 0
  sort_by: country
publisher:
  output_file: {tmp / "subscription.txt"}
  mix_output_file: {tmp / "subscription-mix.txt"}
  mix_blacklist_count: {MIX_BLACKLIST}
  mix_whitelist_count: {MIX_WHITELIST}
  split_output_files:
    blacklist: {tmp / "subscription-blacklist.txt"}
    whitelist: {tmp / "subscription-whitelist.txt"}
  status_output_file: {tmp / "run-summary.json"}
  location_outputs_enabled: true
  location_output_dir: {tmp / "locations"}
  location_output_limit: 50
  clash_output_file: {tmp / "subscription-clash.yaml"}
  min_publish_configs: 0
quality:
  health_history_enabled: false
  # Both history files are pointed into the scratch directory rather than left
  # at their project-relative defaults: the runner saves them at the end of a
  # run (the health history is saved even with `health_history_enabled: false`,
  # which is only the read switch), so a proof that did not override them wrote
  # into the checkout's output/ on every invocation. stats-history.json and
  # alive-trend.svg already follow `status_output_file`'s directory.
  health_history_file: {tmp / "health-history.json"}
llm:
  enabled: false
"""


def main() -> int:
    args = build_parser(__doc__ or "").parse_args()
    session = start_session(args, "e2e_run")
    try:
        ok = _check(session)
    except Exception as exc:
        print("FAILURE:", exc)
        ok = False
    return session.finish(ok)


def _check(session: Session) -> bool:
    # Inside the repo on purpose: strict settings validation resolves every
    # configured output path against the project root and refuses an absolute
    # path outside it ("path escapes base directory"), so a scratch dir in the
    # system temp aborted this proof at load_settings_strict, before any stage
    # ran. The harness removes it — including after a failure, which is what
    # used to leave `vpnparser-e2e-*` behind in the checkout.
    tmp = session.scratch_dir("vpnparser-e2e-")

    bl_links = blacklist_links()
    wl_links = whitelist_links()
    bl_text = base64.b64encode("\n".join(bl_links).encode()).decode()
    wl_text = "\n".join(wl_links)  # plain-text twin: exercises non-b64 path

    (tmp / "src_black.txt").write_text(bl_text, encoding="utf-8")
    (tmp / "src_white.txt").write_text(wl_text, encoding="utf-8")

    sources = {
        "sources": [
            {
                "name": "e2e-black",
                "type": "url",
                "url": f"file://{tmp / 'src_black.txt'}",
                "list_type": "blacklist",
                "enabled": True,
            },
            {
                "name": "e2e-white",
                "type": "url",
                "url": f"file://{tmp / 'src_white.txt'}",
                "list_type": "whitelist",
                "enabled": True,
            },
        ],
    }
    (tmp / "sources.json").write_text(json.dumps(sources), encoding="utf-8")
    (tmp / "settings.yaml").write_text(_settings(tmp), encoding="utf-8")

    combined = tmp / "subscription.txt"
    runner = PipelineRunner(
        settings_path=str(tmp / "settings.yaml"),
        sources_path=str(tmp / "sources.json"),
        github_token=None,
    )

    # Feed source files directly (all network fetch paths are guarded against
    # private addresses by design — localhost included). The files are the
    # same payload a real fetch would deliver.
    async def fake_fetch() -> list[object]:
        from types import SimpleNamespace

        return [
            SimpleNamespace(
                name="e2e-black",
                list_type="blacklist",
                files=[("src_black.txt", (tmp / "src_black.txt").read_text("utf-8"))],
                default_country=None,
                error=None,
            ),
            SimpleNamespace(
                name="e2e-white",
                list_type="whitelist",
                files=[("src_white.txt", (tmp / "src_white.txt").read_text("utf-8"))],
                default_country=None,
                error=None,
            ),
        ]

    runner._fetch_sources = fake_fetch  # type: ignore[method-assign]

    # Single seam: liveness requires real network dials (SSRF guard refuses
    # 127.0.0.1 both for source fetch and config probes — by design). Mark
    # configs alive deterministically; everything else runs for real.
    async def fake_validate(configs_by_list):
        # NOTE: _apply_quality_filters is sync here (delegates to QualityFilter);
        # data arrives as the dict of lists.
        lists_stats = {}
        for lst, configs in configs_by_list.items():
            for cfg in configs:
                cfg.is_alive = True
                # Every config gets the SAME latency. deduplicate() ranks a
                # duplicate by latency, so a per-list `20.0 + index` made the
                # surviving copy of a cross-list pair depend on where the
                # entry happened to sit in its own list — a fixture detail, not
                # a contract. With the ranking tied, the first-seen copy wins
                # and this proof asserts the rule (exactly one survives), not
                # which spelling it was.
                cfg.latency_ms = 20.0
            lists_stats[lst] = {"tcp_checked": len(configs), "tcp_alive": len(configs)}
        runner._context.liveness_stats["lists"] = lists_stats
        runner._context.liveness_stats["tcp_enabled"] = True
        runner._liveness_stats = runner._context.liveness_stats
        return configs_by_list

    runner._validate_liveness_by_list = fake_validate  # type: ignore[method-assign]

    asyncio.run(runner.run(output_file=str(combined), publish=False))

    ok = True

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal ok
        mark = "PASS" if cond else "FAIL"
        if not cond:
            ok = False
        print(f"  [{mark}] {name}{(' — ' + detail) if detail else ''}")

    print("== outputs")

    def decode_sub(p: Path) -> list[str]:
        raw = p.read_text(encoding="utf-8").strip()
        if "://" in raw:
            return [ln for ln in raw.splitlines() if "://" in ln]
        return [
            ln
            for ln in base64.b64decode(raw + "=" * (-len(raw) % 4))
            .decode()
            .splitlines()
            if "://" in ln
        ]

    def real(lines: list[str]) -> list[str]:
        """Drop the display-only watermark vmess (add=0.0.0.0)."""
        import base64 as _b64
        import json as _json

        out = []
        for ln in lines:
            if not ln.startswith("vmess://"):
                out.append(ln)
                continue
            try:
                payload = _b64.b64decode(
                    ln[8:] + "=" * (-len(ln[8:]) % 4),
                ).decode()
                if _json.loads(payload).get("add") == "0.0.0.0":
                    continue
            except Exception:  # noqa: S110 — a malformed vmess is not a watermark
                pass
            out.append(ln)
        return out

    def remark_of(line: str) -> str:
        return line.rsplit("#", maxsplit=1)[-1] if "#" in line else ""

    def remarks(lines: list[str]) -> set[str]:
        found: set[str] = set()
        for ln in lines:
            if "#" in ln:
                found.add(ln.split("#")[-1])
                continue
            if ln.startswith("vmess://"):
                try:
                    payload = base64.b64decode(
                        ln[8:] + "=" * (-len(ln[8:]) % 4),
                    ).decode()
                    found.add(str(json.loads(payload).get("ps", "")))
                except Exception:  # noqa: S110 — malformed vmess carries no remark
                    pass
        return found

    bl_out = real(decode_sub(tmp / "subscription-blacklist.txt"))
    wl_out = real(decode_sub(tmp / "subscription-whitelist.txt"))
    combined_out = real(decode_sub(combined))
    mix_out = real(decode_sub(tmp / "subscription-mix.txt"))

    # 7 blacklist links - 1 in-list dup = 6; 101 whitelist links - 1 in-list
    # dup - 1 out-of-set country = 100; combined dedups the cross-list pair
    # (105 candidates) down to the 100-config output cap; the mix takes the
    # blacklist whole plus the 99 whitelist entries the blacklist did not.
    check(
        "combined == output cap",
        len(combined_out) == MAX_CONFIGS,
        f"{len(combined_out)} configs",
    )
    check(f"blacklist == {BLACKLIST_COUNT}", len(bl_out) == BLACKLIST_COUNT)
    check(f"whitelist == {RU_TARGET + EU_TARGET}", len(wl_out) == RU_TARGET + EU_TARGET)
    check(
        f"mix == {MIX_BLACKLIST + MIX_WHITELIST}",
        len(mix_out) == MIX_BLACKLIST + MIX_WHITELIST,
    )
    # Cross-list dedup: the pair collapses to EXACTLY ONE entry. Which spelling
    # survives is deduplicate()'s ranking, not the source order, so the rule is
    # asserted and not the winner.
    pair = [ln for ln in combined_out if remark_of(ln) in {"RU-02", "RU-02-DUP"}]
    check(
        "cross-list dedup collapses to one link",
        len(pair) == 1,
        f"{len(pair)} RU-02 links in combined: {pair}",
    )
    check(
        "blacklist populated",
        len(bl_out) > 0,
        f"{len(bl_out)}: {sorted(remarks(bl_out))}",
    )
    wl_ru = sum(1 for ln in wl_out if remark_of(ln).startswith("RU"))
    check(
        "whitelist populated",
        len(wl_out) > 0,
        f"{len(wl_out)}: RU={wl_ru}",
    )
    check(
        "mix populated",
        len(mix_out) > 0,
        f"{len(mix_out)} ({MIX_BLACKLIST}+{MIX_WHITELIST})",
    )

    # Dedup: DE-01 dup and cross-list RU-01 dup must collapse.
    combined_remarks = remarks(combined_out)
    leftover = sorted(combined_remarks & {"DE-01-DUP", "RU-01-DUP"})
    check("duplicates collapsed", not leftover, f"dup remarks left: {leftover}")
    check("originals survive", {"DE-01", "RU-01"} <= combined_remarks)

    # Country filter on whitelist: only RU/DE/FI/NL/FR survive.
    wl_countries = {remark_of(ln)[:2] for ln in wl_out if remark_of(ln)}
    check(
        "whitelist country-filtered",
        wl_countries <= {"RU", "DE", "FI", "NL", "FR"},
        f"countries: {sorted(wl_countries)}",
    )

    # Whitelist balance: the 0.6 quota binds at exactly 60 RU / 40 EU, which is
    # only reachable because the fixture fills the budget it configures.
    ru = sum(1 for ln in wl_out if remark_of(ln).startswith("RU"))
    eu = len(wl_out) - ru
    check(
        "whitelist RU quota binds (60/40)",
        (ru, eu) == (RU_TARGET, EU_TARGET),
        f"RU {ru} vs EU {eu} (ratio target 0.6, budget {MAX_CONFIGS})",
    )

    # Clash yaml twin.
    clash = tmp / "subscription-clash.yaml"
    doc = yaml.safe_load(clash.read_text(encoding="utf-8"))
    proxies = doc.get("proxies") or []
    check(
        "clash twins combined",
        len(proxies) == len(combined_out),
        f"{len(proxies)} proxies",
    )
    types = {p.get("type") for p in proxies}
    check(
        "clash protocol spread",
        {"vless", "trojan", "ss", "vmess"} <= types,
        f"types: {sorted(types)}",
    )
    # next() with a default: a missing vmess entry used to raise StopIteration
    # and kill the script before it could print its own failure summary.
    vm = next((p for p in proxies if p.get("type") == "vmess"), {})
    check(
        "vmess ws-opts present",
        vm.get("network") == "ws" and "ws-opts" in vm,
        f"vmess proxy: {vm or 'MISSING from clash output'}",
    )

    # Locations.
    locations = sorted((tmp / "locations").glob("subscription-*.txt"))
    check("location outputs", len(locations) > 0, f"{[p.name for p in locations]}")

    # Run summary sanity.
    summary = json.loads((tmp / "run-summary.json").read_text(encoding="utf-8"))
    check("summary status ok", summary.get("status") == "ok", summary.get("status"))
    check(
        "summary validation recorded",
        summary.get("validation", {}).get("lists", {}).keys()
        >= {"blacklist", "whitelist"},
        str(list(summary.get("validation", {}).get("lists", {}).keys())),
    )
    check(
        "summary output counts match files",
        summary.get("outputs", {}).get("combined", {}).get("count")
        == len(combined_out),
        str(summary.get("outputs", {}).get("combined", {}).get("count")),
    )

    print("== RESULT:", "ALL PASS" if ok else "FAILURES PRESENT")
    return ok


if __name__ == "__main__":
    sys.exit(main())
