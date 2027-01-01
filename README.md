# VPN Config Parser

<p align="center">
  <img src="https://img.shields.io/github/actions/workflow/status/Moonishe/vpnparser/ci.yml?branch=main&label=CI&logo=github" alt="CI">
  <img src="https://img.shields.io/github/actions/workflow/status/Moonishe/vpnparser/update.yml?branch=main&label=publish&logo=github" alt="Publish">
  <img src="https://img.shields.io/badge/python-%3E%3D3.11-blue?logo=python" alt="Python">
  <img src="https://img.shields.io/github/license/Moonishe/vpnparser" alt="License">
  <img src="https://img.shields.io/github/last-commit/Moonishe/vpnparser" alt="Last commit">
</p>

<p align="center">
  <!-- Redrawn from output/stats-history.json on every run. -->
  <img src="output/alive-trend.svg" alt="Alive configs trend">
</p>

Fetches public VPN proxy configurations from GitHub sources, parses supported
protocol links, filters & deduplicates them, runs liveness checks (TCP/TLS/Xray
L3 and sing-box L3 probes), then publishes Happ/v2ray-compatible base64
subscriptions.

---

## Pipeline

```
fetch -> parse -> garbage filter -> country filter -> dedup -> sort/sample
      -> liveness validation -> quality filters -> aggregate -> write
      -> publish (when requested)
```

1. **Fetch** -- downloads subscription files from configured GitHub repos and URLs.
2. **Parse** -- extracts proxy links (`vmess://`, `vless://`, `trojan://`, …), decodes base64 blobs.
3. **Garbage filter** -- drops malformed or obviously invalid configs.
4. **Country filter** -- keeps only allowed countries, applies per-list rules.
5. **Dedup** -- removes duplicates by `(protocol, address, port, credential
   hash)`; transport fields (ws path, SNI, REALITY pbk, ...) are hashed too,
   so two accounts or two endpoints on one `address:port` both survive. It runs
   AFTER the country filter on purpose: the key excludes the remark, which
   country detection reads, so deduping first could let an opaque duplicate
   displace the only country-eligible link.
6. **Sample** -- sorts and limits candidates for liveness validation.
7. **Validate** -- checks liveness and applies quality filters to the survivors.
8. **Aggregate** -- selects configs for each output with country balancing.
9. **Write** -- produces subscription files and a run summary.
10. **Publish** -- sends eligible outputs to the configured GitHub repository.

### Country detection

Country detection is offline and regex-only (`src/validators/country_filter.py`).
It reads the config remark first and the hostnames (`address`, `sni`, `host`) only
afterwards, and the two get **different rules** because they carry different
evidence: a remark is a label the operator wrote, a hostname is written by whoever
registered the domain.

**Remark** (free-form text):

| Signal | Examples | Verdict |
|--------|----------|---------|
| Flag emoji | `🇩🇪 Frankfurt` | DE |
| Code that is not an English word | `DE-01`, `JP server`, `SERVER [FI]` | that code |
| Code that IS an English word, behind a delimiter | `US-01`, `[ID]-07`, `server_US_01` | that code |
| The same code as prose | `CONTACT US.`, `SERVER ID`, `5TH FLOOR` | not a stamp |
| City / country name, any case | `frankfurt`, `россия`, `USA` | that country |
| Two-letter city abbreviation, delimiter-framed | `LA-01`, `[TX]` | US |

`ID` has one extra rule: directly after another word it is an identifier, not
Indonesia — `SERVER-ID-07` is not stamped, `[ID]-07` is.

**Hostname** (three tiers, first match wins, per field in the order
address → sni → host):

| Tier | Rule | Examples | Codes |
|------|------|----------|-------|
| 1. prefix | the code heads a label and is followed by `-`, `_`, a digit or a dot | `de01.vpn.com`, `nl-ams.vpn.net`, `media-se.com` | every supported code except `US` and the word-like set |
| 2. ordinal | the **whole label** is the code + `-`/`_` + 1-3 digits | `us-01.example.com` | `US` only |
| 3. complete label | the code **is** a whole DNS label (the ccTLD form) | `example.de`, `us.example.com`, `s5.db-link.in` | every supported code |

A digit-suffixed label is never a country on its own: `id2.host.net`, `it3.pop.net`,
`at5`, `es1` and `us1-node` are all instance numbering, and a wrong country silently
files a server into the wrong per-list output. The codes that read as English words
(`IN ID AT BE IT MY TH ES`) are therefore limited to tier 3 — that is what separates
the Indonesian ccTLD `s5.db-link.in` from the word `in-house`. `US` is the one
exception: ambiguous in prose, stamped in `us-01`.

A hostname match is a *weak* match, so the parse stage does **not** stamp it:
`LinkParser._needs_geoip` only freezes a remark-derived code, and leaves
hostname-derived ones to GeoIP, which can confirm or correct them. With GeoIP off,
or when the address cannot be resolved, the country filter applies the same
hostname rule itself, so a hostname stamp is deferred, never lost.

The shipped allowlists (`allowed_countries_by_list`) are unchanged, and every
code in them stays reachable through its own tier. The exhaustive matrix for all
of this — every supported code against every shape — is
`tests/test_country_matrix.py`.

### Network validation

GitHub Actions runners often cannot reach VPN servers directly, so the
validator can build a small SOCKS5 proxy pool from public proxy lists and
route checks through it:

| Check | What it proves |
|-------|---------------|
| TCP | Port is open |
| TLS | TLS handshake succeeds (uses SNI / Host from config) |
| Xray L3 | Full proxied HTTPS request through the VMess/VLESS/Trojan/Shadowsocks protocol |
| sing-box L3 | Full proxied HTTPS request through Hysteria2, TUIC, ShadowTLS or AnyTLS |

The standalone TLS stage uses `validator.tls_verify_certificates` as its
default: the shipped `false` accepts a completed handshake without checking the
certificate or hostname. Set it to `true` only when the source is expected to
present a certificate valid for the target. That knob covers the standalone
handshake only — it is not the L3 trust policy and cannot loosen it.

Every parser reads a link-level certificate-verification request —
`insecure=1` (also spelled `allow_insecure=1` or `allowinsecure=1`) and the
pins `pinSHA256` / `pin_sha256` / `pin-sha256` — for VMess, VLESS, Trojan,
Hysteria2, TUIC, ShadowTLS and AnyTLS, and one policy then decides what happens
(`INSECURE_L3_POLICY` in `src/parsers/base.py`):

- An explicit bypass is **unsupported by default**, for every protocol. The Xray
  and sing-box probes refuse the config (reported as "unsupported", dropped from the
  run under the shipped `xray_drop_unsupported: true`), and it is not written to
  either output twin: a `skip-cert-verify: true` Mihomo entry, or a raw link that
  still carries the flag, would hand subscribers a config this pipeline never
  checked. Switching the L3 stages off does not open that door.
- A **certificate pin** is the supported alternative. The Xray probe verifies the
  chain *and* the digest, the Clash twin publishes it as `fingerprint` with
  verification left on, and the raw link carries the pin. sing-box has no pinning
  option, so a pinned config is unsupported in the QUIC stage — a capability gap
  that fails closed, never a reason to relax verification.
- `validator.allow_insecure_tls` (`false` in every shipped configuration) is the
  one operator opt-in that accepts the bypass: the sing-box probe then dials such
  a peer *with* it, the Clash twin emits `skip-cert-verify: true`, the base64
  subscription keeps the link's own flag, and every occurrence is counted in
  `output/run-summary.json` (`tls_policy`) and shouted about in the log. It is a
  trust downgrade for every subscriber of the repository, so it is not a
  per-source or per-list knob and nothing turns it on implicitly. A pin always
  wins over the bypass, in both directions: a pinned config is verified by chain
  *and* digest even with the setting on, and is never published with
  verification relaxed.
  The **Xray** probe cannot honour it: Xray-core 26.x removed `allowInsecure`, so
  such a config gets **no verdict** from that stage (it is left unprobed, never
  marked dead and never counted as unsupported) rather than being dialed with
  verification on and judged on a handshake no subscriber will make.

Transports and TCP header obfuscations follow the same "only what we can
reproduce" rule (`src.parsers.base.transport_verdict`, applied by both twins and
by both probes):

| Link spelling | Meaning | Published |
|--------------|---------|-----------|
| `type=tcp`/`net=tcp`, `type=none` | plain TCP | yes |
| `type=tcp`/`net=tcp`, `type=http` / `headerType=http` | plain TCP with an HTTP/1.1 request as the first bytes | yes — Xray `tcpSettings.header`, Mihomo `network: http` + `http-opts` |
| `type=ws`, `grpc`, `httpupgrade`, `xhttp`/`splithttp` | the matching transport | yes (Mihomo support is per protocol, so one twin may skip what the other carries) |
| `type=http`/`net=http` | the **HTTP/2 transport** (the same thing as `h2`, *not* the header above) | no — the pinned Xray core removed H2 and no other stage can probe it, so the config is refused with that reason and withheld from both twins |
| a header obfuscation no writer implements (`wechat-video`, `srtp`, `dtls`, `wireguard`, …) | a different framing of the TCP stream | no — refused with the reason, never downgraded to plain TCP |
| an unknown transport (`kcp`, a typo) | — | no — the link is rejected at parse time with a logged reason |

The header field is part of the config identity, so two links that differ only
in it are two different endpoints and never collapse into one.

Each config is tried through multiple SOCKS5 proxies before being marked
unreachable. If too few proxies are found, the search widens across
candidate lists for several rounds. Production settings use **fail-closed**
mode: weak validation publishes fewer configs instead of putting unchecked
ones back into subscriptions.

#### Proxy pool and probe port lifecycle

A free SOCKS5 list is a consumable, so the pool is checked rather than trusted.
Every list gets a self-check that dials each free-pool entry once, and its
verdict is one of three things — **alive**, **dead** (pruned, and recorded in
`output/proxy-health-history.json` for the ban counter), or **uncheckable**
(the dial never happened: a malformed URL, an unimportable probe library).
An uncheckable entry is not a death: it leaves the pool for this run and is
neither banned nor recorded, because a configuration fault says nothing about
the proxy and a fresh list cannot fix it.

After the probes, a second self-check can discard a list's verdicts, but only
on a real collapse, in this order: nothing usable is left; only the operator's
`validator.proxy_url` is left (the self-check never dials it, so it cannot speak
for the pool); the probed pool is entirely gone (a rebuild's fresh entries are
not survivors of the pool the probes ran through); or the survivors are below
`min(min_proxies, <entries actually dialled>)`. That cap is what keeps a
one-to-three-proxy deployment working at the default ten-proxy floor, while an
established pool is still judged against the floor — and uncheckable entries
never shrink it. Counts, never completion order: the self-check answers in the
order its dials finish, and a slow proxy is not a death.

Each L3 probe child also owns a loopback SOCKS port reserved by this process. A
child that cannot be confirmed dead keeps its number **quarantined** (a later
probe binding it would read that child's answers as its own) and its verdict
becomes a NO verdict — retried next run, nothing recorded in the health
history. The quarantine is reclaimed rather than leaked: the oldest numbers are
re-proved by an exclusive bind on every reservation, and the set is capped, so
a long `--continuous` process cannot leak one port number per ambiguous kill —
at the cap a probe is refused a number instead of being handed an unknown one.
The full rules, the `output/run-summary.json` keys and the operator-visible log
lines are in [docs/OPERATIONS.md](docs/OPERATIONS.md#proxy-pool-lifecycle).

On Windows, the runner attempts to assign each Xray and sing-box probe child
to a Job Object. Closing its last handle terminates the assigned processes and
their descendants. The normal probe cleanup still runs if assignment fails.
See [interrupted runs](docs/OPERATIONS.md#interrupted-runs-and-orphan-probe-children-windows).

Full and fast-track runs write `output/proxy-health-history.json` locally.
GitHub Actions can restore it from the workflow cache. The local save re-reads
and merges the file under a cross-process lock. Each record carries a per-sample
evidence ID beside every latency, verdict and recent counter increment. When
both runs touch a record, the merge groups the samples by ID so a
probe they share is counted once, the other run's probes are kept, and the
result does not depend on which run saved last. The contract, and the
tie-break for records from before the ids existed, are in
[docs/OPERATIONS.md](docs/OPERATIONS.md#proxy-health-history).

### Output files

| File | Contents |
|------|----------|
| `output/subscription.txt` | Combined pool (country-balanced, ≤`aggregator.max_configs_in_output`) |
| `output/subscription-blacklist.txt` | Blacklist pool |
| `output/subscription-whitelist.txt` | Whitelist / restricted-network pool |
| `output/subscription-mix.txt` | Blacklist selections followed by whitelist selections, with duplicate keys removed. With a positive budget, the blacklist target is `max_total // 2` and the whitelist target is the remainder. |
| `output/subscription-clash.yaml` | Mihomo/Clash YAML twin of the combined pool. A **subscription payload**, not a standalone profile: it holds `proxies:` only (no `proxy-groups`, no `rules`), so a client consumes it as a `proxy-providers` entry — the file says so in its first lines |
| `output/locations/subscription-XX.txt` | Per-country subsets (≤50 per country) |
| `output/run-summary.json` | Validation metadata for Telegram notifications |
| `output/stats-history.json` | Per-run alive counts (capped history behind the trend badge and the Telegram diff-alert) |

---

## Sources

Sources are configured in [`config/sources.json`](config/sources.json).

Each source supports:

| Field | Description |
|-------|-------------|
| `type` | `url` (direct HTTPS file), `url-list` (index file listing further URLs), `subscription` (single file in a GitHub repo), `raw` (directory in a GitHub repo) |
| `list_type` | `blacklist`, `whitelist`, or `mixed` |
| `url` | Direct URL (for `url` and `url-list`) |
| `owner`, `repo`, `path`, `branch` | GitHub source location (for `subscription` / `raw`) |
| `default_country` | Fallback when country detection fails |
| `timeout` | Per-request timeout in seconds |
| `max_depth`, `include_files`, `exclude_files` | Directory crawl options (`raw`) |
| `max_files` | Cap on fetched files: crawl depth for `raw`, URLs taken from the index for `url-list` (default 200) |
| `max_concurrent_urls` | Parallel fetches of the URLs listed by a `url-list` index (default 10) |

### Fetch budgets

The shipped file sets `sources.max_concurrent_fetches: 10` and
`max_links_per_file: 20000`. The source manager also applies these effective
defaults and hard limits when the corresponding optional settings are absent:

| Budget | Effective default / limit |
|--------|---------------------------|
| One fetched URL | 12 MiB; at most 5 redirects; 2–60 seconds per request |
| One source | 16 MiB, 50,000 links, 200 files |
| One run | 128 MiB, 200,000 links, 1,000 files |
| Parse link limits | 20,000 links per file, 16,384 characters per link, 100,000 links and 64 MiB across the run |
| `raw` crawl | `max_depth` default 3, maximum 10; `max_files` maximum 1,000 |
| `url-list` | `max_concurrent_urls` default 10, maximum 50 |
| In-flight downloads | 12, derived from the memory budget and resolver limit |

A source or run that reaches a byte/link/file budget stops charging further
content; it is not an unlimited queue. The per-request timeout is also bounded
by a wall-clock budget of four times the request timeout. These are code
defaults and caps, not a promise that every upstream will return that much
data. A `url-list` source fetches an index file and then every URL inside it, so
the targets are chosen by a third party. Those fetches are SSRF-guarded and
size-capped -- see [SECURITY.md](SECURITY.md). All sources currently shipped
are `url` or `url-list`; none uses `owner`/`repo`.

### Included upstreams

Repo names below are the ones `config/sources.json` actually fetches; see
`enabled: true|false` there for the authoritative per-source flags.

- **igareck/vpn-configs-for-russia** -- Black + White lists (active)
- **luxxuria/harvester** -- `top_600.txt` and `speed_tested.txt` (both active)
- **flaafix/AetrisVPN-white-list-lite** -- active white list
- **BlastVPN/FreeVPN** -- active white list
- Disabled by default (stale/dead or superseded): V2RayRoot, sakha1370, jsxta, DarkRoyalty, kort0881 url-lists, hiztin, solovyov, and the four extra igareck variants (`…-2`, `…CIDR-RU-checked`, `…CIDR-RU-all`, `…SNI-RU-all`)
- SOCKS5 proxy pool (`validator.proxy_pool.sources` in `config/settings.yaml`): proxifly, proxyscrape, iplocate, TheSpeedX, monosans, hookzof, jetkai, ShiftyTR (VPSLab/gfpcom removed — slowed the sweep)

---

## Supported Protocols

| Protocol | Schemes | L3 validator | Clash YAML output |
|----------|---------|--------------|------------------|
| VMess | `vmess://` | Xray | Yes, for expressible transports |
| VLESS | `vless://` | Xray | Yes, for expressible transports |
| Trojan | `trojan://` | Xray | Yes, for expressible transports |
| Shadowsocks | `ss://` | Xray | Yes; non-TCP/plugin forms are omitted |
| Hysteria2 | `hysteria2://`, `hy2://` | sing-box | Yes |
| TUIC | `tuic://` | sing-box | Yes for v5 UUID/password links |
| ShadowTLS | `shadowtls://` | sing-box | No standalone Mihomo representation |
| AnyTLS | `anytls://` | sing-box | Yes |

WireGuard links and Hysteria v1 are not supported: they are not parsed,
probed, or published by this project. Base64 output can contain a parsed
ShadowTLS link even though the optional Clash YAML writer omits it.

---

## Setup

Use Python 3.11 or newer and pip 26.2 or newer. The minimum pip version is
enforced by the Makefile and CI so archive extraction and URL handling fixes
are present before dependencies are installed.

```bash
# Production dependencies
python -m pip install --upgrade "pip>=26.2"
python -m pip install .

# Reproducible development environment (hash-locked transitive dependencies)
python -m pip install --upgrade "pip>=26.2"
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip install --no-deps -e .

# Optional: pre-commit hooks
python -m pre_commit install
```

Regenerate the lock after changing `pyproject.toml` with `make lock` (or
`python -m piptools compile --resolver=backtracking --extra=dev
--all-build-deps --generate-hashes --allow-unsafe --no-strip-extras
--no-emit-index-url --output-file=requirements-dev.lock pyproject.toml`). The
checked-in lock includes the build requirements and hashes; it is not a
snapshot of whatever happens to be installed globally.

The resolver flags live in the Makefile only, and
[`.github/workflows/lock.yml`](.github/workflows/lock.yml) runs `make lock` on a
schedule, so the manual step is a backstop rather than the normal path. A
`pyproject.toml` floor the lock does not satisfy fails the test job with the
same command in the message.

### Environment

Local `.env` files are loaded automatically when `python-dotenv` is installed.

| Variable | Description |
|----------|-------------|
| `GITHUB_TOKEN` | GitHub API token (unauthenticated rate limits are tight) |
| `GITHUB_OWNER` | Repository owner for publishing |
| `GITHUB_REPO` | Repository name for publishing |
| `GITHUB_BRANCH`| Branch for publishing *and* for the raw links in the Telegram notification (default: `main`). Both readers use this one variable, so they cannot drift apart; `update.yml` passes the repository default branch |
| `LLM_API_KEY` | Key for the provider in `llm.provider` (DashScope Qwen); fallback parsing is off by default |
| `TELEGRAM_BOT_TOKEN` | Telegram bot token for notifications |
| `TELEGRAM_CHAT_ID` | Target chat ID for notifications |
| `VALIDATOR_PROXY` | Optional SOCKS5 proxy for validation |
| `XRAY_EXECUTABLE` | Xray-core binary for the L3 probe. Relative paths resolve from the project root, bare names from `PATH`. With `xray_required: true` and no binary the liveness stage drops everything |
| `XRAY_LOCATION_ASSET` | Directory with `geoip.dat`/`geosite.dat`, read by the Xray binary itself (optional) |
| `SINGBOX_EXECUTABLE` | sing-box binary for the QUIC probe (hysteria2/tuic — Xray cannot dial them). Same resolution rules as `XRAY_EXECUTABLE` |
| `TELEGRAM_BOT_AUTHOR` | Handle linked in the notification header (default: `@kyosui`) |
| `TELEGRAM_EDIT_REPORT` | `1` edits the recurring report. Update Configs sets `0` for a new message after a verified publication and `1` for diagnostics, unchanged runs and manual `report` refreshes. |
| `TELEGRAM_REPORT_MESSAGE_ID` | Optional initial message ID for the recurring report |
| `VPNPARSER_PROJECT_ROOT` | Explicit project-root override for an installed `vpnparser` launched outside the checkout; relative settings, sources, `.env` and output paths resolve from this root |

---

## Usage

```bash
# Run pipeline (fetch → validate → write, no publish)
python -m src.main --run

# Run and publish results
python -m src.main --run --publish

# Fast-track: re-validate the ALREADY PUBLISHED split files (minutes)
# and republish the survivors — what the hourly `41 * * * *` cron runs
python -m src.main --revalidate-published --publish

# Continuous mode (loops until interrupted, backoff on empty runs)
python -m src.main --run --continuous

# Send the Telegram report for the last run (CI calls this after publish);
# or let the pipeline itself notify (--notify works with --run/--revalidate-published)
python -m src.main --run --publish --notify
python -m src.notify.telegram --configs 50 --file output/subscription.txt

# Verbose mode
python -m src.main --run -v
```

The CLI uses exit `0` for a completed run, `2` when no pipeline action was
requested, `3` when publication failed after a successful run, `64` for an
invalid command-line invocation, and `130` for an interrupt. The full table is
in [docs/OPERATIONS.md](docs/OPERATIONS.md#exit-codes).

### Tests

```bash
python -m pytest -q -p no:cacheprovider
```

---

## Configuration

Key settings in [`config/settings.yaml`](config/settings.yaml)
(full list — every key is read by `src/`, see `test_every_setting_is_read_by_src`).
The **Shipped value** column is what the repository's `settings.yaml` sets; if
you delete a key, the code fallback may differ (e.g. `proxy_attempts_per_config`
falls back to 5, `max_configs_in_output` to 500, `xray_max_alive` to 0):

| Section | Key | Shipped value | Description |
|---------|-----|---------|-------------|
| `sources` | `max_concurrent_fetches` | `10` | Concurrent fetch limit |
| `validator` | `allowed_countries` | `[]` | Global country allowlist (empty = all); see "Country detection" above for how a code is read out of a remark or a hostname |
| `validator` | `allowed_countries_by_list` | `–` | Per-list country overrides (`blacklist` / `whitelist` / `mixed`); each list is filtered independently |
| `validator` | `whitelist_ru_ratio`, `whitelist_eu_countries` | `0.8` | RU/EU split in whitelist |
| `validator` | `max_configs_to_validate` | `0` | Cap on parsed configs (0 = unlimited) |
| `validator` | `tcp_enabled`, `tls_enabled`, `xray_enabled` | `true` | Liveness check toggles |
| `validator` | `tcp_timeout_seconds`, `tcp_concurrency` | `4`, `120` | TCP probe budget and parallelism |
| `validator` | `tcp_candidate_limit`, `tcp_search_rounds`, `tcp_max_alive` | `0`, `3`, `0` | TCP sweep scope (0 = unlimited / no early stop) |
| `validator` | `proxy_attempts_per_config`, `tls_proxy_attempts_per_config` | `3` | SOCKS5 proxy retries |
| `validator` | `tls_timeout_seconds`, `tls_concurrency` | `10`, `80` | TLS probe budget and parallelism |
| `validator` | `tls_per_config_timeout_seconds` | `90` | Hard ceiling for ONE config's whole TLS check, all proxy/SNI/address attempts included (0 = derive from `tls_timeout_seconds`); an exhausted ceiling records no verdict |
| `validator` | `tls_verify_certificates` | `false` | Standalone TLS handshake verifies the certificate and hostname when `true`; `false` checks only that the handshake completes. This key cannot loosen the L3 policy for link-level `insecure`/pins described above. |
| `validator` | `allow_insecure_tls` | `false` (unset) | The one opt-in that accepts a link asking to skip certificate verification. `false`: such a link is refused by the L3 probes and withheld from both output twins. `true`: Xray/sing-box dial it with the bypass and the twins publish it (`skip-cert-verify: true`), so every subscriber inherits that trust downgrade — counted in `run-summary.json` (`tls_policy`). A certificate pin always wins over the bypass. Never enabled in the shipped config. |
| `validator` | `xray_max_alive_by_list`, `xray_concurrency` | `100`, `24` | Xray probe limits |
| `validator` | `xray_required` | `true` | Drop everything when Xray cannot run (see `XRAY_EXECUTABLE`) |
| `validator` | `xray_timeout_seconds`, `xray_startup_timeout_seconds` | `15`, `5` | Per-URL and per-spawn timeouts |
| `validator` | `xray_attempts_per_config`, `xray_min_attempt_successes` | `3`, `2` | Attempts and successes before the verdict exists |
| `validator` | `xray_min_probe_successes` | `1` | Distinct probe targets that must answer before a config counts alive |
| `validator` | `xray_probe_via_proxies`, `xray_proxy_probe_count`, `xray_min_proxy_successes` | `true`, `8`, `0` | Dial through the SOCKS pool |
| `validator` | `xray_stage_budget_minutes` | `45` | Wall-clock budget per list shared by all Xray/sing-box passes (candidates arriving after it get no verdict and retry first) |
| `validator` | `xray_per_config_timeout_seconds` | `120` | Hard ceiling for ONE config's whole probe (0 = off) |
| `validator` | `verification_ttl_minutes` | `180` | Recently-passed configs get one fast re-probe instead of the full attempt set (0 = off). Needs `quality.health_history_enabled: true` — the window comes from the per-config history, so with the history off the TTL split silently does nothing |
| `validator` | `xray_require_distinct_outbound_ip` | `false` | Fail-closed when direct IP unknown |
| `validator` | `singbox_enabled`, `singbox_timeout_seconds`, `singbox_concurrency` | `true`, `15`, `10` | QUIC (hysteria2/tuic) L3 probe via sing-box |
| `validator` | `proxy_pool.enabled`, `proxy_pool.required` | `true`, `true` | Build a free SOCKS5 pool; fail-closed when empty |
| `validator` | `proxy_pool.min_proxies`, `proxy_pool.max_proxies` | `15`, `40` | Pool size bounds |
| `validator` | `min_alive_to_filter`, `fail_open_on_low_alive` | `10`, `false` | Low-live thresholds |
| `validator` | `geoip_enabled` | `true` | IP→country enrichment (offline `geoip_mmdb_file` first, `geoip_api_url` fallback) |
| `validator` | `geoip_requests_per_minute`, `geoip_max_lookups` | `40`, `300` | GeoIP rate limit and per-run lookup cap (extra configs keep `country=None`) |
| `aggregator` | `max_configs_in_output` | `100` | Cap for the combined output and default budget for the mix. `0` means unlimited. The strict settings schema rejects negative values. |
| `aggregator` | `max_per_country` | `200` | Per-country cap in the combined output |
| `publisher` | `output_file` | `output/subscription.txt` | Combined output path |
| `publisher` | `mix_blacklist_count`, `mix_whitelist_count` | `–` (code default) | Independent positive targets for the mix. Explicit targets can raise the total above the default budget. Without overrides, an odd capped budget gives the extra slot to the whitelist. In unlimited mode, each side without a positive override uses all eligible unique candidates. |
| `publisher` | `location_output_limit` | `50` | Cap per `output/locations/subscription-XX.txt` |
| `publisher` | `min_publish_configs` | `10` | Count floor: a run below it publishes metadata only. `0` disables the *count* floor only — an output holding no publishable config is still never published (except a retired per-country location file) |
| `quality` | `health_history_enabled`, `health_history_file` | `true` | Per-config/source health history (local-only state; restored via the workflow cache) |
| `quality` | `health_history_retention_days`, `health_history_max_records` | `30`, `20000` | History bounds: age window AND hard record cap (still-banned records exempt) |
| `quality` | `min_consecutive_passes`, `stability_min_alive` | `2`, `10` | Publish only configs alive this many runs in a row (relaxed before it empties a list) |
| `quality` | `source_min_checked`, `source_bad_alive_rate` | `20`, `0.02` | When a source counts as persistently bad |
| `quality` | `health_ban_min_alive` | `3` | Skip bans when Xray found this few alive |
| `llm` | `enabled` | `false` | Allows LLM fallback when the regex route yields no link with a registered parser scheme. Recognized subscription blobs follow their own path. |
| `llm` | `max_calls_per_run`, `max_calls_per_source` | `50`, `10` | Hard ceilings on paid LLM calls |

---

## GitHub Actions

[`.github/workflows/update.yml`](.github/workflows/update.yml) -- the pipeline:

- **Triggers:** full discovery run every 3 hours (`11 */3 * * *`), an hourly
  fast-track revalidation of the published set (`41 * * * *`, minutes instead
  of hours), and manual dispatch (inputs: `skip_publish`, `mode: full|fast`).
  No push trigger -- pushes are handled by `ci.yml`.
- The validation job installs the hash-locked `requirements-dev.lock`, runs
  the checks and tests, and builds a wheel with the lock's pinned build
  requirements. The wheel and the exact lock are uploaded together as the
  validated artifact.
- The publish job checks out the trusted default branch, installs only the
  runtime closure selected from that artifact (not the dev tools), and installs
  the wheel through a generated SHA-256 requirement. `contents: write` is
  granted only to this job; the validation job has read-only permissions.
- `skip_publish: true` runs the pipeline without `--publish`. It skips Telegram
  and all workflow cache saves, including automatic pip caching in both
  `setup-python` steps. Shared binary, database and history caches can still
  be restored. The pipeline writes its local outputs.
- Publishing uses one Git Data API batch for changed files and may follow it
  with a separate commit containing the final run summary.
- For publishing runs, `Verify output` checks local files and the combined
  count. After pipeline exit `0`, `Verify GitHub output` compares the paths
  confirmed in the final summary with their contents on the live GitHub branch.
  A failed GitHub check fails the job and adds a separate warning to Telegram.
- Exit `3` means that the pipeline reached publication and publication failed.
  The job fails and Telegram reports the recorded outcome, including any
  files already published. The GitHub check is skipped for exit `3`.
  CLI usage errors return exit `64`. See
  [docs/OPERATIONS.md](docs/OPERATIONS.md#exit-codes).

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) -- pull requests and
pushes to `main`:

- `lint` (ruff check + format), `typecheck` (`mypy src`), and `security`
  (bandit, pip-audit, trufflehog secret scan) use the same hash-locked
  `requirements-dev.lock` as the test job.
- `test` matrix: Python 3.11/3.12/3.13 on `ubuntu-latest` plus 3.13 on
  `windows-latest`. The suite runs under a coverage gate
  (`--cov-fail-under` in [`pyproject.toml`](pyproject.toml)), currently 97,
  so a branch that drops tests fails even when every test passes.
- `tools` matrix: `ubuntu-latest` and `windows-latest` run every functional
  proof under `tools/` with `--offline` on a fresh clone. That flag installs a
  block on name resolution and on every non-loopback connect, and turns any
  `WARNING` the proof did not deliberately provoke into a non-zero exit -- so a
  proof that quietly started depending on the network, or a fixture that stopped
  matching the budgets it configures, fails the job instead of printing noise.
  See [`tools/_harness.py`](tools/_harness.py). Run one locally with
  `python tools/e2e_run.py --offline` (add `--keep-fixtures` to inspect the
  output of a run that *passed*).
- `build` creates a non-editable wheel and runs its console entry point and
  project-root settings/sources/`.env` resolution from an external working
  directory, without making a network request.

[`.github/workflows/lock.yml`](.github/workflows/lock.yml) -- the lock refresh
dependabot cannot do:

- **Triggers:** weekly (`17 4 * * 1`) and manual dispatch. No push or pull
  request trigger.
- Dependabot raises the `>=` floors in `pyproject.toml` and cannot rebuild
  `requirements-dev.lock` (`.lock` is not a manifest it knows, and a
  `commands:` entry asking it to run pip-compile is rejected as an unknown
  command, failing the whole update run). This job runs `make lock` -- the same
  command the CI guard names in its error -- with the hash-locked toolchain,
  verifies the result with `pip install --require-hashes --dry-run
  --ignore-installed`, and opens or updates a pull request.
- It adds no new trust: the only actions it uses are the same SHA pins
  `ci.yml` already runs, and it authenticates with the built-in job token
  (`permissions: contents: write, pull-requests: write`, and read-only at the
  workflow level). No repository secret, no PAT, and the token is only ever
  passed to `gh` through the environment, never into a `run:` block.
- Its branch is advanced by replaying the new commit on top of the previous one,
  so the push is a plain fast-forward and no force push is needed.

---

## Notes

- Output files are base64-encoded subscriptions containing newline-separated
  raw proxy links.
- Each output starts with a harmless VMess watermark entry for client
  identification.
- Fetch failures are isolated per source -- one dead upstream does not fail
  the whole run.
- Blacklist output keeps only `DE`, `FI`, `NL`, `US`, `GB`, `FR`, `JP`, `CA`.
- Whitelist is capped by `aggregator.max_configs_in_output` (100) with an 80% RU / 20% EU split (`whitelist_ru_ratio: 0.8`).
- LLM fallback ([DashScope Qwen](https://dashscope.aliyun.com)) can extract
  links from pages where regex parsing fails. Disabled by default
  (`llm.enabled: false`); the key in `LLM_API_KEY` must match `llm.provider`.
- The offline GeoIP URL pinned by `config/settings.yaml` is
  `https://github.com/P3TERX/GeoLite.mmdb/releases/download/2026.09.22/GeoLite2-Country.mmdb`.
  Its SHA-256 and the workflow cache key are updated together.
- CI and the Makefile require `pip>=26.2`; dependency installation from the
  checked-in lock uses `--require-hashes`.
