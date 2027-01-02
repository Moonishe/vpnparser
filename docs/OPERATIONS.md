# VPN Config Parser -- Operations Runbook

## Daily checks

1. Verify the latest `Update Configs` workflow run is green.
2. Check `output/run-summary.json` (top-level keys: `status`, `outputs`, `validation`):
   ```bash
   jq '.status' output/run-summary.json                      # "ok" on a healthy run
   jq '.outputs.combined.count' output/run-summary.json      # configs in subscription.txt
   jq '.outputs | map_values(.count)' output/run-summary.json
   jq '.validation.lists | map_values(.output_after_xray)' output/run-summary.json
   # When Xray is disabled, the xray_* counters stay 0 by design — read the
   # branch that actually ran instead:
   jq '.validation.lists | map_values({tcp: .tcp_alive, tls: .tls_alive})' output/run-summary.json
   jq '.continuity | map_values({previous: .previous_count, age: .age_minutes, stale: .stale, held: .drop_held})' output/run-summary.json
   jq '.validation.lists | map_values({no_verdict: .xray_no_verdict, reasons: .xray_no_verdict_reasons})' output/run-summary.json
   ```
   - Held files (`publish.withheld`, `continuity.*.drop_held`) are intentional:
     metadata-only runs keep the previously published subscription until two
     comparable conclusive runs confirm the drop.
   - `*_no_verdict_reasons` explains the unprobed remainder; `budget_full`
     means the alive or stage budget was exhausted, not that tunnels died.
   - `.outputs.combined.count` > 0
   - `.validation.lists.<list>.xray_alive` / `.output_after_xray` reasonable for
     the list when `validator.xray_enabled: true`; with Xray off, judge by
     `.tcp_alive` / `.output_after_tcp` (or `.tls_alive` /
     `.output_after_tls` when `tls_enabled` ran) — not by `xray_alive`
     (always 0 in that mode); per-source counters are `.validation.lists.<list>.sources.<source>`
     with `checked`/`alive`
   - No source banned > 1 run in a row
   - `output/health-history.json` and `output/proxy-health-history.json` are
     local-only state, restored via the workflow cache (never published):
     a missing file on a fresh runner is normal, not data loss.
3. Review the Telegram notification, if enabled, for the publish outcome and
   counts. A `skip_publish: true` dispatch writes local outputs and skips
   publication, Telegram, and the workflow's publish checks. It disables the
   six explicit cache saves and automatic pip caching in both `setup-python`
   steps. Shared binary, database and history caches can still be restored.

## Pipeline order

The run is strictly staged, and two orderings are load-bearing rather than
incidental:

```
fetch -> parse -> garbage filter -> COUNTRY filter -> dedup -> sort/sample
      -> liveness validation -> quality filters -> aggregate -> write
      -> publish (when requested)
```

- The **country filter runs before dedup**. `dedup_key` deliberately keeps
  `remark` out of the key (the same link from several sources must collapse),
  while country detection reads the remark. With dedup first, the survivor was
  whichever copy arrived first; an opaque copy then failed the country filter
  and the only country-eligible link for that endpoint was lost.
- **Dedup runs before the sampling cap**, otherwise the budget is spent on
  duplicates and the pool sent to validation can fall far below
  `max_configs_to_validate`.

Both are pinned by tests: `tests/test_audit_2026_09_regressions.py::test_country_filter_runs_before_dedup`
and the `TestPreprocess` cases in `tests/test_stage_filter.py`. `CHANGELOG.md`
may describe the *old* order when it narrates one of these bugs; the order
above is the current one.

## Proxy health history

`output/proxy-health-history.json` is written by every run (full *and* fast
track) and restored from the Actions cache by the next one, so two runs
routinely hold their own copy of the same file. The read-modify-write in
`ProxyHealthHistory.save()` therefore runs under the same cross-process
`history_file_lock` the config health history uses, re-reads the file *inside*
the lock, merges it, prunes, and only then writes atomically.

A record the concurrent run also touched is NOT resolved by last-writer-wins —
that silently dropped the other run's probes. Each record carries:

| field | meaning |
| --- | --- |
| `revision`, `updated_at` | per-record mutation counter and clock, bumped on every `record()` |
| `sample_ids` | one id per entry of `latency_ms` |
| `verdict_ids` | one id per entry of `recent_results` |
| `counted_ids` / `counted_alive` | the last 32 counter increments, and whether each was a success |

An id is `<nanosecond timestamp>-<run id>-<sequence>`: unique across processes,
and sortable, so the merged record is ordered by id alone. Merging unions the
two copies' evidence by id — a sample they share is counted once, a sample only
one side holds is kept (that is the concurrent increment), and the outcome does
not depend on which writer saved first. `consecutive_failures` is a state, not a
total: the copy that saw the newest verdict owns it.

A record from before these fields existed (an older cache, or a hand-edited
file) cannot be unioned, so it merges by the documented tie-break
`(last_seen, updated_at, revision)`: the fresher record wins whole, the
in-memory copy on an exact tie. That never lets older evidence overwrite newer
evidence, but it can drop the loser's counters for that one save — the record
becomes id-aware again as soon as either copy probes the proxy, which is
deterministic: the inherited window samples get position-derived ids that two
writers mint identically, so they are still counted once.

### The ledger cap and the counters

The ledger is capped at 32 ids per record, which bounds the file. It is a
sliding **suffix** of that record's own attempt history: every probe appends one
id and one attempt, and both are cut from the front together. So a record with
more than 32 attempts cannot name all of them, and "the other copy holds an id
mine does not" is ambiguous on its own — it is either a concurrent increment
this copy never saw, or an attempt this copy already counted and then lost from
its window.

The merge resolves that with the ledger's **reach**, `attempts - len(counted_ids)`
(`_ledger_reach` in `src/validators/proxy_health.py`): both ledgers are suffixes
of one shared history, so they are positionally comparable. The larger total is
the base, and only the other copy's ids at or above the base's reach are added;
below it, an id is one the base has already counted and is skipped. Reading
absence as "never counted" instead is what made `attempts` and `successes` creep
upward on every save of a hot proxy (over 32 attempts) and compound across runs,
corrupting the ban ladder and success rate they feed.

The residual bound is deliberate and small: when one fork is more than 32 probes
deeper than the base's window, an increment in that gap is **not** added. That is
a bounded under-count, recoverable on the next run, and it is the safe direction
— the alternative is double counting. If you see `attempts` on a single hot
proxy running slightly *ahead* of the number of probes you can account for, that
is this bound. A record whose `counted_ids` is longer than its `attempts` (only
reachable by hand-editing) is refused whole and merges by the tie-break.

## Country detection

The country filter decides what the output files contain, so its rule is
documented rather than emergent. The table lives in `README.md`
("Country detection") and next to the regexes in
`src/validators/country_filter.py`; this is what to check when a server lands
in the wrong per-list file or disappears from a list.

The short version:

* A **remark** is operator text. A 2-letter code counts when it is not an
  English word, or when a word-like code (`US IN ID AT BE IT MY TH ES`) is
  followed by a structural delimiter (`US-01`, `[ID]-07`, `server_US_01`).
  `CONTACT US.` and `SERVER-ID-07` are not stamps. `ID` after another word is
  an identifier, not Indonesia.
* A **hostname** is registrar text and clears a higher bar, in three tiers: a
  `code` prefix followed by `-`/`_`/digit/dot, the whole-label ordinal token
  `us-01` (US only), or a **complete DNS label** (every code, the ccTLD form).
  A digit-suffixed label is never a stamp by itself — `id2`, `it3`, `at5`,
  `es1` and `us1-node` are instance numbering.
* A hostname match is weak evidence, so the parse stage does not stamp it.
  `LinkParser._needs_geoip` freezes only a remark-derived code and leaves
  hostname-derived ones for GeoIP (`validator.geoip_enabled`), which can
  correct them. Turning GeoIP off therefore changes *where* a hostname stamp
  is applied, never whether it is applied: the country filter repeats the same
  rule for whatever GeoIP left unknown. The cost is a larger GeoIP input
  (measured on a 5402-config corpus: +251 configs, all of them hostname-only
  matches that used to be frozen at parse time) — free on the offline mmdb
  backend, and the API path stays capped by `validator.geoip_max_lookups`.

Adding a country means appending it to `_SUPPORTED_CODES` **and** adding entries
to the relevant detection dicts. It joins `_HOST_PREFIX_CODES` automatically;
only a code that reads as an English word has to be filed by hand under
`_HOST_WORD_CODES` or `_HOST_ORDINAL_CODES`. The module raises at import if a
tier names a code outside the supported set, and `tests/test_country_matrix.py`
fails until its per-code matrix covers the new code.

## Reproducible environments

CI and the update workflow use the checked-in `requirements-dev.lock`. It is
compiled from the runtime dependencies, the `dev` extra, and the build-system
requirements, with hashes for the resolved artifacts. The lock is the dependency
contract; a globally installed package is not an input to CI.

Install `pip>=26.2` before resolving or installing the lock. CI uses
`--require-hashes`; the publish job uses the same lock as a hash-checked
constraint source and installs only the wheel's runtime closure. It does not
install test, lint, audit or hook tools in the write/publish job.

To update dependencies, change `pyproject.toml`, run `make lock` with
`pip-tools`, and review the resulting diff before using it in automation. Do
not hand-edit a version without regenerating the hashes.

## Exit codes

`python -m src.main` (and therefore the `Run pipeline` step) returns:

| Code | Meaning | Action |
|------|---------|--------|
| `0` | Run finished; publish either succeeded or was not requested | none |
| `1` | Pipeline crashed, or `PipelineRunner` could not be imported | a scrubbed one-line error is in the step log — no traceback is logged for pipeline crashes (tokens/URLs are stripped before logging); import failures DO print the full traceback |
| `2` | No pipeline action requested (no `--run`/`--revalidate-published`, or `--publish` without one) | fix the command |
| `3` | Publication failed or the final run summary could not be synced after the batch landed | check the published and failed paths in the local summary |
| `64` | Invalid command-line syntax rejected by `argparse` | fix the command; `--help` remains exit `0` |
| `130` | Interrupted (Ctrl-C) | none |

Exit `64` is reserved for command-line parse errors. A syntactically valid
command that omits a pipeline action still returns `2`; do not treat the two
as interchangeable when diagnosing automation.

### Exit 3 — publication or final summary sync failed

The local `output/` files have been written. If the batch failed, subscribers
may still receive files from the previous run. If the batch landed and the
follow-up failed, the subscription files in `publish.published` may already be
live while the remote summary is stale. The `Fail on publish or verification
error` step marks the job failed before the Telegram step.

When Telegram is enabled and both credentials are configured, Update attempts
notification after exit `3` if the local summary is available. It uses the
publish outcome in `output/run-summary.json` and indicates when files were
already published before the failure. The same publishing-mode step runs after
exit `0`, including unchanged and metadata-only runs. Missing credentials or
`telegram.enabled: false` are successful skips. An attempted delivery that
fails makes the step fail. A dispatch with `skip_publish: true` sends no
notification.

After a successful publication and both verification steps, the workflow sends
a new Telegram message with the UTC timestamp, combined count and subscription
links. The count excludes watermarks. See the `action=send` log entry for the
new message ID. This does not replace the cached recurring report ID.
Unchanged runs, diagnostics and manual `report` runs use the recurring report.
Set the repository variable `TELEGRAM_REPORT_MESSAGE_ID` to adopt an existing
message sent by the bot in the configured chat or to seed the ID after cache
expiry. When the stored message has been deleted, the bot posts a replacement.
Update the repository variable if it still points to the deleted message.
Transient delivery errors fail the step without creating a follow-up post.
Use **Update Configs → Run workflow → report** on the default branch to refresh
Telegram from the published files without revalidating or republishing them.

1. Check the local count in `Verify output`, then read `publish.published` and
   `publish.failed_paths` in the final local summary. Use
   `git log -1 --format=%cI -- output/subscription.txt`
   on the configured publish branch to check when the combined output changed.
2. Find the publisher error in the `Run pipeline` step log -- usually one of:
   - expired/insufficient `GITHUB_TOKEN` (401/403),
   - `409` conflict because another run committed in between,
   - rate limit exhausted,
   - an unexpected 3xx from the API (301/302/307/308). The publisher never
     follows a redirect, so it refuses the response instead of reading the
     redirect target as metadata; that is deliberate, not a transient error.
3. Re-running is safe: the pipeline is idempotent, it rewrites the same files
   and republishes them. Re-run the workflow (`Run workflow`) once the cause is
   fixed.
4. If publishing keeps failing, run `python -m src.main --run` (no `--publish`)
   locally to keep artifacts fresh and publish manually from the local `output/`.

## When pipeline publishes 0 configs

An empty run never wipes the subscription. The watermark-only placeholders are
written locally (the "Verify output" CI step and local tooling read them) but
NONE of them is published — only publishable metadata, such as
`run-summary.json` and `stats-history.json`, goes out. The previous live files
stay untouched in the repository. This is unconditional: it does not depend on
`publisher.min_publish_configs` (default 10), whose only job is the *count*
floor for runs that do produce configs. A red "Verify output" CI step after
such a run means the run was empty, not that the published subscription was
destroyed; the step now fails on a 0-config run even with
`min_publish_configs: 0`, which is the point: nothing was published, so
subscribers are on the previous subscription and the job must not go green.

Every withheld artifact is named in the run summary:

```bash
jq '.status, .publish.state, .publish.withheld' output/run-summary.json
```

Two keys report withholding and they answer different questions:
`publish.withheld` names every artifact that did NOT go out for ANY reason
(empty placeholder, count floor, plain-text fallback), while
`publish_floor_applied` names only the artifacts the numeric *count* floor
dropped. A `publish.state` of `metadata_only` with a non-empty
`publish.withheld` is the expected shape of an empty run. It is a SUCCESS
(exit 0) — withholding is not a failure — so a red job here is the
verification step, not the publish.

1. Open `output/run-summary.json` and read `status` and failure reasons.
2. Check the `Run pipeline` step log in GitHub Actions (the pipeline logs to
   stdout only — there is no `pipeline.log` file) for:
   - Proxy pool empty (no free SOCKS5 proxies survived self-check)
   - Xray failures (binary missing, timeout, unsupported configs)
   - All sources dead (fetch failures)
3. The repository keeps serving the last healthy subscription until a run
   with real content publishes; no rollback is needed for the empty run
   itself. Roll back only if a *published bad* set needs undoing -- see
   [Rolling back a bad publish](#rolling-back-a-bad-publish).
4. If zero output persists > 2 runs, disable automatic publish and investigate manually:
   ```bash
   python -m src.main --run -v
   ```

An empty output can also mean a **negative cap** in `config/settings.yaml`. `0`
is the documented "unlimited" spelling for `aggregator.max_configs_in_output`,
`aggregator.max_per_country` and `validator.max_configs_to_validate`; a
negative value used to behave like `0` and switched the cap OFF (publishing
everything). It is now rejected outright by the strict settings schema, and
every reader of these caps fails closed on a negative value — so a `-1` yields
an empty output and the same "nothing published, previous files kept" behaviour
described above. If a run suddenly publishes nothing after a config edit, look
for a negative cap before looking at the network.

The same "nothing published" outcome has a second cause worth ruling out: a
run that *did* have configs, whose dedup / sort / country-balance stage failed
closed (those stages return an empty result rather than the input on error) or
whose configs were all withheld by the publication gate. The combined output is
then a watermark-only file that is NOT byte-empty, so it is withheld by
reading the file back — `publish.withheld` naming `output/subscription.txt`
on a run that logged a real config count is the signature of that case. Look
for the stage's own error in the log before blaming the network.

## Publication continuity, reserve, and no-verdict diagnostics

`publisher.history_hours` (default `48`, `0` disables the reserve) and
`publisher.stale_after_hours` (default `6`) control the bounded read-only
history of previously published split files in Git. The publishing job uses
`fetch-depth: 160` so the first-parent history covers the reserve window.
The reserve is loaded from the checked-out commit, never from the Actions link
cache, and is limited to 48 hours, eight revisions, 200 links per split and
2 MiB blobs; shallow boundaries and future timestamps are not used as age
evidence. It is replayed through the normal parse and validation pipeline on
full runs only, and only while `xray_enabled`, `xray_required`,
`xray_drop_unsupported` are true and `fail_open_on_low_alive` is false.
Reserve candidates enter as synthetic `published-history-*` sources, so they
share the strict liveness and quality checks but do not create source-health
records or source bans. Raw links never go into `run-summary.json`.

`run-summary.json` gains a `continuity` object keyed by output role with
`file`, `previous_count`, `previous_at`, `stale_hours`, `reserve_candidates`,
`updated_this_run`, `published_at`, `age_minutes`, `stale`, `age_known`,
`drop_held`, `confirmable`, `drop_confirmed` and `recent_counts`. After
publication, changed subscription files are marked fresh; unchanged or
withheld files keep the age of their last commit, and a file older than
`stale_after_hours` is logged and flagged in Telegram (both as a notice under
its normal line and inside the held-file text).

A drop of more than half against the previous published count for the same
file is held: only metadata is published, and the previous subscription stays
live. Holding repeats until two comparable, conclusive runs for that same file
agree (the same `previous_count` and `previous_at`, with the new run not
another >50% drop); the validation source must not be fail-open, `no_proxies`
or entirely no-verdict. `publish.withheld` names the held paths and
`publish.state` is `metadata_only` when only metadata changed. A `Mix` file kept
from a previous run is never shown as `Mix 0/48`.

No-verdict outcomes are reported separately from checked/dead configs:
`.validation.lists.<list>.xray_no_verdict` and `singbox_no_verdict` are the
unprobed remainder, and `xray_no_verdict_reasons` / `singbox_no_verdict_reasons`
count causes (`timeout`, `dns`, `port`, `startup`, `process_exited`,
`process_cleanup`, `budget`, `budget_full`, `unsupported`, `malformed_proxy`,
`proxy_identity`, `address_filtered`, `early_stop`, `cancelled`, `exception`,
`unknown`). Attempt diagnostics are stored alongside them:
`{xray,singbox}_attempts`, `*_attempt_results`, and
`*_recovered_after_inconclusive`. Transient reasons (`timeout`, `dns`, `port`,
`startup`, `process_exited`, `process_cleanup`) are retried only within the
existing attempts, per-config ceiling and stage deadline, rotating the proxy;
a timeout also switches the transfer download to its fallback server, updates
`pinned_offset` and spends the dead-attempt allowance. Non-retryable causes
produce an immediate no-verdict. `report.py` prints the total no-verdict count
and its top causes under the validation line, while Telegram never counts
no-verdict as alive or as proof of a dead endpoint.

The publication GitHub API preflight retries failed DNS lookups up to four
times with a 0.5 s delay; a resolved private address remains terminal and a
persistent DNS failure still exits `3`.

## Degraded runs and same-content outputs

A run can be `status: "ok"` and still be wrong. Two machine-readable signals
exist for that in `output/run-summary.json` (`degraded` is omitted entirely when
there is nothing to report, so a healthy run carries no such key — an
informational `same_content_outputs` group is not degradation and does not add
one):

- `degraded: true` + `degraded_reasons: [...]` — a list's alive pool collapsed.
  Both collapse rules share one sample-size floor (50 checked configs) and one
  inclusive 2% rate boundary (the mirror of `quality.source_bad_alive_rate`), so
  1 survivor out of 50 is reported the same way as 0 out of 4000. Lists smaller
  than 50 checked configs are never flagged. A run that mixes
  `xray_enabled` + `singbox_enabled` reports the generic "checked" wording
  because the canonical count is the sum of both backends. Telegram prints the
  reasons under the "Деградация пробы" banner.
- `same_content_outputs: [[...], ...]` — groups of two or more output files
  that are byte-identical, plus `same_content_counts: {"<path>": <configs>}` with
  the recorded count of every file in those groups. **Byte identity is a signal,
  not a verdict**: two outputs that legitimately hold the same configs (one
  alive config reaching both a split and its per-country file) are identical by
  coincidence and are reported here without `degraded`. A group only raises a
  `degraded_reasons` entry under these two rules:
  1. An output recorded with **0 configs** shares its bytes with an output that
     has some — an empty slice that was never emptied (failed write, stale copy,
     one path written twice), i.e. an empty contributor duplicated onto populated
     output.
  2. `subscription.txt`, `subscription-blacklist.txt` and `subscription-mix.txt`
     all hold the same bytes **while a list slice recorded 0 configs** — the
     primary outputs collapsed onto the surviving list.

  Everything else is informational: the group is in `same_content_outputs`, the
  counts are in `same_content_counts`, the log prints
  "Byte-identical outputs, informational only …", and `degraded` stays absent.
  An empty `whitelist` slice is reported on its own regardless of identity, and
  **withholding is never evidence**: `min_publish_configs` withholds every small
  slice as a matter of course. Empty runs are exempt from all of it — every
  placeholder is a watermark by construction and `status` already says the
  pipeline produced nothing. Neither signal drops a file: they are signals only.

```bash
jq '.degraded, .degraded_reasons, .same_content_outputs, .same_content_counts' \
  output/run-summary.json
```

Publish safety is unaffected by either signal: the per-file floor
(`publisher.min_publish_configs`) and the empty-slice guard still decide what is
committed, and the empty-slice guard no longer depends on the count floor being
enabled — a watermark-only split/mix is withheld even with
`min_publish_configs: 0`, which only opts out of the *count* floor. In fact the
guard is now unconditional and also covers the combined subscription (read back
from disk, so a combined that the fail-closed aggregate stages emptied is caught
even though it is not byte-empty) and a Clash twin with an empty `proxies`
list. The one deliberate exception is a per-country location file: its
placeholder is published, because that is the only way a country which
disappeared remotely stops being served.

### The recorded count IS the publish contract

Every subscription artifact is re-read from disk before it may be published: the
base64 twin is fully decoded and its **config line count is compared against the
count recorded in `run-summary.json`**, and a Clash twin is compared the same way
against its `proxies` length. A mismatch rejects the path, and because the check
runs before the plan is finalised, a single mismatch clears the whole batch —
the subscription *and* the run summary — with

```
Output validation rejected <path>: decoded count N != recorded count M
```

So the recorded count is not a statistic: it is the contract, and it is computed
by the *same* predicate the writer used to fill the file
(`is_publishable` in `src/aggregator/output.py`, which the plain/base64
writers, the Mihomo twin, the combined/split/mix counts and the per-country
location counts all share). Membership is decided on the **country-stamped**
link, not on the bare `raw_link`: stamping appends the country and caps the
fragment at 256 characters, so a long source remark whose injected line
boundary sits past the cap IS published (the character is chopped off) and
must be counted. A count taken from the raw link under-reports the file; a
count taken without the publication gate over-reports it. Either way the run
publishes nothing and the log says only that one file looks corrupt.

### Verify the GitHub branch after publication

`Verify output` is a local workflow check for required files, a nonempty
combined subscription and the configured publish floor. The workflow also runs
`Verify GitHub output` when publication is enabled and the pipeline returns
exit `0`. This second check runs `python -m src.publisher.verify`, reads the
final local `output/run-summary.json`, and compares the local contents of the
paths recorded as published or unchanged against the configured GitHub branch.
Paths withheld from publication are outside this comparison.

If the GitHub check cannot confirm a match, the job fails and Telegram adds a
separate verification warning without recommending a client refresh. The
recorded publish outcome remains unchanged. On exit `3`, the workflow skips
the GitHub check and still reports the recorded publish outcome.

### What counts as a line boundary

Every consumer of a published artifact reads it with `str.splitlines()` — the
output validator, the fast-track reparse, the publisher, the notification
formatter. A "line boundary" is therefore **every character `str.splitlines()`
breaks on**, which is not the ASCII control block: alongside `\n`/`\r`/`\v`/`\f`
and `\x1c`–`\x1e` it includes **U+0085 NEL, U+2028 LINE SEPARATOR and U+2029
PARAGRAPH SEPARATOR**. Those three look like ordinary text in a remark, are
invisible in a subscription diff, and are reached without any encoding — a
percent-encoded `%E2%80%A8` in a source file survives link extraction, and a
vmess `ps` carries them verbatim. One such link is not "a config with a funny
character in its name", it is *two lines*: the validator reports "decoded
subscription contains a non-link line" and the whole batch is rejected (which
takes the run summary with it), while the fast-track reparse keeps the half
that still has a scheme and drops the country fragment — the label the
revalidation depends on. The set is defined once, as
`LINE_BOUNDARY_CHARS` in `src/parsers/base.py` (asserted equal to what
`str.splitlines()` actually breaks on, over the whole Unicode range, by
`tests/test_line_boundary_regressions.py`), and shared by the base64 writer's
link-safety check and the Mihomo writer's proxy naming, which is the consumer
that made the disagreement visible: the first refused C0 controls and DEL, the
second only CR/LF, and PyYAML breaks on U+0085/U+2028/U+2029 as well.

The degraded plain-links fallback (`_write_plain_fallback`, the writer that runs
when the real one is unavailable or raised) answers through the same predicate
and returns a truthful count. It is withheld from publication either way, so it
is a local artifact — but it used to ask only `publish_gate`, which made it a
way *around* the publication contract: `is_alive=False` configs and links
carrying a line boundary were written, while the count the run summary recorded
for the same slice came from the strict predicate and disagreed with the file on
disk. There is no second membership rule and no alias for it: the writers, the
counts and the fallback all call `is_publishable`/`published_link` directly, and
a test fails if a function whose only body is a call to either of them reappears.


## Proxy pool lifecycle

A free SOCKS5 list is a consumable, and the pipeline treats it as one. The rule
below is what decides whether a run's TCP/TLS verdicts survive a dying pool; the
collapse check itself is `LivenessValidator._pool_collapsed`
(`src/scheduler/stages/liveness.py`), the self-check that feeds it is
`_ensure_proxy_pool_available` (`src/scheduler/stages/liveness_pool.py`).

**The self-check** dials every free-pool entry once per list (before the first
probe, and again after the probes when at least one config came back dead). It
has three outcomes per entry, not two:

- **alive** — it answered; it stays in the pool.
- **dead** — it was dialled and did not answer; it is pruned and the failure is
  recorded in `output/proxy-health-history.json` (a ban after
  `ban_after_consecutive_failures`).
- **uncheckable** — the dial never happened (malformed URL, unimportable probe
  library). It leaves the pool for this run, is **not** banned and **not**
  recorded: a configuration fault says nothing about the proxy. "Unknown" is
  not "dead", and a rebuild cannot fix it (a fresh list fails the same way), so
  the rebuild budget is not spent on it.

The configured `validator.proxy_url` is never dialled by the self-check. It is
therefore excluded from every pool count, and it may keep a list alive on its
own — but only if it is a parseable SOCKS5 URL, otherwise it is dropped rather
than handed probe traffic, where a bad URL is indistinguishable from a dead
server and would mark every config it carried dead. The drop happens before the
first dial, so it also covers the case where the free pool is empty and nothing
would ever be dialled to notice. An empty pool is not an invitation to probe
directly here: under `proxy_pool.required: false` an empty pool normally means
"validate without a proxy", and doing that while the operator *did* configure a
proxy would dial every candidate from this host — leaking the IP the proxy was
configured to hide. Such a list is skipped outright, the same fail-closed
outcome `required: true` gives, with `proxy_url_unusable: true` saying why.

**A collapse** discards the list's verdicts for the run (they are then the
likely *cause* of the deaths, not their evidence, and keeping them would ban
healthy endpoints for a proxy outage). The first clause that matches decides:

1. **Nothing usable is left** — the pool holds no entry at all.
2. **Only the operator proxy is left** — it cannot speak for the free pool, so
   that is not a pool death.
3. **The probed pool is gone** — at least one of its entries was dialled and
   none of those survived. A rebuild's fresh entries are not survivors of the
   pool the probes ran through.
4. **Below `min(configured min_proxies, checkable)`.** The floor is capped by
   how many entries were actually *dialled*, which is what lets a one-to-three
   proxy deployment (`min_proxies` at its default of 10) keep its verdicts,
   while an established pool — one that did reach `min_proxies` — is still
   judged against the floor, so falling under it is a collapse. Counting
   uncheckable entries into that cap is what would otherwise turn "the pool is
   fine, one URL is malformed" into a false collapse; a pool that was
   *entirely* uncheckable has `checkable = 0`, so only clause 1 can call it a
   collapse. Survivor *order* is irrelevant — the rule counts sets, because the
   self-check answers in the order its dials finish.

What to read in `output/run-summary.json`:

```bash
jq '.validation.pool_precheck, .validation.lists' output/run-summary.json
```

| Key | Meaning |
|-----|---------|
| `validation.pool_precheck` | `attempted` / `checkable` / `alive` / `uncheckable` of the last self-check — the numbers clause 4 above is computed from. Absent when no pool ran. |
| `lists.<list>.proxy_pool_below_min` | the pool started below `min_proxies`; validation continued on a partial pool |
| `lists.<list>.proxy_pool_recheck_required` | at least one checkable entry died |
| `lists.<list>.pool_probe_health_discarded` | why the run's verdicts for that list were dropped (`pool_died_during_probe` = clause 3/4 after the probe, `pool_unavailable_before_probe` = the pre-probe check left nothing) |
| `lists.<list>.proxy_pool_empty` | the list ran without any proxy |
| `lists.<list>.proxy_url_unusable` | `validator.proxy_url` is set but unparseable; the list was skipped instead of probed directly (implies `proxy_pool_empty`) |

A rebuild is budgeted per run (`_POOL_REFETCH_LIMIT`, 3 attempts, shared by the
mid-run recheck and the empty-list recovery). Exhausting it logs "Proxy pool is
fully dead and the rebuild budget is exhausted" and the list is reported as
degraded rather than silently published from a partial pool.

### Per-list pool opt-out and `xray_min_proxy_successes`

`xray_probe_via_proxies_by_list.<list>: false` means "judge this list on a direct
probe, from this host, the way a client will" — the shipped whitelist, whose
servers are published precisely because they are reachable from RU. It is an
**absolute** opt-out of the pool for that list: a config probed directly is
judged by the direct probe alone.

`xray_min_proxy_successes` is the opposite demand — "also prove this server
works through N distinct pool proxies" — and it is applied only where the pool
is actually in play. The opt-out is resolved **first**, so raising the bar does
not resurrect the pool for the list that turned it off: the value is reported as
`0` and the requested one is kept for the record. Doing it the other way round
re-created the exact failure the per-list override exists to prevent (the
whitelist probed 685 configs and got 0 alive) whenever an operator raised the
bar for the blacklist. Two run-summary keys make the decision visible:

```bash
jq '.validation.lists.<list> | {xray_probe_via_proxies, xray_min_proxy_successes,
    xray_min_proxy_successes_disabled, xray_min_proxy_successes_requested}' \
   output/run-summary.json
```

`xray_min_proxy_successes_disabled: true` means the opt-out overrode the bar for
this list; `xray_min_proxy_successes_requested` is the value that was ignored.
A deployment that is globally direct (`xray_probe_via_proxies: false` with no
per-list map) is not an opt-out and keeps the bar — it asked for it.

### Probe port reservations

Every L3 probe (Xray and sing-box) starts a child with its own SOCKS inbound on
a loopback port this process reserves for it. The reservation exists because
the port is probed once and then handed to the child, so the OS can offer the
same number to a second concurrent probe; `_free_local_port`
(`src/validators/xray_probe.py`) tracks what it handed out until
`_release_local_port`.

If a child cannot be confirmed dead — `terminate()` then `kill()`, both bounded
waits elapsed, no exit code recorded — its number is **quarantined** instead of
being released, the verdict is discarded as a NO verdict (retried next run, the
health history records nothing), and the number stays out of circulation:
another probe binding it would read the unconfirmed child's answers as its own.

The quarantine is reclaimed, not leaked, which matters for `--continuous` (a
long-lived process would otherwise burn one number per ambiguous termination
until the reservation set covered the whole ephemeral range):

- a bounded reaper re-proves a **rotating** window of quarantined numbers on every
  reservation, and a number is given back **only** after an exclusive loopback
  bind of it succeeds. A listener that is still up makes that bind fail, so the
  reaper cannot race a live listener; a dead child is reclaimed on the next
  probe. The window rotates because the reaper used to re-prove the insertion-
  order head every time: a handful of permanently live children (a process that
  outlives `kill()`) then consumed the whole budget for the rest of the
  process, nothing behind them was ever examined again, and the set could only
  shrink by reaching the cap. Numbers that are still listening are moved to the
  BACK of the queue, so every quarantined number is re-proved within
  `ceil(size / _QUARANTINE_CHECK_BUDGET)` reservations and a number whose child
  has exited is reclaimed long before the cap.
- the quarantine is capped (`_MAX_QUARANTINED_PORTS`, 64). At the cap, with
  nothing provably free, a probe is **refused** a number — NO verdict, retried
  next run — instead of being handed one whose owner is unknown. The
  reservation set is bounded by that cap, not merely "usually reclaimed".

Operator-visible lines: "keeping the SOCKS port N reserved and discarding the
verdict" per ambiguous kill, "Reclaimed N SOCKS port(s) whose probe process was
unconfirmed." when a number comes back, and the usual "Cannot reserve a local
SOCKS port" while the cap is reached. A run full of those lines is a host with
processes that cannot be reaped, not a pool problem.

### Interrupted runs and orphan probe children (Windows)

Stopping a run from the outside -- `Ctrl-C` at the wrong moment, a closed
console, `taskkill /F` on the runner -- cannot reach the probe cleanup, because
`terminate()`, the bounded waits, `kill()` and the port quarantine all live in
the process that is being killed. Before the fix below, an interrupted
`python -m src.main --run` left every in-flight child running: a measured run
left 23 `xray.exe` processes alive after the parent python was gone, each still
bound to the SOCKS port it had been given, and nothing in the pipeline would
ever reap them.

The runner attempts to assign each Xray and sing-box child after launch to a
Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
(`src/utils/win_job.py`). When the last handle closes, including during forced
runner shutdown, the OS terminates assigned processes and their descendants.

- The explicit `terminate` -> wait -> `kill` -> port-quarantine path runs
  during normal probe cleanup. Quarantine still applies if the runner cannot
  confirm that a child stopped.
- Off Windows the helper is inactive and the runner uses explicit cleanup.
- The two short-lived helper calls outside the probes (`git remote get-url` in
  `repo_info.py`, `git show` in the Telegram delta) are not jobbed: they are
  `subprocess.run` with a hard timeout, which kills and reaps the child itself.

The helper reports each refusal reason once per run. When assignment fails,
explicit cleanup remains available while the runner is alive. Forced runner
shutdown can leave an unassigned child running.

- `Windows refused to put probe child N in a kill-on-close job (error 5)...` --
  the child is already in a job that does not allow nesting, the usual cause
  being a runner or shell that puts the pipeline itself in a job object. It
  still means the interrupt behaviour above is not guaranteed on that host.
- `Windows refused to create a job object for probe children (error ...)` --
  the host policy blocks job objects outright.
- A child that exited before it could be reached is **not** reported: there is
  nothing to orphan, so it is a debug line, not a warning.

Orphans left by runs from *before* the fix are not reaped by anything in the
pipeline -- no handle of theirs is left to close. Check for them and remove them
by hand:

```powershell
Get-Process xray, sing-box -ErrorAction SilentlyContinue |
  Select-Object Id, StartTime, Path
Get-Process xray, sing-box -ErrorAction SilentlyContinue | Stop-Process -Force
```

They are harmless to the artifacts (`output/` is rewritten by the next run) and
are only worth killing to free the machine; each one still holds its own
loopback SOCKS port, so dozens of them can make the next run's port reservation
fail closed until they are gone.

## Rolling back a bad publish

The publisher sends allowed paths with changed contents in a single Git Data
API batch (blobs -> tree -> commit -> ref update). The batch can include
subscription files and publishable metadata. A second commit may follow for
the final `run-summary.json`, which records the publish outcome. A batch with
identical contents creates no commit. `health-history.json` stays local and can
be restored from the workflow cache.

Revert the entire run's commit range, including the final summary commit if
one exists.

Find the run's commits in `output/` history. The default batch message is
`auto-update configs [...]` with a UTC timestamp. Check around that time for a
`finalize run summary` commit and use `generated_at` in `run-summary.json` to
confirm it belongs to the same run.

```bash
git log --oneline -40 -- output/
git log --format='%h %ad %s' --date=iso -40 -- output/
```

Then revert the range (oldest..newest of that run, `--no-commit` keeps it as one
revert commit):

```bash
git revert --no-commit <oldest-bad>^..<newest-bad>
git commit -m "revert bad publish <timestamp>"
git push origin main
```

Alternatively restore the tree state of the last good commit, which cannot miss
a file:

```bash
git checkout <last-good-commit> -- output/
git commit -m "restore output/ from <last-good-commit>"
git push origin main
```

The two recipes above cover every realistic case and work with the scheduled
workflow still enabled. A history rewrite (`git reset --hard` + `git push
--force-with-lease`) additionally requires disabling the schedule first — the
scheduled workflow (3h full + hourly fast-track) commits to this branch with
`contents: write` and would race the rewrite (and it contradicts this repo's
own commit discipline).

## Source health

A source may be banned automatically once its cumulative checked sample (across
runs, until `quality.source_min_checked` is met) shows a persistently bad alive
rate. To inspect:

- `output/health-history.json` -- per-config health.
- `output/proxy-health-history.json` -- free proxy health, keyed by
  `scheme://host:port` and carrying a per-sample evidence id next to each
  latency, verdict and recent counter increment so two concurrent runs can
  merge without losing or double-counting anything (see
  [Proxy health history](#proxy-health-history)).

To unban a source manually, remove its bad history from the cache file or wait for the cooldown (`source_ban_cooldown_hours` in `config/settings.yaml`).

## TLS and `insecure`

The standalone TLS validator defaults to
`validator.tls_verify_certificates: false`. In that mode it proves that the
TLS handshake completed but does not validate the certificate or hostname.
Set the value to `true` only for sources whose certificates are expected to
validate; a self-signed certificate then fails this stage. This key governs
that handshake only: it is not the L3 trust policy and cannot loosen it.

### The L3 policy for explicit verification bypasses

Every parser recognizes `insecure`, `allow_insecure` and `allowinsecure`, plus
the pins `pinSHA256`, `pin_sha256` and `pin-sha256` — VMess from its base64
payload (the link's `?query` wins over the payload), the rest from the query.
Conflicting spellings, an invalid boolean or an unparsable pin make the link
invalid. One policy then decides, identically for all protocols
(`INSECURE_L3_POLICY` in `src/parsers/base.py`):

- **`insecure=1` is unsupported by default.** The Xray and sing-box probes refuse
  the config, so it is reported "unsupported" and, with the shipped
  `xray_drop_unsupported: true`, dropped from the run. It is also withheld from
  both output twins: `output/subscription*.txt` and
  `output/subscription-clash.yaml` would otherwise hand subscribers either a
  `skip-cert-verify: true` entry or a raw link that still carries the flag —
  a working config this pipeline never checked. That withholding does not
  depend on the L3 stages having run, so `xray_enabled: false` or
  `xray_drop_unsupported: false` is not a way around it.
- **A certificate pin is the supported alternative.** The Xray probe verifies
  the chain *and* the digest (`pinnedPeerCertSha256`); the Clash twin publishes
  the digest as `fingerprint` with `skip-cert-verify` left `false` (a pin next
  to a bypass would be a bypass, since a client that skips verification does not
  check the digest); the raw link carries the pin. sing-box has no pinning
  option, so a pinned config is unsupported in the QUIC stage — a capability gap
  that fails closed rather than a reason to relax verification.
- **`validator.allow_insecure_tls: true` is the one opt-in that accepts the
  bypass**, and it is a trust downgrade for every subscriber of the repository:
  the sing-box config is built with `tls.insecure: true`, the Clash twin
  publishes `skip-cert-verify: true` and the base64 subscription keeps the
  link's own flag. The probes are given the same value, so a verdict always
  describes the handshake a subscriber will make. A pin still wins: a pinned
  config is verified by chain *and* digest and is never published with
  verification relaxed, even with the setting on.

  **The Xray probe is the exception, and it fails closed.** Xray-core 26.x
  removed `allowInsecure` (`The feature "allowInsecure" has been removed and
  migrated to "pinnedPeerCertSha256"`), so the probe cannot reproduce a
  bypassing handshake: it raises `_NoVerdictError` for such a config instead of
  dialing with the chain verified and reporting the result as a verdict. The
  config is left **unprobed** rather than accepted — `xray_unsupported` does not
  grow, and the health history records nothing, so a self-signed endpoint is not
  banned for a handshake the probe never made. A pinned config is unaffected:
  Xray verifies it by chain *and* digest and never needs the bypass.

  The value is threaded all the way into the outbound the child process runs —
  supportability (`is_xray_supported`) and the built document have to agree, or
  the config would be accepted as probeable and then refused by the builder,
  which the stage reports as "cannot build xray config": a **NO verdict**, not a
  death, for every such config.

Operational consequences:

- Sources that ship `insecure=1` (or `allowInsecure`) links lose those configs
  rather than publishing them. They are counted, not silent: see
  `liveness.<list>.xray_unsupported` in `output/run-summary.json` and the
  `неподдержано N` counter in the per-list Xray line of the Telegram summary,
  plus the per-config debug log "Refusing to probe <host>:<port>: a link that
  asks to skip certificate verification …". The base64 writer logs one
  `Omitting <host>:<port> from the subscription: …` debug line per withheld
  config as well.
- Every run also records the whole policy outcome in `output/run-summary.json`
  under `tls_policy`: `allow_insecure_tls`, `published_bypass`,
  `withheld_bypass`, `withheld_transport` and `withheld_header`. The stage logs
  one loud line per cause (never one per config — a hostile source can ship
  thousands of them), including a line that names the setting while it is
  enabled. An empty `tls_policy` block means the run never reached a pool.
- The decision is fail-closed by default and nowhere else: no other setting, and
  no combination of settings, turns the bypass back on. A successful TCP or TLS
  result is not proof of certificate identity, especially when the shipped
  default is used.

### Transports and TCP header obfuscation

The same "only publish what we can reproduce" rule governs the transport
(`src.parsers.base.transport_verdict`, applied by the L3 probes and by both
twins, so they cannot disagree):

- `type=http` / `net=http` is the **HTTP/2 transport** — the same thing as
  `net=h2` — *not* the TCP-HTTP header obfuscation. The pinned Xray core
  removed H2, and the QUIC stage only serves Hysteria2/TUIC/AnyTLS/ShadowTLS,
  which cannot carry it, so no stage here can verify such a config. It is
  refused with that reason and withheld from both twins, counted in
  `tls_policy.withheld_transport`. It used to be published as Mihomo's
  `network: http` — which is HTTP/1.1 request framing, i.e. a different
  protocol entirely.
- `net=tcp` with `type=http` / `headerType=http` is the standard obfuscation:
  plain TCP whose first bytes are an HTTP/1.1 request. It is preserved on the
  config (it used to be normalised and dropped), is part of the dedup identity,
  and is emitted as Xray `tcpSettings.header` for the probe and as
  `network: http` + `http-opts` for the Clash twin. Trojan has no Mihomo
  equivalent, so the YAML twin skips it while the base64 twin keeps the link.
- Any other header obfuscation (`wechat-video`, `srtp`, `dtls`, `wireguard`,
  …) is refused with an explicit reason and counted in
  `tls_policy.withheld_header`. It is never downgraded to plain TCP: the raw
  link would still carry a header the client applies, and the probe would have
  certified something else.
- An unknown transport (`kcp`, `quic` on a VLESS link, a typo) is rejected by
  the parser with a logged reason — fail closed at the boundary instead of
  being parsed and dropped by a later stage.

## Source budgets

The fetch and parse stages are bounded even when an upstream expands a file or
returns a redirect chain. With the optional budget keys omitted, the effective
limits are:

- one URL: 12 MiB, at most five redirects, and a 2–60 second per-request
  timeout;
- one source: 16 MiB, 50,000 links, and 200 files;
- one run: 128 MiB, 200,000 links, and 1,000 files;
- parsing: 20,000 links per file, 16,384 characters per link, 100,000 total
  links, and 64 MiB of link text;
- `raw` directory crawl: depth default 3, maximum 10, with at most 1,000 files;
- `url-list`: 10 concurrent downloads by default, maximum 50, and at most
  1,000 URLs after the per-source cap.

The source manager derives a process-wide in-flight download ceiling of 12 from
its memory budget and resolver limit. A request can wait for a slot, but the
validated fetch itself is charged a wall-clock budget of four times its
configured timeout. Reaching a budget drops the remaining content; it does not
create an unbounded queue.

## Xray-core issues

### Binary missing

CI downloads Xray-core on a cache miss and reuses the cache otherwise. If download fails:

- Check the pinned `XRAY_VERSION` in `.github/workflows/update.yml` and the
  expected digest in `.github/xray.sha256`.
- Verify the asset URL is still valid at `https://github.com/XTLS/Xray-core/releases`.

CI refuses to install a binary whose digest cannot be verified: a missing or
stale `.github/xray.sha256` fails the run immediately instead of continuing
unverified.

Locally the binary comes from `XRAY_EXECUTABLE` (see `.env.example`). A relative
value is resolved from the project root, not the working directory, and a bare
name falls back to `PATH`. With `xray_required: true` in `config/settings.yaml`
a missing binary is fail-closed: the liveness stage drops every config and the
run ends empty (placeholders written locally, remote subscription untouched —
see `publisher.min_publish_configs`), so check this first when output is empty
locally but fine in CI.

### Suspicious binary

Never run a downloaded Xray binary without verifying it:

```bash
sha256sum /tmp/Xray-linux-64.zip
cat .github/xray.sha256
# compare
```

To update the pinned version, download the new release checksum manually
from the release page and replace the value in `.github/xray.sha256` (keep
the `<sha256>  Xray-linux-64.zip` format the install step expects).

## Deployment and workflow security

- `update.yml` has no pull-request or push trigger. Manual dispatch is accepted
  only when both the checked-out ref and the workflow ref are the repository's
  default branch; the publish job repeats that check before using its write
  permission.
- The validation job is read-only. It runs the hash-locked test environment,
  builds the wheel with pinned build requirements, and uploads the wheel and
  lock together for one day. The publish job consumes that artifact, installs
  the wheel through a generated SHA-256 requirement, and resolves only its
  runtime dependency closure from the lock before running with `contents: write`.
- GitHub Actions are referenced by commit SHA. Do not replace a SHA with a tag
  without reviewing the upstream action. The Xray and sing-box archives are
  accepted only after the repository checksum files verify them.
- Keep `GITHUB_TOKEN` and provider secrets out of workflow command strings and
  source files. The publish job passes secrets through environment variables;
  do not echo them or include them in uploaded artifacts.

### Local overlay deploy (`tools/deploy_vpnparser.ps1`)

The maintained deploy script is **tracked in this repository**, not next to it:
`tools/deploy_vpnparser.ps1` is the entry point and
`tools/DeployVpnParser/DeployVpnParser.psm1` holds the decisions it makes
(target-URL validation, the git call wrapper, remote isolation, pushed-HEAD
verification, the staged-secret scan, the copy manifest).

```powershell
$env:VPN_DEPLOY_PAT = '<token with repository + workflow scope>'
.\tools\deploy_vpnparser.ps1 -RepoUrl https://github.com/owner/repository.git
```

`tests/test_deploy_script.py` drives those functions in CI, so the guards cannot
rot without turning a job red. The compatibility wrapper for the historical
entry point is **also tracked**, as `tools/deploy_vpnparser.wrapper.ps1`: it
keeps nothing but the caller-facing parameters, resolves the maintained script
from its own directory, and delegates. It is a shim, and a test asserts it
duplicates no deploy logic. Its one non-obvious rule is the credential: `-Pat`
is forwarded only when the caller supplied it, so an unattended run keeps the
token in `VPN_DEPLOY_PAT` and out of the argument vector where other processes
on the machine can read it. A machine-local `../outputs/deploy_vpnparser.ps1`
from before may still exist on a workstation; it is not tracked and not
required — delete it and run either tracked script.

```powershell
# same thing, through the shim
.\tools\deploy_vpnparser.wrapper.ps1 -RepoUrl https://github.com/owner/repository.git
```

The script fails closed at each step and aborts before anything is committed on:
a non-`https://github.com/<owner>/<repo>` target, a missing PAT, a manifest
entry that is missing/duplicate/forbidden, a hash mismatch after copy, a staged
path outside the expected set, a secret-class match in staged content, a
rewritten git remote, or a remote branch that does not match the pushed commit.
The PAT is read from `VPN_DEPLOY_PAT` and cleared from the environment
immediately; a re-run with nothing staged is a no-op, not a failure.

The offline GeoIP URL pinned in `config/settings.yaml` is
`https://github.com/P3TERX/GeoLite.mmdb/releases/download/2026.09.22/GeoLite2-Country.mmdb`.
A runtime update must replace the settings URL and SHA-256 together and update
`MMDB_SHA256` in `update.yml`; the workflow cache is keyed by that digest.

## Secrets rotation

Keep backups of the old values in `.env.<something>` (every `.env*` variant
except `.env.example` is gitignored) -- never in a file that `git add -A` would
pick up.

Rotate immediately if any secret is suspected leaked:

1. `GITHUB_TOKEN` -- GitHub Actions auto-generated; revoke via repo settings.
2. `LLM_API_KEY` -- rotate in the LLM provider console and update GitHub secret.
3. `TELEGRAM_BOT_TOKEN` -- revoke via @BotFather and update GitHub secret.
4. `TELEGRAM_CHAT_ID` -- less sensitive, but verify it is still correct.
5. `VALIDATOR_PROXY` -- if a private proxy URL is used, rotate credentials.

## Local debugging

```bash
# Load .env and run with verbose logs
python -m src.main --run -v

# Run without publishing, custom settings
python -m src.main --run --settings config/settings.yaml --sources config/sources.json

# Run tests
python -m pytest -q -p no:cacheprovider
```

## Disaster recovery checklist

- [ ] Stop the scheduled workflow (disable in GitHub Actions UI).
- [ ] Revert the publish range (`<oldest-publish>^..<newest-publish>` — one run commits ~13 files, not one commit).
- [ ] Restore `output/` from the last known-good commit.
- [ ] Rotate any potentially exposed secrets.
- [ ] Run pipeline locally with `-v` to reproduce the issue.
- [ ] Re-enable the workflow only after a successful local run.

## Xray stage wall-clock knobs

- `xray_stage_budget_minutes` (default 45) — ONE absolute deadline per list,
  shared by the fresh, retry, stale and sing-box passes. Candidates arriving
  after it get NO verdict (the health history records nothing) and are probed
  first next run. Before this was per-pass, three passes each started their
  own clock (up to 3x the budget) and the sing-box pass was unbounded.
- `xray_per_config_timeout_seconds` (default 120, 0 = off) — hard ceiling for
  one config's whole probe (all URL attempts + the subprocess), so a slow
  chain cannot pin a concurrency-slot for `attempts x (startup + urls x
  timeout)` seconds.
- `tls_per_config_timeout_seconds` (default 90, 0 = derive) — the same ceiling
  for the TLS handshake stage: it covers every (proxy, SNI) combo and, inside
  each of them, the resolve and every pinned address. Without it a proxy pool
  times four link-supplied `sni` names times four addresses times
  `tls_timeout_seconds` pinned a TLS concurrency slot for minutes. An
  exhausted ceiling is NO verdict (retried first next run), never a dead mark.
  The L3 probes treat a run in which every URL timed out the same way: no
  verdict, not a dead config.
- Skipped-over-budget candidates show up as `xray_was_checked: false` — the
  run summary lists them as not checked, not as dead.
