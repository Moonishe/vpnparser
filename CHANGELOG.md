# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]
### Fixed

- The GitHub publisher preflight retries transient DNS failures up to four times with a short delay instead of aborting the batch after two quick attempts; resolved private addresses remain rejected and persistent DNS failures still exit `3`.
- Proxy pool self-check no longer logs intentional `CancelledError` results from early-stop cancellation as unexpected candidate errors.
- Junk numeric inputs now fall back instead of raising: GeoIP enrichment accepts non-finite concurrency, the aggregator accepts a non-finite `max_per_country`, direct URL attempts are capped at 10, and the GitHub publisher falls back to its default timeout.
- Project-root resolution follows the current working directory instead of reusing a stale cached root; an explicit `VPNPARSER_PROJECT_ROOT` directory still wins.
- Clash VMess output rejects non-ASCII alterId strings instead of accepting Unicode digits.
- Health scoring ignores non-numeric latency values instead of aborting the run.
- Byte-identical outputs no longer mark a healthy run degraded. Every group of
  two or more identical output files used to become a `degraded_reasons` entry
  reading "a list has stopped contributing to these files", and a live run
  proved the rule wrong: `output/locations/subscription-US.txt` and
  `output/subscription-blacklist.txt` both held the SAME single alive config
  (counts 1 and 1), neither list had stopped contributing, and the run shipped
  `degraded: true` on a healthy pipeline. Byte identity alone is a coincidence
  whenever every file in the group has content — two slices legitimately holding
  the same configs is what a one-config run, a one-country run and the mix
  duplicate all look like. A group is now degradation only when the identity
  itself points at a contributor that produced nothing: an output recorded with
  0 configs whose file still carries a populated output's bytes (an empty slice
  that was never emptied — failed write, stale copy, one path written twice), or
  `subscription.txt` + `subscription-blacklist.txt` + `subscription-mix.txt`
  collapsing onto one file while a list slice recorded 0 configs. Every group
  stays visible and machine-readable — `same_content_outputs` keeps listing the
  paths, a new `same_content_counts` carries the recorded config count per path
  so an operator can tell a one-config coincidence from a duplicated list, and
  the informational ones are logged instead of degrading. Withholding is never
  evidence on its own: `min_publish_configs` withholds every small slice as a
  matter of course, which is most of what the old blanket rule fired on, and an
  empty per-country location file means that country yielded nothing rather than
  that a list stopped contributing. A missing recorded count is also no longer
  read as "0 configs". The genuine signals are untouched: the empty-whitelist
  reason, the collapse of the three primary outputs, the empty-slice and
  same-content primary-output rules and the empty-run exemption all behave
  exactly as before.
- An interrupted run no longer leaves probe children behind on Windows.
  Interrupting `python -m src.main --run` and killing the parent left every
  in-flight child running: a measured run left 23 `xray.exe` processes alive
  after the parent python was gone, each still bound to the SOCKS port it was
  given, and nothing in the pipeline would ever reap them — `taskkill` was the
  only cleanup. The reason is structural, not a missed `kill()`: `terminate()`,
  the bounded wait, `kill()` and the port quarantine all live in the process
  being killed, so an interrupt that removes it outright (`Ctrl-C` at the wrong
  moment, a closed console, `taskkill /F` on the runner) runs none of them.
  Every Xray/sing-box child is now created in a **Windows job object** carrying
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`src/utils/win_job.py`, a hand-declared
  ctypes/kernel32 binding with no new dependency): when the last handle to the
  job is closed — including the implicit close the kernel performs while
  tearing down the killed process — the OS terminates everything in the job, so
  the parent does not have to run any code for its children to die. Descendants
  are covered too, not only the process that was assigned. Nothing about the
  cleanup it replaces changed: the explicit `terminate` → wait → `kill` →
  quarantine sequence still runs first and still decides every probe's verdict,
  and the port quarantine still fires for a child that could not be confirmed
  dead, because a job says nothing about whether a *port number* is free. The
  job handle is created before the spawn and closed on every path — spawn
  failure, probe exception, cancellation, success. Assignment refusal is
  fail-safe: a child that cannot be put in a job keeps exactly the protection it
  had, the existing cleanup is untouched, and the refusal is reported ONCE per
  reason instead of once per probe (`ERROR_ACCESS_DENIED` is reported as what
  it usually is — a child already in a job that does not allow nesting, i.e. a
  runner that puts the pipeline in its own job). A child that exited before it
  could be reached is not reported at all: there is nothing to orphan. Jobs are
  unnamed on purpose, since `CreateJobObjectW` fails on a name that is already
  live and probes run concurrently. Non-Windows behaviour is unchanged — the
  helper is an inert no-op there and the module imports and type-checks on
  Linux CI. `tests/test_win_job.py` covers the declared structure sizes against
  the C layout (a declaration that silently shrank would put `LimitFlags`
  outside the bytes the kernel reads, and the limit would be dropped without an
  error), drives every Windows-only branch through a fake `kernel32` so the
  coverage ratchet holds on Linux, and — on Windows — asserts the real thing
  end to end: a child spawned through the helper, an owner killed outright with
  `TerminateProcess` (no cleanup line of it runs), and the child gone within a
  bounded wait, while an unrelated same-executable process is untouched.
  `docs/OPERATIONS.md` documents the interrupt behaviour and how to clean up
  orphans left by runs from before the fix.
- A published link stays ONE line for every reader of the published file. The
  shared link-safety check refused the C0 control block and DEL, so U+2028 LINE
  SEPARATOR, U+2029 PARAGRAPH SEPARATOR and U+0085 NEL passed — and every
  consumer of a published artifact reads it with `str.splitlines()`, which
  breaks on all three. A remark carrying one turned a single config into two
  lines, and the consequences were paid at once on the publish path:
  `_validate_base64_output` found the link's second half as "a non-link line"
  and rejected the path — a rejection that clears `plan.paths`, so the run
  summary was dropped with the subscription and the batch never published — and
  the fast-track reparse kept the half that still had a scheme while throwing
  away the half carrying the country fragment, so the revalidated config lost
  the very label the revalidation depends on. Such a link is also invisible: it
  is ordinary-looking text in a remark, and `%E2%80%A8` survives link
  extraction, so it is reachable from an ordinary source file with no encoding
  at all. "Line boundary" is now **everything `str.splitlines()` breaks on**,
  defined once as `LINE_BOUNDARY_CHARS` in `src/parsers/base.py` and asserted
  equal to what `str.splitlines()` actually breaks on over the whole Unicode
  range. The Mihomo twin shared the disagreement rather than the fix: it
  replaced CR/LF in proxy names and nothing else, and PyYAML breaks on U+0085,
  U+2028 and U+2029 too, so the name was emitted across two lines of the
  published YAML and a NEL silently round-tripped as a space. The check still
  runs on the country-stamped link, so the 256-char fragment cap keeps deciding
  as before: a boundary the cap chops off is not in the file and the config is
  published *and* counted. `tests/test_line_boundary_regressions.py` covers the
  literal and percent-encoded spellings of all three characters end to end —
  write, count, validate, publish — plus the publish → fast-track reparse round
  trip, and `docs/OPERATIONS.md` gains a section on what a line boundary is.
- The degraded plain-links fallback answers through the same membership
  predicate as the real writer, and returns a truthful count. `_write_plain_fallback`
  asked `publish_gate` and nothing else, so it was a way *around* the
  publication contract for the one writer that runs precisely when the real one
  could not: a config validation had marked `is_alive=False` was written, and so
  was a link carrying a line boundary. The file is withheld from publication
  either way, but the count the run summary recorded for the same slice came
  from the strict predicate and disagreed with the file on disk. It now writes
  the exact text `published_link` returns and returns the number of lines it
  holds, so a dead or injected config can reach neither.
- The publication predicate has one name and no alias. `_is_countable` was a
  second spelling of `is_publishable` in the write stage that no caller used;
  the writers, the combined/split/mix counts, the per-country location counts
  and the degraded fallback now all call the shared predicate directly, so the
  two spellings cannot drift. A test walks `src/` and fails if a function whose
  only body is a call to `is_publishable` or `published_link` reappears, and a
  second one asserts the removed attribute is gone for good rather than merely
  unused.
- The pinned DNS transport no longer lets one hostname inherit another's verified
  TLS session. Pinning rewrites a request's URL origin to the address the SSRF
  guard approved — which is what closes the DNS-rebinding window — and httpcore
  keys its connection pool on that origin, not on `sni_hostname`. Two hostnames
  sharing one address therefore shared one pool entry, and the second of them was
  answered over the TLS session the first one negotiated: no second handshake, so
  no comparison of the second hostname against the certificate actually received.
  A server holding only `a.example`'s certificate was trusted for `b.example`, and
  so was an interception point in front of either of them. Every pinned request
  whose logical host is a *name* now carries `Connection: close`, decided in one
  place (`src.utils.net.pinned_reuse_headers`) and applied by all three pinning
  paths — `PinnedAsyncTransport`, the manual pin in `src/sources/manager.py` and
  the one in `src/validators/proxy_pool.py` (GeoIP is covered through the
  transport, including the client it is handed). The cost is one handshake per
  pinned request; Host, SNI, streaming, timeouts and address failover are
  unchanged, and an IP-literal host — where the origin already *is* the identity
  and no second hostname can be laundered through it — keeps its connection pool.
  `tests/test_pinned_transport_tls.py` proves it end to end against a real TLS
  server (throwaway CA in `tests/fixtures/tls`, one leaf per hostname, SNI
  selected by the socket): a third hostname with no certificate is now refused
  instead of answered with 200 over the first hostname's session, and it fails
  with the guard removed.
- The publisher no longer reports a publish from a redirect body. The 3xx refusal
  sat *inside* the `if status >= 400` block, so it never ran: the Git Data API
  batch parsed a 301/302/307/308 response as metadata, found the `sha` fields it
  was looking for in the redirect target, and reported a blob, tree, commit and
  branch update GitHub had never made — a green run announcing a subscription
  subscribers never received. The guard now runs ahead of any metadata read in
  the batch path and in the legacy single-file path (both the SHA lookup that
  supplied the optimistic-lock token and the PUT that decided success, including
  the 409-conflict and 422 retries), with tests for 301/302/307/308 on each.
  `docs/OPERATIONS.md` lists the redirect among the publisher errors exit 3 can
  report, and says it is a refusal rather than a transient fault.
- The lock-refresh workflow can actually push. `actions/checkout` runs there with
  `persist-credentials: false` — the right default, leaving no credential in the
  clone — but the branch update is raw `git fetch`/`git push`, so every git call
  reached github.com anonymously while only `gh` was authenticated. The push
  failed on a public repository and read as "nothing to do" on a private one, so
  the job that keeps `requirements-dev.lock` in step with `pyproject.toml` could
  report success for weeks without ever opening a PR. A `gh auth setup-git` step
  now authenticates git explicitly, ahead of any remote call: the built-in job
  token through the environment (never printed, never in a URL or an argv), scoped
  to github.com, no PAT, no `http.extraheader`, and the push stays a plain
  fast-forward of the job's own branch. `tests/test_tooling_config.py` reports the
  gap for a workflow with the step removed, and for one where it runs after the
  push.
- `.github/workflows/lock.yml` is on the deploy manifest. `ci.yml` and
  `update.yml` were; the workflow that keeps the dependency lock in step with the
  declared floors was not, so a deployment shipped a server on which nobody could
  refresh that lock. The completeness guard used to look at `src/**/*.py` only —
  it now covers every `.github/workflows/*.yml` and every `.py`/`.ps1`/`.psm1`
  under `tools/`, and the manifest's own test asserts the same three trees, so a
  new workflow or a new proof cannot be added and quietly left behind again.
- A refused source-body charge now ends the source instead of only the file. Both
  charge sites in `src/sources/github.py` (the raw download and the Contents API
  payload) returned `""` and moved no counter, and a counter that does not move is
  invisible to a directory crawl: it kept listing directories and downloading
  12 MiB bodies that the byte ceiling refused one by one. They now spend the
  source's own budget — the run budget is deliberately untouched, so the sources
  fetched afterwards still get their turn — and the crawl stops before it lists
  the next subdirectory.
- The source-body charge is priced before it is computed. The base64 subscription
  decoder (a decode plus a parse of every link in the result) ran before the byte
  ceiling could say no, so a directory of oversized files paid the decode for
  every file and kept nothing. The byte and file ceilings are now checked first
  and the link count is only computed on content they have already bounded; the
  charge itself stays all-or-nothing, so `SourceBudget.exhaust` remains the single
  way a caller records that a source is finished.
- The offline tools harness restores the interpreter exactly as it found it, and
  twice. Its saved state was one flat mapping that `finish` wrote back onto
  `socket`, so the two logging keys landed on the socket module as attributes
  literally named `root.handlers`/`root.level`, and the root logger's own handlers
  were then read back out of a dict that had already been cleared — the console
  handler was dropped and never returned, and a second `finish` emptied the root
  handlers again, so a process running one proof after another had no handler at
  all for the second and its warning gate saw nothing. Saved state is now
  namespaced per module and emptied before it is written back, and a test asserts
  the socket and logging modules carry no new attributes, that the root logger has
  its handlers and level back, and that a handler installed after the run still
  receives records after a second `finish`.

- The run summary and the writer now agree on what a published config is, so a
  healthy run is no longer withheld for a "corrupt" file. `_record_output_stats`
  counted a config the twins refuse (it skipped `publish_gate` entirely) and ran
  the control-character check against the bare `raw_link` while the writer had
  already country-stamped and 256-capped it. Both directions broke the publish
  contract: `_validate_base64_output` decodes the subscription and compares its
  line count against the recorded one, and a mismatch invalidates the batch —
  `plan.paths` is cleared, so the subscription *and* the run summary were both
  dropped. The over-count was reachable on the shipped default
  (`xray_drop_unsupported: false` retains an unprobeable transport or an
  inexpressible TCP header for publication to refuse), and the under-count was
  reachable with no configuration at all: a source remark longer than the
  fragment cap whose injected `\n` sits past the cap is published with the
  character chopped off, so counting the raw link reported one config fewer than
  the file holds. There is now ONE membership predicate — `is_publishable` in
  `src/aggregator/output.py` — used by the plain/base64 writers, the Mihomo
  twin's counterpart, the combined/split/mix counts, the per-country location
  counts and the publish validation, and it decides on the *stamped* link
  because that is the text that reaches the file. The writers still log the
  per-config refusals; the counting traversal does not, so one dropped config is
  one log line.
- `validator.allow_insecure_tls: true` now reaches the Xray config the probe
  actually runs. `is_xray_supported` honoured the opt-in but
  `_xray_probe_check_body` never forwarded it to `_xray_probe_pinned`, and that
  function called `build_xray_config` without it either — so every config the
  opt-in was supposed to unlock was accepted as probeable and then refused by
  the builder, and the stage reported "cannot build xray config": a NO verdict
  for the whole opted-in set, for vless, vmess, trojan and ss alike. The pin
  precedence, the default-deny and the `tlsSettings.allowInsecure` spelling are
  unchanged; the flag is now threaded all the way down, and a matrix test
  asserts both the built document and the verdict per protocol.
- A per-list `xray_probe_via_proxies: false` now wins over
  `xray_min_proxy_successes`. The bar was clamped against the pool BEFORE the
  per-list override, so a list that explicitly opted out of the pool still ran
  the extra pool checks and could be marked dead for failing them — re-creating
  the 0-alive whitelist the override was added to prevent, for any operator who
  raised the bar for the blacklist. The opt-out is resolved first: the extra
  checks and the bar are dropped for that list, the effective `0` is reported in
  `run-summary.json`, and the ignored value is kept as
  `xray_min_proxy_successes_requested` (`xray_min_proxy_successes_disabled`
  marks it). A globally direct deployment is not an opt-out and keeps the bar it
  asked for.
- The quarantined-probe-port reaper rotates instead of always re-proving the
  head of the queue. A handful of permanently live numbers (a probe child that
  outlives `kill()`) filled the whole per-probe re-proving budget for the rest
  of the process, so nothing behind them was ever examined again, the set could
  only shrink by reaching `_MAX_QUARANTINED_PORTS`, and from there every
  reservation failed closed: a run in which every probe gets NO verdict. A
  number that is still listening is now moved to the BACK of the queue, so every
  quarantined number is re-proved within
  `ceil(size / _QUARANTINE_CHECK_BUDGET)` reservations and a freed number is
  reclaimed long before the cap. The cap and the exclusive-bind proof are
  untouched.

- An unparseable `validator.proxy_url` no longer carries probe traffic. The
  configured operator proxy is never dialled by the pool self-check — that is
  exactly why it is excluded from every pool count and may keep a list alive on
  its own — so nothing ever established that it could be *used*. Every survivor
  list then kept it unconditionally, and an operator who fat-fingered the URL
  (a missing scheme, `host:port`, empty credentials) shipped that value into the
  probe stages, where a bad proxy URL and a dead server are indistinguishable:
  every config it carried came back dead, for a fault in one line of
  configuration. It is now dropped from the survivor list, refused explicitly
  ("not a usable SOCKS5 URL"), and never dialled. The check shares one predicate
  with the dial path, so a URL the self-check would refuse as
  `ProxyPoolConfigError` is the URL that is dropped here, including the case
  where the probe library itself cannot be imported. This is the operator-proxy
  half of the uncheckable-proxy contract documented in
  [docs/OPERATIONS.md](docs/OPERATIONS.md#proxy-pool-lifecycle): a free-pool
  entry that cannot be dialled leaves the pool for the run without being banned
  or counted, and the *configured* proxy is only kept if it is dialable at all.
- The compatibility deployment wrapper is a tracked file, so its guards run in
  CI. The wrapper lived at `<repo>/../outputs/deploy_vpnparser.ps1`, i.e. outside
  the checkout, so the one test that guarded it was the only `skip` left in the
  suite: a fresh clone has no `outputs/` sibling, and a guard that skips is a
  guard that protects nothing. It is now `tools/deploy_vpnparser.wrapper.ps1`,
  next to the script it delegates to, and its delegation target is resolved from
  its own `$PSScriptRoot` rather than from a caller-supplied path — so a temp
  directory with a stand-in for the maintained script is enough to assert the
  whole contract. The PAT non-forwarding rule is now tested behaviourally: with
  no `-Pat` the wrapper forwards no `-Pat` (forwarding an empty string would
  look equivalent and is not, since the script tests
  `$PSBoundParameters.ContainsKey`), so the maintained script resolves the token
  from the environment it inherits and it never enters an argument vector other
  processes can read. The wrapper is also on the deploy manifest and a test
  asserts it duplicates no deploy logic.
- The functional proofs under `tools/` are executed by CI, offline, and must be
  quiet. Nothing ran them, so a proof that could not import `src` from a fresh
  clone — or that started depending on the network — was found by the next
  human who ran it. Worse, three of them printed warnings and still exited 0:
  `chk_run.py` and `e2e_run.py` reported a `Whitelist balance: ... shortfall
  unfilled` the fixture itself had caused, and `chk_xray.py` printed the SSRF
  guard's refusal, so a guard firing *unexpectedly* was indistinguishable from a
  passing proof. `--offline` (new shared harness, `tools/_harness.py`) installs
  a block on name resolution and on every non-loopback connect, captures
  `WARNING` and above, and fails the run on an unexpected warning or on any
  network call. A warning the proof *deliberately* provokes is registered with
  `expect_warning`, which is a two-way assertion: the run also fails if the
  warning stops being logged, so a registration can never quietly disarm the
  gate. Live mode is unchanged, and the new `tools` CI job runs all five proofs
  on `ubuntu-latest` and `windows-latest`.
- The `e2e_run.py` fixture is sized to fill the budgets it configures, so the
  proof tests the aggregate stage instead of the shortfall warning. It declared
  `max_configs_in_output: 100` against eleven whitelist candidates, so every run
  logged an unfilled quota; the mix likewise wanted 50 of each side against 6 and
  10. The fixture now carries 60 RU + 40 EU whitelist candidates and a
  six-config blacklist, with `max_per_country: 0` and explicit
  `mix_blacklist_count`/`mix_whitelist_count`, which is what lets the RU quota
  bind at exactly 60/40 and both mix sides fill. A fixture that cannot fill the
  budget it configures is not a smaller proof, it is a proof whose output is
  decided by the shortfall path.
- The e2e tools no longer leave fixtures behind when they fail. `e2e_run.py`
  kept its scratch directory "for inspection" unconditionally, so every failed
  run added another `vpnparser-e2e-*` directory to the working tree (and to a PR
  if one was open). The harness owns the directory lifecycle now: it is always
  removed, including after a failure, and `--keep-fixtures` only keeps it for a
  run that passed.
- The cross-list dedup regression test no longer depends on the fixture's
  latency assignment. The E2E pipeline fixture gave each config
  `latency_ms = 20.0 + index` within its own list, and `deduplicate()` ranks a
  duplicate by latency, so *which* copy of a cross-list pair survived was a
  function of where the entry happened to sit in its list: the test demanded the
  whitelist copy, the comment claimed it was the first-seen one, and both were
  accidents. Every config now gets the same latency, so the ranking is tied and
  the first-seen copy wins deterministically, and the assertion is about the
  rule — exactly one of the pair survives — rather than about the winner.
- The per-config wall-clock budgets in the TCP and TLS stages are tested against
  a clock the test controls, not against the host's. Both proofs sized the
  budget to 1 ms and made the fake attempt "consume" it with
  `await asyncio.sleep(0.001)`; on Windows the monotonic clock is
  `GetTickCount64`, which moves in ~15.6 ms steps, so that sleep advanced
  nothing and how many attempts fit in the budget was a property of the
  platform. The TLS test now moves `tls_check`'s clock by hand (the idiom already
  used elsewhere in that file) and asserts an exact attempt count; the TCP test
  cannot substitute the event loop's clock, so its fake attempt burns it with a
  blocking sleep long enough to cross a whole tick, and the count is asserted
  exactly instead of as a range.
- A hysteria2 dedup-identity test no longer builds its variants from a snapshot
  of another instance's `__dict__`. The variants copied `base.__dict__` at a
  point in the test, so they inherited whatever the base held by then — a
  construction that depends on *when* it was taken, and that would have passed a
  cached `dedup_key` straight in as a constructor argument. They are built from
  explicit keyword arguments now.
- Log timestamps are UTC. `run-summary.json`'s `generated_at`, the publish commit
  message and the Telegram footer already shared one explicit UTC format (the
  summary used `gmtime` and the commit message local time, so a runner in UTC-5
  committed a timestamp five hours ahead of its own summary). The log lines were
  left on the host's local clock, which put the same split back: an operator
  reading a log next to the summary describing the same run saw two different
  times for one event, and had no way to tell a five-hour-old run from a
  five-hour-future one. The formatter now converts with `time.gmtime` and reuses
  the run summary's own format string, so there is exactly one spelling of the
  clock in the codebase, and the `Z` suffix is printed.
- The secret-file ignore guard no longer needs a git binary, so it stopped
  skipping. `cp .env .env.bak` before a token rotation must not become a commit,
  and the rule was enforced through `git check-ignore` — which meant the check
  was skipped on exactly the machines a local `.env` exists on, and in any tree
  without a `.git` directory. It now decides from the `.gitignore` patterns
  themselves and, where a checkout is available, cross-checks the same
  assertions against `git check-ignore` so the local matcher is never the only
  authority. There are no skipped tests left in the suite.
- A concurrent run's proxy-health increment is no longer thrown away. Two
  runs hold their own copy of `output/proxy-health-history.json` (the Actions
  cache hands the same file to consecutive runs), and a record both had probed
  was resolved by keeping the in-memory copy verbatim: the last writer won, so
  every attempt, success, latency and verdict the other run recorded for that
  proxy vanished and its ban ladder restarted from scratch. Every record now
  carries a per-record `revision`/`updated_at` marker and a per-sample evidence
  id beside each piece of evidence (`sample_ids` next to `latency_ms`,
  `verdict_ids` next to `recent_results`, and a capped `counted_ids` ledger for
  the attempt counters). An id is `<nanosecond timestamp>-<run id>-<sequence>`,
  so it is unique across processes and chronologically sortable: the merge
  unions the two copies' evidence by id, which keeps a window they share
  counted once and a concurrent increment counted once, and its result does not
  depend on which writer saved first. `consecutive_failures` follows the newest
  verdict instead of the larger counter, so a streak a later success had
  cleared is not resurrected. A record from before the ids existed cannot be
  unioned, so it merges by a documented tie-break on
  `(last_seen, updated_at, revision)`: the fresher record wins whole, the
  in-memory copy on an exact tie, and nothing newer is ever replaced by
  something older. `history_file_lock` is unchanged, and the file still grows
  by a bounded ledger (32 ids) per record.
- The proxy-health merge no longer inflates the counters of a hot proxy. The
  `counted_ids` ledger is a sliding *suffix* of a record's own attempt history,
  so on any proxy with more than the 32-id cap of attempts — the normal state of
  a proxy the pool re-probes hourly — the ledger had already rolled past the
  oldest ids. The merge read "the other copy holds an id mine does not" as
  "an increment I never counted", and those rolled-out ids are increments the
  record *had* counted: they were re-added on every single save. `attempts` and
  `successes` therefore drifted upward without bound on exactly the proxies the
  history exists to judge, corrupting the ban ladder and the success rate they
  feed. Both ledgers are suffixes of one shared history, so they are
  positionally comparable: the merge now takes the larger total as the base and
  adds only the other copy's ids at or above the base's ledger *reach*
  (`attempts - len(counted_ids)`). Below that reach an id is one the base
  already counted and merely lost from its window, so it is skipped. The
  residual bound is stated, not hidden: when a fork is more than 32 probes
  deeper than the base's window, an increment in that gap is not added — a
  bounded under-count that is recoverable, where adding it was the double
  count. A record whose ledger claims more increments than it has attempts is
  refused whole and falls back to the tie-break, so a hand-edited file cannot
  make the merge read positions that do not exist.
- The empty-slice publish guard is unconditional, and
  `publisher.min_publish_configs: 0` now means only what it documents. The
  guard used to live inside the `min_publish_configs > 0` branch, so the
  documented "publish whatever this run produced" opt-out also switched off the
  protection that keeps a watermark-only split or mix from overwriting a
  working published file; it was then exempted again for fully empty runs,
  which is exactly the case where *every* artifact is a placeholder. So
  `min_publish_configs: 0` published a full set of empty files over the live
  subscription and retired every list at once. Nothing that holds no
  publishable config is published any more, whatever the floor says: the
  numeric count floor is the only thing the setting controls. The guard also
  reaches the outputs it could not see before — the combined subscription was
  excluded from it (only the count floor covered it), and a combined written
  through the normal writer after the fail-closed dedup/sort stages emptied it
  is non-empty on disk, so neither the recorded empty-output set nor a
  byte-size check saw it. The publish plan now reads each subscription file
  back and withholds one whose decoded body holds nothing but the display
  watermark (and a Clash twin whose `proxies:` list is empty), so a broken
  aggregate stage can no longer retire a working subscription. Retired
  per-country location files keep publishing their placeholder: that is how a
  country which disappeared remotely stops being served.
- The mid-run pool-collapse rule has a documented, deterministic contract, and
  it no longer mistakes an uncheckable proxy for a dead one. The floor it
  compares the survivors against is `min(configured min_proxies, entries the
  self-check actually dialled)`: capped, so a one-to-three-proxy deployment
  keeps its verdicts at the default ten-proxy floor, and the full floor for an
  established pool, so a pool that reached `min_proxies` and then fell under it
  is still a collapse. The cap used the *previous* pool size, which counted
  entries the check could not attempt at all (a malformed URL, an unimportable
  probe library) as members of the pool: a two-proxy pool that survived whole
  read as a collapse and every TCP/TLS verdict collected for that list was
  discarded. Such an entry is still neither a survivor nor a death — not
  banned, not recorded — it just no longer moves the floor. A pool that was
  *entirely* uncheckable measures `checkable = 0`, so only "nothing usable is
  left at all" can call it a collapse. The self-check now reports its own
  accounting (`attempted` / `checkable` / `alive` / `uncheckable`, published as
  `validation.pool_precheck` in `output/run-summary.json`), so "the pool died"
  is distinguishable from "the pool could not be checked" without reading the
  log. The contract and the keys are documented in
  [docs/OPERATIONS.md](docs/OPERATIONS.md#proxy-pool-lifecycle).
- An unconfirmed Xray/sing-box termination no longer leaks its SOCKS port
  number forever. A child that could not be confirmed dead kept the number
  reserved for the life of the process, so a long `--continuous` run burned one
  ephemeral port per ambiguous kill until the reservation set covered the whole
  range. The number is now *quarantined* and re-proved instead: the oldest
  quarantined numbers are retried on every reservation and handed out again
  only after an exclusive loopback bind of them succeeds — a live listener makes
  that bind fail, so the reaper cannot race one. The quarantine is capped
  (`_MAX_QUARANTINED_PORTS`); at the cap a probe is refused a number (NO
  verdict, retried next run) rather than handed one whose owner is unknown, so
  the reservation set is bounded instead of merely "usually reclaimed". The
  ambiguous kill still discards the verdict, so no probe can report liveness
  through a listener this process cannot account for.
- The TCP header obfuscation is preserved instead of normalized away. The
  parsers read `type`/`headerType`, decided the value was cosmetic and dropped
  it, so `net=tcp, type=http` — the standard HTTP/1.1-request framing — was
  published as plain TCP: an entry a subscriber's client dials without the
  request the server expects, and a config the L3 probe never exercised in that
  form. It is now a `Config` field, part of the dedup identity (two links that
  differ only in the header reach different endpoints and used to collapse),
  compiled into the Xray probe config (`tcpSettings.header`, with
  `request.path` as the list Xray actually requires) and into the Mihomo entry
  (`network: http` + `http-opts`, whose documented shape is a `method` string, a
  path *list* and `"Name: value"` header strings — the writer emitted a bare
  path string). sing-box serves only the four protocols that have no such
  stream, so it refuses such a config instead of probing the bare endpoint.
- A header obfuscation no writer implements is no longer silently downgraded to
  plain TCP. `wechat-video`, `srtp`, `dtls`, `wireguard`, `tls` and any unknown
  value are refused with an explicit reason, counted in `tls_policy`, and
  withheld from both twins; a recognised value on a non-TCP transport is
  normalized away at parse time (the field cannot apply there, and v2rayN only
  emits it for `net=tcp`) instead of riding along in the raw link as a field
  every client ignores.
- `type=http`/`net=http` is the HTTP/2 **transport**, not the TCP-HTTP header,
  and the two are no longer conflated. The alias is folded onto `h2` (so both
  spellings dedup and take one path) and refused with an explicit reason: the
  pinned Xray core removed H2, and the QUIC stage serves only
  Hysteria2/TUIC/AnyTLS/ShadowTLS, which cannot carry it — so no stage here can
  verify such a config. It used to be published as Mihomo's `network: http`,
  which is HTTP/1.1 request framing: a different protocol, shipped as if it had
  been verified. The base64 twin and the Mihomo twin now agree on the supported
  transports, and the clash writer's `h2-opts` branch is gone with it.
- An unknown transport (`kcp`, `quic` on a VLESS link, a typo) and an unknown
  `security` value are rejected by the parser *with a logged reason* instead of
  vanishing silently, and a hand-built or reloaded `Config` carrying one is
  refused by the publication gate instead of being dialled as plain TCP.
- Country detection from a hostname follows one documented rule instead of two
  half-rules, and no longer reads instance numbering as a country. The
  conservative fix had removed the false stamps (`id2`, `it3`, `at5`, `es1`)
  by restricting the word-like codes (`US IN ID AT BE IT MY TH ES`) to a
  complete DNS label, but it took the *safe* codes with it: `example.de` — a
  ccTLD, the single most reliable host stamp there is — stopped resolving, as
  did `media-se.com` and `cdn-edge-jp.example.net`, where the code closes a
  hyphenated label. Hostnames now use three tiers, in order: a `code` prefix
  followed by `-`/`_`/digit/dot, the whole-label ordinal token `us-01` (US
  only, the one ambiguous code whose numbered label is worth reading), and a
  complete DNS label for every code. A digit-suffixed label is never a stamp
  on its own, so `us1-node`/`id-2` stay unstamped unless an independent remark
  or city signal confirms them, and the three classes are checked at import to
  partition the supported set. On a 5402-config corpus from the shipped
  sources: 2310 -> 2870 configs placed (42.8% -> 53.1%), 560 newly detected
  and 6 re-coded to a ccTLD in an earlier field, none lost.
- GeoIP can correct a hostname-only country. The parse stage stamped every
  detected code, including a guess taken from the hostname, into
  `Config.country` — which is what `filter_countries` skips, so a wrong
  hostname guess ("de01.example.com" fronting a Dutch server) was frozen into
  the output and the lookup that could get it right never ran. Only a
  remark-derived code is frozen now; a hostname-derived one goes to GeoIP
  first and falls back to the same hostname rule in the country filter, so it
  is deferred, never lost. The GeoIP input grows by the hostname-only
  matches it used to skip (251 configs on that corpus), which the offline mmdb
  absorbs for free.

- Certificate verification is now bypassed nowhere, for every protocol. VMess
  read `allowInsecure` / `allow_insecure` / `allowinsecure` and the `pinSHA256`
  family, and VLESS/Trojan ignored all of them, so one and the same server was
  dropped as a vmess link while the vless/trojan spelling of it was published
  with the link's own `allowInsecure=1` still in the raw link handed to
  subscribers. One policy (`INSECURE_L3_POLICY` in `src/parsers/base.py`) now
  decides for all of them: every parser records the flag, the Xray and sing-box
  probes refuse an explicit bypass, and BOTH output twins withhold the config —
  independent of `xray_enabled` / `xray_drop_unsupported`, so an L3 stage turned
  off is not a way to publish one. A pinned config stays publishable and is now
  published as `skip-cert-verify: false` plus Mihomo's `fingerprint`: a pin
  emitted next to the link's own bypass is the same unchecked peer, because a
  client that skips verification does not check the digest. sing-box cannot
  enforce a pin, so pinned QUIC configs stay unsupported (fail closed), and
  `tls_verify_certificates` keeps its own, earlier meaning — it cannot loosen
  this. Documented in README.md, `docs/OPERATIONS.md`, SECURITY.md and the
  comments next to the two settings.
- A crashed source keeps its metadata. `SourceManager.fetch_all` builds the
  error result itself when a task raises, and stopped at `SourceResult`'s
  dataclass defaults, so the parse stage read `mixed` and no country for a
  source that had declared a `list_type` and a `default_country` — the one place
  where a source's own hints silently vanished. The branch now reads both
  through the same helpers the success path uses, and a hint that cannot be read
  degrades to the default instead of raising a second time inside the gather
  loop, where it would have discarded every other source's results.
- The sing-box probe dials the TUIC credential the parser stored. It re-split
  the stored value and stripped the password half a second time, so a password
  that really begins (or ends) in whitespace was dialled as a different string
  than the base64 twin publishes and the Clash twin writes. Both halves now come
  from the one documented rule (`parse_tuic_credential`), which is what the other
  two consumers use. A v4 opaque token — including one that contains `:` — stays
  unsupported there instead of being re-split into an invented uuid/password
  pair the server never issued.
- A negative output cap now fails closed everywhere it is read. `0` stays the
  documented "unlimited" spelling, but `-1` used to share that branch:
  `limit_per_country(max_per_country=-1)` returned the whole list with the quota
  switched off, `merge_and_filter(max_total=-1)` applied no total cap, and
  `Aggregator._country_balanced_limit(max_total=-1)` published every candidate.
  One typo therefore shipped an unreviewed, unbounded set to every subscriber.
  All three now produce an empty result, matching the fail-closed policy the
  dedup and sort/limit stages already use. (The runner and the strict settings
  schema already rejected negatives; the library and aggregate-stage entry
  points did not.)
- The deployment script's guards run again. The script lived at
  `<repo>/../outputs/deploy_vpnparser.ps1`, outside the checkout, so all seven
  of its supply-chain tests skipped in every fresh CI clone: the staged-secret
  scan, the git-config isolation and the pushed-HEAD verification protected
  nothing. It is now tracked as `tools/deploy_vpnparser.ps1` with its
  security-critical logic in `tools/DeployVpnParser/DeployVpnParser.psm1`, and
  `tests/test_deploy_script.py` drives those functions directly (importing the
  module instead of re-creating it with `Invoke-Expression` over AST text). The
  old path is kept as a thin wrapper that only carries the machine-local
  defaults and delegates; it holds no logic and is not required.
- A `pyproject.toml` dependency bump can no longer land without a regenerated
  lock. Dependabot's pip ecosystem cannot produce `requirements-dev.lock`
  (`.lock` is not a manifest it knows), so every such PR left CI installing the
  previously pinned versions and the new floor was exercised nowhere. CI now
  fails when a declared `>=` bound is ahead of the pinned version. No
  dependabot command was added: an unknown command is rejected and fails the
  whole update run.
- Two proxy-pool tests no longer depend on the developer's shell. An exported
  `VALIDATOR_PROXY` is read as an explicit `proxy_url`, so the two tests that
  expect the empty/pool path failed on a machine that had one. The variable is
  now cleared for every test.
- The pip cache key matches the install. All five `ci.yml` jobs installed from
  `requirements-dev.lock` while keying the cache on `pyproject.toml`, so a
  dependabot lock bump did not invalidate the cache and a stale wheel set could
  be served to a run that had to install different pinned versions.
- `config/settings.yaml` no longer documents a `proxy_pool` budget the file
  contradicts: the comment above `max_candidates: 800` said 300.

- `config/sources.json` is read as `utf-8-sig`, like the settings loaders. A
  Windows PowerShell 5.1 redirect writes a BOM, and `json.load` rejected the
  leading U+FEFF with "Expecting value", so the whole run aborted at manager
  construction over a byte-order mark.
- A fetch that fails inside `SourceManager.fetch_source` reports the
  `default_country` its source declared. The exception branch passed `list_type`
  but dropped the hint, so a failed source was the one result the parse stage
  read as "no country".
- An empty (or whitespace-only) raw file is no longer charged as a retained
  file. Every caller drops it, so a directory of empty files spent
  `max_files_per_source` on content that never reached a parser. The raw branch
  of the directory crawl also counts decoded subscription links now — it was
  the one fetch path that could walk straight through the link ceilings — and
  the charge still happens exactly once, inside `fetch_raw_file`.
- The GitHub Contents API base64 payload has an explicit decoded-size ceiling
  derived from `MAX_RAW_FILE_BYTES`, decided from the encoded length before
  `b64decode` allocates. The transfer/JSON limits are unchanged, and an
  oversized blob falls through to the raw download, which enforces the same
  bound while streaming.
- One per-config wall-clock ceiling now covers a finite
  `proxy_attempts_per_config` in the TCP stage, not just the "try the whole
  pool" mode: N candidates used to cost N x (connect timeout + SOCKS grace) of
  stage-semaphore time each. Exhausting it is a no verdict, never "dead".
- The Telegram notifier logs a failed `git show` instead of silently
  returning an empty baseline, and the report renders a country row with a
  missing or unparseable count as unknown instead of dropping it — the line no
  longer disagrees with the total printed next to it.
- `is_garbage_config` rejects documentation (RFC 2606 `example.*`, RFC 6761
  `.test`/`.invalid`) and loopback (`localhost` and relatives) host NAMES,
  matching the address guard without a DNS query and without touching a
  legitimate public domain that merely contains a reserved word. The guard
  itself now decides a loopback name before resolving, which is the only check
  left under `check_hostnames: false` — that path used to hand `localhost` to a
  real connect.
- A remark is HTML-unescaped (semicolon-terminated entities only) and NFC
  normalized BEFORE the length cap. Two spellings of one visible name used to
  survive as two Clash proxy names, inventing a "base #2" the user never saw.
- `find_all_links` strips sentence punctuation from the URI part only. `?`,
  `.` and `~` are ordinary characters inside a link fragment, and stripping them
  truncated remarks (which then collided in the Clash name space); prose and
  markdown splitting around the URI is unchanged.
- The Clash writer publishes the stored credential verbatim (one documented
  rule: percent-decode and strip once, in the parser) instead of re-stripping
  both halves of a TUIC v5 pair, which silently rewrote a password whose value
  really ends in whitespace. Proxy names are capped at 128 characters with a
  deterministic digest of the full name, so long remarks sharing a prefix keep
  distinct names.
- `merger` survives a giant int latency/quality score. `math.isnan(10 ** 400)`
  — and `math.isfinite` with it — raise `OverflowError`, which escaped the sort
  key and took the whole `sorted()` call down; such a value now saturates to a
  signed infinity and keeps its place by magnitude.
- The published Clash document states in-file that it is a subscription payload
  (`proxies:` only, to be referenced from `proxy-providers`), next to the
  `subscription-clash.yaml` name and the module docstring. No ruleset is
  invented: group names and routing policy belong to the importing profile.
- The degraded-run detector uses one coherent threshold. The zero-alive rule
  fired from 50 checked configs while the near-zero rate rule needed 100 and a
  rate strictly below 2%, so 1-2 survivors out of 50-99 checked configs — the
  exact shape of a dead probe pool — was reported as a healthy "ok" run. Both
  rules now share the 50-config floor and an inclusive 2% boundary; lists below
  50 checked configs stay unflagged, and a mixed xray + sing-box run keeps the
  generic "checked" wording because the canonical count is the sum of both.
- Deduplication and sort/limit now fail CLOSED. A missing
  `src.aggregator.merger` import, a `deduplicate()` crash, or a crash inside the
  country balancer used to return the input list (or `configs[:max_configs]`)
  and publish it: duplicates in every subscription, a lost country balance, and
  a per-country quota spent twice on one server. They now produce an empty
  result, so the output is written as a placeholder, recorded as empty, and the
  per-file publish floor keeps the last working published file.
- The empty-slice publish guard no longer rides on the count floor.
  `min_publish_configs: 0` (the documented "publish whatever this run produced"
  opt-out) also switched off the protection that keeps a watermark-only split or
  mix from overwriting a working published file. The opt-out covers the
  *count* floor only; an output holding zero configs is withheld on a populated
  run, and — after the unconditional-guard fix above — on a fully empty run
  too, where the floor is no longer treated as a switch for publishing
  placeholders.
- `publisher.mix_whitelist_count` is honoured like `mix_blacklist_count`. In
  unlimited mode the configured whitelist cap was overwritten with
  `len(candidates)` and the key did nothing, and an unconfigured side could warn
  about a shortfall that was only the per-country quota applied upstream.
- The whitelist RU quota rounds instead of truncating. `int(max_total *
  whitelist_ru_ratio)` turned a cap of 7 with the default 0.8 into 5 RU / 2 EU
  where the configured share is 5.6 / 1.4; the EU side is the exact remainder,
  so the two quotas still add up to the cap.
- `aggregator.max_configs_in_output` no longer treats a negative value as
  "unlimited". `-1` was clamped to 0, the documented unlimited spelling, so one
  typo turned the per-file cap off in both the runner and the aggregate stage.
  The strict settings schema now rejects negatives (and non-integral floats in
  every integer-typed number key), and the lenient readers fall back to the
  documented default 500. Keys read with `as_float` (timeouts, rates, ratios)
  keep accepting fractional values.
- A proxy self-check that cannot run is no longer answered with "dead proxy".
  `_proxy_connects_to` returned `False` for every exception, so an
  `ImportError` of the probe library or a malformed SOCKS URL was recorded as an
  ordinary health failure and walked the candidate into a ban. Configuration and
  library faults now raise `ProxyPoolConfigError`, are logged once per distinct
  cause, and produce no health verdict; genuine connection failures still record
  one and still ban.
- The per-run LLM fallback budget is reset by `LinkParser.run()`. The stage
  object outlives a run (`--continuous`, library reuse), so the second run
  inherited the first run's paid-call counters and the fallback silently did
  nothing for the rest of the process lifetime.
- The run summary and the publish commit message share one explicit UTC
  timestamp format. The summary used `gmtime` and the commit message local
  time, so the same run's files carried two different clocks and a runner in
  UTC-5 committed a timestamp five hours ahead of its own summary.
- Documented that `validator.verification_ttl_minutes` only has an effect while
  `quality.health_history_enabled` is true: the "recently passed" window is
  read from the per-config health history, so with the history off the TTL split
  silently does nothing.

### Added

- Publication history reserve and continuity guard: published split files from the last 48 hours are replayed through strict validation on full runs (`publisher.history_hours`), unchanged files report their age (`publisher.stale_after_hours`), and a drop of more than half is withheld as `metadata_only` until two comparable conclusive runs confirm it. Reserve links stay out of the run summary and synthetic source health; the publishing job fetches 160 commits to cover the window.
- No-verdict diagnostics: Xray and sing-box record the cause on every unprobed config (`xray_no_verdict_reason`), summarize counts and attempt outcomes in `run-summary.json` (`*_no_verdict_reasons`, `*_attempt_results`, `*_recovered_after_inconclusive`), and print the no-verdict count and top causes in reports. Transient causes are retried within the existing attempt, ceiling and deadline budgets; transfer timeouts keep fallback-server and server-pin rotation semantics.
- Telegram marks partially updated and metadata-only held subscriptions, shows the preserved file count and age instead of `Mix 0/48`, and warns about stale published files.
- `requirements-dev.lock` is now refreshed by
  [`.github/workflows/lock.yml`](.github/workflows/lock.yml) instead of by
  whoever remembers a CI error. Dependabot raises the `>=` floors in
  `pyproject.toml` and cannot rebuild the lock — `.lock` is not a manifest it
  knows, and a `commands:` entry asking it to run pip-compile is rejected as an
  unknown command, which fails the entire update run — so every dependabot PR
  left CI installing the previously pinned versions and the new floor was
  exercised nowhere, including the CI job that exists precisely to try a new
  version before the lock is rebuilt. The gap had a guard (a floor the lock does
  not satisfy fails the test job) but the step it named, `make lock`, was
  manual and unowned. The new weekly + manual job runs exactly that command with
  the hash-locked toolchain, verifies the result with
  `pip install --require-hashes --dry-run --ignore-installed` (a dry run with
  `--ignore-installed` so pip really resolves and hash-verifies every entry
  instead of reporting the already-installed ones as satisfied), and opens or
  updates the PR. It adds no new trust: the only actions it uses are the same
  SHA pins `ci.yml` already runs, and it authenticates with the built-in job
  token — workflow-level `contents: read`, job-level `contents: write` +
  `pull-requests: write`, no repository secret and no PAT. The token reaches
  `gh` through the environment and is never expanded into a `run:` block, and
  the bot's branch is advanced by replaying the new commit on top of the
  previous one, so the push is a plain fast-forward with no force push.
- `tools/_harness.py`, the shared harness the functional proofs run under. It
  owns the `--offline` network block, the `WARNING`-and-above gate, the two-way
  `expect_warning` registration and the scratch-directory lifecycle every proof
  under `tools/` now uses, so the guarantee is one piece of code rather than five
  copies of it. A CI `tools` job runs all five proofs on `ubuntu-latest` and
  `windows-latest`, and the test suite runs them too.
- `validator.allow_insecure_tls` (default `false`): the one explicit opt-in that
  accepts a link asking to skip certificate verification. Until now the policy
  was absolute — every protocol read `insecure`/`allowInsecure`, the L3 probes
  refused it, both twins withheld it — which left an operator hosting their own
  instance no supported way to keep a self-signed endpoint, and no way to say
  "I accept this" that a reader could audit. With the setting on, the bypass is
  applied *consistently* instead of by accident: the Xray config carries
  `tlsSettings.allowInsecure`, the sing-box config `tls.insecure: true`, the
  Mihomo twin `skip-cert-verify: true`, and the base64 subscription keeps the
  link's own flag. The probes and the writers are handed the same value, so an
  "alive" verdict always describes the handshake a subscriber will make. It is
  `false` in every shipped configuration, is not a per-source or per-list knob,
  and nothing turns it on implicitly. A certificate pin still wins over the
  bypass in both directions: a pinned config is verified by chain *and* digest
  and is never published with verification relaxed, even with the setting on.
  Documented in `config/settings.yaml`, README.md, `docs/OPERATIONS.md`
  ("TLS and `insecure`") and SECURITY.md.
- The certificate-verification and transport outcome of a run is now a number,
  not a log line: `output/run-summary.json` gained a `tls_policy` block
  (`allow_insecure_tls`, `published_bypass`, `withheld_bypass`,
  `withheld_transport`, `withheld_header`), and the write stage logs one loud
  line per cause — the old per-config `debug` lines are not something an
  operator reads, and a hostile source could ship thousands of bypass links.

- `run-summary.json` reports output degeneration: `same_content_outputs` lists
  groups of two or more byte-identical outputs, and `degraded_reasons` names an
  empty `whitelist` slice. `combined` / `blacklist` / `mix` collapsing to the
  same bytes is a real failure mode that every recorded count still reported as
  healthy. Both are signals only — no file is dropped because of them, and empty
  runs are exempt (their placeholders are identical by construction).

- A DNS lookup that spent its whole budget waiting for a resolver thread
  leaked that thread's slot. `_lookup_slots` is a process-wide budget, and
  nothing reclaimed a slot taken just before the deadline check fired: after
  enough such lookups every later one waited for a thread that could no longer
  be created and reported "did not resolve" — the verdict the SSRF guard has to
  keep separate from a real answer.
- `write_text_atomic` and `write_subscription` clean up their `.tmp` file for
  every exception, not just for `Exception`. A Ctrl-C or a cancelled task
  between `mkstemp` and `os.replace` stranded a temp file next to the run
  summary, the health history and the published subscription.
- The location-output cleanup reserves the configured `clash_output_file`. A
  Clash twin spelled `subscription-*.txt` inside `location_output_dir` was
  deleted by the cleanup moments after being written — and then rewritten as an
  empty subscription — while the run summary and the publish plan still named
  it, so subscribers silently lost their Mihomo config.
- GitHub tree listings are awaited through `asyncio.shield`, and the cache entry
  is evicted by the task that owns the fetch. One caller giving up (its own
  timeout, a shutdown) used to cancel the shared Trees request and hand every
  sibling a `CancelledError`.
- The GitHub client's `api_base` preflight runs once per client instead of
  once per request. The origin is pinned to a literal and every request is
  re-resolved by the pinned transport anyway, so the repeat was a fresh
  `getaddrinfo` in front of every API call. Only an affirmative verdict is
  cached, and a closed client re-earns it.
- The update workflow notifies on any run that finished the pipeline (exit 0 or
  3) and wrote a run summary, instead of only on `publish.state == published`.
  A metadata-only, unchanged or degraded run — exactly the ones an operator
  needs to hear about — produced no alert at all. The publish-failure gate stays
  a separate step, and the message reports the real publish state.
- The `Verify output` step runs for publishing runs only, and no longer exports
  a `run_status` variable nothing reads. A dry run's short output was reported
  through `Fail on stale publish` as a stale-publish symptom.
- The Telegram facts-history loader accepts only a list of strings, and the CLI
  reports an unexpected error as a failed send instead of exiting with a
  traceback. A single non-string entry in that file aborted the whole
  notification with an `AttributeError` from the rotation.
- `report._sibling_path` fails closed on a rejected relative `status_file`. It
  caught the traversal guard's `ValueError` and then re-read the raw
  candidate — handing the `..` back to the one caller that must be safe. The
  sibling is now resolved inside the project output directory.
- `allowed_countries_by_list` (and the other `*_by_list` blocks) now resolve
  list-type aliases and casing at runtime. The schema accepted `BLACKLIST:`,
  `black:` and `WL:`, stored the raw key, and the reader looked up the
  normalized name — so the override silently did nothing and the country
  filter published countries the operator had excluded.
- The country filter runs before deduplication. `dedup_key` deliberately
  excludes `remark` while country detection reads it, so an opaque duplicate
  could win dedup and the country filter then dropped the only link that would
  have been published.
- `dedup_key` emits its length prefix for empty fields too. An empty field used
  to contribute nothing, so `host="a", sni=None` hashed exactly like
  `host=None, sni="a"` and deduplicate() dropped a distinct live endpoint.
  Hysteria2 `?mport=` and an inactive `obfs-password` no longer split the key
  when the parser ignores them.
- A Clash write failure propagates instead of returning `0`. The stage read
  that as "Wrote 0 proxies", returned the path as a success, and the runner put
  the PREVIOUS run's Clash document into the publish set.
- An aliased publisher output path is refused before anything is written, and
  the publish validator now treats "Clash target == subscription" as invalid
  instead of validating the clobbered file as a good Clash twin. The check runs
  ahead of the write, so `--output` pointing at the Clash path can no longer
  replace the base64 subscription with a `proxies:` document.
- Per-source `timeout`/`attempts` reach GitHub-backed sources, and
  `include_files`/`exclude_files` are applied before the directory crawl
  instead of after, so excluded files no longer consume the file budget.
- The sing-box L3 probe honours the per-list direct-probe opt-out, so
  whitelist QUIC candidates are no longer probed through a foreign SOCKS exit.
- A TLS candidate-cap tail is dropped when no L3 stage follows, instead of
  being published with no verdict.
- The probe stderr handle is opened for reading, so a startup failure finally
  logs why; a non-ASCII `probe_urls` entry is dropped with a warning instead of
  aborting the whole L3 stage; a cancelled spawn closes the handle.
- The GeoIP database download has a wall-clock budget (httpx restarts its read
  timer per chunk, so a slow-drip server could stall the stage for hours), the
  rate limiter is reconfigured in place rather than replaced (a replacement
  created a second, independent request budget), and a transient SSRF-gate
  failure is no longer cached for the process lifetime.
- A corrupt or non-finite number in `health-history.json` or
  `proxy-health-history.json` no longer aborts the run — or every later save.
- `redact_proxy_url` masks `credentials`, `client_assertion` and
  percent-encoded parameter names, and `;`-delimited query parameters.
- Telegram notifications refuse redirects (the send URL carries the bot
  token), honour the `Retry-After` header, redact tokens from error output, and
  respect `telegram.enabled`; that flag is resolved from the project root, so
  it works from any directory.
- `validator.xray_location_asset` / `singbox_location_asset` are read instead
  of being accepted and ignored.
- Settings validation rejects non-finite and out-of-range numbers, type-checks
  `xray_candidate_limit` / `xray_max_alive` budgets, accepts an explicit `null`
  for the optional output paths, and rejects two publisher paths resolving to
  the same file.
- The update workflow's publish job checks out the event SHA instead of the
  branch tip, so a push during the validate window cannot mix an old wheel with
  new configuration.
- Country detection no longer reads `CONTACT US.` as United States, and picks
  the first flag emoji in a remark rather than whichever came first in a dict.
- `build/` is excluded from linting and ignored by git, so `ruff check .` no
  longer reports 93 errors from the generated copy.
- The deploy script runs the quality gates (lint, format, types, tests when
  present, settings validation) before committing, and is idempotent on a
  no-op re-run.
- `allowInsecure` / `insecure` / `pinSHA256` are still not mapped for
  VMess/VLESS/Trojan. An attempt to honour them was reverted: the L3 probe
  refuses any config that asks to skip certificate verification, so with
  `xray_drop_unsupported` the change would have deleted those configs instead
  of publishing them. `certificate_pin` remains the supported way to accept a
  self-signed endpoint.
- Publish dedup folds backslashes before comparing paths: on Linux
  `output\x.txt` (pathlib spelling) and `output/x.txt` (settings spelling)
  no longer publish the same file twice per run.
- `test_publish_no_owner_repo` clears ambient `GITHUB_*` variables first:
  Actions runners always export `GITHUB_REPOSITORY`, which used to satisfy
  target resolution in CI and push the test into the network-guarded
  publisher instead of the not-configured branch.
- Fast-track no longer crashes on a link-less published split: a present but
  config-less file (the steady state of a list that yields nothing alive,
  e.g. the watermark-only whitelist) is skipped with a warning while the
  remaining lists are revalidated; the skip lands in the run summary as
  degraded. A missing/unreadable split still refuses, and an empty input
  set still refuses — there is nothing to revalidate then.

- The mid-run proxy-pool recheck compares SURVIVOR SETS instead of completion
  order, and keeps the pool order for the probe slice. `validate_proxy_candidates`
  returns survivors as their probes finish, so a fully healthy pool was flagged
  poisoned whenever a slow proxy answered last - which discarded the run's
  verdicts. The pool rebuild now also triggers below half of an ODD pool
  (`2 * survivors < original`; the floor division needed one extra corpse).
- A single dead proxy no longer discards a run's TCP/TLS verdicts. The
  post-probe self-check only invalidates them on a real collapse: nothing of
  the probed pool answers any more (a rebuild does not count as survivors), or
  the survivors are below the configured `min_proxies`. A pool the search never
  managed to fill is judged against its own size.
- The effective per-list `xray_probe_via_proxies` decision is passed into
  `validate_configs_singbox`, which ignores pool URLs when it is false, so a
  future caller cannot force a foreign-SOCKS probe onto a list that opted out.
- An L3 early-stop trim is no longer read as a probe failure: the config was
  already proven alive, so it keeps its verdict, is not re-probed with a second
  budget and is not reset to "no verdict". The run's pass is recorded.
- A fail-open with no verdicts no longer republishes banned configs: the TCP
  stage returns the health-ban pre-filtered list (and stale bans are applied
  again when nothing was probed, since no config carries fresh evidence).
- A malformed `validator.proxy_pool.probe_extra_targets` row can no longer empty
  a required pool: the stage reuses the safe parser (unusable rows are dropped,
  ports are range-checked) instead of `int()`, which aborted the whole recheck.
  The strict settings schema rejects a non-numeric, non-positive or
  out-of-range port up front.
- `tls_min_alive_to_filter` is computed AFTER `tls_candidate_limit`, so the
  alive floor matches the set that is actually probed; a cap smaller than the
  floor no longer turns a perfect capped pass into a fail-open or a strict drop.
- A dead free pool no longer discards the configured `validator.proxy_url` /
  `VALIDATOR_PROXY`: the operator proxy is kept as the recovered fallback (the
  self-check never dials it), so a required pool reports one usable proxy
  instead of none.
- `tools/chk_run.py` no longer leaves a monkeypatched `SourceManager.fetch_all`
  behind. The proof replaced the class method at *import* time, so loading the
  script (a tooling test loads it by path) disabled source fetching for the rest
  of the interpreter: every later `fetch_all()` returned the proof's three
  fixture links. Under a serial run that was invisible — the importing test file
  sorts after `test_sources_manager.py`, so the leak outlived nothing that
  noticed it — and a parallel run put the two in one worker and turned
  `fetch_all()` into "one source named `mocked`" for seven tests. The patch is
  now a context manager around the one `runner.run()` call. A module-level
  monkeypatch in a script that is *imported by the test suite* is a shared-state
  leak by construction, whatever order the files happen to collect in.
- `apply_xray_location_asset` / `apply_singbox_location_asset` return `None`
  instead of echoing a `*_LOCATION_ASSET` value they had just rejected. The
  fallback was the raw environment value: un-stripped, unresolved (a relative
  path stayed relative, meaning a different directory for a child started in
  another working directory) and pointing at a directory that does not exist,
  handed to a caller that had just been warned the path was not a directory. The
  variable itself is left untouched — it is the operator's, and the child process
  inherits it either way.
- `split_output_files` no longer drops a key with no path in silence. It was the
  only one of the five collision cases in `_split_output_files` that logged
  nothing, so `{blacklist: }` produced no file and no message. The strict
  settings schema rejects an empty value, which is why only the lenient
  `PipelineRunner.__init__` path (the one every tool and helper uses) could
  reach it.
- A run summary with no settled publish state is no longer skipped in silence.
  `_publish_final_summary` refused a summary whose `publish` block lacks
  `state` — or contradicts itself — without logging, so a summary written by an
  older release degraded the follow-up publish to a no-op that no run log
  explained. It now logs what it found.
- `is_loopback_hostname` and its caller in `address_guard.classify_host` no
  longer describe themselves as narrower than they are. The predicate also
  refuses RFC 2606/6761 reserved names (`host.test`, `a.invalid`,
  `sub.localhost`) in any non-leftmost label, and `classify_host`'s comment
  claimed the opposite ("documentation names are deliberately NOT refused here").
  The fail-closed behaviour is correct and unchanged — a reserved name resolves
  to loopback or to nothing, so dialling one is an SSRF attempt, and refusing it
  by name also saves a resolver slot. What changed is that the code now says so,
  and points at `is_reserved_hostname` for the "a template, not a server"
  question, which is the predicate the garbage filter actually wants.
- A source byte the encoding cannot represent no longer becomes a different
  password in a published link (R4). Source bodies were decoded with
  `errors="replace"`, so an undecodable byte turned into U+FFFD *inside the
  link*: a subscriber received a config whose password was not the server's
  password — a config the pipeline had verified, dead in every client. Decoding
  is now `errors="surrogateescape"` (`utils/http.read_limited_text`), so the
  original byte survives and the decision is made on the real bytes:
  - a byte in the **credential** region (everything before `#`) is **refused**
    with a logged reason, in the one place that already decides membership
    (`aggregator/output._safe_raw_link`, so the writers, the counts and the run
    summary cannot disagree). U+FFFD is a different password and the raw byte
    cannot be spelled in a text artifact — there is no third option, and a link
    that cannot be reproduced is not published. It was published before;
  - a byte in the **fragment** is cosmetic, and drops to U+FFFD
    (`parsers/base._normalize_remark`), so a cp1251 display name no longer costs
    the working server behind it, and every artifact stays encodable UTF-8.
  Two consequences found while doing it, both real on their own:
  - `Config.dedup_key` hashed with `errors="ignore"`, so two configs whose
    credentials differed only in an undecodable byte encoded to the same string
    and `deduplicate()` published only whichever arrived first — two different
    servers silently merged. The encode is now `surrogatepass`: still total,
    but injective.
  - `xray_probe._rotated_proxy_urls_for_config` built its rotation cache key
    with a strict `.encode()`, so one surrogate-carrying credential raised
    `UnicodeEncodeError` out of the liveness stage. It encodes with
    `surrogatepass` now — a cache key must never be what kills a run.
- Percent-decoding has one total helper instead of three dead handlers
  (`parsers/base._safe_unquote`). A review found the defence in exactly the
  wrong places: three `try/except` blocks wrapped `urllib.parse.unquote` around
  harmless query text and were unreachable (it cannot raise for a `str` on
  3.11-3.13 — it decodes each escape with `errors="replace"`), while
  `is_garbage_config` and `parse_password_host_port`, which turn a *credential*
  into a `Config` field, called `unquote` bare. One documented guard is now used
  by every credential decode (vless, trojan, tuic, hysteria2, the garbage
  filter, query parsing, remark extraction). The one behaviour change is
  deliberate: a parameter whose decode fails is now read as written instead of
  being dropped, because a `?insecure=1` that disappears publishes a config the
  pipeline never checked.
- Property-based coverage for the protocol parsers
  (`tests/test_parsers_property.py`, 47 tests). `hypothesis` was declared and
  mentioned in `AGENTS.md` while a single `@given` existed, and that one file
  fuzzed the shared helpers rather than the parsers. The parsers are where the
  pipeline's crashes have come from — a lone surrogate from a vmess JSON payload
  reached `dedup_key`'s `.encode()`, a non-`str` `remark` reached
  `is_garbage_config`'s `.upper()`, and both killed a whole run — so the new
  layer asserts the two properties an example table cannot enumerate:
  **totality** (no input, however hostile, makes a parser raise or return a
  malformed `Config`) and **round-trip identity** (a link built from generated
  components parses back to exactly those components). Truncation is pinned
  separately for the base64 protocols: a proper prefix of a vmess payload must
  not yield a config for a *different* server, and a prefix of a vless link must
  not borrow another credential. The refusal direction is asserted too, because
  round-trip properties alone pass just as happily on a parser that accepts
  everything. Every property runs derandomized under a real per-example
  deadline, matching `test_parsers_fuzz.py`.
- Edge-path tests for the modules whose uncovered branches are timeout and
  cleanup logic, not trivia: `tests/test_net_edge_paths.py` (the SSRF-pinning
  transport: constructor validation, resolver answers of the wrong type, the
  `Host` header for a non-default port, the resolve-timeout fallback chain, and
  the unread-stream retry rule), `tests/test_probe_edge_paths.py` (the Xray and
  sing-box probes: the three `CancelledError` cleanup paths and the guarantee
  that no probe task survives a cancellation, the direct-IP fail-closed path, the
  non-finite latency baseline, the reserved-TLD address rules) and
  `tests/test_runner_and_base_edge_paths.py` (the publish-summary follow-up, the
  output-plan validation, and the `dedup_key` / `split_host_port` /
  `parse_certificate_pin` guards). `src/scheduler/runner.py` is now at 100%
  line coverage and the total moved from 97.73% to 98.79%. The handful of
  remaining lines in those modules are unreachable defensive guards — a
  `task.cancel()` inside a handler `asyncio.gather` has already completed, and
  `urllib.parse.unquote` cannot raise on 3.11+ — and were left uncovered rather
  than reached with a contrived test.

### Changed

- The probe stage's fake clocks no longer fake a whole `time` module.
  `test_validate_time_budget_skips_without_verdict` patched
  `xray_probe.time` with a `MagicMock`, and the stage-start sweep
  (`_sweep_stale_probe_dirs`, run on a worker thread before the first probe)
  compares `time.time()` against real directory mtimes — so the mock clock met
  a real `float` and raised `TypeError: '<' not supported between instances of
  'MagicMock' and 'float'`. It fired only on a machine whose system temp dir
  happened to hold a leftover `vpnparser-xray-*`/`vpnparser-singbox-*`
  directory, which is why it was seen once and never reproduced. `conftest` now
  exports `ScriptedClock` (a scripted `time.monotonic`) and `ManualClock` (a
  clock the test advances by hand), both of which fake only the seams a test
  names and delegate every other attribute to the real `time` module, so a fake
  clock can no longer be compared against real data. The four private
  duplicates those replaced (`_StepClock`, `_FakeMonotonic`, the inline
  `Clock` classes, `test_tls_check`'s `_ManualClock`) are gone. The probe temp
  root is now pinned suite-wide by an autouse `conftest` fixture rather than an
  opt-in one — a session-scoped pin (which is what covers the module-scoped
  end-to-end pipeline run) plus a function-scoped pin to each test's own
  `tmp_path` — so the sweep still runs for real, against the test's own empty
  temp root instead of the developer's. A test no longer has to name
  `isolated_probe_tempdir` to be protected, and one that needs a different root
  asks for `nested_probe_tempdir`; the pin is fail-closed, refusing both the
  real system temp dir and anything outside the session's own sandbox, so there
  is no path back to `%TEMP%`. No source behaviour changed: the budget,
  per-config ceiling and timeout heuristics assert exactly what they did before,
  production keeps its `%TEMP%` default, and the sweep's own reclaim/skip/error
  tests now use the shared fixtures instead of repeating the monkeypatch.
- The test suite no longer inherits an ambient `VPNPARSER_PROJECT_ROOT`. That
  variable outranks the anchor `conftest` patches, so an exported copy sent
  every relative output path back into the developer's real working tree for
  the rest of the session. It is now dropped per test, and a higher-scoped
  fixture that needs a project root of its own sets it back for its own body.
- The end-to-end pipeline fixture is module-scoped. It runs the real pipeline
  and was function-scoped, so the whole run was repeated 13 times for 13
  assertions that only read the produced files. It now builds its own project
  root under `tmp_path_factory` and re-applies the DNS guard for the duration
  of the run, so module scope does not cost isolation.
- The ReDoS regression guards can fail again. The ad-filter test used an 8 KB
  remark against a 5 s budget while the remark is capped at 256 chars and the
  ad scan at 512, so it could not reach the 80-320 KB range where the
  pre-fix `v2ray.*pool` was quadratic, and the fuzz test ran with
  `deadline=None` while asserting only determinism. The pattern's scan window
  is now asserted as a countable bound, the pattern is driven directly at the
  measured 320 KB danger size, and `find_all_links` has a real growth
  assertion plus an over-cap rejection test.
- `tools/chk_agg.py` moved from the workspace root into `tools/`, next to the
  other functional proofs, with the `sys.path` bootstrap the rest of them have.
  It could not be run from a fresh clone before (`ModuleNotFoundError: src`
  without an editable install), and nothing in CI noticed. CI now compiles and
  imports every module under `tools/` under a network guard. It also dropped a
  pointless `asyncio` wrapper around purely blocking file IO.
- Replaced the partial development pin file with a hash-locked, cross-platform
  `pip-compile` closure containing the runtime dependencies, `dev` extra,
  transitive dependencies, and build requirements. `build` and `pip-tools` are
  now declared dev tools.
- CI and the update workflow consume the same lock. The validated wheel and
  lock travel together to the publish job; that job installs the wheel through
  a generated SHA-256 requirement and resolves only its runtime closure instead
  of the development tool set.
- Required `pip>=26.2` in CI and the Makefile before dependency installation.
- The wheel smoke test now runs from an external working directory and checks
  project-root settings, sources, and `.env` resolution without network access.
- The publish plan is built and validated off the event loop.
- `runbook` now documents one commit per run (Git Data API), not one per file.
- `make clean` covers every generated and stray artifact the repository
  accumulates: the stale `build/lib` snapshot, `.hypothesis`, the scratch
  directories of the `tools/*.py` proofs (`vpnparser-e2e-*`, `chk_run_*`,
  `chk_agg_*`), the `output/` probe and health-history scratch files (never
  runtime outputs, never committed) with their transient `.lock` files, and
  captured `*.err`/`*.log` files. Two zero-byte files at the root were pure
  shell accidents — `$null` from a POSIX redirect that `cmd.exe` turned into a
  filename, and a glob slip — and a name that reads like a shell expression is
  exactly what a reviewer waves through, so both are now removed by `make clean`
  and listed in `.gitignore` so a recurrence is ignored rather than committed.
  The generated subscriptions in `output/` are still left alone: they are the
  files this project publishes and a local run may still need them.
- The CI test job runs the suite in parallel
  (`pytest -n auto --dist loadscope`), which takes it from ~16 min to ~3.5 min on
  four workers. `--dist loadscope` keeps a module or class inside one worker, so
  the shared module state a test file builds is not split across processes. The
  parallel flag is deliberately *not* in `addopts`: a parallel run reorders
  files across processes, which is precisely what hides an order-dependent state
  leak — it is how the `tools/chk_run.py` monkeypatch above was found — so the
  default local run stays serial and keeps catching that class, and the
  deploy/publish path (`tools/deploy_vpnparser.ps1`) stays serial for the same
  reason. `pytest-xdist` is a new dev dependency, pinned in
  `requirements-dev.lock` with hashes like everything else there.
- The run summary carries a run-level verdict: `validation.alive_total`,
  `validation.checked_total` and `validation.alive_pct` (O4). The per-list
  counts were there, but a dashboard or a CI gate had to re-derive the
  backend-selection rules to read anything, and there was no number to read at
  all when Xray was disabled — a run with `xray_enabled: false` had no xray
  counters, so anything reading them reported `alive=0` for ever, which is how
  "every config is dead" and "nothing was checked" ended up looking the same
  (O1). The totals are summed over the source lists, which are disjoint at the
  liveness stage, and each list's canonical counts come from the check that
  actually ran (xray, else singbox, else tls, else tcp). `alive_pct` is `None`
  — never `0` — when nothing was checked, so a gate written as
  `alive_pct < 50` cannot fire on a validation-disabled run.
- `lint`, `typecheck` and `security` in `ci.yml` now run on every interpreter the
  test matrix covers (3.11, 3.12, 3.13) instead of 3.12 alone (C6). Each of the
  three is version-sensitive and none of them could see a problem the others
  could: Ruff resolves rules and target versions per Python version, mypy
  resolves stdlib stubs per version, and `pip-audit` audits the *installed*
  dependency set, so a lock entry that only breaks on 3.11 is invisible to a
  3.12-pinned job. `fail-fast: false` on all three, so one failing version
  reports as "3.13 failed" rather than "3.13 cancelled". A tooling test now
  pins the matrix against the test job's own interpreter list, so it cannot
  quietly narrow again.

### Documentation
  lives, how to run it, and what makes it abort. The compatibility wrapper is
  now tracked as `tools/deploy_vpnparser.wrapper.ps1` and documented in the
  README rather than living in a per-machine `../outputs/` directory.
- The README's "Included upstreams" list now matches `config/sources.json`. It
  named `flaafix/flaafix.github.io` and `blastvpn/blastvpn-config`, which are
  not fetched, and mentioned neither of the two repositories that are. A
  tooling test pins the active upstreams against the configuration.
- `IMPROVEMENTS.md` no longer claims every listed item is done or that coverage
  is 99% (the gate is 97% and the margin is ~0.1 points). The plan is labelled
  historical in both places that said otherwise, and the coverage-driver
  tautologies it implicitly vouched for are rewritten.
- The `[0.2.1]` link reference was missing from the bottom of the changelog.
- Documented exit code 64, TLS certificate/`insecure` behavior, protocol
  validator/output coverage, source budgets, workflow trust boundaries, and the
  current upstream GeoIP release URL separately from the repository's pinned
  runtime URL.
- `docs/OPERATIONS.md` no longer says exit 3 sends no notification. The
  Telegram step is gated on `always()` plus the pipeline's exit code being `0` or
  `3`, keyed on `output/run-summary.json` rather than on `published` — so a
  stale publish *is* announced, with the failure in the message headline, and the
  separate `Fail on stale publish` step is what turns the job red. The old
  sentence was the worse half of that: an operator waiting for an alert that had
  been sent, reading it as a success, is exactly what the summary headline was
  added to prevent. A tooling test now pins the corrected statement and fails on
  the old claim in each spelling it could return in.

## [0.2.1] — 2026-09-13

Deployability round: the local line had never been pushed and the publish
repository still ran the 0.1.0 code. This batch removes the known deploy
blockers and the highest-value operational defects found by three audit
passes (details: `outputs/vpnparser-master-plan-2026-09-13.md`).

### Fixed — deployment blockers

- `tests/test_clash.py` normalized to CRLF: an appended LF block failed
  `ruff format --check`, i.e. CI was red before any push.
- `HealthHistory.update()` skips `is_alive=None` verdicts instead of
  recording them as failures — a probed-but-unjudged config no longer
  drifts towards a false 12-hour ban.
- `run-summary.json` reports `sources` again: `_prepare_run_state` had
  started clearing the fetch stats before the summary was written, which
  also silently disabled the Telegram broken-source alert.
- `redact_proxy_url` covers glued lowercase suffixes (`sessionid`,
  `sessiontoken`, `sigv4`, `token2`, `passwd2`) and bare `pass`/`XToken`
  while keeping the AWS presigned coverage and the `monkey`/`keyboard`
  non-redaction.
- `find_all_links` is linear: the userinfo group no longer walks the whole
  tail on `scheme://`-repeated input (240 KB filler: 54 s → milliseconds).
- Per-list override maps (`*_by_list`) match their keys case-insensitively.
- GeoIP sha256 pins compare case-insensitively — an uppercase
  `Get-FileHash` pin used to disable the offline backend forever.
- `xray_min_probe_successes` back to 1 of 2 URLs: 2-of-2 left
  `failures_allowed = 0`, so the first failed probe URL killed the attempt.
- The source permanent-ban threshold is disabled
  (`source_bad_runs_to_disable: 0`) until the whitelist is proven alive
  under CI egress.

### Changed — publication and policy

- The publisher skips files whose content matches the remote (git blob
  SHA): no more ~13 "auto-update" commits per run with identical content.
- Per-file publish floor: subscription slices and location files holding
  fewer than `min_publish_configs` configs are withheld, and every
  withholding is reported in `run-summary.json` under
  `publish_floor_applied`.
- The stability gate exempts first-ever passes
  (`stability_exempt_first_pass`, on by default): a new candidate can enter
  the subscription without surviving a second full run first.
- `_degraded_reasons` also flags alive rates below 2% (at ≥100 checked),
  not only exactly-zero outcomes.
- The proxy-pool search merges rounds monotonically (a wider later round no
  longer erases a better earlier result) and its recovery self-check probes
  the configured `probe_host`/`probe_port`/extra targets.
- The health history save re-reads and merges the on-disk file under a
  shared cross-process lock — a full run and the hourly fast-track no
  longer lose each other's records.
- Proxy health record keys are the dial target (`scheme://host:port`);
  old credential-bearing keys migrate and merge.
- `wireguard://` removed from the link-extraction schemes (no parser and no
  end-to-end support; extracted links were silently discarded afterwards).

## [0.2.0] — 2026-09-02

Two audit and remediation campaigns (~100 fixes) after which the pipeline is
production-hardened: publication can no longer silently fail or silently
succeed, probe verdicts are trustworthy, and the codebase is split into
cohesive modules.

### Fixed — publication correctness

- **CI reported every pipeline failure green**: `update.yml` captured the
  exit status of a variable assignment, not the interpreter — exit 1 (crash)
  and exit 3 (stale publish) were invisible, "Fail on stale publish" was dead
  code, and Telegram announced updates that never landed.
- **Publication failed on every run**: the 25 MB `health-history.json`
  exceeded the Contents API body limit in a single PUT, so the whole batch
  exited 3. It is now written locally (Telegram report + workflow cache read
  it) but no longer published.
- Empty whitelist slices from a non-empty input published a watermark over a
  working published file (the empty-slice publish floor keyed on file size,
  which a watermark defeats).
- Fast-track `published` output no longer advertises a publish that only
  covered metadata.

### Fixed — verdict trust

- **Proxy-pool refill was a no-op** that also burned the once-per-run
  refetch flag: the getter served the cached dying pool, then the real
  recovery path was disarmed. The cache is invalidated first, restored on
  failure, and the flag only set on success.
- **Proxy ranking dropped any proxy that ever failed once** without a
  recorded latency (`inf > max_latency_ms`) until 24 h retention forgot it.
- Health-history sanitizer covers the cumulative sample fields — a single
  hand-edited value crashed every subsequent run (liveness stage) before
  `save()` could repair the file.
- One verdict per config per run in the TCP/TLS-only path too (dedup against
  `_health_update_seen`): a server riding in two lists had its ban threshold
  halved.
- `xray_stage_budget_minutes` is now ONE absolute deadline shared by the
  fresh/retry/stale passes and the sing-box pass (which previously had **no
  budget at all**) instead of three per-call budgets (up to 3x).
- Per-config probe ceiling (`xray_per_config_timeout_seconds`): one slow URL
  chain can no longer pin a stage semaphore slot for minutes.
- TCP/TLS verdicts are recorded even when the Xray branch is skipped
  (binary missing, no candidates) — previously the whole sweep's evidence
  was discarded.

### Fixed — parsers & output

- Comma/semicolon-joined links no longer glue into one unparseable match
  (`alpn=h3,h2` still works).
- Percent-encoded base64 padding (`%3D`) no longer kills vmess links.
- One non-UTF-8 byte no longer discards an entire subscription.
- Dead configs can no longer evict their live twin in dedup, and the Clash
  YAML twin skips them like the base64 writer does.
- hysteria2 `obfs`/`obfs-password` reach the Clash writer and the sing-box
  probe (salamander servers were probed and published without obfuscation).
- `aggregator.max_configs_in_output: 0` means unlimited — one semantic
  across the codebase (it used to empty every output).

### Security

- **Raw GitHub downloads use a dedicated auth-free client**: routing them
  through the API client would have leaked the bearer token to
  raw.githubusercontent.com (httpx merges client headers).
- L3 probes (Xray/sing-box) pin the connect target to the validated address
  (DNS rebinding), matching the TCP/TLS stages; the identity-probe answer is
  rejected when it reports a private IP; obfuscated loopback literals
  (`2130706433`, `0x7f000001`, `127.1`) are judged through canonicalization.
- Runtime SSRF check for the LLM `api_base` (the docstring promised it; it
  did not exist) and for the GeoIP endpoint.
- sing-box forwards SOCKS credentials and accepts http proxies (parity with
  Xray) — an authenticated pool entry made every QUIC config look dead.
- Proxy-health history is keyed by credential-free URL (secret-at-rest fix).
- `redact_proxy_url` no longer rewrites jsDelivr-style `@version` paths, and
  covers `license_key`/`X-Amz-*`/`access_token` query secrets.
- TLS context cache is keyed on a bounded ALPN set: untrusted `alpn=` values
  minted unlimited cached SSLContexts (and ~15 ms of blocking work each).
- Stale probe temp dirs (carrying probe credentials) are swept at stage
  start, age-guarded so a concurrent pipeline's live probe is not deleted.

### Performance

- One `httpx.AsyncClient` per url-list batch / per GeoIP batch / per LLM
  parser / long-lived API+raw clients (previously per URL, per IP, per
  attempt, per file — ~0.2 s of blocked loop each).
- One absolute per-list deadline (see above), in-memory proxy-latency
  baselines instead of a per-list disk reload, incremental body decoding
  (peak memory −3x), `MAX_INFLIGHT_DOWNLOADS` derived from the byte budget
  (~1.5 GB worst case → ~384 MB), single `detect_country` pass over the
  corpus, `id()`-based liveness set ops, gather-vs-watcher races replacing
  O(n²) `asyncio.wait` loops in all four probe stages, cached TLS context.

### Changed

- `telegram.py` (1383 lines) split into `html_limits.py` + `report.py`;
  `liveness.py` gained the `liveness_pool.py` mixin; ~450 lines of dead
  compatibility shims and a second, diverging write pipeline removed.
- Wheel installs correctly (`packages` covers `src` + entry point
  `vpnparser`); `VPNPARSER_PROJECT_ROOT` pins the containment base for the
  installed script; `resolve_safe_output_path` root lookup is cached.
- 404 grace and 403/429 rate-limit handling apply to the 5xx-retry answer
  too; the rate-limit wait carries jitter; 502/503/504 are retried once.
- CI gained a non-editable wheel build + smoke-test job; the CI badge points
  at `ci.yml` (the publish workflow got its own badge); Dependabot covers
  the SHA-pinned Actions; `pytest-timeout` bounds every test.

## [0.1.0] — initial pipeline

Fetch, parse, validate (TCP/TLS/Xray L3 + sing-box QUIC), and publish VPN
proxy subscriptions via the GitHub Contents API, with Telegram reporting.

[0.2.1]: https://github.com/Moonishe/vpnparser/releases/tag/v0.2.1
[0.2.0]: https://github.com/Moonishe/vpnparser/releases/tag/v0.2.0
[0.1.0]: https://github.com/Moonishe/vpnparser/releases/tag/v0.1.0
