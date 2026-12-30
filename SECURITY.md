# Security Policy

## Supported Versions

This project is under active development. Only the latest commit on the `main` branch is supported with security fixes.

| Version / Branch | Supported |
| ---------------- | --------- |
| `main` (latest)    | Yes       |
| older commits      | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please report it responsibly:

1. **Do not open a public issue.**
2. Use GitHub's **Private vulnerability reporting** (Security tab of this
   repository) — it reaches the maintainers without any public trail and
   lets a fix ship before disclosure.
3. Allow reasonable time for investigation and remediation before disclosure.

## Known Risk Areas

This project processes untrusted network data and executes third-party binaries. The following components are high-risk and reviewed regularly:

- **External sources**: `config/sources.json` downloads proxy lists from third-party URLs without content pinning.
- **Network validators**: TCP/TLS checks connect to arbitrary addresses parsed from subscription links.
- **Free SOCKS5 proxy pool**: validation traffic is routed through untrusted third-party proxies.
- **Xray-core subprocess**: a downloaded external binary is executed with a generated JSON config.
- **LLM fallback**: source text may be sent to external LLM providers when regex parsing fails.
- **GitHub publisher**: the CI workflow has `contents: write` permission to publish generated files.
- **Secrets**: GitHub/Telegram/LLM tokens are read from environment variables.

## Mitigations in Place

- SSRF protection rejects private, loopback, link-local, and reserved IP addresses in validators.
  Hostnames are resolved first (`check_hostnames=True` in the TCP, TLS, and Xray validators),
  so a config pointing at `localhost.example.com` is rejected too.
- Source fetches of third-party URLs (`url-list` indexes and their targets) are restricted to
  an `http`/`https` allowlist, re-checked against the SSRF guard on **every redirect hop**
  (`follow_redirects=False`, bounded hop count), and truncated past `MAX_DOWNLOAD_BYTES`.
- Free proxy pool candidates are restricted to public IPv4 addresses.
- Xray execution is time-bounded and the generated config is written to a temporary file.
  Xray L3 probes verify the TLS certificate of the probe URL by default.
- The standalone TLS stage defaults to `tls_verify_certificates: false`, so a
  successful result there means handshake completion, not certificate identity.
  That key covers the standalone handshake only and cannot loosen the L3 policy
  below.
- Certificate verification is enforced, never bypassed, for anything this
  pipeline marks alive. Every parser (VMess from its payload or `?query` tail,
  VLESS/Trojan/Hysteria2/TUIC/ShadowTLS/AnyTLS from the query) reads
  `insecure` / `allow_insecure` / `allowinsecure` and the `pinSHA256` family,
  and one policy (`INSECURE_L3_POLICY`) then decides identically for all of
  them: a link that asks to skip verification is refused by the Xray and
  sing-box probes (reported "unsupported", dropped from the run) and is withheld
  from both output twins, so no `skip-cert-verify: true` entry and no raw link
  carrying the flag can reach a subscriber — the gate does not depend on the L3
  stages having run. A certificate pin is the supported alternative: Xray
  verifies the chain and the digest (`pinnedPeerCertSha256`), Mihomo gets the
  digest as `fingerprint` with verification left on, and the raw link carries the
  pin. sing-box cannot enforce a pin, so a pinned config is unsupported in the
  QUIC stage rather than probed with verification relaxed.
- `validator.allow_insecure_tls` is the single, explicit exception, and it is
  `false` in every shipped configuration. When an operator sets it, the bypass
  is applied consistently (Xray `allowInsecure`, sing-box `insecure: true`,
  Mihomo `skip-cert-verify: true`, the base64 link unchanged) and every
  occurrence is counted in `output/run-summary.json` (`tls_policy`) and warned
  about in the run log. It is a deliberate trust downgrade for every subscriber
  of the repository, it is not a per-source or per-list knob, no code path
  enables it implicitly, and a certificate pin always takes precedence over the
  bypass — a pinned config is never probed or published with verification
  relaxed.
- Only transports and TCP header obfuscations this pipeline can reproduce are
  published (`src.parsers.base.transport_verdict`, applied by both probes and
  both output twins). `net=tcp, type=http` (the HTTP/1.1 request obfuscation) is
  preserved, part of the config identity, and compiled into the probe config and
  the Mihomo entry; the HTTP/2 transport (`net=h2` / `net=http`), any other
  header obfuscation and any unknown transport are refused with an explicit
  reason rather than being published as a plain-TCP config nobody verified.
- GeoIP enrichment shares one global rate limiter and a per-run lookup cap, so an untrusted
  source cannot turn a run into thousands of third-party API calls.
- LLM output is validated against a strict proxy-link regex before use.
- CI actions are pinned to specific commit SHAs, and the Xray-core release is pinned by tag
  and verified against `.github/xray.sha256` before it is executed.
- The dev lock is generated with hashes from the project dependencies and build
  requirements. CI and the update workflow use that lock; the publish job uses
  its hash-checked constraints to install only the validated wheel's runtime
  closure, rather than installing dev tools in the write job.
- CI and the Makefile require `pip>=26.2` before dependency installation. The
  lock is the dependency input, not the packages that happen to be installed
  globally.
- Secret scanning runs in both places: `detect-private-key` in pre-commit and a trufflehog
  scan in `ci.yml` (diff-scan on pull requests, full checkout otherwise).

## Deployment boundary

`update.yml` grants `contents: write` only to the publish job. Manual dispatch
is restricted to the repository's trusted default branch, and the publish job
checks the ref again before using the write token. The validation job builds and
tests a wheel with read-only permissions and uploads that wheel together with
the exact lock; the publish job downloads the artifact and installs the wheel
through a generated SHA-256 requirement, using only its runtime dependency
closure. This is a workflow trust boundary, not a claim that the pipeline is
safe for arbitrary source content:
external links and downloaded binaries remain high-risk inputs and are handled
by the mitigations above.

## Planned Hardening

- Run Xray in a sandboxed/network-isolated environment.
- Add a staging publish step with smoke tests before committing to `main`.

(Already shipped, listed here so the plan is not mistaken for a gap:
`GITHUB_TOKEN` is scoped to `contents: write` only (`update.yml`), and
Dependabot keeps the SHA-pinned Actions updated — see
`.github/dependabot.yml` and the Mitigations section.)

## Secret Handling

- Never commit `.env` or real credentials to the repository. `.gitignore` covers every
  `.env*` variant (`.env.local`, a `.env.bak` left over from a rotation, …) except the
  `.env.example` template.
- Use GitHub Actions secrets for `GITHUB_TOKEN`, `LLM_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, and `VALIDATOR_PROXY`.
- Rotate secrets periodically and after any suspected leak.
