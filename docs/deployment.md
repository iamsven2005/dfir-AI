# Deployment

## Build

Requires a Rust toolchain (stable). The release workflow builds three
targets; the CI build job uses the native target for each OS:

| OS | CI build target | Release target |
|---|---|---|
| ubuntu-latest | `x86_64-unknown-linux-gnu` | `x86_64-unknown-linux-musl` |
| macos-latest | `aarch64-apple-darwin` | `aarch64-apple-darwin` |
| windows-latest | `x86_64-pc-windows-msvc` | `x86_64-pc-windows-msvc` |

Build locally:

```sh
cargo build --release -p dfir-ai-cli
# binary: target/release/dfir-ai (dfir-ai.exe on Windows)
```

The release workflow (`.github/workflows/release.yml`) triggers on `v*`
tags (and manual dispatch), installs `musl-tools` on Linux for the musl
build, stages the binaries as `dfir-ai-linux-musl`,
`dfir-ai-macos-arm64`, and `dfir-ai-windows-x86_64.exe`, generates
`SHA256SUMS.txt`, signs each binary with cosign (keyless OIDC), and
publishes a GitHub release with the binaries, `.sig` and `.bundle`
files, and `SHA256SUMS.txt`.

## Install

Download the binary for your platform from the GitHub release, verify
it (below), then place it on `PATH` (e.g. `/usr/local/bin/dfir-ai`).

## Verify a downloaded binary

```sh
sha256sum -c SHA256SUMS.txt
cosign verify-blob --bundle dfir-ai-linux-musl.bundle dfir-ai-linux-musl
```

For the Windows binary, use the matching bundle:

```sh
cosign verify-blob --bundle dfir-ai-windows-x86_64.exe.bundle dfir-ai-windows-x86_64.exe
```

The cosign signature is keyless OIDC from GitHub Actions; the
certificate identity is the repository and the issuer is
`https://token.actions.githubusercontent.com`. RELEASE.md records a
verified example for the Windows binary with
`--certificate-identity-regexp "github.com/iamsven2005/dfir-AI"`.

## SOC integration

There is no SIEM/webhook integration in the code (no Splunk, Elastic,
syslog, or webhook client); "SOC integration" below is CLI-driven:
run the commands from a shell, cron job, or automation script and consume
their JSON/text output. `serve` binds `127.0.0.1` only.

### Analyze transcripts

```sh
dfir-ai analyze transcript.jsonl          # full JSON analysis result
dfir-ai scan transcript.jsonl             # abliteration findings only
dfir-ai report transcript.jsonl --format stix   # STIX / csv / ocsf / sarif / html
```

### Build and verify evidence packages

```sh
dfir-ai run case.dfirai transcript.jsonl   # create package + analyze
dfir-ai verify case.dfirai                # verify manifest records
dfir-ai investigate case.dfirai           # verify + list manifest records
dfir-ai export case.dfirai csv            # export manifest records
dfir-ai serve case.dfirai                 # serve HTML report on 127.0.0.1:8080
```

### Detection and correlation

```sh
dfir-ai rules list                       # built-in + pack rules
dfir-ai chains events.json               # toxic-combination chains
dfir-ai correlate events.json endpoint.json
dfir-ai endpoint endpoint.log            # parse endpoint telemetry
dfir-ai mcp .mcp.json                     # audit MCP servers
dfir-ai supply-chain package.json         # audit dependencies
```

### Sealing

```sh
dfir-ai keygen private.key public.key
dfir-ai sign case.dfirai private.key
dfir-ai seal-verify case.dfirai public.key
```

## CI

`.github/workflows/ci.yml` runs on pushes and pull requests to `main`:

- **test** job on ubuntu-latest, macos-latest, windows-latest:
  `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`.
- **build** job (needs test) on the same three OSes: release build of
  `dfir-ai-cli` for the native target, uploaded as an artifact.

RELEASE.md records CI run 52473150779 green on all three platforms and
`cargo test --workspace` → 772 passed / 0 failed. The latest CI run at
last check (52490340454, commit `96b3bd9`) failed on the macos-latest
test job; ubuntu-latest and windows-latest passed.

## Known gaps

From RELEASE.md:

- **serve UI is std-only** — the `serve` crate uses only the standard
  library (no web framework); the UI is minimal by design.
- **eBPF / eslogger / auditd are parse-only** — those collectors parse
  existing log/event formats; they do not attach eBPF probes or run
  eslogger/auditd themselves.
- **Version state** — `crates/version` reports `VERSION = "0.2.0"`,
  `DFIRAI_VERSION = "0.2"`, `SCHEMA_VERSION = "0.1"`, and the on-disk
  format tag `rust-0.1`. The `v0.2.0` tag is pushed (points at
  `96b3bd9`); the GitHub release assets were still publishing at last
  check (only `v0.1.0` listed). Note the `dfir-ai` binary's own
  `version` / `--help` output still reports `0.1.0` — that version is a
  hardcoded constant in `crates/cli/src/main.rs`, not the `version`
  crate's value. 0.1 packages remain readable, verifiable, and
  extensible.
