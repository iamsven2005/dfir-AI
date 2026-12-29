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
cargo build --release -p agentdfir-cli
# binary: target/release/agentdfir (agentdfir.exe on Windows)
```

The release workflow (`.github/workflows/release.yml`) triggers on `v*`
tags (and manual dispatch), installs `musl-tools` on Linux for the musl
build, stages the binaries as `agentdfir-linux-musl`,
`agentdfir-macos-arm64`, and `agentdfir-windows-x86_64.exe`, generates
`SHA256SUMS.txt`, signs each binary with cosign (keyless OIDC), and
publishes a GitHub release with the binaries, `.sig` and `.bundle`
files, and `SHA256SUMS.txt`.

## Install

Download the binary for your platform from the GitHub release, verify
it (below), then place it on `PATH` (e.g. `/usr/local/bin/agentdfir`).

## Verify a downloaded binary

```sh
sha256sum -c SHA256SUMS.txt
cosign verify-blob --bundle agentdfir-linux-musl.bundle agentdfir-linux-musl
```

For the Windows binary, use the matching bundle:

```sh
cosign verify-blob --bundle agentdfir-windows-x86_64.exe.bundle agentdfir-windows-x86_64.exe
```

The cosign signature is keyless OIDC from GitHub Actions; the
certificate identity is the repository and the issuer is
`https://token.actions.githubusercontent.com`. RELEASE.md records a
verified example for the Windows binary with
`--certificate-identity-regexp "github.com/iamsven2005/AgentDFIR"`.

## SOC integration

There is no SIEM/webhook integration in the code (no Splunk, Elastic,
syslog, or webhook client); "SOC integration" below is CLI-driven:
run the commands from a shell, cron job, or automation script and consume
their JSON/text output. `serve` binds `127.0.0.1` only.

### Analyze transcripts

```sh
agentdfir analyze transcript.jsonl          # full JSON analysis result
agentdfir scan transcript.jsonl             # abliteration findings only
agentdfir report transcript.jsonl --format stix   # STIX / csv / ocsf / sarif / html
```

### Build and verify evidence packages

```sh
agentdfir run case.adfir transcript.jsonl   # create package + analyze
agentdfir verify case.adfir                # verify manifest records
agentdfir investigate case.adfir           # verify + list manifest records
agentdfir export case.adfir csv            # export manifest records
agentdfir serve case.adfir                 # serve HTML report on 127.0.0.1:8080
```

### Detection and correlation

```sh
agentdfir rules list                       # built-in + pack rules
agentdfir chains events.json               # toxic-combination chains
agentdfir correlate events.json endpoint.json
agentdfir endpoint endpoint.log            # parse endpoint telemetry
agentdfir mcp .mcp.json                     # audit MCP servers
agentdfir supply-chain package.json         # audit dependencies
```

### Sealing

```sh
agentdfir keygen private.key public.key
agentdfir sign case.adfir private.key
agentdfir seal-verify case.adfir public.key
```

## CI

`.github/workflows/ci.yml` runs on pushes and pull requests to `main`:

- **test** job on ubuntu-latest, macos-latest, windows-latest:
  `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`.
- **build** job (needs test) on the same three OSes: release build of
  `agentdfir-cli` for the native target, uploaded as an artifact.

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
  `ADFIR_VERSION = "0.2"`, `SCHEMA_VERSION = "0.1"`, and the on-disk
  format tag `rust-0.1`. The `v0.2.0` tag is pushed (points at
  `96b3bd9`); the GitHub release assets were still publishing at last
  check (only `v0.1.0` listed). Note the `agentdfir` binary's own
  `version` / `--help` output still reports `0.1.0` — that version is a
  hardcoded constant in `crates/cli/src/main.rs`, not the `version`
  crate's value. 0.1 packages remain readable, verifiable, and
  extensible.
