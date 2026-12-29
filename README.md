# AgentDFIR

AgentDFIR is a digital-forensics and incident-response (DFIR) tool for
AI coding agents. It collects evidence from agent transcripts and host
telemetry, normalizes it into events, runs detection rules and
toxic-combination chains over it, and seals the result into a verifiable
evidence package (`.adfir`).

This repository is the Rust rewrite of the original Go implementation
(`efij/AgentDFIR`, module `github.com/efij/AgentDFIR/v5`). Every upstream
`internal/` package now has a corresponding Rust crate, plus a new
`abliteration-detector` crate. See [CONVERSION.md](CONVERSION.md) for the
package-by-package mapping and [docs/architecture.md](docs/architecture.md)
for the crate layout and data flow.

## Installation

### From source

Requires a Rust toolchain (stable). The binary is the `agentdfir-cli`
package, producing the `agentdfir` executable:

```sh
cargo build --release -p agentdfir-cli
# binary: target/release/agentdfir (agentdfir.exe on Windows)
```

### From GitHub Releases

Download the binary for your platform from the release assets:

| Platform | Asset |
|---|---|
| Linux (x86_64, musl) | `agentdfir-linux-musl` |
| macOS (Apple Silicon) | `agentdfir-macos-arm64` |
| Windows (x86_64) | `agentdfir-windows-x86_64.exe` |

Each release also ships `SHA256SUMS.txt` and a cosign keyless OIDC
`.sig` + `.bundle` per binary. Verify before running:

```sh
sha256sum -c SHA256SUMS.txt
cosign verify-blob --bundle agentdfir-linux-musl.bundle agentdfir-linux-musl
```

For the Windows binary, use the matching bundle name
(`agentdfir-windows-x86_64.exe.bundle`). See
[docs/deployment.md](docs/deployment.md) for the full verification procedure.

## Quickstart

```sh
# Analyze a transcript (JSONL with prompt/response turns) and print JSON
agentdfir analyze transcript.jsonl

# Count abliteration findings only
agentdfir scan transcript.jsonl

# Create a sealed evidence package from a transcript, then analyze it
agentdfir run case.adfir transcript.jsonl

# Verify a sealed package's manifest
agentdfir verify case.adfir

# List detection rules
agentdfir rules list
```

`agentdfir help` prints the full command list; see
[docs/cli-reference.md](docs/cli-reference.md) for every subcommand.

## Architecture overview

89 crates in a Cargo workspace, grouped by function:

- **Collection & parsing** — `collector`, `normalize`, `linereader`,
  `diskimage`, `endpoint`, `macoshost`, `hostpersist`, `products`,
  `productpack`, `codexdb`, `sqlitero`, `plaso`, `browser`,
  `genericchat`, `corpus`, `extinv`, `agentcli`, `accounts`, `envhint`,
  `decode`, `reposcan`
- **Detection** — `detect`, `abliteration-detector`, `rules`, `rulepack`,
  `chain`, `mitre`, `ioc`, `secretpat`, `shellshape`, `toolargs`,
  `netdest`, `yarasub`, `fingerprint`, `integrity`, `realtime`, `live`,
  `monitor`, `watch`, `recorder`, `journal`, `hashchain`
- **Analysis & correlation** — `analysis`, `correlate`, `crosscase`,
  `reconstruct`, `lineage`, `witness`, `supplychain`, `mcpaudit`,
  `provenance`, `gaps`, `baseline`, `mitigate`, `gentle`, `catalog`,
  `accountability`
- **Evidence packages & integrity** — `core`, `casepkg`, `store`, `seal`,
  `verify`, `custody`, `receipt`, `proof`, `schema`, `compat`,
  `overlay`, `index`, `segment`, `unpack`, `encrypt`, `aiexport`,
  `export`, `report`, `notes`, `artmemo`, `supportpkg`, `redact`,
  `sanitize`
- **Entry points** — `cli` (the `agentdfir` binary), `serve` (std-only
  HTTP server), `version`, `progress`, `selfcheck`, `benchmark`,
  `suite`, `simulate`, `repro`

Data flows: **collect → parse/normalize → detect → analyze → report/seal**.
See [docs/architecture.md](docs/architecture.md) for details.

## Status

- **v0.2.0** — tag pushed (points at `96b3bd9`, verified via
  `git ls-remote --tags origin`); the GitHub release assets were still
  publishing at last check (only `v0.1.0` listed in `gh release list`).
  The `agentdfir` binary itself still reports `0.1.0` — its version is a
  hardcoded constant in `crates/cli/src/main.rs`, while the `version`
  crate reports `0.2.0` (see [docs/deployment.md](docs/deployment.md)).
- **772 tests passing** (`cargo test --workspace`), per RELEASE.md.
- CI green on ubuntu-latest, macos-latest, and windows-latest for run
  52476080218; the latest run at last check (52490340454) failed on the
  macos-latest test job (ubuntu/windows passed) — see
  [docs/deployment.md](docs/deployment.md).
- Known gaps: the `serve` UI is std-only (no web framework); eBPF,
  eslogger, and auditd collectors are parse-only — they parse existing
  log/event formats and do not attach probes or run the collectors
  themselves. See [docs/deployment.md](docs/deployment.md).

## License

MIT OR Apache-2.0 (workspace default; see `Cargo.toml`).
