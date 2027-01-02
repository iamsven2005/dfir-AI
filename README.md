# dfir-AI

dfir-AI is a digital-forensics and incident-response (DFIR) tool for
AI coding agents. It collects evidence from agent transcripts and host
telemetry, normalizes it into events, runs detection rules and
toxic-combination chains over it, and seals the result into a verifiable
evidence package (`.dfirai`).

This repository is the Rust rewrite of the original Go implementation
(`efij/dfir-AI`, module `github.com/efij/dfir-AI/v5`). Every upstream
`internal/` package now has a corresponding Rust crate, plus a new
`abliteration-detector` crate. See [CONVERSION.md](CONVERSION.md) for the
package-by-package mapping and [docs/architecture.md](docs/architecture.md)
for the crate layout and data flow.

## Installation

### From source

Requires a Rust toolchain (stable). The binary is the `dfir-ai-cli`
package, producing the `dfir-ai` executable:

```sh
cargo build --release -p dfir-ai-cli
# binary: target/release/dfir-ai (dfir-ai.exe on Windows)
```

### From GitHub Releases

Download the binary for your platform from the release assets:

| Platform | Asset |
|---|---|
| Linux (x86_64, musl) | `dfir-ai-linux-musl` |
| macOS (Apple Silicon) | `dfir-ai-macos-arm64` |
| Windows (x86_64) | `dfir-ai-windows-x86_64.exe` |

Each release also ships `SHA256SUMS.txt` and a cosign keyless OIDC
`.sig` + `.bundle` per binary. Verify before running:

```sh
sha256sum -c SHA256SUMS.txt
cosign verify-blob --bundle dfir-ai-linux-musl.bundle dfir-ai-linux-musl
```

For the Windows binary, use the matching bundle name
(`dfir-ai-windows-x86_64.exe.bundle`). See
[docs/deployment.md](docs/deployment.md) for the full verification procedure.

## Quickstart

```sh
# Analyze a transcript (JSONL with prompt/response turns) and print JSON
dfir-ai analyze transcript.jsonl

# Count abliteration findings only
dfir-ai scan transcript.jsonl

# Create a sealed evidence package from a transcript, then analyze it
dfir-ai run case.dfirai transcript.jsonl

# Verify a sealed package's manifest
dfir-ai verify case.dfirai

# List detection rules
dfir-ai rules list
```

`dfir-ai help` prints the full command list; see
[docs/cli-reference.md](docs/cli-reference.md) for every subcommand.

## REDCELL integration

REDCELL (`martian56/redcell`) runs are ingested as a first-class
transcript format (`redcell`): export a run with
`tools/redcell_export.py` (Postgres `events` / `sessions` /
LangGraph checkpoints), then analyze it with `dfir-ai analyze`.
Detection covers prompt injection in tool results, credential reads,
curl/wget exfiltration, and a scope check that flags tool calls
outside the operator-set session scope. See
[docs/redcell-integration.md](docs/redcell-integration.md).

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
- **Entry points** — `cli` (the `dfir-ai` binary), `serve` (std-only
  HTTP server), `version`, `progress`, `selfcheck`, `benchmark`,
  `suite`, `simulate`, `repro`

Data flows: **collect → parse/normalize → detect → analyze → report/seal**.
See [docs/architecture.md](docs/architecture.md) for details.

## Status

- **v0.8.0** — Trustworthy attribution: `accountability` reports a
  valid `generated_utc` (reusing the recorder's proven RFC 3339
  formatter) and a header derived from `SHA256SUMS` / `SEAL.sig` /
  the anchor log; freeze-sealed cases carry a real `format_version`
  and a real host name (kernel hostname fallback); `monitor --es`
  was executed on a macOS CI runner (exit 0, 3 records journaled).
  Release run 53280566416 (tag `v0.8.0`, commit `a1fb99c`):
  all 4 jobs green; `sha256sum -c` all OK; cosign keyless OIDC
  `verify-blob` Verified OK for all 3 binaries.
- **v0.7.0** — Unified attribution verdicts: every consequential
  action in a sealed case gets a verdict (`operator_prompt` /
  `injected_tool_result` / `subagent` / `unknown`) composed from
  provenance triggers, actor labels, and injection chains, via
  `dfir-ai accountability <pkg>` and the serve UI's Accountability
  tab. Release run 53266146173 (tag `v0.7.0`, commit `83d7148`):
  all 4 jobs green; `sha256sum -c` all OK; cosign keyless OIDC
  `verify-blob` Verified OK for all 3 binaries.
- **v0.6.0** — Investigable incidents: sealing a freeze incident
  now runs analysis on the sealed package (normalize + detections),
  so `serve` shows real events and findings and the Incidents tab
  carries the analysis summary; `correlate-cases <pkg> <pkg> …` joins
  two hosts' seals of the same session. Release run 53236925761
  (tag `v0.6.0`, commit `733127e`): all 4 jobs green; `sha256sum -c`
  all OK; cosign keyless OIDC `verify-blob` Verified OK for all 3
  binaries. See [docs/monitoring.md](docs/monitoring.md).
- **v0.5.0** — AutoFreeze completion + framework collection:
  `--freeze-on` incidents now seal into verifiable `.dfirai` case
  packages under `<journal>/cases/` (held captures + journal +
  sealed `freeze/incident.json` trigger record; `SEALED` in
  `holds.json` with package path and `SHA256SUMS` digest; `--once`
  closes open windows so the seal happens in the bounded run);
  `ParserKind` entries and product manifests for CrewAI, AutoGen,
  and LangGraph, with `collect --product <id> --path <root>
  --out <pkg>` sealing a package from a product manifest. Release
  run 53159227805 (tag `v0.5.0`, commit `02129c6`): all 4 jobs
  green; `sha256sum -c` all OK; cosign keyless OIDC `verify-blob`
  Verified OK for all 3 binaries. See
  [docs/monitoring.md](docs/monitoring.md).
- **v0.4.0** — REDCELL live loop: `monitor --record` sniffs each input
  and tails agent transcripts (REDCELL, Claude Code, Codex, CrewAI,
  AutoGen, LangGraph) natively — normalize → `detect::Live` rules →
  incremental scope check (session scope captured once) → rolling
  chain matching → abliteration, delivered to the existing
  file/webhook/syslog sinks; auditd serial gap state (`seq_max`) is
  persisted in `status.json` so gaps spanning `--once` runs are seen;
  `tools/redcell_export.py --follow` polls new `events` rows without
  duplicates. Release run 53108446901 (tag `v0.4.0`, commit `1111791`):
  all 4 jobs green; `sha256sum -c` all OK; cosign keyless OIDC
  `verify-blob` Verified OK for all 3 binaries. See
  [docs/monitoring.md](docs/monitoring.md).
- **v0.3.0** — live monitoring: `monitor --record <paths…> --journal
  <dir>` tails auditd/Tetragon logs via the recorder, journals
  captures through the hash-chained journal, and with `--detect`
  evaluates parsed records with `detect::Live` + realtime field
  rules, delivering findings to file/webhook/syslog sinks;
  `monitor status` reports recorder health. Release run 53015744259
  (tag `v0.3.0`, commit `7c2cb4f`): all 4 jobs green; `sha256sum -c`
  all OK; cosign keyless OIDC `verify-blob` Verified OK for all 3
  binaries. See [docs/monitoring.md](docs/monitoring.md).
- **v0.2.2** — REDCELL agent transcript parsing (`parse_redcell_lines`,
  LangGraph checkpoint expansion) and CIDR-aware scope-violation
  detection, plus 3 detection rules (`PROMPT_INJECTION_INDICATOR`,
  `SECRET_ACCESS`, `CURL_FILE_UPLOAD`) and `tools/redcell_export.py`.
  Release run 52794753928 (tag `v0.2.2`, commit `9b13009`): all 3
  platform builds + release job green; `sha256sum -c` all OK; cosign
  keyless OIDC `verify-blob` Verified OK for all 3 binaries.
- **v0.2.1** — native endpoint readers for evtx, pcap/pcapng, k8s audit,
  M365 UAL, Plaso (psort JSON-line + l2t CSV), and Tetragon (eBPF JSON),
  ported from the Go reference into `crates/endpoint` (Binary XML parser
  for .evtx, first-segment HTTP/DNS/TLS-SNI extraction for pcap/pcapng).
  All six previously returned `Unsupported` errors. The `dfir-ai` binary
  reports the version from the `version` crate (`crates/cli/src/main.rs:85`).
- **784 tests passing** (`cargo test --workspace`), clippy clean with
  `-D warnings` on Rust 1.101.
- CI green on ubuntu-latest, macos-latest, and windows-latest — see
  [docs/deployment.md](docs/deployment.md).
- Known gaps: the `serve` UI is std-only (no web framework); eBPF,
  eslogger, and auditd collectors are parse-only — they parse existing
  log/event formats and do not attach probes or run the collectors
  themselves. See [docs/deployment.md](docs/deployment.md).

## License

MIT OR Apache-2.0 (workspace default; see `Cargo.toml`).
