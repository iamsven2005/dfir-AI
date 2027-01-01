# Architecture

dfir-AI is a Cargo workspace of **89 crates** under `crates/`, rooted at
`Cargo.toml`. The single binary is `dfir-ai-cli` (`crates/cli`), which
depends on most of the workspace. Workspace-wide dependencies include
`serde`/`serde_json`, `thiserror`, `sha2`, `tokio`, `rayon`, `base64`,
`rustix`, and `libc`; the edition is 2021.

## Crate layout by function

### Entry points

| Crate | Role |
|---|---|
| `cli` | The `dfir-ai` binary; dispatches all subcommands (see [cli-reference.md](cli-reference.md)) |
| `serve` | Std-only HTTP server that serves a sealed package's HTML report |
| `version` | Build/version identity constants (`VERSION`, `DFIRAI_VERSION`, `SCHEMA_VERSION`) |
| `progress` | Progress reporting helper |
| `selfcheck` | Collector-core invariant checks |
| `benchmark` | Precision/recall scoring for expected vs. found event sets |
| `suite` | Reads forensic-suite exports (Cellebrite UFDR, Magnet AXIOM, Plaso psort, Autopsy) from a sealed package and normalizes AI-related records |
| `simulate` | Lists incident scenarios |
| `repro` | Reproduce/compare expected vs. actual output |

### Collection & parsing

| Crate | Role |
|---|---|
| `collector` | Collects evidence files (`collect_file`), expands globs, discovers product profiles |
| `normalize` | Parses Claude Code, Codex, Cline/Roo XML, and generic JSONL transcripts into normalized events |
| `linereader` | Line-oriented reading helpers |
| `diskimage` | Disk-image identification, GPT partitions, NTFS boot/MFT, ext superblocks, APFS, FAT boot sectors |
| `endpoint` | Parses endpoint telemetry logs |
| `macoshost` | macOS host collection |
| `hostpersist` | Known persistence locations |
| `products` | Embedded claude-code / codex-cli / tier-2/3 collector manifests (`${PROFILE_ROOT}` / `${CONFIG_ROOT}` expansion) |
| `productpack` | Product-pack parsing |
| `codexdb` | Codex database access |
| `sqlitero` | Read-only SQLite access |
| `plaso` | Plaso timeline format support |
| `browser` | Browser artifact handling |
| `genericchat` | Generic chat transcript handling |
| `corpus` | Case corpus loading |
| `extinv` | Extension inventory |
| `agentcli` | Known agent CLIs (name, binary, config dir) |
| `accounts` | Account/key lookup by path and product |
| `envhint` | Environment hints |
| `decode` | Payload decoding |
| `reposcan` | Repository scanning |

### Detection

| Crate | Role |
|---|---|
| `detect` | `Event`, `DetectionRule`, `Finding`, `Severity`; `builtin_rules()` and `detect_events()` |
| `abliteration-detector` | Transcript-turn analysis for abliteration signatures (zero-refusal transitions, native polymorphism, anti-telemetry targeting, direct syscall/assembly, nested encoding) |
| `rules` | Embedded rule packs: starter (4) + community (93) + ThreatDefence network (1,941) + Sigma (409) + YARA (211) = 2,658 pack rules; `dfir-ai rules list` prints 2,664 total including the 6 built-ins from `detect` |
| `rulepack` | Rule-pack validation |
| `chain` | Toxic-combination chains; 20 built-in chains, `match_chains()` |
| `mitre` | Rule → MITRE ATLAS/ATT&CK mapping |
| `ioc` | Indicator-of-compromise parsing |
| `secretpat` | Secret-pattern scanning |
| `shellshape` | Shell-command shaping |
| `toolargs` | Tool-argument extraction |
| `netdest` | Network-destination extraction |
| `yarasub` | YARA template substitution |
| `fingerprint` | File fingerprinting |
| `integrity` | SHA-256 file verification |
| `realtime` | Per-line realtime detection |
| `live` | Volatile-evidence collection order |
| `monitor` | Hash-chained journal append/verify |
| `watch` | Poll for new files |
| `recorder` | Capture events to a directory |
| `journal` | Tamper-evident transcript journal (grow/shrink/freeze records); the CLI `journal` command itself uses `hashchain` |
| `hashchain` | Hash-chain verification |

### Analysis & correlation

| Crate | Role |
|---|---|
| `analysis` | `analyze_events`, `analyze_full`, `analyze_transcripts` — wires endpoint/witness/correlate, MCP audit, supply-chain, and chain matching into one pipeline |
| `correlate` | Correlates agent events with endpoint events |
| `crosscase` | Finds events shared across cases |
| `reconstruct` | Rebuilds a sorted incident timeline from events |
| `lineage` | Human → agent → tool → destination graph |
| `witness` | Corroborates claims against endpoint evidence |
| `supplychain` | Inventories and audits `package.json` dependencies |
| `mcpaudit` | Parses and audits MCP server configs |
| `provenance` | Extracts write targets from tool inputs |
| `gaps` | Reports evidence gaps |
| `baseline` | Known-good config baseline create/check |
| `mitigate` | Guardrail/mitigation planning from findings |
| `gentle` | Gentle summary of findings |
| `catalog` | Detection catalog |
| `accountability` | Authorization records |

### Evidence packages & integrity

| Crate | Role |
|---|---|
| `core` | `EvidenceState` and `ArtifactMetadata` (id, sha256, size, source, chain hash, state, dedup key) |
| `casepkg` | Creates/opens `.dfirai` packages, append-only manifest (`manifest.jsonl`), per-blob codecs, chunked artifacts, collection rounds with archived seals |
| `store` | Content-addressed blob store (`put`/`get`/`count`), machine keys, anchors |
| `seal` | Ed25519 key generation, package signing, seal verification |
| `verify` | Package verification (`verify_package` via `casepkg`) |
| `custody` | Chain-of-custody logging |
| `receipt` | Receipt verification |
| `proof` | Proof capsules for findings |
| `schema` | Normalized-event schema validation |
| `compat` | Format-version detection (0.1 packages stay readable) |
| `overlay` | Overlay directory handling |
| `index` | Evidence index building |
| `segment` | Parser cache contract: entity/relationship rebasing between incremental parse rounds |
| `unpack` | Unpacks a package |
| `encrypt` | File encryption/decryption |
| `aiexport` | AI export helpers |
| `export` | Manifest export to JSON/CSV |
| `report` | Renders findings as JSON, CSV, STIX, OCSF, SARIF, or HTML |
| `notes` | Case notes |
| `artmemo` | Artifact memos |
| `supportpkg` | Support-package building |
| `redact` | Redaction |
| `sanitize` | Terminal sanitization |

## Data flow

```
collect → parse/normalize → detect → analyze → report / seal
```

1. **Collect** — `collector::collect_file` hashes one evidence file into
   `ArtifactMetadata` (SHA-256 of plaintext, `O_NOFOLLOW` + `fstat`
   collection, strict deduplication). `run`/`case` create a package with
   `casepkg::create_package` and add artifacts with `add_artifact`.
2. **Parse / normalize** — `normalize` turns Claude Code, Codex,
   Cline/Roo, and generic JSONL transcripts into normalized events;
   `abliteration-detector::parse_jsonl` reads transcript turns
   (`prompt`/`response`).
3. **Detect** — `detect::detect_events` applies `builtin_rules()` plus
   embedded packs; `abliteration-detector` scores each turn for
   abliteration signatures; `chain::match_chains` matches
   toxic-combination chains over events and findings.
4. **Analyze** — `analysis::analyze_transcripts` runs the abliteration
   detector over turns; `analyze_full` additionally wires endpoint
   parsing, witness corroboration, correlation, MCP audit, and
   supply-chain audit. `analyze_events` runs rules + chains. Note: the
   CLI's `analyze` and `run` commands currently call
   `analyze_transcripts` only — `analyze_full` / `analyze_events` are
   library functions not yet wired into a subcommand.
5. **Report / seal** — `report::render` emits JSON/CSV/STIX/OCSF/SARIF/HTML;
   `seal` signs the package (Ed25519) and `verify`/`casepkg::verify_package`
   re-check manifest records and stored SHA-256 values. `serve` exposes a
   sealed package over HTTP (std-only).

## Key crates

- **`core`** — shared types: `EvidenceState` and `ArtifactMetadata`.
- **`detect`** — the event/rule/finding model and the detection engine.
- **`analysis`** — the pipeline that combines detect, chain, endpoint,
  witness, correlate, MCP audit, and supply-chain into one
  `AnalysisResult`.
- **`abliteration-detector`** — structural/token analysis of transcript
  turns; never executes payloads. Signatures: zero-refusal transition,
  native polymorphism, anti-telemetry targeting, direct syscall/assembly,
  nested encoding.
- **`chain`** — 20 built-in toxic-combination chains matched against
  events and findings.
- **`cli`** — the `dfir-ai` binary; all subcommands dispatch here.
- **`store`** — content-addressed blob store plus machine-key/anchor
  handling.
- **`seal`** — Ed25519 keypair generation, package signing, verification.
- **`verify`** — package verification entry point used by the CLI.

## Go → Rust migration notes

From [CONVERSION.md](../CONVERSION.md):

- Upstream `efij/dfir-AI` (module `github.com/efij/dfir-AI/v5`, 830 Go
  files, 70+ `internal/` packages) was ported package-for-package; every
  `internal/` package now has a Rust crate, plus the new
  `abliteration-detector`. Two exceptions: `internal/journal` → `monitor`,
  and `internal/parsers` → `normalize`.
- Core forensic invariants preserved: hash-chained logs, SHA-256 of
  plaintext, strict deduplication, `O_NOFOLLOW` + `fstat` collection, no
  `unsafe` outside audited modules, `thiserror`, `serde`
  `deny_unknown_fields`, `tokio`/`rayon` available.
- `diskimage` parses NTFS boot sectors + MFT records, ext2/3/4
  superblocks, APFS containers, and FAT boot sectors, plus GPT.
- `rules` embeds 2,658 pack rules (starter 4 + community 93 +
  ThreatDefence network 1,941 + Sigma 409 + YARA 211); `dfir-ai rules
  list` prints 2,664 total, adding the 6 built-ins from `detect`.
- `products` embeds claude-code, codex-cli, and tier-2/3 collector
  manifests (25 manifests, 23 products, including crewai, autogen,
  and langgraph) with `${PROFILE_ROOT}` / `${CONFIG_ROOT}` expansion.
- `analysis` wires endpoint/witness/correlate, MCP audit,
  supply-chain, and toxic-combination chains into one `analyze_full`
  pipeline.
- Format version: `DFIRAI_VERSION` is `0.2` (append-only manifest,
  per-blob codecs, chunked artifacts, collection rounds with archived
  seals); 0.1 packages remain readable, verifiable, and extensible.
  `SCHEMA_VERSION` is `0.1`; the on-disk format tag is `rust-0.1`.
