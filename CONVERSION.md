# AgentDFIR Go → Rust Conversion — Complete

Upstream: `efij/AgentDFIR` (module `github.com/efij/AgentDFIR/v5`, 830 Go files, 70+ `internal/` packages).

## Result

**Complete.** Every upstream `internal/` package now has a Rust crate, plus the
new `abliteration-detector` crate. 89 crates, all tests passing,
`cargo clippy --workspace --all-targets -- -D warnings` clean.

## Mapping

| Go package | Rust crate |
|---|---|
| `cmd/agentdfir` | `crates/cli` |
| `internal/accountability` | `crates/accountability` |
| `internal/accounts` | `crates/accounts` |
| `internal/agentcli` | `crates/agentcli` |
| `internal/analysis` | `crates/analysis` |
| `internal/artmemo` | `crates/artmemo` |
| `internal/baseline` | `crates/baseline` |
| `internal/benchmark` | `crates/benchmark` |
| `internal/casepkg` | `crates/casepkg` |
| `internal/catalog` | `crates/catalog` |
| `internal/chain` | `crates/chain` |
| `internal/cli` | `crates/cli` |
| `internal/collector` | `crates/collector` |
| `internal/compat` | `crates/compat` |
| `internal/corpus` | `crates/corpus` |
| `internal/correlate` | `crates/correlate` |
| `internal/crosscase` | `crates/crosscase` |
| `internal/custody` | `crates/custody` |
| `internal/decode` | `crates/decode` |
| `internal/detect` | `crates/detect` |
| `internal/diskimage` | `crates/diskimage` |
| `internal/encrypt` | `crates/encrypt` |
| `internal/endpoint` | `crates/endpoint` |
| `internal/envhint` | `crates/envhint` |
| `internal/export` | `crates/export` |
| `internal/extinv` | `crates/extinv` |
| `internal/fingerprint` | `crates/fingerprint` |
| `internal/gaps` | `crates/gaps` |
| `internal/gentle` | `crates/gentle` |
| `internal/hashchain` | `crates/hashchain` |
| `internal/hostpersist` | `crates/hostpersist` |
| `internal/index` | `crates/index` |
| `internal/integrity` | `crates/integrity` |
| `internal/ioc` | `crates/ioc` |
| `internal/journal` | `crates/monitor` |
| `internal/lineage` | `crates/lineage` |
| `internal/live` | `crates/live` |
| `internal/macoshost` | `crates/macoshost` |
| `internal/mcpaudit` | `crates/mcpaudit` |
| `internal/mitigate` | `crates/mitigate` |
| `internal/mitre` | `crates/mitre` |
| `internal/netdest` | `crates/netdest` |
| `internal/normalize` | `crates/normalize` |
| `internal/notes` | `crates/notes` |
| `internal/overlay` | `crates/overlay` |
| `internal/parsers` | `crates/normalize` |
| `internal/productpack` | `crates/productpack` |
| `internal/products` | `crates/products` |
| `internal/progress` | `crates/progress` |
| `internal/proof` | `crates/proof` |
| `internal/provenance` | `crates/provenance` |
| `internal/realtime` | `crates/realtime` |
| `internal/receipt` | `crates/receipt` |
| `internal/reconstruct` | `crates/reconstruct` |
| `internal/recorder` | `crates/recorder` |
| `internal/redact` | `crates/redact` |
| `internal/report` | `crates/report` |
| `internal/reposcan` | `crates/reposcan` |
| `internal/repro` | `crates/repro` |
| `internal/rulepack` | `crates/rulepack` |
| `internal/rules` | `crates/rules` |
| `internal/sanitize` | `crates/sanitize` |
| `internal/schema` | `crates/schema` |
| `internal/seal` | `crates/seal` |
| `internal/secretpat` | `crates/secretpat` |
| `internal/selfcheck` | `crates/selfcheck` |
| `internal/serve` | `crates/serve` |
| `internal/shellshape` | `crates/shellshape` |
| `internal/simulate` | `crates/simulate` |
| `internal/store` | `crates/store` |
| `internal/supplychain` | `crates/supplychain` |
| `internal/supportpkg` | `crates/supportpkg` |
| `internal/toolargs` | `crates/toolargs` |
| `internal/unpack` | `crates/unpack` |
| `internal/verify` | `crates/verify` |
| `internal/version` | `crates/version` |
| `internal/watch` | `crates/watch` |
| `internal/witness` | `crates/witness` |
| `internal/yarasub` | `crates/yarasub` |
| — (new) | `crates/abliteration-detector` |

## Notes

- Core forensic invariants preserved: hash-chained logs, SHA-256 of
  plaintext, strict deduplication, `O_NOFOLLOW` + `fstat` collection,
  no `unsafe` outside audited modules, `thiserror`, `serde`
  `deny_unknown_fields`, `tokio`/`rayon` available.
- `diskimage` now parses NTFS boot sectors + MFT records, ext2/3/4
  superblocks, APFS containers and FAT boot sectors (in addition to
  format identification and GPT).
- `chain` ships all 20 built-in toxic-combination chains.
- `rules` embeds the starter (4) + community (93) packs and the
  ThreatDefence network (1,941), Sigma (409) and YARA (211) packs —
  2,664 rules total.
- `products` embeds the claude-code, codex-cli and tier-2/3 collector
  manifests with `${PROFILE_ROOT}` / `${CONFIG_ROOT}` expansion.
- `normalize` parses Claude Code, Codex, Cline/Roo XML and generic JSONL.
- `analysis` wires endpoint/witness/correlate, MCP audit, supply-chain
  and toxic-combination chains into one `analyze_full` pipeline.
- CLI covers the upstream command set (run, normalize, timeline,
  investigate, replay, explain, gaps, lineage, correlate-cases,
  reconstruct, supply-chain, provenance, mcp, extensions, baseline,
  diff, simulate, selfcheck, benchmark, journal, inspect, export,
  update-packs, packs, mitigate, guard, open/import, store, compact,
  case, correlate, endpoint, witness, catalog, index, custody, proof,
  receipt, notes, envhint, corpus, extinv, gentle, hostpersist,
  macoshost, mitre, accountability, accounts, agentcli, artememo,
  yarasub, decode-payload, redact, sanitize, secretpat, ioc,
  shellshape, toolargs, fingerprint, integrity, unpack, live,
  realtime, repro, rulepack, productpack, supportpkg, schema,
  recorder, watch, progress, verify-crate, version-crate).
- `.upstream/` is the reference clone used for this audit.

## Production hardening

Added in the hardening pass (status as of 2026-12-28; see `RELEASE.md`
for the full checklist and verdict):

- **Integration test** — `crates/cli/tests/adfir_roundtrip.rs` and
  `tests/integration/go_rust_roundtrip.sh` (Go↔Rust round-trip).
  Status: *done* — `go_rust_roundtrip.sh` passes ALL PASS (Go 1.27.5
  builds the package, Rust `verify` passes, `analyze` matches the
  golden counts, and corrupting one raw byte makes `verify` fail).
- **Fuzz targets** — `fuzz/` with 9 `cargo-fuzz` targets
  (`parse_jsonl`, `parse_ntfs_boot`, `parse_mft_record`,
  `parse_ext_superblock`, `parse_apfs_container`, `parse_fat_boot`,
  `parse_claude_line`, `parse_codex_line`, `parse_cline_roo_line`),
  seed corpus in `fuzz/corpus/`, and `fuzz/run_all.sh` (60 s each).
  Status: *done* — all 9 targets pass 60 s each.
- **diskimage walkers** — `walk_ntfs_mft`, `walk_ext_inodes` and
  `extract_file` in `crates/diskimage/src/lib.rs`.
  Status: *implemented* (with unit tests in the crate).
- **CI** — `.github/workflows/ci.yml`: `cargo fmt --check`, clippy
  (`-D warnings`), `cargo test --workspace` and a release build on
  ubuntu-latest, macos-latest and windows-latest.
  Status: *done* — green on all three platforms (run 52301551938).
- **Benchmarks** — `crates/cli/benches/perf.rs` (criterion).
  Status: *done* — `collect_file` 645.52 µs, `parse_jsonl` 35.25 µs,
  `analyze_full` 8.88 ms (latest run); Go 1.27.5 installed and used
  for the round-trip comparison.
- **Release workflow** — `.github/workflows/release.yml`: builds
  `x86_64-unknown-linux-musl` (with `musl-tools`), `aarch64-apple-darwin`
  and `x86_64-pc-windows-msvc` on `v*` tags, generates `SHA256SUMS.txt`
  and signs binaries with cosign (keyless OIDC).
  Status: *done* — `v0.1.0` released; `sha256sum -c` and
  `cosign verify-blob` both pass.
