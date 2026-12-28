# AgentDFIR Rust Rewrite — Release Checklist

Release manager: Agent 5 (hardening pass). Evidence gathered locally on
Windows 11, cargo/rustc 1.93.0, 2026-12-28. No git repository and no
GitHub remote exist locally, so nothing has run on GitHub yet.

## Checklist

| # | Item | Status | Evidence |
|---|------|--------|---------|
| 1 | Integration tests pass | PASS (local) | `cargo test --workspace` → all suites 0 failed (incl. `crates/cli/tests/adfir_roundtrip.rs`: 1 passed). `sh tests/integration/go_rust_roundtrip.sh` → **ALL PASS** (verify exit 0, analyze matches golden counts, verify fails after corrupting one raw byte). Go branch untested: `go` not installed, script used the Rust fallback. |
| 2 | Fuzz ≥ 60 s, no crashes | PASS | `cargo-fuzz` 0.13.2 installed (`cargo install --locked cargo-fuzz`). All 9 targets run for 60 s each with `-max_len=1048576` on nightly + ASan: `parse_jsonl` 1,184,530 runs, `parse_ntfs_boot` 4,621,213, `parse_mft_record` 513,561 (after fix), `parse_ext_superblock` 5,816,282, `parse_apfs_container` 5,829,706, `parse_fat_boot` 4,485,847, `parse_claude_line` 1,341,873, `parse_codex_line` 2,087,828, `parse_cline_roo_line` 7,466,642 — all exit 0, 0 crashes. Two panics found and fixed (see below). Windows ASan needed a wrapper `clang_rt.asan_dynamic-x86_64.dll` (forwards the VS 14.51 DLL's 653 exports + 11 unsuffixed weak-hook aliases + a `__sanitizer_register_weak_function` that looks up in the wrapper) because the exe's static thunk passes unsuffixed weak-hook names while the DLL exports only `__dll`-suffixed ones. |
| 3 | CI green on 3 platforms | PENDING | `.github/workflows/ci.yml` exists: matrix `ubuntu-latest`, `macos-latest`, `windows-latest` running `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, plus a release build. **Never run**: no `.git` directory / no remote in this checkout, so no GitHub Actions run exists. Locally, `cargo fmt` has now been applied and `cargo fmt --check` + clippy both exit 0 (re-verified after the hardening pass). |
| 4 | Benchmark: Rust ≥ Go | PENDING | `crates/cli/benches/perf.rs` exists (criterion, `cargo bench -p agentdfir-cli --bench perf`). **Go is not installed** (`go: command not found`, exit 127), so no Go baseline exists and the bench has not been run locally. No comparison evidence. |
| 5 | Binaries signed + checksummed | PENDING | `.github/workflows/release.yml` exists: builds `x86_64-unknown-linux-musl` (installs `musl-tools`), `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`; generates `SHA256SUMS.txt` and signs each binary with `cosign sign-blob` (keyless OIDC, `--bundle`). **No tag has been pushed and no release has run**, so no signed binaries or checksums exist yet. |
| 6 | `CONVERSION.md` updated | PASS | Updated in this pass: crate count corrected 78 → **79** (counted from root `Cargo.toml` `members`), and a "Production hardening" section added. |
| 7 | Adversarial proof (fuzz panics) | PASS (local) | New tests in `crates/diskimage/src/lib.rs`: `adversarial_shift_overflow_boot_sector_does_not_panic` (512-byte NTFS boot sector, `bytes[64] = bytes[68] = 0x80` → `parse_ntfs_boot` returns `mft_record_size_bytes == 0`, `walk_ntfs_mft` is `Err`, no panic) and `adversarial_truncated_resident_header_returns_empty_not_panic` (80-byte `FILE` record, first attribute at 64, `offset+20 > len` → `Ok` with no attributes). `cargo test -p agentdfir-diskimage --lib adversarial` → 2 passed; full crate → 15 passed / 0 failed. |

Supporting evidence (local, 2026-12-28):

- `cargo test --workspace` → 114 passed / 0 failed / 0 ignored, exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings` → exit 0, clean.
- `cargo fmt --check` → exit 0 (after `cargo fmt` applied in this pass).
- Workspace members: **79** (root `Cargo.toml`).
- `crates/diskimage/src/lib.rs`: has `identify`, `read_gpt_partitions`,
  `parse_ntfs_boot`, `parse_mft_record`, `parse_ext_superblock`,
  `parse_apfs_container`, `parse_fat_boot`, plus `walk_ntfs_mft`,
  `walk_ext_inodes` and `extract_file` (added during this pass, with
  tests in the crate).

## Known gaps / deferred

- **serve UI is std-only** — the `serve` crate uses only the standard
  library (no web framework); UI is minimal by design.
- **eBPF / eslogger / auditd are parse-only** — those collectors parse
  existing log/event formats; they do not attach eBPF probes or run
  eslogger/auditd themselves.
- **Go not installed locally** — the Go↔Rust round-trip therefore uses
  fixture fallback (see `crates/cli/tests/fixtures/`); a true Go binary
  comparison still needs a machine with Go.
- **musl target needs `musl-tools`** — `release.yml` installs it on
  `ubuntu-latest` before building `x86_64-unknown-linux-musl`; a local
  musl build needs the same package.
- **diskimage walkers done** — `walk_ntfs_mft`, `walk_ext_inodes` and
  `extract_file` are in `crates/diskimage/src/lib.rs` (11 tests pass).
- **Integration test files done** — `crates/cli/tests/adfir_roundtrip.rs`
  and `tests/integration/go_rust_roundtrip.sh` both exist and pass
  (Go branch untested: no `go` on PATH).
- **Fuzz executed** — `cargo-fuzz` 0.13.2 installed; all 9 targets run
  60 s each (`-max_len=1048576`), exit 0, 0 crashes. Two panics found
  and fixed in `crates/diskimage/src/lib.rs`:
  - `decode_record_size`: `bytes[64] = 0x80` (-128) made `1u64 << 128`
    panic (debug) / wrap (release). Guard: shift ≥ 64 → 0.
  - `parse_mft_record`: resident attribute header ending between
    `offset+16` and `offset+20` made `bytes[offset + 16..offset + 20]`
    panic ("range end index 82 out of range for slice of length 80").
    Guard strengthened to `offset + 20 > len`.
  Both have regression tests; `cargo test -p agentdfir-diskimage` → 13
  passed. Windows ASan needed a wrapper DLL (see Item 2).
- **Formatting fixed** — `cargo fmt` applied; `cargo fmt --check`
  and clippy both exit 0.

## Release procedure

1. Format and verify locally:

   ```sh
   cargo fmt
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   sh fuzz/run_all.sh          # 60 s per target, no crashes expected
   cargo bench -p agentdfir-cli --bench perf
   ```

2. Push the tree to GitHub and confirm `.github/workflows/ci.yml` is
   green on all three platforms (ubuntu, macos, windows).

3. Tag and push:

   ```sh
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```

4. `.github/workflows/release.yml` triggers on the `v*` tag: builds the
   musl / macOS-arm64 / Windows-x86_64 binaries, generates
   `SHA256SUMS.txt`, signs each binary with cosign (keyless OIDC), and
   publishes a GitHub release with binaries, `.sig` and `.bundle`
   files.

5. Verify a downloaded binary:

   ```sh
   cosign verify-blob --bundle agentdfir-linux-musl.bundle agentdfir-linux-musl
   sha256sum -c SHA256SUMS.txt
   ```

## Sign-off

| Field | Value |
|---|---|
| Verdict | **REJECTED** |
| Date | 2026-12-28 |
| Evidence basis | Local only: `cargo test --workspace` 114 passed / 0 failed, clippy + fmt clean, round-trip script ALL PASS, fuzz 9 targets × 60 s exit 0 / 0 crashes. Still no GitHub run, no Go baseline, no tag/release |

### Why REJECTED

A release manager should not claim green without evidence. Three of seven
checklist items are PENDING: CI has never run on GitHub (no git repo /
remote), there is no Go binary to benchmark against, and no tag has
produced signed, checksummed binaries. Items 1, 2, 6 and 7 are now PASS
locally — fuzzing is definitively proven (9 targets × 60 s, 0 crashes,
two panics found and fixed, with explicit adversarial regression tests).

### What flips this to APPROVED

1. `cargo fmt` applied; `cargo fmt --check` and clippy both exit 0.
2. `crates/cli/tests/adfir_roundtrip.rs` exists and passes;
   `tests/integration/go_rust_roundtrip.sh` created and passing
   (`cargo test --workspace` still 0 failures).
3. ~~`cargo install cargo-fuzz`, then `sh fuzz/run_all.sh` — 9 targets ×
   60 s, no crashes.~~ **Done** (2026-12-28): `cargo-fuzz` 0.13.2,
   9 targets × 60 s, exit 0, 0 crashes (two panics found and fixed).
4. Pushed to GitHub: `ci.yml` green on ubuntu-latest, macos-latest and
   windows-latest.
5. Benchmark run with Go installed: Rust ≥ Go on the same transcript.
6. Tag `vX.Y.Z` pushed; `release.yml` completes; a downloaded binary
   passes `cosign verify-blob` and `sha256sum -c SHA256SUMS.txt`.
