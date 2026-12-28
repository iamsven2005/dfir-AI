# Fuzzing

Coverage-guided fuzzing for the untrusted-input parsers in AgentDFIR,
using [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer).

## Install

```sh
cargo install cargo-fuzz
```

This requires a nightly toolchain for `cargo fuzz build` / `cargo fuzz run`
in some configurations; `cargo fuzz --version` should print a version once
installed. The `fuzz/` directory is its own workspace (`[workspace]` in
`fuzz/Cargo.toml`), so it is not a member of the root workspace.

## Run all targets

```sh
sh fuzz/run_all.sh
```

Each of the 9 targets runs for 60 seconds (`-max_total_time=60`) with a
maximum input length of 1 MiB (`-max_len=1048576`, matching
`MAX_LINE_BYTES` in `crates/abliteration-detector/src/jsonl.rs`).
The script prints `PASS`/`FAIL` per target and exits non-zero if any
target fails. If `cargo-fuzz` is not installed it prints a hint and exits 0.

## Run a single target

```sh
cd fuzz
cargo fuzz run parse_ntfs_boot -- -max_total_time=60 -max_len=1048576
```

## Add seeds

Drop a file into `fuzz/corpus/<target>/` (e.g. `fuzz/corpus/parse_jsonl/seed`).
Seeds are starting inputs the fuzzer mutates; a seed that parses `Ok` exercises
the success path, while malformed seeds exercise error handling. The shipped
seeds are byte-for-byte copies of the valid inputs from the corresponding
unit tests in `crates/diskimage/src/lib.rs`,
`crates/normalize/src/lib.rs`, and
`crates/abliteration-detector/src/jsonl.rs`.

## Invariants

Every target checks the same invariant: the parser must return `Ok` or `Err`,
never panic, for any input (including empty, truncated, oversized, and
non-UTF-8 input). Targets use `match` on the `Result` and never `unwrap`,
`expect`, or index into the input.

| Target | Parser | Input |
|---|---|---|
| `parse_jsonl` | `agentdfir_abliteration_detector::parse_jsonl` | JSONL bytes via `std::io::Cursor` |
| `parse_ntfs_boot` | `agentdfir_diskimage::parse_ntfs_boot` | raw 512-byte boot sector |
| `parse_mft_record` | `agentdfir_diskimage::parse_mft_record` | raw MFT record |
| `parse_ext_superblock` | `agentdfir_diskimage::parse_ext_superblock` | raw image prefix (superblock at offset 1024) |
| `parse_apfs_container` | `agentdfir_diskimage::parse_apfs_container` | raw 512-byte container superblock |
| `parse_fat_boot` | `agentdfir_diskimage::parse_fat_boot` | raw 512-byte FAT boot sector |
| `parse_claude_line` | `agentdfir_normalize::parse_claude_line` | UTF-8 line (non-UTF-8 input is skipped) |
| `parse_codex_line` | `agentdfir_normalize::parse_codex_line` | UTF-8 line (non-UTF-8 input is skipped) |
| `parse_cline_roo_line` | `agentdfir_normalize::parse_cline_roo_line` | UTF-8 line (non-UTF-8 input is skipped) |

A crash found by libFuzzer is saved under `fuzz/artifacts/<target>/` and can
be reproduced with `cargo fuzz run <target> <artifact-file>`.
