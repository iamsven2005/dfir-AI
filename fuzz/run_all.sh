#!/bin/sh
# Run every fuzz target for 60 seconds each.
# Usage: sh fuzz/run_all.sh   (from the repository root)
set -eu

if ! command -v cargo-fuzz >/dev/null 2>&1 && ! cargo fuzz --version >/dev/null 2>&1; then
    echo "cargo-fuzz not installed; install with: cargo install cargo-fuzz" >&2
    echo "Skipping fuzz run." >&2
    exit 0
fi

# cargo-fuzz must be run from the fuzz/ directory (its own workspace).
cd "$(dirname "$0")"

targets="parse_jsonl parse_ntfs_boot parse_mft_record parse_ext_superblock parse_apfs_container parse_fat_boot parse_claude_line parse_codex_line parse_cline_roo_line"

status=0
for t in $targets; do
    echo "=== $t ==="
    if cargo fuzz run "$t" -- -max_total_time=60 -max_len=1048576; then
        echo "PASS: $t"
    else
        echo "FAIL: $t"
        status=1
    fi
done

exit "$status"
