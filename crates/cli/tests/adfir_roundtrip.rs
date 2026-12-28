//! Go/Rust round-trip: create a package with `create_package` +
//! `add_artifact`, verify it, then tamper with a raw artifact and
//! assert that `verify_package` rejects the package.
//!
//! The transcript fixture is shared with `tests/integration/go_rust_roundtrip.sh`
//! and the golden `analyze` output in `fixtures/analyze_golden.json`.
//! `analyze` takes a transcript (not a package) in the Rust CLI, so this
//! test exercises the package path directly and the shell script checks
//! `analyze` against the golden separately.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use agentdfir_casepkg::{add_artifact, create_package, verify_package};

fn temp_root() -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "agentdfir-roundtrip-{}-{unique}",
        std::process::id()
    ))
}

#[test]
fn create_add_verify_then_tamper_fails() {
    let root = temp_root();
    let pkg = root.join("case.adfir");
    let transcript = root.join("transcript.jsonl");
    fs::create_dir_all(&root).unwrap();

    // Materialize the checked-in fixture into the temp dir so
    // `add_artifact` hashes a real file on disk.
    fs::write(&transcript, include_str!("fixtures/transcript.jsonl")).unwrap();

    create_package(&pkg, "roundtrip-case", "unix:0").unwrap();

    // case.json must carry the Rust format version.
    let case_info: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(pkg.join("case.json")).unwrap()).unwrap();
    assert_eq!(case_info["format_version"], "rust-0.1");
    assert_eq!(case_info["case_id"], "roundtrip-case");

    let metadata = add_artifact(&pkg, &transcript, None, "unix:0").unwrap();
    assert_eq!(
        metadata.size_bytes,
        fs::metadata(&transcript).unwrap().len()
    );

    let records = verify_package(&pkg).unwrap();
    assert_eq!(records.len(), 1, "expected exactly one manifest record");
    assert_eq!(records[0].sha256, metadata.sha256);
    assert_eq!(records[0].size_bytes, metadata.size_bytes);
    assert_eq!(records[0].source, transcript.display().to_string());

    // Tamper with one byte of the stored raw artifact: the re-hash in
    // `verify_package` must now fail, proving the hash check is real.
    let raw_path = pkg.join("raw").join(&metadata.sha256);
    assert!(
        raw_path.exists(),
        "raw artifact should be content-addressed"
    );
    let mut bytes = fs::read(&raw_path).unwrap();
    assert!(!bytes.is_empty());
    bytes[0] ^= 0xFF;
    fs::write(&raw_path, &bytes).unwrap();

    let err = verify_package(&pkg).unwrap_err();
    assert!(
        err.to_string().contains("hash mismatch"),
        "expected a hash mismatch error, got: {err}"
    );

    let _ = fs::remove_dir_all(&root);
}
