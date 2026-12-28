//! Build/version identity for the agentdfir binary.
//!
//! Port of `.upstream/internal/version/version.go`.

/// Collector version. Overridable at build time in the Go original via
/// `-ldflags "-X .../internal/version.Version=vX.Y.Z"`.
pub const VERSION: &str = "0.1.0";

/// Evidence package format version this binary writes (Go `ADFIRVersion`).
///
/// 0.2 adds the append-only manifest (`manifest.jsonl`), per-blob storage
/// codecs, chunked artifacts and collection rounds with archived seals.
/// Packages written as 0.1 stay readable, verifiable and extensible.
pub const ADFIR_VERSION: &str = "0.2";

/// Normalized-event schema version (Phase 2+).
pub const SCHEMA_VERSION: &str = "0.1";

/// Legacy alias kept for existing callers: the on-disk format tag.
pub const ADFIR_FORMAT: &str = "rust-0.1";

pub fn version_string() -> String {
    format!("agentdfir {VERSION} (adfir format {ADFIR_FORMAT})")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_string_contains_version() {
        assert!(version_string().contains(VERSION));
    }
    #[test]
    fn constants_match_go() {
        assert_eq!(ADFIR_VERSION, "0.2");
        assert_eq!(SCHEMA_VERSION, "0.1");
        assert_eq!(ADFIR_FORMAT, "rust-0.1");
    }
}
