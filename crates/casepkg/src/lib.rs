use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use agentdfir_collector::{collect_file, CollectError};
use agentdfir_core::{ArtifactMetadata, EvidenceState};
use agentdfir_hashchain::{append_chain, verify_chain, HashChainError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CasePkgError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("collect error: {0}")]
    Collect(#[from] CollectError),

    #[error("hash chain error: {0}")]
    HashChain(#[from] HashChainError),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("artifact missing from package: {0}")]
    MissingArtifact(String),

    #[error("artifact hash mismatch for {path}: expected {expected}, found {found}")]
    HashMismatch {
        path: String,
        expected: String,
        found: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseInfo {
    pub case_id: String,
    pub created_at: String,
    pub format_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestRecord {
    pub id: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub source: String,
    pub collected_at: String,
    pub prev_chain_hash: Option<String>,
    pub state: EvidenceState,
    pub dedup_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionRecord {
    pub artifact_id: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub source: String,
    pub collected_at: String,
}

pub fn create_package(dir: &Path, case_id: &str, created_at: &str) -> Result<(), CasePkgError> {
    fs::create_dir_all(dir.join("raw"))?;
    fs::create_dir_all(dir.join("seals"))?;

    let info = CaseInfo {
        case_id: case_id.to_string(),
        created_at: created_at.to_string(),
        format_version: "rust-0.1".to_string(),
    };
    let mut file = File::create(dir.join("case.json"))?;
    file.write_all(serde_json::to_string_pretty(&info)?.as_bytes())?;
    Ok(())
}

pub fn add_artifact(
    pkg: &Path,
    path: &Path,
    prev_chain_hash: Option<String>,
    collected_at: &str,
) -> Result<ArtifactMetadata, CasePkgError> {
    let collected = collect_file(path, prev_chain_hash, collected_at)?;
    let metadata = collected.metadata.clone();

    let raw_path = pkg.join("raw").join(&metadata.sha256);
    let mut raw_file = File::create(&raw_path)?;
    raw_file.write_all(&fs::read(path)?)?;

    let manifest_record = ManifestRecord {
        id: metadata.id.clone(),
        sha256: metadata.sha256.clone(),
        size_bytes: metadata.size_bytes,
        source: metadata.source.clone(),
        collected_at: metadata.collected_at.clone(),
        prev_chain_hash: metadata.prev_chain_hash.clone(),
        state: metadata.state,
        dedup_key: metadata.dedup_key.clone(),
    };

    let mut manifest = File::options()
        .create(true)
        .append(true)
        .open(pkg.join("manifest.jsonl"))?;
    manifest.write_all(serde_json::to_string(&manifest_record)?.as_bytes())?;
    manifest.write_all(b"\n")?;

    let collection_record = CollectionRecord {
        artifact_id: metadata.id.clone(),
        sha256: metadata.sha256.clone(),
        size_bytes: metadata.size_bytes,
        source: metadata.source.clone(),
        collected_at: metadata.collected_at.clone(),
    };
    append_chain(pkg.join("collection.jsonl"), &[collection_record])?;

    Ok(metadata)
}

pub fn verify_package(pkg: &Path) -> Result<Vec<ManifestRecord>, CasePkgError> {
    let manifest_path = pkg.join("manifest.jsonl");
    let mut records: Vec<ManifestRecord> = Vec::new();

    if manifest_path.exists() {
        for line in fs::read_to_string(&manifest_path)?.lines() {
            if line.trim().is_empty() {
                continue;
            }
            records.push(serde_json::from_str(line)?);
        }
    }

    for record in &records {
        let raw_path = pkg.join("raw").join(&record.sha256);
        if !raw_path.exists() {
            return Err(CasePkgError::MissingArtifact(record.sha256.clone()));
        }

        let bytes = fs::read(&raw_path)?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let mut found = String::with_capacity(64);
        for byte in hasher.finalize() {
            found.push_str(&format!("{byte:02x}"));
        }

        if found != record.sha256 {
            return Err(CasePkgError::HashMismatch {
                path: raw_path.display().to_string(),
                expected: record.sha256.clone(),
                found,
            });
        }
    }

    verify_chain(pkg.join("collection.jsonl"))?;
    Ok(records)
}

pub fn package_raw_path(pkg: &Path, sha256: &str) -> PathBuf {
    pkg.join("raw").join(sha256)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("agentdfir-pkg-{}-{unique}", std::process::id()))
    }

    #[test]
    fn create_add_and_verify_package() {
        let root = temp_dir();
        let pkg = root.join("case.adfir");
        let source = root.join("evidence.txt");
        fs::create_dir_all(&root).unwrap();
        fs::write(&source, b"sealed evidence").unwrap();

        create_package(&pkg, "case-1", "unix:0").unwrap();
        let metadata = add_artifact(&pkg, &source, None, "unix:0").unwrap();
        assert_eq!(metadata.size_bytes, 15);

        let records = verify_package(&pkg).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].sha256, metadata.sha256);

        let _ = fs::remove_dir_all(&root);
    }
}
