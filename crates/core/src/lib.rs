use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceState {
    Collected,
    Hashed,
    Sealed,
    Verified,
    Quarantined,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactMetadata {
    pub id: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub source: String,
    pub collected_at: String,
    pub prev_chain_hash: Option<String>,
    pub state: EvidenceState,
    pub dedup_key: String,
}
