use std::path::Path;

use agentdfir_hashchain::{append_chain, verify_chain, ChainState, HashChainError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyRecord {
    pub actor: String,
    pub action: String,
    pub artifact: String,
    pub note: String,
}

#[derive(Debug, Error)]
pub enum CustodyError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("hash chain error: {0}")]
    HashChain(#[from] HashChainError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn log(pkg: &Path, record: CustodyRecord) -> Result<(), CustodyError> {
    append_chain(pkg.join("chain-of-custody.jsonl"), &[record])?;
    Ok(())
}

pub fn verify(pkg: &Path) -> Result<ChainState, CustodyError> {
    Ok(verify_chain(pkg.join("chain-of-custody.jsonl"))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn logs_and_verifies() {
        let dir = std::env::temp_dir().join(format!("agentdfir-custody-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        log(
            &dir,
            CustodyRecord {
                actor: "analyst".into(),
                action: "sealed".into(),
                artifact: "case.adfir".into(),
                note: String::new(),
            },
        )
        .unwrap();
        assert_eq!(verify(&dir).unwrap().count, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
