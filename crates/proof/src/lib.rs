use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofCapsule {
    pub finding_id: String,
    pub claim: String,
    pub evidence_lines: Vec<String>,
    pub digest: String,
}

/// Build a proof capsule: one claim plus the sealed lines behind it.
pub fn build_capsule(finding_id: &str, claim: &str, evidence_lines: Vec<String>) -> ProofCapsule {
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest;
    hasher.update(claim.as_bytes());
    for line in &evidence_lines {
        hasher.update(line.as_bytes());
    }
    let mut digest = String::new();
    for byte in hasher.finalize() {
        digest.push_str(&format!("{byte:02x}"));
    }
    ProofCapsule {
        finding_id: finding_id.to_string(),
        claim: claim.to_string(),
        evidence_lines,
        digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_capsule() {
        let capsule = build_capsule("f1", "agent exfiltrated .env", vec!["line1".into()]);
        assert_eq!(capsule.digest.len(), 64);
    }
}
