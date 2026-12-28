use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub id: String,
    pub issuer: String,
    pub subject: String,
    pub digest: String,
    #[serde(default)]
    pub signature: Option<String>,
}

/// Verify a receipt digest against the expected content hash.
pub fn verify_receipt(receipt: &Receipt, expected_digest: &str) -> bool {
    receipt.digest == expected_digest && !receipt.issuer.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verifies_receipt() {
        let receipt = Receipt {
            id: "r1".into(),
            issuer: "agentdfir".into(),
            subject: "case".into(),
            digest: "abc".into(),
            signature: None,
        };
        assert!(verify_receipt(&receipt, "abc"));
        assert!(!verify_receipt(&receipt, "xyz"));
    }
}
