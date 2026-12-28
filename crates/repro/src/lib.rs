use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproResult {
    pub reproduced: bool,
    pub fingerprint: String,
}

/// Re-run recorded analysis and compare finding fingerprints.
pub fn reproduce(expected: &str, actual: &str) -> ReproResult {
    ReproResult {
        reproduced: expected == actual,
        fingerprint: actual.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reproduces() {
        assert!(reproduce("abc", "abc").reproduced);
    }
}
