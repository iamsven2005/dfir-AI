use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub key: String,
    pub label: String,
    pub events: usize,
}

/// Resolve an evidence path to an account key.
pub fn key_for_path(path: &str, product: &str) -> String {
    format!("{product}:{}", path.split('/').next_back().unwrap_or(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keys_by_product() {
        assert!(key_for_path(".claude/projects/x.jsonl", "claude-code").starts_with("claude-code:"));
    }
}
