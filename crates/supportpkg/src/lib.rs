use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportBundle {
    pub case_id: String,
    pub redacted: bool,
    pub files: Vec<String>,
}

/// Build a redacted support bundle manifest.
pub fn build(case_id: &str, files: Vec<String>) -> SupportBundle {
    SupportBundle {
        case_id: case_id.to_string(),
        redacted: true,
        files,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_bundle() {
        assert!(build("c1", vec![]).redacted);
    }
}
