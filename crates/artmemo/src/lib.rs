use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memo {
    pub artifact_id: String,
    pub note: String,
}

/// Attach a note to an artifact.
pub fn add_memo(artifact_id: &str, note: &str) -> Memo {
    Memo {
        artifact_id: artifact_id.to_string(),
        note: note.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds_memo() {
        assert_eq!(add_memo("a1", "reviewed").note, "reviewed");
    }
}
