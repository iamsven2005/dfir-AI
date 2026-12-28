use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    pub id: String,
    pub path: String,
    pub sha256: String,
}

/// Build an index of evidence artifacts.
pub fn build_index(entries: Vec<IndexEntry>) -> Vec<IndexEntry> {
    let mut entries = entries;
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sorts_index() {
        let index = build_index(vec![
            IndexEntry {
                id: "b".into(),
                path: "b".into(),
                sha256: "x".into(),
            },
            IndexEntry {
                id: "a".into(),
                path: "a".into(),
                sha256: "x".into(),
            },
        ]);
        assert_eq!(index[0].id, "a");
    }
}
