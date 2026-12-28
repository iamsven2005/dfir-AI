use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub id: String,
    pub title: String,
    pub severity: String,
}

/// Catalog of detections, chains, and reports.
pub fn catalog() -> Vec<CatalogEntry> {
    vec![
        CatalogEntry {
            id: "reverse-shell".into(),
            title: "Reverse shell pattern".into(),
            severity: "CRITICAL".into(),
        },
        CatalogEntry {
            id: "CHAIN_SECRET_TO_EXFIL".into(),
            title: "Secret to exfil".into(),
            severity: "CRITICAL".into(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lists_catalog() {
        assert_eq!(catalog().len(), 2);
    }
}
