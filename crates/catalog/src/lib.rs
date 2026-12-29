use serde::{Deserialize, Serialize};

use agentdfir_chain::builtin_chains;
use agentdfir_detect::builtin_rules;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub id: String,
    pub title: String,
    pub severity: String,
    /// `detection`, `chain`, or `report`.
    #[serde(default)]
    pub kind: String,
}

/// Catalog of detections, chains, and reports, enumerated from the real
/// built-in rule set, chain set, and report formats — not a stub list.
pub fn catalog() -> Vec<CatalogEntry> {
    let mut entries = Vec::new();
    for rule in builtin_rules() {
        entries.push(CatalogEntry {
            id: rule.id,
            title: rule.title,
            severity: format!("{:?}", rule.severity).to_uppercase(),
            kind: "detection".into(),
        });
    }
    for chain in builtin_chains() {
        entries.push(CatalogEntry {
            id: chain.id,
            title: chain.title,
            severity: chain.severity,
            kind: "chain".into(),
        });
    }
    for (id, title) in [
        ("report-json", "JSON case report"),
        ("report-csv", "CSV findings/timeline report"),
        ("report-stix", "STIX 2.1 report"),
        ("report-ocsf", "OCSF report"),
        ("report-sarif", "SARIF report"),
        ("report-html", "HTML report"),
        ("report-pdf", "PDF report"),
        ("report-timesketch", "Timesketch JSONL export"),
        ("report-l2tcsv", "log2timeline CSV export"),
        ("report-rsmf", "RSMF report"),
    ] {
        entries.push(CatalogEntry {
            id: id.into(),
            title: title.into(),
            severity: "INFO".into(),
            kind: "report".into(),
        });
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_catalog() {
        let entries = catalog();
        assert!(entries.len() > 2, "catalog should enumerate real entries");
        assert!(entries
            .iter()
            .any(|e| e.id == "reverse-shell" && e.kind == "detection"));
        assert!(entries
            .iter()
            .any(|e| e.id == "CHAIN_SECRET_TO_EXFIL" && e.kind == "chain"));
        assert!(entries.iter().any(|e| e.kind == "report"));
        let detections = entries.iter().filter(|e| e.kind == "detection").count();
        let chains = entries.iter().filter(|e| e.kind == "chain").count();
        assert_eq!(detections, builtin_rules().len());
        assert_eq!(chains, builtin_chains().len());
    }
}
