use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportRecord {
    pub id: String,
    pub kind: String,
    pub summary: String,
}

/// Export records in a neutral JSON envelope.
pub fn export_json(records: &[ExportRecord]) -> String {
    serde_json::to_string_pretty(records).unwrap_or_else(|_| "[]".into())
}

/// Export records as CSV.
pub fn export_csv(records: &[ExportRecord]) -> String {
    let mut out = String::from("id,kind,summary\n");
    for record in records {
        out.push_str(&format!(
            "{},{},{}\n",
            csv_escape(&record.id),
            csv_escape(&record.kind),
            csv_escape(&record.summary)
        ));
    }
    out
}

fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exports_csv() {
        let csv = export_csv(&[ExportRecord {
            id: "e1".into(),
            kind: "tool_call".into(),
            summary: "ls".into(),
        }]);
        assert!(csv.contains("e1,tool_call,ls"));
    }
}
