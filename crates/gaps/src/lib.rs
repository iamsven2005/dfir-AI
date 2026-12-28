use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    pub area: String,
    pub missing: String,
    pub suggestion: String,
}

/// Report what the evidence does not show and what to collect next.
pub fn find_gaps(collected: &[String]) -> Vec<Gap> {
    let mut gaps = Vec::new();
    if !collected.iter().any(|c| c.contains("endpoint")) {
        gaps.push(Gap {
            area: "endpoint".into(),
            missing: "no OS telemetry".into(),
            suggestion: "collect auditd / Sysmon logs".into(),
        });
    }
    if !collected.iter().any(|c| c.contains("mcp")) {
        gaps.push(Gap {
            area: "mcp".into(),
            missing: "no MCP inventory".into(),
            suggestion: "run mcp audit".into(),
        });
    }
    if !collected.iter().any(|c| c.contains("browser")) {
        gaps.push(Gap {
            area: "browser".into(),
            missing: "no browser history".into(),
            suggestion: "collect --include-browser".into(),
        });
    }
    gaps
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reports_missing_areas() {
        assert_eq!(find_gaps(&[]).len(), 3);
        assert!(find_gaps(&["endpoint".into(), "mcp".into(), "browser".into()]).is_empty());
    }
}
