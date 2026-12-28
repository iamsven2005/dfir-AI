use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mitigation {
    pub id: String,
    pub title: String,
    pub action: String,
    pub severity: String,
}

/// Plan guardrails for agent settings without writing anything.
pub fn plan_mitigations(findings: &[String]) -> Vec<Mitigation> {
    let mut out = Vec::new();
    for finding in findings {
        if finding.contains("hook") {
            out.push(Mitigation {
                id: "guard-hooks".into(),
                title: "Guard agent hooks".into(),
                action: "review and pin hook commands".into(),
                severity: "HIGH".into(),
            });
        }
        if finding.contains("mcp") {
            out.push(Mitigation {
                id: "pin-mcp".into(),
                title: "Pin MCP servers".into(),
                action: "pin versions and use https".into(),
                severity: "MEDIUM".into(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plans_hook_guardrail() {
        let plan = plan_mitigations(&["hook installed".into()]);
        assert_eq!(plan.len(), 1);
    }
}
