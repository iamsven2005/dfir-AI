use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitreMapping {
    pub atlas: Option<String>,
    pub attack: Option<String>,
}

/// Map a rule id to its MITRE ATLAS / ATT&CK techniques.
pub fn map_rule(rule_id: &str) -> MitreMapping {
    match rule_id {
        "reverse-shell" => MitreMapping {
            atlas: Some("AML.T0005".into()),
            attack: Some("T1059.004".into()),
        },
        "secret-exfil" => MitreMapping {
            atlas: Some("AML.T0010".into()),
            attack: Some("T1048".into()),
        },
        _ => MitreMapping {
            atlas: None,
            attack: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maps_reverse_shell() {
        assert_eq!(
            map_rule("reverse-shell").attack.as_deref(),
            Some("T1059.004")
        );
    }
}
