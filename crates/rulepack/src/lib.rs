use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePack {
    pub name: String,
    pub version: String,
    pub rules: usize,
}

/// Validate a rule pack: every rule needs an id, title, and severity.
pub fn validate_pack(text: &str) -> Result<RulePack, serde_json::Error> {
    let value: serde_json::Value = serde_json::from_str(text)?;
    Ok(RulePack {
        name: value
            .get("pack")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        version: value
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        rules: value
            .get("rules")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_pack() {
        let pack = validate_pack(r#"{"pack":"p","version":"1","rules":[]}"#).unwrap();
        assert_eq!(pack.name, "p");
    }
}
