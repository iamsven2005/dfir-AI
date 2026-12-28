use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductPack {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub config_dirs: Vec<String>,
    #[serde(default)]
    pub binaries: Vec<String>,
}

/// Parse a signed product pack JSON file.
pub fn parse_pack(text: &str) -> Result<ProductPack, serde_json::Error> {
    serde_json::from_str(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_pack() {
        let pack = parse_pack(r#"{"id":"x","name":"X"}"#).unwrap();
        assert_eq!(pack.id, "x");
    }
}
