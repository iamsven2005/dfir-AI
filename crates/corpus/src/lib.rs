use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusCase {
    pub id: String,
    pub expected_rules: Vec<String>,
}

/// Load a corpus case from JSON.
pub fn load_case(text: &str) -> Result<CorpusCase, serde_json::Error> {
    serde_json::from_str(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loads_case() {
        let case = load_case(r#"{"id":"c1","expected_rules":["reverse-shell"]}"#).unwrap();
        assert_eq!(case.id, "c1");
    }
}
