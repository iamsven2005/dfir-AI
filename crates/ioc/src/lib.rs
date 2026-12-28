use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ioc {
    pub kind: String,
    pub value: String,
    pub source: String,
}

/// Parse a STIX 2.1 bundle or a simple IOC JSON list into IOCs.
pub fn parse_iocs(text: &str) -> Vec<Ioc> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(objects) = value.get("objects").and_then(|v| v.as_array()) {
        for object in objects {
            if let Some(value) = object.get("value").and_then(|v| v.as_str()) {
                out.push(Ioc {
                    kind: object
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("indicator")
                        .to_string(),
                    value: value.to_string(),
                    source: "stix".into(),
                });
            }
        }
    }
    if let Some(list) = value.as_array() {
        for item in list {
            if let Some(value) = item.get("value").and_then(|v| v.as_str()) {
                out.push(Ioc {
                    kind: item
                        .get("kind")
                        .and_then(|v| v.as_str())
                        .unwrap_or("ioc")
                        .to_string(),
                    value: value.to_string(),
                    source: "json".into(),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_stix_bundle() {
        let iocs = parse_iocs(r#"{"objects":[{"type":"indicator","value":"evil.example.com"}]}"#);
        assert_eq!(iocs.len(), 1);
    }
}
