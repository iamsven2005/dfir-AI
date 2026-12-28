use std::path::Path;

use agentdfir_detect::{DetectionRule, Severity};
use serde::Deserialize;
use thiserror::Error;

const STARTER_PACK: &str = include_str!("starter-pack.json");
const COMMUNITY_PACK: &str = include_str!("community-pack.json");
const THREATDEFENCE_NETWORK: &str = include_str!("threatdefence-network.json");
const THREATDEFENCE_SIGMA: &str = include_str!("threatdefence-sigma.json");
const THREATDEFENCE_YARA: &str = include_str!("threatdefence-yara.json");

#[derive(Debug, Error)]
pub enum RulesError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("rule {id} has unsupported match type {kind}")]
    UnsupportedMatch { id: String, kind: String },
}

#[derive(Debug, Deserialize)]
struct Pack {
    rules: Vec<RawRule>,
}

#[derive(Debug, Deserialize)]
struct RawRule {
    id: String,
    title: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    confidence: Option<String>,
    #[serde(rename = "match", default)]
    match_: Option<RawMatch>,
    #[serde(default)]
    mitre_attack: Option<String>,
    #[serde(default)]
    mitre_atlas: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawMatch {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    contains: Vec<String>,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    selections: Option<serde_json::Value>,
}

/// All built-in rules: starter + community packs plus the embedded
/// ThreatDefence network, Sigma and YARA packs (2,658 rules).
pub fn builtin_rules() -> Result<Vec<DetectionRule>, RulesError> {
    let mut rules = Vec::new();
    rules.extend(parse_pack(STARTER_PACK)?);
    rules.extend(parse_pack(COMMUNITY_PACK)?);
    rules.extend(parse_pack(THREATDEFENCE_NETWORK)?);
    rules.extend(parse_pack(THREATDEFENCE_SIGMA)?);
    rules.extend(parse_pack(THREATDEFENCE_YARA)?);
    Ok(rules)
}

/// Only the starter + community packs (97 rules).
pub fn core_rules() -> Result<Vec<DetectionRule>, RulesError> {
    let mut rules = Vec::new();
    rules.extend(parse_pack(STARTER_PACK)?);
    rules.extend(parse_pack(COMMUNITY_PACK)?);
    Ok(rules)
}

pub fn load_pack<P: AsRef<Path>>(path: P) -> Result<Vec<DetectionRule>, RulesError> {
    let text = std::fs::read_to_string(path)?;
    parse_pack(&text)
}

fn parse_pack(text: &str) -> Result<Vec<DetectionRule>, RulesError> {
    let pack: Pack = serde_json::from_str(text)?;
    let mut rules = Vec::new();

    for raw in pack.rules {
        let Some(raw_match) = raw.match_ else {
            continue;
        };

        let mut rule = DetectionRule {
            id: raw.id,
            title: raw.title,
            severity: parse_severity(raw.severity.as_deref().or(raw.confidence.as_deref())),
            event_types: Vec::new(),
            tools: Vec::new(),
            command_contains: Vec::new(),
            file_contains: Vec::new(),
            text_contains: Vec::new(),
            command_regex: None,
            file_regex: None,
            text_regex: None,
            mitre_atlas: raw.mitre_atlas,
            mitre_attack: raw.mitre_attack,
        };

        match raw_match.kind.as_str() {
            "command" => {
                rule.command_contains = raw_match.contains;
                rule.command_regex = raw_match.regex;
            }
            "file" | "config" => {
                rule.file_contains = raw_match.contains;
                rule.file_regex = raw_match.regex;
            }
            "text" | "transcript" | "instructions" => {
                rule.text_contains = raw_match.contains;
                rule.text_regex = raw_match.regex;
            }
            "fields" => {
                // Sigma / ThreatDefence field-selection rules: every string
                // value in `selections` becomes a text match, so the rule
                // still fires on normalized event summaries.
                let mut values = Vec::new();
                if let Some(selections) = &raw_match.selections {
                    collect_values(selections, &mut values);
                }
                rule.text_contains = values;
                rule.text_regex = raw_match.regex;
            }
            other => {
                return Err(RulesError::UnsupportedMatch {
                    id: rule.id.clone(),
                    kind: other.to_string(),
                });
            }
        }

        rules.push(rule);
    }

    Ok(rules)
}

/// Recursively collect every string `values` entry under `selections`.
fn collect_values(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                collect_values(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::Array(values)) = map.get("values") {
                for v in values {
                    if let Some(s) = v.as_str() {
                        if !s.is_empty() && !out.iter().any(|existing| existing == s) {
                            out.push(s.to_string());
                        }
                    }
                }
            }
            for child in map.values() {
                collect_values(child, out);
            }
        }
        _ => {}
    }
}

fn parse_severity(value: Option<&str>) -> Severity {
    match value.map(|v| v.to_ascii_uppercase()).as_deref() {
        Some("CRITICAL") => Severity::Critical,
        Some("HIGH") => Severity::High,
        Some("MEDIUM") => Severity::Medium,
        Some("LOW") => Severity::Low,
        _ => Severity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_packs_load() {
        let rules = builtin_rules().unwrap();
        assert_eq!(rules.len(), 97 + 1941 + 409 + 211);
        assert!(rules.iter().any(|rule| rule.id == "CURL_PIPE_SHELL"));
        assert!(rules.iter().any(|rule| rule.id == "REVERSE_SHELL"));
        assert!(rules.iter().any(|rule| rule.id == "TD_SURI_3800001"));
        assert!(rules
            .iter()
            .any(|rule| rule.id == "TD_AWS_ACCESS_DENIED_SWEEP"));
        assert!(rules
            .iter()
            .any(|rule| rule.id == "TD_YARA_AGENTI" || rule.id.starts_with("TD_YARA_")));
    }

    #[test]
    fn core_packs_are_97() {
        assert_eq!(core_rules().unwrap().len(), 97);
    }

    #[test]
    fn fields_rules_extract_selection_values() {
        let rules = builtin_rules().unwrap();
        let rule = rules
            .iter()
            .find(|r| r.id == "TD_AWS_ACCESS_DENIED_SWEEP")
            .unwrap();
        assert!(rule.text_contains.contains(&"AccessDenied".to_string()));
        assert!(rule
            .text_contains
            .contains(&"UnauthorizedOperation".to_string()));
    }
}
