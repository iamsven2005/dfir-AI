//! Port of `.reference/internal/ioc/findings.go`: turns verdict hits into
//! `KNOWN_INCIDENT_IOC` findings, one per incident, indicator and place.
//! Mentions are not findings.

use crate::{Verdict, KIND_DOMAIN, KIND_URL, WHERE_OBSERVED, WHERE_OUTPUT};
use serde::{Deserialize, Serialize};

/// A finding produced from a verdict hit. Mirrors the subset of
/// `schema.Finding` the original Go implementation sets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<String>,
    pub status: String,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_attack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_atlas: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub false_positive: String,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rule_id: impl Into<String>,
        severity: impl Into<String>,
        title: impl Into<String>,
        description: impl Into<String>,
        evidence_refs: Vec<String>,
        related: Vec<String>,
        status: impl Into<String>,
        endpoint: impl Into<String>,
        mitre_attack: Option<String>,
        mitre_atlas: Option<String>,
        false_positive: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            severity: severity.into(),
            title: title.into(),
            description: description.into(),
            evidence_refs,
            related,
            status: status.into(),
            endpoint: endpoint.into(),
            mitre_attack,
            mitre_atlas,
            false_positive: false_positive.into(),
        }
    }
}

/// Turns verdict hits into findings. Mentions are not findings.
pub fn findings(vs: &[Verdict]) -> Vec<Finding> {
    let mut out = Vec::new();
    for v in vs {
        for h in &v.hits {
            let mut title = format!("Indicator of a Known Incident: {}", v.incident.title);
            if v.status == "SIMULATED" {
                title = format!("[SIMULATED] {title}");
            }
            let mut when = String::new();
            if !h.first_seen.is_empty() {
                when = format!(" First seen {}", h.first_seen);
                if !h.last_seen.is_empty() && h.last_seen != h.first_seen {
                    when.push_str(&format!(", last {}", h.last_seen));
                }
                if !h.time_src.is_empty() {
                    when.push_str(&format!(" ({} time)", h.time_src));
                }
                when.push('.');
            }
            let mut desc = format!(
                "{} {} in {} ({} time(s)).{} {}",
                h.indicator.label(),
                where_text(&h.where_),
                surface_text(&h.surface),
                h.count,
                when,
                v.incident.summary
            );
            if !h.indicator.note.is_empty() {
                desc.push_str(&format!(" Indicator note: {}.", h.indicator.note));
            }
            let mut rel = vec![
                format!("incident: {}", v.incident.id),
                format!("indicator: {}", h.indicator.label()),
                format!("where: {}", h.where_),
                format!("surface: {}", h.surface),
            ];
            if !h.in_window.is_empty() {
                rel.push(format!("inside incident window: {}", h.in_window));
            }
            for s in &v.incident.sources {
                rel.push(format!("source: {s}"));
            }
            let attack = if matches!(h.indicator.kind.as_str(), KIND_DOMAIN | KIND_URL) {
                "T1071.001"
            } else {
                "T1195.002"
            };
            let status = if h.state.is_empty() {
                "OBSERVED".to_string()
            } else {
                h.state.clone()
            };
            out.push(Finding::new(
                "KNOWN_INCIDENT_IOC",
                h.indicator.severity(&h.where_),
                title,
                desc.trim().to_string(),
                vec![h.evidence.clone()],
                rel,
                status,
                "UNKNOWN",
                Some(attack.to_string()),
                Some("AML.T0010".to_string()),
                "A security write-up, detection rule or test fixture on disk can carry the same strings; check the evidence location.",
            ));
        }
    }
    out
}

fn where_text(w: &str) -> &'static str {
    match w {
        WHERE_OBSERVED => "observed",
        WHERE_OUTPUT => "seen in tool output",
        _ => "mentioned",
    }
}

fn surface_text(s: &str) -> &str {
    match s {
        "command" => "a command the agent ran",
        "file" => "a file the agent touched",
        "tool_output" => "a tool result",
        "config" => "collected configuration or instructions",
        "shell_history" => "shell history",
        "shell_rc" => "a shell startup file",
        "transcript" => "a transcript",
        "mcp_inventory" => "a configured MCP server",
        "extension_inventory" => "an installed editor extension",
        "lockfile" => "a lockfile (installed dependency)",
        "filesystem" => "a file or directory on disk",
        "artifact_hash" => "a file whose SHA-256 matches",
        _ => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hunt::hunt_incidents as hunt;
    use crate::{parse, Inputs, WHERE_OBSERVED};

    fn verdict() -> Verdict {
        let (incs, _) = parse(
            r#"{"incidents":[{"id":"t","title":"Test incident","first_seen":"2026-01-01","indicators":[
                {"kind":"domain","value":"evil.example.com"},
                {"kind":"string","value":"artex-pace:artex-pace","confidence":"low"}]}]}"#,
            "t",
        )
        .unwrap();
        hunt(
            &incs,
            &Inputs {
                events: vec![crate::EventInput {
                    event_type: "tool_call".into(),
                    tool: "Bash".into(),
                    command: "curl https://evil.example.com/x".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        )
        .into_iter()
        .next()
        .unwrap()
    }

    #[test]
    fn findings_from_hits_only() {
        let v = verdict();
        assert_eq!(v.status, "HIT");
        let f = findings(&[v]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "KNOWN_INCIDENT_IOC");
        assert_eq!(f[0].severity, "CRITICAL");
        assert_eq!(f[0].mitre_attack.as_deref(), Some("T1071.001"));
        assert!(f[0].description.contains("a command the agent ran"));
        assert!(f[0].related.iter().any(|r| r == "incident: t"));
    }

    #[test]
    fn mentions_are_not_findings() {
        let (incs, _) = parse(
            r#"{"incidents":[{"id":"t","title":"T","indicators":[{"kind":"domain","value":"evil.example.com"}]}]}"#,
            "t",
        )
        .unwrap();
        let v = hunt(
            &incs,
            &Inputs {
                events: vec![crate::EventInput {
                    event_type: "human_prompt".into(),
                    summary: "what is evil.example.com?".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        assert_eq!(v[0].status, "NO_EVIDENCE");
        assert!(findings(&v).is_empty());
    }

    #[test]
    fn simulated_prefixes_title() {
        let (incs, _) = parse(
            r#"{"incidents":[{"id":"t","title":"T","indicators":[{"kind":"domain","value":"evil.example.com"}]}]}"#,
            "t",
        )
        .unwrap();
        let v = hunt(
            &incs,
            &Inputs {
                events: vec![crate::EventInput {
                    event_type: "tool_call".into(),
                    command: "curl evil.example.com".into(),
                    ..Default::default()
                }],
                simulated: true,
                ..Default::default()
            },
        );
        assert_eq!(v[0].status, "SIMULATED");
        assert!(findings(&v)[0].title.starts_with("[SIMULATED]"));
    }

    #[test]
    fn where_text_observed() {
        assert_eq!(where_text(WHERE_OBSERVED), "observed");
        assert_eq!(where_text(WHERE_OUTPUT), "seen in tool output");
    }
}
