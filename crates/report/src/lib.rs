use agentdfir_detect::{Finding, Severity};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Json,
    Csv,
    Stix,
    Ocsf,
    Sarif,
    Html,
}

impl ReportFormat {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "csv" => Some(Self::Csv),
            "stix" => Some(Self::Stix),
            "ocsf" => Some(Self::Ocsf),
            "sarif" => Some(Self::Sarif),
            "html" => Some(Self::Html),
            _ => None,
        }
    }
}

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn render(findings: &[Finding], format: ReportFormat) -> Result<String, ReportError> {
    match format {
        ReportFormat::Json => Ok(serde_json::to_string_pretty(findings)?),
        ReportFormat::Csv => Ok(render_csv(findings)),
        ReportFormat::Stix => Ok(render_stix(findings)?),
        ReportFormat::Ocsf => Ok(render_ocsf(findings)?),
        ReportFormat::Sarif => Ok(render_sarif(findings)?),
        ReportFormat::Html => Ok(render_html(findings)),
    }
}

fn render_csv(findings: &[Finding]) -> String {
    let mut out = String::from("rule_id,title,severity,event_ids,mitre_atlas,mitre_attack\n");
    for finding in findings {
        out.push_str(&format!(
            "{},{},{},{},{},{}\n",
            csv_escape(&finding.rule_id),
            csv_escape(&finding.title),
            severity_name(finding.severity),
            csv_escape(&finding.event_ids.join(";")),
            csv_escape(finding.mitre_atlas.as_deref().unwrap_or("")),
            csv_escape(finding.mitre_attack.as_deref().unwrap_or("")),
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

fn render_stix(findings: &[Finding]) -> Result<String, ReportError> {
    let objects: Vec<serde_json::Value> = findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "type": "indicator",
                "id": format!("indicator--{}", finding.rule_id),
                "name": finding.title,
                "labels": ["agentdfir", severity_name(finding.severity)],
                "external_references": [
                    {
                        "source_name": "agentdfir",
                        "external_id": finding.rule_id,
                    }
                ],
                "created": "1970-01-01T00:00:00Z",
                "modified": "1970-01-01T00:00:00Z",
            })
        })
        .collect();

    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "type": "bundle",
        "id": "bundle--agentdfir",
        "objects": objects,
    }))?)
}

fn render_ocsf(findings: &[Finding]) -> Result<String, ReportError> {
    let events: Vec<serde_json::Value> = findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "class_uid": 2001,
                "category_uid": 2,
                "type_uid": 200100,
                "severity_id": severity_id(finding.severity),
                "activity_id": 1,
                "message": finding.title,
                "metadata": {
                    "product": { "name": "agentdfir" },
                    "version": "0.1.0",
                },
                "finding": {
                    "title": finding.title,
                    "uid": finding.rule_id,
                },
                "evidence": finding.event_ids,
            })
        })
        .collect();

    Ok(serde_json::to_string_pretty(&events)?)
}

fn render_sarif(findings: &[Finding]) -> Result<String, ReportError> {
    let rules: Vec<serde_json::Value> = findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": { "text": finding.title },
                "defaultConfiguration": { "level": sarif_level(finding.severity) },
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "ruleId": finding.rule_id,
                "level": sarif_level(finding.severity),
                "message": { "text": finding.title },
                "locations": finding.event_ids.iter().map(|event_id| {
                    serde_json::json!({
                        "physicalLocation": {
                            "artifactLocation": { "uri": format!("event:{event_id}") }
                        }
                    })
                }).collect::<Vec<_>>(),
            })
        })
        .collect();

    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "agentdfir",
                    "version": "0.1.0",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }))?)
}

fn render_html(findings: &[Finding]) -> String {
    let mut out = String::from(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>AgentDFIR findings</title></head><body><h1>AgentDFIR findings</h1><table><thead><tr><th>Rule</th><th>Title</th><th>Severity</th><th>Events</th></tr></thead><tbody>",
    );
    for finding in findings {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&finding.rule_id),
            html_escape(&finding.title),
            severity_name(finding.severity),
            html_escape(&finding.event_ids.join(", ")),
        ));
    }
    out.push_str("</tbody></table></body></html>");
    out
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn severity_id(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 1,
        Severity::Low => 2,
        Severity::Medium => 3,
        Severity::High => 4,
        Severity::Critical => 5,
    }
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Info | Severity::Low => "note",
        Severity::Medium => "warning",
        Severity::High | Severity::Critical => "error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_detect::Severity;

    fn sample() -> Vec<Finding> {
        vec![Finding {
            rule_id: "reverse-shell".into(),
            title: "Reverse shell pattern".into(),
            severity: Severity::Critical,
            event_ids: vec!["e1".into()],
            mitre_atlas: Some("AML.T0005".into()),
            mitre_attack: Some("T1059.004".into()),
        }]
    }

    #[test]
    fn renders_json_csv_and_stix() {
        assert!(render(&sample(), ReportFormat::Json)
            .unwrap()
            .contains("reverse-shell"));
        assert!(render(&sample(), ReportFormat::Csv)
            .unwrap()
            .contains("reverse-shell,Reverse shell pattern,critical"));
        assert!(render(&sample(), ReportFormat::Stix)
            .unwrap()
            .contains("\"type\": \"bundle\""));
    }
}
