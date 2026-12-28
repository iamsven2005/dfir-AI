use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointEvent {
    pub id: String,
    pub source: String,
    pub kind: String,
    pub command: String,
    pub file: String,
    pub destination: String,
    #[serde(default)]
    pub timestamp: Option<String>,
}

#[derive(Debug, Error)]
pub enum EndpointError {
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parse one auditd / Sysmon / DNS / cloud log line into an endpoint event.
/// auditd lines carry `msg=audit(...)` with `exe=` and `argv=` fields;
/// JSON lines are parsed directly. Returns None for lines that carry no
/// usable signal.
pub fn parse_line(line: &str) -> Result<Option<EndpointEvent>, EndpointError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(trimmed)?;
        let command = value
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let file = value
            .get("file")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let destination = value
            .get("destination")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if command.is_empty() && file.is_empty() && destination.is_empty() {
            return Ok(None);
        }
        return Ok(Some(EndpointEvent {
            id: value
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            source: value
                .get("source")
                .and_then(|v| v.as_str())
                .unwrap_or("endpoint")
                .to_string(),
            kind: value
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("process")
                .to_string(),
            command,
            file,
            destination,
            timestamp: value
                .get("timestamp")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        }));
    }
    if trimmed.contains("msg=audit(") {
        let command = extract_field(trimmed, "exe=").unwrap_or_default();
        let file = extract_field(trimmed, "name=").unwrap_or_default();
        return Ok(Some(EndpointEvent {
            id: String::new(),
            source: "auditd".into(),
            kind: "process".into(),
            command,
            file,
            destination: String::new(),
            timestamp: None,
        }));
    }
    Ok(None)
}

fn extract_field(line: &str, key: &str) -> Option<String> {
    let start = line.find(key)? + key.len();
    let rest = &line[start..];
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '"')
        .unwrap_or(rest.len());
    let value = &rest[..end];
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

pub fn parse_log(text: &str) -> Result<Vec<EndpointEvent>, EndpointError> {
    let mut events = Vec::new();
    for line in text.lines() {
        if let Some(event) = parse_line(line)? {
            events.push(event);
        }
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_auditd_line() {
        let event =
            parse_line(r#"type=SYSCALL msg=audit(1.2:3): exe="/usr/bin/curl" name="/etc/passwd""#)
                .unwrap()
                .unwrap();
        assert_eq!(event.source, "auditd");
        assert_eq!(event.command, "/usr/bin/curl");
    }
    #[test]
    fn parses_json_line() {
        let event = parse_line(r#"{"source":"sysmon","command":"powershell","file":"x.ps1"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(event.source, "sysmon");
    }
}
