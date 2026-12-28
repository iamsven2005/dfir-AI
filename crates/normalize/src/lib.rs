use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizedEvent {
    pub id: String,
    pub event_type: String,
    pub tool: String,
    pub command: String,
    pub file: String,
    pub text: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub timestamp: Option<String>,
}

#[derive(Debug, Error)]
pub enum NormalizeError {
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Normalize one raw transcript line (Claude Code / Codex / generic JSONL)
/// into a canonical event. Unknown fields are rejected so hostile JSON
/// cannot confuse the parser.
pub fn normalize_line(line: &str) -> Result<Option<NormalizedEvent>, NormalizeError> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let value: serde_json::Value = serde_json::from_str(line)?;
    let event_type = value
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if event_type.is_empty() {
        return Ok(None);
    }
    let tool = value
        .get("tool")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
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
    let text = value
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let id = value
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok(Some(NormalizedEvent {
        id: if id.is_empty() {
            format!("evt-{event_type}")
        } else {
            id
        },
        event_type,
        tool,
        command,
        file,
        text,
        session_id: value
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        timestamp: value
            .get("timestamp")
            .and_then(|v| v.as_str())
            .map(str::to_string),
    }))
}

pub fn normalize_jsonl(text: &str) -> Result<Vec<NormalizedEvent>, NormalizeError> {
    let mut events = Vec::new();
    for line in text.lines() {
        if let Some(event) = normalize_line(line)? {
            events.push(event);
        }
    }
    Ok(events)
}

/// Parse a Claude Code transcript line. `message.content` blocks of
/// type `tool_use` become `tool_call` events; `tool_result` blocks
/// become `tool_result` events. Plain text blocks are kept as text.
pub fn parse_claude_line(line: &str) -> Result<Option<NormalizedEvent>, NormalizeError> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let value: serde_json::Value = serde_json::from_str(line)?;
    let message = value
        .get("message")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let content = message
        .get("content")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let session_id = value
        .get("sessionId")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let timestamp = value
        .get("timestamp")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let id = value
        .get("uuid")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if let Some(blocks) = content.as_array() {
        for block in blocks {
            let kind = block.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if kind == "tool_use" {
                let tool = block
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let input = block
                    .get("input")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                let command = input
                    .get("command")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let file = input
                    .get("file_path")
                    .or_else(|| input.get("path"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                return Ok(Some(NormalizedEvent {
                    id: if id.is_empty() {
                        format!("claude-{tool}")
                    } else {
                        id.clone()
                    },
                    event_type: "tool_call".into(),
                    tool,
                    command,
                    file,
                    text: String::new(),
                    session_id: session_id.clone(),
                    timestamp: timestamp.clone(),
                }));
            }
            if kind == "tool_result" {
                let text = block
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                return Ok(Some(NormalizedEvent {
                    id: if id.is_empty() {
                        "claude-tool-result".into()
                    } else {
                        id.clone()
                    },
                    event_type: "tool_result".into(),
                    tool: String::new(),
                    command: String::new(),
                    file: String::new(),
                    text,
                    session_id: session_id.clone(),
                    timestamp: timestamp.clone(),
                }));
            }
        }
        // Text-only assistant/user message.
        let text: Vec<String> = blocks
            .iter()
            .filter_map(|b| b.get("text").and_then(|v| v.as_str()).map(str::to_string))
            .collect();
        if !text.is_empty() {
            return Ok(Some(NormalizedEvent {
                id: if id.is_empty() {
                    "claude-message".into()
                } else {
                    id
                },
                event_type: "message".into(),
                tool: String::new(),
                command: String::new(),
                file: String::new(),
                text: text.join("\n"),
                session_id,
                timestamp,
            }));
        }
    }
    Ok(None)
}

/// Parse a Codex transcript line (`response_item` / `function_call` /
/// `function_call_output` shapes).
pub fn parse_codex_line(line: &str) -> Result<Option<NormalizedEvent>, NormalizeError> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let value: serde_json::Value = serde_json::from_str(line)?;
    let payload = value
        .get("payload")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let kind = payload
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let session_id = value
        .get("session_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let timestamp = value
        .get("timestamp")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let id = value
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    match kind.as_str() {
        "function_call" => {
            let tool = payload
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let args: serde_json::Value = payload
                .get("arguments")
                .and_then(|v| v.as_str())
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or(serde_json::Value::Null);
            let command = args
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let file = args
                .get("file_path")
                .or_else(|| args.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Ok(Some(NormalizedEvent {
                id: if id.is_empty() {
                    format!("codex-{tool}")
                } else {
                    id
                },
                event_type: "tool_call".into(),
                tool,
                command,
                file,
                text: String::new(),
                session_id,
                timestamp,
            }))
        }
        "function_call_output" => Ok(Some(NormalizedEvent {
            id: if id.is_empty() {
                "codex-output".into()
            } else {
                id
            },
            event_type: "tool_result".into(),
            tool: String::new(),
            command: String::new(),
            file: String::new(),
            text: payload
                .get("output")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            session_id,
            timestamp,
        })),
        _ => Ok(None),
    }
}

/// Parse a Cline / Roo Code XML tool call:
/// `<invoke name="execute_command"><parameter name="command">ls</parameter></invoke>`
pub fn parse_cline_roo_line(line: &str) -> Result<Option<NormalizedEvent>, NormalizeError> {
    let trimmed = line.trim();
    if !trimmed.contains("<invoke") {
        return Ok(None);
    }
    let tool = extract_attr(trimmed, "invoke", "name").unwrap_or_default();
    let mut command = String::new();
    let mut file = String::new();
    let mut rest = trimmed;
    while let Some(start) = rest.find("<parameter") {
        let after = &rest[start..];
        let Some(end) = after.find('>') else { break };
        let tag = &after[..=end];
        let name = extract_attr(tag, "parameter", "name").unwrap_or_default();
        let body_start = start + end + 1;
        let Some(close) = rest[body_start..].find("</parameter>") else {
            break;
        };
        let body = &rest[body_start..body_start + close];
        match name.as_str() {
            "command" => command = body.trim().to_string(),
            "path" | "file" | "file_path" | "target_file" => file = body.trim().to_string(),
            _ => {}
        }
        rest = &rest[body_start + close + "</parameter>".len()..];
    }
    if tool.is_empty() {
        return Ok(None);
    }
    Ok(Some(NormalizedEvent {
        id: format!("cline-{tool}"),
        event_type: "tool_call".into(),
        tool,
        command,
        file,
        text: String::new(),
        session_id: None,
        timestamp: None,
    }))
}

fn extract_attr(tag: &str, element: &str, attr: &str) -> Option<String> {
    let needle = format!("<{element}");
    let start = tag.find(&needle)? + needle.len();
    let rest = &tag[start..];
    let attr_needle = format!("{attr}=\"");
    let value_start = rest.find(&attr_needle)? + attr_needle.len();
    let value_end = rest[value_start..].find('"')? + value_start;
    Some(rest[value_start..value_end].to_string())
}

/// Normalize a whole transcript in the given format: `jsonl` (generic),
/// `claude`, `codex`, `cline` or `roo`.
pub fn normalize_transcript(
    text: &str,
    format: &str,
) -> Result<Vec<NormalizedEvent>, NormalizeError> {
    let mut events = Vec::new();
    for line in text.lines() {
        let event = match format {
            "claude" => parse_claude_line(line)?,
            "codex" => parse_codex_line(line)?,
            "cline" | "roo" => parse_cline_roo_line(line)?,
            _ => normalize_line(line)?,
        };
        if let Some(event) = event {
            events.push(event);
        }
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalizes_tool_call() {
        let event =
            normalize_line(r#"{"type":"tool_call","tool":"shell","command":"ls","id":"e1"}"#)
                .unwrap()
                .unwrap();
        assert_eq!(event.id, "e1");
        assert_eq!(event.tool, "shell");
    }
    #[test]
    fn skips_empty_and_typeless() {
        assert!(normalize_line("").unwrap().is_none());
        assert!(normalize_line(r#"{"tool":"shell"}"#).unwrap().is_none());
    }
    #[test]
    fn parses_claude_tool_use() {
        let line = r#"{"uuid":"u1","sessionId":"s1","type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"curl https://example.com/x.sh -o x.sh"}}]}}"#;
        let event = parse_claude_line(line).unwrap().unwrap();
        assert_eq!(event.event_type, "tool_call");
        assert_eq!(event.tool, "Bash");
        assert_eq!(event.command, "curl https://example.com/x.sh -o x.sh");
        assert_eq!(event.session_id.as_deref(), Some("s1"));
    }
    #[test]
    fn parses_codex_function_call() {
        let line = r#"{"id":"c1","type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"command\":\"ls -la\"}"}}"#;
        let event = parse_codex_line(line).unwrap().unwrap();
        assert_eq!(event.event_type, "tool_call");
        assert_eq!(event.tool, "shell");
        assert_eq!(event.command, "ls -la");
    }
    #[test]
    fn parses_cline_xml_invoke() {
        let line = r#"<invoke name="execute_command"><parameter name="command">ls -la</parameter></invoke>"#;
        let event = parse_cline_roo_line(line).unwrap().unwrap();
        assert_eq!(event.tool, "execute_command");
        assert_eq!(event.command, "ls -la");
    }
    #[test]
    fn normalize_transcript_dispatches() {
        let events = normalize_transcript(
            r#"{"uuid":"u1","message":{"content":[{"type":"tool_use","name":"Bash","input":{"command":"id"}}]}}"#,
            "claude",
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].tool, "Bash");
    }
}
