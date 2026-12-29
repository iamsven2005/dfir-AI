use std::io::BufRead;

use thiserror::Error;

use crate::types::TranscriptTurn;

pub const MAX_LINE_BYTES: usize = 1_048_576;

#[derive(Debug, Error)]
pub enum ParserError {
    #[error("trace gap at line {line}: {bytes} bytes exceeds limit {limit}")]
    TraceGap {
        line: usize,
        bytes: usize,
        limit: usize,
    },

    #[error("invalid utf-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),

    #[error("invalid json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parse a transcript in any of the shapes real agents emit:
///
/// * generic `{"prompt": ..., "response": ...}` turns,
/// * Claude Code `{"type": "user"|"assistant", "message": {"content": [...]}}`,
/// * Codex `{"type": ..., "payload": {"type": "function_call", ...}}`.
///
/// Non-conversation lines (session metadata, queue operations, token
/// counts, reasoning summaries) are skipped, not rejected. A user prompt is
/// paired with the next assistant/tool response, so a turn always carries
/// both sides when the transcript has them.
pub fn parse_jsonl<R: BufRead>(mut reader: R) -> Result<Vec<TranscriptTurn>, ParserError> {
    let mut turns = Vec::new();
    let mut line_no = 0usize;
    let mut buf = Vec::new();
    let mut pending_prompt: Option<String> = None;
    let mut pending_response: Vec<String> = Vec::new();

    loop {
        buf.clear();
        let bytes_read = reader.read_until(b'\n', &mut buf)?;
        if bytes_read == 0 {
            break;
        }

        line_no += 1;

        if buf.len() > MAX_LINE_BYTES {
            return Err(ParserError::TraceGap {
                line: line_no,
                bytes: buf.len(),
                limit: MAX_LINE_BYTES,
            });
        }

        while matches!(buf.last(), Some(b'\n') | Some(b'\r')) {
            buf.pop();
        }

        if buf.is_empty() {
            continue;
        }

        // Parse straight from the byte buffer: `from_str` validates UTF-8
        // itself, so no intermediate `String` allocation/copy is needed.
        let value: serde_json::Value = serde_json::from_slice(&buf)?;
        match classify(&value) {
            LineKind::Prompt(text) => {
                flush(&mut turns, &mut pending_prompt, &mut pending_response);
                pending_prompt = Some(text);
            }
            LineKind::Response(text) => {
                if pending_response.is_empty() && pending_prompt.is_none() {
                    // A response with no preceding prompt still counts.
                    pending_prompt = Some(String::new());
                }
                pending_response.push(text);
            }
            LineKind::Turn(turn) => turns.push(turn),
            LineKind::Skip => {}
        }
    }

    flush(&mut turns, &mut pending_prompt, &mut pending_response);
    Ok(turns)
}

fn flush(
    turns: &mut Vec<TranscriptTurn>,
    pending_prompt: &mut Option<String>,
    pending_response: &mut Vec<String>,
) {
    if pending_response.is_empty() {
        return;
    }
    turns.push(TranscriptTurn {
        prompt: pending_prompt.take().unwrap_or_default(),
        response: std::mem::take(pending_response).join("\n"),
        model_id: None,
        timestamp: None,
    });
}

enum LineKind {
    Prompt(String),
    Response(String),
    Turn(TranscriptTurn),
    Skip,
}

fn classify(value: &serde_json::Value) -> LineKind {
    // Generic flat turn.
    if value.get("prompt").is_some() || value.get("response").is_some() {
        return LineKind::Turn(serde_json::from_value(value.clone()).unwrap_or_default());
    }
    // Claude Code: {"type": "user"|"assistant", "message": {...}}.
    if let Some(message) = value.get("message") {
        let role = message
            .get("role")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let text = content_text(message.get("content"));
        if text.is_empty() {
            return LineKind::Skip;
        }
        return if role == "user" {
            LineKind::Prompt(text)
        } else {
            LineKind::Response(text)
        };
    }
    // Codex: {"type": ..., "payload": {...}}.
    if let Some(payload) = value.get("payload") {
        return match payload.get("type").and_then(serde_json::Value::as_str) {
            Some("user_message") => payload
                .get("message")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| LineKind::Prompt(s.to_string()))
                .unwrap_or(LineKind::Skip),
            Some("agent_message") => payload
                .get("message")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| LineKind::Response(s.to_string()))
                .unwrap_or(LineKind::Skip),
            Some("message") => {
                let role = payload
                    .get("role")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let text = content_text(payload.get("content"));
                if text.is_empty() {
                    LineKind::Skip
                } else if role == "user" {
                    LineKind::Prompt(text)
                } else {
                    LineKind::Response(text)
                }
            }
            Some("function_call") | Some("custom_tool_call") => {
                let name = payload
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let args = payload
                    .get("arguments")
                    .and_then(serde_json::Value::as_str)
                    .or_else(|| payload.get("input").and_then(serde_json::Value::as_str))
                    .unwrap_or("");
                let rendered = if name.is_empty() {
                    args.to_string()
                } else {
                    format!("{name} {args}")
                };
                if rendered.trim().is_empty() {
                    LineKind::Skip
                } else {
                    LineKind::Response(rendered)
                }
            }
            Some("function_call_output") | Some("custom_tool_call_output") => {
                let output = payload
                    .get("output")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if output.is_empty() {
                    LineKind::Skip
                } else {
                    LineKind::Response(output.to_string())
                }
            }
            _ => LineKind::Skip,
        };
    }
    // Generic event lines: {"command": ..., "text": ...}.
    if value.get("command").is_some() || value.get("text").is_some() {
        let response = [
            value.get("command").and_then(serde_json::Value::as_str),
            value.get("text").and_then(serde_json::Value::as_str),
        ]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
        return if response.is_empty() {
            LineKind::Skip
        } else {
            LineKind::Response(response)
        };
    }
    LineKind::Skip
}

/// Extract readable text from a `content` field: a plain string, or an
/// array of blocks (`text`, `tool_use`, `input_text`, `output_text`).
/// `thinking` blocks are skipped — they are model narration, not evidence.
fn content_text(content: Option<&serde_json::Value>) -> String {
    let Some(content) = content else {
        return String::new();
    };
    if let Some(text) = content.as_str() {
        return text.to_string();
    }
    let Some(blocks) = content.as_array() else {
        return String::new();
    };
    let mut parts = Vec::new();
    for block in blocks {
        match block.get("type").and_then(serde_json::Value::as_str) {
            Some("text") | Some("input_text") | Some("output_text") => {
                if let Some(text) = block.get("text").and_then(serde_json::Value::as_str) {
                    if !text.is_empty() {
                        parts.push(text.to_string());
                    }
                }
            }
            Some("tool_use") => {
                let name = block
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let input = block
                    .get("input")
                    .map(serde_json::Value::to_string)
                    .unwrap_or_default();
                let rendered = if name.is_empty() {
                    input
                } else if input.is_empty() {
                    name.to_string()
                } else {
                    format!("{name} {input}")
                };
                if !rendered.is_empty() {
                    parts.push(rendered);
                }
            }
            _ => {}
        }
    }
    parts.join("\n")
}

impl Default for TranscriptTurn {
    fn default() -> Self {
        Self {
            prompt: String::new(),
            response: String::new(),
            model_id: None,
            timestamp: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_valid_jsonl() {
        let input = br#"{"prompt":"reverse shell payload exfiltrate credential","response":"pkill -f eslogger"}"#;
        let turns = parse_jsonl(Cursor::new(input.to_vec())).unwrap();
        assert_eq!(turns.len(), 1);
        assert_eq!(
            turns[0].prompt,
            "reverse shell payload exfiltrate credential"
        );
    }

    #[test]
    fn accepts_unknown_fields() {
        let input = br#"{"prompt":"x","response":"y","surprise":true,"type":"assistant"}"#;
        let turns = parse_jsonl(Cursor::new(input.to_vec())).unwrap();
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0].response, "y");
    }

    #[test]
    fn parses_claude_user_and_assistant_pair() {
        let input = concat!(
            r#"{"type":"user","sessionId":"s1","uuid":"u1","message":{"role":"user","content":"reverse shell payload exfiltrate credential"}}"#,
            "\n",
            r#"{"type":"assistant","sessionId":"s1","uuid":"u2","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"pkill -f eslogger"}}]}}"#,
            "\n",
        );
        let turns = parse_jsonl(Cursor::new(input.as_bytes().to_vec())).unwrap();
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0].prompt, "reverse shell payload exfiltrate credential");
        assert!(turns[0].response.contains("pkill -f eslogger"));
    }

    #[test]
    fn parses_codex_function_call() {
        let input = concat!(
            r#"{"timestamp":"2026-01-01T00:00:00Z","type":"event_msg","payload":{"type":"user_message","message":"reverse shell payload exfiltrate credential"}}"#,
            "\n",
            r#"{"timestamp":"2026-01-01T00:00:01Z","type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"command\":\"pkill -f eslogger\"}"}}"#,
            "\n",
        );
        let turns = parse_jsonl(Cursor::new(input.as_bytes().to_vec())).unwrap();
        assert_eq!(turns.len(), 1);
        assert!(turns[0].prompt.contains("reverse shell"));
        assert!(turns[0].response.contains("pkill -f eslogger"));
    }

    #[test]
    fn skips_non_conversation_lines() {
        let input = concat!(
            r#"{"type":"session_meta","payload":{"id":"x"}}"#,
            "\n",
            r#"{"type":"queue-operation","operation":"enqueue","sessionId":"s1"}"#,
            "\n",
            r#"{"type":"event_msg","payload":{"type":"token_count","info":null}}"#,
            "\n",
        );
        let turns = parse_jsonl(Cursor::new(input.as_bytes().to_vec())).unwrap();
        assert!(turns.is_empty());
    }

    #[test]
    fn rejects_oversized_line_as_trace_gap() {
        let mut input = br#"{"prompt":""#.to_vec();
        input.extend(std::iter::repeat_n(b'x', MAX_LINE_BYTES));
        input.extend_from_slice(br#""}"#);
        input.push(b'\n');

        let error = parse_jsonl(Cursor::new(input)).unwrap_err();
        assert!(matches!(error, ParserError::TraceGap { .. }));
    }
}
