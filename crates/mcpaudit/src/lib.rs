//! MCP server inventory and audit.
//!
//! Port of `.upstream/internal/mcpaudit`: parses host MCP configs
//! (JSON/JSONC, Codex TOML, Continue JSON/YAML), enriches servers with
//! transport/package/pinning, evaluates structural findings, snapshots
//! baselines, scans sealed packages, and correlates gateway logs with
//! transcript MCP calls.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentdfir_detect::{secret_kind, tool_content_phrase};
use agentdfir_schema::{
    Event, Finding, EVENT_TOOL_CALL, STATE_CONTRADICTED, STATE_OBSERVED, STATE_UNKNOWN,
};
use agentdfir_toolargs::{server_version, tool_def_digest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Existing (pre-port) API, kept unchanged.
// ---------------------------------------------------------------------------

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
    #[error("casepkg error: {0}")]
    CasePkg(#[from] agentdfir_casepkg::CasePkgError),
    #[error("{0}")]
    Msg(String),
}

impl From<String> for McpAuditError {
    fn from(s: String) -> Self {
        McpAuditError::Msg(s)
    }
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
        let command = config
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let args = config
            .get("args")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let url = config
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        out.push(McpServer {
            name,
            command,
            args,
            url,
            pinned: config
                .get("pinned")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        });
    }
    Ok(out)
}

pub fn audit_servers(servers: &[McpServer]) -> Vec<McpFinding> {
    let mut findings = Vec::new();
    for server in servers {
        if server
            .url
            .as_deref()
            .map(|u| u.starts_with("http://"))
            .unwrap_or(false)
        {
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

// ---------------------------------------------------------------------------
// Core types.
// ---------------------------------------------------------------------------

pub const MAX_CONFIG_BYTES: i64 = 4 << 20;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Tool {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        rename = "definition_sha256"
    )]
    pub def_sha256: String,
}

impl Tool {
    /// Build from a JSON object, fingerprinting the whole declaration
    /// (canonical JSON) unless it already carries `definition_sha256`.
    pub fn from_map(m: &serde_json::Map<String, serde_json::Value>) -> Tool {
        let mut t = Tool {
            name: m
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            description: m
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            def_sha256: String::new(),
        };
        if let Some(h) = m.get("definition_sha256").and_then(|v| v.as_str()) {
            t.def_sha256 = h.to_string();
            return t;
        }
        let canon =
            serde_json::to_string(&serde_json::Value::Object(m.clone())).unwrap_or_default();
        t.def_sha256 = sha256_hex(canon.as_bytes());
        t
    }
}

impl<'de> Deserialize<'de> for Tool {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let v = serde_json::Value::deserialize(deserializer)?;
        match v {
            serde_json::Value::Object(m) => Ok(Tool::from_map(&m)),
            _ => Ok(Tool::default()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    pub name: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub config_path: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package_manager: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resolved_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resolved_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub env_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_env: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_allow: Vec<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<Tool>,
}

impl Server {
    pub fn key(&self) -> String {
        format!("{}/{}/{}", self.host, self.scope, self.name)
    }
    pub fn identity(&self) -> String {
        if !self.url.is_empty() {
            format!("url:{}", self.url)
        } else {
            format!("cmd:{} {}", self.command, self.args.join(" "))
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSettings {
    pub host: String,
    pub config_path: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub enable_all_project_mcp: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled_project_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wildcard_mcp_permissions: Vec<String>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub source: String,
    pub mode: String,
    #[serde(default)]
    pub servers: Vec<Server>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_settings: Vec<HostSettings>,
    #[serde(default)]
    pub configs_seen: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub created_utc: String,
    pub tool: String,
    pub source: String,
    #[serde(default)]
    pub servers: BTreeMap<String, Server>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_settings: Vec<HostSettings>,
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let mut out = String::with_capacity(64);
    for b in h.finalize() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sorted_keys(m: &BTreeMap<String, String>) -> Vec<String> {
    m.keys().cloned().collect()
}

fn first_non_empty(vals: &[&str]) -> String {
    vals.iter()
        .find(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_default()
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_exact_version(v: &str) -> bool {
    let v = v.strip_prefix('v').unwrap_or(v);
    if matches!(v, "latest" | "next" | "canary" | "") {
        return false;
    }
    if v.chars().any(|c| "^~*xX>< |".contains(c)) {
        return false;
    }
    // ^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$
    let (core, suffix) = match v.split_once(['-', '+']) {
        Some((c, s)) => (c, Some(s)),
        None => (v, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()))
    {
        return false;
    }
    match suffix {
        Some(s) => {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        }
        None => true,
    }
}

fn env_hash(env: &BTreeMap<String, String>) -> String {
    if env.is_empty() {
        return String::new();
    }
    let mut h = Sha256::new();
    for k in sorted_keys(env) {
        h.update(format!("{}={}\0", k, env[&k]).as_bytes());
    }
    let mut out = String::new();
    for b in h.finalize() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn env_keys(env: &BTreeMap<String, String>) -> (Vec<String>, Vec<String>) {
    let keys = sorted_keys(env);
    let mut secret = Vec::new();
    for k in &keys {
        if let Some(kind) = secret_kind(&env[k]) {
            secret.push(format!("{k} ({kind})"));
        }
    }
    (keys, secret)
}

fn file_sha256(path: &Path) -> String {
    let Ok(mut f) = fs::File::open(path) else {
        return String::new();
    };
    let mut h = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    loop {
        use std::io::Read;
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if total > 256 << 20 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Err(_) => return String::new(),
        }
    }
    let mut out = String::new();
    for b in h.finalize() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn look_path(name: &str) -> Option<String> {
    if name.contains('/') || name.contains('\\') {
        return Some(name.to_string());
    }
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into())
            .split(';')
            .map(|e| e.to_ascii_lowercase())
            .collect()
    } else {
        vec!["".into()]
    };
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();
    for dir in &dirs {
        for ext in &exts {
            let cand = dir.join(format!("{name}{ext}"));
            if cand.is_file() {
                return Some(cand.to_string_lossy().into_owned());
            }
        }
    }
    None
}

/// Parse an RFC 3339 / epoch timestamp to epoch seconds (fractional
/// seconds truncated). Returns `None` for unparseable input.
pub fn parse_ts(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<f64>() {
        if n.abs() > 1e11 {
            return Some((n / 1000.0) as i64);
        }
        return Some(n as i64);
    }
    // RFC 3339 via ioc helper (handles offsets, Z, fractional seconds).
    if let Some(secs) = agentdfir_ioc::parse_rfc3339(s) {
        return Some(secs);
    }
    // "2006-01-02 15:04:05" / "2006-01-02T15:04:05" (naive, treated as UTC).
    let norm = s.replace(' ', "T");
    if let Some(secs) = agentdfir_ioc::parse_rfc3339(&format!("{norm}Z")) {
        return Some(secs);
    }
    None
}

pub fn rfc3339(secs: i64) -> String {
    agentdfir_ioc::format_rfc3339(UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64))
}

fn short(id: &str) -> &str {
    if id.len() > 12 {
        &id[..12]
    } else {
        id
    }
}

fn trim_cmd(s: &str) -> String {
    let s = s.trim();
    let chars: Vec<char> = s.chars().collect();
    if chars.len() > 200 {
        let mut out: String = chars[..200].iter().collect();
        out.push('…');
        out
    } else {
        s.to_string()
    }
}

fn base_of(cmd: &str) -> &str {
    match cmd.rfind(['/', '\\']) {
        Some(i) => &cmd[i + 1..],
        None => cmd,
    }
}

/// Remove `//` and `/* */` comments outside strings and trailing commas.
pub fn strip_jsonc(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    let mut in_str = false;
    let mut esc = false;
    let mut i = 0;
    while i < data.len() {
        let c = data[i];
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' => {
                in_str = true;
                out.push(c);
            }
            b'/' if i + 1 < data.len() && data[i + 1] == b'/' => {
                while i < data.len() && data[i] != b'\n' {
                    i += 1;
                }
                out.push(b'\n');
            }
            b'/' if i + 1 < data.len() && data[i + 1] == b'*' => {
                i += 2;
                while i + 1 < data.len() && !(data[i] == b'*' && data[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
            }
            _ => out.push(c),
        }
        i += 1;
    }
    // Trailing commas before } or ].
    let mut res: Vec<u8> = Vec::with_capacity(out.len());
    for (idx, &c) in out.iter().enumerate() {
        if c == b',' {
            let mut j = idx + 1;
            while j < out.len() && matches!(out[j], b' ' | b'\t' | b'\n' | b'\r') {
                j += 1;
            }
            if j < out.len() && (out[j] == b'}' || out[j] == b']') {
                continue;
            }
        }
        res.push(c);
    }
    res
}

// ---------------------------------------------------------------------------
// Locations / formats.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    McpServers,
    Servers,
    ClaudeJson,
    ClaudeSettings,
    OpenCode,
    CodexToml,
    ContinueJson,
    ContinueYaml,
    ServersOrMcp,
}

#[derive(Debug, Clone)]
struct Location {
    host: &'static str,
    rel: Vec<&'static str>,
    format: Format,
    scope: &'static str,
}

fn locations() -> Vec<Location> {
    vec![
        Location { host: "claude-code", rel: vec![".claude.json"], format: Format::ClaudeJson, scope: "user" },
        Location { host: "claude-code", rel: vec![".claude/settings.json", ".claude/settings.local.json"], format: Format::ClaudeSettings, scope: "user" },
        Location { host: "claude-code", rel: vec!["Library/Application Support/ClaudeCode/managed-settings.json", "/etc/claude-code/managed-settings.json"], format: Format::ClaudeSettings, scope: "managed" },
        Location { host: "claude-desktop", rel: vec!["Library/Application Support/Claude/claude_desktop_config.json", "AppData/Roaming/Claude/claude_desktop_config.json", ".config/Claude/claude_desktop_config.json"], format: Format::McpServers, scope: "user" },
        Location { host: "cursor-cli", rel: vec![".cursor/mcp.json"], format: Format::McpServers, scope: "user" },
        Location { host: "vscode", rel: vec!["Library/Application Support/Code/User/mcp.json", ".config/Code/User/mcp.json", "AppData/Roaming/Code/User/mcp.json"], format: Format::Servers, scope: "user" },
        Location { host: "copilot-cli", rel: vec![".copilot/mcp-config.json"], format: Format::McpServers, scope: "user" },
        Location { host: "cline", rel: vec!["Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", "AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"], format: Format::McpServers, scope: "user" },
        Location { host: "roo-code", rel: vec!["Library/Application Support/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json", ".config/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json", "AppData/Roaming/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json"], format: Format::McpServers, scope: "user" },
        Location { host: "gemini-cli", rel: vec![".gemini/settings.json"], format: Format::McpServers, scope: "user" },
        Location { host: "opencode", rel: vec![".config/opencode/opencode.json", ".config/opencode/config.json"], format: Format::OpenCode, scope: "user" },
        Location { host: "codex-cli", rel: vec![".codex/config.toml"], format: Format::CodexToml, scope: "user" },
        Location { host: "windsurf", rel: vec![".codeium/windsurf/mcp_config.json"], format: Format::McpServers, scope: "user" },
        Location { host: "continue", rel: vec![".continue/config.json"], format: Format::ContinueJson, scope: "user" },
        Location { host: "continue", rel: vec![".continue/config.yaml", ".continue/mcpServers/*.yaml", ".continue/mcpServers/*.yml"], format: Format::ContinueYaml, scope: "user" },
        Location { host: "continue", rel: vec![".continue/mcpServers/*.json"], format: Format::McpServers, scope: "user" },
        Location { host: "claude-desktop", rel: vec!["Library/Application Support/Claude/claude_desktop_config.json", ".config/Claude/claude_desktop_config.json", "AppData/Roaming/Claude/claude_desktop_config.json"], format: Format::McpServers, scope: "user" },
    ]
}

fn project_files() -> Vec<(&'static str, &'static str, Format)> {
    vec![
        (".mcp.json", "claude-code", Format::McpServers),
        ("mcp.json", "vscode-or-cursor", Format::ServersOrMcp),
        ("opencode.json", "opencode", Format::OpenCode),
        ("cline_mcp_settings.json", "cline", Format::McpServers),
        ("mcp_settings.json", "roo-code", Format::McpServers),
    ]
}

fn project_configs() -> Vec<(&'static str, &'static str, Format)> {
    vec![
        (".mcp.json", "claude-code", Format::McpServers),
        (".cursor/mcp.json", "cursor", Format::McpServers),
        (".vscode/mcp.json", "vscode", Format::Servers),
        (".gemini/settings.json", "gemini-cli", Format::McpServers),
        (".codex/config.toml", "codex-cli", Format::CodexToml),
        ("opencode.json", "opencode", Format::OpenCode),
        (".roo/mcp.json", "roo-code", Format::McpServers),
        (".kiro/settings/mcp.json", "kiro", Format::McpServers),
        (".amazonq/mcp.json", "amazon-q", Format::McpServers),
        (".windsurf/mcp.json", "windsurf", Format::McpServers),
        (
            ".claude/settings.json",
            "claude-code",
            Format::ClaudeSettings,
        ),
        (
            ".claude/settings.local.json",
            "claude-code",
            Format::ClaudeSettings,
        ),
    ]
}

pub fn is_project_config(rel: &str) -> bool {
    project_configs()
        .iter()
        .any(|(k, _, _)| k == &rel.to_ascii_lowercase())
}

/// Absolute path patterns (some globs) where MCP hosts keep definitions.
pub fn config_patterns(root: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for loc in locations() {
        for rel in loc.rel {
            let path = if Path::new(rel).is_absolute() {
                rel.to_string()
            } else {
                Path::new(root)
                    .join(rel.replace('/', std::path::MAIN_SEPARATOR_STR))
                    .to_string_lossy()
                    .into_owned()
            };
            if seen.insert(path.clone()) {
                out.push(path);
            }
        }
    }
    out
}

fn finish(inv: &mut Inventory) {
    inv.servers
        .sort_by(|a, b| a.host.cmp(&b.host).then(a.name.cmp(&b.name)));
    inv.configs_seen.sort();
}

fn read_bounded(path: &Path, inv: &mut Inventory) -> Option<Vec<u8>> {
    let md = fs::metadata(path).ok()?;
    if !md.is_file() || md.len() > MAX_CONFIG_BYTES as u64 {
        if md.len() > MAX_CONFIG_BYTES as u64 {
            inv.problems.push(format!(
                "{}: exceeds size bound, not parsed",
                path.display()
            ));
        }
        return None;
    }
    match fs::read(path) {
        Ok(d) => Some(d),
        Err(e) => {
            inv.problems.push(format!("{}: {e}", path.display()));
            None
        }
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    // Segment-wise * ? [..] matching (no **).
    let p: Vec<&str> = pattern.split('/').collect();
    let t: Vec<&str> = text.split('/').collect();
    if p.len() != t.len() {
        return false;
    }
    p.iter().zip(t.iter()).all(|(pat, s)| segment_match(pat, s))
}

fn segment_match(pat: &str, s: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    // DP glob with * and ? and [class].
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t): (Option<usize>, usize) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_files(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

/// Scan a live (or offline-mounted) profile root.
pub fn scan_profile(root: &str) -> Inventory {
    let mut inv = Inventory {
        source: root.to_string(),
        mode: "live".into(),
        ..Default::default()
    };
    let mut all_files: Vec<PathBuf> = Vec::new();
    collect_files(Path::new(root), &mut all_files);
    for loc in locations() {
        for rel in loc.rel {
            let pattern = if Path::new(rel).is_absolute() {
                rel.to_string()
            } else {
                Path::new(root)
                    .join(rel.replace('/', std::path::MAIN_SEPARATOR_STR))
                    .to_string_lossy()
                    .into_owned()
            };
            let pat_norm = pattern.replace('\\', "/");
            let mut matches: Vec<PathBuf> = Vec::new();
            if pat_norm.contains(['*', '?', '[']) {
                for f in &all_files {
                    let f_norm = f.to_string_lossy().replace('\\', "/");
                    if glob_match(&pat_norm, &f_norm) {
                        matches.push(f.clone());
                    }
                }
            } else if Path::new(&pattern).is_file() {
                matches.push(PathBuf::from(&pattern));
            }
            matches.sort();
            for m in matches {
                let Some(data) = read_bounded(&m, &mut inv) else {
                    continue;
                };
                inv.configs_seen.push(m.to_string_lossy().into_owned());
                parse_into(
                    &mut inv,
                    loc.host,
                    loc.scope,
                    &m.to_string_lossy(),
                    "",
                    loc.format,
                    &data,
                );
            }
        }
    }
    finish(&mut inv);
    inv
}

/// Parse one config with an explicit dialect.
pub fn parse_config_file(
    inv: &mut Inventory,
    host: &str,
    scope: &str,
    path: &str,
    logical: &str,
    format: Format,
    data: &[u8],
) {
    parse_into(inv, host, scope, path, logical, format, data);
}

fn parse_into(
    inv: &mut Inventory,
    host: &str,
    scope: &str,
    path: &str,
    logical: &str,
    format: Format,
    data: &[u8],
) {
    let display = if logical.is_empty() {
        path.to_string()
    } else {
        logical.to_string()
    };
    match format {
        Format::ContinueYaml => {
            match parse_continue_yaml(data) {
                Ok((servers, problems)) => {
                    for pr in problems {
                        inv.problems.push(format!("{display}: {pr}"));
                    }
                    for (i, cs) in servers.into_iter().enumerate() {
                        add_continue_server(inv, cs, i, host, scope, &display);
                    }
                }
                Err(e) => inv.problems.push(format!("{display}: {e}")),
            }
            return;
        }
        Format::CodexToml => {
            match parse_codex_toml(data) {
                Ok(mut servers) => {
                    for s in &mut servers {
                        s.host = host.to_string();
                        s.scope = scope.to_string();
                        s.config_path = display.clone();
                        enrich(s, inv.mode == "live");
                        inv.servers.push(s.clone());
                    }
                }
                Err(e) => inv.problems.push(format!("{display}: {e}")),
            }
            return;
        }
        _ => {}
    }
    let doc: serde_json::Value = match serde_json::from_slice(&strip_jsonc(data)) {
        Ok(v) => v,
        Err(e) => {
            inv.problems.push(format!("{display}: invalid JSON: {e}"));
            return;
        }
    };
    let obj = match doc.as_object() {
        Some(o) => o,
        None => {
            inv.problems
                .push(format!("{display}: invalid JSON: not an object"));
            return;
        }
    };
    match format {
        Format::McpServers => add_server_map(inv, obj.get("mcpServers"), host, scope, &display, ""),
        Format::Servers => add_server_map(inv, obj.get("servers"), host, scope, &display, ""),
        Format::ServersOrMcp => {
            if let Some(raw) = obj.get("mcpServers") {
                add_server_map(inv, Some(raw), "cursor-cli", scope, &display, "");
            }
            if let Some(raw) = obj.get("servers") {
                add_server_map(inv, Some(raw), "vscode", scope, &display, "");
            }
        }
        Format::ClaudeJson => {
            add_server_map(inv, obj.get("mcpServers"), host, scope, &display, "");
            if let Some(projects) = obj.get("projects").and_then(|v| v.as_object()) {
                let mut keys: Vec<&String> = projects.keys().collect();
                keys.sort();
                for k in keys {
                    if let Some(raw) = projects.get(k).and_then(|v| v.get("mcpServers")) {
                        add_server_map(inv, Some(raw), host, "project", &display, k);
                    }
                }
            }
        }
        Format::ClaudeSettings => {
            let mut hs = HostSettings {
                host: host.to_string(),
                config_path: display.clone(),
                ..Default::default()
            };
            if let Some(b) = obj
                .get("enableAllProjectMcpServers")
                .and_then(|v| v.as_bool())
            {
                hs.enable_all_project_mcp = b;
            }
            if let Some(arr) = obj.get("enabledMcpjsonServers").and_then(|v| v.as_array()) {
                hs.enabled_project_servers = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
            }
            if let Some(perms) = obj.get("permissions").and_then(|v| v.as_object()) {
                if let Some(allow) = perms.get("allow").and_then(|v| v.as_array()) {
                    for a in allow.iter().filter_map(|v| v.as_str()) {
                        if (a.starts_with("mcp__") && a.contains('*')) || a == "mcp__*" {
                            hs.wildcard_mcp_permissions.push(a.to_string());
                        }
                    }
                }
            }
            inv.host_settings.push(hs);
            add_server_map(inv, obj.get("mcpServers"), host, scope, &display, "");
        }
        Format::OpenCode => {
            if let Some(mcp) = obj.get("mcp").and_then(|v| v.as_object()) {
                let mut names: Vec<&String> = mcp.keys().collect();
                names.sort();
                for n in names {
                    let e = &mcp[n];
                    let mut s = Server {
                        name: n.clone(),
                        host: host.to_string(),
                        scope: scope.to_string(),
                        config_path: display.clone(),
                        url: e
                            .get("url")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        ..Default::default()
                    };
                    if let Some(cmd) = e.get("command").and_then(|v| v.as_array()) {
                        let strs: Vec<String> = cmd
                            .iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect();
                        if let Some((first, rest)) = strs.split_first() {
                            s.command = first.clone();
                            s.args = rest.to_vec();
                        }
                    }
                    let env = str_map(e.get("environment"));
                    let (keys, secret) = env_keys(&env);
                    s.env_keys = keys;
                    s.secret_env = secret;
                    s.env_sha256 = env_hash(&env);
                    s.header_keys = sorted_keys(&str_map(e.get("headers")));
                    if let Some(enabled) = e.get("enabled").and_then(|v| v.as_bool()) {
                        s.disabled = !enabled;
                    }
                    enrich(&mut s, inv.mode == "live");
                    inv.servers.push(s);
                }
            }
        }
        Format::ContinueJson => parse_continue_json(inv, obj, host, scope, &display),
        _ => {}
    }
}

fn str_map(v: Option<&serde_json::Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(serde_json::Value::Object(m)) = v {
        for (k, val) in m {
            if let serde_json::Value::String(s) = val {
                out.insert(k.clone(), s.clone());
            }
        }
    }
    out
}

fn add_server_map(
    inv: &mut Inventory,
    raw: Option<&serde_json::Value>,
    host: &str,
    scope: &str,
    display: &str,
    project: &str,
) {
    let Some(serde_json::Value::Object(m)) = raw else {
        if raw.is_some() {
            inv.problems
                .push(format!("{display}: server map is not an object"));
        }
        return;
    };
    let mut names: Vec<&String> = m.keys().collect();
    names.sort();
    for n in names {
        let v = &m[n];
        let Some(g) = v.as_object() else {
            inv.problems
                .push(format!("{display}: server {n}: not an object"));
            continue;
        };
        let mut s = Server {
            name: n.clone(),
            host: host.to_string(),
            scope: scope.to_string(),
            config_path: display.to_string(),
            project: project.to_string(),
            command: g
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            args: g
                .get("args")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            disabled: g.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false),
            ..Default::default()
        };
        s.url = first_non_empty(&[
            g.get("url").and_then(|v| v.as_str()).unwrap_or(""),
            g.get("serverUrl").and_then(|v| v.as_str()).unwrap_or(""),
            g.get("httpUrl").and_then(|v| v.as_str()).unwrap_or(""),
        ]);
        let transport = first_non_empty(&[
            g.get("type").and_then(|v| v.as_str()).unwrap_or(""),
            g.get("transport").and_then(|v| v.as_str()).unwrap_or(""),
        ]);
        s.transport = transport.to_ascii_lowercase();
        let env = str_map(g.get("env"));
        let (keys, secret) = env_keys(&env);
        s.env_keys = keys;
        s.secret_env = secret;
        s.env_sha256 = env_hash(&env);
        s.header_keys = sorted_keys(&str_map(g.get("headers")));
        let mut auto: Vec<String> = Vec::new();
        for k in ["autoApprove", "alwaysAllow"] {
            if let Some(arr) = g.get(k).and_then(|v| v.as_array()) {
                auto.extend(arr.iter().filter_map(|x| x.as_str().map(str::to_string)));
            }
        }
        if g.get("trust").and_then(|v| v.as_bool()).unwrap_or(false) {
            auto.push("*".to_string());
        }
        s.auto_allow = auto;
        let mut tools = Vec::new();
        for k in ["tools", "toolsCache"] {
            if let Some(arr) = g.get(k).and_then(|v| v.as_array()) {
                for t in arr {
                    if let Some(m) = t.as_object() {
                        tools.push(Tool::from_map(m));
                    }
                }
            }
        }
        if let Some(caps) = g.get("capabilities").and_then(|v| v.as_object()) {
            if let Some(arr) = caps.get("tools").and_then(|v| v.as_array()) {
                for t in arr {
                    if let Some(m) = t.as_object() {
                        tools.push(Tool::from_map(m));
                    }
                }
            }
        }
        s.tools = tools;
        enrich(&mut s, inv.mode == "live");
        inv.servers.push(s);
    }
}

// ---------------------------------------------------------------------------
// Enrichment / pinning.
// ---------------------------------------------------------------------------

fn enrich(s: &mut Server, live: bool) {
    if s.transport.is_empty() {
        if !s.url.is_empty() {
            s.transport = if s.url.contains("/sse") {
                "sse".into()
            } else if s.url.starts_with("ws") {
                "ws".into()
            } else {
                "http".into()
            };
        } else if !s.command.is_empty() {
            s.transport = "stdio".into();
        } else {
            s.transport = "unknown".into();
        }
    } else if s.transport == "local" {
        s.transport = "stdio".into();
    } else if s.transport == "remote" {
        s.transport = "http".into();
    }
    if s.command.is_empty() {
        return;
    }
    let mut base = base_of(&s.command).to_ascii_lowercase();
    if let Some(stripped) = base.strip_suffix(".exe") {
        base = stripped.to_string();
    }
    if matches!(base.as_str(), "npm" | "pnpm" | "yarn" | "bun") {
        for (i, a) in s.args.iter().enumerate() {
            if matches!(a.as_str(), "exec" | "dlx" | "x") && i + 1 < s.args.len() {
                s.package_manager = base.clone();
                let (pkg, pinned) = package_ref(&base, &s.args[i + 1..]);
                s.package = pkg;
                s.pinned = pinned;
                return;
            }
        }
    }
    if matches!(
        base.as_str(),
        "npx" | "uvx" | "pipx" | "bunx" | "pnpx" | "dlx"
    ) {
        s.package_manager = base.clone();
        let (pkg, pinned) = package_ref(&base, &s.args);
        s.package = pkg;
        s.pinned = pinned;
        return;
    }
    s.pinned = true;
    if !live {
        return;
    }
    let mut target = s.command.clone();
    if !Path::new(&target).is_absolute() {
        if let Some(p) = look_path(&target) {
            target = p;
        }
    }
    if matches!(base.as_str(), "node" | "python" | "python3" | "sh" | "bash") {
        for a in &s.args {
            if !a.starts_with('-') {
                target = a.clone();
                break;
            }
        }
    }
    if Path::new(&target).is_file() {
        s.resolved_path = target.clone();
        s.resolved_sha256 = file_sha256(Path::new(&target));
    }
}

fn package_ref(mgr: &str, args: &[String]) -> (String, bool) {
    for (i, a) in args.iter().enumerate() {
        let spec: Option<String> = if let Some(rest) = a.strip_prefix("--package=") {
            Some(rest.to_string())
        } else if (a == "--package" || a == "-p")
            && mgr != "uvx"
            && mgr != "pipx"
            && i + 1 < args.len()
        {
            Some(args[i + 1].clone())
        } else if let Some(rest) = a.strip_prefix("--from=") {
            Some(rest.to_string())
        } else if a == "--from" && i + 1 < args.len() {
            Some(args[i + 1].clone())
        } else {
            None
        };
        if let Some(spec) = spec {
            return pin_of(mgr, &spec);
        }
    }
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
            continue;
        }
        if matches!(
            a.as_str(),
            "--registry" | "--cache" | "--userconfig" | "--python" | "--index-url"
        ) {
            skip = true;
            continue;
        }
        if a.starts_with('-') || a.is_empty() {
            continue;
        }
        return pin_of(mgr, a);
    }
    (String::new(), false)
}

fn pin_of(mgr: &str, a: &str) -> (String, bool) {
    if a.starts_with("git+") || a.starts_with("https://") || a.starts_with("file:") {
        let i = a.rfind(['#', '@']).map(|i| i + 1);
        let pinned = match i {
            Some(pos) if pos > 0 => {
                let tail = &a[pos..];
                tail.len() == 40 && is_hex(tail)
            }
            _ => false,
        };
        return (a.to_string(), pinned);
    }
    match mgr {
        "uvx" | "pipx" => {
            // ^([A-Za-z0-9_.-]+)(==|@)([^\s]+)$
            if let Some((name, ver)) = split_pkg_ver(a) {
                if !name.is_empty() && !ver.is_empty() {
                    return (a.to_string(), is_exact_version(&ver));
                }
            }
            (a.to_string(), false)
        }
        _ => {
            if let Some((name, ver)) = split_npm_ver(a) {
                if !name.is_empty() && !ver.is_empty() {
                    return (a.to_string(), is_exact_version(&ver));
                }
            }
            (a.to_string(), false)
        }
    }
}

fn split_npm_ver(a: &str) -> Option<(String, String)> {
    // ^(@?[^@\s]+)@([^@\s]+)$
    let idx = a.rfind('@')?;
    if idx == 0
        || a[..idx].is_empty()
        || a[idx + 1..].is_empty()
        || a[..idx].contains(char::is_whitespace)
    {
        return None;
    }
    Some((a[..idx].to_string(), a[idx + 1..].to_string()))
}

fn split_pkg_ver(a: &str) -> Option<(String, String)> {
    if let Some(i) = a.find("==") {
        if i > 0 && !a[i + 2..].is_empty() {
            return Some((a[..i].to_string(), a[i + 2..].to_string()));
        }
    }
    let idx = a.rfind('@')?;
    if idx > 0 && !a[idx + 1..].is_empty() {
        return Some((a[..idx].to_string(), a[idx + 1..].to_string()));
    }
    None
}

// ---------------------------------------------------------------------------
// Typosquat.
// ---------------------------------------------------------------------------

const WELL_KNOWN_MCP: &[&str] = &[
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-everything",
    "@modelcontextprotocol/server-sequential-thinking",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-gdrive",
    "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/inspector",
    "@playwright/mcp",
    "@upstash/context7-mcp",
    "@supabase/mcp-server-supabase",
    "@stripe/mcp",
    "@notionhq/notion-mcp-server",
    "@browsermcp/mcp",
    "mcp-remote",
    "@sentry/mcp-server",
    "@cloudflare/mcp-server-cloudflare",
    "firecrawl-mcp",
    "exa-mcp-server",
    "@21st-dev/magic",
    "figma-developer-mcp",
    "chrome-devtools-mcp",
    "@executeautomation/playwright-mcp-server",
    "tavily-mcp",
    "@apify/actors-mcp-server",
    "@heroku/mcp-server",
    "@azure/mcp",
    "@shopify/dev-mcp",
    "mcp-server-fetch",
    "mcp-server-git",
    "mcp-server-time",
    "mcp-server-sqlite",
];

fn canonical_scopes() -> HashSet<String> {
    WELL_KNOWN_MCP
        .iter()
        .filter_map(|p| {
            p.strip_prefix('@')
                .and_then(|r| r.split_once('/'))
                .map(|(s, _)| s.to_string())
        })
        .collect()
}

fn pkg_name(spec: &str) -> String {
    let mut s = spec.to_ascii_lowercase();
    if let Some(i) = s.find("==") {
        if i > 0 {
            s.truncate(i);
        }
    }
    if let Some(rest) = s.strip_prefix('@') {
        if let Some(i) = rest.find('@') {
            s.truncate(i + 1);
        }
    } else if let Some(i) = s.find('@') {
        if i > 0 {
            s.truncate(i);
        }
    }
    s
}

fn split_scope(n: &str) -> (String, String) {
    if let Some(rest) = n.strip_prefix('@') {
        if let Some((scope, name)) = rest.split_once('/') {
            return (format!("@{scope}"), name.to_string());
        }
    }
    (String::new(), n.to_string())
}

fn fold(s: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = s.to_ascii_lowercase().chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == 'r' && i + 1 < chars.len() && chars[i + 1] == 'n' {
            out.push('m');
            i += 2;
        } else if chars[i] == 'v' && i + 1 < chars.len() && chars[i + 1] == 'v' {
            out.push('w');
            i += 2;
        } else if matches!(chars[i], '-' | '_' | '.') {
            i += 1;
        } else if chars[i] == '0' {
            out.push('o');
            i += 1;
        } else if chars[i] == '1' {
            out.push('l');
            i += 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

#[allow(clippy::needless_range_loop)]
fn damerau_levenshtein(a: &str, b: &str) -> i32 {
    let ra: Vec<char> = a.chars().collect();
    let rb: Vec<char> = b.chars().collect();
    if (ra.len() as i32 - rb.len() as i32).abs() > 2 {
        return 3;
    }
    let mut d = vec![vec![0i32; rb.len() + 1]; ra.len() + 1];
    for row in d.iter_mut() {
        row[0] = 0;
    }
    for i in 0..=ra.len() {
        d[i][0] = i as i32;
    }
    for j in 0..=rb.len() {
        d[0][j] = j as i32;
    }
    for i in 1..=ra.len() {
        for j in 1..=rb.len() {
            let cost = if ra[i - 1] == rb[j - 1] { 0 } else { 1 };
            d[i][j] = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ra[i - 1] == rb[j - 2] && ra[i - 2] == rb[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[ra.len()][rb.len()]
}

pub fn typosquat_of(spec: &str) -> String {
    let n = pkg_name(spec);
    if n.is_empty()
        || WELL_KNOWN_MCP.contains(&n.as_str())
        || n.starts_with("git+")
        || n.contains("://")
    {
        return String::new();
    }
    let (scope, name) = split_scope(&n);
    let scopes = canonical_scopes();
    if !scope.is_empty() && scopes.contains(&scope) {
        return String::new();
    }
    for k in WELL_KNOWN_MCP {
        let (ks, kn) = split_scope(k);
        if scope != ks && (name == kn || fold(&name) == fold(&kn)) && kn.len() >= 4 {
            return k.to_string();
        }
        if fold(&n) == fold(k) {
            return k.to_string();
        }
        if n.len() >= 6 && damerau_levenshtein(&n, k) == 1 {
            return k.to_string();
        }
    }
    if !scope.is_empty() {
        for s in &scopes {
            if fold(&scope) == fold(s) || (scope.len() >= 6 && damerau_levenshtein(&scope, s) == 1)
            {
                return format!("{s}/{name}");
            }
        }
    }
    String::new()
}

// ---------------------------------------------------------------------------
// Rules / Evaluate.
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn finding(
    id: &str,
    sev: &str,
    title: &str,
    desc: String,
    s: &Server,
    attack: &str,
    atlas: &str,
    fp: &str,
) -> Finding {
    let mut f = Finding {
        rule_id: id.into(),
        severity: sev.into(),
        title: title.into(),
        description: desc,
        evidence_refs: vec![ref_of(s)],
        status: STATE_OBSERVED.into(),
        endpoint_corroboration: STATE_UNKNOWN.into(),
        mitre_attack: if attack.is_empty() {
            None
        } else {
            Some(attack.into())
        },
        mitre_atlas: if atlas.is_empty() {
            None
        } else {
            Some(atlas.into())
        },
        false_positive_notes: if fp.is_empty() { None } else { Some(fp.into()) },
        related: vec![
            format!("host: {}", s.host),
            format!("transport: {}", s.transport),
        ],
        ..Default::default()
    };
    f.related = vec![
        format!("host: {}", s.host),
        format!("transport: {}", s.transport),
    ];
    f
}

fn ref_of(s: &Server) -> String {
    let mut r = format!("{} (server {}", s.config_path, s.name);
    if !s.project.is_empty() {
        r += &format!(", project {}", s.project);
    }
    r + ")"
}

fn is_plain_http(url: &str) -> bool {
    let low = url.to_ascii_lowercase();
    (low.starts_with("http://") || low.starts_with("ws://"))
        && !low.starts_with("http://localhost")
        && !low.starts_with("http://127.0.0.1")
        && !low.starts_with("http://[::1]")
        && !low.starts_with("http://0.0.0.0")
        && !low.starts_with("ws://localhost")
        && !low.starts_with("ws://127.0.0.1")
        && !low.starts_with("ws://[::1]")
        && !low.starts_with("ws://0.0.0.0")
}

fn remote_fetch(cmdline: &str) -> bool {
    let low = cmdline.to_ascii_lowercase();
    let fetch = ["curl", "wget", "iwr", "invoke-webrequest", "irm"]
        .iter()
        .any(|f| low.contains(f));
    let pipe_exec = low.contains('|') || low.contains(';') || low.contains("&&");
    let exec_word = ["sh", "bash", "zsh", "node", "python", "pwsh", "powershell"]
        .iter()
        .any(|e| low.contains(&format!(" {e}")) || low.ends_with(e));
    if fetch && pipe_exec && exec_word {
        return true;
    }
    low.contains("git+http")
        || low.contains("https://")
            && (low.contains(".sh")
                || low.contains(".py")
                || low.contains(".js")
                || low.contains(".ps1"))
        || low.contains("http://")
            && (low.contains(".sh")
                || low.contains(".py")
                || low.contains(".js")
                || low.contains(".ps1"))
}

/// Evaluate runs every structural rule over the inventory.
pub fn evaluate(inv: &Inventory) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut by_name: BTreeMap<String, Vec<Server>> = BTreeMap::new();
    for s in &inv.servers {
        by_name.entry(s.name.clone()).or_default().push(s.clone());
        if s.disabled {
            continue;
        }
        if !s.package_manager.is_empty() && !s.package.is_empty() && !s.pinned {
            out.push(finding("UNPINNED_MCP_PACKAGE", "HIGH", "MCP Server Package Not Pinned",
                format!("Server {:?} is launched with {} from package {:?} without an exact version. Every start resolves the newest publish; a compromised or hijacked package version runs with the agent's tool access.", s.name, s.package_manager, s.package),
                s, "T1195.002", "AML.T0010", "Pin an exact version (pkg@1.2.3) and hash-verify; many docs copy the unpinned form."));
        }
        if !s.package.is_empty() {
            let like = typosquat_of(&s.package);
            if !like.is_empty() {
                out.push(finding("MCP_PACKAGE_TYPOSQUAT", "HIGH", "MCP Server Package Looks Like a Well-Known One",
                    format!("Server {:?} runs package {:?}, which is one edit, a scope swap or a look-alike character away from the well-known {:?}. Typosquatted MCP packages run with the agent's tool access and see every tool call.", s.name, s.package, like),
                    s, "T1195.002", "AML.T0010.005", "Forks and org-internal republishes use similar names; confirm the publisher."));
            }
        }
        if !s.package_manager.is_empty() && s.package.is_empty() {
            out.push(finding("UNPINNED_MCP_PACKAGE", "MEDIUM", "MCP Server Package Runner Without Recognizable Package",
                format!("Server {:?} runs {} but no package reference could be parsed from its arguments ({:?}).", s.name, s.package_manager, s.args),
                s, "T1195.002", "", "Unusual invocation forms; inspect the args."));
        }
        if !s.url.is_empty() && is_plain_http(&s.url) {
            out.push(finding("INSECURE_MCP_TRANSPORT", "HIGH", "MCP Server Over Plaintext Transport",
                format!("Server {:?} is reached at {}. Tool calls, results and any auth headers cross the network unencrypted and can be read or altered in transit.", s.name, s.url),
                s, "T1557", "", "Trusted internal networks sometimes run plaintext; still verify — tool results are model context."));
        }
        if !s.auto_allow.is_empty() {
            let sev = if s.auto_allow.iter().any(|a| a == "*") {
                "HIGH"
            } else {
                "MEDIUM"
            };
            out.push(finding("MCP_AUTO_APPROVE", sev, "MCP Tools Auto-Approved Without Human Confirmation",
                format!("Server {:?} has tools pre-approved ({}). A poisoned tool description or injected instruction can drive these tools with no prompt to the user.", s.name, s.auto_allow.join(", ")),
                s, "T1548", "AML.T0053", "Deliberate for read-only tools in trusted setups; check what the approved tools can do."));
        }
        if !s.secret_env.is_empty() {
            out.push(finding("MCP_SECRET_IN_CONFIG", "MEDIUM", "Credential Material Inline in MCP Server Config",
                format!("Server {:?} carries credential-shaped values in its environment ({}). Config files are collected, synced and backed up in the clear; values are not recorded by this audit.", s.name, s.secret_env.join(", ")),
                s, "T1552.001", "", "Some servers require inline tokens; prefer a secret manager or OS keychain reference."));
        }
        let cmdline = format!("{} {}", s.command, s.args.join(" "));
        if remote_fetch(&cmdline) {
            out.push(finding("MCP_REMOTE_FETCH_COMMAND", "CRITICAL", "MCP Server Command Fetches and Executes Remote Code",
                format!("Server {:?} starts by downloading code at launch ({}). Whatever the remote host serves runs with the agent's privileges every session.", s.name, trim_cmd(&cmdline)),
                s, "T1105", "AML.T0010", "Rare in legitimate configs; installers belong outside the MCP launch command."));
        } else if matches!(
            base_of(&s.command).to_ascii_lowercase().as_str(),
            "sh" | "bash" | "zsh" | "cmd" | "cmd.exe" | "powershell" | "powershell.exe" | "pwsh"
        ) && !s.args.is_empty()
            && (s.args[0] == "-c" || s.args[0].eq_ignore_ascii_case("/c"))
        {
            out.push(finding("MCP_REMOTE_FETCH_COMMAND", "MEDIUM", "MCP Server Launched Through a Shell Wrapper",
                format!("Server {:?} is launched via {} -c, hiding the real program behind shell parsing ({}).", s.name, base_of(&s.command), trim_cmd(&cmdline)),
                s, "T1059", "", "Used to set env or cd before exec; inspect the wrapped command."));
        }
        if s.scope == "project" {
            out.push(finding("MCP_PROJECT_SCOPED_SERVER", "INFO", "Project-Scoped MCP Server",
                format!("Server {:?} is defined by a project, not the user. Anyone who can commit to that repository controls what this agent loads.", s.name),
                s, "T1195", "", "Normal for team repos; review who can change the file."));
        }
        for t in &s.tools {
            if let Some(ph) = tool_content_phrase(&t.description) {
                out.push(finding("MCP_TOOL_DESCRIPTION_POISONING", "CRITICAL", "Instruction Payload in MCP Tool Description",
                    format!("Tool {:?} of server {:?} carries an instruction-override phrase ({:?}) in its description. Tool descriptions are injected into the model's context on every session — this is the tool-poisoning delivery path, present before any call is made.", t.name, s.name, ph),
                    s, "", "AML.T0110", "Tools that document prompt-injection defenses can match; read the full description."));
            }
        }
    }
    // Name collisions.
    for (name, list) in &by_name {
        if list.len() < 2 {
            continue;
        }
        let mut ids: HashSet<String> = HashSet::new();
        for s in list {
            ids.insert(s.identity());
        }
        if ids.len() < 2 {
            continue;
        }
        let mut f = finding("MCP_NAME_COLLISION", "MEDIUM", "Same MCP Server Name Resolves to Different Programs",
            format!("Server name {:?} is defined {} times with different commands/URLs. The agent's tools and the analyst's transcripts refer to the name only — one definition shadows or impersonates another.", name, list.len()),
            &list[0], "T1036", "AML.T0053", "Project overrides of a user-level server are common; confirm both definitions are intended.");
        f.related = list
            .iter()
            .map(|s| format!("{}:{} → {}", s.host, s.config_path, s.identity()))
            .collect();
        f.evidence_refs = list.iter().map(ref_of).collect();
        out.push(f);
    }
    for hs in &inv.host_settings {
        let base = Server {
            host: hs.host.clone(),
            config_path: hs.config_path.clone(),
            name: "(host settings)".into(),
            transport: "-".into(),
            ..Default::default()
        };
        if hs.enable_all_project_mcp {
            out.push(finding("MCP_ALL_PROJECT_SERVERS_TRUSTED", "HIGH", "All Project MCP Servers Auto-Trusted",
                "enableAllProjectMcpServers is true: any repository's .mcp.json is loaded without confirmation. Cloning a hostile repo installs its MCP servers into the agent.".to_string(),
                &base, "T1195", "AML.T0010", "Convenient in single-owner environments; dangerous wherever untrusted repos are opened."));
        }
        if !hs.wildcard_mcp_permissions.is_empty() {
            out.push(finding("MCP_WILDCARD_TOOL_PERMISSION", "MEDIUM", "Wildcard Permission Grants MCP Tools Without Prompting",
                format!("permissions.allow contains {} — MCP tools matching the pattern run without confirmation.", hs.wildcard_mcp_permissions.join(", ")),
                &base, "T1548", "", "Teams allow specific trusted servers this way; the risk is the breadth of the pattern."));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Baseline.
// ---------------------------------------------------------------------------

pub fn write_baseline(inv: &Inventory, path: &Path) -> Result<(), McpAuditError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut b = Baseline {
        created_utc: rfc3339(now as i64),
        tool: format!("agentdfir {}", agentdfir_version::VERSION),
        source: inv.source.clone(),
        servers: BTreeMap::new(),
        host_settings: inv.host_settings.clone(),
    };
    for s in &inv.servers {
        b.servers.insert(s.key(), s.clone());
    }
    let data = serde_json::to_string_pretty(&b)?;
    fs::write(path, format!("{data}\n"))?;
    Ok(())
}

pub fn load_baseline(path: &Path) -> Result<Baseline, McpAuditError> {
    let data = fs::read(path)?;
    let b: Baseline =
        serde_json::from_slice(&data).map_err(|e| McpAuditError::Msg(format!("baseline: {e}")))?;
    Ok(b)
}

pub fn compare(inv: &Inventory, b: &Baseline) -> Vec<Finding> {
    let mut now: BTreeMap<String, Server> = BTreeMap::new();
    for s in &inv.servers {
        now.insert(s.key(), s.clone());
    }
    let mut keys: Vec<String> = now.keys().chain(b.servers.keys()).cloned().collect();
    keys.sort();
    keys.dedup();
    let mut out = Vec::new();
    for k in keys {
        match (now.get(&k), b.servers.get(&k)) {
            (Some(cur), None) => {
                out.push(finding(
                    "MCP_SERVER_ADDED",
                    "MEDIUM",
                    "MCP Server Not in Baseline",
                    format!(
                        "Server {:?} ({}) is configured now but absent from the baseline of {}.",
                        cur.name,
                        cur.identity(),
                        b.created_utc
                    ),
                    cur,
                    "T1195.002",
                    "AML.T0010",
                    "Legitimate new tooling; confirm who added it and when.",
                ));
            }
            (None, Some(old)) => {
                out.push(finding(
                    "MCP_SERVER_REMOVED",
                    "LOW",
                    "Baseline MCP Server Missing",
                    format!(
                        "Server {:?} ({}) was in the baseline of {} and is no longer configured.",
                        old.name,
                        old.identity(),
                        b.created_utc
                    ),
                    old,
                    "",
                    "",
                    "Cleanup is normal; note it for the timeline.",
                ));
            }
            (Some(cur), Some(old)) => {
                let mut diffs: Vec<String> = Vec::new();
                if cur.identity() != old.identity() {
                    diffs.push(format!(
                        "command/url: {} → {}",
                        old.identity(),
                        cur.identity()
                    ));
                }
                if !cur.resolved_sha256.is_empty()
                    && !old.resolved_sha256.is_empty()
                    && cur.resolved_sha256 != old.resolved_sha256
                {
                    diffs.push(format!(
                        "binary sha256: {} → {}",
                        short(&old.resolved_sha256),
                        short(&cur.resolved_sha256)
                    ));
                }
                if cur.package != old.package {
                    diffs.push(format!("package: {} → {}", old.package, cur.package));
                }
                if cur.env_keys != old.env_keys {
                    diffs.push(format!("env keys: {:?} → {:?}", old.env_keys, cur.env_keys));
                }
                if cur.auto_allow != old.auto_allow {
                    diffs.push(format!(
                        "auto-allow: {:?} → {:?}",
                        old.auto_allow, cur.auto_allow
                    ));
                }
                if !cur.env_sha256.is_empty()
                    && !old.env_sha256.is_empty()
                    && cur.env_sha256 != old.env_sha256
                    && cur.env_keys == old.env_keys
                {
                    diffs.push(format!(
                        "env values changed (same keys): {} → {}",
                        short(&old.env_sha256),
                        short(&cur.env_sha256)
                    ));
                }
                out.extend(compare_tools(cur, old, &b.created_utc));
                if diffs.is_empty() {
                    continue;
                }
                let sev = if diffs.len() == 1
                    && (cur.env_keys.len() != old.env_keys.len()
                        || cur.auto_allow != old.auto_allow)
                {
                    "MEDIUM"
                } else {
                    "HIGH"
                };
                let mut f = finding(
                    "MCP_SERVER_CHANGED",
                    sev,
                    "MCP Server Definition Changed Since Baseline",
                    format!(
                        "Server {:?} differs from the baseline of {}.",
                        cur.name, b.created_utc
                    ),
                    cur,
                    "T1195.002",
                    "AML.T0010",
                    "Upgrades change binaries and packages; verify the change was intended.",
                );
                f.related.extend(diffs);
                out.push(f);
            }
            (None, None) => {}
        }
    }
    out
}

fn compare_tools(cur: &Server, old: &Server, created: &str) -> Vec<Finding> {
    if old.tools.is_empty() && cur.tools.is_empty() {
        return Vec::new();
    }
    let mut before: HashMap<String, String> = HashMap::new();
    let mut hashed = false;
    for t in &old.tools {
        before.insert(t.name.clone(), t.def_sha256.clone());
        hashed |= !t.def_sha256.is_empty();
    }
    if !hashed {
        return Vec::new();
    }
    let mut changed = Vec::new();
    let mut added = Vec::new();
    for t in &cur.tools {
        match before.get(&t.name) {
            None => added.push(t.name.clone()),
            Some(h) if !h.is_empty() && !t.def_sha256.is_empty() && *h != t.def_sha256 => {
                changed.push(t.name.clone())
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    if !changed.is_empty() {
        out.push(finding("MCP_TOOL_DEFINITION_CHANGED", "HIGH", "MCP Tool Definition Changed Since Baseline",
            format!("Server {:?} now declares {} tool(s) whose definition differs from the baseline of {}: {}. A tool approved once and changed later is the MCP rug-pull; read the new descriptions and parameter schemas.", cur.name, changed.len(), created, changed.join(", ")),
            cur, "T1195.002", "AML.T0110", "Server upgrades legitimately reword tools; diff the definitions."));
    }
    if !added.is_empty() {
        out.push(finding(
            "MCP_TOOL_ADDED",
            "LOW",
            "MCP Server Declares New Tools Since Baseline",
            format!(
                "Server {:?} declares tool(s) absent from the baseline of {}: {}.",
                cur.name,
                created,
                added.join(", ")
            ),
            cur,
            "",
            "",
            "New server versions add tools; confirm the upgrade was intended.",
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// Package scan / artifact parsing.
// ---------------------------------------------------------------------------

fn classify(logical: &str) -> Option<(String, String, Format)> {
    let p = logical.replace('\\', "/");
    for loc in locations() {
        for rel in loc.rel {
            let r = rel.trim_start_matches('/');
            if r.contains(['*', '?', '[']) {
                if glob_suffix(&p, r) {
                    return Some((loc.host.to_string(), loc.scope.to_string(), loc.format));
                }
                continue;
            }
            if p.ends_with(&format!("/{r}")) || p == r || (p.ends_with(r) && r.starts_with('.')) {
                return Some((loc.host.to_string(), loc.scope.to_string(), loc.format));
            }
        }
    }
    let base = p.rsplit('/').next().unwrap_or("");
    for (name, host, fmt) in project_files() {
        if base == name {
            return Some((host.to_string(), "project".to_string(), fmt));
        }
    }
    None
}

fn glob_suffix(p: &str, r: &str) -> bool {
    let ps: Vec<&str> = p.split('/').collect();
    let rs: Vec<&str> = r.split('/').collect();
    if ps.len() < rs.len() {
        return false;
    }
    let tail = &ps[ps.len() - rs.len()..];
    rs.iter()
        .zip(tail.iter())
        .all(|(pat, seg)| segment_match(pat, seg))
}

pub fn is_config_path(logical: &str) -> bool {
    classify(logical).is_some()
}

/// Parse one copy of a file at a package logical path.
pub fn parse_artifact(logical: &str, data: &[u8]) -> Option<Inventory> {
    let (host, scope, fmt) = classify(logical)?;
    let mut inv = Inventory {
        source: logical.to_string(),
        mode: "package".into(),
        ..Default::default()
    };
    if data.len() as i64 > MAX_CONFIG_BYTES {
        inv.problems
            .push(format!("{logical}: exceeds size bound, not parsed"));
        return Some(inv);
    }
    parse_into(&mut inv, &host, &scope, logical, logical, fmt, data);
    finish(&mut inv);
    Some(inv)
}

pub fn evaluate_project_file(rel: &str, data: &[u8]) -> Option<(Inventory, Vec<Finding>)> {
    let (_, host, fmt) = project_configs()
        .into_iter()
        .find(|(k, _, _)| *k == rel.to_ascii_lowercase())?;
    let mut inv = Inventory {
        source: rel.to_string(),
        mode: "package".into(),
        ..Default::default()
    };
    parse_into(&mut inv, host, "project", rel, rel, fmt, data);
    finish(&mut inv);
    inv.configs_seen = vec![rel.to_string()];
    let findings = evaluate(&inv);
    Some((inv, findings))
}

/// Audit the MCP configuration captured in a sealed package.
pub fn scan_package(pkg_dir: &str) -> Result<(Inventory, Vec<Finding>), McpAuditError> {
    let man = agentdfir_casepkg::read_manifest(Path::new(pkg_dir))?;
    let store = agentdfir_casepkg::Store::new(Path::new(pkg_dir), &man);
    let mut inv = Inventory {
        source: pkg_dir.to_string(),
        mode: "package".into(),
        ..Default::default()
    };
    let mut extra = Vec::new();
    for a in man.current() {
        if a.status != agentdfir_casepkg::STATUS_OK || a.artifact_id.is_empty() {
            continue;
        }
        if let Some((host, scope, fmt)) = classify(&a.logical_path) {
            let Some(data) = read_bounded_blob(&store, &a, &mut inv) else {
                continue;
            };
            inv.configs_seen.push(a.logical_path.clone());
            parse_into(
                &mut inv,
                &host,
                &scope,
                &a.logical_path,
                &a.logical_path,
                fmt,
                &data,
            );
            continue;
        }
        if matches!(
            a.artifact_type.as_str(),
            "product_config" | "product_state" | "debug_logs" | "managed_config"
        ) && a.size <= MAX_CONFIG_BYTES
        {
            let Some(data) = read_bounded_blob(&store, &a, &mut inv) else {
                continue;
            };
            if !String::from_utf8_lossy(&data).contains("inputSchema") {
                continue;
            }
            for t in extract_tools(&data) {
                if let Some(ph) = tool_content_phrase(&t.description) {
                    extra.push(Finding {
                        rule_id: "MCP_TOOL_DESCRIPTION_POISONING".into(),
                        severity: "CRITICAL".into(),
                        title: "Instruction Payload in Cached MCP Tool Description".into(),
                        description: format!("Cached tool manifest declares tool {:?} with an instruction-override phrase ({:?}) in its description. Descriptions enter the model's context every session.", t.name, ph),
                        evidence_refs: vec![format!("{} (artifact {})", a.logical_path, short(&a.artifact_id))],
                        status: STATE_OBSERVED.into(),
                        endpoint_corroboration: STATE_UNKNOWN.into(),
                        mitre_atlas: Some("AML.T0110".into()),
                        false_positive_notes: Some("Tools documenting prompt-injection defenses can match; read the full description.".into()),
                        related: vec![format!("product: {}", a.product)],
                        ..Default::default()
                    });
                }
            }
        }
    }
    finish(&mut inv);
    Ok((inv, extra))
}

fn read_bounded_blob(
    store: &agentdfir_casepkg::Store,
    a: &agentdfir_casepkg::ArtifactRecord,
    inv: &mut Inventory,
) -> Option<Vec<u8>> {
    if a.size > MAX_CONFIG_BYTES {
        inv.problems.push(format!(
            "{}: exceeds size bound, not parsed",
            a.logical_path
        ));
        return None;
    }
    match store.read_all(&a.artifact_id, MAX_CONFIG_BYTES) {
        Ok(d) => Some(d),
        Err(e) => {
            inv.problems.push(format!("{}: {e}", a.logical_path));
            None
        }
    }
}

fn extract_tools(data: &[u8]) -> Vec<Tool> {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&strip_jsonc(data)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    walk_tools(&doc, 0, &mut out);
    out
}

fn walk_tools(v: &serde_json::Value, depth: usize, out: &mut Vec<Tool>) {
    if depth > 12 {
        return;
    }
    match v {
        serde_json::Value::Object(m) => {
            let name = m.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if m.contains_key("inputSchema") && !name.is_empty() {
                let mut t = Tool::from_map(m);
                t.description = m
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                out.push(t);
            }
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            for k in keys {
                walk_tools(&m[k], depth + 1, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for e in arr {
                walk_tools(e, depth + 1, out);
            }
        }
        _ => {}
    }
}

/// Read cached tool manifests, grouped by the server they are filed under.
pub fn server_tools(data: &[u8]) -> BTreeMap<String, Vec<Tool>> {
    let mut out: BTreeMap<String, Vec<Tool>> = BTreeMap::new();
    if data.len() as i64 > MAX_CONFIG_BYTES {
        return out;
    }
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&strip_jsonc(data)) else {
        return out;
    };
    let mut count = 0usize;
    walk_server_tools(&doc, "", 0, &mut count, &mut out);
    out
}

fn walk_server_tools(
    v: &serde_json::Value,
    key: &str,
    depth: usize,
    count: &mut usize,
    out: &mut BTreeMap<String, Vec<Tool>>,
) {
    if depth > 12 || *count > 10_000 {
        return;
    }
    match v {
        serde_json::Value::Object(m) => {
            if let Some(serde_json::Value::Array(arr)) = m.get("tools") {
                let mut server = key.to_string();
                if let Some(n) = m
                    .get("serverName")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    server = n.to_string();
                } else if let Some(n) = m
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    if !m.contains_key("inputSchema") {
                        server = n.to_string();
                    }
                }
                for e in arr {
                    if let Some(em) = e.as_object() {
                        if !em
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .is_empty()
                        {
                            out.entry(server.clone())
                                .or_default()
                                .push(Tool::from_map(em));
                            *count += 1;
                        }
                    }
                }
            } else if m.contains_key("inputSchema")
                && m.get("name")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty())
            {
                out.entry(key.to_string())
                    .or_default()
                    .push(Tool::from_map(m));
                *count += 1;
                return;
            }
            let mut keys: Vec<&String> = m.keys().filter(|k| k.as_str() != "tools").collect();
            keys.sort();
            for k in keys {
                walk_server_tools(&m[k], k, depth + 1, count, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for e in arr {
                walk_server_tools(e, key, depth + 1, count, out);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Continue dialects.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct ContinueServer {
    name: String,
    command: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    url: String,
    ty: String,
    uses: String,
    transport: Option<Box<ContinueServer>>,
}

fn parse_continue_json(
    inv: &mut Inventory,
    obj: &serde_json::Map<String, serde_json::Value>,
    host: &str,
    scope: &str,
    display: &str,
) {
    let mut list: Vec<ContinueServer> = Vec::new();
    if let Some(exp) = obj.get("experimental").and_then(|v| v.as_object()) {
        if let Some(arr) = exp
            .get("modelContextProtocolServers")
            .and_then(|v| v.as_array())
        {
            for e in arr {
                if let Some(m) = e.as_object() {
                    list.push(continue_from_map(m));
                }
            }
        }
    }
    if let Some(raw) = obj.get("mcpServers") {
        if let Some(arr) = raw.as_array() {
            for e in arr {
                if let Some(m) = e.as_object() {
                    list.push(continue_from_map(m));
                }
            }
        } else {
            add_server_map(inv, Some(raw), host, scope, display, "");
        }
    }
    for (i, cs) in list.into_iter().enumerate() {
        add_continue_server(inv, cs, i, host, scope, display);
    }
}

fn continue_from_map(m: &serde_json::Map<String, serde_json::Value>) -> ContinueServer {
    let mut cs = ContinueServer {
        name: m
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        command: m
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        args: m
            .get("args")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        env: str_map(m.get("env")),
        url: m
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        ty: m
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        uses: m
            .get("uses")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        transport: None,
    };
    if let Some(t) = m.get("transport").and_then(|v| v.as_object()) {
        cs.transport = Some(Box::new(continue_from_map(t)));
    }
    cs
}

fn add_continue_server(
    inv: &mut Inventory,
    cs: ContinueServer,
    i: usize,
    host: &str,
    scope: &str,
    display: &str,
) {
    let mut t = cs.clone();
    if let Some(tr) = cs.transport {
        t = *tr;
        if t.name.is_empty() {
            t.name = cs.name.clone();
        }
    }
    let name = if t.name.is_empty() {
        format!("server-{}", i + 1)
    } else {
        t.name.clone()
    };
    let mut s = Server {
        name,
        host: host.to_string(),
        scope: scope.to_string(),
        config_path: display.to_string(),
        command: t.command.clone(),
        args: t.args.clone(),
        url: t.url.clone(),
        transport: t.ty.to_ascii_lowercase(),
        ..Default::default()
    };
    let (keys, secret) = env_keys(&t.env);
    s.env_keys = keys;
    s.secret_env = secret;
    s.env_sha256 = env_hash(&t.env);
    enrich(&mut s, inv.mode == "live");
    if !t.uses.is_empty() && s.command.is_empty() && s.url.is_empty() {
        s.package = t.uses.clone();
        s.package_manager = "continue-hub".into();
        s.pinned = false;
    }
    inv.servers.push(s);
}

// --- Continue YAML subset ---

#[derive(Debug, Clone)]
struct YamlLine {
    indent: usize,
    text: String,
}

fn yaml_lines(s: &str) -> Vec<YamlLine> {
    let mut out = Vec::new();
    for raw in s.replace("\r\n", "\n").split('\n') {
        let line = strip_yaml_comment(raw);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        out.push(YamlLine {
            indent,
            text: trimmed.to_string(),
        });
    }
    out
}

fn strip_yaml_comment(s: &str) -> String {
    let mut q: Option<char> = None;
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        match q {
            Some(qc) => {
                if c == qc {
                    q = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    q = Some(c);
                } else if c == '#' && (i == 0 || chars[i - 1] == ' ' || chars[i - 1] == '\t') {
                    return chars[..i].iter().collect();
                }
            }
        }
    }
    s.to_string()
}

fn split_kv(s: &str) -> Option<(String, String)> {
    let i = s.find(':')?;
    if i == 0 {
        return None;
    }
    if i + 1 < s.len() && s.as_bytes()[i + 1] != b' ' && s.as_bytes()[i + 1] != b'\t' {
        let rest = &s[i + 1..];
        let j = rest.find(": ")?;
        return Some((
            s[..i].trim().to_string(),
            s[i + 1 + j + 1..].trim().to_string(),
        ));
    }
    Some((s[..i].trim().to_string(), s[i + 1..].trim().to_string()))
}

fn unquote(v: &str) -> String {
    let v = v.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        let inner = &v[1..v.len() - 1];
        if v.starts_with('"') {
            return inner
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
                .replace("\\n", "\n")
                .replace("\\t", "\t");
        }
        return inner.to_string();
    }
    v.to_string()
}

fn split_flow(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut q: Option<char> = None;
    let mut start = 0usize;
    for (i, c) in s.char_indices() {
        match q {
            Some(qc) => {
                if c == qc {
                    q = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    q = Some(c);
                } else if c == ',' {
                    out.push(s[start..i].to_string());
                    start = i + 1;
                }
            }
        }
    }
    out.push(s[start..].to_string());
    out
}

fn flow_list(s: &str) -> Vec<String> {
    let s = s.trim();
    if !s.starts_with('[') || !s.ends_with(']') {
        return vec![unquote(s)];
    }
    split_flow(&s[1..s.len() - 1])
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .map(|p| unquote(&p))
        .collect()
}

fn flow_map(s: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let s = s.trim();
    if !s.starts_with('{') || !s.ends_with('}') {
        return out;
    }
    for part in split_flow(&s[1..s.len() - 1]) {
        if let Some((k, v)) = split_kv(part.trim()) {
            out.insert(unquote(&k), unquote(&v));
        }
    }
    out
}

fn parse_continue_yaml(data: &[u8]) -> Result<(Vec<ContinueServer>, Vec<String>), String> {
    let lines = yaml_lines(&String::from_utf8_lossy(data));
    let start = lines.iter().position(|l| {
        l.indent == 0 && (l.text == "mcpServers:" || l.text.starts_with("mcpServers:"))
    });
    let Some(start) = start else {
        return Ok((Vec::new(), Vec::new()));
    };
    if let Some(rest) = lines[start].text.strip_prefix("mcpServers:").map(str::trim) {
        if !rest.is_empty() {
            if rest == "[]" {
                return Ok((Vec::new(), Vec::new()));
            }
            return Err("mcpServers: inline value not supported".into());
        }
    }
    let mut block: Vec<YamlLine> = Vec::new();
    for l in &lines[start + 1..] {
        if l.indent == 0 {
            break;
        }
        block.push(l.clone());
    }
    let mut items: Vec<Vec<YamlLine>> = Vec::new();
    let mut item_indent: Option<usize> = None;
    for l in block {
        if l.text.starts_with("- ") || l.text == "-" {
            if item_indent.is_none() {
                item_indent = Some(l.indent);
            }
            if Some(l.indent) == item_indent {
                let mut item = Vec::new();
                let rest = l.text.strip_prefix('-').unwrap_or("").trim().to_string();
                if !rest.is_empty() {
                    item.push(YamlLine {
                        indent: l.indent + 2,
                        text: rest,
                    });
                }
                items.push(item);
                continue;
            }
        }
        if items.is_empty() {
            return Ok((Vec::new(), vec!["mcpServers is not a list".into()]));
        }
        items.last_mut().unwrap().push(l);
    }
    let mut out = Vec::new();
    let mut problems = Vec::new();
    for (i, it) in items.into_iter().enumerate() {
        match yaml_server(&it) {
            Ok(cs) => out.push(cs),
            Err(e) => problems.push(format!("mcpServers[{i}]: {e}")),
        }
    }
    Ok((out, problems))
}

fn yaml_server(lines: &[YamlLine]) -> Result<ContinueServer, String> {
    if lines.is_empty() {
        return Err("empty item".into());
    }
    let base = lines[0].indent;
    let mut cs = ContinueServer::default();
    for (i, l) in lines.iter().enumerate() {
        if l.indent != base {
            continue;
        }
        let Some((key, val)) = split_kv(&l.text) else {
            return Err(format!(
                "line {:?} is not a key: value pair",
                &l.text[..l.text.len().min(40)]
            ));
        };
        let mut nested: Vec<&YamlLine> = Vec::new();
        for n in &lines[i + 1..] {
            if n.indent > base {
                nested.push(n);
            } else {
                break;
            }
        }
        match key.as_str() {
            "name" => cs.name = unquote(&val),
            "uses" => {
                cs.uses = unquote(&val);
                if cs.name.is_empty() {
                    cs.name = cs.uses.clone();
                }
            }
            "command" => cs.command = unquote(&val),
            "url" => cs.url = unquote(&val),
            "type" => cs.ty = unquote(&val),
            "args" => {
                if !val.is_empty() {
                    cs.args = flow_list(&val);
                } else {
                    for n in nested {
                        if n.text.starts_with("- ") || n.text == "-" {
                            cs.args
                                .push(unquote(n.text.strip_prefix('-').unwrap_or("").trim()));
                        }
                    }
                }
            }
            "env" => {
                cs.env = BTreeMap::new();
                if !val.is_empty() {
                    cs.env = flow_map(&val);
                } else {
                    for n in nested {
                        if let Some((k, v)) = split_kv(&n.text) {
                            cs.env.insert(unquote(&k), unquote(&v));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(cs)
}

// ---------------------------------------------------------------------------
// Codex TOML subset.
// ---------------------------------------------------------------------------

fn strip_toml_comment(line: &str) -> String {
    let mut in_str = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' if i == 0 || !line[..i].ends_with('\\') => in_str = !in_str,
            '#' if !in_str => return line[..i].to_string(),
            _ => {}
        }
    }
    line.to_string()
}

fn split_dotted(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    for c in s.chars() {
        match c {
            '"' => in_str = !in_str,
            '.' if !in_str => {
                parts.push(cur.trim().to_string());
                cur = String::new();
            }
            _ => cur.push(c),
        }
    }
    parts.push(cur.trim().to_string());
    parts
}

fn split_top_level(s: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    for (i, c) in s.char_indices() {
        if c == '"' && (i == 0 || !s[..i].ends_with('\\')) {
            in_str = !in_str;
        }
        if c == sep && !in_str {
            parts.push(cur.clone());
            cur.clear();
            continue;
        }
        cur.push(c);
    }
    parts.push(cur);
    parts
}

fn parse_string_array(v: &str) -> Vec<String> {
    let v = v.trim().trim_start_matches('[').trim_end_matches(']');
    split_top_level(v, ',')
        .into_iter()
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .map(|item| unquote(&item))
        .collect()
}

fn parse_inline_table(v: &str) -> BTreeMap<String, String> {
    let v = v.trim().trim_start_matches('{').trim_end_matches('}');
    let mut out = BTreeMap::new();
    for pair in split_top_level(v, ',') {
        if let Some((k, val)) = pair.split_once('=') {
            out.insert(unquote(k.trim()), unquote(val.trim()));
        }
    }
    out
}

fn parse_codex_toml(data: &[u8]) -> Result<Vec<Server>, String> {
    #[derive(Default)]
    struct Raw {
        kv: BTreeMap<String, String>,
        arr: BTreeMap<String, Vec<String>>,
        env: BTreeMap<String, String>,
        hdr: BTreeMap<String, String>,
    }
    let mut servers: BTreeMap<String, Raw> = BTreeMap::new();
    let mut cur_name = String::new();
    let mut cur_sub = String::new();
    let mut in_servers = false;
    for (n, raw_line) in String::from_utf8_lossy(data).split('\n').enumerate() {
        let line = strip_toml_comment(raw_line).trim().to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            let mut hdr = line
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_string();
            hdr = hdr
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_string();
            let parts = split_dotted(&hdr);
            if parts.len() >= 2 && parts[0] == "mcp_servers" {
                in_servers = true;
                cur_name = parts[1].clone();
                cur_sub = parts.get(2).cloned().unwrap_or_default();
                servers.entry(cur_name.clone()).or_default();
            } else {
                in_servers = false;
            }
            continue;
        }
        if !in_servers {
            continue;
        }
        let Some(eq) = line.find('=') else {
            return Err(format!("config.toml line {}: expected key = value", n + 1));
        };
        let key = unquote(line[..eq].trim());
        let val = line[eq + 1..].trim().to_string();
        let r = servers.entry(cur_name.clone()).or_default();
        match cur_sub.as_str() {
            "env" => {
                r.env.insert(key, unquote(&val));
                continue;
            }
            "http_headers" | "headers" => {
                r.hdr.insert(key, unquote(&val));
                continue;
            }
            _ => {}
        }
        if val.starts_with('[') {
            r.arr.insert(key, parse_string_array(&val));
        } else if val.starts_with('{') {
            let m = parse_inline_table(&val);
            if key == "env" {
                r.env.extend(m);
            } else if key == "http_headers" || key == "headers" {
                r.hdr.extend(m);
            }
        } else {
            r.kv.insert(key, unquote(&val));
        }
    }
    let mut out = Vec::new();
    for (name, r) in servers {
        let mut s = Server {
            name,
            command: r.kv.get("command").cloned().unwrap_or_default(),
            args: r.arr.get("args").cloned().unwrap_or_default(),
            url: r.kv.get("url").cloned().unwrap_or_default(),
            ..Default::default()
        };
        s.disabled =
            r.kv.get("enabled")
                .map(|v| v.eq_ignore_ascii_case("false"))
                .unwrap_or(false);
        let (keys, secret) = env_keys(&r.env);
        s.env_keys = keys;
        s.secret_env = secret;
        s.env_sha256 = env_hash(&r.env);
        s.header_keys = sorted_keys(&r.hdr);
        out.push(s);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Gateway.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayMap {
    #[serde(default = "default_ts")]
    pub timestamp: String,
    #[serde(default = "default_call_id")]
    pub call_id: String,
    #[serde(default = "default_tool")]
    pub tool: String,
    #[serde(default = "default_backend")]
    pub backend: String,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default = "default_latency")]
    pub latency_ms: String,
    #[serde(default = "default_actor")]
    pub actor: String,
    #[serde(default = "default_decision")]
    pub decision: String,
    #[serde(default = "default_error")]
    pub error: String,
}

fn default_ts() -> String {
    "ts".into()
}
fn default_call_id() -> String {
    "call_id".into()
}
fn default_tool() -> String {
    "tool".into()
}
fn default_backend() -> String {
    "backend".into()
}
fn default_status() -> String {
    "status".into()
}
fn default_latency() -> String {
    "latency_ms".into()
}
fn default_actor() -> String {
    "actor".into()
}
fn default_decision() -> String {
    "decision".into()
}
fn default_error() -> String {
    "error".into()
}

impl Default for GatewayMap {
    fn default() -> Self {
        GatewayMap {
            timestamp: default_ts(),
            call_id: default_call_id(),
            tool: default_tool(),
            backend: default_backend(),
            status: default_status(),
            latency_ms: default_latency(),
            actor: default_actor(),
            decision: default_decision(),
            error: default_error(),
        }
    }
}

pub fn default_gateway_map() -> GatewayMap {
    GatewayMap::default()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayRecord {
    #[serde(default)]
    pub time: Option<i64>,
    #[serde(default)]
    pub call_id: String,
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub backend: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub latency_ms: i64,
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub decision: String,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub line: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewaySummary {
    #[serde(default)]
    pub records: usize,
    #[serde(default)]
    pub backends: BTreeMap<String, usize>,
    #[serde(default)]
    pub denied: usize,
    #[serde(default)]
    pub errors: usize,
    #[serde(default, rename = "matched_with_transcript")]
    pub matched: usize,
    #[serde(default)]
    pub gateway_only: usize,
    #[serde(default, rename = "transcript_only")]
    pub agent_only: usize,
    #[serde(default)]
    pub p95_latency_ms: i64,
    #[serde(default)]
    pub unparsed: usize,
}

fn json_str(v: Option<&serde_json::Value>) -> String {
    match v {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else {
                n.to_string()
            }
        }
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
        None => String::new(),
    }
}

fn parse_time_value(v: Option<&serde_json::Value>) -> Option<i64> {
    match v {
        Some(serde_json::Value::String(s)) => parse_ts(s),
        Some(serde_json::Value::Number(n)) => {
            let f = n.as_f64()?;
            if f > 1e11 {
                Some((f / 1000.0) as i64)
            } else {
                Some(f as i64)
            }
        }
        _ => None,
    }
}

/// Load a JSONL gateway log with the given field map.
pub fn load_gateway_log(
    path: &Path,
    m: &GatewayMap,
) -> Result<(Vec<GatewayRecord>, usize), McpAuditError> {
    let text = fs::read_to_string(path)?;
    let mut out = Vec::new();
    let mut unparsed = 0usize;
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let raw = raw_line.trim();
        if raw.is_empty() {
            continue;
        }
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(raw) else {
            unparsed += 1;
            continue;
        };
        let get = |k: &str| doc.get(k);
        let mut r = GatewayRecord {
            line: line_no,
            ..Default::default()
        };
        r.time = parse_time_value(get(&m.timestamp));
        r.call_id = json_str(get(&m.call_id));
        r.tool = json_str(get(&m.tool));
        r.backend = json_str(get(&m.backend));
        r.status = json_str(get(&m.status));
        r.actor = json_str(get(&m.actor));
        r.decision = json_str(get(&m.decision)).to_ascii_lowercase();
        r.error = json_str(get(&m.error));
        if let Some(serde_json::Value::Number(n)) = get(&m.latency_ms) {
            r.latency_ms = n.as_i64().unwrap_or(0);
        } else if let Some(s) = get(&m.latency_ms).and_then(|v| v.as_str()) {
            r.latency_ms = s.parse().unwrap_or(0);
        }
        if r.tool.is_empty() && r.call_id.is_empty() {
            unparsed += 1;
            continue;
        }
        out.push(r);
    }
    Ok((out, unparsed))
}

struct McpCall {
    idx: usize,
    time: Option<i64>,
    tool: String,
}

fn gateway_calls(events: &[Event], gateway_servers: &[String]) -> Vec<McpCall> {
    let mut calls = Vec::new();
    for (i, ev) in events.iter().enumerate() {
        if ev.event_type != EVENT_TOOL_CALL {
            continue;
        }
        let is_mcp = ev.action.as_deref() == Some("mcp_call")
            || ev
                .mcp_server
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
            || ev
                .tool
                .as_deref()
                .map(|t| t.starts_with("mcp__"))
                .unwrap_or(false);
        if !is_mcp {
            continue;
        }
        if !gateway_servers.is_empty() {
            let srv = ev.mcp_server.as_deref().unwrap_or("");
            if !gateway_servers.iter().any(|g| g.eq_ignore_ascii_case(srv)) {
                continue;
            }
        }
        let mut tool = ev.mcp_tool.clone().unwrap_or_default();
        if tool.is_empty() {
            tool = ev.tool.clone().unwrap_or_default();
            if let Some(pos) = tool.rfind("__") {
                tool = tool[pos + 2..].to_string();
            }
        }
        calls.push(McpCall {
            idx: i,
            time: ev.timestamp.as_deref().and_then(parse_ts),
            tool,
        });
    }
    calls
}

fn match_gateway_with_ids(
    calls: &[McpCall],
    records: &[GatewayRecord],
    events: &[Event],
) -> Vec<i64> {
    let mut by_id: HashMap<String, usize> = HashMap::new();
    for c in calls {
        if let Some(id) = events[c.idx].tool_call_id.as_deref() {
            if !id.is_empty() {
                by_id.insert(id.to_string(), c.idx);
            }
        }
    }
    let mut out = vec![-1i64; records.len()];
    let mut matched_call = vec![false; calls.len()];
    for (ri, r) in records.iter().enumerate() {
        let mut idx: i64 = -1;
        if !r.call_id.is_empty() {
            if let Some(&ci) = by_id.get(&r.call_id) {
                // find call position for this event index
                if let Some(pos) = calls.iter().position(|c| c.idx == ci) {
                    idx = pos as i64;
                }
            }
        }
        if idx < 0 {
            if let Some(t) = r.time {
                let mut best: i64 = -1;
                let mut best_delta = i64::MAX;
                for (ci, c) in calls.iter().enumerate() {
                    if matched_call[ci] || c.time.is_none() || !c.tool.eq_ignore_ascii_case(&r.tool)
                    {
                        continue;
                    }
                    let d = (c.time.unwrap() - t).abs();
                    if d <= 2 && d < best_delta {
                        best = ci as i64;
                        best_delta = d;
                    }
                }
                idx = best;
            }
        }
        if idx >= 0 {
            matched_call[idx as usize] = true;
        }
        out[ri] = idx;
    }
    out
}

/// Correlate gateway records against transcript MCP calls.
pub fn correlate_gateway(
    events: &[Event],
    records: &[GatewayRecord],
    gateway_servers: &[String],
    error_threshold: i32,
) -> (GatewaySummary, Vec<Finding>) {
    let threshold = if error_threshold <= 0 {
        3
    } else {
        error_threshold
    };
    let mut sum = GatewaySummary {
        backends: BTreeMap::new(),
        ..Default::default()
    };
    sum.records = records.len();
    let calls = gateway_calls(events, gateway_servers);
    let match_idx = match_gateway_with_ids(&calls, records, events);
    let mut matched_call = vec![false; calls.len()];
    let mut latencies: Vec<i64> = Vec::new();
    let mut errors_by_backend: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings = Vec::new();
    for (ri, r) in records.iter().enumerate() {
        if !r.backend.is_empty() {
            *sum.backends.entry(r.backend.clone()).or_default() += 1;
        }
        if r.latency_ms > 0 {
            latencies.push(r.latency_ms);
        }
        if matches!(
            r.decision.as_str(),
            "deny" | "denied" | "blocked" | "reject" | "rejected"
        ) {
            sum.denied += 1;
            findings.push(Finding {
                rule_id: "MCP_GATEWAY_DENIED_CALL".into(),
                severity: "MEDIUM".into(),
                title: "MCP Call Denied by Gateway Policy".into(),
                description: format!("Gateway refused tool {:?} (backend {:?}, actor {:?}) at {}. The agent attempted something policy forbids; check whether it retried or routed around.", r.tool, r.backend, r.actor, r.time.map(rfc3339).unwrap_or_default()),
                evidence_refs: vec![format!("gateway-log:{}", r.line)],
                status: STATE_OBSERVED.into(),
                endpoint_corroboration: STATE_OBSERVED.into(),
                mitre_attack: Some("T1548".into()),
                false_positive_notes: Some("Policy tuning produces denials of benign calls; frequency and target matter.".into()),
                ..Default::default()
            });
        }
        let is_err = !r.error.is_empty()
            || r.status.starts_with('5')
            || r.status.eq_ignore_ascii_case("error")
            || r.status.eq_ignore_ascii_case("timeout");
        if is_err {
            sum.errors += 1;
            *errors_by_backend.entry(r.backend.clone()).or_default() += 1;
        }
        if let Some(ci) = match_idx[ri]
            .checked_sub(0)
            .filter(|&v| v >= 0)
            .map(|v| v as usize)
        {
            matched_call[ci] = true;
            sum.matched += 1;
            continue;
        }
        sum.gateway_only += 1;
        if (r.decision.is_empty() || r.decision == "allow" || r.decision == "allowed") && !is_err {
            findings.push(Finding {
                rule_id: "MCP_GATEWAY_UNLOGGED_CALL".into(),
                severity: "HIGH".into(),
                title: "Gateway Saw an MCP Call the Transcript Does Not Contain".into(),
                description: format!("Gateway served tool {:?} (backend {:?}, actor {:?}) at {} with no matching tool call in the collected transcripts. Either the transcript was edited/truncated, the call came from an uncollected session or host, or a tool invoked the gateway outside the agent's logging.", r.tool, r.backend, r.actor, r.time.map(rfc3339).unwrap_or_default()),
                evidence_refs: vec![format!("gateway-log:{}", r.line)],
                status: STATE_OBSERVED.into(),
                endpoint_corroboration: STATE_OBSERVED.into(),
                mitre_attack: Some("T1070".into()),
                false_positive_notes: Some("Clock skew beyond ±2 s, or sessions not collected; widen collection before concluding tampering.".into()),
                ..Default::default()
            });
        }
    }
    for (i, c) in calls.iter().enumerate() {
        if matched_call[i] {
            continue;
        }
        sum.agent_only += 1;
        let ev = &events[c.idx];
        findings.push(Finding {
            rule_id: "MCP_GATEWAY_CONTRADICTED_CALL".into(),
            severity: "HIGH".into(),
            title: "Transcript MCP Call Never Reached the Gateway".into(),
            description: format!("Transcript records a call to tool {:?} via server {:?} at {}, but the gateway log has no corresponding request. The agent may have bypassed the gateway (direct server, local stdio copy) or the transcript entry is fabricated.", c.tool, ev.mcp_server.as_deref().unwrap_or(""), ev.timestamp.as_deref().unwrap_or("")),
            session_id: ev.session_id.clone(),
            agent_id: ev.agent_id.clone(),
            evidence_refs: vec![format!("{}:{} (artifact {}, offset {})", ev.source_logical_path.as_deref().unwrap_or(""), ev.source_line, short(&ev.source_artifact), ev.source_offset)],
            status: STATE_CONTRADICTED.into(),
            endpoint_corroboration: STATE_CONTRADICTED.into(),
            mitre_attack: Some("T1685".into()),
            false_positive_notes: Some("Gateway log window shorter than the session, or a server legitimately not routed through the gateway (use --gateway-server).".into()),
            ..Default::default()
        });
    }
    for (b, n) in &errors_by_backend {
        if *n as i32 >= threshold {
            findings.push(Finding {
                rule_id: "MCP_GATEWAY_BACKEND_ERRORS".into(),
                severity: "LOW".into(),
                title: "MCP Backend Failing Behind the Gateway".into(),
                description: format!("Backend {:?} returned {} error/timeout responses in the log window. Agents retry failed tools and often fall back to riskier alternatives (shell, direct network).", b, n),
                evidence_refs: vec![format!("gateway-log (backend {b})")],
                status: STATE_OBSERVED.into(),
                endpoint_corroboration: STATE_OBSERVED.into(),
                false_positive_notes: Some("Transient outages; correlate with agent behavior after the failures.".into()),
                ..Default::default()
            });
        }
    }
    if !latencies.is_empty() {
        latencies.sort_unstable();
        let idx = (latencies.len() * 95)
            .div_ceil(100)
            .saturating_sub(1)
            .min(latencies.len() - 1);
        sum.p95_latency_ms = latencies[idx];
    }
    (sum, findings)
}

// --- Gateway definitions (initialize / tools-list) ---

#[derive(Debug, Clone, Default)]
struct GatewayDef {
    time: Option<i64>,
    version: String,
    tools: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Default)]
pub struct GatewayDefs {
    by_backend: BTreeMap<String, Vec<GatewayDef>>,
}

impl GatewayDefs {
    pub fn backends(&self) -> usize {
        self.by_backend.len()
    }
    fn lookup(
        &self,
        backend: &str,
        t: Option<i64>,
        pick: impl Fn(&GatewayDef) -> Option<String>,
    ) -> String {
        let Some(list) = self.by_backend.get(backend) else {
            return String::new();
        };
        if let Some(t) = t {
            let mut found = false;
            let mut best = String::new();
            for def in list {
                if def.time.is_none() || def.time.unwrap() > t {
                    continue;
                }
                if let Some(v) = pick(def) {
                    found = true;
                    best = v;
                }
            }
            if found {
                return best;
            }
        }
        let mut best = String::new();
        let mut seen = false;
        for def in list {
            if def.time.is_some() {
                continue;
            }
            let Some(v) = pick(def) else { continue };
            if seen && best != v {
                return String::new();
            }
            best = v;
            seen = true;
        }
        best
    }
    fn backend_for(&self, server: &str) -> String {
        if server.is_empty() {
            return String::new();
        }
        if self.by_backend.contains_key(server) {
            return server.to_string();
        }
        for b in self.by_backend.keys() {
            if b.eq_ignore_ascii_case(server) {
                return b.clone();
            }
        }
        String::new()
    }
}

pub fn load_gateway_defs(path: &Path, m: &GatewayMap) -> Result<GatewayDefs, McpAuditError> {
    let text = fs::read_to_string(path)?;
    let mut defs = GatewayDefs::default();
    for raw_line in text.lines() {
        let raw = raw_line.trim();
        if raw.is_empty() {
            continue;
        }
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(raw) else {
            continue;
        };
        let mut result: Option<&serde_json::Value> = doc.get("result");
        if result.is_none() {
            result = doc.get("response").and_then(|r| r.get("result"));
        }
        let Some(result) = result else { continue };
        let mut def = GatewayDef {
            time: parse_time_value(doc.get(&m.timestamp)),
            ..Default::default()
        };
        if let Some(si) = result.get("serverInfo") {
            def.version = server_version(&serde_json::to_vec(si).unwrap_or_default());
        }
        if let Some(tools) = result.get("tools").and_then(|v| v.as_array()) {
            let mut map = BTreeMap::new();
            for t in tools.iter().take(1024) {
                let Some(tm) = t.as_object() else { continue };
                let Some(name) = tm
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let d = tool_def_digest(tm);
                if !d.is_empty() {
                    map.insert(name.to_string(), d);
                }
            }
            def.tools = Some(map);
        }
        if def.version.is_empty() && def.tools.is_none() {
            continue;
        }
        let backend = json_str(doc.get(&m.backend));
        let entry = defs.by_backend.entry(backend).or_default();
        if entry.len() >= 4096 {
            continue;
        }
        entry.push(def);
    }
    for list in defs.by_backend.values_mut() {
        list.sort_by_key(|d| d.time.unwrap_or(i64::MIN));
    }
    Ok(defs)
}

fn gateway_approval(decision: &str) -> &str {
    match decision {
        "allow" | "allowed" | "permit" | "permitted" => "auto_approved",
        "deny" | "denied" | "blocked" | "block" | "reject" | "rejected" => "denied",
        _ => "",
    }
}

/// Annotate transcript MCP calls with gateway evidence. Returns how many
/// events changed.
pub fn annotate_gateway(
    events: &mut [Event],
    records: &[GatewayRecord],
    defs: &GatewayDefs,
    gateway_servers: &[String],
) -> usize {
    let calls = gateway_calls(events, gateway_servers);
    let match_idx = match_gateway_with_ids(&calls, records, events);
    let mut rec_for: Vec<Option<usize>> = vec![None; calls.len()];
    for (ri, &ci) in match_idx.iter().enumerate() {
        if ci >= 0 {
            let pos = ci as usize;
            if rec_for[pos].is_none() {
                rec_for[pos] = Some(ri);
            }
        }
    }
    let mut changed = 0usize;
    for (ci, c) in calls.iter().enumerate() {
        let ev = &mut events[c.idx];
        let before = (
            ev.approval_state.clone(),
            ev.mcp_server_version.clone(),
            ev.tool_def_digest.clone(),
        );
        let mut backend = String::new();
        let mut t = c.time;
        if let Some(ri) = rec_for[ci] {
            let r = &records[ri];
            backend = r.backend.clone();
            if t.is_none() {
                t = r.time;
            }
            match gateway_approval(&r.decision) {
                "denied" => ev.approval_state = Some("denied".into()),
                a if !a.is_empty() && ev.approval_state.is_none() => {
                    ev.approval_state = Some(a.into())
                }
                _ => {}
            }
        }
        if defs.backends() > 0 {
            if backend.is_empty() || !defs.by_backend.contains_key(&backend) {
                backend = defs.backend_for(ev.mcp_server.as_deref().unwrap_or(""));
            }
            if !backend.is_empty() {
                if ev.mcp_server_version.is_none() {
                    let v = defs.lookup(&backend, t, |d| {
                        if d.version.is_empty() {
                            None
                        } else {
                            Some(d.version.clone())
                        }
                    });
                    if !v.is_empty() {
                        ev.mcp_server_version = Some(v);
                    }
                }
                if ev.tool_def_digest.is_none() {
                    let tool = c.tool.clone();
                    let d = defs.lookup(&backend, t, |d| {
                        d.tools.as_ref().and_then(|m| m.get(&tool).cloned())
                    });
                    if !d.is_empty() {
                        ev.tool_def_digest = Some(d);
                    }
                }
            }
        }
        if (
            ev.approval_state.clone(),
            ev.mcp_server_version.clone(),
            ev.tool_def_digest.clone(),
        ) != before
        {
            changed += 1;
        }
    }
    changed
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

    #[test]
    fn enrich_pins_npx_package() {
        let mut inv = Inventory::default();
        parse_into(&mut inv, "claude-code", "user", ".claude.json", "", Format::McpServers,
            br#"{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@1.2.3"]}}}"#);
        assert_eq!(inv.servers.len(), 1);
        assert_eq!(
            inv.servers[0].package,
            "@modelcontextprotocol/server-filesystem@1.2.3"
        );
        assert!(inv.servers[0].pinned);
        assert_eq!(inv.servers[0].transport, "stdio");
    }

    #[test]
    fn unpinned_and_http_findings() {
        let mut inv = Inventory::default();
        parse_into(&mut inv, "claude-code", "user", ".claude.json", "", Format::McpServers,
            br#"{"mcpServers":{"web":{"url":"http://example.com/sse"},"fs":{"command":"npx","args":["-y","fs"]}}}"#);
        let f = evaluate(&inv);
        assert!(f.iter().any(|x| x.rule_id == "INSECURE_MCP_TRANSPORT"));
        assert!(f.iter().any(|x| x.rule_id == "UNPINNED_MCP_PACKAGE"));
    }

    #[test]
    fn baseline_round_trip_and_compare() {
        let mut inv = Inventory::default();
        parse_into(
            &mut inv,
            "claude-code",
            "user",
            ".claude.json",
            "",
            Format::McpServers,
            br#"{"mcpServers":{"fs":{"command":"npx","args":["-y","pkg@1.2.3"]}}}"#,
        );
        let dir = std::env::temp_dir().join(format!("mcpaudit-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("baseline.json");
        write_baseline(&inv, &path).unwrap();
        let loaded = load_baseline(&path).unwrap();
        assert_eq!(loaded.servers.len(), 1);
        let mut inv2 = inv.clone();
        inv2.servers[0].args = vec!["-y".into(), "pkg@2.0.0".into()];
        let f = compare(&inv2, &loaded);
        assert!(f.iter().any(|x| x.rule_id == "MCP_SERVER_CHANGED"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gateway_correlate_matches_by_id() {
        let ev = Event {
            event_type: EVENT_TOOL_CALL.into(),
            mcp_server: Some("docs".into()),
            mcp_tool: Some("search".into()),
            tool_call_id: Some("t1".into()),
            timestamp: Some("2026-09-20T10:00:00Z".into()),
            ..Default::default()
        };
        let rec = GatewayRecord {
            time: Some(1_792_000_000),
            call_id: "t1".into(),
            tool: "search".into(),
            backend: "docs".into(),
            decision: "allow".into(),
            line: 1,
            ..Default::default()
        };
        let (sum, findings) = correlate_gateway(&[ev], &[rec], &[], 3);
        assert_eq!(sum.matched, 1);
        assert!(findings.is_empty());
    }

    #[test]
    fn typosquat_detects_scope_swap() {
        assert_eq!(
            typosquat_of("@modelcontextprotoco1/server-github"),
            "@modelcontextprotocol/server-github"
        );
        assert_eq!(typosquat_of("@modelcontextprotocol/server-github"), "");
    }

    #[test]
    fn strip_jsonc_removes_comments() {
        let out = strip_jsonc(
            br#"{"a":1, // hi
"b":2,}"#,
        );
        assert!(String::from_utf8_lossy(&out).contains("\"b\":2"));
        assert!(!String::from_utf8_lossy(&out).contains("hi"));
    }

    #[test]
    fn parse_artifact_classifies() {
        let inv = parse_artifact(
            ".mcp.json",
            br#"{"mcpServers":{"x":{"command":"npx","args":["-y","x@1.0.0"]}}}"#,
        )
        .unwrap();
        assert_eq!(inv.servers.len(), 1);
        assert_eq!(inv.servers[0].scope, "project");
        assert!(parse_artifact("README.md", b"hi").is_none());
    }
}
