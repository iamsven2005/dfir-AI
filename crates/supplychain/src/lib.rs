//! Supply-chain reconstruction: components an agent loads on its own,
//! where each came from, how its hash changed, and the path from a
//! component to invocations and follow-on commands.
//!
//! Port of `.upstream/internal/supplychain`. The full Go build reads
//! extinv/mcpaudit inventories, sealed-package history and raw transcript
//! lines; this port builds from the inputs it is given (events, findings,
//! MCP inventory, MCP baselines, rounds) and degrades with notes when a
//! piece is absent.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, UNIX_EPOCH};

use agentdfir_mcpaudit::{
    Baseline as McpBaseline_, Inventory as McpInventory, Server as McpServer,
};
use agentdfir_schema::{Event, Finding, EVENT_TOOL_CALL, STATE_OBSERVED, STATE_UNKNOWN};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEMA: &str = "agentdfir.supplychain/1";
pub const FILE: &str = "supplychain.json";

pub const VERIFIED: &str = "verified";
pub const INFERRED: &str = "inferred";

pub const KIND_SKILL: &str = "skill";
pub const KIND_SUBAGENT: &str = "subagent";
pub const KIND_COMMAND: &str = "slash_command";
pub const KIND_PLUGIN: &str = "plugin";
pub const KIND_MARKETPLACE: &str = "marketplace";
pub const KIND_HOOK: &str = "hook";
pub const KIND_MCP: &str = "mcp_server";
pub const KIND_EXTENSION: &str = "ide_extension";
pub const KIND_INSTRUCTION: &str = "instruction_file";
pub const KIND_AGENT_SETTING: &str = "agent_settings";

pub const TIME_INSTALL: &str = "install_manifest";
pub const TIME_MTIME: &str = "file_mtime";
pub const TIME_LOG: &str = "log_record";
pub const TIME_COLLECTION: &str = "collection";

// ---------------------------------------------------------------------------
// Pre-existing API, kept.
// ---------------------------------------------------------------------------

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
                    sha256: hex_encode(&hasher.finalize()),
                    ..Default::default()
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

fn sha_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_encode(&h.finalize())
}

fn sha_str(s: &str) -> String {
    sha_hex(s.as_bytes())
}

// ---------------------------------------------------------------------------
// Types.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    #[serde(default)]
    pub ty: String,
    #[serde(default)]
    pub trust: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub marketplace: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub git_remote: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub git_commit: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local_path: String,
    #[serde(default)]
    pub basis: String,
}

impl Origin {
    pub fn untrusted(&self) -> bool {
        matches!(
            self.trust.as_str(),
            "third_party" | "unregistered" | "repository"
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamp {
    pub time: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ref_: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub sha256: String,
    pub source: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rounds: Vec<i32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mtime: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub label: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub round: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub time: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub time_source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ref_: String,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drift {
    pub kind: String,
    pub component: String,
    pub subject: String,
    pub from: Snapshot,
    pub to: Snapshot,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        rename = "permission_expansion"
    )]
    pub expansion: Vec<String>,
    pub class: String,
    pub basis: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ref {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub artifact_id: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        rename = "logical_path"
    )]
    pub path: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub line: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub offset: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        rename = "telemetry_ref"
    )]
    pub external: String,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relation {
    pub from: String,
    pub to: String,
    pub ty: String,
    pub class: String,
    pub basis: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub time: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub confidence: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default)]
    pub refs: Vec<Ref>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relations {
    #[serde(default)]
    pub verified: Vec<Relation>,
    #[serde(default)]
    pub inferred: Vec<Relation>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub id: String,
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent: String,
    pub origin: Origin,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hash_basis: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<Version>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub observed: bool,
    #[serde(default)]
    pub invocations: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "flagged_by")]
    pub flags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    /// Package version, for `package.json` inventory entries.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundInfo {
    pub round: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub started_utc: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub completed_utc: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reuse {
    pub component: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cases: Vec<CaseSeen>,
    pub class: String,
    pub basis: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "flagged_by")]
    pub flagged: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseSeen {
    pub label: String,
    pub case_id: String,
    pub host: String,
    pub component: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub unverified: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub time: String,
    pub time_source: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub component: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub class: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ref_: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    pub case_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub since: String,
    pub window: String,
    #[serde(default)]
    pub rounds: Vec<RoundInfo>,
    #[serde(default)]
    pub components: Vec<Component>,
    #[serde(default)]
    pub drift: Vec<Drift>,
    pub relations: Relations,
    #[serde(default)]
    pub reuse: Vec<Reuse>,
    #[serde(default)]
    pub timeline: Vec<TimelineEntry>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub omitted: BTreeMap<String, usize>,
    #[serde(default)]
    pub unsupported: Vec<String>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub limits: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpBaseline {
    pub label: String,
    pub baseline: Option<McpBaseline_>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Input {
    pub case_id: String,
    pub host: String,
    pub rounds: Vec<RoundInfo>,
    pub events: Vec<Event>,
    pub findings: Vec<Finding>,
    pub mcp: Option<McpInventory>,
    pub mcp_baselines: Vec<McpBaseline>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub window_secs: i64,
    pub max_raw_reads: usize,
    pub max_relations: usize,
    pub max_timeline: usize,
    pub max_follow: usize,
}

impl Options {
    fn defaults(&mut self) {
        if self.window_secs <= 0 {
            self.window_secs = 600;
        }
        if self.max_raw_reads == 0 {
            self.max_raw_reads = 20_000;
        }
        if self.max_relations == 0 {
            self.max_relations = 20_000;
        }
        if self.max_timeline == 0 {
            self.max_timeline = 5000;
        }
        if self.max_follow == 0 {
            self.max_follow = 5;
        }
    }
}

// ---------------------------------------------------------------------------
// Time helpers (epoch seconds).
// ---------------------------------------------------------------------------

pub fn parse_ts(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<f64>() {
        return Some(n as i64);
    }
    if let Some(secs) = agentdfir_ioc::parse_rfc3339(s) {
        return Some(secs);
    }
    let norm = s.replace(' ', "T");
    agentdfir_ioc::parse_rfc3339(&format!("{norm}Z"))
}

pub fn rfc3339(secs: i64) -> String {
    agentdfir_ioc::format_rfc3339(UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64))
}

fn short(s: &str) -> &str {
    if s.len() > 12 {
        &s[..12]
    } else {
        s
    }
}

fn trim(s: &str, n: usize) -> String {
    let s: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.len() > n {
        let mut out: String = s.chars().take(n).collect();
        out.push('…');
        out
    } else {
        s
    }
}

fn append_uniq(mut l: Vec<String>, v: String) -> Vec<String> {
    if !l.contains(&v) {
        l.push(v);
    }
    l
}

fn norm_path(p: &str) -> String {
    p.replace('\\', "/")
}

fn event_ref(ev: &Event) -> Ref {
    Ref {
        artifact_id: ev.source_artifact.clone(),
        path: ev.source_logical_path.clone().unwrap_or_default(),
        line: ev.source_line,
        offset: ev.source_offset,
        event_id: ev.event_id.clone(),
        ..Default::default()
    }
}

fn ref_string(r: &Ref) -> String {
    let mut s = r.path.clone();
    if r.line > 0 {
        s = format!("{s}:{}", r.line);
    }
    if !r.artifact_id.is_empty() {
        s += &format!(" (artifact {})", short(&r.artifact_id));
    }
    if s.is_empty() {
        s = r.external.clone();
    }
    s
}

fn safe_url(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    let (prefix, rest) = if let Some(i) = raw.find('+') {
        if i > 0 && raw[i + 1..].contains("://") {
            (&raw[..=i], &raw[i + 1..])
        } else {
            ("", raw)
        }
    } else {
        ("", raw)
    };
    if let Some(scheme_end) = rest.find("://") {
        let authority = &rest[scheme_end + 3..];
        let end = authority.find(['/', '?', '#']).unwrap_or(authority.len());
        let auth = &authority[..end];
        let tail = &authority[end..];
        let hostport = match auth.rfind('@') {
            Some(at) => &auth[at + 1..],
            None => auth,
        };
        let mut out = format!("{prefix}{}{hostport}{tail}", &rest[..scheme_end + 3]);
        // Redact query values.
        if let Some(qpos) = out.find('?') {
            let (head, query) = out.split_at(qpos);
            let mut parts = Vec::new();
            for pair in query[1..].split('&') {
                if let Some((k, _)) = pair.split_once('=') {
                    parts.push(format!("{k}=%3Credacted%3E"));
                } else if !pair.is_empty() {
                    parts.push(pair.to_string());
                }
            }
            out = format!("{head}?{}", parts.join("&"));
        }
        return agentdfir_detect::mask_secrets(&out);
    }
    // scp-style: drop user:secret@ prefix, keep bare git@.
    let stripped = if let Some(at) = rest.find('@') {
        let before = &rest[..at];
        if before.contains(':') && !before.contains('/') {
            &rest[at + 1..]
        } else {
            rest
        }
    } else {
        rest
    };
    agentdfir_detect::mask_secrets(&format!("{prefix}{stripped}"))
}

fn split_pkg_version(p: &str) -> (String, String) {
    if let Some(i) = p.find("==") {
        if i > 0 {
            return (p[..i].to_string(), p[i + 2..].to_string());
        }
    }
    if let Some(i) = p.rfind('@') {
        if i > 0 {
            return (p[..i].to_string(), p[i + 1..].to_string());
        }
    }
    (p.to_string(), String::new())
}

fn def_hash(s: &McpServer) -> String {
    sha_str(&format!(
        "{}\0{}\0{}\0{}",
        s.identity(),
        s.env_sha256,
        s.resolved_sha256,
        s.header_keys.join(",")
    ))
}

fn origin_text(o: &Origin) -> String {
    let mut parts = vec![o.ty.clone()];
    for v in [
        &o.marketplace,
        &o.location,
        &o.package,
        &o.git_remote,
        &o.url,
    ] {
        if !v.is_empty() {
            parts.push(v.clone());
        }
    }
    parts.join(" ")
}

// ---------------------------------------------------------------------------
// Builder.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Invocation {
    comp: String,
    class: String,
    basis: String,
    kind: String,
    ev_idx: usize,
    time: Option<i64>,
    label: String,
}

struct Builder {
    input: Input,
    opts: Options,
    rep: Report,
    by_id: HashMap<String, usize>,
    invs: Vec<Invocation>,
}

impl Builder {
    fn note(&mut self, msg: String) {
        self.rep.notes.push(msg);
    }

    fn add(&mut self, c: Component) -> usize {
        if let Some(&i) = self.by_id.get(&c.id) {
            return i;
        }
        let i = self.rep.components.len();
        self.by_id.insert(c.id.clone(), i);
        self.rep.components.push(c);
        i
    }

    fn comp(&self, id: &str) -> Option<&Component> {
        self.by_id.get(id).map(|&i| &self.rep.components[i])
    }

    fn comp_mut(&mut self, id: &str) -> Option<&mut Component> {
        self.by_id.get(id).map(|&i| &mut self.rep.components[i])
    }

    fn relate(&mut self, r: Relation) {
        let r = Relation {
            refs: if r.refs.is_empty() {
                Vec::new()
            } else {
                r.refs
            },
            ..r
        };
        if r.class == VERIFIED {
            if self.rep.relations.verified.len() >= self.opts.max_relations {
                *self
                    .rep
                    .omitted
                    .entry("verified_relations".into())
                    .or_default() += 1;
                return;
            }
            self.rep.relations.verified.push(r);
        } else {
            let r = Relation {
                class: INFERRED.into(),
                ..r
            };
            if self.rep.relations.inferred.len() >= self.opts.max_relations {
                *self
                    .rep
                    .omitted
                    .entry("inferred_relations".into())
                    .or_default() += 1;
                return;
            }
            self.rep.relations.inferred.push(r);
        }
    }

    fn timeline(&mut self, mut e: TimelineEntry) {
        if e.time.is_empty() {
            return;
        }
        if let Some(t) = parse_ts(&e.time) {
            e.time = rfc3339(t);
        } else {
            e.text = format!("(unparseable time in evidence) {}", e.text);
            e.time = "unparseable".into();
            e.time_source = format!("{}:unparseable", e.time_source);
        }
        self.rep.timeline.push(e);
    }

    fn mcp_component(&mut self, s: &McpServer) {
        let mut o = Origin {
            ty: "local".into(),
            trust: "local".into(),
            basis: format!("MCP configuration {}", s.config_path),
            ..Default::default()
        };
        if s.package.contains("git+") || s.package.starts_with("github:") {
            o.ty = "git".into();
            o.trust = "third_party".into();
            o.package = safe_url(&s.package);
            o.git_remote = safe_url(s.package.strip_prefix("git+").unwrap_or(&s.package));
        } else if !s.package.is_empty() {
            o.ty = if matches!(s.package_manager.as_str(), "uvx" | "pipx") {
                "pypi".into()
            } else {
                "npm".into()
            };
            o.trust = "registry".into();
            let (name, ver) = split_pkg_version(&s.package);
            o.package = name;
            o.version = ver;
        } else if !s.url.is_empty() {
            o.ty = "url".into();
            o.trust = "remote".into();
            o.url = safe_url(&s.url);
        } else if !s.command.is_empty() {
            o.local_path = s.command.clone();
        } else {
            o.ty = "unknown".into();
            o.trust = "unknown".into();
        }
        let c = Component {
            id: format!("mcp_server:{}", s.key()),
            kind: KIND_MCP.into(),
            name: s.name.clone(),
            host: s.host.clone(),
            origin: o,
            paths: vec![norm_path(&s.config_path)],
            sha256: def_hash(s),
            hash_basis: "server definition (command/args or URL, env fingerprint, header names, resolved binary)".into(),
            tools: s.tools.iter().map(|t| t.name.clone()).collect(),
            ..Default::default()
        };
        if !c.paths[0].is_empty() {
            // keep as-is
        }
        self.add(c);
    }

    fn observed(&mut self, kind: &str, name: &str, host: &str, why: &str) -> String {
        let id = format!("{kind}:observed:{name}");
        if self.comp(&id).is_none() {
            self.add(Component {
                id: id.clone(),
                kind: kind.into(),
                name: name.to_string(),
                host: host.to_string(),
                observed: true,
                origin: Origin {
                    ty: "unknown".into(),
                    trust: "unknown".into(),
                    basis: why.to_string(),
                    ..Default::default()
                },
                ..Default::default()
            });
        }
        id
    }

    fn invoke(&mut self, ids: &[String], kind: &str, ev_idx: usize, basis: String, label: String) {
        let class = if ids.len() > 1 { INFERRED } else { VERIFIED };
        let basis = if ids.len() > 1 {
            format!(
                "{basis}; {} components share the name, so which one ran is a name match only",
                ids.len()
            )
        } else {
            basis
        };
        let ev = self.input.events[ev_idx].clone();
        let time = ev.timestamp.as_deref().and_then(parse_ts);
        for id in ids {
            self.invs.push(Invocation {
                comp: id.clone(),
                class: class.to_string(),
                basis: basis.clone(),
                kind: kind.to_string(),
                ev_idx,
                time,
                label: label.clone(),
            });
            if class == VERIFIED {
                if let Some(c) = self.comp_mut(id) {
                    c.invocations += 1;
                    if !ev.session_id.as_deref().unwrap_or("").is_empty() {
                        c.sessions = append_uniq(
                            std::mem::take(&mut c.sessions),
                            ev.session_id.clone().unwrap_or_default(),
                        );
                    }
                    if let Some(t) = time {
                        let stamp = Stamp {
                            time: rfc3339(t),
                            source: TIME_LOG.into(),
                            detail: "invocation recorded in a transcript".into(),
                            ref_: ref_string(&event_ref(&ev)),
                        };
                        if c.first_seen.is_none() {
                            c.first_seen = Some(stamp.clone());
                        }
                        c.last_seen = Some(stamp);
                    }
                }
            }
            self.relate(Relation {
                from: id.clone(),
                to: format!("event:{}", ev.event_id),
                ty: "invoked".into(),
                class: class.to_string(),
                basis: basis.clone(),
                time: ev.timestamp.clone().unwrap_or_default(),
                session: ev.session_id.clone().unwrap_or_default(),
                label: label.clone(),
                refs: vec![event_ref(&ev)],
                ..Default::default()
            });
            self.timeline(TimelineEntry {
                time: ev.timestamp.clone().unwrap_or_default(),
                time_source: TIME_LOG.into(),
                kind: "invocation".into(),
                component: id.clone(),
                class: class.to_string(),
                session: ev.session_id.clone().unwrap_or_default(),
                text: format!("{} invoked ({kind})", label),
                ref_: ref_string(&event_ref(&ev)),
            });
        }
    }

    fn invocations(&mut self) {
        let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
        let mut mcp_by_name: HashMap<String, Vec<String>> = HashMap::new();
        for c in self.rep.components.clone() {
            match c.kind.as_str() {
                KIND_SKILL | KIND_COMMAND | KIND_SUBAGENT => {
                    by_name
                        .entry(c.name.clone())
                        .or_default()
                        .push(c.id.clone());
                }
                KIND_MCP => {
                    mcp_by_name
                        .entry(c.name.clone())
                        .or_default()
                        .push(c.id.clone());
                }
                _ => {}
            }
        }
        for idx in 0..self.input.events.len() {
            let e = &self.input.events[idx];
            if e.event_type != EVENT_TOOL_CALL {
                continue;
            }
            let srv = e.mcp_server.clone().filter(|s| !s.is_empty());
            let tool = e.tool.clone();
            let mcp_tool = e.mcp_tool.clone();
            let command = e.command.clone();
            let product = e.product.clone().unwrap_or_default();
            let tool_call_id = e.tool_call_id.clone().unwrap_or_default();
            if let Some(srv) = srv {
                let mut ids = mcp_by_name.get(&srv).cloned().unwrap_or_default();
                if ids.is_empty() {
                    let id = self.observed(KIND_MCP, &srv, &product, "server named by a recorded tool call; no configuration for it was collected");
                    ids = vec![id.clone()];
                    mcp_by_name.insert(srv.clone(), ids.clone());
                }
                let label = format!("{srv}/{}", mcp_tool.as_deref().unwrap_or(""));
                self.invoke(
                    &ids,
                    "mcp_tool_call",
                    idx,
                    format!(
                        "tool call {tool_call_id} names server {srv} (tool {})",
                        mcp_tool.as_deref().unwrap_or("")
                    ),
                    label,
                );
            } else if matches!(tool.as_deref(), Some("Skill") | Some("SlashCommand")) {
                let name = command.filter(|s| !s.is_empty()).or(tool.clone());
                let Some(name) = name else { continue };
                let mut ids = by_name.get(&name).cloned().unwrap_or_default();
                if ids.is_empty() {
                    let kind = if tool.as_deref() == Some("SlashCommand") {
                        KIND_COMMAND
                    } else {
                        KIND_SKILL
                    };
                    let id = self.observed(
                        kind,
                        &name,
                        &product,
                        &format!(
                            "named by a recorded {} tool call; its definition was not collected",
                            tool.as_deref().unwrap_or("")
                        ),
                    );
                    ids = vec![id.clone()];
                    by_name.insert(name.clone(), ids.clone());
                }
                let kind = if tool.as_deref() == Some("SlashCommand") {
                    "slash_command"
                } else {
                    "skill"
                };
                self.invoke(
                    &ids,
                    kind,
                    idx,
                    format!(
                        "{} tool call {tool_call_id} names {:?}",
                        tool.as_deref().unwrap_or(""),
                        name
                    ),
                    name,
                );
            }
        }
        self.follow_ons();
    }

    fn follow_ons(&mut self) {
        // Group tool calls by session, sorted by time.
        let mut by_session: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, e) in self.input.events.iter().enumerate() {
            if e.event_type != EVENT_TOOL_CALL || e.session_id.is_none() {
                continue;
            }
            if e.command.is_none() && e.mcp_server.is_none() {
                continue;
            }
            if e.timestamp.as_deref().and_then(parse_ts).is_some() {
                by_session
                    .entry(e.session_id.clone().unwrap())
                    .or_default()
                    .push(i);
            }
        }
        for v in by_session.values_mut() {
            v.sort_by_key(|&i| {
                parse_ts(self.input.events[i].timestamp.as_deref().unwrap_or("")).unwrap_or(0)
            });
        }
        let mut done: HashSet<String> = HashSet::new();
        let mut seen_pair: HashSet<String> = HashSet::new();
        let invs = self.invs.clone();
        for inv in invs {
            let Some(t) = inv.time else { continue };
            let Some(session) = self.input.events[inv.ev_idx].session_id.clone() else {
                continue;
            };
            let Some(candidates) = by_session.get(&session).cloned() else {
                continue;
            };
            let mut n = 0usize;
            for &ci in &candidates {
                let e = self.input.events[ci].clone();
                let Some(et) = e.timestamp.as_deref().and_then(parse_ts) else {
                    continue;
                };
                if et < t || (et == t && e.sequence <= self.input.events[inv.ev_idx].sequence) {
                    continue;
                }
                if et - t > self.opts.window_secs || n >= self.opts.max_follow {
                    break;
                }
                if e.event_id == self.input.events[inv.ev_idx].event_id {
                    continue;
                }
                let pair = format!(
                    "{}\0{}\0{}",
                    inv.comp, self.input.events[inv.ev_idx].event_id, e.event_id
                );
                if !seen_pair.insert(pair) {
                    continue;
                }
                n += 1;
                let label = if let Some(srv) = e.mcp_server.as_deref().filter(|s| !s.is_empty()) {
                    format!("mcp {}/{}", srv, e.mcp_tool.as_deref().unwrap_or(""))
                } else {
                    trim(e.command.as_deref().unwrap_or(""), 160)
                };
                self.relate(Relation {
                    from: format!("event:{}", self.input.events[inv.ev_idx].event_id),
                    to: format!("event:{}", e.event_id),
                    ty: "followed_by".into(),
                    class: INFERRED.into(),
                    basis: format!(
                        "time proximity only: {}s after the {} invocation of {}, same session",
                        et - t,
                        inv.kind,
                        inv.comp
                    ),
                    time: e.timestamp.clone().unwrap_or_default(),
                    session: session.clone(),
                    label: label.clone(),
                    refs: vec![event_ref(&self.input.events[inv.ev_idx]), event_ref(&e)],
                    ..Default::default()
                });
                if done.insert(e.event_id.clone()) && e.command.is_some() {
                    self.timeline(TimelineEntry {
                        component: inv.comp.clone(),
                        time: e.timestamp.clone().unwrap_or_default(),
                        time_source: TIME_LOG.into(),
                        kind: "command".into(),
                        class: INFERRED.into(),
                        session: session.clone(),
                        text: format!("command after {}: {}", inv.label, label),
                        ref_: ref_string(&event_ref(&e)),
                    });
                }
            }
        }
    }

    fn flags(&mut self) {
        const MALICIOUS: &[&str] = &[
            "EXTENSION_INVISIBLE_CODE",
            "EXTENSION_OBFUSCATED_LOADER",
            "PLUGIN_HOOK_EXECUTES_REMOTE",
            "SKILL_HIDDEN_INSTRUCTIONS",
            "MCP_TOOL_DESCRIPTION_POISONING",
            "MCP_REMOTE_FETCH_COMMAND",
            "MCP_PACKAGE_TYPOSQUAT",
            "KNOWN_INCIDENT_IOC",
            "TOOL_POISONING_INDICATOR",
            "INVISIBLE_UNICODE_INSTRUCTION",
        ];
        for f in &self.input.findings {
            if !MALICIOUS.contains(&f.rule_id.as_str()) {
                continue;
            }
            for r in &f.evidence_refs {
                let p = ref_path(r);
                let server = r
                    .split(" (server ")
                    .nth(1)
                    .and_then(|rest| rest.split(',').next())
                    .map(|s| s.trim_end_matches(')').to_string());
                for c in self.rep.components.iter_mut() {
                    if !matches!(
                        c.kind.as_str(),
                        KIND_SKILL
                            | KIND_SUBAGENT
                            | KIND_COMMAND
                            | KIND_PLUGIN
                            | KIND_HOOK
                            | KIND_MCP
                            | KIND_EXTENSION
                            | KIND_INSTRUCTION
                    ) {
                        continue;
                    }
                    if !c.paths.contains(&p) {
                        continue;
                    }
                    if c.kind == KIND_MCP {
                        if let Some(srv) = &server {
                            if c.name != *srv {
                                continue;
                            }
                        }
                    }
                    if !c.flags.contains(&f.rule_id) {
                        c.flags.push(f.rule_id.clone());
                    }
                }
            }
        }
    }

    fn reuse(&mut self) {
        for c in self.rep.components.clone() {
            if c.sessions.len() < 2 {
                continue;
            }
            let mut sessions = c.sessions.clone();
            sessions.sort();
            let mut r = Reuse {
                component: c.id.clone(),
                sessions,
                flagged: c.flags.clone(),
                ..Default::default()
            };
            if c.observed {
                r.class = INFERRED.into();
                r.basis = format!("logged invocations in {} sessions name it, but its definition was not collected: the same name, not a proven same hash", c.sessions.len());
            } else if !c.sha256.is_empty() {
                r.sha256 = c.sha256.clone();
                r.class = VERIFIED.into();
                r.basis = format!("logged invocations in {} sessions; every collected round holds it with one hash", c.sessions.len());
            } else {
                r.class = INFERRED.into();
                r.basis = format!(
                    "logged invocations in {} sessions, but its hash changed between rounds",
                    c.sessions.len()
                );
            }
            if self.rep.reuse.len() >= 2000 {
                *self.rep.omitted.entry("reuse".into()).or_default() += 1;
                continue;
            }
            self.rep.reuse.push(r);
        }
    }

    fn drift(&mut self) {
        // Compare each MCP baseline against the current inventory, and
        // consecutive baselines against each other.
        let mut chain: Vec<(String, String, McpServer)> = Vec::new();
        for mb in &self.input.mcp_baselines {
            if let Some(b) = &mb.baseline {
                for (key, s) in &b.servers {
                    chain.push((
                        mb.label.clone(),
                        format!("baseline:{}", b.created_utc),
                        s.clone(),
                    ));
                    let _ = key;
                }
            }
        }
        if let Some(inv) = &self.input.mcp {
            for s in &inv.servers {
                chain.push(("current".into(), "current".into(), s.clone()));
            }
        }
        // Group by server key, preserving order.
        let mut by_key: BTreeMap<String, Vec<(String, String, McpServer)>> = BTreeMap::new();
        for (label, snap, s) in chain {
            by_key.entry(s.key()).or_default().push((label, snap, s));
        }
        for (key, snaps) in by_key {
            for w in snaps.windows(2) {
                if let Some(d) = compare_servers(&w[0].2, &w[1].2) {
                    let mut d = d;
                    d.component = format!("mcp_server:{key}");
                    d.subject = w[1].2.name.clone();
                    d.from = Snapshot {
                        label: w[0].0.clone(),
                        source: "baseline".into(),
                        time: w[0].1.clone(),
                        ..Default::default()
                    };
                    d.to = Snapshot {
                        label: w[1].0.clone(),
                        source: if w[1].0 == "current" {
                            "current".into()
                        } else {
                            "baseline".into()
                        },
                        time: w[1].1.clone(),
                        ..Default::default()
                    };
                    d.class = VERIFIED.into();
                    d.basis = "the server definitions are read from sealed configuration files (hash-identified) and baselines".into();
                    self.rep.drift.push(d);
                }
            }
        }
    }

    fn rules(&mut self) {
        // SUPPLY_MCP_TOOL_DRIFT_EXPANSION
        let mut seen: HashSet<String> = HashSet::new();
        for d in self.rep.drift.clone() {
            if !matches!(
                d.kind.as_str(),
                "mcp_tool_definition" | "mcp_server_definition"
            ) || d.expansion.is_empty()
            {
                continue;
            }
            let k = format!(
                "{}|{}|{}|{}",
                d.component, d.subject, d.from.label, d.to.label
            );
            if !seen.insert(k) {
                continue;
            }
            let sev = if d.to.source == "session_init"
                && d.expansion
                    .iter()
                    .all(|e| e.starts_with("new tool '") || e.starts_with("new tool "))
            {
                "MEDIUM"
            } else {
                "HIGH"
            };
            let mut refs = Vec::new();
            if !d.to.ref_.is_empty() {
                refs.push(d.to.ref_.clone());
            }
            if !d.from.ref_.is_empty() {
                refs.push(d.from.ref_.clone());
            }
            self.rep.findings.push(Finding {
                rule_id: "SUPPLY_MCP_TOOL_DRIFT_EXPANSION".into(),
                severity: sev.into(),
                title: "MCP Server Gained Capabilities Between Snapshots".into(),
                description: format!("MCP server {} changed between {} and {} and can now do more: {}. {}", d.subject, d.from.label, d.to.label, d.expansion.join("; "), d.basis),
                evidence_refs: refs,
                status: STATE_OBSERVED.into(),
                endpoint_corroboration: STATE_UNKNOWN.into(),
                mitre_attack: Some("T1195.002".into()),
                mitre_atlas: Some("AML.T0110".into()),
                related: vec![format!("server: {}", d.subject), format!("from: {}", d.from.label), format!("to: {}", d.to.label)],
                false_positive_notes: Some("An owner adding a tool to their own server, or an upgrade they made, produces the same drift; check who changed the configuration and whether the new tools were expected.".into()),
                ..Default::default()
            });
        }
        // SUPPLY_UNTRUSTED_COMPONENT_BEFORE_HIGH: verified invocation of an
        // untrusted skill/command/subagent, then a HIGH/CRITICAL finding
        // in the same session within the window.
        let mut high_by_event: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, f) in self.input.findings.iter().enumerate() {
            if !matches!(f.severity.as_str(), "HIGH" | "CRITICAL")
                || f.rule_id.starts_with("SUPPLY_")
            {
                continue;
            }
            for step in &f.chain_steps {
                if !step.event_id.is_empty() {
                    high_by_event
                        .entry(step.event_id.clone())
                        .or_default()
                        .push(i);
                }
            }
        }
        let mut seen2: HashSet<String> = HashSet::new();
        for inv in self.invs.clone() {
            if inv.class != VERIFIED {
                continue;
            }
            let Some(t) = inv.time else { continue };
            let Some(c) = self.comp(&inv.comp).cloned() else {
                continue;
            };
            if !matches!(c.kind.as_str(), KIND_SKILL | KIND_COMMAND | KIND_SUBAGENT)
                || !c.origin.untrusted()
            {
                continue;
            }
            let ev = &self.input.events[inv.ev_idx];
            let Some(session) = ev.session_id.clone() else {
                continue;
            };
            for e in self.input.events.iter() {
                if e.session_id.as_deref() != Some(session.as_str())
                    || e.event_type != EVENT_TOOL_CALL
                {
                    continue;
                }
                let Some(et) = e.timestamp.as_deref().and_then(parse_ts) else {
                    continue;
                };
                if et <= t || et - t > self.opts.window_secs {
                    continue;
                }
                if let Some(fis) = high_by_event.get(&e.event_id) {
                    for &fi in fis {
                        let hf = &self.input.findings[fi];
                        let k = format!("{}|{}|{}", c.id, e.event_id, hf.rule_id);
                        if !seen2.insert(k) {
                            continue;
                        }
                        self.rep.findings.push(Finding {
                            rule_id: "SUPPLY_UNTRUSTED_COMPONENT_BEFORE_HIGH".into(),
                            severity: "HIGH".into(),
                            title: "Untrusted Agent Component Ran Shortly Before a High-Severity Command".into(),
                            description: format!("{} {} (origin: {}, trust {}; {}) was invoked at {} — verified: {}. {}s later in the same session the command `{}` drew {} {} ({}). The link between the two is time proximity only (inferred); the invocation and the finding are each verified on their own.",
                                c.kind, c.name, origin_text(&c.origin), c.origin.trust, c.origin.basis, rfc3339(t), inv.basis, et - t, trim(e.command.as_deref().unwrap_or(""), 160), hf.severity, hf.rule_id, hf.title),
                            evidence_refs: vec![ref_string(&event_ref(ev)), ref_string(&event_ref(e))],
                            status: STATE_OBSERVED.into(),
                            endpoint_corroboration: STATE_UNKNOWN.into(),
                            mitre_attack: Some("T1195.002".into()),
                            mitre_atlas: Some("AML.T0010.005".into()),
                            session_id: Some(session.clone()),
                            agent_id: e.agent_id.clone(),
                            timestamp: e.timestamp.clone(),
                            related: vec![format!("component: {}", c.id), format!("finding: {}", hf.rule_id), format!("window: {}s", self.opts.window_secs)],
                            false_positive_notes: Some("A third-party skill used for routine work can precede an unrelated risky command; read what the skill instructs and whether the command follows from it.".into()),
                            ..Default::default()
                        });
                    }
                }
            }
        }
    }

    fn finish(&mut self) {
        let rank = |k: &str| match k {
            KIND_MARKETPLACE => 0,
            KIND_PLUGIN => 1,
            KIND_SKILL => 2,
            KIND_COMMAND => 3,
            KIND_SUBAGENT => 4,
            KIND_HOOK => 5,
            KIND_MCP => 6,
            KIND_EXTENSION => 7,
            KIND_INSTRUCTION => 8,
            KIND_AGENT_SETTING => 9,
            _ => 10,
        };
        self.rep
            .components
            .sort_by(|a, b| rank(&a.kind).cmp(&rank(&b.kind)).then(a.id.cmp(&b.id)));
        for c in &mut self.rep.components {
            c.sessions.sort();
            c.flags.sort();
        }
        // Sort timeline by parsed time, unparseable last.
        self.rep
            .timeline
            .sort_by(|a, b| match (parse_ts(&a.time), parse_ts(&b.time)) {
                (Some(x), Some(y)) => x.cmp(&y),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            });
        if self.rep.timeline.len() > self.opts.max_timeline {
            *self.rep.omitted.entry("timeline".into()).or_default() +=
                self.rep.timeline.len() - self.opts.max_timeline;
            self.rep.timeline.truncate(self.opts.max_timeline);
        }
        self.rep.limits = vec![
            "Verified links rest on the evidence alone: a hash-identical artifact, a logged invocation naming the component, a tool_use id, an endpoint pid/ppid, or an install registry entry. Inferred links rest on time proximity or a bare name match and are never promoted.".into(),
            "Endpoint correlation pairs a recorded command with a process by command line within a time window; those edges are listed as inferred with the correlation's confidence. Records tied to the matched process by pid/ppid are verified relative to it.".into(),
            "A file mtime is settable by anything that can write the file; first/last-seen times name their clock so an mtime is never read as an install record.".into(),
            "Hash history covers the rounds this case holds and the baselines given; a change between two collections is visible, its exact time is not.".into(),
            "A component missing from a round was not collected in that round; absence is not proof it was not installed, and no invocation is invented for a component the transcripts do not name.".into(),
        ];
    }
}

fn ref_path(r: &str) -> String {
    let mut s = r.to_string();
    if let Some(i) = s.find(" (artifact ") {
        s.truncate(i);
    }
    if let Some(i) = s.find(" (server ") {
        s.truncate(i);
    }
    if let Some(i) = s.rfind(':') {
        if i > 0 && s[i + 1..].chars().all(|c| c.is_ascii_digit()) && !s[i + 1..].is_empty() {
            s.truncate(i);
        }
    }
    norm_path(s.trim())
}

fn compare_servers(old: &McpServer, cur: &McpServer) -> Option<Drift> {
    let mut d = Drift {
        kind: "mcp_server_definition".into(),
        ..Default::default()
    };
    let mut ot: HashMap<&str, &agentdfir_mcpaudit::Tool> = HashMap::new();
    for t in &old.tools {
        ot.insert(&t.name, t);
    }
    let mut ct: HashMap<&str, &agentdfir_mcpaudit::Tool> = HashMap::new();
    for t in &cur.tools {
        ct.insert(&t.name, t);
    }
    let mut names: Vec<&str> = ct.keys().copied().collect();
    names.sort();
    for n in names {
        match ot.get(n) {
            None => {
                d.added.push(format!("tool {n}"));
                d.expansion.push(format!("new tool {n}"));
            }
            Some(o)
                if !o.def_sha256.is_empty()
                    && !ct[n].def_sha256.is_empty()
                    && o.def_sha256 != ct[n].def_sha256 =>
            {
                d.changed.push(format!(
                    "tool {n} definition (sha256 {} → {})",
                    short(&o.def_sha256),
                    short(&ct[n].def_sha256)
                ));
            }
            _ => {}
        }
    }
    let mut old_names: Vec<&str> = ot.keys().copied().collect();
    old_names.sort();
    for n in old_names {
        if !ct.contains_key(n) {
            d.removed.push(format!("tool {n}"));
        }
    }
    if !d.added.is_empty() || !d.removed.is_empty() || !d.changed.is_empty() {
        d.kind = "mcp_tool_definition".into();
    }
    if old.command != cur.command {
        d.changed.push(format!(
            "command {:?} → {:?}",
            trim(&old.command, 80),
            trim(&cur.command, 80)
        ));
    }
    if old.args != cur.args {
        d.changed.push(format!(
            "args {:?} → {:?}",
            trim(&old.args.join(" "), 120),
            trim(&cur.args.join(" "), 120)
        ));
        for a in &cur.args {
            if !old.args.contains(a)
                && (a.starts_with('/')
                    || a.starts_with('~')
                    || a.starts_with('\\')
                    || a.len() > 2
                        && a.as_bytes()[1] == b':'
                        && (a.as_bytes()[2] == b'\\' || a.as_bytes()[2] == b'/'))
            {
                d.expansion
                    .push(format!("new filesystem path argument {}", trim(a, 120)));
            }
        }
    }
    if old.url != cur.url {
        d.changed.push(format!(
            "url {:?} → {:?}",
            safe_url(&old.url),
            safe_url(&cur.url)
        ));
    }
    if old.transport != cur.transport {
        d.changed
            .push(format!("transport {} → {}", old.transport, cur.transport));
    }
    for k in new_items(&old.env_keys, &cur.env_keys) {
        d.expansion.push(format!("new env key {k}"));
        d.added.push(format!("env {k}"));
    }
    if old.env_sha256 != cur.env_sha256 {
        d.changed
            .push("env values (fingerprint changed; values are never recorded)".into());
    }
    for k in new_items(&old.header_keys, &cur.header_keys) {
        d.expansion.push(format!("new header {k}"));
        d.added.push(format!("header {k}"));
    }
    for k in new_items(&old.auto_allow, &cur.auto_allow) {
        d.expansion.push(format!("tool auto-approved: {k}"));
        d.added.push(format!("auto-approve {k}"));
    }
    if old.disabled && !cur.disabled {
        d.expansion.push("server re-enabled".into());
        d.changed.push("disabled → enabled".into());
    }
    if old.resolved_sha256 != cur.resolved_sha256
        && !old.resolved_sha256.is_empty()
        && !cur.resolved_sha256.is_empty()
    {
        d.changed.push(format!(
            "resolved binary sha256 {} → {}",
            short(&old.resolved_sha256),
            short(&cur.resolved_sha256)
        ));
    }
    if d.added.is_empty() && d.removed.is_empty() && d.changed.is_empty() && d.expansion.is_empty()
    {
        return None;
    }
    Some(d)
}

fn new_items(old: &[String], cur: &[String]) -> Vec<String> {
    let mut had: HashSet<&str> = old.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for x in cur {
        if had.insert(x.as_str()) {
            out.push(x.clone());
        }
    }
    out
}

/// Build the supply-chain report. Never fails: problems become notes.
pub fn build(input: Input, mut opts: Options) -> Report {
    opts.defaults();
    let window_str = format!("{}s", opts.window_secs);
    let mut b = Builder {
        input,
        opts,
        rep: Report {
            schema: SCHEMA.into(),
            window: window_str,
            relations: Relations::default(),
            ..Default::default()
        },
        by_id: HashMap::new(),
        invs: Vec::new(),
    };
    b.rep.case_id = b.input.case_id.clone();
    b.rep.host = b.input.host.clone();
    b.rep.rounds = b.input.rounds.clone();
    if b.input.mcp.is_none() {
        b.note("no MCP inventory: configured MCP servers are not listed".into());
    }
    if let Some(inv) = b.input.mcp.clone() {
        for s in &inv.servers {
            b.mcp_component(s);
        }
    }
    b.invocations();
    b.flags();
    b.reuse();
    b.drift();
    b.rules();
    b.finish();
    b.rep
}

/// Backwards-compatible alias matching the Go name.
#[allow(non_snake_case)]
pub fn Build(input: Input, opts: Options) -> Report {
    build(input, opts)
}

fn stamp_str(st: &Option<Stamp>) -> String {
    match st {
        Some(s) => format!("{} ({})", s.time, s.source),
        None => "unknown".into(),
    }
}

/// Render the report for a terminal.
pub fn write_text(out: &mut impl std::fmt::Write, r: &Report) -> std::fmt::Result {
    let s = |v: &str| agentdfir_sanitize::terminal(v);
    writeln!(out, "Supply chain — case {}", s(&r.case_id))?;
    if !r.host.is_empty() {
        writeln!(out, " (host {})", s(&r.host))?;
    }
    if !r.since.is_empty() {
        writeln!(out, "Since {}", s(&r.since))?;
    }
    if !r.rounds.is_empty() {
        let rs: Vec<String> = r
            .rounds
            .iter()
            .map(|x| format!("{} ({})", x.round, x.started_utc))
            .collect();
        writeln!(out, "Rounds: {}", s(&rs.join(", ")))?;
    }
    writeln!(out, "Inference window: {}", s(&r.window))?;
    writeln!(out, "\nCOMPONENTS ({})\n", r.components.len())?;
    for c in &r.components {
        write!(out, "  [{}] {}", s(&c.kind), s(&c.name))?;
        if !c.host.is_empty() {
            write!(out, "  ({})", s(&c.host))?;
        }
        if c.observed {
            write!(out, "  observed only")?;
        }
        writeln!(out)?;
        writeln!(
            out,
            "    origin: {}, trust {} — {}",
            s(&origin_text(&c.origin)),
            s(&c.origin.trust),
            s(&c.origin.basis)
        )?;
        if !c.origin.version.is_empty() || !c.origin.git_commit.is_empty() {
            writeln!(
                out,
                "    version {}  commit {}",
                s(&c.origin.version),
                s(&c.origin.git_commit)
            )?;
        }
        if !c.sha256.is_empty() {
            writeln!(
                out,
                "    sha256 {} ({})",
                s(short(&c.sha256)),
                s(&c.hash_basis)
            )?;
        }
        if c.first_seen.is_some() || c.last_seen.is_some() {
            writeln!(
                out,
                "    first seen {} · last seen {}",
                stamp_str(&c.first_seen),
                stamp_str(&c.last_seen)
            )?;
        }
        if c.history.len() > 1 {
            let hs: Vec<String> = c
                .history
                .iter()
                .map(|v| format!("{} {}", v.label, short(&v.sha256)))
                .collect();
            writeln!(out, "    hash history: {}", s(&hs.join(" · ")))?;
        }
        if c.invocations > 0 {
            writeln!(
                out,
                "    invocations: {} in {} session(s)",
                c.invocations,
                c.sessions.len()
            )?;
        }
        if !c.flags.is_empty() {
            writeln!(out, "    flagged by: {}", s(&c.flags.join(", ")))?;
        }
    }
    writeln!(out, "\nDRIFT ({})\n", r.drift.len())?;
    for d in &r.drift {
        writeln!(
            out,
            "  {}  {}: {} → {}  [{}]",
            s(&d.kind),
            s(&d.subject),
            s(&d.from.label),
            s(&d.to.label),
            s(&d.class)
        )?;
        for x in &d.added {
            writeln!(out, "    + {}", s(x))?;
        }
        for x in &d.removed {
            writeln!(out, "    - {}", s(x))?;
        }
        for x in &d.changed {
            writeln!(out, "    ~ {}", s(x))?;
        }
        if !d.expansion.is_empty() {
            writeln!(
                out,
                "    PERMISSION EXPANSION: {}",
                s(&d.expansion.join("; "))
            )?;
        }
    }
    writeln!(out, "\nTIMELINE (chronological, {})\n", r.timeline.len())?;
    for t in &r.timeline {
        let class = if t.class.is_empty() {
            "-"
        } else {
            t.class.as_str()
        };
        writeln!(
            out,
            "  {:<16} {:<16} {:<8} {:<14} {}",
            t.time,
            t.time_source,
            class,
            t.kind,
            s(&t.text)
        )?;
    }
    let relations =
        |out: &mut dyn std::fmt::Write, title: &str, rs: &[Relation]| -> std::fmt::Result {
            writeln!(out, "\n{title} ({})\n", rs.len())?;
            for (i, x) in rs.iter().enumerate() {
                if i >= 200 {
                    writeln!(out, "  … {} more (see --json)", rs.len() - 200)?;
                    break;
                }
                write!(out, "  {}  -[{}]->  {}", s(&x.from), s(&x.ty), s(&x.to))?;
                if !x.label.is_empty() {
                    write!(out, "  {}", s(&trim(&x.label, 100)))?;
                }
                if !x.confidence.is_empty() {
                    write!(out, "  confidence {}", s(&x.confidence))?;
                }
                writeln!(out)?;
                writeln!(out, "    basis: {}", s(&x.basis))?;
            }
            Ok(())
        };
    relations(out, "VERIFIED RELATIONSHIPS — hash-identical artifacts, logged invocations, explicit references", &r.relations.verified)?;
    relations(
        out,
        "INFERRED RELATIONSHIPS — time proximity or name match only; not evidence on their own",
        &r.relations.inferred,
    )?;
    if !r.omitted.is_empty() {
        writeln!(out, "\nOMITTED (bounds): {:?}", r.omitted)?;
    }
    writeln!(out, "\nLIMITS")?;
    for l in &r.limits {
        writeln!(out, "  - {}", s(l))?;
    }
    Ok(())
}

/// Restrict a report to activity at or after `t` (epoch seconds).
pub fn since(r: &Report, t: i64) -> Report {
    let mut out = r.clone();
    out.since = rfc3339(t);
    let in_range = |s: &str| parse_ts(s).map(|x| x >= t).unwrap_or(true);
    let in_strict = |s: &str| parse_ts(s).map(|x| x >= t).unwrap_or(false);
    out.components.retain(|c| {
        c.last_seen
            .as_ref()
            .map(|ls| in_strict(&ls.time))
            .unwrap_or(true)
    });
    out.timeline.retain(|e| in_strict(&e.time));
    out.drift.retain(|d| in_range(&d.to.time));
    out.relations.verified.retain(|x| in_range(&x.time));
    out.relations.inferred.retain(|x| in_range(&x.time));
    out.findings
        .retain(|f| in_range(f.timestamp.as_deref().unwrap_or("")));
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Peer {
    pub label: String,
    pub case_id: String,
    pub host: String,
    pub report: Option<Report>,
    pub unverified: bool,
}

/// Add cross-case reuse entries for components whose hash appears in peers.
pub fn cross_case(r: &mut Report, peers: &[Peer]) {
    let mut by_hash: HashMap<String, Vec<(Peer, Component)>> = HashMap::new();
    for pr in peers {
        let Some(rep) = &pr.report else { continue };
        for c in &rep.components {
            if c.sha256.is_empty()
                || matches!(c.kind.as_str(), KIND_AGENT_SETTING | KIND_MARKETPLACE)
            {
                continue;
            }
            by_hash
                .entry(c.sha256.clone())
                .or_default()
                .push((pr.clone(), c.clone()));
        }
    }
    for c in r.components.clone() {
        if c.sha256.is_empty() || matches!(c.kind.as_str(), KIND_AGENT_SETTING | KIND_MARKETPLACE) {
            continue;
        }
        let Some(hits) = by_hash.get(&c.sha256) else {
            continue;
        };
        if hits.is_empty() {
            continue;
        }
        let mut flagged = c.flags.clone();
        let mut cases = Vec::new();
        let mut hosts: HashSet<String> = HashSet::new();
        for (peer, pc) in hits {
            cases.push(CaseSeen {
                label: peer.label.clone(),
                case_id: peer.case_id.clone(),
                host: peer.host.clone(),
                component: pc.id.clone(),
                unverified: peer.unverified,
            });
            hosts.insert(peer.host.clone());
            for f in &pc.flags {
                if !flagged.contains(f) {
                    flagged.push(f.clone());
                }
            }
        }
        flagged.sort();
        let ru = Reuse {
            component: c.id.clone(),
            sha256: c.sha256.clone(),
            cases,
            class: VERIFIED.into(),
            basis: format!(
                "hash-identical component ({}) in {} other case(s), {} host name(s)",
                c.hash_basis,
                hits.len(),
                hosts.len()
            ),
            flagged: flagged.clone(),
            ..Default::default()
        };
        r.reuse.push(ru);
        if !flagged.is_empty() {
            let where_: Vec<String> = r
                .reuse
                .last()
                .unwrap()
                .cases
                .iter()
                .map(|cs| format!("{} {}", cs.label, cs.host))
                .collect();
            r.findings.push(Finding {
                rule_id: "SUPPLY_FLAGGED_COMPONENT_REUSED".into(),
                severity: "HIGH".into(),
                title: "Component Flagged as Malicious Was Used in Several Sessions".into(),
                description: format!("{} {} (sha256 {}) is flagged by {} and the identical component is present in {} as well as this case. Reuse across cases is verified by hash; whether it ran there is shown by that case's own report.",
                    c.kind, c.name, short(&c.sha256), flagged.join(", "), where_.join(", ")),
                evidence_refs: c.paths.clone(),
                status: STATE_OBSERVED.into(),
                endpoint_corroboration: STATE_UNKNOWN.into(),
                mitre_attack: Some("T1195.002".into()),
                mitre_atlas: Some("AML.T0010.005".into()),
                related: vec![format!("component: {}", c.id), format!("cases: {}", hits.len() + 1)],
                false_positive_notes: Some("The flagging finding is a heuristic; if it is a false positive, so is this. Confirm the flag first.".into()),
                ..Default::default()
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_schema::{EVENT_TOOL_CALL, STATE_OBSERVED};

    fn ev(
        id: &str,
        session: &str,
        ts: &str,
        tool: Option<&str>,
        mcp: Option<(&str, &str)>,
        call_id: &str,
    ) -> Event {
        Event {
            event_id: id.into(),
            event_type: EVENT_TOOL_CALL.into(),
            session_id: Some(session.into()),
            timestamp: Some(ts.into()),
            command: tool.map(|t| {
                if t == "Bash" {
                    "ls".to_string()
                } else {
                    t.to_string()
                }
            }),
            mcp_server: mcp.map(|(s, _)| s.to_string()),
            mcp_tool: mcp.map(|(_, t)| t.to_string()),
            tool_call_id: Some(call_id.into()),
            product: Some("claude-code".into()),
            corroboration_state: STATE_OBSERVED.into(),
            ..Default::default()
        }
    }

    #[test]
    fn inventories_dependencies() {
        let components = inventory_from_package_json(r#"{"dependencies":{"left-pad":"^1.0.0"}}"#);
        assert_eq!(components.len(), 1);
        assert_eq!(audit_components(&components).len(), 1);
    }

    #[test]
    fn build_from_events_only() {
        let events = vec![
            ev(
                "e1",
                "s1",
                "2026-09-20T10:00:00Z",
                None,
                Some(("docs", "search")),
                "t1",
            ),
            ev("e2", "s1", "2026-09-20T10:01:00Z", Some("Bash"), None, "t2"),
            ev(
                "e3",
                "s2",
                "not a time",
                None,
                Some(("docs", "search")),
                "t3",
            ),
        ];
        let rep = build(
            Input {
                case_id: "T".into(),
                events,
                ..Default::default()
            },
            Options::default(),
        );
        let c = rep
            .components
            .iter()
            .find(|c| c.id == "mcp_server:observed:docs");
        assert!(
            c.is_some(),
            "components: {:?}",
            rep.components
                .iter()
                .map(|c| c.id.clone())
                .collect::<Vec<_>>()
        );
        let c = c.unwrap();
        assert!(c.observed);
        assert_eq!(c.invocations, 2);
        assert_eq!(c.sessions.len(), 2);
        assert_eq!(rep.relations.verified.len(), 2);
        assert_eq!(rep.relations.inferred.len(), 1);
        assert_eq!(rep.relations.inferred[0].ty, "followed_by");
        assert_eq!(rep.reuse.len(), 1);
        assert_eq!(rep.reuse[0].class, INFERRED);
        assert!(rep.findings.is_empty());
        // Since keeps only in-range timeline entries.
        let s = since(&rep, parse_ts("2026-09-20T10:00:30Z").unwrap());
        for e in &s.timeline {
            assert!(parse_ts(&e.time)
                .map(|x| x >= parse_ts("2026-09-20T10:00:30Z").unwrap())
                .unwrap_or(false));
        }
    }

    #[test]
    fn build_empty_and_cross_case() {
        let rep = build(Input::default(), Options::default());
        assert_eq!(rep.schema, SCHEMA);
        assert!(rep.components.is_empty());
        assert!(rep.relations.verified.is_empty());
        let mut a = Report {
            components: vec![Component {
                id: "skill:x".into(),
                kind: KIND_SKILL.into(),
                name: "x".into(),
                sha256: "abc".into(),
                flags: vec!["TOOL_POISONING_INDICATOR".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let b = Report {
            components: vec![
                Component {
                    id: "skill:x".into(),
                    kind: KIND_SKILL.into(),
                    name: "x".into(),
                    sha256: "abc".into(),
                    ..Default::default()
                },
                Component {
                    id: "skill:y".into(),
                    kind: KIND_SKILL.into(),
                    name: "x".into(),
                    sha256: "def".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        cross_case(
            &mut a,
            &[Peer {
                label: "C2".into(),
                case_id: "B".into(),
                host: "h2".into(),
                report: Some(b),
                unverified: false,
            }],
        );
        assert_eq!(a.reuse.len(), 1);
        assert_eq!(a.reuse[0].class, VERIFIED);
        assert_eq!(a.reuse[0].cases.len(), 1);
        assert_eq!(a.findings.len(), 1);
        assert_eq!(a.findings[0].rule_id, "SUPPLY_FLAGGED_COMPONENT_REUSED");
    }

    #[test]
    fn safe_url_drops_credentials() {
        assert_eq!(
            safe_url("https://user:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/o/r.git"),
            "https://github.com/o/r.git"
        );
        assert_eq!(safe_url("git@github.com:o/r.git"), "git@github.com:o/r.git");
        assert!(!safe_url("https://u:p@%zz/bad").contains("u:p"));
    }

    #[test]
    fn compare_servers_expansion() {
        let old = McpServer {
            name: "docs".into(),
            command: "npx".into(),
            args: vec!["-y".into(), "docs@1".into()],
            tools: vec![agentdfir_mcpaudit::Tool {
                name: "search".into(),
                def_sha256: "aa".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut cur = old.clone();
        cur.args = vec!["-y".into(), "docs@1".into(), "/".into()];
        cur.env_keys = vec!["TOKEN".into()];
        cur.env_sha256 = "x".into();
        cur.auto_allow = vec!["write_file".into()];
        cur.tools = vec![
            agentdfir_mcpaudit::Tool {
                name: "search".into(),
                def_sha256: "bb".into(),
                ..Default::default()
            },
            agentdfir_mcpaudit::Tool {
                name: "write_file".into(),
                def_sha256: "cc".into(),
                ..Default::default()
            },
        ];
        let d = compare_servers(&old, &cur).unwrap();
        assert_eq!(d.kind, "mcp_tool_definition");
        for want in [
            "new tool write_file",
            "new filesystem path argument /",
            "new env key TOKEN",
            "tool auto-approved: write_file",
        ] {
            assert!(
                d.expansion.contains(&want.to_string()),
                "expansion {d:?} lacks {want}"
            );
        }
        assert!(d
            .changed
            .iter()
            .any(|c| c.contains("tool search definition")));
        assert!(compare_servers(&old, &old).is_none());
    }

    #[test]
    fn write_text_sanitizes() {
        let rep = Report {
            case_id: "C".into(),
            timeline: vec![TimelineEntry {
                time: "2026-09-20T10:00:00Z".into(),
                time_source: TIME_LOG.into(),
                kind: "invocation".into(),
                text: "ok".into(),
                ..Default::default()
            }],
            relations: Relations {
                inferred: vec![Relation {
                    from: "a".into(),
                    to: "b".into(),
                    ty: "x\x1b[2J".into(),
                    class: INFERRED.into(),
                    basis: "b".into(),
                    confidence: "\x1b]0;t\x07".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            components: vec![Component {
                id: "c".into(),
                kind: "skill\x1b[1m".into(),
                name: "n".into(),
                origin: Origin {
                    trust: "\x1b[0m".into(),
                    ..Default::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut out = String::new();
        write_text(&mut out, &rep).unwrap();
        assert!(!out.contains('\x1b'), "{out:?}");
        assert!(!out.contains('\x07'));
    }

    #[test]
    fn mcp_inventory_builds_components() {
        let mut inv = agentdfir_mcpaudit::Inventory::default();
        agentdfir_mcpaudit::parse_config_file(&mut inv, "claude-code", "user", ".claude.json", "", agentdfir_mcpaudit::Format::McpServers,
            br#"{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@1.2.3"]}}}"#);
        let rep = build(
            Input {
                case_id: "T".into(),
                mcp: Some(inv),
                ..Default::default()
            },
            Options::default(),
        );
        assert_eq!(rep.components.len(), 1);
        assert_eq!(rep.components[0].kind, KIND_MCP);
        assert_eq!(rep.components[0].origin.ty, "npm");
        assert_eq!(
            rep.components[0].origin.package,
            "@modelcontextprotocol/server-filesystem"
        );
        assert_eq!(rep.components[0].origin.version, "1.2.3");
    }
}
