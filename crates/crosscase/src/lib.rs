//! Cross-case comparison for dfir-AI case packages.
//!
//! Loads two or more case packages, verifies each one, and reports what
//! they share: sessions, agents, tool calls, MCP servers and tools,
//! destinations, commands, files, secret fingerprints, instruction files and
//! account identities. Secrets are only ever compared by fingerprint, and
//! URLs by a credential-free identity, so a shared secret or URL never
//! leaks its value into the report.
//!
//! The original `correlate_cases` helper is kept for callers that only have
//! case summaries.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use dfir_ai_casepkg::{self, Manifest};
use dfir_ai_detect::{self, Event};
use dfir_ai_ioc::{format_rfc3339, parse_rfc3339};
use dfir_ai_mcpaudit::Inventory;
use dfir_ai_netdest as netdest;
use dfir_ai_schema::Finding;

pub const SCHEMA: &str = "dfir-ai.crosscase/1";
pub const GRAPH_SCHEMA: &str = "dfir-ai.crosscase.graph/1";

/// Default cap on timeline entries in a report.
pub const DEFAULT_MAX_TIMELINE: usize = 2000;
/// Default cap on bytes scanned for secret fingerprints per event.
pub const DEFAULT_MAX_SECRET_BYTES: usize = 1 << 20;

// ---------------------------------------------------------------------------
// Legacy API (kept).
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Report types.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Integrity {
    /// `"VERIFIED"` or `"FAILED"`.
    #[serde(default)]
    pub result: String,
    /// `"none"`, `"valid"`, `"INVALID"` or `"error"`.
    #[serde(default)]
    pub signature: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    pub label: String,
    pub path: String,
    #[serde(default)]
    pub case_id: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub unverified: bool,
    #[serde(default)]
    pub events: usize,
    #[serde(default)]
    pub findings: usize,
    #[serde(default)]
    pub integrity: Integrity,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Occurrence {
    pub case: String,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub first_seen: String,
    #[serde(default)]
    pub last_seen: String,
    #[serde(default)]
    pub time_source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub r#where: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
    #[serde(default)]
    pub display: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shared {
    pub kind: String,
    pub key: String,
    #[serde(default)]
    pub cases: Vec<String>,
    #[serde(default)]
    pub occurrences: Vec<Occurrence>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityLink {
    pub kind: String,
    pub key: String,
    #[serde(default)]
    pub cases: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub time: String,
    pub case: String,
    pub kind: String,
    pub key: String,
    #[serde(default)]
    pub display: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    #[serde(default)]
    pub cases: Vec<Case>,
    #[serde(default)]
    pub shared: Vec<Shared>,
    #[serde(default)]
    pub identity_links: Vec<IdentityLink>,
    #[serde(default)]
    pub timeline: Vec<TimelineEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default)]
    pub omitted: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Accept packages whose integrity check failed.
    pub allow_unverified: bool,
    /// Include items common to every case (e.g. the same MCP server).
    pub include_common: bool,
    /// Cap on timeline entries; 0 means the default.
    pub max_timeline: usize,
    /// Cap on bytes scanned for secret fingerprints; 0 means the default.
    pub max_secret_bytes: usize,
    /// Override for the integrity check (used by tests).
    pub verify: Option<fn(&Path) -> Integrity>,
}

impl Options {
    pub fn max_timeline(&self) -> usize {
        if self.max_timeline == 0 {
            DEFAULT_MAX_TIMELINE
        } else {
            self.max_timeline
        }
    }
    pub fn max_secret_bytes(&self) -> usize {
        if self.max_secret_bytes == 0 {
            DEFAULT_MAX_SECRET_BYTES
        } else {
            self.max_secret_bytes
        }
    }
}

#[derive(Debug, Error)]
pub enum CrossCaseError {
    #[error("at least two case packages are required")]
    TooFew,
    #[error("duplicate case package: {0}")]
    Duplicate(String),
    #[error("case {0} failed integrity verification")]
    Unverified(String),
    #[error("load {0}: {1}")]
    Load(String, String),
}

// ---------------------------------------------------------------------------
// Verification.
// ---------------------------------------------------------------------------

/// Verify one package: full content check plus the Ed25519 seal, when one
/// is present. A missing seal is not a failure; an invalid one is.
pub fn verify_package(pkg: &Path) -> Integrity {
    let mut problems = Vec::new();
    match dfir_ai_casepkg::verify(pkg, true) {
        Ok(res) if res.is_clean() => {}
        Ok(res) => problems.extend(res.problems),
        Err(e) => problems.push(e.to_string()),
    }
    let mut signature = "none".to_string();
    match dfir_ai_seal::verify(pkg, None) {
        Ok(res) if res.present && res.valid => signature = "valid".to_string(),
        Ok(res) if res.present => {
            signature = "INVALID".to_string();
            problems.push(
                res.reason
                    .unwrap_or_else(|| "seal signature invalid".to_string()),
            );
        }
        Ok(_) => {}
        Err(e) => {
            signature = "error".to_string();
            problems.push(format!("seal: {e}"));
        }
    }
    Integrity {
        result: if problems.is_empty() {
            "VERIFIED".to_string()
        } else {
            "FAILED".to_string()
        },
        signature,
        problems,
    }
}

// ---------------------------------------------------------------------------
// Loading.
// ---------------------------------------------------------------------------

#[allow(dead_code)]
struct CaseData {
    case: Case,
    /// (kind, key) -> occurrence, in first-seen order.
    items: BTreeMap<(String, String), Occurrence>,
    events: Vec<Event>,
    findings: Vec<Finding>,
}

/// Convert one `normalized/events.jsonl` record into a detection event.
fn schema_to_detect_event(ev: dfir_ai_schema::Event) -> Event {
    Event {
        id: ev.event_id,
        event_type: ev.event_type,
        tool: ev.tool.unwrap_or_default(),
        command: ev.command.unwrap_or_default(),
        command_full: ev.command_full.unwrap_or_default(),
        file: ev.file.unwrap_or_default(),
        text: ev.summary.unwrap_or_default(),
        session_id: ev.session_id,
        agent_id: ev.agent_id,
        timestamp: ev.timestamp,
        task_id: ev.task_id.unwrap_or_default(),
        tool_call_id: ev.tool_call_id.unwrap_or_default(),
        mcp_server: ev.mcp_server.unwrap_or_default(),
        mcp_tool: ev.mcp_tool.unwrap_or_default(),
        network_destination: ev.network_destination.unwrap_or_default(),
        result_status: ev.result_status.unwrap_or_default(),
        approval_state: ev.approval_state.unwrap_or_default(),
        permission_mode: ev.permission_mode.unwrap_or_default(),
        resource_id: ev.resource_id.unwrap_or_default(),
        source_path: ev.source_logical_path.unwrap_or_default(),
        source_line: ev.source_line.max(0) as usize,
        source_offset: ev.source_offset,
        source_artifact: ev.source_artifact,
        ..Default::default()
    }
}

fn load_case(pkg: &Path, label: &str, opts: &Options) -> Result<CaseData, CrossCaseError> {
    let manifest = dfir_ai_casepkg::read_manifest(pkg)
        .map_err(|e| CrossCaseError::Load(label.to_string(), e.to_string()))?;
    let integrity = match opts.verify {
        Some(f) => f(pkg),
        None => verify_package(pkg),
    };
    let unverified = integrity.result != "VERIFIED";
    // `normalized/events.jsonl` holds schema::Event records; crosscase
    // works in detect::Event. Read as schema events and convert, or
    // every line fails to deserialize (detect::Event denies unknown
    // fields) and the case contributes zero items.
    let events: Vec<Event> = dfir_ai_overlay::read_jsonl::<dfir_ai_schema::Event>(
        &pkg.join("normalized").join("events.jsonl"),
    )
    .into_iter()
    .map(schema_to_detect_event)
    .collect();
    let findings = load_findings(pkg);
    let mut data = CaseData {
        case: Case {
            label: label.to_string(),
            path: pkg.display().to_string(),
            case_id: manifest.case_id.clone(),
            host: manifest.host.clone(),
            unverified,
            events: events.len(),
            findings: findings.len(),
            integrity,
        },
        items: BTreeMap::new(),
        events,
        findings,
    };
    data.collect_items(&manifest, opts);
    Ok(data)
}

fn load_findings(pkg: &Path) -> Vec<Finding> {
    let Ok(bytes) = dfir_ai_overlay::read_file(&pkg.join("detections").join("findings.json"))
    else {
        return Vec::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

impl CaseData {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        kind: &str,
        key: &str,
        display: &str,
        time: &str,
        time_source: &str,
        where_: &str,
        ref_: &str,
    ) {
        if key.is_empty() {
            return;
        }
        let entry = self
            .items
            .entry((kind.to_string(), key.to_string()))
            .or_insert_with(|| Occurrence {
                case: self.case.label.clone(),
                first_seen: time.to_string(),
                last_seen: time.to_string(),
                time_source: time_source.to_string(),
                display: display.to_string(),
                ..Default::default()
            });
        entry.count += 1;
        if time < entry.first_seen.as_str() || entry.first_seen.is_empty() {
            entry.first_seen = time.to_string();
        }
        if time > entry.last_seen.as_str() {
            entry.last_seen = time.to_string();
        }
        if !where_.is_empty() && !entry.r#where.contains(&where_.to_string()) {
            entry.r#where.push(where_.to_string());
        }
        if !ref_.is_empty() && !entry.refs.contains(&ref_.to_string()) {
            entry.refs.push(ref_.to_string());
        }
    }

    fn collect_items(&mut self, manifest: &Manifest, opts: &Options) {
        let events = self.events.clone();
        for ev in &events {
            let time = ev.timestamp.clone().unwrap_or_default();
            let source = "event";
            let where_ = if ev.source_path.is_empty() {
                String::new()
            } else {
                ev.source_path.clone()
            };
            let ref_ = if ev.id.is_empty() {
                String::new()
            } else {
                ev.id.clone()
            };
            if let Some(s) = &ev.session_id {
                self.add("session", s, s, &time, source, &where_, &ref_);
            }
            if let Some(a) = &ev.agent_id {
                self.add("agent", a, a, &time, source, &where_, &ref_);
            }
            if !ev.tool_call_id.is_empty() {
                self.add(
                    "tool_call",
                    &ev.tool_call_id,
                    &ev.tool_call_id,
                    &time,
                    source,
                    &where_,
                    &ref_,
                );
            }
            if !ev.mcp_server.is_empty() {
                self.add(
                    "mcp_server",
                    &ev.mcp_server,
                    &ev.mcp_server,
                    &time,
                    source,
                    &where_,
                    &ref_,
                );
            }
            if !ev.mcp_tool.is_empty() {
                let key = if ev.mcp_server.is_empty() {
                    ev.mcp_tool.clone()
                } else {
                    format!("{}/{}", ev.mcp_server, ev.mcp_tool)
                };
                self.add("mcp_tool", &key, &key, &time, source, &where_, &ref_);
            }
            if !ev.network_destination.is_empty() {
                let h = netdest::host(&ev.network_destination);
                if !h.is_empty() {
                    self.add("destination", &h, &h, &time, source, &where_, &ref_);
                }
            }
            for dest in netdest::extract(&ev.command) {
                let h = netdest::host(&dest);
                if !h.is_empty() {
                    self.add("destination", &h, &h, &time, source, &where_, &ref_);
                }
            }
            if !ev.command.is_empty() {
                self.add(
                    "command",
                    &ev.command,
                    &ev.command,
                    &time,
                    source,
                    &where_,
                    &ref_,
                );
            }
            if !ev.file.is_empty() {
                self.add("file", &ev.file, &ev.file, &time, source, &where_, &ref_);
            }
            // Secrets: fingerprint only, never the value.
            let mut blob = String::new();
            blob.push_str(&ev.command);
            blob.push('\n');
            blob.push_str(&ev.text);
            let cap = opts.max_secret_bytes();
            if blob.len() > cap {
                blob.truncate(cap);
            }
            for fp in dfir_ai_detect::secret_fingerprints(blob.as_bytes()) {
                self.add(
                    "secret",
                    &fp.fingerprint,
                    &fp.kind,
                    &time,
                    source,
                    &where_,
                    &ref_,
                );
            }
        }
        // MCP inventory from the analysis pass.
        if let Ok(bytes) = dfir_ai_overlay::read_file(
            &PathBuf::from(&self.case.path)
                .join("detections")
                .join("mcp-audit.json"),
        ) {
            if let Ok(inv) = serde_json::from_slice::<Inventory>(&bytes) {
                for srv in &inv.servers {
                    let key = if srv.host.is_empty() {
                        srv.name.clone()
                    } else {
                        format!("{}:{}", srv.host, srv.name)
                    };
                    self.add("mcp_server", &key, &srv.name, "", "mcp-audit", "", "");
                }
            }
        }
        // Account identities from detections/accounts.json, when present.
        if let Ok(bytes) = dfir_ai_overlay::read_file(
            &PathBuf::from(&self.case.path)
                .join("detections")
                .join("accounts.json"),
        ) {
            if let Ok(vals) = serde_json::from_slice::<Vec<serde_json::Value>>(&bytes) {
                for v in &vals {
                    if let Some(email) = v.get("email").and_then(|x| x.as_str()) {
                        if !email.is_empty() {
                            self.add(
                                "account",
                                &format!("email:{email}"),
                                email,
                                "",
                                "accounts",
                                "",
                                "",
                            );
                        }
                    }
                    if let Some(uuid) = v.get("account_uuid").and_then(|x| x.as_str()) {
                        if !uuid.is_empty() {
                            self.add(
                                "account",
                                &format!("account_uuid:{uuid}"),
                                uuid,
                                "",
                                "accounts",
                                "",
                                "",
                            );
                        }
                    }
                }
            }
        }
        // Instruction files: hash the file, never quote it.
        for art in &manifest.artifacts {
            let lp = art.logical_path.to_lowercase();
            if matches!(
                lp.as_str(),
                "claude.md" | "agents.md" | "gemini.md" | ".muserules"
            ) || lp.ends_with("/claude.md")
                || lp.ends_with("/agents.md")
                || lp.ends_with("/gemini.md")
                || lp.ends_with("/.muserules")
            {
                let key = if art.stored_sha256.is_empty() {
                    art.logical_path.clone()
                } else {
                    art.stored_sha256.clone()
                };
                self.add(
                    "instruction_file",
                    &key,
                    &art.logical_path,
                    "",
                    "manifest",
                    "",
                    "",
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Run.
// ---------------------------------------------------------------------------

fn kind_rank(kind: &str) -> usize {
    match kind {
        "session" => 0,
        "agent" => 1,
        "tool_call" => 2,
        "mcp_server" => 3,
        "mcp_tool" => 4,
        "destination" => 5,
        "command" => 6,
        "file" => 7,
        "secret" => 8,
        "instruction_file" => 9,
        "account" => 10,
        _ => 11,
    }
}

pub fn run(pkgs: &[&Path], opts: &Options) -> Result<Report, CrossCaseError> {
    if pkgs.len() < 2 {
        return Err(CrossCaseError::TooFew);
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut used_labels: HashSet<String> = HashSet::new();
    let mut datas: Vec<CaseData> = Vec::new();
    for pkg in pkgs {
        let abs = std::fs::canonicalize(pkg)
            .unwrap_or_else(|_| pkg.to_path_buf())
            .display()
            .to_string();
        if !seen.insert(abs.clone()) {
            return Err(CrossCaseError::Duplicate(abs));
        }
        let base = pkg
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| abs.clone());
        // Two hosts sealing the same incident id produce the same
        // directory name; disambiguate by host so the join can tell
        // the cases apart (otherwise `cases.len() < 2` drops every
        // shared item).
        let label = if used_labels.insert(base.clone()) {
            base
        } else {
            let host = dfir_ai_casepkg::read_manifest(pkg)
                .map(|m| m.host)
                .unwrap_or_default();
            if host.is_empty() {
                format!("{base}-{}", used_labels.len())
            } else {
                format!("{base}@{host}")
            }
        };
        let data = load_case(pkg, &label, opts)?;
        if data.case.unverified && !opts.allow_unverified {
            return Err(CrossCaseError::Unverified(label));
        }
        datas.push(data);
    }

    // Index items by (kind, key) across cases.
    let mut index: BTreeMap<(String, String), Vec<Occurrence>> = BTreeMap::new();
    for data in &datas {
        for ((kind, key), occ) in &data.items {
            index
                .entry((kind.clone(), key.clone()))
                .or_default()
                .push(occ.clone());
        }
    }

    let mut shared: Vec<Shared> = Vec::new();
    let mut identity_links: Vec<IdentityLink> = Vec::new();
    let mut timeline: Vec<TimelineEntry> = Vec::new();
    for ((kind, key), occs) in &index {
        if occs.len() < 2 {
            continue;
        }
        let mut cases: Vec<String> = occs.iter().map(|o| o.case.clone()).collect();
        cases.sort();
        cases.dedup();
        if cases.len() < 2 {
            continue;
        }
        let mut occs = occs.clone();
        occs.sort_by(|a, b| a.case.cmp(&b.case));
        shared.push(Shared {
            kind: kind.clone(),
            key: key.clone(),
            cases: cases.clone(),
            occurrences: occs.clone(),
        });
        if kind == "account" {
            identity_links.push(IdentityLink {
                kind: kind.clone(),
                key: key.clone(),
                cases,
            });
        }
        for occ in &occs {
            if !occ.first_seen.is_empty() {
                timeline.push(TimelineEntry {
                    time: occ.first_seen.clone(),
                    case: occ.case.clone(),
                    kind: kind.clone(),
                    key: key.clone(),
                    display: occ.display.clone(),
                });
            }
        }
    }
    shared.sort_by(|a, b| {
        kind_rank(&a.kind)
            .cmp(&kind_rank(&b.kind))
            .then_with(|| a.key.cmp(&b.key))
    });
    identity_links.sort_by(|a, b| a.key.cmp(&b.key));
    timeline.sort_by(|a, b| a.time.cmp(&b.time).then_with(|| a.case.cmp(&b.case)));

    let cap = opts.max_timeline();
    let omitted = timeline.len().saturating_sub(cap);
    timeline.truncate(cap);

    let mut report = Report {
        schema: SCHEMA.to_string(),
        cases: datas.iter().map(|d| d.case.clone()).collect(),
        shared,
        identity_links,
        timeline,
        notes: Vec::new(),
        omitted,
    };
    if report.cases.iter().any(|c| c.unverified) {
        report.notes.push(
            "one or more cases failed integrity verification; results are best-effort".to_string(),
        );
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// URL identity.
// ---------------------------------------------------------------------------

/// Fingerprint a URL for cross-case comparison. The key is a SHA-256 of the
/// normalized form (lowercased scheme and host, port, path, sorted query
/// names with fingerprinted values, fingerprinted fragment). The display
/// form drops userinfo and replaces query values with `<sha256:…>`, then
/// masks any remaining secrets.
pub fn url_identity(url: &str) -> (String, String) {
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("".to_string(), url),
    };
    let (authority, after) = match rest.find(|c| ['/', '?', '#'].contains(&c)) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let (host, port) = split_host_port(hostport);
    let (path_query, fragment) = match after.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (after, None),
    };
    let (path, query) = match path_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_query, None),
    };
    let mut norm = format!("{scheme}://{host}");
    if !port.is_empty() {
        norm.push(':');
        norm.push_str(&port);
    }
    norm.push_str(path);
    if let Some(q) = query {
        let mut pairs: Vec<(&str, &str)> = Vec::new();
        for part in q.split('&') {
            if part.is_empty() {
                continue;
            }
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            pairs.push((k, v));
        }
        pairs.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
        let mut first = true;
        for (k, v) in &pairs {
            if !first {
                norm.push('&');
            }
            first = false;
            norm.push_str(k);
            norm.push('=');
            norm.push_str(&sha256_hex(v.as_bytes()));
        }
    }
    if let Some(f) = fragment {
        norm.push('#');
        norm.push_str(&sha256_hex(f.as_bytes()));
    }
    let key = sha256_hex(norm.as_bytes());
    let mut display = format!("{scheme}://{host}");
    if !port.is_empty() {
        display.push(':');
        display.push_str(&port);
    }
    display.push_str(path);
    if let Some(q) = query {
        let mut parts: Vec<String> = Vec::new();
        for part in q.split('&') {
            if part.is_empty() {
                continue;
            }
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            if v.is_empty() {
                parts.push(k.to_string());
            } else {
                parts.push(format!("{k}=<sha256:{}>", &sha256_hex(v.as_bytes())[..12]));
            }
        }
        if !parts.is_empty() {
            display.push('?');
            display.push_str(&parts.join("&"));
        }
    }
    (key, dfir_ai_detect::mask_secrets(&display))
}

fn split_host_port(authority: &str) -> (String, String) {
    if let Some(stripped) = authority.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            let host = stripped[..end].to_string();
            let port = stripped[end + 1..]
                .strip_prefix(':')
                .unwrap_or("")
                .to_string();
            return (host, port);
        }
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_ascii_lowercase(), p.to_string())
        }
        _ => (authority.to_ascii_lowercase(), String::new()),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let mut out = String::with_capacity(64);
    for b in h.finalize() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn parse_ts(s: &str) -> Option<i64> {
    if let Some(t) = parse_rfc3339(s) {
        return Some(t);
    }
    // Naive "2006-01-02 15:04:05" fallback.
    parse_rfc3339(&format!("{}Z", s.replace(' ', "T")))
}

pub fn rfc3339(secs: i64) -> String {
    let secs = secs.max(0);
    format_rfc3339(UNIX_EPOCH + Duration::from_secs(secs as u64))
}

// ---------------------------------------------------------------------------
// Text rendering.
// ---------------------------------------------------------------------------

pub fn write_text(report: &Report) -> String {
    let mut out = String::new();
    out.push_str("Cross-case report\n");
    out.push_str(&format!("schema: {}\n", report.schema));
    out.push_str(&format!("cases: {}\n", report.cases.len()));
    for c in &report.cases {
        out.push_str(&format!(
            "- {} ({}) host={} events={} findings={} integrity={} signature={}\n",
            dfir_ai_sanitize::terminal(&c.label),
            dfir_ai_sanitize::terminal(&c.path),
            dfir_ai_sanitize::terminal(&c.host),
            c.events,
            c.findings,
            c.integrity.result,
            c.integrity.signature
        ));
    }
    out.push_str(&format!("shared items: {}\n", report.shared.len()));
    for s in &report.shared {
        out.push_str(&format!(
            "- {} {} in {}\n",
            s.kind,
            dfir_ai_sanitize::terminal(&s.key),
            s.cases.join(", ")
        ));
    }
    if !report.identity_links.is_empty() {
        out.push_str("identity links:\n");
        for l in &report.identity_links {
            out.push_str(&format!(
                "- {} {} in {}\n",
                l.kind,
                dfir_ai_sanitize::terminal(&l.key),
                l.cases.join(", ")
            ));
        }
    }
    if !report.timeline.is_empty() {
        out.push_str("timeline:\n");
        for t in report.timeline.iter().take(50) {
            out.push_str(&format!(
                "- {} {} {} {}\n",
                t.time,
                dfir_ai_sanitize::terminal(&t.case),
                t.kind,
                dfir_ai_sanitize::terminal(&t.key)
            ));
        }
    }
    if report.omitted > 0 {
        out.push_str(&format!("omitted {} timeline entries\n", report.omitted));
    }
    for n in &report.notes {
        out.push_str(&format!("note: {}\n", dfir_ai_sanitize::terminal(n)));
    }
    out
}

// ---------------------------------------------------------------------------
// Graph.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHash {
    pub path: String,
    #[serde(default)]
    pub sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphCase {
    pub label: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub case_id: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub unverified: bool,
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub files: Vec<FileHash>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphOptions {
    /// Join on session/agent/tool-call identifiers across cases.
    pub joins: bool,
    /// Include file-hash nodes.
    pub files: bool,
}

impl Default for GraphOptions {
    fn default() -> Self {
        Self {
            joins: true,
            files: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub cases: Vec<String>,
    #[serde(default)]
    pub count: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub cases: Vec<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossFinding {
    pub id: String,
    pub severity: String,
    pub title: String,
    #[serde(default)]
    pub cases: Vec<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphSummary {
    #[serde(default)]
    pub cases: usize,
    #[serde(default)]
    pub nodes: usize,
    #[serde(default)]
    pub edges: usize,
    #[serde(default)]
    pub joins: usize,
    #[serde(default)]
    pub findings: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Graph {
    pub schema: String,
    #[serde(default)]
    pub summary: GraphSummary,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub edges: Vec<Edge>,
    #[serde(default)]
    pub findings: Vec<CrossFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default)]
    pub omitted: usize,
    #[serde(default)]
    pub unverified: Vec<String>,
}

fn add_node(nodes: &mut Vec<Node>, id: String, kind: &str, label: String, case: &str) {
    if let Some(n) = nodes.iter_mut().find(|n| n.id == id) {
        n.count += 1;
        if !n.cases.contains(&case.to_string()) {
            n.cases.push(case.to_string());
        }
    } else {
        nodes.push(Node {
            id,
            kind: kind.to_string(),
            label,
            cases: vec![case.to_string()],
            count: 1,
        });
    }
}

fn add_edge(
    edges: &mut Vec<Edge>,
    from: String,
    to: String,
    kind: &str,
    confidence: &str,
    case: &str,
) {
    if let Some(e) = edges
        .iter_mut()
        .find(|e| e.from == from && e.to == to && e.kind == kind)
    {
        if !e.cases.contains(&case.to_string()) {
            e.cases.push(case.to_string());
        }
    } else {
        edges.push(Edge {
            from,
            to,
            kind: kind.to_string(),
            confidence: confidence.to_string(),
            cases: vec![case.to_string()],
            ..Default::default()
        });
    }
}

pub fn build_graph(cases: Vec<GraphCase>, opts: GraphOptions) -> Graph {
    let mut nodes: Vec<Node> = Vec::new();
    let mut edges: Vec<Edge> = Vec::new();
    let mut findings: Vec<CrossFinding> = Vec::new();
    let mut unverified: Vec<String> = Vec::new();

    // Identifier -> set of case labels, for joins.
    let mut by_session: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut by_agent: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut by_tool_call: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for gc in &cases {
        let case_node = format!("case:{}", gc.label);
        add_node(
            &mut nodes,
            case_node.clone(),
            "case",
            gc.label.clone(),
            &gc.label,
        );
        if gc.unverified {
            unverified.push(gc.label.clone());
        }
        if !gc.host.is_empty() {
            let host_node = format!("host:{}", gc.host);
            add_node(
                &mut nodes,
                host_node.clone(),
                "host",
                gc.host.clone(),
                &gc.label,
            );
            add_edge(
                &mut edges,
                case_node.clone(),
                host_node,
                "on_host",
                "strong",
                &gc.label,
            );
        }
        for ev in &gc.events {
            if let Some(s) = &ev.session_id {
                if !s.is_empty() {
                    let node = format!("session:{s}");
                    add_node(&mut nodes, node.clone(), "session", s.clone(), &gc.label);
                    add_edge(
                        &mut edges,
                        case_node.clone(),
                        node,
                        "contains",
                        "strong",
                        &gc.label,
                    );
                    by_session
                        .entry(s.clone())
                        .or_default()
                        .insert(gc.label.clone());
                }
            }
            if let Some(a) = &ev.agent_id {
                if !a.is_empty() {
                    let node = format!("agent:{a}");
                    add_node(&mut nodes, node.clone(), "agent", a.clone(), &gc.label);
                    add_edge(
                        &mut edges,
                        case_node.clone(),
                        node,
                        "contains",
                        "strong",
                        &gc.label,
                    );
                    by_agent
                        .entry(a.clone())
                        .or_default()
                        .insert(gc.label.clone());
                }
            }
            if !ev.tool_call_id.is_empty() {
                by_tool_call
                    .entry(ev.tool_call_id.clone())
                    .or_default()
                    .insert(gc.label.clone());
            }
            if !ev.mcp_tool.is_empty() {
                let key = if ev.mcp_server.is_empty() {
                    ev.mcp_tool.clone()
                } else {
                    format!("{}/{}", ev.mcp_server, ev.mcp_tool)
                };
                let node = format!("mcp:{key}");
                add_node(&mut nodes, node.clone(), "mcp_tool", key, &gc.label);
                add_edge(
                    &mut edges,
                    case_node.clone(),
                    node,
                    "uses",
                    "strong",
                    &gc.label,
                );
            }
            if !ev.network_destination.is_empty() {
                let h = netdest::host(&ev.network_destination);
                if !h.is_empty() {
                    let node = format!("dest:{h}");
                    add_node(
                        &mut nodes,
                        node.clone(),
                        "destination",
                        h.clone(),
                        &gc.label,
                    );
                    add_edge(
                        &mut edges,
                        case_node.clone(),
                        node,
                        "reaches",
                        "strong",
                        &gc.label,
                    );
                }
            }
        }
        if opts.files {
            for f in &gc.files {
                if f.sha256.is_empty() {
                    continue;
                }
                let node = format!("file:{}", f.sha256);
                add_node(&mut nodes, node.clone(), "file", f.path.clone(), &gc.label);
                add_edge(
                    &mut edges,
                    case_node.clone(),
                    node,
                    "contains",
                    "strong",
                    &gc.label,
                );
            }
        }
    }

    let mut joins = 0usize;
    if opts.joins {
        for (id, labels) in &by_session {
            if labels.len() < 2 {
                continue;
            }
            joins += 1;
            let mut sorted: Vec<&String> = labels.iter().collect();
            sorted.sort();
            let mut iter = sorted.into_iter();
            let first = iter.next().unwrap().clone();
            for other in iter {
                add_edge(
                    &mut edges,
                    format!("case:{first}"),
                    format!("case:{other}"),
                    "shared_session",
                    "strong",
                    &first,
                );
            }
            // A shared session with a HIGH/CRITICAL finding in any case is
            // worth flagging on its own.
            let hot = cases.iter().any(|gc| {
                labels.contains(&gc.label)
                    && gc.findings.iter().any(|f| {
                        matches!(f.severity.as_str(), "HIGH" | "CRITICAL")
                            && f.session_id.as_deref() == Some(id.as_str())
                    })
            });
            if hot {
                findings.push(CrossFinding {
                    id: format!("shared-session:{id}"),
                    severity: "HIGH".to_string(),
                    title: "session appears in multiple cases with a high-severity finding"
                        .to_string(),
                    cases: labels.iter().cloned().collect(),
                    note: "same session id in more than one case".to_string(),
                });
            }
        }
        for labels in by_agent.values() {
            if labels.len() < 2 {
                continue;
            }
            joins += 1;
            let mut sorted: Vec<&String> = labels.iter().collect();
            sorted.sort();
            let mut iter = sorted.into_iter();
            let first = iter.next().unwrap().clone();
            for other in iter {
                add_edge(
                    &mut edges,
                    format!("case:{first}"),
                    format!("case:{other}"),
                    "shared_agent",
                    "strong",
                    &first,
                );
            }
        }
        for labels in by_tool_call.values() {
            if labels.len() < 2 {
                continue;
            }
            joins += 1;
            let mut sorted: Vec<&String> = labels.iter().collect();
            sorted.sort();
            let mut iter = sorted.into_iter();
            let first = iter.next().unwrap().clone();
            for other in iter {
                add_edge(
                    &mut edges,
                    format!("case:{first}"),
                    format!("case:{other}"),
                    "shared_tool_call",
                    "strong",
                    &first,
                );
            }
        }
    }

    let mut graph = Graph {
        schema: GRAPH_SCHEMA.to_string(),
        nodes,
        edges,
        findings,
        unverified,
        ..Default::default()
    };
    graph.summary = GraphSummary {
        cases: cases.len(),
        nodes: graph.nodes.len(),
        edges: graph.edges.len(),
        joins,
        findings: graph.findings.len(),
    };
    graph
}

pub fn write_graph_text(graph: &Graph) -> String {
    let mut out = String::new();
    out.push_str("Cross-case graph\n");
    out.push_str(&format!("schema: {}\n", graph.schema));
    out.push_str(&format!(
        "cases: {} nodes: {} edges: {} joins: {} findings: {}\n",
        graph.summary.cases,
        graph.summary.nodes,
        graph.summary.edges,
        graph.summary.joins,
        graph.summary.findings
    ));
    out.push_str("joins:\n");
    let mut shown = 0;
    for e in &graph.edges {
        if e.from.starts_with("case:") && e.to.starts_with("case:") {
            out.push_str(&format!(
                "- {} --{}({})--> {}\n",
                dfir_ai_sanitize::terminal(&e.from),
                e.kind,
                e.confidence,
                dfir_ai_sanitize::terminal(&e.to)
            ));
            shown += 1;
            if shown >= 60 {
                break;
            }
        }
    }
    if shown == 0 {
        out.push_str("- (none)\n");
    }
    if !graph.findings.is_empty() {
        out.push_str("findings:\n");
        for f in &graph.findings {
            out.push_str(&format!(
                "- [{}] {} in {}\n",
                f.severity,
                dfir_ai_sanitize::terminal(&f.title),
                f.cases.join(", ")
            ));
        }
    }
    if !graph.unverified.is_empty() {
        out.push_str(&format!("unverified: {}\n", graph.unverified.join(", ")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn ev(id: &str, session: Option<&str>, agent: Option<&str>, tool_call: &str) -> Event {
        Event {
            id: id.to_string(),
            session_id: session.map(str::to_string),
            agent_id: agent.map(str::to_string),
            tool_call_id: tool_call.to_string(),
            timestamp: Some("2026-01-01T00:00:00Z".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn url_identity_drops_credentials_and_fingerprints_values() {
        let (k1, d1) = url_identity("https://user:pass@Example.com:8443/path?token=secret123&x=1");
        let (k2, d2) =
            url_identity("https://other:creds@example.com:8443/path?token=different&x=1");
        assert_ne!(k1, k2);
        assert!(!d1.contains("user") && !d1.contains("pass") && !d1.contains("secret123"));
        assert!(!d2.contains("other") && !d2.contains("different"));
        assert!(d1.contains("<sha256:"));
        // Same URL, different credentials: same identity.
        let (k3, _) = url_identity("https://a:b@example.com:8443/path?token=secret123&x=1");
        assert_eq!(k1, k3);
    }

    #[test]
    fn parse_ts_handles_naive_and_rfc3339() {
        assert_eq!(parse_ts("2026-01-01T00:00:00Z"), Some(1767225600));
        assert_eq!(parse_ts("2026-01-01 00:00:00"), Some(1767225600));
        assert_eq!(parse_ts("not-a-date"), None);
    }

    #[test]
    fn run_requires_two_packages() {
        let dir = std::env::temp_dir().join("cc-run-one");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(matches!(
            run(&[dir.as_path()], &Options::default()),
            Err(CrossCaseError::TooFew)
        ));
    }

    #[test]
    fn build_graph_joins_shared_session() {
        let cases = vec![
            GraphCase {
                label: "a".into(),
                events: vec![ev("e1", Some("s1"), Some("ag1"), "tc1")],
                ..Default::default()
            },
            GraphCase {
                label: "b".into(),
                events: vec![ev("e2", Some("s1"), Some("ag1"), "tc2")],
                ..Default::default()
            },
        ];
        let g = build_graph(cases, GraphOptions::default());
        assert_eq!(g.summary.cases, 2);
        assert!(g.summary.joins >= 1);
        assert!(g.edges.iter().any(|e| e.kind == "shared_session"));
        let text = write_graph_text(&g);
        assert!(text.contains("shared_session"));
    }

    #[test]
    fn write_text_renders_report() {
        let report = Report {
            schema: SCHEMA.to_string(),
            cases: vec![Case {
                label: "a".into(),
                path: "/tmp/a".into(),
                integrity: Integrity {
                    result: "VERIFIED".into(),
                    signature: "none".into(),
                    ..Default::default()
                },
                ..Default::default()
            }],
            shared: vec![Shared {
                kind: "session".into(),
                key: "s1".into(),
                cases: vec!["a".into(), "b".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let text = write_text(&report);
        assert!(text.contains("session s1"));
        assert!(text.contains("VERIFIED"));
    }

    #[test]
    fn correlate_cases_still_works() {
        let cases = vec![
            CaseSummary {
                case_id: "a".into(),
                event_ids: vec!["e1".into()],
            },
            CaseSummary {
                case_id: "b".into(),
                event_ids: vec!["e1".into()],
            },
        ];
        assert_eq!(correlate_cases(&cases).len(), 1);
    }
}
