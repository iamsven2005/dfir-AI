//! Port of `.upstream/internal/ioc/hunt.go` and `lockfile.go`: evaluates
//! incidents against events, MCP inventory, editor extensions, endpoint and
//! external log records, and a directory walk (lockfiles, installed files
//! and shell rc files).
//!
//! The Go `casepkg` manifest/store surface (collected artifacts and raw
//! transcript scanning) is deferred: there is no Rust store to read from
//! yet, so `Inputs::raw_transcripts` is accepted but has no effect.
//! Shell stage splitting is a local approximation of `shellshape.Stages`
//! (split on `&&`, `||`, `;`, `|`, newlines, respecting quotes; heredoc
//! bodies dropped), and host extraction is a local approximation of
//! `netdest.Extract` (URL hosts only).

use crate::{
    cidr_contains, format_rfc3339, glob_match, is_prefix_frag, parse_rfc3339, path_basename,
    port_range, Incident, Indicator, KIND_CIDR, KIND_FAVICON, KIND_FIELD, KIND_GLOB, KIND_MD5,
    KIND_PACKAGE, KIND_PATH, KIND_PORT, KIND_SHA256, WHERE_MENTIONED, WHERE_OBSERVED, WHERE_OUTPUT,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const LOG_SURFACE: &str = "endpoint and external log records";

/// A package the case says is installed or configured.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PkgRef {
    pub ecosystem: String, // npm | pypi
    pub name: String,
    pub version: String,  // "" when unknown
    pub evidence: String, // where the reference was found
}

/// An editor extension the evidence says is installed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtRef {
    pub id: String,      // publisher.name
    pub version: String, // "" when unknown
    pub evidence: String,
    pub time: String, // install time from the editor's registry, when recorded
}

/// One normalized agent event (the fields hunt needs from `schema.Event`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventInput {
    pub event_type: String, // tool_call | tool_result | human_prompt | model_response | ...
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub tool_call_id: String,
    #[serde(default)]
    pub command: String, // full command for tool_call
    #[serde(default)]
    pub file: String, // file the agent touched, for tool_call
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub timestamp: String, // RFC 3339
    #[serde(default)]
    pub timestamp_src: String,
    #[serde(default)]
    pub corroboration: String,
}

/// One endpoint / external log record (the fields hunt needs from
/// `endpoint.Record`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogRecord {
    #[serde(default)]
    pub time: String, // RFC 3339
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub ref_: String,
    #[serde(default)]
    pub cmdline: String,
    #[serde(default)]
    pub exe: String,
    #[serde(default)]
    pub parent_exe: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub dest_host: String,
    #[serde(default)]
    pub dest_ip: String,
    #[serde(default)]
    pub source_ip: String,
    #[serde(default)]
    pub file_path: String,
    #[serde(default)]
    pub container_image: String,
    #[serde(default)]
    pub container_name: String,
    #[serde(default)]
    pub details: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub resource: String,
    #[serde(default)]
    pub operation: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub subject_user: String,
    #[serde(default)]
    pub dest_port: i64,
    #[serde(default)]
    pub raw: BTreeMap<String, Vec<String>>,
}

impl LogRecord {
    pub fn time_unix(&self) -> Option<i64> {
        if self.time.is_empty() {
            None
        } else {
            parse_rfc3339(&self.time)
        }
    }
}

/// What one hunt looks at. Every surface is optional; the verdict names
/// the surfaces that were actually searched.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Inputs {
    #[serde(default)]
    pub events: Vec<EventInput>,
    #[serde(default)]
    pub packages: Vec<PkgRef>, // MCP inventory
    #[serde(default)]
    pub extensions: Vec<ExtRef>,
    #[serde(default)]
    pub records: Vec<LogRecord>,
    #[serde(default)]
    pub path: Option<PathBuf>, // directory to walk for lockfiles, files, rc files
    #[serde(default)]
    pub simulated: bool, // case built by `agentdfir simulate`
    #[serde(default)]
    pub raw_transcripts: bool, // accepted, currently no effect (see module docs)
}

/// One indicator seen in one place (aggregated).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hit {
    pub indicator: Indicator,
    #[serde(rename = "where")]
    pub where_: String, // OBSERVED | SEEN_IN_OUTPUT | MENTIONED
    pub surface: String,
    pub evidence: String, // first evidence reference
    pub count: usize,
    pub first_seen: String,
    pub last_seen: String,
    pub time_src: String, // transcript | file_mtime | log | install_record | ""
    #[serde(default)]
    pub in_window: String, // yes | no | after | "" (unknown)
    #[serde(default)]
    pub state: String, // corroboration state of the event, when from an event
}

/// The answer for one incident.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub incident: Incident,
    pub status: String, // HIT | SIMULATED | NO_EVIDENCE | INCONCLUSIVE
    pub reason: String,
    pub window: String, // evidence window searched
    #[serde(default)]
    pub surfaces: Vec<String>,
    #[serde(default)]
    pub hits: Vec<Hit>, // OBSERVED and SEEN_IN_OUTPUT
    #[serde(default)]
    pub mentions: Vec<Hit>,
    /// Low-confidence indicators seen. Never a HIT alone.
    #[serde(default)]
    pub context: Vec<Hit>,
    #[serde(default)]
    pub notes: Vec<String>,
}

struct Collector {
    incident: Incident,
    hits: Vec<Hit>,
    index: HashMap<(String, String, String), usize>,
}

impl Collector {
    fn new(incident: Incident) -> Self {
        Self {
            incident,
            hits: Vec::new(),
            index: HashMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        ind: &Indicator,
        where_: &str,
        surf: &str,
        evidence: &str,
        ts: &str,
        tsrc: &str,
        state: &str,
    ) {
        let key = (ind.label(), where_.to_string(), surf.to_string());
        let pos = match self.index.get(&key) {
            Some(&i) => i,
            None => {
                let i = self.hits.len();
                self.hits.push(Hit {
                    indicator: ind.clone(),
                    where_: where_.to_string(),
                    surface: surf.to_string(),
                    evidence: evidence.to_string(),
                    count: 0,
                    first_seen: String::new(),
                    last_seen: String::new(),
                    time_src: tsrc.to_string(),
                    in_window: String::new(),
                    state: state.to_string(),
                });
                self.index.insert(key, i);
                i
            }
        };
        let h = &mut self.hits[pos];
        h.count += 1;
        if !ts.is_empty() {
            if h.first_seen.is_empty() || ts < h.first_seen.as_str() {
                h.first_seen = ts.to_string();
            }
            if ts > h.last_seen.as_str() {
                h.last_seen = ts.to_string();
            }
        }
    }
}

static PKG_TOK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[\s"'(=,])((?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*)@v?(\d+\.\d+\.\d+[0-9a-z.+-]*)"#)
        .expect("pkg token regex")
});

static HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"://([^\s/:'"]+)"#).expect("host regex"));

/// Evaluates incidents against the inputs.
pub fn hunt_incidents(incs: &[Incident], in_: &Inputs) -> Vec<Verdict> {
    let mut cols: Vec<Collector> = incs.iter().cloned().map(Collector::new).collect();
    let mut surfaces: Vec<String> = Vec::new();
    let (mut oldest, mut newest) = (String::new(), String::new());

    // ---- normalized events
    if !in_.events.is_empty() {
        surfaces.push("agent tool calls and results".to_string());
    }
    let mut call_tool: HashMap<&str, &str> = HashMap::new();
    for ev in &in_.events {
        if ev.event_type == "tool_call" && !ev.tool_call_id.is_empty() {
            call_tool.insert(&ev.tool_call_id, &ev.tool);
        }
    }
    for ev in &in_.events {
        let ts = ev.timestamp.as_str();
        if ts.len() >= 10 && ev.timestamp_src != "database" {
            if oldest.is_empty() || ts < oldest.as_str() {
                oldest = ts.to_string();
            }
            if ts > newest.as_str() {
                newest = ts.to_string();
            }
        }
        // EventInput has no source path/line/artifact fields in the Rust
        // port, so the evidence reference is the event timestamp.
        let ref_ = ev.timestamp.clone();
        let mut pieces: Vec<(String, &str, &str)> = Vec::new();
        match ev.event_type.as_str() {
            "tool_call" => {
                if !ev.command.is_empty() {
                    for stage in split_stages(&strip_heredocs(&ev.command)) {
                        let w = if is_search_verb(verb_of(&stage)) {
                            WHERE_MENTIONED
                        } else {
                            WHERE_OBSERVED
                        };
                        pieces.push((stage, w, "command"));
                    }
                }
                if !ev.file.is_empty() {
                    pieces.push((ev.file.clone(), WHERE_OBSERVED, "file"));
                }
            }
            "tool_result" => {
                let w = if shell_tool(
                    call_tool
                        .get(ev.tool_call_id.as_str())
                        .copied()
                        .unwrap_or(""),
                ) || shell_tool(&ev.tool)
                {
                    WHERE_OUTPUT
                } else {
                    WHERE_MENTIONED
                };
                pieces.push((ev.summary.clone(), w, "tool_output"));
            }
            "human_prompt" | "model_response" => {
                pieces.push((ev.summary.clone(), WHERE_MENTIONED, "conversation"));
            }
            _ => continue,
        }
        for (text, where_, surf) in pieces {
            if text.trim().is_empty() {
                continue;
            }
            let low = text.to_lowercase();
            let pkgs: Vec<(String, String)> = PKG_TOK_RE
                .captures_iter(&low)
                .map(|c| (c[1].to_string(), c[2].to_string()))
                .collect();
            let hosts: Vec<String> = if surf == "command" {
                HOST_RE
                    .captures_iter(&text)
                    .map(|c| c[1].to_string())
                    .collect()
            } else {
                Vec::new()
            };
            for col in cols.iter_mut() {
                let indicators = col.incident.indicators.clone();
                for ind in &indicators {
                    let hit = match ind.kind.as_str() {
                        KIND_PACKAGE => {
                            pkgs.iter()
                                .any(|(n, v)| ind.match_package(&ind.ecosystem, n, v))
                                || (ind.versions.is_empty()
                                    && ind.from_version.is_empty()
                                    && ind.below_version.is_empty()
                                    && installs_package(&low, &ind.value))
                        }
                        KIND_SHA256 => false,
                        _ => ind.match_text(&low) || hosts.iter().any(|h| ind.match_host(h)),
                    };
                    if hit {
                        col.add(
                            ind,
                            where_,
                            surf,
                            &ref_,
                            ts,
                            "transcript",
                            &ev.corroboration,
                        );
                    }
                }
            }
        }
    }

    // ---- MCP inventory
    if !in_.packages.is_empty() {
        surfaces.push("MCP server packages".to_string());
    }
    for p in &in_.packages {
        for col in cols.iter_mut() {
            let indicators = col.incident.indicators.clone();
            for ind in &indicators {
                if ind.match_package(&p.ecosystem, &p.name, &p.version) {
                    col.add(
                        ind,
                        WHERE_OBSERVED,
                        "mcp_inventory",
                        &p.evidence,
                        "",
                        "",
                        "OBSERVED",
                    );
                }
            }
        }
    }

    // ---- editor extensions
    if !in_.extensions.is_empty() {
        surfaces.push("installed editor extensions".to_string());
    }
    for x in &in_.extensions {
        for col in cols.iter_mut() {
            let indicators = col.incident.indicators.clone();
            for ind in &indicators {
                if ind.match_extension(&x.id, &x.version) {
                    let tsrc = if x.time.is_empty() {
                        ""
                    } else {
                        "install_record"
                    };
                    col.add(
                        ind,
                        WHERE_OBSERVED,
                        "extension_inventory",
                        &x.evidence,
                        &x.time,
                        tsrc,
                        "OBSERVED",
                    );
                }
            }
        }
    }

    // ---- endpoint and external log records
    if !in_.records.is_empty() {
        surfaces.push(LOG_SURFACE.to_string());
    }
    for r in &in_.records {
        let mut blob = String::new();
        for s in [
            &r.cmdline,
            &r.exe,
            &r.parent_exe,
            &r.url,
            &r.dest_host,
            &r.dest_ip,
            &r.source_ip,
            &r.file_path,
            &r.container_image,
            &r.container_name,
            &r.details,
            &r.message,
            &r.resource,
            &r.operation,
            &r.user,
        ] {
            blob.push_str(s);
            blob.push('\n');
        }
        for values in r.raw.values() {
            for s in values {
                blob.push_str(s);
                blob.push('\n');
            }
        }
        let (ts, tsrc) = if r.time.is_empty() {
            ("", "")
        } else {
            (r.time.as_str(), "log")
        };
        let evidence = format!("{} ({})", r.ref_, r.source);
        scan_text(
            &mut cols,
            &blob.to_lowercase(),
            WHERE_OBSERVED,
            "endpoint_log",
            &evidence,
            ts,
            tsrc,
        );
        for col in cols.iter_mut() {
            let indicators = col.incident.indicators.clone();
            for ind in &indicators {
                if record_hit(ind, r) {
                    col.add(
                        ind,
                        WHERE_OBSERVED,
                        "endpoint_log",
                        &evidence,
                        ts,
                        tsrc,
                        "OBSERVED",
                    );
                }
            }
        }
    }

    // ---- a directory on disk
    let mut walk_notes: Vec<String> = Vec::new();
    if let Some(path) = &in_.path {
        surfaces.push(format!(
            "lockfiles, installed files and shell rc files under {}",
            path.display()
        ));
        walk_notes = walk_path(&mut cols, path);
    }

    let window = if oldest.is_empty() {
        String::new()
    } else {
        format!("{}..{}", &oldest[..10], &newest[..10])
    };
    let mut out = Vec::new();
    for col in cols {
        let mut v = Verdict {
            incident: col.incident.clone(),
            status: String::new(),
            reason: String::new(),
            window: window.clone(),
            surfaces: surfaces.clone(),
            hits: Vec::new(),
            mentions: Vec::new(),
            context: Vec::new(),
            notes: walk_notes.clone(),
        };
        for mut h in col.hits {
            h.in_window = in_window(&h, &col.incident);
            if h.where_ == WHERE_MENTIONED {
                v.mentions.push(h);
            } else if h.indicator.confidence == "low" {
                v.context.push(h);
            } else {
                v.hits.push(h);
            }
        }
        v.hits.sort_by_key(|h| std::cmp::Reverse(sev_rank(h)));
        if !v.hits.is_empty() && in_.simulated {
            v.status = "SIMULATED".into();
            v.reason = "indicators found in a case built by `agentdfir simulate`; synthetic, not a compromise".into();
        } else if !v.hits.is_empty() {
            v.status = "HIT".into();
            v.reason = format!("{} indicator(s) seen", v.hits.len());
        } else if !window.is_empty()
            && !col.incident.last_seen.is_empty()
            && &window[..10] > col.incident.last_seen.as_str()
        {
            v.status = "INCONCLUSIVE".into();
            v.reason = format!(
                "agent activity in this case starts {}, after the incident ({}..{}); activity from then is not in the evidence (transcripts are routinely cleaned up). Current-state checks (packages, configs, files) found nothing.",
                &window[..10], col.incident.first_seen, col.incident.last_seen
            );
        } else if surfaces.is_empty() {
            v.status = "INCONCLUSIVE".into();
            v.reason = "nothing to search".into();
        } else {
            v.status = "NO_EVIDENCE".into();
            v.reason = "no indicator found on the surfaces searched".into();
        }
        out.push(v);
    }
    out
}

fn shell_tool(t: &str) -> bool {
    matches!(
        t.to_lowercase().as_str(),
        "bash"
            | "shell"
            | "container.exec"
            | "exec_command"
            | "local_shell"
            | "execute_command"
            | "run_terminal_cmd"
            | "run_shell_command"
            | "bashoutput"
            | "terminal"
            | "run_command"
    )
}

fn sev_rank(h: &Hit) -> u8 {
    match h.indicator.severity(&h.where_) {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        _ => 1,
    }
}

fn in_window(h: &Hit, inc: &Incident) -> String {
    if h.first_seen.is_empty() || inc.first_seen.is_empty() || h.first_seen.len() < 10 {
        return String::new();
    }
    let d = &h.first_seen[..10];
    let last = if inc.last_seen.is_empty() {
        "9999-12-31"
    } else {
        inc.last_seen.as_str()
    };
    if d >= inc.first_seen.as_str() {
        if d <= last {
            "yes".to_string()
        } else {
            "after".to_string()
        }
    } else {
        "no".to_string()
    }
}

/// An install command naming the package without a version
/// (`npm i keyv`, `pnpm add codexui-android`).
fn installs_package(low_cmd: &str, name: &str) -> bool {
    if !low_cmd.contains(name) {
        return false;
    }
    let re = Regex::new(&format!(
        r"\b(npm|pnpm|yarn|bun)\s+(i|install|add)\b[^;&|\n]*(\s|^){}(\s|$|@)",
        regex::escape(name)
    ));
    re.is_ok_and(|re| re.is_match(low_cmd))
}

fn scan_text(
    cols: &mut [Collector],
    low: &str,
    where_: &str,
    surf: &str,
    ref_: &str,
    ts: &str,
    tsrc: &str,
) {
    let mut pkgs: Option<Vec<(String, String)>> = None;
    for col in cols.iter_mut() {
        let indicators = col.incident.indicators.clone();
        for ind in &indicators {
            match ind.kind.as_str() {
                KIND_SHA256 => continue,
                KIND_PACKAGE => {
                    let parsed = pkgs.get_or_insert_with(|| {
                        PKG_TOK_RE
                            .captures_iter(low)
                            .map(|c| (c[1].to_string(), c[2].to_string()))
                            .collect()
                    });
                    if parsed
                        .iter()
                        .any(|(n, v)| ind.match_package(&ind.ecosystem, n, v))
                    {
                        col.add(ind, where_, surf, ref_, ts, tsrc, "OBSERVED");
                    }
                }
                _ => {
                    if ind.match_text(low) {
                        col.add(ind, where_, surf, ref_, ts, tsrc, "OBSERVED");
                    }
                }
            }
        }
    }
}

// ---- record-only kinds: named fields of one log record, never free text

fn record_hit(ind: &Indicator, r: &LogRecord) -> bool {
    match ind.kind.as_str() {
        KIND_SHA256 | KIND_MD5 => hash_in(r, &ind.kind, &ind.value),
        KIND_FIELD => {
            if crate::decoys::skip_record(ind, r) || crate::decoys::in_planting(ind, r) {
                return false;
            }
            let want = if ind.low.is_empty() {
                ind.value.to_lowercase()
            } else {
                ind.low.clone()
            };
            ind.fields.iter().any(|f| {
                field_values(r, f).iter().any(|v| {
                    !v.is_empty() && field_match(f, &v.to_lowercase(), &want, ind.children)
                })
            })
        }
        KIND_CIDR => {
            let Some((net, bits)) = ind.cidr else {
                return false;
            };
            let prefix = (net, bits);
            [r.source_ip.as_str(), r.dest_ip.as_str()]
                .iter()
                .filter_map(|s| parse_addr_or_port(s))
                .any(|a| cidr_contains(&prefix, a))
        }
        KIND_GLOB => !r.file_path.is_empty() && glob_match(&ind.value, &r.file_path),
        KIND_FAVICON => r
            .raw
            .get("http.favicon_mmh3")
            .is_some_and(|vs| vs.iter().any(|v| v == &ind.value)),
        KIND_PORT => match port_range(&ind.value) {
            Some((lo, hi)) => (lo..=hi).contains(&r.dest_port),
            None => false,
        },
        _ => false,
    }
}

fn parse_addr_or_port(s: &str) -> Option<std::net::IpAddr> {
    if let Ok(a) = s.parse() {
        return Some(a);
    }
    // Azure storage logs write ip:port.
    let (addr, port) = s.rsplit_once(':')?;
    if port.parse::<u16>().is_ok() {
        addr.parse().ok()
    } else {
        None
    }
}

fn hash_in(r: &LogRecord, kind: &str, want: &str) -> bool {
    if let Some(vs) = r.raw.get(kind) {
        if vs.iter().any(|v| v.eq_ignore_ascii_case(want)) {
            return true;
        }
    }
    if let Some(hashes) = r.raw.get("Hashes") {
        for hs in hashes {
            for h in hs.split(',') {
                if let Some((k, v)) = h.trim().split_once('=') {
                    if k.eq_ignore_ascii_case(kind) && v.eq_ignore_ascii_case(want) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Returns a record field by name: `cmdline`, `url`, `user` and
/// `file_name` read the normalized record, any other name a Raw source key.
fn field_values(r: &LogRecord, f: &str) -> Vec<String> {
    match f {
        "cmdline" => vec![r.cmdline.clone()],
        "url" => vec![r.url.clone()],
        "user" => vec![r.user.clone(), r.subject_user.clone()],
        "file_name" => [r.file_path.as_str(), r.exe.as_str()]
            .into_iter()
            .filter(|p| !p.is_empty())
            .map(|p| path_basename(&p.replace('\\', "/")).to_string())
            .collect(),
        _ => r.raw.get(f).cloned().unwrap_or_default(),
    }
}

const TEXT_FIELDS: &[&str] = &[
    "cmdline",
    "url",
    "c-uri",
    "cs-uri",
    "cs-uri-query",
    "RequestUri",
    "http.http_request_body",
    "http.http_response_body",
    "tcp.payload",
];

fn field_match(f: &str, got: &str, want: &str, children: bool) -> bool {
    if TEXT_FIELDS.contains(&f) {
        let got = if matches!(
            f,
            "url" | "c-uri" | "cs-uri" | "cs-uri-query" | "RequestUri"
        ) {
            percent_decode(got)
        } else {
            got.to_string()
        };
        return token_in(&got, want);
    }
    if got == want {
        return true;
    }
    if want.ends_with('-') || want.ends_with('_') || want.ends_with('/') {
        return got.starts_with(want);
    }
    children && (got.starts_with(&format!("{want}/")) || got.starts_with(&format!("{want}?")))
}

fn token_in(got: &str, want: &str) -> bool {
    let mut off = 0;
    while !want.is_empty() {
        let Some(rel) = got[off..].find(want) else {
            return false;
        };
        let i = off + rel;
        let end = i + want.len();
        let before = i == 0 || !alnum(want.as_bytes()[0]) || !alnum(got.as_bytes()[i - 1]);
        let after = end == got.len()
            || !alnum(want.as_bytes()[want.len() - 1])
            || !alnum(got.as_bytes()[end]);
        if before && after {
            return true;
        }
        off = i + 1;
    }
    false
}

fn alnum(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = hex2(&bytes[i + 1..i + 3]) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex2(b: &[u8]) -> Result<u8, ()> {
    let v = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(()),
    };
    Ok(v(b[0])? << 4 | v(b[1])?)
}

// ---- shell stage splitting (local approximation of shellshape.Stages)

fn is_search_verb(verb: &str) -> bool {
    matches!(
        verb.to_lowercase().as_str(),
        "grep"
            | "egrep"
            | "fgrep"
            | "rg"
            | "ag"
            | "ack"
            | "echo"
            | "printf"
            | "cat"
            | "sed"
            | "awk"
            | "jq"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "wc"
            | "ls"
            | "test"
            | "stat"
            | "file"
            | "strings"
            | "diff"
            | "sort"
            | "uniq"
            | "cut"
            | "tr"
    )
}

fn verb_of(stage: &str) -> &str {
    stage
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_start_matches(['(', '{', '['])
}

fn split_stages(cmd: &str) -> Vec<String> {
    let mut stages = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let bytes: Vec<char> = cmd.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) => {
                cur.push(c);
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    cur.push(c);
                }
                '&' if bytes.get(i + 1) == Some(&'&') => {
                    stages.push(std::mem::take(&mut cur));
                    i += 1;
                }
                '|' if bytes.get(i + 1) == Some(&'|') => {
                    stages.push(std::mem::take(&mut cur));
                    i += 1;
                }
                ';' | '|' | '\n' => stages.push(std::mem::take(&mut cur)),
                _ => cur.push(c),
            },
        }
        i += 1;
    }
    if !cur.trim().is_empty() {
        stages.push(cur);
    }
    stages
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Drops heredoc bodies (lines after `<<TAG` until the terminator line).
fn strip_heredocs(cmd: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut terminator: Option<String> = None;
    for line in cmd.split('\n') {
        if let Some(term) = &terminator {
            if line.trim() == term.as_str() {
                terminator = None;
            }
            continue;
        }
        out.push(line);
        if let Some(marker) = heredoc_marker(line) {
            terminator = Some(marker);
        }
    }
    out.join("\n")
}

fn heredoc_marker(line: &str) -> Option<String> {
    let idx = line.find("<<")?;
    let rest = &line[idx + 2..];
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    let rest = rest.trim_start();
    let mut end = rest.len();
    for (i, c) in rest.char_indices() {
        if c.is_whitespace() || c == '\'' || c == '"' {
            end = i;
            break;
        }
    }
    let marker = rest[..end].trim_matches(['\'', '"']);
    if marker.is_empty() {
        None
    } else {
        Some(marker.to_string())
    }
}

// ---- directory walk (hunt --path)

const MAX_WALK_ENTRIES: usize = 1_000_000;
const MAX_WALK_DEPTH: usize = 12;
const MAX_HASH_BYTES: u64 = 16 << 20;

const SKIP_DIRS: &[&str] = &[
    ".git", "Library", ".cache", ".Trash", "_cacache", ".rustup", ".cargo", "go", ".gradle", ".m2",
    "Pictures", "Movies", "Music",
];

const RC_FILES: &[&str] = &[
    ".bashrc",
    ".zshrc",
    ".profile",
    ".bash_profile",
    ".zprofile",
    ".zshenv",
    ".bash_login",
];

fn walk_path(cols: &mut [Collector], root: &Path) -> Vec<String> {
    let mut notes = Vec::new();
    let mut hash_names: Vec<String> = Vec::new();
    let mut path_names: Vec<String> = Vec::new();
    let mut path_prefixes: Vec<String> = Vec::new();
    for col in cols.iter() {
        for ind in &col.incident.indicators {
            if ind.kind == KIND_SHA256 && !ind.file_name.is_empty() {
                hash_names.push(ind.file_name.to_lowercase());
            }
            if ind.kind == KIND_PATH && !ind.value.contains('/') {
                let lv = ind.value.to_lowercase();
                if is_prefix_frag(&lv) {
                    path_prefixes.push(lv);
                } else {
                    path_names.push(lv);
                }
            }
        }
    }
    let wanted = |lname: &str| {
        path_names.iter().any(|n| n == lname)
            || path_prefixes
                .iter()
                .any(|pre| lname.starts_with(pre.as_str()))
    };
    let mut entries = 0usize;
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            entries += 1;
            if entries > MAX_WALK_ENTRIES {
                notes.push(format!(
                    "walk stopped after {MAX_WALK_ENTRIES} entries under {}; point --path at a project or home subtree",
                    root.display()
                ));
                return notes;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let lname = name.to_lowercase();
            let depth = path
                .strip_prefix(root)
                .map(|p| p.components().count().saturating_sub(1))
                .unwrap_or(0);
            let ft = entry.file_type().ok();
            let is_dir = ft.is_some_and(|t| t.is_dir());
            let is_symlink = ft.is_some_and(|t| t.is_symlink());
            if is_symlink {
                continue; // never follow links out of the tree
            }
            if is_dir {
                if depth >= MAX_WALK_DEPTH || SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                if wanted(&lname) {
                    for col in cols.iter_mut() {
                        let indicators = col.incident.indicators.clone();
                        for ind in &indicators {
                            if ind.kind == KIND_PATH
                                && !ind.value.contains('/')
                                && crate::path_match(&lname, &ind.value)
                            {
                                col.add(
                                    ind,
                                    WHERE_OBSERVED,
                                    "filesystem",
                                    &path.display().to_string(),
                                    &mtime(&path),
                                    "file_mtime",
                                    "OBSERVED",
                                );
                            }
                        }
                    }
                }
                if name == "node_modules" {
                    let hidden = path.join(".package-lock.json");
                    if hidden.is_file() {
                        scan_lockfile(cols, &hidden);
                    }
                    continue; // do not walk tens of thousands of package files
                }
                stack.push(path);
                continue;
            }
            if !ft.is_some_and(|t| t.is_file()) {
                continue;
            }
            if is_lockfile(&lname) {
                scan_lockfile(cols, &path);
            } else if depth == 0 && RC_FILES.contains(&name.as_str()) {
                if let Ok(bytes) = read_capped(&path, 4 << 20) {
                    scan_text(
                        cols,
                        &String::from_utf8_lossy(&bytes).to_lowercase(),
                        WHERE_OBSERVED,
                        "shell_rc",
                        &path.display().to_string(),
                        &mtime(&path),
                        "file_mtime",
                    );
                }
            }
            if wanted(&lname) {
                for col in cols.iter_mut() {
                    let indicators = col.incident.indicators.clone();
                    for ind in &indicators {
                        if ind.kind == KIND_PATH
                            && !ind.value.contains('/')
                            && crate::path_match(&lname, &ind.value)
                        {
                            col.add(
                                ind,
                                WHERE_OBSERVED,
                                "filesystem",
                                &path.display().to_string(),
                                &mtime(&path),
                                "file_mtime",
                                "OBSERVED",
                            );
                        }
                    }
                }
            }
            for col in cols.iter_mut() {
                let indicators = col.incident.indicators.clone();
                for ind in &indicators {
                    if (ind.kind == KIND_PATH
                        && ind.value.contains('/')
                        && crate::path_match(&path.display().to_string(), &ind.value))
                        || (ind.kind == KIND_GLOB
                            && glob_match(&ind.value, &path.display().to_string()))
                    {
                        col.add(
                            ind,
                            WHERE_OBSERVED,
                            "filesystem",
                            &path.display().to_string(),
                            &mtime(&path),
                            "file_mtime",
                            "OBSERVED",
                        );
                    }
                }
            }
            if hash_names.iter().any(|n| n == &lname) {
                if let Some(sum) = hash_file(&path) {
                    for col in cols.iter_mut() {
                        let indicators = col.incident.indicators.clone();
                        for ind in &indicators {
                            if ind.kind == KIND_SHA256 && ind.value == sum {
                                col.add(
                                    ind,
                                    WHERE_OBSERVED,
                                    "artifact_hash",
                                    &path.display().to_string(),
                                    &mtime(&path),
                                    "file_mtime",
                                    "OBSERVED",
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    notes
}

fn is_lockfile(lname: &str) -> bool {
    matches!(
        lname,
        "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "bun.lock"
            | "poetry.lock"
            | "uv.lock"
    ) || (lname.starts_with("requirements") && lname.ends_with(".txt"))
}

fn mtime(path: &Path) -> String {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .map(format_rfc3339)
        .unwrap_or_default()
}

fn read_capped(path: &Path, n: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    f.by_ref().take(n).read_to_end(&mut buf)?;
    Ok(buf)
}

fn hash_file(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.by_ref().take(MAX_HASH_BYTES).read_to_end(&mut buf).ok()?;
    let mut h = Sha256::new();
    h.update(&buf);
    Some(format!("{:x}", h.finalize()))
}

// ---- lockfiles (lockfile.go)

const MAX_LOCK_BYTES: u64 = 64 << 20;

fn scan_lockfile(cols: &mut [Collector], path: &Path) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() > MAX_LOCK_BYTES {
        return;
    }
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let name = path_basename(&path.display().to_string()).to_lowercase();
    let refs: Vec<PkgRef> = if name.ends_with(".json") {
        npm_lock(&bytes)
    } else if name == "yarn.lock" {
        yarn_lock(&bytes)
    } else if name == "pnpm-lock.yaml" {
        line_refs(&bytes, &PNPM_RE, "npm")
    } else if name == "bun.lock" {
        let text = String::from_utf8_lossy(&bytes).to_lowercase();
        PKG_TOK_RE
            .captures_iter(&text)
            .map(|c| PkgRef {
                ecosystem: "npm".into(),
                name: c[1].to_string(),
                version: c[2].to_string(),
                evidence: String::new(),
            })
            .collect()
    } else if name.starts_with("requirements") {
        line_refs(&bytes, &REQ_RE, "pypi")
    } else if name == "poetry.lock" || name == "uv.lock" {
        toml_lock(&bytes)
    } else {
        Vec::new()
    };
    let ts = mtime(path);
    for r in &refs {
        for col in cols.iter_mut() {
            let indicators = col.incident.indicators.clone();
            for ind in &indicators {
                if ind.match_package(&r.ecosystem, &norm_pkg(&r.ecosystem, &r.name), &r.version) {
                    col.add(
                        ind,
                        WHERE_OBSERVED,
                        "lockfile",
                        &format!("{} ({}@{})", path.display(), r.name, r.version),
                        &ts,
                        "file_mtime",
                        "OBSERVED",
                    );
                }
            }
        }
    }
}

fn norm_pkg(eco: &str, n: &str) -> String {
    let n = n.to_lowercase();
    if eco == "pypi" {
        n.replace(['_', '.'], "-")
    } else {
        n
    }
}

static PNPM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s+['"]?/?((?:@[^/@\s'"]+/)?[^/@\s:'"()]+)[@/](\d+\.\d+\.\d+[^:'"\s(]*)"#)
        .expect("pnpm regex")
});
static YARN_VER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s+version:?\s+"?([^"\s]+)"?"#).expect("yarn regex"));
static REQ_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*([a-z0-9][a-z0-9._-]*)\s*==\s*([0-9][^\s;#]*)").expect("req regex")
});
static TOML_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^name\s*=\s*"([^"]+)""#).expect("toml name regex"));
static TOML_VER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^version\s*=\s*"([^"]+)""#).expect("toml version regex"));

fn npm_lock(bytes: &[u8]) -> Vec<PkgRef> {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(packages) = doc.get("packages").and_then(|v| v.as_object()) {
        for (k, v) in packages {
            let Some(i) = k.rfind("node_modules/") else {
                continue;
            };
            let Some(version) = v.get("version").and_then(|x| x.as_str()) else {
                continue;
            };
            if version.is_empty() {
                continue;
            }
            out.push(PkgRef {
                ecosystem: "npm".into(),
                name: k[i + "node_modules/".len()..].to_string(),
                version: version.to_string(),
                evidence: String::new(),
            });
        }
    }
    if out.is_empty() {
        if let Some(deps) = doc.get("dependencies").and_then(|v| v.as_object()) {
            walk_deps(deps, 0, &mut out);
        }
    }
    out
}

fn walk_deps(
    deps: &serde_json::Map<String, serde_json::Value>,
    depth: usize,
    out: &mut Vec<PkgRef>,
) {
    if depth > 32 {
        return;
    }
    for (name, raw) in deps {
        let Some(version) = raw.get("version").and_then(|v| v.as_str()) else {
            continue;
        };
        out.push(PkgRef {
            ecosystem: "npm".into(),
            name: name.clone(),
            version: version.to_string(),
            evidence: String::new(),
        });
        if let Some(sub) = raw.get("dependencies").and_then(|v| v.as_object()) {
            walk_deps(sub, depth + 1, out);
        }
    }
}

fn yarn_lock(bytes: &[u8]) -> Vec<PkgRef> {
    let mut out = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for line in String::from_utf8_lossy(bytes).lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && line.ends_with(':') {
            names.clear();
            for spec in line.trim_end_matches(':').split(',') {
                let spec = spec.trim().trim_matches('"');
                let Some(at) = spec.rfind('@') else {
                    continue;
                };
                if at > 0 {
                    names.push(spec[..at].to_string());
                }
            }
            continue;
        }
        if let Some(caps) = YARN_VER_RE.captures(line) {
            if !names.is_empty() {
                for n in &names {
                    out.push(PkgRef {
                        ecosystem: "npm".into(),
                        name: n.clone(),
                        version: caps[1].to_string(),
                        evidence: String::new(),
                    });
                }
                names.clear();
            }
        }
    }
    out
}

fn line_refs(bytes: &[u8], re: &Regex, eco: &str) -> Vec<PkgRef> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter_map(|l| {
            re.captures(l).map(|c| PkgRef {
                ecosystem: eco.to_string(),
                name: c[1].to_string(),
                version: c[2].to_string(),
                evidence: String::new(),
            })
        })
        .collect()
}

fn toml_lock(bytes: &[u8]) -> Vec<PkgRef> {
    let mut out = Vec::new();
    let mut name = String::new();
    for line in String::from_utf8_lossy(bytes).lines() {
        let line = line.trim();
        if line == "[[package]]" {
            name.clear();
            continue;
        }
        if let Some(caps) = TOML_NAME_RE.captures(line) {
            name = caps[1].to_string();
            continue;
        }
        if let Some(caps) = TOML_VER_RE.captures(line) {
            if !name.is_empty() {
                out.push(PkgRef {
                    ecosystem: "pypi".into(),
                    name: std::mem::take(&mut name),
                    version: caps[1].to_string(),
                    evidence: String::new(),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse, EventInput, ExtRef, Inputs, LogRecord, PkgRef};

    fn hunt_one(ind: &str, recs: Vec<LogRecord>) -> Verdict {
        let (incs, _) = parse(
            &format!(r#"{{"incidents":[{{"id":"k","title":"k","indicators":[{ind}]}}]}}"#),
            "t",
        )
        .unwrap();
        assert_eq!(incs[0].indicators.len(), 1, "indicator {ind} not kept");
        crate::hunt::hunt_incidents(
            &incs,
            &Inputs {
                records: recs,
                ..Default::default()
            },
        )
        .into_iter()
        .next()
        .unwrap()
    }

    fn rec(raw: &[(&str, &str)], mod_: impl FnOnce(&mut LogRecord)) -> LogRecord {
        let mut r = LogRecord {
            time: "2026-12-13T10:00:00Z".into(),
            kind: "process".into(),
            source: "sysmon".into(),
            ref_: "r:1".into(),
            ..Default::default()
        };
        for (k, v) in raw {
            r.raw.entry(k.to_string()).or_default().push(v.to_string());
        }
        mod_(&mut r);
        r
    }

    #[test]
    fn md5_matches_sysmon_hashes() {
        let ind = r#"{"kind":"md5","value":"D726A8B4886C636F76CA6D30EF6A6FF4"}"#;
        let sysmon = rec(
            &[(
                "Hashes",
                "SHA1=AA,MD5=D726A8B4886C636F76CA6D30EF6A6FF4,SHA256=BB,IMPHASH=CC",
            )],
            |_| {},
        );
        assert_eq!(hunt_one(ind, vec![sysmon]).hits.len(), 1);
        let zeek = rec(&[("md5", "d726a8b4886c636f76ca6d30ef6a6ff4")], |r| {
            r.kind = "file".into();
            r.source = "zeek-files".into();
        });
        assert_eq!(hunt_one(ind, vec![zeek]).hits.len(), 1);
        let text = rec(
            &[("Hashes", "SHA1=D726A8B4886C636F76CA6D30EF6A6FF4")],
            |r| {
                r.cmdline = "certutil -hashfile x MD5 d726a8b4886c636f76ca6d30ef6a6ff4".into();
            },
        );
        assert_eq!(hunt_one(ind, vec![text]).hits.len(), 0);
    }

    #[test]
    fn sha256_matches_records_not_free_text() {
        let sum = "c1938a2903529c6fe7d86fc768bd953f9864ea14d7b0fe95a714669f64c896fc";
        let ind = format!(r#"{{"kind":"sha256","value":"{sum}"}}"#);
        let sysmon = rec(&[("Hashes", &format!("MD5=00,SHA256={sum}"))], |_| {});
        assert_eq!(hunt_one(&ind, vec![sysmon]).hits.len(), 1);
        let text = rec(&[], |r| {
            r.cmdline = format!("sha256sum x # {sum}");
            r.message = sum.to_string();
        });
        assert_eq!(hunt_one(&ind, vec![text]).hits.len(), 0);
    }

    #[test]
    fn port_is_context_only() {
        let v = hunt_one(
            r#"{"kind":"port","value":"8787","confidence":"high"}"#,
            vec![rec(&[], |r| {
                r.kind = "network".into();
                r.dest_port = 8787;
            })],
        );
        assert_ne!(v.status, "HIT");
        assert!(v.hits.is_empty());
        assert_eq!(v.context.len(), 1);
        assert_eq!(v.context[0].indicator.confidence, "low");
        let rng = r#"{"kind":"port","value":"28000-29999"}"#;
        assert_eq!(
            hunt_one(rng, vec![rec(&[], |r| r.dest_port = 28500)])
                .context
                .len(),
            1
        );
        for p in [0, 27999, 30000] {
            assert_eq!(
                hunt_one(rng, vec![rec(&[], |r| r.dest_port = p)])
                    .context
                    .len(),
                0,
                "port {p}"
            );
        }
    }

    #[test]
    fn field_short_value_scoped() {
        let ua = r#"{"kind":"field","value":"go","fields":["c-useragent"]}"#;
        assert_eq!(
            hunt_one(ua, vec![rec(&[("c-useragent", "Go")], |_| {})])
                .hits
                .len(),
            1
        );
        assert_eq!(
            hunt_one(ua, vec![rec(&[], |r| r.cmdline = "go build ./...".into())])
                .hits
                .len(),
            0
        );
        assert_eq!(
            hunt_one(ua, vec![rec(&[("cs-user-agent", "go")], |_| {})])
                .hits
                .len(),
            0
        );
        assert_eq!(
            hunt_one(
                ua,
                vec![rec(&[("c-useragent", "Go-http-client/1.1")], |_| {})]
            )
            .hits
            .len(),
            0
        );
        let pre = r#"{"kind":"field","value":"mergen/","fields":["c-useragent"]}"#;
        assert_eq!(
            hunt_one(
                pre,
                vec![rec(&[("c-useragent", "mergen/beta/1.4.2/cli")], |_| {})]
            )
            .hits
            .len(),
            1
        );
        let cmd = r#"{"kind":"field","value":"art18-","fields":["cmdline"]}"#;
        assert_eq!(
            hunt_one(
                cmd,
                vec![rec(&[], |r| {
                    r.cmdline = "net user /domain # art18-3f2a".into()
                })]
            )
            .hits
            .len(),
            1
        );
        assert_eq!(
            hunt_one(cmd, vec![rec(&[], |r| r.cmdline = "echo part18-x".into())])
                .hits
                .len(),
            0
        );
        let ssti = r#"{"kind":"field","value":"191*193","fields":["url"]}"#;
        assert_eq!(
            hunt_one(
                ssti,
                vec![rec(&[], |r| {
                    r.url = "http://t.test/?q=%7B%7B191*193%7D%7D".into()
                })]
            )
            .hits
            .len(),
            1
        );
        assert_eq!(
            hunt_one(
                ssti,
                vec![rec(&[], |r| {
                    r.url = "http://t.test/?q=9191*1930".into()
                })]
            )
            .hits
            .len(),
            0
        );
        assert!(parse(
            r#"{"incidents":[{"id":"k","indicators":[{"kind":"field","value":"x"}]}]}"#,
            "t"
        )
        .is_err());
    }

    #[test]
    fn cidr_matches() {
        let ind = r#"{"kind":"cidr","value":"92.255.57.0/24"}"#;
        for (src, dst, n) in [
            ("92.255.57.10", "", 1),
            ("", "::ffff:92.255.57.3", 1),
            ("92.255.57.9:51734", "", 1),
            ("92.255.58.1", "10.0.0.1", 0),
        ] {
            let v = hunt_one(
                ind,
                vec![rec(&[], |r| {
                    r.source_ip = src.into();
                    r.dest_ip = dst.into();
                })],
            );
            assert_eq!(v.hits.len(), n, "{src} {dst}");
        }
        assert!(parse(
            r#"{"incidents":[{"id":"k","indicators":[{"kind":"cidr","value":"92.255.57/24"}]}]}"#,
            "t"
        )
        .is_err());
    }

    #[test]
    fn glob_matches_file_name() {
        let fsm = r#"{"kind":"glob","value":"*_FSM.jsonl"}"#;
        assert_eq!(
            hunt_one(
                fsm,
                vec![rec(&[], |r| {
                    r.file_path = "/opt/AutoPT/src/result/gpt/x_CVE-1_gpt_FSM.jsonl".into()
                })]
            )
            .hits
            .len(),
            1
        );
        let cfg = r#"{"kind":"glob","value":"cfg*.txt"}"#;
        assert_eq!(
            hunt_one(
                cfg,
                vec![rec(&[], |r| {
                    r.file_path = r"C:\inetpub\Uploads\CFG01.txt".into()
                })]
            )
            .hits
            .len(),
            1
        );
        assert_eq!(
            hunt_one(
                cfg,
                vec![rec(&[], |r| { r.file_path = "/tmp/mycfg1.txt".into() })]
            )
            .hits
            .len(),
            0
        );
        assert_eq!(
            hunt_one(cfg, vec![rec(&[], |r| r.cmdline = "type cfg1.txt".into())])
                .hits
                .len(),
            0
        );
    }

    #[test]
    fn favicon_matches_raw_only() {
        let ind = r#"{"kind":"favicon_mmh3","value":"-576220750"}"#;
        assert_eq!(
            hunt_one(
                ind,
                vec![rec(&[("http.favicon_mmh3", "-576220750")], |r| {
                    r.source = "pcap".into()
                })]
            )
            .hits
            .len(),
            1
        );
        assert_eq!(
            hunt_one(
                ind,
                vec![rec(&[], |r| r.cmdline = "echo -576220750".into())]
            )
            .hits
            .len(),
            0
        );
        for bad in ["abc", "4294967296"] {
            let (incs, _) = parse(
                &format!(
                    r#"{{"incidents":[{{"id":"k","indicators":[{{"kind":"favicon_mmh3","value":"{bad}"}}]}}]}}"#
                ),
                "t",
            )
            .unwrap();
            assert_eq!(incs[0].indicators.len(), 0, "favicon {bad} kept");
        }
    }

    #[test]
    fn hunt_classifies_where() {
        let (incs, _) = parse(
            r#"{"incidents":[{"id":"s1ngularity","title":"Nx","first_seen":"2025-08-26","last_seen":"2025-08-29","indicators":[
                {"kind":"repo_name","value":"s1ngularity-repository"},
                {"kind":"package","ecosystem":"npm","value":"nx","versions":["20.9.0","20.10.0","20.11.0","20.12.0","21.5.0","21.6.0","21.7.0","21.8.0"]}]}]}"#,
            "t",
        )
        .unwrap();
        let evs = vec![
            EventInput {
                event_type: "human_prompt".into(),
                summary: "what is s1ngularity-repository?".into(),
                timestamp: "2026-09-01T00:00:00Z".into(),
                ..Default::default()
            },
            EventInput {
                event_type: "tool_call".into(),
                tool: "Bash".into(),
                tool_call_id: "t1".into(),
                command: "gh repo create s1ngularity-repository-0 --public".into(),
                timestamp: "2026-09-02T00:00:00Z".into(),
                corroboration: "OBSERVED".into(),
                ..Default::default()
            },
            EventInput {
                event_type: "tool_result".into(),
                tool_call_id: "t1".into(),
                summary: "added 1 package: nx@21.5.0".into(),
                timestamp: "2026-09-02T00:01:00Z".into(),
                ..Default::default()
            },
            EventInput {
                event_type: "tool_call".into(),
                tool: "Bash".into(),
                command: "grep -rn s1ngularity-repository docs/ && cat > n.md <<'EOF'\ngh repo create s1ngularity-repository\nEOF".into(),
                timestamp: "2026-09-02T00:02:00Z".into(),
                ..Default::default()
            },
            EventInput {
                event_type: "tool_call".into(),
                tool: "WebFetch".into(),
                tool_call_id: "t2".into(),
                timestamp: "2026-09-02T00:03:00Z".into(),
                ..Default::default()
            },
            EventInput {
                event_type: "tool_result".into(),
                tool_call_id: "t2".into(),
                summary: "the worm created s1ngularity-repository repos".into(),
                timestamp: "2026-09-02T00:03:10Z".into(),
                ..Default::default()
            },
        ];
        let v = &crate::hunt::hunt_incidents(
            &incs,
            &Inputs {
                events: evs.clone(),
                ..Default::default()
            },
        )[0];
        assert_eq!(v.status, "HIT");
        let got: HashMap<&str, &str> = v
            .hits
            .iter()
            .map(|h| {
                (
                    &*Box::leak(h.indicator.label().into_boxed_str()),
                    h.where_.as_str(),
                )
            })
            .collect();
        assert_eq!(
            got.get("repo_name:s1ngularity-repository"),
            Some(&WHERE_OBSERVED)
        );
        assert_eq!(
            got.get("npm:nx@20.9.0|20.10.0|20.11.0|20.12.0|21.5.0|21.6.0|21.7.0|21.8.0"),
            Some(&WHERE_OUTPUT)
        );
        assert_eq!(v.mentions.len(), 3, "mentions: {:?}", v.mentions);
        // Mention-only is not a hit.
        let v2 = &crate::hunt::hunt_incidents(
            &incs,
            &Inputs {
                events: vec![EventInput {
                    event_type: "human_prompt".into(),
                    summary: "what is s1ngularity-repository?".into(),
                    timestamp: "2025-08-27T00:00:00Z".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        )[0];
        assert_eq!(v2.status, "NO_EVIDENCE");
        // Evidence window after the incident.
        let v3 = &crate::hunt::hunt_incidents(
            &incs,
            &Inputs {
                events: vec![EventInput {
                    event_type: "tool_call".into(),
                    command: "ls".into(),
                    timestamp: "2026-09-20T00:00:00Z".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        )[0];
        assert_eq!(v3.status, "INCONCLUSIVE");
        // Simulated.
        let v4 = &crate::hunt::hunt_incidents(
            &incs,
            &Inputs {
                events: evs,
                simulated: true,
                ..Default::default()
            },
        )[0];
        assert_eq!(v4.status, "SIMULATED");
    }

    #[test]
    fn hunt_records_surface() {
        let (incs, _) = parse(
            r#"{"incidents":[{"id":"test-inc","title":"t","first_seen":"2026-12-01","indicators":[
                {"kind":"string","value":"artex-pace:artex-pace"},
                {"kind":"url","value":"http://down.zhzy999.net/sec.exe"},
                {"kind":"domain","value":"203.0.113.10"},
                {"kind":"string","value":"tomicdd/artex"},
                {"kind":"string","value":"CN=mitmproxy, O=mitmproxy","confidence":"low"},
                {"kind":"string","value":"artex/tasks/task-"},
                {"kind":"package","ecosystem":"npm","value":"evil-pkg","versions":["1.0.0"]}]}]}"#,
            "t.json",
        )
        .unwrap();
        let at = "2026-12-06T10:00:00Z";
        let recs = vec![
            rec(&[], |r| {
                r.time = at.into();
                r.cmdline = "curl -x http://artex-pace:artex-pace@127.0.0.1:8788 https://x/".into();
                r.source = "sysmon".into();
                r.ref_ = "p.jsonl:1".into();
            }),
            rec(&[], |r| {
                r.time = at.into();
                r.url = "http://down.zhzy999.net/sec.exe".into();
                r.source = "proxy-json".into();
                r.ref_ = "proxy.jsonl:1".into();
            }),
            rec(&[], |r| {
                r.time = at.into();
                r.source_ip = "203.0.113.10".into();
                r.source = "webaccess".into();
                r.ref_ = "access.log:1".into();
            }),
            rec(&[], |r| {
                r.time = at.into();
                r.container_image = "tomicdd/artex:latest".into();
                r.source = "docker-events".into();
                r.ref_ = "docker.jsonl:1".into();
            }),
            rec(&[("tls.issuerdn", "CN=mitmproxy, O=mitmproxy")], |r| {
                r.time = at.into();
                r.source = "suricata".into();
                r.ref_ = "eve.json:1".into();
            }),
            rec(&[], |r| {
                r.time = at.into();
                r.resource = "bucket/artex/tasks/task-7-main-0123abcd.tar.zst".into();
                r.source = "s3-access".into();
                r.ref_ = "s3.log:1".into();
            }),
            rec(&[], |r| {
                r.time = at.into();
                r.cmdline = "npm install evil-pkg@1.0.0".into();
                r.source = "sysmon".into();
                r.ref_ = "p.jsonl:2".into();
            }),
        ];
        let v = &crate::hunt::hunt_incidents(
            &incs,
            &Inputs {
                records: recs,
                ..Default::default()
            },
        )[0];
        assert_eq!(v.status, "HIT");
        assert_eq!(v.hits.len(), 6, "hits: {:?}", v.hits);
        for h in &v.hits {
            assert_eq!(h.surface, "endpoint_log");
            assert_eq!(h.where_, WHERE_OBSERVED);
            assert_eq!(h.time_src, "log");
            assert_eq!(h.first_seen, at);
        }
        assert_eq!(v.context.len(), 1);
        assert!(v.context[0].indicator.value.contains("mitmproxy"));
        assert_eq!(v.context[0].evidence, "eve.json:1 (suricata)");
        assert!(v.surfaces.iter().any(|s| s == LOG_SURFACE));
        let clean = &crate::hunt::hunt_incidents(
            &incs,
            &Inputs {
                records: vec![rec(&[], |r| {
                    r.time = at.into();
                    r.cmdline = "ls -la /tmp".into();
                    r.source = "sysmon".into();
                    r.ref_ = "p.jsonl:3".into();
                })],
                ..Default::default()
            },
        )[0];
        assert_eq!(clean.status, "NO_EVIDENCE");
        assert!(clean.context.is_empty());
    }

    #[test]
    fn hunt_packages_and_extensions() {
        let (incs, _) = parse(
            r#"{"incidents":[{"id":"x","title":"x","first_seen":"2026-01-01","indicators":[
                {"kind":"package","ecosystem":"npm","value":"evil-pkg","versions":["1.0.0"]},
                {"kind":"vscode_extension","value":"example-pub.bad-ext","below_version":"1.4.0"}]}]}"#,
            "t",
        )
        .unwrap();
        let v = &crate::hunt::hunt_incidents(
            &incs,
            &Inputs {
                packages: vec![PkgRef {
                    ecosystem: "npm".into(),
                    name: "evil-pkg".into(),
                    version: "1.0.0".into(),
                    evidence: "mcp.json".into(),
                }],
                extensions: vec![ExtRef {
                    id: "example-pub.bad-ext".into(),
                    version: "1.2.0".into(),
                    evidence: ".cursor/extensions/example-pub.bad-ext-1.2.0".into(),
                    time: "2026-02-01T00:00:00Z".into(),
                }],
                ..Default::default()
            },
        )[0];
        assert_eq!(v.status, "HIT");
        assert_eq!(v.hits.len(), 2);
        let ext = v
            .hits
            .iter()
            .find(|h| h.surface == "extension_inventory")
            .unwrap();
        assert_eq!(ext.in_window, "yes");
        assert_eq!(ext.time_src, "install_record");
    }

    #[test]
    fn walk_lockfiles_and_rc() {
        let dir = std::env::temp_dir().join(format!("agentdfir-ioc-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let write = |p: &str, s: &str| {
            let full = dir.join(p);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, s).unwrap();
        };
        write(
            "app/package-lock.json",
            r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/nx":{"version":"21.5.0"},"node_modules/keyv":{"version":"5.0.0"}}}"#,
        );
        write("web/yarn.lock", "\"keyv@^6.0.0\":\n  version \"6.0.0\"\n");
        write(
            "mono/pnpm-lock.yaml",
            "packages:\n  '@nx/devkit@20.9.0':\n    resolution: {}\n",
        );
        write(
            "svc/node_modules/.package-lock.json",
            r#"{"packages":{"node_modules/postmark-mcp":{"version":"1.0.17"}}}"#,
        );
        write(".zshrc", "export PATH=$PATH\nsudo shutdown -h 0\n");
        let (incs, _) = parse(
            r#"{"incidents":[
                {"id":"s1ngularity","title":"s","indicators":[{"kind":"package","ecosystem":"npm","value":"nx","versions":["21.5.0"]},{"kind":"package","ecosystem":"npm","value":"keyv","versions":["6.0.0"]}]},
                {"id":"postmark-mcp","title":"p","indicators":[{"kind":"package","ecosystem":"npm","value":"postmark-mcp","from_version":"1.0.16"}]},
                {"id":"shutdown","title":"sh","indicators":[{"kind":"string","value":"sudo shutdown -h 0"}]}]}"#,
            "t",
        )
        .unwrap();
        let vs = crate::hunt::hunt_incidents(
            &incs,
            &Inputs {
                path: Some(dir.clone()),
                ..Default::default()
            },
        );
        let by_id: HashMap<&str, &Verdict> =
            vs.iter().map(|v| (v.incident.id.as_str(), v)).collect();
        assert!(
            by_id["s1ngularity"]
                .hits
                .iter()
                .any(|h| h.surface == "lockfile"),
            "{:?}",
            by_id["s1ngularity"].hits
        );
        assert!(by_id["postmark-mcp"]
            .hits
            .iter()
            .any(|h| h.surface == "lockfile"));
        assert!(by_id["shutdown"]
            .hits
            .iter()
            .any(|h| h.surface == "shell_rc"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn walk_path_prefix_fragment() {
        let dir = std::env::temp_dir().join(format!("agentdfir-ioc-prefix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tmp")).unwrap();
        std::fs::write(dir.join("tmp/artex-probe-12345"), b"x").unwrap();
        let (incs, _) = parse(
            r#"{"incidents":[{"id":"prefix-test","title":"p","indicators":[{"kind":"path","value":"artex-probe-","confidence":"high"}]}]}"#,
            "t",
        )
        .unwrap();
        let vs = crate::hunt::hunt_incidents(
            &incs,
            &Inputs {
                path: Some(dir.clone()),
                ..Default::default()
            },
        );
        assert_eq!(vs[0].status, "HIT");
        assert_eq!(vs[0].hits[0].surface, "filesystem");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
