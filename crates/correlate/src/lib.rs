//! Correlate agent-reported activity against independent endpoint evidence.
//!
//! Port of `.upstream/internal/correlate`. Correlation never invents
//! evidence: an event is only upgraded when an adapter or an endpoint
//! record yields an independent observation that matches it. Absence of
//! endpoint evidence leaves the state `UNKNOWN`, never `CONTRADICTED`.
//!
//! The legacy [`correlate`] helper (agent events vs endpoint events by
//! command/file) is kept for existing callers; the package-level passes
//! ([`apply`], [`endpoint`], [`host_rules`], [`host_state`],
//! [`evaluate_external`]) operate on [`agentdfir_schema::Event`] and
//! [`agentdfir_endpoint::Record`].

mod alerts;
mod coverage;
mod endpoint;
mod external;
mod host;
mod shellhistory;

/// Predicate reporting whether a record reference is sealed.
pub type SealedFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

pub use alerts::{alert_severity, receipts, Receipts};
pub use coverage::{
    assess_coverage, family, host_key, AssessCoverage, Assessment, CoverWindow, CoverageDecision,
    Interval, KindCoverage, COVER_HEALTHY, COVER_NO_KIND, COVER_OUTSIDE, COVER_PARTIAL,
    COVER_UNVERIFIED,
};
pub use endpoint::{endpoint, Endpoint, EndpointOptions, EndpointResult};
pub use external::{
    corroboration_index, evaluate_external, new_external_engine, Corroboration, CorroborationIndex,
    EvaluateExternal, ExternalEngine, ExternalOptions, ExternalResult, NewExternalEngine,
    SuppressedMatch,
};
pub use host::{host_rules, host_state, HostRuleCoverage, HostRules, HostState};
pub use shellhistory::{parse_hist_line, ShellHistoryAdapter};

use agentdfir_endpoint::{parse_time, Record};
use agentdfir_schema::{Event, Finding};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Legacy helper (pre-existing API)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Correlation {
    pub event_id: String,
    pub endpoint_id: String,
    pub confidence: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
            let score = if (!event.command.is_empty() && event.command == ep.command)
                || (!event.file.is_empty() && event.file == ep.file)
            {
                1.0
            } else if !event.command.is_empty()
                && event.command.len() <= ep.command.len()
                && ep.command.contains(&event.command)
            {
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

// ---------------------------------------------------------------------------
// Adapters and Apply
// ---------------------------------------------------------------------------

/// One independent endpoint fact from an external source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub source: String, // adapter name, e.g. "shell_history"
    pub kind: String,   // "command" | "network" | "process" | "dns"
    pub value: String,  // normalized value (e.g. the command line)
    #[serde(rename = "ref")]
    pub ref_: String, // evidence reference (file:line or export id)
}

/// Yields independent endpoint observations. Implementations must treat
/// their input as hostile (bounded reads, no execution).
pub trait Adapter {
    fn name(&self) -> &str;
    fn observations(&self) -> Result<Vec<Observation>, String>;
}

/// Summary of one [`apply`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyResult {
    pub corroborated: usize,
    pub sources: Vec<String>,
    pub notes: Vec<String>,
}

/// Correlate events in place against all adapters. Tool-call events with a
/// command are matched against endpoint `"command"` observations; a match
/// upgrades `OBSERVED` -> `CORROBORATED` and records the corroborating
/// source on the event summary.
pub fn apply(events: &mut [Event], adapters: &[&dyn Adapter]) -> ApplyResult {
    let mut res = ApplyResult::default();
    let mut obs = Vec::new();
    for a in adapters {
        match a.observations() {
            Ok(o) => {
                if !o.is_empty() {
                    res.sources.push(a.name().to_string());
                    obs.extend(o);
                }
            }
            Err(e) => res.notes.push(format!("{}: {e}", a.name())),
        }
    }
    if obs.is_empty() {
        return res;
    }
    for ev in events.iter_mut() {
        if ev.event_type != agentdfir_schema::EVENT_TOOL_CALL || ev.command.is_none() {
            continue;
        }
        if ev.corroboration_state != agentdfir_schema::STATE_OBSERVED {
            continue;
        }
        let cmd = ev.command.clone().unwrap_or_default();
        for o in &obs {
            if o.kind != "command" {
                continue;
            }
            if commands_match(&cmd, &o.value) {
                ev.corroboration_state = agentdfir_schema::STATE_CORROBORATED.to_string();
                let note = format!("corroborated by {} ({})", o.source, o.ref_);
                ev.summary = Some(append_note(ev.summary.as_deref().unwrap_or(""), &note));
                res.corroborated += 1;
                break;
            }
        }
    }
    res
}

/// Go-named alias for [`apply`].
#[allow(non_snake_case)]
pub fn Apply(events: &mut [Event], adapters: &[&dyn Adapter]) -> ApplyResult {
    apply(events, adapters)
}

/// Conservative command comparison: the agent command's core must be a
/// substring of the endpoint command (or vice versa) after normalization,
/// so shell wrappers (`bash -lc "…"`) still match.
pub fn commands_match(agent_cmd: &str, endpoint_cmd: &str) -> bool {
    let a = normalize_cmd(agent_cmd);
    let b = normalize_cmd(endpoint_cmd);
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a == b || b.contains(&a) || a.contains(&b)
}

pub(crate) fn normalize_cmd(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) fn append_note(summary: &str, note: &str) -> String {
    if summary.is_empty() {
        return note.to_string();
    }
    // Re-analysing the same overlay with the same log must not stack the
    // same note again.
    if summary == note
        || summary.contains(&format!("[{note}]"))
        || summary.starts_with(&format!("{note} ["))
    {
        return summary.to_string();
    }
    format!("{summary} [{note}]")
}

// ---------------------------------------------------------------------------
// Match / MatchBasis
// ---------------------------------------------------------------------------

/// One matched step of a correlation: which independent record explained
/// which tool call, and on what basis.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Match {
    pub event_id: String,
    /// endpoint | cloud | sighting | script | process-image
    pub witness: String,
    pub score: i32,
    pub basis: String,
    /// HIGH | MEDIUM | LOW
    pub confidence: String,
    pub window_ms: i64,
    /// Record time minus the tool call's transcript time.
    pub delta_ms: i64,
    pub record: Record,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<RelatedRecord>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_file: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proof_grade: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<agentdfir_schema::Attribution>,
}

/// One record tied to a matched process by pid or ppid.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RelatedRecord {
    /// "endpoint pid" | "endpoint ppid"
    pub basis: String,
    pub record: Record,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_file: String,
}

pub const MAX_MATCHES: usize = 20_000;
pub const WITNESS_ENDPOINT: &str = "endpoint";
pub const WITNESS_CLOUD: &str = "cloud";
pub const WITNESS_SIGHTING: &str = "sighting";
pub const WITNESS_SCRIPT: &str = "script";
pub const WITNESS_PROCESS_IMAGE: &str = "process-image";

/// States, in words, what a correlation score means and how much weight
/// the pairing carries. The one definition of correlation confidence.
pub fn match_basis(kind: &str, score: i32) -> (String, String) {
    match kind {
        "process" => match score {
            s if s >= 100 => ("same command line".into(), "HIGH".into()),
            s if s >= 90 => ("same command inside a shell wrapper".into(), "HIGH".into()),
            s if s >= 70 => (
                "command matches a truncated telemetry copy".into(),
                "MEDIUM".into(),
            ),
            s if s > 0 => (
                "same program with most arguments shared".into(),
                "LOW".into(),
            ),
            _ => (String::new(), String::new()),
        },
        "file" if score > 0 => ("same file path".into(), "MEDIUM".into()),
        "network" if score > 0 => ("same destination".into(), "MEDIUM".into()),
        "cloud" => match score {
            s if s >= 95 => (
                "same cloud operation on the named resource".into(),
                "HIGH".into(),
            ),
            s if s >= 75 => (
                "same cloud operation; the command named no resource".into(),
                "MEDIUM".into(),
            ),
            s if s > 0 => (
                "same cloud operation; the record names no resource".into(),
                "LOW".into(),
            ),
            _ => (String::new(), String::new()),
        },
        _ => (String::new(), String::new()),
    }
}

/// Go-named alias for [`match_basis`].
#[allow(non_snake_case)]
pub fn MatchBasis(kind: &str, score: i32) -> (String, String) {
    match_basis(kind, score)
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Parse an RFC 3339-ish timestamp into an epoch key, or `None`.
pub(crate) fn time_key(s: &str) -> Option<(i64, u32)> {
    parse_time(s).map(|p| p.key())
}

pub(crate) fn cmp_key(a: (i64, u32), b: (i64, u32)) -> std::cmp::Ordering {
    a.0.cmp(&b.0).then(a.1.cmp(&b.1))
}

pub(crate) fn key_of_record(r: &Record) -> Option<(i64, u32)> {
    time_key(&r.time)
}

pub(crate) fn exe_name(p: &str) -> String {
    let base = p.rsplit(['/', '\\']).next().unwrap_or(p);
    base.to_ascii_lowercase()
}

pub(crate) fn first_token(cmd: &str) -> String {
    cmd.split_whitespace().next().unwrap_or("").to_string()
}

pub(crate) fn trim_str(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut end = n;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

pub(crate) fn short_id(id: &str) -> String {
    if id.len() > 12 {
        id[..12].to_string()
    } else {
        id.to_string()
    }
}

pub(crate) fn origin_file(origin: &Path) -> String {
    origin
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub(crate) fn agent_binary_names(extra: &[String]) -> HashSet<String> {
    let mut names: HashSet<String> = [
        "claude",
        "cursor",
        "cursor-agent",
        "codex",
        "gemini",
        "copilot",
        "aider",
        "opencode",
        "openclaw",
        "code helper (plugin)",
        "code helper",
        "windsurf",
        "warp",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if let Ok(prods) = agentdfir_products::all() {
        for p in prods {
            for b in p.binaries {
                names.insert(b.to_ascii_lowercase());
            }
        }
    }
    for e in extra {
        names.insert(e.to_ascii_lowercase());
    }
    names
}

pub(crate) fn agent_process(names: &HashSet<String>, exe: &str, cmd: &str) -> bool {
    if names.contains(&exe_name(exe)) {
        return true;
    }
    let ft = first_token(cmd);
    if !ft.is_empty() && names.contains(&exe_name(&ft)) {
        return true;
    }
    let low = cmd.to_ascii_lowercase();
    for name in names {
        if low.contains(&format!("/{name}/"))
            || low.contains(&format!("\\{name}\\"))
            || low.contains(&format!("/{name}.js"))
            || low.contains("@anthropic-ai/claude-code")
            || low.contains("@openai/codex")
        {
            return true;
        }
    }
    false
}

/// Mark records whose process (or any ancestor visible in the telemetry)
/// is an agent binary.
pub(crate) fn build_lineage(records: &[Record], agent_names: &HashSet<String>) -> Vec<bool> {
    let mut by_pid: HashMap<i64, Vec<usize>> = HashMap::new();
    for (i, r) in records.iter().enumerate() {
        if r.kind == "process" && r.pid != 0 {
            by_pid.entry(r.pid).or_default().push(i);
        }
    }
    let parent_of = |pid: i64, child: &Record| -> Option<usize> {
        let idxs = by_pid.get(&pid)?;
        idxs.iter()
            .rev()
            .take(256)
            .find(|&&k| same_machine(&records[k], child))
            .copied()
    };
    let mut out = vec![false; records.len()];
    for (i, r) in records.iter().enumerate() {
        if agent_process(agent_names, &r.parent_exe, "") {
            out[i] = true;
            continue;
        }
        let mut pid = r.ppid;
        let mut child = r.clone();
        for _ in 0..16 {
            if pid <= 1 {
                break;
            }
            let Some(idx) = parent_of(pid, &child) else {
                break;
            };
            let p = &records[idx];
            if agent_process(agent_names, &p.exe, &p.cmdline) {
                out[i] = true;
                break;
            }
            pid = p.ppid;
            child = p.clone();
        }
        if !out[i] && r.kind != "process" && agent_process(agent_names, &r.exe, &r.cmdline) {
            out[i] = true;
        }
    }
    out
}

pub(crate) fn same_machine(a: &Record, b: &Record) -> bool {
    if a.host.is_empty() || b.host.is_empty() {
        return true;
    }
    host_key(&a.host) == host_key(&b.host)
}

pub(crate) fn is_noise(r: &Record) -> bool {
    match agentdfir_endpoint::base_name(&r.exe)
        .to_ascii_lowercase()
        .as_str()
    {
        "node" | "uname" | "sw_vers" | "getconf" | "id" | "whoami" | "hostname" | "tty"
        | "stty" | "locale" | "which" | "env" | "printenv" => {
            r.cmdline.split_whitespace().count() <= 1
        }
        _ => false,
    }
}

pub(crate) fn is_loopback(h: &str) -> bool {
    let h = h.to_ascii_lowercase();
    h == "localhost" || h.starts_with("127.") || h == "::1" || h == "0.0.0.0"
}

pub(crate) fn token_overlap(a: &[&str], b: &[&str]) -> f64 {
    if a.is_empty() {
        return 0.0;
    }
    let set: HashSet<&str> = b.iter().copied().collect();
    let hit = a.iter().filter(|t| set.contains(**t)).count();
    hit as f64 / a.len() as f64
}

pub(crate) fn split_compound(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for part in cmd.split_whitespace() {
        match part {
            "&&" | "||" | ";" | "|" => {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
            }
            _ => {
                if !cur.is_empty() {
                    cur.push(' ');
                }
                cur.push_str(part);
            }
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Score how well an endpoint record explains a tool call: 0 = no match.
pub(crate) fn score_event(ev: &Event, r: &Record) -> i32 {
    match r.kind.as_str() {
        "process" => {
            let Some(cmd) = ev.command.as_deref() else {
                return 0;
            };
            if cmd.is_empty() {
                return 0;
            }
            let a = normalize_cmd(cmd);
            let b = normalize_cmd(&r.cmdline);
            if a.is_empty() || b.is_empty() {
                return 0;
            }
            if a == b {
                return 100;
            }
            if b.contains(&a) {
                return 90;
            }
            if a.contains(&b) && b.len() > 8 {
                return 70;
            }
            let at: Vec<&str> = a.split_whitespace().collect();
            let bt: Vec<&str> = b.split_whitespace().collect();
            if !at.is_empty()
                && !bt.is_empty()
                && exe_name(at[0]) == exe_name(bt[0])
                && token_overlap(&at, &bt) >= 0.6
            {
                return 60;
            }
            for seg in split_compound(&a) {
                let st: Vec<&str> = seg.split_whitespace().collect();
                if !st.is_empty()
                    && !bt.is_empty()
                    && exe_name(st[0]) == exe_name(bt[0])
                    && token_overlap(&st, &bt) >= 0.6
                {
                    return 60;
                }
            }
            0
        }
        "file" => {
            let (Some(file), Some(path)) = (ev.file.as_deref(), Some(r.file_path.as_str())) else {
                return 0;
            };
            if path.is_empty() {
                return 0;
            }
            let fa = file.replace('\\', "/").to_ascii_lowercase();
            let fb = path.replace('\\', "/").to_ascii_lowercase();
            if fa == fb
                || fb.ends_with(&format!("/{}", fa.trim_start_matches('/')))
                || fa.ends_with(&format!("/{}", fb.trim_start_matches('/')))
            {
                80
            } else {
                0
            }
        }
        "network" => {
            let Some(dest) = ev.network_destination.as_deref() else {
                return 0;
            };
            if dest.is_empty() {
                return 0;
            }
            let want = agentdfir_netdest::host(dest).to_ascii_lowercase();
            if want == r.dest_ip.to_ascii_lowercase()
                || (!r.dest_host.is_empty()
                    && (want == r.dest_host.to_ascii_lowercase()
                        || r.dest_host
                            .to_ascii_lowercase()
                            .ends_with(&format!(".{want}"))))
            {
                80
            } else {
                0
            }
        }
        _ => 0,
    }
}

/// Append a match to the result, within [`MAX_MATCHES`].
pub(crate) fn add_match(
    res: &mut EndpointResult,
    witness: &str,
    ev: &Event,
    r: &Record,
    score: i32,
    window: Duration,
    related: Vec<RelatedRecord>,
) {
    let (basis, conf) = match_basis(&r.kind, score);
    add_match_basis(res, witness, ev, r, score, &basis, &conf, window, related);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn add_match_basis(
    res: &mut EndpointResult,
    witness: &str,
    ev: &Event,
    r: &Record,
    score: i32,
    basis: &str,
    conf: &str,
    window: Duration,
    related: Vec<RelatedRecord>,
) {
    if res.matches.len() >= MAX_MATCHES {
        res.matches_omitted += 1;
        return;
    }
    let mut bounded = r.clone();
    bounded.cmdline = trim_str(&bounded.cmdline, 300);
    let delta_ms = match (
        time_key(ev.timestamp.as_deref().unwrap_or("")),
        key_of_record(r),
    ) {
        (Some(t), Some(rt)) => (rt.0 - t.0) * 1000 + ((rt.1 as i64 - t.1 as i64) / 1_000_000),
        _ => 0,
    };
    res.matches.push(Match {
        event_id: ev.event_id.clone(),
        witness: witness.to_string(),
        score,
        basis: basis.to_string(),
        confidence: conf.to_string(),
        window_ms: window.as_millis() as i64,
        delta_ms,
        record: bounded,
        related,
        source_file: origin_file(&r.origin),
        ..Default::default()
    });
}

pub(crate) fn dedupe_lineage(records: &[Record]) -> (Vec<Record>, usize) {
    let mut first: HashMap<&str, &std::path::PathBuf> = HashMap::new();
    let mut out = Vec::with_capacity(records.len());
    for r in records {
        if !r.lineage.is_empty() && !agentdfir_endpoint::is_external_alert(r) {
            if let Some(o) = first.get(r.lineage.as_str()) {
                if *o != &r.origin {
                    continue;
                }
            } else {
                first.insert(r.lineage.as_str(), &r.origin);
            }
        }
        out.push(r.clone());
    }
    let dropped = records.len() - out.len();
    (out, dropped)
}

pub(crate) fn unknown_attribution() -> agentdfir_schema::Attribution {
    agentdfir_schema::Attribution {
        level: Some("unknown".into()),
        basis: vec!["no transcript tool call matched this record; nothing ties the activity to an agent session".into()],
        ..Default::default()
    }
}

pub(crate) fn finding(
    rule_id: &str,
    severity: &str,
    title: &str,
    description: String,
    refs: Vec<String>,
) -> Finding {
    Finding {
        rule_id: rule_id.into(),
        severity: severity.into(),
        title: title.into(),
        description,
        evidence_refs: refs,
        status: agentdfir_schema::STATE_OBSERVED.into(),
        endpoint_corroboration: agentdfir_schema::STATE_OBSERVED.into(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_schema::Event;

    fn ev(id: &str, cmd: &str) -> Event {
        Event {
            event_id: id.into(),
            event_type: agentdfir_schema::EVENT_TOOL_CALL.into(),
            command: Some(cmd.into()),
            corroboration_state: agentdfir_schema::STATE_OBSERVED.into(),
            ..Default::default()
        }
    }

    #[test]
    fn match_basis_ladder() {
        assert_eq!(
            match_basis("process", 100),
            ("same command line".into(), "HIGH".into())
        );
        assert_eq!(match_basis("process", 90).1, "HIGH");
        assert_eq!(match_basis("process", 70).1, "MEDIUM");
        assert_eq!(match_basis("process", 60).1, "LOW");
        assert_eq!(match_basis("file", 80).1, "MEDIUM");
        assert_eq!(match_basis("network", 80).1, "MEDIUM");
        assert_eq!(match_basis("cloud", 95).1, "HIGH");
        assert_eq!(match_basis("cloud", 75).1, "MEDIUM");
        assert_eq!(match_basis("cloud", 70).1, "LOW");
        assert_eq!(match_basis("process", 0), (String::new(), String::new()));
    }

    #[test]
    fn apply_corroborates_command_observations() {
        let mut events = vec![ev("e1", "curl https://example.com")];
        let adapter = ShellHistoryAdapter {
            path: std::path::PathBuf::from("hist"),
        };
        // No file: observations error out, nothing corroborated.
        let res = apply(&mut events, &[&adapter]);
        assert_eq!(res.corroborated, 0);
        assert!(events[0].corroboration_state != agentdfir_schema::STATE_CORROBORATED);
    }

    #[test]
    fn commands_match_wrapper() {
        assert!(commands_match("curl x", "/bin/zsh -c 'curl x'"));
        assert!(!commands_match("curl x", "wget y"));
    }

    #[test]
    fn legacy_correlate_kept() {
        let events = vec![CorrelateInput {
            event_id: "e1".into(),
            command: "curl".into(),
            file: String::new(),
        }];
        let ep = vec![CorrelateInput {
            event_id: "p1".into(),
            command: "curl".into(),
            file: String::new(),
        }];
        assert_eq!(correlate(&events, &ep).len(), 1);
    }
}
