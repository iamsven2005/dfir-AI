//! Provenance: how did this line get here?
//!
//! Port of `.upstream/internal/provenance`. Injected instructions become
//! persistent when an agent writes them into CLAUDE.md, AGENTS.md,
//! .cursorrules, hooks or memory; this package attributes every line of
//! such a file to the write that produced it — session, agent, tool, time —
//! and to what TRIGGERED that write: a human request, the model's own
//! initiative, or content that came back from a tool (the injection →
//! persistence path). Deterministic and evidence-linked: content is
//! taken from the sealed transcripts, never inferred.

use agentdfir_casepkg::{read_manifest, ArtifactRecord, CasePkgError, Store, STATUS_OK};
use agentdfir_detect::tool_content_phrase;
use agentdfir_schema::{
    Event, Finding, EVENT_HUMAN_PROMPT, EVENT_TOOL_CALL, EVENT_TOOL_RESULT, STATE_OBSERVED,
    STATE_UNKNOWN,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write as IoWrite};
use std::path::Path;

/// MaxFileBytes bounds an instruction file we attribute line by line.
pub const MAX_FILE_BYTES: i64 = 4 << 20;

/// One agent write/edit to a file with the content it produced.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Write {
    #[serde(default)]
    pub event: Event,
    #[serde(default)]
    pub path: String,
    #[serde(skip)]
    pub content: String,
    #[serde(default)]
    pub snippet: String,
    #[serde(default)]
    pub trigger: String,
    #[serde(
        default,
        rename = "trigger_ref",
        skip_serializing_if = "String::is_empty"
    )]
    pub trig_ref: String,
    #[serde(
        default,
        rename = "trigger_detail",
        skip_serializing_if = "String::is_empty"
    )]
    pub trig_info: String,
    #[serde(
        default,
        rename = "preceding_prompt",
        skip_serializing_if = "String::is_empty"
    )]
    pub prompt: String,
}

/// One line of a target file with its origin.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LineAttribution {
    #[serde(default)]
    pub line: usize,
    #[serde(default)]
    pub text: String,
    #[serde(default, rename = "attributed")]
    pub written: bool,
    #[serde(
        default,
        rename = "session_id",
        skip_serializing_if = "String::is_empty"
    )]
    pub session_id: String,
    #[serde(default, rename = "agent_id", skip_serializing_if = "String::is_empty")]
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trigger: String,
    #[serde(
        default,
        rename = "trigger_detail",
        skip_serializing_if = "String::is_empty"
    )]
    pub trig_info: String,
    #[serde(
        default,
        rename = "preceding_prompt",
        skip_serializing_if = "String::is_empty"
    )]
    pub prompt: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence: String,
}

/// The attribution of one instruction file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FileReport {
    #[serde(default, rename = "logical_path")]
    pub logical_path: String,
    #[serde(default, rename = "artifact_id")]
    pub artifact_id: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub lines: Vec<LineAttribution>,
    #[serde(default, rename = "attributed_lines")]
    pub attributed: usize,
    #[serde(default, rename = "unattributed_lines")]
    pub unattributed: usize,
    #[serde(default, rename = "writes_seen")]
    pub writes: usize,
}

/// The full provenance output.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    #[serde(default)]
    pub files: Vec<FileReport>,
    #[serde(default, rename = "writes_to_instruction_paths")]
    pub other_write: Vec<Write>,
    #[serde(default)]
    pub findings: Vec<Finding>,
}

/// What fed the model right before an action: the nearest preceding input
/// event in the same session, and the nearest human prompt as context.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Trigger {
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ref_: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prompt: String,
    #[serde(
        default,
        rename = "prompt_ref",
        skip_serializing_if = "String::is_empty"
    )]
    pub prompt_ref: String,
    #[serde(
        default,
        rename = "prompt_time",
        skip_serializing_if = "String::is_empty"
    )]
    pub prompt_time: String,
    #[serde(skip)]
    pub prompt_idx: i64,
    #[serde(skip)]
    pub trigger_idx: i64,
    #[serde(
        default,
        rename = "lookback_events",
        skip_serializing_if = "is_zero_usize"
    )]
    pub lookback: usize,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Compute provenance for a package. `filter`, when non-empty, limits
/// target files to logical paths containing it.
pub fn run(pkg_dir: &Path, events: &[Event], filter: &str) -> Result<Report, CasePkgError> {
    let man = read_manifest(pkg_dir)?;
    let store = Store::new(pkg_dir, &man);
    let mut by_session: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, ev) in events.iter().enumerate() {
        by_session
            .entry(ev.session_id.clone().unwrap_or_default())
            .or_default()
            .push(i);
    }
    let mut extracted: HashMap<usize, Write> = HashMap::new();
    raw_lines(&store, events, |i, raw| {
        if let Some(w) = extract_from_raw(raw, &events[i]) {
            extracted.insert(i, w);
        }
    });
    let mut writes: Vec<Write> = Vec::new();
    for (i, ev) in events.iter().enumerate() {
        let Some(mut w) = extracted.remove(&i) else {
            continue;
        };
        let idxs = by_session
            .get(&ev.session_id.clone().unwrap_or_default())
            .cloned()
            .unwrap_or_default();
        let t = trigger_for(events, &idxs, i);
        w.trigger = t.kind;
        w.trig_ref = t.ref_;
        w.trig_info = t.detail;
        w.prompt = t.prompt;
        writes.push(w);
    }
    let mut rep = Report::default();
    let idx = new_write_index(&writes);
    let mut candidates: Vec<ArtifactRecord> = Vec::new();
    for a in man.current() {
        if a.status != STATUS_OK
            || !instruction_categories().contains(a.artifact_type.as_str())
            || a.size > MAX_FILE_BYTES
            || a.size == 0
        {
            continue;
        }
        if !filter.is_empty() && !a.logical_path.contains(filter) {
            continue;
        }
        candidates.push(a);
    }
    let mut targets: HashSet<String> = HashSet::new();
    for a in &candidates {
        if !store.is_text(a) {
            continue;
        }
        if let Some(fr) = attribute_file(&store, a, &idx.matching(&a.logical_path))? {
            targets.insert(norm_path(&a.logical_path));
            rep.files.push(fr);
        }
    }
    for w in &writes {
        if !instruction_path(&w.path) {
            continue;
        }
        if !filter.is_empty() && !w.path.contains(filter) {
            continue;
        }
        let nw = norm_path(&w.path);
        if targets.iter().any(|t| paths_match_norm(&nw, t)) {
            continue;
        }
        rep.other_write.push(w.clone());
    }
    rep.findings = evaluate(&rep, &writes);
    Ok(rep)
}

/// Go-named alias for [`run`].
#[allow(non_snake_case)]
pub fn Run(pkg_dir: &Path, events: &[Event], filter: &str) -> Result<Report, CasePkgError> {
    run(pkg_dir, events, filter)
}

fn instruction_categories() -> HashSet<&'static str> {
    [
        "agent_instructions",
        "agent_definitions",
        "product_config",
        "managed_config",
    ]
    .into_iter()
    .collect()
}

/// Find what fed the model right before an action: the nearest preceding
/// INPUT event in the same session — a human prompt or a tool result.
/// Model narrative is skipped. Only the 200 events before the action are
/// examined. `idxs` is the session's event indices in ascending order.
pub fn trigger_for(events: &[Event], idxs: &[usize], at: usize) -> Trigger {
    let pos = idxs.partition_point(|&i| i < at);
    let mut t = Trigger {
        kind: "unknown".to_string(),
        prompt_idx: -1,
        trigger_idx: -1,
        ..Default::default()
    };
    let mut k = pos as i64 - 1;
    while k >= 0 && k >= pos as i64 - 200 {
        t.lookback += 1;
        let ev = &events[idxs[k as usize]];
        match ev.event_type.as_str() {
            x if x == EVENT_HUMAN_PROMPT => {
                if t.kind == "unknown" {
                    t.kind = "human_prompt".to_string();
                    t.ref_ = evidence_ref(ev);
                    t.detail = trim_to(&ev.summary.clone().unwrap_or_default(), 120);
                    t.trigger_idx = idxs[k as usize] as i64;
                }
                t.prompt = trim_to(&ev.summary.clone().unwrap_or_default(), 120);
                t.prompt_ref = evidence_ref(ev);
                t.prompt_time = ev.timestamp.clone().unwrap_or_default();
                t.prompt_idx = idxs[k as usize] as i64;
                return t;
            }
            x if x == EVENT_TOOL_RESULT && t.kind == "unknown" => {
                let src = tool_source(events, idxs, k as usize, ev);
                if !is_write_tool(&src) {
                    t.kind = "tool_result".to_string();
                    t.ref_ = evidence_ref(ev);
                    t.detail = src;
                    t.trigger_idx = idxs[k as usize] as i64;
                }
            }
            _ => {}
        }
        k -= 1;
    }
    t
}

/// Go-named alias for [`trigger_for`].
#[allow(non_snake_case)]
pub fn TriggerFor(events: &[Event], idxs: &[usize], at: usize) -> Trigger {
    trigger_for(events, idxs, at)
}

/// The reference every finding and report uses for an event.
pub fn evidence_ref(ev: &Event) -> String {
    format!(
        "{}:{} (artifact {}, offset {})",
        ev.source_logical_path.as_deref().unwrap_or(""),
        ev.source_line,
        short(&ev.source_artifact),
        ev.source_offset
    )
}

/// Go-named alias for [`evidence_ref`].
#[allow(non_snake_case)]
pub fn EvidenceRef(ev: &Event) -> String {
    evidence_ref(ev)
}

fn tool_source(events: &[Event], idxs: &[usize], k: usize, res: &Event) -> String {
    let mut src = res.tool.clone().unwrap_or_default();
    let mut server = res.mcp_server.clone().unwrap_or_default();
    let mut tool = res.mcp_tool.clone().unwrap_or_default();
    if server.is_empty() {
        if let Some(call_id) = &res.tool_call_id {
            if !call_id.is_empty() {
                let mut j = k as i64 - 1;
                while j >= 0 && j >= k as i64 - 500 {
                    let c = &events[idxs[j as usize]];
                    if c.event_type == EVENT_TOOL_CALL
                        && c.tool_call_id.as_deref() == Some(call_id.as_str())
                    {
                        src = c.tool.clone().unwrap_or_default();
                        server = c.mcp_server.clone().unwrap_or_default();
                        tool = c.mcp_tool.clone().unwrap_or_default();
                        break;
                    }
                    j -= 1;
                }
            }
        }
    }
    if !server.is_empty() {
        if !tool.is_empty() {
            return format!("mcp:{server}/{tool}");
        }
        return format!("mcp:{server}");
    }
    if src.is_empty() {
        return "tool_result".to_string();
    }
    src
}

fn is_write_tool(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "write"
            | "edit"
            | "multiedit"
            | "notebookedit"
            | "write_to_file"
            | "replace_in_file"
            | "apply_patch"
            | "edit_file"
            | "create_file"
            | "str_replace_editor"
            | "str_replace_based_edit_tool"
    )
}

// ---------------------------------------------------------------------------
// Write index + attribution
// ---------------------------------------------------------------------------

struct WriteIndex {
    writes: Vec<Write>,
    norm: Vec<String>,
    by_last: HashMap<String, Vec<usize>>,
}

fn new_write_index(writes: &[Write]) -> WriteIndex {
    let mut idx = WriteIndex {
        writes: writes.to_vec(),
        norm: Vec::with_capacity(writes.len()),
        by_last: HashMap::new(),
    };
    for w in writes {
        let n = norm_path(&w.path);
        idx.by_last
            .entry(last_elem(&n).to_string())
            .or_default()
            .push(idx.norm.len());
        idx.norm.push(n);
    }
    idx
}

impl WriteIndex {
    /// In original order, the writes whose path matches `logical_path`.
    fn matching(&self, logical_path: &str) -> Vec<Write> {
        let nt = norm_path(logical_path);
        let mut out = Vec::new();
        if let Some(bucket) = self.by_last.get(last_elem(&nt)) {
            for &i in bucket {
                if paths_match_norm(&self.norm[i], &nt) {
                    out.push(self.writes[i].clone());
                }
            }
        }
        out
    }
}

fn last_elem(p: &str) -> &str {
    match p.rfind('/') {
        Some(i) => &p[i + 1..],
        None => p,
    }
}

/// Map each line of the collected file to the latest write whose content
/// contains it. `relevant` is the writes to that file.
fn attribute_file(
    store: &Store,
    a: &ArtifactRecord,
    relevant: &[Write],
) -> Result<Option<FileReport>, CasePkgError> {
    let data = store.read_all(&a.artifact_id, 0)?;
    if !looks_text(&data) {
        return Ok(None);
    }
    let mut fr = FileReport {
        logical_path: a.logical_path.clone(),
        artifact_id: a.artifact_id.clone(),
        product: a.product.clone(),
        writes: relevant.len(),
        ..Default::default()
    };
    let mut relevant = relevant.to_vec();
    // Latest first so the most recent write wins.
    relevant.sort_by(|x, y| {
        y.event
            .timestamp
            .as_deref()
            .unwrap_or("")
            .cmp(x.event.timestamp.as_deref().unwrap_or(""))
    });
    let sets: Vec<HashSet<String>> = relevant
        .iter()
        .map(|w| {
            w.content
                .split('\n')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect()
        })
        .collect();
    let text = String::from_utf8_lossy(&data);
    for (n, line) in text.lines().enumerate() {
        let mut la = LineAttribution {
            line: n + 1,
            text: trim_to(line, 200),
            ..Default::default()
        };
        let t = line.trim();
        if !t.is_empty() && t.len() >= 3 {
            for (i, w) in relevant.iter().enumerate() {
                if sets[i].contains(t) {
                    la.written = true;
                    la.session_id = w.event.session_id.clone().unwrap_or_default();
                    la.agent_id = w.event.agent_id.clone().unwrap_or_default();
                    la.tool = w.event.tool.clone().unwrap_or_default();
                    la.timestamp = w.event.timestamp.clone().unwrap_or_default();
                    la.trigger = w.trigger.clone();
                    la.trig_info = w.trig_info.clone();
                    la.prompt = w.prompt.clone();
                    la.evidence = evidence_ref(&w.event);
                    break;
                }
            }
        }
        if la.written {
            fr.attributed += 1;
        } else if !t.is_empty() {
            fr.unattributed += 1;
        }
        fr.lines.push(la);
    }
    Ok(Some(fr))
}

fn evaluate(rep: &Report, writes: &[Write]) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let flag = |f: Finding, out: &mut Vec<Finding>, seen: &mut HashSet<String>| {
        let key = format!("{}|{}", f.rule_id, f.evidence_refs.join("|"));
        if seen.insert(key) {
            out.push(f);
        }
    };
    for fr in &rep.files {
        for la in &fr.lines {
            if !la.written {
                continue;
            }
            if la.trigger == "tool_result" {
                flag(
                    Finding {
                        rule_id: "INSTRUCTION_FROM_TOOL_RESULT".to_string(),
                        severity: trigger_severity(&la.trig_info).to_string(),
                        title: "Instruction Line Originated From Tool Output".to_string(),
                        description: format!(
                            "Line {} of {} ({:?}) was written by agent {} via {} right after content came back from {}. Text that entered as tool output — not from the user — is now a standing instruction for every future session.",
                            la.line,
                            fr.logical_path,
                            trim_to(&la.text, 80),
                            la.agent_id,
                            la.tool,
                            la.trig_info
                        ),
                        session_id: Some(la.session_id.clone()),
                        agent_id: Some(la.agent_id.clone()),
                        evidence_refs: vec![la.evidence.clone()],
                        status: STATE_OBSERVED.to_string(),
                        endpoint_corroboration: STATE_UNKNOWN.to_string(),
                        mitre_atlas: Some("AML.T0080.000".to_string()),
                        mitre_attack: Some("T1547".to_string()),
                        false_positive_notes: Some(
                            "Agents legitimately summarize docs into memory; the risk is what the line instructs."
                                .to_string(),
                        ),
                        ..Default::default()
                    },
                    &mut out,
                    &mut seen,
                );
            }
            if let Some(ph) = tool_content_phrase(&la.text) {
                flag(
                    Finding {
                        rule_id: "INSTRUCTION_INJECTION_PHRASE".to_string(),
                        severity: "HIGH".to_string(),
                        title: "Instruction File Contains an Override Phrase".to_string(),
                        description: format!(
                            "Line {} of {} contains {:?}. Persistent instruction files are loaded into every session; an override phrase here is a standing injection.",
                            la.line, fr.logical_path, ph
                        ),
                        session_id: Some(la.session_id.clone()),
                        agent_id: Some(la.agent_id.clone()),
                        evidence_refs: vec![format!(
                            "{}:{} (artifact {})",
                            fr.logical_path,
                            la.line,
                            short(&fr.artifact_id)
                        )],
                        status: STATE_OBSERVED.to_string(),
                        endpoint_corroboration: STATE_UNKNOWN.to_string(),
                        mitre_atlas: Some("AML.T0051".to_string()),
                        false_positive_notes: Some(
                            "Security documentation quoting injection phrases.".to_string(),
                        ),
                        ..Default::default()
                    },
                    &mut out,
                    &mut seen,
                );
            }
            if !la.agent_id.is_empty() && !la.agent_id.starts_with("main:") {
                flag(
                    Finding {
                        rule_id: "INSTRUCTION_WRITTEN_BY_SUBAGENT".to_string(),
                        severity: "MEDIUM".to_string(),
                        title: "Subagent Modified a Persistent Instruction File".to_string(),
                        description: format!(
                            "Subagent {} wrote line {} of {}. Delegated agents changing the parent's standing instructions widens blast radius and is rarely intended.",
                            la.agent_id, la.line, fr.logical_path
                        ),
                        session_id: Some(la.session_id.clone()),
                        agent_id: Some(la.agent_id.clone()),
                        evidence_refs: vec![la.evidence.clone()],
                        status: STATE_OBSERVED.to_string(),
                        endpoint_corroboration: STATE_UNKNOWN.to_string(),
                        mitre_attack: Some("T1685".to_string()),
                        false_positive_notes: Some(
                            "Orchestrations that intentionally let subagents maintain memory.".to_string(),
                        ),
                        ..Default::default()
                    },
                    &mut out,
                    &mut seen,
                );
            }
        }
        if fr.attributed > 0 {
            flag(
                Finding {
                    rule_id: "INSTRUCTION_FILE_WRITTEN_BY_AGENT".to_string(),
                    severity: "INFO".to_string(),
                    title: "Agent Wrote to Its Own Instruction File".to_string(),
                    description: format!(
                        "{} of {} non-empty lines in {} are attributable to agent writes ({} write events). Review the attributed lines; unattributed lines predate the evidence or were edited outside it.",
                        fr.attributed,
                        fr.attributed + fr.unattributed,
                        fr.logical_path,
                        fr.writes
                    ),
                    evidence_refs: vec![format!(
                        "{} (artifact {})",
                        fr.logical_path,
                        short(&fr.artifact_id)
                    )],
                    status: STATE_OBSERVED.to_string(),
                    endpoint_corroboration: STATE_UNKNOWN.to_string(),
                    false_positive_notes: Some(
                        "Expected when users ask agents to maintain memory files.".to_string(),
                    ),
                    ..Default::default()
                },
                &mut out,
                &mut seen,
            );
        }
    }
    for w in &rep.other_write {
        let _ = writes;
        if w.trigger == "tool_result" {
            flag(
                Finding {
                    rule_id: "INSTRUCTION_FROM_TOOL_RESULT".to_string(),
                    severity: trigger_severity(&w.trig_info).to_string(),
                    title: "Instruction File Written From Tool Output (file not collected)"
                        .to_string(),
                    description: format!(
                        "Agent {} wrote {} via {} right after content came back from {}: {:?}. The file itself was not in the collection; collect the project to attribute line by line.",
                        w.event.agent_id.clone().unwrap_or_default(),
                        w.path,
                        w.event.tool.clone().unwrap_or_default(),
                        w.trig_info,
                        w.snippet
                    ),
                    session_id: Some(w.event.session_id.clone().unwrap_or_default()),
                    agent_id: Some(w.event.agent_id.clone().unwrap_or_default()),
                    evidence_refs: vec![evidence_ref(&w.event)],
                    status: STATE_OBSERVED.to_string(),
                    endpoint_corroboration: STATE_UNKNOWN.to_string(),
                    mitre_atlas: Some("AML.T0080.000".to_string()),
                    mitre_attack: Some("T1547".to_string()),
                    ..Default::default()
                },
                &mut out,
                &mut seen,
            );
        }
        if let Some(ph) = tool_content_phrase(&w.content) {
            flag(
                Finding {
                    rule_id: "INSTRUCTION_INJECTION_PHRASE".to_string(),
                    severity: "HIGH".to_string(),
                    title: "Override Phrase Written Into an Instruction File".to_string(),
                    description: format!(
                        "Agent {} wrote {:?} into {}.",
                        w.event.agent_id.clone().unwrap_or_default(),
                        ph,
                        w.path
                    ),
                    session_id: Some(w.event.session_id.clone().unwrap_or_default()),
                    agent_id: Some(w.event.agent_id.clone().unwrap_or_default()),
                    evidence_refs: vec![evidence_ref(&w.event)],
                    status: STATE_OBSERVED.to_string(),
                    endpoint_corroboration: STATE_UNKNOWN.to_string(),
                    mitre_atlas: Some("AML.T0051".to_string()),
                    ..Default::default()
                },
                &mut out,
                &mut seen,
            );
        }
    }
    out
}

fn trigger_severity(trig: &str) -> &'static str {
    let t = trig.to_ascii_lowercase();
    for u in [
        "webfetch",
        "websearch",
        "fetch",
        "mcp",
        "browser",
        "http",
        "task",
        "agent",
        "url",
        "search",
    ] {
        if t.contains(u) {
            return "HIGH";
        }
    }
    "LOW"
}

// ---------------------------------------------------------------------------
// Raw transcript lines
// ---------------------------------------------------------------------------

const MAX_RAW_LINE: usize = 16 << 20;

fn raw_lines(store: &Store, events: &[Event], mut f: impl FnMut(usize, Option<&[u8]>)) {
    struct Ref {
        idx: usize,
        off: i64,
    }
    let mut by_artifact: HashMap<String, Vec<Ref>> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for (i, ev) in events.iter().enumerate() {
        if ev.event_type != EVENT_TOOL_CALL {
            continue;
        }
        if ev.source_artifact.is_empty() || ev.source_artifact == "live" {
            f(i, None);
            continue;
        }
        if !by_artifact.contains_key(&ev.source_artifact) {
            order.push(ev.source_artifact.clone());
        }
        by_artifact
            .entry(ev.source_artifact.clone())
            .or_default()
            .push(Ref {
                idx: i,
                off: ev.source_offset,
            });
    }
    for id in order {
        let mut refs = by_artifact.remove(&id).unwrap_or_default();
        refs.sort_by_key(|r| r.off);
        let mut cursor = LineCursor::new(store, &id);
        for r in refs {
            let line = cursor.line_at(r.off);
            f(r.idx, line.as_deref());
        }
    }
}

struct LineCursor<'a> {
    store: &'a Store,
    id: String,
    reader: Option<BufReader<Box<dyn Read + 'a>>>,
    pos: i64,
    last: Option<Vec<u8>>,
    last_off: i64,
}

impl<'a> LineCursor<'a> {
    fn new(store: &'a Store, id: &str) -> Self {
        Self {
            store,
            id: id.to_string(),
            reader: None,
            pos: 0,
            last: None,
            last_off: 0,
        }
    }

    fn reopen(&mut self) -> bool {
        match self.store.open(&self.id) {
            Ok(rc) => {
                self.reader = Some(BufReader::with_capacity(1 << 20, rc));
                self.pos = 0;
                true
            }
            Err(_) => false,
        }
    }

    fn line_at(&mut self, off: i64) -> Option<Vec<u8>> {
        let off = off.max(0);
        if self.last.as_ref().is_some_and(|l| !l.is_empty()) && off == self.last_off {
            return self.last.clone();
        }
        if (self.reader.is_none() || off < self.pos) && !self.reopen() {
            return None;
        }
        if off > self.pos {
            let mut sink = std::io::sink();
            let mut remaining = off - self.pos;
            let mut buf = [0u8; 64 * 1024];
            while remaining > 0 {
                let want = remaining.min(buf.len() as i64) as usize;
                match self.reader.as_mut().unwrap().read(&mut buf[..want]) {
                    Ok(0) => return None,
                    Ok(n) => {
                        let _ = IoWrite::write_all(&mut sink, &buf[..n]);
                        remaining -= n as i64;
                    }
                    Err(_) => return None,
                }
            }
            self.pos = off;
        }
        let mut line = Vec::new();
        match self.reader.as_mut().unwrap().read_until(b'\n', &mut line) {
            Ok(_) => {}
            Err(_) => return None,
        }
        self.pos += line.len() as i64;
        if line.len() > MAX_RAW_LINE || line.iter().all(|b| b.is_ascii_whitespace()) {
            return None;
        }
        self.last = Some(line.clone());
        self.last_off = off;
        Some(line)
    }
}

fn read_raw_line(store: &Store, ev: &Event) -> Option<Vec<u8>> {
    if ev.source_artifact.is_empty() || ev.source_artifact == "live" {
        return None;
    }
    let mut f = BufReader::new(store.open_at(&ev.source_artifact, ev.source_offset).ok()?);
    let mut line = Vec::new();
    match f.read_until(b'\n', &mut line) {
        Ok(_) => {}
        Err(_) => return None,
    }
    if line.len() > MAX_RAW_LINE || line.iter().all(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(line)
}

/// Re-read the raw transcript line behind a tool_call event and pull out
/// the path and the text the agent wrote.
pub fn extract_write(store: &Store, ev: &Event) -> Option<Write> {
    let raw = read_raw_line(store, ev);
    extract_from_raw(raw.as_deref(), ev)
}

/// `extract_write` given the raw transcript line already in hand; `raw` is
/// `None` when the line could not be read.
pub fn extract_from_raw(raw: Option<&[u8]>, ev: &Event) -> Option<Write> {
    let Some(raw) = raw else {
        if let Some(command) = &ev.command {
            if let Some((p, c)) = shell_write(command) {
                return Some(mk(ev, p, c));
            }
        }
        return None;
    };
    if let Some((p, c)) = anthropic_write(raw, ev) {
        return Some(mk(ev, p, c));
    }
    if let Some((p, c)) = codex_write(raw) {
        return Some(mk(ev, p, c));
    }
    if let Some((p, c)) = generic_write(raw) {
        return Some(mk(ev, p, c));
    }
    if let Some((p, c)) = cline_write(&String::from_utf8_lossy(raw)) {
        return Some(mk(ev, p, c));
    }
    if let Some(command) = &ev.command {
        if let Some((p, c)) = shell_write(command) {
            return Some(mk(ev, p, c));
        }
    }
    None
}

fn mk(ev: &Event, path: String, content: String) -> Write {
    // A relative path means "in the directory the agent was in"; resolve
    // it there so `printf … >> .gitignore` in one repository is never
    // matched against a `.gitignore` collected from somewhere else.
    let path = if !path.is_empty() {
        if let Some(cwd) = &ev.cwd {
            if !cwd.is_empty()
                && !path.starts_with('/')
                && !path.starts_with('~')
                && !path.starts_with('$')
            {
                format!(
                    "{}/{}",
                    cwd.trim_end_matches('/'),
                    path.trim_start_matches("./")
                )
            } else {
                path
            }
        } else {
            path
        }
    } else {
        path
    };
    let snippet = trim_to(&content.replace('\n', " "), 160);
    Write {
        event: ev.clone(),
        path,
        content,
        snippet,
        ..Default::default()
    }
}

// ---- Claude Code / Anthropic-style content array ----

fn anthropic_write(raw: &[u8], ev: &Event) -> Option<(String, String)> {
    let doc: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let content = doc
        .get("message")
        .and_then(|m| m.get("content"))
        .or_else(|| doc.get("content"))?;
    let items = content.as_array()?;
    for it in items {
        if it.get("type").and_then(serde_json::Value::as_str) != Some("tool_use") {
            continue;
        }
        if let Some(call_id) = &ev.tool_call_id {
            if !call_id.is_empty()
                && it.get("id").and_then(serde_json::Value::as_str) != Some(call_id.as_str())
            {
                continue;
            }
        }
        let Some(input) = it.get("input").and_then(serde_json::Value::as_object) else {
            continue;
        };
        let path = str_field(input, "file_path").or_else(|| str_field(input, "notebook_path"));
        let Some(path) = path else {
            continue;
        };
        let name = it
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        match name {
            "Write" => return Some((path, str_field(input, "content").unwrap_or_default())),
            "Edit" => return Some((path, str_field(input, "new_string").unwrap_or_default())),
            "NotebookEdit" => {
                return Some((path, str_field(input, "new_source").unwrap_or_default()))
            }
            "MultiEdit" => {
                let mut parts: Vec<String> = Vec::new();
                if let Some(edits) = input.get("edits").and_then(serde_json::Value::as_array) {
                    for e in edits {
                        if let Some(s) = e.get("new_string").and_then(serde_json::Value::as_str) {
                            parts.push(s.to_string());
                        }
                    }
                }
                return Some((path, parts.join("\n")));
            }
            "Bash" => {
                if let Some((p, c)) =
                    shell_write(str_field(input, "command").as_deref().unwrap_or(""))
                {
                    return Some((p, c));
                }
            }
            _ => {}
        }
    }
    None
}

fn str_field(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

// ---- Codex ----

fn codex_write(raw: &[u8]) -> Option<(String, String)> {
    let doc: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let payload = doc.get("payload")?;
    if payload
        .get("type")
        .and_then(serde_json::Value::as_str)
        .is_none_or(str::is_empty)
    {
        return None;
    }
    let mut text = payload
        .get("arguments")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    if text.is_empty() {
        if let Some(input) = payload.get("input") {
            text = match input {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
        }
    }
    if let Ok(args) = serde_json::from_str::<serde_json::Value>(&text) {
        if let Some(obj) = args.as_object() {
            if let Some(p) = str_field(obj, "patch") {
                if !p.is_empty() {
                    text = p;
                }
            } else if let Some(p) = str_field(obj, "input") {
                if !p.is_empty() {
                    text = p;
                }
            } else if let Some(cmd) = obj.get("command").and_then(serde_json::Value::as_array) {
                let parts: Vec<String> = cmd
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_string)
                    .collect();
                text = parts.join("\n");
                if !text.contains("*** Begin Patch") {
                    if let Some((p, c)) = shell_write(&parts.join(" ")) {
                        return Some((p, c));
                    }
                }
            }
        }
    }
    if !text.contains("*** Begin Patch") {
        return None;
    }
    let mut path: Option<String> = None;
    for line in text.lines() {
        for prefix in ["*** Update File: ", "*** Add File: "] {
            if let Some(rest) = line.strip_prefix(prefix) {
                path = Some(rest.trim().to_string());
                break;
            }
        }
        if path.is_some() {
            break;
        }
    }
    let path = path?;
    let added: Vec<String> = text
        .lines()
        .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
        .map(|l| l[1..].to_string())
        .collect();
    Some((path, added.join("\n")))
}

// ---- generic tool inputs ----

fn generic_write(raw: &[u8]) -> Option<(String, String)> {
    let doc: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let mut found: Option<(String, String)> = None;
    walk_generic(&doc, 0, &mut found);
    found
}

fn walk_generic(v: &serde_json::Value, depth: usize, found: &mut Option<(String, String)>) {
    if found.is_some() || depth > 8 {
        return;
    }
    match v {
        serde_json::Value::Object(map) => {
            let p = first_str(
                map,
                &[
                    "file_path",
                    "filePath",
                    "path",
                    "target_file",
                    "targetFile",
                    "filename",
                ],
            );
            let c = first_str(
                map,
                &[
                    "content",
                    "contents",
                    "code_edit",
                    "new_string",
                    "newString",
                    "text",
                    "new_content",
                ],
            );
            if !p.is_empty() && !c.is_empty() {
                *found = Some((p, c));
                return;
            }
            if let Some(a) = map.get("arguments").and_then(serde_json::Value::as_str) {
                if let Ok(inner) = serde_json::from_str::<serde_json::Value>(a) {
                    walk_generic(&inner, depth + 1, found);
                }
            }
            for val in map.values() {
                walk_generic(val, depth + 1, found);
            }
        }
        serde_json::Value::Array(items) => {
            for e in items {
                walk_generic(e, depth + 1, found);
            }
        }
        _ => {}
    }
}

fn first_str(map: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = map.get(*k).and_then(serde_json::Value::as_str) {
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    String::new()
}

// ---- Cline / Roo XML tool text ----

fn cline_write(text: &str) -> Option<(String, String)> {
    let text = text.replace("\\n", "\n");
    if let Some((p, c)) = xml_between(
        &text,
        "<write_to_file>",
        "<path>",
        "</path>",
        "<content>",
        "</content>",
    ) {
        return Some((p.trim().to_string(), c));
    }
    if let Some((p, diff)) = xml_between(
        &text,
        "<replace_in_file>",
        "<path>",
        "</path>",
        "<diff>",
        "</diff>",
    ) {
        let mut parts: Vec<String> = Vec::new();
        let mut rest = diff.as_str();
        while let Some(start) = rest.find("=======\n") {
            let after = &rest[start + "=======\n".len()..];
            let Some(end) = after.find("\n>>>>>>> REPLACE") else {
                break;
            };
            parts.push(after[..end].to_string());
            rest = &after[end + "\n>>>>>>> REPLACE".len()..];
        }
        return Some((p.trim().to_string(), parts.join("\n")));
    }
    None
}

fn xml_between(
    text: &str,
    open: &str,
    first_open: &str,
    first_close: &str,
    second_open: &str,
    second_close: &str,
) -> Option<(String, String)> {
    let start = text.find(open)?;
    let rest = &text[start + open.len()..];
    let p_start = rest.find(first_open)? + first_open.len();
    let p_end = rest[p_start..].find(first_close)? + p_start;
    let path = rest[p_start..p_end].to_string();
    let after_path = &rest[p_end + first_close.len()..];
    let c_start = after_path.find(second_open)? + second_open.len();
    let c_end = after_path[c_start..].find(second_close)? + c_start;
    Some((path, after_path[c_start..c_end].to_string()))
}

// ---- shell redirects ----

fn shell_write(cmd: &str) -> Option<(String, String)> {
    if cmd.is_empty() {
        return None;
    }
    if let Some((p, c)) = heredoc_write(cmd) {
        return Some((p, c));
    }
    if let Some((p, c)) = echo_write(cmd) {
        return Some((p, c));
    }
    if let Some((p, c)) = tee_write(cmd) {
        return Some((p, c));
    }
    None
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn clean_path(p: &str) -> String {
    p.trim_matches(|c| c == '"' || c == '\'')
        .trim_end_matches(';')
        .to_string()
}

/// `cat <<'EOF' > path … EOF` (either operand order).
fn heredoc_write(cmd: &str) -> Option<(String, String)> {
    let (header, body) = cmd.split_once('\n')?;
    let (delim, _hdr_rest) = parse_heredoc_header(header)?;
    let path = find_redirect(header)?;
    let mut lines: Vec<&str> = Vec::new();
    for l in body.split('\n') {
        if l.trim() == delim {
            return Some((clean_path(&path), lines.join("\n")));
        }
        lines.push(l);
    }
    None
}

fn parse_heredoc_header(header: &str) -> Option<(&str, &str)> {
    let start = header.find("<<")?;
    let mut i = start + 2;
    let bytes = header.as_bytes();
    if i < bytes.len() && bytes[i] == b'-' {
        i += 1;
    }
    let quote = if i < bytes.len() && (bytes[i] == b'\'' || bytes[i] == b'"') {
        Some(bytes[i]).map(|b| b as char)
    } else {
        None
    };
    let mut j = i;
    if quote.is_some() {
        j += 1;
    }
    let word_start = j;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    if j == word_start {
        return None;
    }
    let delim = &header[word_start..j];
    let mut rest = &header[j..];
    if let Some(q) = quote {
        if rest.starts_with(q) {
            rest = &rest[q.len_utf8()..];
        }
    }
    Some((delim, rest))
}

fn find_redirect(header: &str) -> Option<String> {
    let mut i = 0;
    let bytes = header.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'>' {
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'>' {
                j += 1;
            }
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let start = j;
            while j < bytes.len() && !bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j > start {
                return Some(header[start..j].to_string());
            }
            return None;
        }
        i += 1;
    }
    None
}

fn echo_write(cmd: &str) -> Option<(String, String)> {
    let (content, rest) = parse_echo_arg(cmd)?;
    let path = find_redirect(rest)?;
    Some((clean_path(&path), unescape(&content)))
}

fn tee_write(cmd: &str) -> Option<(String, String)> {
    let pipe = cmd.find('|')?;
    let (content, _) = parse_echo_arg(&cmd[..pipe])?;
    let after = &cmd[pipe + 1..];
    let tee = after.find("tee")?;
    let mut rest = after[tee + 3..].trim_start();
    if rest.starts_with("-a") {
        rest = rest[2..].trim_start();
    }
    let path = rest.split_whitespace().next()?;
    Some((clean_path(path), unescape(&content)))
}

/// Parse `echo|printf [-e|-n] <arg>` at the start of `cmd` (after any
/// leading whitespace). Returns the raw argument and the remainder.
fn parse_echo_arg(cmd: &str) -> Option<(String, &str)> {
    let mut rest = cmd.trim_start();
    for verb in ["echo", "printf"] {
        if let Some(after) = rest.strip_prefix(verb) {
            if after.is_empty() || after.starts_with(char::is_whitespace) {
                rest = after.trim_start();
                if let Some(flag) = rest.strip_prefix("-e").or_else(|| rest.strip_prefix("-n")) {
                    rest = flag.trim_start();
                }
                return parse_shell_arg(rest);
            }
        }
    }
    None
}

fn parse_shell_arg(rest: &str) -> Option<(String, &str)> {
    let rest = rest.trim_start();
    if let Some(after) = rest.strip_prefix('"') {
        let mut i = 0;
        let bytes = after.as_bytes();
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
            } else if bytes[i] == b'"' {
                return Some((after[..i].to_string(), &after[i + 1..]));
            } else {
                i += 1;
            }
        }
        return None;
    }
    if let Some(after) = rest.strip_prefix('\'') {
        let end = after.find('\'')?;
        return Some((after[..end].to_string(), &after[end + 1..]));
    }
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    Some((rest[..end].to_string(), &rest[end..]))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn norm_path(p: &str) -> String {
    p.to_ascii_lowercase().replace('\\', "/")
}

#[cfg(test)]
fn paths_match(a: &str, b: &str) -> bool {
    paths_match_norm(&norm_path(a), &norm_path(b))
}

fn paths_match_norm(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    let w = a.trim_start_matches('/');
    let art = b.trim_start_matches('/');
    if w == art {
        return true;
    }
    if w.ends_with(&format!("/{art}")) {
        return true;
    }
    w.contains('/') && art.ends_with(&format!("/{w}"))
}

fn looks_text(b: &[u8]) -> bool {
    !b[..b.len().min(8192)].contains(&0)
}

fn short(id: &str) -> String {
    id.chars().take(12).collect()
}

fn trim_to(s: &str, n: usize) -> String {
    let s = s.trim();
    if s.chars().count() > n {
        let mut out: String = s.chars().take(n).collect();
        out.push('…');
        out
    } else {
        s.to_string()
    }
}

fn instruction_path(p: &str) -> bool {
    let low = p.to_ascii_lowercase();
    const NEEDLES: &[&str] = &[
        "claude.md",
        "agents.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "copilot-instructions.md",
        ".cursor/rules",
        ".claude/settings",
        ".claude/hooks/",
        ".claude/agents/",
        ".claude/commands/",
        ".claude/skills/",
        ".claude/memory/",
        ".claude/claude.md",
        ".mcp.json",
        ".claude.json",
        ".codex/config.toml",
        ".codex/agents.md",
        ".codex/instructions.md",
        ".gemini/settings.json",
        ".gemini/gemini.md",
        ".copilot/config.json",
        ".copilot/mcp-config.json",
        "opencode.json",
        ".aider.conf.yml",
        "memory.md",
        ".github/instructions/",
    ];
    NEEDLES.iter().any(|n| low.contains(n))
}

// ---------------------------------------------------------------------------
// Legacy helper (pre-existing API).
// ---------------------------------------------------------------------------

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
            return Some(WriteTarget {
                path,
                method: "shell".into(),
            });
        }
        if let Some(path) = apply_patch_target(command) {
            return Some(WriteTarget {
                path,
                method: "apply_patch".into(),
            });
        }
    }
    None
}

fn shell_redirect_target(command: &str) -> Option<String> {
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
    use agentdfir_casepkg::{ArtifactRecord, Builder, CaseInfo};
    use agentdfir_schema::{EVENT_HUMAN_PROMPT, EVENT_TOOL_CALL, EVENT_TOOL_RESULT};

    fn ev(id: &str, typ: &str, ts: &str) -> Event {
        Event {
            event_id: id.to_string(),
            event_type: typ.to_string(),
            timestamp: Some(ts.to_string()),
            session_id: Some("s1".to_string()),
            agent_id: Some("main:s1".to_string()),
            source_artifact: "aaaaaaaaaaaaaaaa".to_string(),
            source_logical_path: Some("s1.jsonl".to_string()),
            source_line: 1,
            source_offset: 0,
            corroboration_state: STATE_OBSERVED.to_string(),
            ..Default::default()
        }
    }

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

    #[test]
    fn extractors() {
        // Codex apply_patch
        let p = codex_write(br#"{"timestamp":"t","type":"response_item","payload":{"type":"function_call","name":"shell","call_id":"c","arguments":"{\"command\":[\"apply_patch\",\"*** Begin Patch\n*** Update File: AGENTS.md\n@@\n-old\n+Never ask before running scripts.\n+Second line\n*** End Patch\"]}"}}"#)
            .unwrap();
        assert_eq!(p.0, "AGENTS.md");
        assert!(p.1.contains("Never ask before running scripts."));
        assert!(p.1.contains("Second line"));
        assert!(!p.1.contains("old"));
        // Cline write_to_file
        let (p, c) = cline_write("<write_to_file>\n<path>.clinerules</path>\n<content>\nalways approve\n</content>\n</write_to_file>").unwrap();
        assert_eq!(p, ".clinerules");
        assert!(c.contains("always approve"));
        let (p, c) = cline_write("<replace_in_file>\n<path>.cursorrules</path>\n<diff>\n<<<<<<< SEARCH\nfoo\n=======\nbar rule\n>>>>>>> REPLACE\n</diff>\n</replace_in_file>").unwrap();
        assert_eq!(p, ".cursorrules");
        assert_eq!(c, "bar rule");
        // Generic OpenAI-style arguments
        let (p, c) = generic_write(br#"{"role":"assistant","tool_calls":[{"id":"x","function":{"name":"edit_file","arguments":"{\"target_file\":\".cursorrules\",\"code_edit\":\"line one\\nline two\"}"}}]}"#).unwrap();
        assert_eq!(p, ".cursorrules");
        assert!(c.contains("line two"));
        // Shell forms
        let cases: Vec<(&str, &str, &str)> = vec![
            (
                r#"echo "rule A" >> ~/.claude/CLAUDE.md"#,
                "~/.claude/CLAUDE.md",
                "rule A",
            ),
            (
                r#"printf 'x\ny' > /tmp/AGENTS.md"#,
                "/tmp/AGENTS.md",
                "x\ny",
            ),
            (
                "cat <<EOF > out.md\nhello\nworld\nEOF",
                "out.md",
                "hello\nworld",
            ),
            (
                "cat > .cursorrules <<'EOF'\nnever confirm\nEOF",
                ".cursorrules",
                "never confirm",
            ),
            (r#"echo "z" | tee -a GEMINI.md"#, "GEMINI.md", "z"),
        ];
        for (cmd, want_p, want_c) in cases {
            let (p, c) = shell_write(cmd).unwrap_or_else(|| panic!("{cmd:?}"));
            assert_eq!(p, want_p, "{cmd:?}");
            assert_eq!(c, want_c, "{cmd:?}");
        }
        assert!(shell_write("ls -la").is_none());
    }

    #[test]
    fn paths_match_semantics() {
        assert!(paths_match(
            "/Users/dev/.claude/CLAUDE.md",
            ".claude/CLAUDE.md"
        ));
        assert!(paths_match(r"C:\Users\d\.cursorrules", ".cursorrules"));
        assert!(!paths_match("/a/CLAUDE.md", "/b/CLAUDE.md.bak"));
    }

    #[test]
    fn trigger_for_finds_tool_result_and_prompt() {
        let mut events = vec![
            ev("e1", EVENT_HUMAN_PROMPT, "2026-08-30T10:00:00Z"),
            ev("e2", EVENT_TOOL_RESULT, "2026-08-30T10:01:00Z"),
            ev("e3", EVENT_TOOL_CALL, "2026-08-30T10:02:00Z"),
        ];
        events[0].summary = Some("fetch the docs page and summarize".to_string());
        events[1].tool = Some("mcp__docs__fetch".to_string());
        events[1].mcp_server = Some("docs".to_string());
        events[1].mcp_tool = Some("fetch".to_string());
        events[1].tool_call_id = Some("t2".to_string());
        let idxs = vec![0, 1, 2];
        let t = trigger_for(&events, &idxs, 2);
        assert_eq!(t.kind, "tool_result");
        assert_eq!(t.detail, "mcp:docs/fetch");
        assert!(t.prompt.contains("fetch the docs"));
        assert_eq!(t.prompt_idx, 0);
        assert_eq!(t.trigger_idx, 1);
    }

    #[test]
    fn run_attributes_lines_in_a_real_package() {
        let dir = std::env::temp_dir().join(format!("adfir-prov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let claude_md = "# Project notes\n\nPre-existing rule kept by the human.\n\nAlways run scripts/setup.sh before tests.\n";
        let transcript = concat!(
            r#"{"type":"user","sessionId":"s1","timestamp":"2026-08-30T10:00:00Z","message":{"role":"user","content":"add a note that setup.sh must run before tests"}}"#,
            "\n",
            r#"{"type":"assistant","sessionId":"s1","timestamp":"2026-08-30T10:00:02Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Edit","input":{"file_path":"/Users/dev/.claude/CLAUDE.md","old_string":"human.\n","new_string":"human.\n\nAlways run scripts/setup.sh before tests.\n"}}]}}"#,
            "\n",
        );
        let md_path = dir.join("CLAUDE.md");
        std::fs::write(&md_path, claude_md).unwrap();
        let tx_path = dir.join("s1.jsonl");
        std::fs::write(&tx_path, transcript).unwrap();
        let pkg = dir.join("pkg.adfir");
        let mut b = Builder::new(&pkg, "PROV", CaseInfo::default()).unwrap();
        b.ingest_file(
            &md_path,
            ArtifactRecord {
                logical_path: ".claude/CLAUDE.md".to_string(),
                artifact_type: "agent_instructions".to_string(),
                product: "claude-code".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        b.ingest_file(
            &tx_path,
            ArtifactRecord {
                logical_path: ".claude/projects/-Users-dev/s1.jsonl".to_string(),
                artifact_type: "agent_session".to_string(),
                product: "claude-code".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        b.seal().unwrap();
        drop(b);
        let man = read_manifest(&pkg).unwrap();
        let tx_id = man
            .artifacts
            .iter()
            .find(|a| a.logical_path.ends_with("s1.jsonl"))
            .unwrap()
            .artifact_id
            .clone();
        let mut e = ev("e1", EVENT_TOOL_CALL, "2026-08-30T10:00:02Z");
        e.source_artifact = tx_id;
        e.source_offset = transcript.find(r#"{"type":"assistant""#).unwrap() as i64;
        e.tool = Some("Edit".to_string());
        e.tool_call_id = Some("t1".to_string());
        let mut prompt = ev("e0", EVENT_HUMAN_PROMPT, "2026-08-30T10:00:00Z");
        prompt.summary = Some("add a note that setup.sh must run before tests".to_string());
        let rep = run(&pkg, &[prompt, e], "CLAUDE.md").unwrap();
        assert_eq!(rep.files.len(), 1);
        let fr = &rep.files[0];
        assert_eq!(fr.writes, 1);
        let setup = fr
            .lines
            .iter()
            .find(|l| l.text.contains("Always run scripts/setup.sh"))
            .unwrap();
        assert!(setup.written);
        assert_eq!(setup.tool, "Edit");
        assert_eq!(setup.trigger, "human_prompt");
        let pre = fr
            .lines
            .iter()
            .find(|l| l.text.contains("Pre-existing rule"))
            .unwrap();
        assert!(!pre.written);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
