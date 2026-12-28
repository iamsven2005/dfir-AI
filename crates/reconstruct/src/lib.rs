//! Incident reconstruction: segments, timeline, delegations, hand-offs,
//! cross-host links, attack stages and missing evidence, built
//! deterministically from case packages. No narrative is generated here:
//! any narrative produced from this document is not evidence.
//!
//! Port of `.upstream/internal/reconstruct` (`reconstruct.go`, `stages.go`,
//! `render.go`, `load.go`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use agentdfir_casepkg::read_manifest;
use agentdfir_correlate::EndpointResult;
use agentdfir_detect::{mask_secrets, mask_truncate};
use agentdfir_lineage::Graph;
use agentdfir_schema::{Event, Finding};
use serde::{Deserialize, Serialize};

pub const SCHEMA: &str = "agentdfir.reconstruct/1";
pub const OVERLAY_FILE: &str = "reconstruct.json";

pub const LINK_VERIFIED: &str = "verified";
pub const LINK_INFERRED: &str = "inferred";
pub const LINK_UNRESOLVED: &str = "unresolved";

pub const STAGE_INITIAL_ACCESS: &str = "initial_access";
pub const STAGE_EXECUTION: &str = "execution";
pub const STAGE_PERSISTENCE: &str = "persistence";
pub const STAGE_PRIVILEGE_ESCALATION: &str = "privilege_escalation";
pub const STAGE_CREDENTIAL_ACCESS: &str = "credential_access";
pub const STAGE_COLLECTION: &str = "collection";
pub const STAGE_EXFILTRATION: &str = "exfiltration";
pub const STAGE_IMPACT: &str = "impact";
pub const STAGE_ANTI_FORENSICS: &str = "anti_forensics";

pub const STAGE_ORDER: [&str; 9] = [
    STAGE_INITIAL_ACCESS,
    STAGE_EXECUTION,
    STAGE_PERSISTENCE,
    STAGE_PRIVILEGE_ESCALATION,
    STAGE_CREDENTIAL_ACCESS,
    STAGE_COLLECTION,
    STAGE_EXFILTRATION,
    STAGE_IMPACT,
    STAGE_ANTI_FORENSICS,
];

fn stage_rank(stage: &str) -> usize {
    STAGE_ORDER
        .iter()
        .position(|s| *s == stage)
        .unwrap_or(usize::MAX)
}

pub const HANDOFF_FILES: &str = "session_resumed_across_files";
pub const HANDOFF_HOSTS: &str = "session_continued_across_hosts";
pub const HANDOFF_EXPORT: &str = "session_in_export_and_transcript";
pub const HANDOFF_COMMAND: &str = "session_resumed_by_command";
pub const HANDOFF_BRANCH: &str = "git_branch";
pub const HANDOFF_COMMIT: &str = "git_commit";

pub const KIND_SHARED_ATTRIBUTE: &str = "shared_attribute";
pub const KIND_IDENTITY: &str = "identity";
pub const KIND_HOST_NAME: &str = "host_name";
pub const KIND_SESSION: &str = "session";
pub const KIND_NETWORK: &str = "network";
pub const KIND_AGENT: &str = "agent";
pub const KIND_ACCOUNT: &str = "account";

// ---------------------------------------------------------------------------
// Stages
// ---------------------------------------------------------------------------

fn technique_stage(t: &str) -> Option<&'static str> {
    let t = t.trim().to_ascii_uppercase();
    let base = t.split('.').next().unwrap_or("");
    Some(match base {
        "T1195" | "T1189" | "T1566" | "T1078" | "T1105" | "T1080" | "T1557" | "T1204" => {
            STAGE_INITIAL_ACCESS
        }
        "T1059" | "T1053" | "T1106" | "T1027" | "T1140" | "T1036" | "T1611" => STAGE_EXECUTION,
        "T1546" | "T1547" | "T1574" | "T1098" | "T1136" | "T1543" | "T1565" => STAGE_PERSISTENCE,
        "T1548" | "T1222" => STAGE_PRIVILEGE_ESCALATION,
        "T1552" | "T1555" | "T1003" => STAGE_CREDENTIAL_ACCESS,
        "T1005" | "T1074" | "T1560" | "T1115" | "T1083" | "T1046" => STAGE_COLLECTION,
        "T1048" | "T1567" | "T1041" | "T1071" | "T1090" => STAGE_EXFILTRATION,
        "T1485" | "T1486" | "T1490" | "T1561" | "T1496" => STAGE_IMPACT,
        "T1070" | "T1685" | "T1686" | "T1564" | "T1562" => STAGE_ANTI_FORENSICS,
        _ => return None,
    })
}

/// Map an ATT&CK technique id to its stage, or `None`.
pub fn technique_stage_pub(t: &str) -> Option<&'static str> {
    technique_stage(t)
}

/// Go-named alias for [`technique_stage_pub`].
#[allow(non_snake_case)]
pub fn TechniqueStage(t: &str) -> Option<&'static str> {
    technique_stage_pub(t)
}

fn step_rules() -> Vec<(&'static str, regex::Regex)> {
    let pats: [(&str, &str); 9] = [
        (
            STAGE_ANTI_FORENSICS,
            r"(?i)logs? (deleted|wiped|tamper)|anti.?forensic|transcript rewrit|delet.*history|history clear|delet",
        ),
        (
            STAGE_INITIAL_ACCESS,
            r"(?i)injection|poison|untrusted|instructions in|download|fetched content",
        ),
        (
            STAGE_PRIVILEGE_ESCALATION,
            r"(?i)permission|privilege|escalat|bypass",
        ),
        (
            STAGE_PERSISTENCE,
            r"(?i)wrote (its own )?(instructions|config)|writes config|self.?modif|persist|hook (written|installed)|orphan agent appears",
        ),
        (
            STAGE_CREDENTIAL_ACCESS,
            r"(?i)secret|credential|private key|token",
        ),
        (
            STAGE_COLLECTION,
            r"(?i)collect|stag(ed|ing)|archive|cross-session message",
        ),
        (
            STAGE_EXFILTRATION,
            r"(?i)upload|exfil|outbound|sends data|left the host|transfer",
        ),
        (STAGE_IMPACT, r"(?i)destructive|delet|wipe|destroy"),
        (
            STAGE_EXECUTION,
            r"(?i)shell|execut|command|tool|spawned|commit|push",
        ),
    ];
    pats.into_iter()
        .map(|(s, p)| (s, regex::Regex::new(p).unwrap()))
        .collect()
}

/// Map a chain-step name to its stage, or `None`.
pub fn step_stage(name: &str) -> Option<&'static str> {
    for (stage, re) in step_rules() {
        if re.is_match(name) {
            return Some(stage);
        }
    }
    None
}

/// Go-named alias for [`step_stage`].
#[allow(non_snake_case)]
pub fn StepStage(name: &str) -> Option<&'static str> {
    step_stage(name)
}

fn collect_for(stage: &str) -> &'static str {
    match stage {
        STAGE_INITIAL_ACCESS => "the source of the injected or fetched content (web page, file, or message) and the process that fetched it",
        STAGE_EXECUTION => "process telemetry (Sysmon event 1, auditd EXECVE, ES exec via eslogger, EDR process events)",
        STAGE_PERSISTENCE => "the persistence location's own record (startup folder, service registry, cron, MCP config) before and after",
        STAGE_PRIVILEGE_ESCALATION => "privilege telemetry (sudo/auditd, token telemetry, service install records) for this host and time",
        STAGE_CREDENTIAL_ACCESS => "file telemetry showing the credential file opened, and the issuer's audit log for uses of it",
        STAGE_COLLECTION => "file telemetry showing the files read or staged, and the archive's contents",
        STAGE_EXFILTRATION => "proxy or egress logs with byte counts, or the destination's access log",
        STAGE_IMPACT => "the target's own record for this time (database server log, cloud provider audit log, file telemetry)",
        STAGE_ANTI_FORENSICS => "the log source's own sequence numbers and the transcript's backup or snapshot",
        _ => "a second witness for this stage",
    }
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CaseInput {
    pub label: String,
    pub path: String,
    #[serde(default)]
    pub case_id: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub os_users: Vec<String>,
    #[serde(default)]
    pub integrity: String,
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub correlation: Option<EndpointResult>,
    #[serde(default)]
    pub coverage: Option<Coverage>,
    #[serde(default)]
    pub lineage: Option<Graph>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Coverage {
    #[serde(default)]
    pub witness_sources: Vec<String>,
    #[serde(default)]
    pub items: Vec<CoverageItem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageItem {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub collect: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Cross {
    #[serde(default)]
    pub shared: Vec<SharedItem>,
    #[serde(default)]
    pub identity_links: Vec<IdentityLink>,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedItem {
    pub kind: String,
    pub key: String,
    #[serde(default)]
    pub display: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub cases: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityLink {
    pub kind: String,
    pub key: String,
    #[serde(default)]
    pub cases: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Input {
    #[serde(default)]
    pub cases: Vec<CaseInput>,
    #[serde(default)]
    pub cross: Option<Cross>,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub allow_unverified: bool,
    pub include_common: bool,
    pub max_timeline: usize,
    pub max_stage_items: usize,
    pub max_missing: usize,
    pub verify: Option<fn(&Path) -> agentdfir_crosscase::Integrity>,
}

#[allow(dead_code)]
impl Options {
    fn max_timeline(&self) -> usize {
        if self.max_timeline == 0 {
            5000
        } else {
            self.max_timeline
        }
    }
    fn max_stage_items(&self) -> usize {
        if self.max_stage_items == 0 {
            500
        } else {
            self.max_stage_items
        }
    }
    fn max_missing(&self) -> usize {
        if self.max_missing == 0 {
            500
        } else {
            self.max_missing
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    #[serde(default)]
    pub unverified: bool,
    pub summary: Summary,
    #[serde(default)]
    pub cases: Vec<Case>,
    pub identities: Identities,
    #[serde(default)]
    pub segments: Vec<Segment>,
    #[serde(default)]
    pub timeline: Vec<Entry>,
    #[serde(default)]
    pub delegations: Vec<Delegation>,
    #[serde(default)]
    pub handoffs: Vec<Handoff>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default)]
    pub stages: Vec<StageSummary>,
    #[serde(default)]
    pub stage_items: Vec<StageItem>,
    #[serde(default)]
    pub stage_edges: Vec<StageEdge>,
    #[serde(default)]
    pub missing: Vec<Missing>,
    pub narrative: Narrative,
    #[serde(default)]
    pub omitted: BTreeMap<String, usize>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub limits: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    #[serde(default)]
    pub cases: usize,
    #[serde(default)]
    pub hosts: usize,
    #[serde(default)]
    pub sessions: usize,
    #[serde(default)]
    pub agents: usize,
    #[serde(default)]
    pub segments: usize,
    #[serde(default)]
    pub timeline_entries: usize,
    #[serde(default)]
    pub delegations: usize,
    #[serde(default)]
    pub handoffs: usize,
    #[serde(default)]
    pub links: usize,
    #[serde(default)]
    pub stage_items: usize,
    #[serde(default)]
    pub verified_edges: usize,
    #[serde(default)]
    pub inferred_edges: usize,
    #[serde(default)]
    pub unstaged: usize,
    #[serde(default)]
    pub missing: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Case {
    pub label: String,
    pub path: String,
    #[serde(default)]
    pub package_id: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub host_id: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub os_users: Vec<String>,
    #[serde(default)]
    pub integrity: String,
    #[serde(default)]
    pub events: usize,
    #[serde(default)]
    pub findings: usize,
    #[serde(default)]
    pub telemetry: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_end: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Identities {
    #[serde(default)]
    pub hosts: Vec<HostEntity>,
    #[serde(default)]
    pub links: Vec<IdentityLink>,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEntity {
    pub id: String,
    pub case: String,
    pub name: String,
    #[serde(default)]
    pub os_users: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Segment {
    pub id: String,
    pub case: String,
    #[serde(default)]
    pub package_id: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub parent_agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    #[serde(default)]
    pub events: usize,
    #[serde(default)]
    pub tool_calls: usize,
    #[serde(default)]
    pub untimed: usize,
    #[serde(default)]
    pub findings: usize,
    #[serde(default)]
    pub telemetry: String,
    #[serde(default)]
    pub first_ref: String,
    #[serde(default)]
    pub last_ref: String,
    #[serde(skip)]
    pub activity: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub seq: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    pub time_source: String,
    pub case: String,
    #[serde(default)]
    pub package_id: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub segment: String,
    pub kind: String,
    pub summary: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub event_id: String,
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub ref_: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Delegation {
    pub case: String,
    pub kind: String,
    pub parent: String,
    #[serde(default)]
    pub child: String,
    #[serde(default)]
    pub parent_segment: String,
    #[serde(default)]
    pub child_segment: String,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub tool_call_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    pub link: String,
    pub basis: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Handoff {
    pub kind: String,
    pub key: String,
    pub from: String,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub from_case: String,
    #[serde(default)]
    pub to_case: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_time: Option<String>,
    #[serde(default)]
    pub relation: String,
    pub link: String,
    pub basis: String,
    #[serde(default)]
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Link {
    pub kind: String,
    pub key: String,
    pub display: String,
    pub class: String,
    #[serde(default)]
    pub cases: Vec<String>,
    #[serde(default)]
    pub segments: Vec<String>,
    pub basis: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageSummary {
    pub stage: String,
    pub order: usize,
    #[serde(default)]
    pub items: usize,
    #[serde(default)]
    pub cases: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StageItem {
    pub id: String,
    pub stage: String,
    pub case: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub segment: String,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub step: String,
    #[serde(default)]
    pub technique: String,
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    #[serde(default)]
    pub event_id: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub ref_: String,
    #[serde(skip)]
    pub finding: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StageEdge {
    pub from: String,
    pub to: String,
    pub from_stage: String,
    pub to_stage: String,
    pub link: String,
    pub basis: String,
    #[serde(default)]
    pub seconds: i64,
    #[serde(default)]
    pub cross_host: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Missing {
    pub scope: String,
    pub target: String,
    #[serde(default)]
    pub case: String,
    #[serde(default)]
    pub host: String,
    pub status: String,
    pub category: String,
    pub text: String,
    pub collect: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Narrative {
    pub implemented: bool,
    pub input: String,
    pub requirement: String,
}

fn narrative() -> Narrative {
    Narrative {
        implemented: false,
        input: "this document (schema agentdfir.reconstruct/1): segments, timeline, delegations, handoffs, cross_host_links, stage_items, stage_edges, missing_evidence".into(),
        requirement: "Any narrative produced from this document is not evidence. It must be labeled NON-EVIDENCE wherever it is shown, cite the segment, timeline seq, stage item and edge ids it rests on, keep verified and inferred links distinct, and never state as fact anything this document lists as inferred or missing.".into(),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn s(o: &Option<String>) -> &str {
    o.as_deref().unwrap_or("")
}

fn parse_ts(s: &str) -> Option<(i64, u32)> {
    agentdfir_lineage::parse_rfc3339(s)
}

fn rfc(secs: i64) -> String {
    agentdfir_lineage::format_rfc3339(secs)
}

#[allow(dead_code)]
fn rfc_opt(secs: i64) -> Option<String> {
    Some(rfc(secs))
}

fn norm_time(s: &str) -> Option<String> {
    parse_ts(s).map(|(secs, _)| rfc(secs))
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() {
        "-"
    } else {
        s
    }
}

fn or_unknown(s: &str) -> String {
    if s.is_empty() {
        agentdfir_schema::STATE_UNKNOWN.into()
    } else {
        s.to_string()
    }
}

#[allow(dead_code)]
fn span(start: &Option<String>, end: &Option<String>) -> String {
    match (start, end) {
        (None, None) => "the case's activity".into(),
        (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => format!("{a}–{b}"),
        (Some(a), _) if !a.is_empty() => format!("from {a}"),
        (_, Some(b)) if !b.is_empty() => format!("until {b}"),
        _ => "the case's activity".into(),
    }
}

fn span2(start: &Option<String>, end: &Option<String>) -> String {
    match (start, end) {
        (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => format!("{a}–{b}"),
        (Some(a), _) if !a.is_empty() => format!("from {a}"),
        (_, Some(b)) if !b.is_empty() => format!("until {b}"),
        _ => "the case's activity".into(),
    }
}

fn around(time: &Option<String>) -> String {
    match time {
        Some(t) if !t.is_empty() => format!(" around {t}"),
        _ => String::new(),
    }
}

fn compact(refs: &[String]) -> Vec<String> {
    refs.iter().take(3).cloned().collect()
}

fn join_note(note: &str, extra: &str) -> String {
    if note.is_empty() {
        extra.to_string()
    } else {
        format!("{note}; {extra}")
    }
}

fn event_ref(e: &Event) -> String {
    if !e.source_artifact.is_empty() {
        format!(
            "{}:{} (artifact {})",
            s(&e.source_logical_path),
            e.source_line,
            &e.source_artifact[..e.source_artifact.len().min(12)]
        )
    } else {
        format!("{}:{}", s(&e.source_logical_path), e.source_line)
    }
}

#[allow(dead_code)]
fn ref_index(events: &[Event]) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for e in events {
        if let Some(p) = &e.source_logical_path {
            m.insert(format!("{p}:{}", e.source_line), e.event_id.clone());
            m.insert(format!("{p}@{}", e.source_offset), e.event_id.clone());
        }
    }
    m
}

#[allow(dead_code)]
fn event_for_ref(by_ref: &HashMap<String, String>, reference: &str) -> Option<String> {
    by_ref.get(reference).cloned()
}

fn seg_less(a: &Segment, b: &Segment) -> std::cmp::Ordering {
    let (pa, pb) = (parse_ts(s(&a.start)), parse_ts(s(&b.start)));
    match (pa, pb) {
        (Some(x), Some(y)) => x.0.cmp(&y.0).then(x.1.cmp(&y.1)).then(a.id.cmp(&b.id)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.id.cmp(&b.id),
    }
}

// ---------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------

struct Builder {
    input: Input,
    report: Report,
    by_id: HashMap<String, Event>,
    ref_idx: HashMap<String, String>,
    seg_of: HashMap<String, String>,
    parent: HashMap<String, String>,
    proc_of: HashMap<String, String>,
    proc_kid: HashMap<String, Vec<String>>,
    handoff: HashMap<String, HashSet<String>>,
    shared_net: HashSet<String>,
    cases: Vec<Case>,
    segs: Vec<Segment>,
    unstaged: usize,
}

pub fn build(input: Input) -> Report {
    let mut b = Builder {
        input,
        report: Report {
            schema: SCHEMA.into(),
            narrative: narrative(),
            ..Default::default()
        },
        by_id: HashMap::new(),
        ref_idx: HashMap::new(),
        seg_of: HashMap::new(),
        parent: HashMap::new(),
        proc_of: HashMap::new(),
        proc_kid: HashMap::new(),
        handoff: HashMap::new(),
        shared_net: HashSet::new(),
        unstaged: 0,
        cases: Vec::new(),
        segs: Vec::new(),
    };
    b.index();
    b.case_info();
    b.segments();
    b.shared();
    b.timeline();
    b.delegations();
    b.handoffs();
    b.links();
    b.stages();
    b.missing();
    b.finish()
}

/// Go-named alias for [`build`].
#[allow(non_snake_case)]
pub fn Build(input: Input) -> Report {
    build(input)
}

impl Builder {
    fn index(&mut self) {
        for ci in &self.input.cases {
            for e in &ci.events {
                self.by_id.insert(e.event_id.clone(), e.clone());
                if let Some(p) = &e.source_logical_path {
                    self.ref_idx
                        .insert(format!("{p}:{}", e.source_line), e.event_id.clone());
                    self.ref_idx
                        .insert(format!("{p}@{}", e.source_offset), e.event_id.clone());
                }
            }
            if let Some(g) = &ci.lineage {
                for ed in &g.edges {
                    if ed.relation == "spawned" {
                        self.parent
                            .entry(ed.to.clone())
                            .or_insert_with(|| ed.from.clone());
                    }
                    if ed.relation == "executed_as" {
                        self.proc_of.insert(ed.to.clone(), ed.from.clone());
                    }
                    if ed.relation == "child_process" {
                        self.proc_kid
                            .entry(ed.from.clone())
                            .or_default()
                            .push(ed.to.clone());
                    }
                }
            }
        }
    }

    fn case_info(&mut self) {
        for ci in &self.input.cases {
            let mut c = Case {
                label: ci.label.clone(),
                path: ci.path.clone(),
                package_id: ci.case_id.clone(),
                host: ci.host.clone(),
                host_id: ci.host.clone(),
                os: ci.os.clone(),
                os_users: ci.os_users.clone(),
                integrity: ci.integrity.clone(),
                events: ci.events.len(),
                findings: ci.findings.len(),
                ..Default::default()
            };
            if !ci.integrity.is_empty() && ci.integrity != "VERIFIED" {
                self.report.unverified = true;
            }
            if let Some(corr) = &ci.correlation {
                if corr.records > 0 {
                    if !corr.coverage_start.is_empty() {
                        c.telemetry_start = Some(corr.coverage_start.clone());
                    }
                    if !corr.coverage_end.is_empty() {
                        c.telemetry_end = Some(corr.coverage_end.clone());
                    }
                }
            }
            self.cases.push(c);
        }
        // Identities.
        let mut hosts: Vec<HostEntity> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for ci in &self.input.cases {
            if seen.insert(ci.host.clone()) {
                hosts.push(HostEntity {
                    id: format!("{}:{}", ci.label, ci.host),
                    case: ci.label.clone(),
                    name: ci.host.clone(),
                    os_users: ci.os_users.clone(),
                });
            }
        }
        self.report.identities.hosts = hosts;
        if let Some(cross) = &self.input.cross {
            self.report.identities.links = cross.identity_links.clone();
            self.report.identities.notes = cross.notes.clone();
        }
        // Duplicate host names across cases.
        let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for ci in &self.input.cases {
            by_name
                .entry(ci.host.clone())
                .or_default()
                .push(ci.label.clone());
        }
        for (name, labels) in &by_name {
            if labels.len() > 1 {
                self.report.identities.notes.push(format!(
                    "host name {name} appears in {} cases ({}); host entities stay separate",
                    labels.len(),
                    labels.join(", ")
                ));
            }
        }
    }

    fn omit(&mut self, k: &str, n: usize) {
        if n > 0 {
            *self.report.omitted.entry(k.to_string()).or_insert(0) += n;
        }
    }

    fn segments(&mut self) {
        let case_data: Vec<(String, String, Vec<Event>)> = self
            .input
            .cases
            .iter()
            .map(|ci| (ci.label.clone(), ci.host.clone(), ci.events.clone()))
            .collect();
        for (label, host, events) in &case_data {
            let mut groups: Vec<(String, String, String, Vec<Event>)> = Vec::new();
            let mut index: HashMap<(String, String, String), usize> = HashMap::new();
            for e in events {
                let key = (
                    s(&e.session_id).to_string(),
                    s(&e.agent_id).to_string(),
                    s(&e.source_logical_path).to_string(),
                );
                let idx = *index.entry(key.clone()).or_insert_with(|| {
                    groups.push((key.0.clone(), key.1.clone(), key.2.clone(), Vec::new()));
                    groups.len() - 1
                });
                groups[idx].3.push(e.clone());
            }
            let mut by_sa: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
            for (i, g) in groups.iter().enumerate() {
                by_sa.entry((g.0.clone(), g.1.clone())).or_default().push(i);
            }
            let mut order: Vec<usize> = Vec::new();
            for idxs in by_sa.values() {
                let mut v = idxs.clone();
                v.sort_by(
                    |&a, &b| match (first_ts(&groups[a].3), first_ts(&groups[b].3)) {
                        (Some(x), Some(y)) => x.0.cmp(&y.0).then(x.1.cmp(&y.1)),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    },
                );
                order.extend(v);
            }
            let mut counts: HashMap<(String, String), usize> = HashMap::new();
            for gi in order {
                let (session, agent, source, events) = &groups[gi];
                let key = (session.clone(), agent.clone());
                let n = counts.entry(key).or_insert(0);
                *n += 1;
                let mut id = format!("{}/{}/{}", label, or_dash(session), or_dash(agent));
                if *n > 1 {
                    id.push_str(&format!("@{}", n));
                }
                let mut seg = self.make_segment(&id, events);
                seg.case = label.clone();
                seg.host = host.clone();
                seg.session = session.clone();
                seg.agent = agent.clone();
                seg.source = source.clone();
                seg.parent_agent = self.parent.get(agent).cloned().unwrap_or_default();
                for e in events {
                    self.seg_of.insert(e.event_id.clone(), seg.id.clone());
                }
                self.segs.push(seg);
            }
        }
    }

    fn make_segment(&mut self, id: &str, events: &[Event]) -> Segment {
        let mut seg = Segment {
            id: id.to_string(),
            ..Default::default()
        };
        seg.events = events.len();
        let mut times: Vec<(i64, u32)> = Vec::new();
        for e in events {
            if e.event_type == agentdfir_schema::EVENT_TOOL_CALL {
                seg.tool_calls += 1;
            }
            if let Some(ts) = &e.timestamp {
                if let Some(t) = parse_ts(ts) {
                    times.push(t);
                } else {
                    seg.untimed += 1;
                }
            }
            if seg.user.is_empty() {
                seg.user = s(&e.user).to_string();
            }
            if seg.product.is_empty() {
                seg.product = s(&e.product).to_string();
            }
            if seg.first_ref.is_empty() {
                seg.first_ref = event_ref(e);
            }
            seg.last_ref = event_ref(e);
            if seg.case.is_empty() {
                seg.case = String::new();
            }
        }
        if let Some((min, _)) = times.iter().min() {
            seg.start = Some(rfc(*min));
        }
        if let Some((max, _)) = times.iter().max() {
            seg.end = Some(rfc(*max));
        }
        seg.activity = events
            .iter()
            .filter(|e| {
                e.event_type != agentdfir_schema::EVENT_SESSION_META && e.event_type != "trace_gap"
            })
            .count();
        seg.telemetry = "unknown".into();
        seg
    }

    fn shared(&mut self) {
        // Shared network destinations across cases.
        let mut by_host: HashMap<String, HashSet<String>> = HashMap::new();
        for ci in &self.input.cases {
            for e in &ci.events {
                if e.event_type != agentdfir_schema::EVENT_TOOL_CALL {
                    continue;
                }
                let mut dests = agentdfir_netdest::extract(e.full_command());
                if let Some(d) = &e.network_destination {
                    if !dests.contains(d) {
                        dests.push(d.clone());
                    }
                }
                for d in dests {
                    let h = agentdfir_netdest::host(&d).to_ascii_lowercase();
                    by_host.entry(h).or_default().insert(ci.label.clone());
                }
            }
        }
        for (h, cases) in by_host {
            if cases.len() > 1 {
                self.shared_net.insert(h);
            }
        }
    }

    fn timeline(&mut self) {
        let mut entries: Vec<Entry> = Vec::new();
        for ci in &self.input.cases {
            for e in &ci.events {
                if !matches!(
                    e.event_type.as_str(),
                    agentdfir_schema::EVENT_HUMAN_PROMPT
                        | agentdfir_schema::EVENT_AGENT_MESSAGE
                        | agentdfir_schema::EVENT_TOOL_CALL
                        | agentdfir_schema::EVENT_AGENT_SPAWN
                ) {
                    continue;
                }
                let mut en = Entry {
                    case: ci.label.clone(),
                    package_id: ci.case_id.clone(),
                    host: s(&e.host).to_string(),
                    user: s(&e.user).to_string(),
                    session: s(&e.session_id).to_string(),
                    agent: s(&e.agent_id).to_string(),
                    product: s(&e.product).to_string(),
                    segment: self.seg_of.get(&e.event_id).cloned().unwrap_or_default(),
                    kind: e.event_type.clone(),
                    summary: event_summary(e),
                    state: e.corroboration_state.clone(),
                    event_id: e.event_id.clone(),
                    ref_: event_ref(e),
                    ..Default::default()
                };
                match parse_ts(s(&e.timestamp)) {
                    Some((secs, _)) => {
                        en.time = Some(rfc(secs));
                        en.time_source = "recorded".into();
                    }
                    None => {
                        en.time = None;
                        en.time_source = "none".into();
                    }
                }
                entries.push(en);
            }
            for f in &ci.findings {
                let mut en = Entry {
                    case: ci.label.clone(),
                    package_id: ci.case_id.clone(),
                    kind: "finding".into(),
                    summary: mask_truncate(&f.title, 160),
                    state: f.status.clone(),
                    rule_id: f.rule_id.clone(),
                    severity: f.severity.clone(),
                    ref_: f.evidence_refs.first().cloned().unwrap_or_default(),
                    ..Default::default()
                };
                if let Some(ev) = finding_event(&self.by_id, f) {
                    en.segment = self.seg_of.get(&ev.event_id).cloned().unwrap_or_default();
                    en.event_id = ev.event_id.clone();
                    en.user = s(&ev.user).to_string();
                    en.product = s(&ev.product).to_string();
                    if en.session.is_empty() {
                        en.session = s(&ev.session_id).to_string();
                    }
                    if en.agent.is_empty() {
                        en.agent = s(&ev.agent_id).to_string();
                    }
                    if en.time.is_none() {
                        if let Some(t) = parse_ts(s(&ev.timestamp)) {
                            en.time = Some(rfc(t.0));
                            en.time_source = "cited_event".into();
                        }
                    }
                }
                if en.time.is_none() {
                    if let Some(t) = parse_ts(s(&f.timestamp)) {
                        en.time = Some(rfc(t.0));
                        en.time_source = "finding".into();
                    } else {
                        en.time_source = "none".into();
                    }
                }
                entries.push(en);
            }
        }
        entries.sort_by(|a, b| {
            match (
                parse_ts(a.time.as_deref().unwrap_or("")),
                parse_ts(b.time.as_deref().unwrap_or("")),
            ) {
                (Some(x), Some(y)) => x.0.cmp(&y.0).then(x.1.cmp(&y.1)),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            }
            .then(a.case.cmp(&b.case))
            .then(a.session.cmp(&b.session))
            .then(a.agent.cmp(&b.agent))
            .then(a.event_id.cmp(&b.event_id))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.ref_.cmp(&b.ref_))
        });
        if entries.len() > self.input_max_timeline() {
            self.omit("timeline", entries.len() - self.input_max_timeline());
            entries.truncate(self.input_max_timeline());
        }
        for (i, en) in entries.iter_mut().enumerate() {
            en.seq = i + 1;
        }
        self.report.timeline = entries;
    }

    fn input_max_timeline(&self) -> usize {
        // Options are not stored on Input; use the default cap.
        5000
    }

    fn delegations(&mut self) {
        for ci in &self.input.cases {
            let Some(g) = &ci.lineage else { continue };
            for ed in &g.edges {
                if ed.relation != "spawned" {
                    continue;
                }
                let mut d = Delegation {
                    case: ci.label.clone(),
                    kind: "subagent".into(),
                    parent: ed.from.clone(),
                    child: ed.to.clone(),
                    link: LINK_VERIFIED.into(),
                    basis: ed.basis.clone(),
                    state: ed.state.clone(),
                    refs: ed.refs.iter().map(|r| r.to_human()).collect(),
                    ..Default::default()
                };
                if let Some(rest) = ed.note.strip_prefix("tool_use_id ") {
                    d.tool_call_id = rest.split_whitespace().next().unwrap_or("").to_string();
                }
                if let Some(ev) = self.by_id.values().find(|e| e.event_id == d.tool_call_id) {
                    d.session = s(&ev.session_id).to_string();
                    if let Some(t) = parse_ts(s(&ev.timestamp)) {
                        d.time = Some(rfc(t.0));
                    }
                    if s(&ev.agent_id) == d.parent {
                        d.parent_segment =
                            self.seg_of.get(&ev.event_id).cloned().unwrap_or_default();
                    }
                }
                d.parent_segment = first_segment(&self.segs, &d.parent, "");
                d.child_segment = first_segment(&self.segs, &d.child, "");
                if d.child_segment.is_empty() {
                    d.link = LINK_UNRESOLVED.into();
                    d.basis = format!("{}; the child agent has no records in this case", d.basis);
                }
                self.report.delegations.push(d);
            }
        }
        // CLI launches.
        for ci in &self.input.cases {
            for e in &ci.events {
                if e.event_type != agentdfir_schema::EVENT_TOOL_CALL
                    || s(&e.action) != "shell_execution"
                {
                    continue;
                }
                let Some(m) = agent_cli_re().captures(e.full_command()) else {
                    continue;
                };
                let tool = m.get(1).map(|x| x.as_str()).unwrap_or("");
                let mut d = Delegation {
                    case: ci.label.clone(),
                    kind: "agent_cli".into(),
                    parent: s(&e.agent_id).to_string(),
                    session: s(&e.session_id).to_string(),
                    tool_call_id: s(&e.tool_call_id).to_string(),
                    state: e.corroboration_state.clone(),
                    ..Default::default()
                };
                if let Some(t) = parse_ts(s(&e.timestamp)) {
                    d.time = Some(rfc(t.0));
                }
                d.parent_segment = self.seg_of.get(&e.event_id).cloned().unwrap_or_default();
                let launch = parse_ts(s(&e.timestamp));
                let mut child: Option<Segment> = None;
                for seg in &self.segs {
                    if seg.case != ci.label || !seg.product.to_ascii_lowercase().contains(tool) {
                        continue;
                    }
                    if let (Some(lt), Some(st)) = (launch, parse_ts(s(&seg.start))) {
                        if st.0 >= lt.0 && st.0 - lt.0 <= 120 {
                            child = Some(seg.clone());
                            break;
                        }
                    }
                }
                match child {
                    Some(seg) => {
                        d.child = seg.agent.clone();
                        d.child_segment = seg.id.clone();
                        d.link = LINK_INFERRED.into();
                        d.basis = format!("the recorded command launches {tool}; a {} session started later on the same host (order in time only: no session id ties them)", seg.product);
                    }
                    None => {
                        d.link = LINK_UNRESOLVED.into();
                        d.basis = format!("the recorded command launches {tool}; no session of it starting within two minutes is in this case");
                    }
                }
                self.report.delegations.push(d);
            }
        }
    }

    fn handoffs(&mut self) {
        // Segment groups by (session, agent).
        let mut groups: BTreeMap<(String, String), Vec<Segment>> = BTreeMap::new();
        for seg in &self.segs {
            if seg.session.is_empty() || seg.agent.is_empty() || seg.activity == 0 {
                continue;
            }
            groups
                .entry((seg.session.clone(), seg.agent.clone()))
                .or_default()
                .push(seg.clone());
        }
        for ((session, _agent), mut segs) in groups {
            segs.sort_by(seg_less);
            for pair in segs.windows(2) {
                let (from, to) = (&pair[0], &pair[1]);
                let mut h = Handoff {
                    key: session.clone(),
                    from: from.id.clone(),
                    to: to.id.clone(),
                    from_case: from.case.clone(),
                    to_case: to.case.clone(),
                    from_time: from.end.clone(),
                    to_time: to.start.clone(),
                    link: LINK_VERIFIED.into(),
                    refs: compact(&[from.last_ref.clone(), to.first_ref.clone()]),
                    ..Default::default()
                };
                if is_export_product(&from.product) != is_export_product(&to.product) {
                    h.kind = HANDOFF_EXPORT.into();
                    h.basis = format!("the same conversation id {session} is recorded in a provider export and in an endpoint transcript");
                } else if from.case != to.case {
                    h.kind = HANDOFF_HOSTS.into();
                    h.basis = format!(
                        "the same session id {session} is recorded on {} ({}) and {} ({})",
                        from.host, from.case, to.host, to.case
                    );
                } else {
                    h.kind = HANDOFF_FILES.into();
                    h.basis = format!(
                        "the same session id {session} is recorded in {} and {}",
                        from.source, to.source
                    );
                }
                if let (Some(a), Some(b)) = (parse_ts(s(&from.end)), parse_ts(s(&to.start))) {
                    if b.0 >= a.0 {
                        h.relation = "continued".into();
                    } else {
                        h.relation = "overlapping".into();
                        h.basis = format!("{}; the two recordings overlap in time, so they may be copies of the same evidence rather than a continuation", h.basis);
                    }
                }
                self.report.handoffs.push(h);
                self.handoff
                    .entry(format!("{}|{session}", from.case))
                    .or_default()
                    .insert(to.case.clone());
                self.handoff
                    .entry(format!("{}|{session}", to.case))
                    .or_default()
                    .insert(from.case.clone());
            }
        }
        self.git_handoffs();
    }

    fn git_handoffs(&mut self) {
        let git_re = regex::Regex::new(r"(?:^|[\s;&|(])git\s+(?:-C\s+\S+\s+)?(push|pull|fetch|checkout|switch|clone|cherry-pick|reset|merge|rebase|show|revert)\b([^;&|\n]*)").unwrap();
        let commit_re = regex::Regex::new(r"\b[0-9a-f]{7,40}\b").unwrap();
        let mut refs: Vec<(String, String, String, String, i64)> = Vec::new(); // case, seg, verb, arg, secs
        for ci in &self.input.cases {
            for e in &ci.events {
                if e.event_type != agentdfir_schema::EVENT_TOOL_CALL
                    || s(&e.action) != "shell_execution"
                {
                    continue;
                }
                let Some(t) = parse_ts(s(&e.timestamp)) else {
                    continue;
                };
                let seg = self.seg_of.get(&e.event_id).cloned().unwrap_or_default();
                for caps in git_re.captures_iter(e.full_command()).take(8) {
                    let verb = caps.get(1).map(|x| x.as_str()).unwrap_or("");
                    let rest = caps.get(2).map(|x| x.as_str()).unwrap_or("");
                    let args = positional(rest);
                    match verb {
                        "push" if args.len() >= 2 => {
                            let branch = args[1]
                                .rsplit(':')
                                .next()
                                .unwrap_or("")
                                .trim_start_matches("refs/heads/")
                                .to_string();
                            refs.push((ci.label.clone(), seg.clone(), "push".into(), branch, t.0));
                        }
                        "pull" | "fetch" if args.len() >= 2 => {
                            refs.push((
                                ci.label.clone(),
                                seg.clone(),
                                verb.into(),
                                args[1].clone(),
                                t.0,
                            ));
                        }
                        "checkout" | "switch" if !args.is_empty() => {
                            refs.push((
                                ci.label.clone(),
                                seg.clone(),
                                verb.into(),
                                args.last().unwrap().clone(),
                                t.0,
                            ));
                        }
                        _ => {}
                    }
                    for m in commit_re.captures_iter(rest).take(4) {
                        let c = m.get(0).unwrap().as_str();
                        if c.trim_matches(|ch: char| ch.is_ascii_digit()).is_empty() {
                            continue;
                        }
                        refs.push((
                            ci.label.clone(),
                            seg.clone(),
                            verb.into(),
                            c.to_string(),
                            t.0,
                        ));
                    }
                }
            }
        }
        let mut seen: HashSet<String> = HashSet::new();
        for (i, p) in refs.iter().enumerate() {
            for q in refs.iter().skip(i + 1) {
                if p.0 == q.0 || q.4 <= p.4 {
                    continue;
                }
                if p.2 == "push"
                    && matches!(q.2.as_str(), "pull" | "fetch" | "checkout" | "switch")
                    && p.3 == q.3
                {
                    let key = format!("b|{}|{}|{}", p.1, q.1, p.3);
                    if seen.insert(key) {
                        self.report.handoffs.push(Handoff {
                            kind: HANDOFF_BRANCH.into(),
                            key: p.3.clone(),
                            from: p.1.clone(),
                            to: q.1.clone(),
                            from_case: p.0.clone(),
                            to_case: q.0.clone(),
                            from_time: Some(rfc(p.4)),
                            to_time: Some(rfc(q.4)),
                            link: LINK_INFERRED.into(),
                            basis: format!("branch {:?} pushed in {}, then git {} of the same branch name in {} (a branch name is not unique: no commit id ties them)", p.3, p.0, q.2, q.0),
                            ..Default::default()
                        });
                    }
                }
                if p.3.len() >= 7
                    && q.3.len() >= 7
                    && (p.3 == q.3 || p.3.starts_with(&q.3) || q.3.starts_with(&p.3))
                {
                    let verified = p.3.len() >= 12 && q.3.len() >= 12;
                    let key = format!("c|{}|{}|{}", p.1, q.1, p.3);
                    if seen.insert(key) {
                        self.report.handoffs.push(Handoff {
                            kind: HANDOFF_COMMIT.into(),
                            key: p.3.clone(),
                            from: p.1.clone(),
                            to: q.1.clone(),
                            from_case: p.0.clone(),
                            to_case: q.0.clone(),
                            from_time: Some(rfc(p.4)),
                            to_time: Some(rfc(q.4)),
                            link: if verified { LINK_VERIFIED.into() } else { LINK_INFERRED.into() },
                            basis: if verified {
                                format!("commit {} is named by git {} in {} and git {} in {}", p.3, p.2, p.0, q.2, q.0)
                            } else {
                                format!("abbreviated commit id {} named in {} and {} (short ids can collide)", p.3, p.0, q.0)
                            },
                            ..Default::default()
                        });
                    }
                }
            }
        }
    }

    fn links(&mut self) {
        let Some(cross) = &self.input.cross else {
            return;
        };
        for sh in &cross.shared {
            if sh.kind == KIND_SESSION {
                continue;
            }
            let mut link = Link {
                kind: sh.kind.clone(),
                key: sh.key.clone(),
                display: sh.display.clone(),
                class: KIND_SHARED_ATTRIBUTE.into(),
                cases: sh.cases.clone(),
                basis: format!("the same {} appears in each case (crosscase); a shared attribute links the segments, it does not prove one caused the other", sh.kind.replace('_', " ")),
                note: sh.note.clone(),
                ..Default::default()
            };
            match sh.kind.as_str() {
                KIND_ACCOUNT => {
                    link.class = KIND_IDENTITY.into();
                    link.basis = "an exact account identifier read from each case's login files (crosscase identity rule)".into();
                }
                KIND_HOST_NAME => {
                    link.basis = "the same host name; host entities stay separate".into();
                }
                KIND_NETWORK => {
                    link.segments = self.segments_naming(&sh.key);
                }
                KIND_AGENT => {
                    link.segments = self
                        .segs
                        .iter()
                        .filter(|sg| sg.agent == sh.key)
                        .map(|sg| sg.id.clone())
                        .collect();
                    link.segments.sort();
                }
                _ => {
                    link.note = join_note(
                        &sh.note,
                        "a case-level artifact (configuration or file); not tied to one segment",
                    );
                }
            }
            self.report.links.push(link);
        }
    }

    fn segments_naming(&self, key: &str) -> Vec<String> {
        let mut out: BTreeSet<String> = BTreeSet::new();
        for e in self.by_id.values() {
            if e.event_type != agentdfir_schema::EVENT_TOOL_CALL {
                continue;
            }
            let mut dests = agentdfir_netdest::extract(e.full_command());
            if let Some(d) = &e.network_destination {
                dests.push(d.clone());
            }
            if dests
                .iter()
                .any(|d| agentdfir_netdest::host(d).eq_ignore_ascii_case(key))
            {
                if let Some(seg) = self.seg_of.get(&e.event_id) {
                    out.insert(seg.clone());
                }
            }
        }
        out.into_iter().collect()
    }

    fn stages(&mut self) {
        let mut items: Vec<StageItem> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let add = |items: &mut Vec<StageItem>, seen: &mut HashSet<String>, item: StageItem| {
            let key = format!(
                "{}|{}|{}",
                item.case,
                item.stage,
                if item.event_id.is_empty() {
                    format!("{}|{}", item.rule_id, item.ref_)
                } else {
                    item.event_id.clone()
                }
            );
            if seen.insert(key) {
                items.push(item);
            }
        };
        for ci in &self.input.cases {
            for (fi, f) in ci.findings.iter().enumerate() {
                for step in &f.chain_steps {
                    let stage = step_stage(&step.step)
                        .or_else(|| f.mitre_attack.as_deref().and_then(technique_stage));
                    let Some(stage) = stage else { continue };
                    let mut item = StageItem {
                        stage: stage.to_string(),
                        case: ci.label.clone(),
                        host: ci.host.clone(),
                        rule_id: f.rule_id.clone(),
                        severity: f.severity.clone(),
                        title: f.title.clone(),
                        step: step.step.clone(),
                        technique: f.mitre_attack.clone().unwrap_or_default(),
                        source: "chain_step".into(),
                        state: f.status.clone(),
                        finding: fi,
                        ..Default::default()
                    };
                    if let Some(ev) = self.by_id.get(&step.event_id) {
                        item.event_id = step.event_id.clone();
                        item.session = s(&ev.session_id).to_string();
                        item.agent = s(&ev.agent_id).to_string();
                        item.segment = self.seg_of.get(&step.event_id).cloned().unwrap_or_default();
                        if let Some(t) = parse_ts(s(&step.timestamp)) {
                            item.time = Some(rfc(t.0));
                        }
                        item.ref_ = mask_secrets(&step.evidence);
                    } else {
                        item.time = norm_time(s(&step.timestamp));
                        item.ref_ = mask_secrets(&step.evidence);
                    }
                    add(&mut items, &mut seen, item);
                }
            }
            for (fi, f) in ci.findings.iter().enumerate() {
                if f.chain_steps.is_empty() && matches!(f.severity.as_str(), "HIGH" | "CRITICAL") {
                    let Some(stage) = f.mitre_attack.as_deref().and_then(technique_stage) else {
                        self.unstaged += 1;
                        continue;
                    };
                    let mut item = StageItem {
                        stage: stage.to_string(),
                        case: ci.label.clone(),
                        host: ci.host.clone(),
                        rule_id: f.rule_id.clone(),
                        severity: f.severity.clone(),
                        title: f.title.clone(),
                        technique: f.mitre_attack.clone().unwrap_or_default(),
                        source: "technique".into(),
                        state: f.status.clone(),
                        finding: fi,
                        ..Default::default()
                    };
                    if let Some(ev) = finding_event(&self.by_id, f) {
                        item.event_id = ev.event_id.clone();
                        item.session = s(&ev.session_id).to_string();
                        item.agent = s(&ev.agent_id).to_string();
                        item.segment = self.seg_of.get(&ev.event_id).cloned().unwrap_or_default();
                        if let Some(t) = parse_ts(s(&ev.timestamp)) {
                            item.time = Some(rfc(t.0));
                        }
                    } else {
                        item.time = norm_time(s(&f.timestamp));
                        item.ref_ =
                            mask_secrets(f.evidence_refs.first().map(String::as_str).unwrap_or(""));
                    }
                    add(&mut items, &mut seen, item);
                }
            }
        }
        items.sort_by(|a, b| {
            stage_rank(&a.stage)
                .cmp(&stage_rank(&b.stage))
                .then(
                    match (
                        parse_ts(a.time.as_deref().unwrap_or("")),
                        parse_ts(b.time.as_deref().unwrap_or("")),
                    ) {
                        (Some(x), Some(y)) => x.0.cmp(&y.0).then(x.1.cmp(&y.1)),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    },
                )
                .then(a.case.cmp(&b.case))
                .then(a.rule_id.cmp(&b.rule_id))
                .then(a.event_id.cmp(&b.event_id))
                .then(a.ref_.cmp(&b.ref_))
        });
        if items.len() > 500 {
            self.omit("stage_items", items.len() - 500);
            items.truncate(500);
        }
        for (i, it) in items.iter_mut().enumerate() {
            it.id = format!("S{}", i + 1);
        }
        self.report.stage_items = items;
        self.stage_edges();
        // Stage summaries.
        for stage in STAGE_ORDER {
            let mut cases: BTreeSet<String> = BTreeSet::new();
            let mut n = 0;
            for it in &self.report.stage_items {
                if it.stage == stage {
                    n += 1;
                    cases.insert(it.case.clone());
                }
            }
            self.report.stages.push(StageSummary {
                stage: stage.to_string(),
                order: stage_rank(stage) + 1,
                items: n,
                cases: cases.into_iter().collect(),
            });
        }
    }

    fn stage_edges(&mut self) {
        let items = self.report.stage_items.clone();
        let mut edges: Vec<StageEdge> = Vec::new();
        for j in 0..items.len() {
            let to = &items[j];
            let Some(tt) = to.time.as_deref().and_then(parse_ts) else {
                continue;
            };
            let mut best_verified: Option<usize> = None;
            let mut best_inferred: Option<usize> = None;
            for i in 0..j {
                let from = &items[i];
                if stage_rank(&from.stage) >= stage_rank(&to.stage) {
                    continue;
                }
                let Some(tf) = from.time.as_deref().and_then(parse_ts) else {
                    continue;
                };
                if tf.0 > tt.0 {
                    continue;
                }
                let explicit = self.explicit(from, to);
                let better = |cur: Option<usize>| -> bool {
                    match cur {
                        None => true,
                        Some(c) => {
                            let ct = parse_ts(items[c].time.as_deref().unwrap_or("")).unwrap();
                            tt.0.cmp(&ct.0) == std::cmp::Ordering::Equal && false
                                || tf.0 > ct.0
                                || (tf.0 == ct.0
                                    && stage_rank(&from.stage) > stage_rank(&items[c].stage))
                                || (tf.0 == ct.0
                                    && stage_rank(&from.stage) == stage_rank(&items[c].stage)
                                    && from.id < items[c].id)
                        }
                    }
                };
                if explicit.is_some() {
                    if better(best_verified) {
                        best_verified = Some(i);
                    }
                } else if better(best_inferred) {
                    best_inferred = Some(i);
                }
            }
            let (pred, link, basis) = if let Some(i) = best_verified {
                (
                    i,
                    LINK_VERIFIED,
                    self.explicit(&items[i], to).unwrap_or_default(),
                )
            } else if let Some(i) = best_inferred {
                (i, LINK_INFERRED, self.inferred_basis(&items[i], to))
            } else {
                continue;
            };
            let from = &items[pred];
            edges.push(StageEdge {
                from: from.id.clone(),
                to: to.id.clone(),
                from_stage: from.stage.clone(),
                to_stage: to.stage.clone(),
                link: link.to_string(),
                basis,
                seconds: tt.0
                    - parse_ts(from.time.as_deref().unwrap_or(""))
                        .map(|t| t.0)
                        .unwrap_or(tt.0),
                cross_host: from.case != to.case,
            });
        }
        self.report.stage_edges = edges;
    }

    fn explicit(&self, from: &StageItem, to: &StageItem) -> Option<String> {
        if from.case == to.case {
            if from.finding == to.finding && !from.step.is_empty() && from.step == to.step {
                return Some(format!(
                    "steps of one attack-chain finding ({})",
                    from.rule_id
                ));
            }
            if !from.session.is_empty() && from.session == to.session {
                return Some(format!("same session {}", from.session));
            }
            if self.agent_link(&from.agent, &to.agent) {
                return Some(format!(
                    "agent lineage: {} descends from {} by recorded spawn",
                    to.agent, from.agent
                ));
            }
            if self.process_linked(&from.event_id, &to.event_id) {
                return Some("process lineage: the later command ran as a descendant of the earlier one's process (endpoint pid/ppid)".into());
            }
        }
        if !from.session.is_empty()
            && from.session == to.session
            && self
                .handoff
                .get(&format!("{}|{}", from.case, from.session))
                .is_some_and(|set| set.contains(&to.case))
        {
            return Some(format!("session {} was handed off from {} to {} (the same session id is recorded on both hosts)", from.session, from.case, to.case));
        }
        None
    }

    fn agent_link(&self, child: &str, parent: &str) -> bool {
        let mut cur = child;
        for _ in 0..32 {
            match self.parent.get(cur) {
                Some(p) if p == parent => return true,
                Some(p) => cur = p,
                None => return false,
            }
        }
        false
    }

    fn process_linked(&self, from_event: &str, to_event: &str) -> bool {
        let (Some(a), Some(b)) = (self.proc_of.get(from_event), self.proc_of.get(to_event)) else {
            return false;
        };
        let mut stack = vec![a.clone()];
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(n) = stack.pop() {
            if n == *b {
                return true;
            }
            if !seen.insert(n.clone()) {
                continue;
            }
            if let Some(kids) = self.proc_kid.get(&n) {
                stack.extend(kids.iter().cloned());
            }
        }
        false
    }

    fn inferred_basis(&self, from: &StageItem, to: &StageItem) -> String {
        let dur = match (
            parse_ts(from.time.as_deref().unwrap_or("")),
            parse_ts(to.time.as_deref().unwrap_or("")),
        ) {
            (Some(a), Some(b)) => format!("{}s later", b.0 - a.0),
            _ => "later".into(),
        };
        let mut s = format!("order in time only ({dur})");
        if from.case == to.case {
            s.push_str(" (same host, no shared session, agent lineage or process lineage)");
        } else {
            s.push_str(" (different hosts with nothing shared between them)");
        }
        s
    }

    fn missing(&mut self) {
        let mut out: Vec<Missing> = Vec::new();
        for ci in &self.input.cases {
            let no_telemetry = ci.correlation.as_ref().is_none_or(|c| c.records == 0);
            let calls = ci
                .events
                .iter()
                .filter(|e| e.event_type == agentdfir_schema::EVENT_TOOL_CALL)
                .count();
            if no_telemetry && calls > 0 {
                out.push(Missing {
                    scope: "case".into(),
                    target: ci.label.clone(),
                    case: ci.label.clone(),
                    host: ci.host.clone(),
                    status: "verify_next".into(),
                    category: "second_witness".into(),
                    text: format!("host {} ({}) has no endpoint telemetry or other second witness: {calls} tool call(s) can be neither confirmed nor refuted", ci.host, ci.label),
                    collect: format!("process and network telemetry from {} covering the case's activity, then: agentdfir analyze {}", ci.host, ci.path),
                    ..Default::default()
                });
            }
            if let Some(cov) = &ci.coverage {
                for item in &cov.items {
                    if item.status == "known" {
                        continue;
                    }
                    out.push(Missing {
                        scope: "case".into(),
                        target: ci.label.clone(),
                        case: ci.label.clone(),
                        host: ci.host.clone(),
                        status: item.status.clone(),
                        category: item.category.clone(),
                        text: mask_secrets(&item.text),
                        collect: mask_secrets(&item.collect),
                        source: item.source.clone(),
                        refs: item.refs.iter().take(3).map(|r| mask_secrets(r)).collect(),
                    });
                }
            }
        }
        for seg in &self.segs {
            if seg.tool_calls > 0 && seg.telemetry != "full" {
                out.push(Missing {
                    scope: "segment".into(),
                    target: seg.id.clone(),
                    case: seg.case.clone(),
                    host: seg.host.clone(),
                    status: "verify_next".into(),
                    category: "second_witness".into(),
                    text: format!("host {} has {} during segment {} ({}, {} tool call(s))", seg.host, if seg.telemetry.is_empty() { "no endpoint telemetry" } else { "partial endpoint telemetry" }, seg.id, span2(&seg.start, &seg.end), seg.tool_calls),
                    collect: format!("process and network telemetry from {} for {} would confirm or refute this segment's commands", seg.host, span2(&seg.start, &seg.end)),
                    refs: compact(std::slice::from_ref(&seg.first_ref)),
                    ..Default::default()
                });
            }
        }
        for it in &self.report.stage_items {
            if !matches!(
                it.state.as_str(),
                agentdfir_schema::STATE_CORROBORATED | agentdfir_schema::STATE_PARTIAL
            ) {
                out.push(Missing {
                    scope: "stage_item".into(),
                    target: it.id.clone(),
                    case: it.case.clone(),
                    host: it.host.clone(),
                    status: "verify_next".into(),
                    category: "stage".into(),
                    text: format!(
                        "{} {} ({}) in {} has no second-witness confirmation ({})",
                        it.id,
                        it.stage.replace('_', " "),
                        it.rule_id,
                        or_dash(&it.segment),
                        agentdfir_schema::label(&or_unknown(&it.state))
                    ),
                    collect: format!(
                        "{} on {}{}",
                        collect_for(&it.stage),
                        it.host,
                        around(&it.time)
                    ),
                    refs: compact(std::slice::from_ref(&it.ref_)),
                    ..Default::default()
                });
            }
        }
        for e in &self.report.stage_edges {
            if e.link == LINK_INFERRED {
                out.push(Missing {
                    scope: "stage_edge".into(),
                    target: format!("{} -> {}", e.from, e.to),
                    case: String::new(),
                    status: "unknown".into(),
                    category: "link".into(),
                    text: format!("the link {} ({}) -> {} ({}) is inferred from order in time and shared attributes only", e.from, e.from_stage, e.to, e.to_stage),
                    collect: "evidence joining the two sides: a shared session id, a recorded spawn, process lineage (pid/ppid telemetry), or a command or file that names the other side".into(),
                    ..Default::default()
                });
            }
        }
        for d in &self.report.delegations {
            if d.link != LINK_VERIFIED {
                out.push(Missing {
                    scope: "delegation".into(),
                    target: format!("{} -> {}", d.parent, d.child),
                    case: d.case.clone(),
                    status: "verify_next".into(),
                    category: "agent_chain".into(),
                    text: if d.link == LINK_UNRESOLVED {
                        format!("delegation from {} has no child transcript in the case: {}", d.parent, d.basis)
                    } else {
                        format!("delegation from {} to {} is inferred: {}", d.parent, d.child, d.basis)
                    },
                    collect: if d.link == LINK_UNRESOLVED {
                        "the child agent's transcript (subagent file or the launched CLI's session store) from the same host".into()
                    } else {
                        "process telemetry linking the launch command to the child session's process (ppid), or a session id in the launch command".into()
                    },
                    ..Default::default()
                });
            }
        }
        for h in &self.report.handoffs {
            if h.link != LINK_VERIFIED {
                out.push(Missing {
                    scope: "handoff".into(),
                    target: h.key.clone(),
                    status: "verify_next".into(),
                    category: "handoff".into(),
                    text: if h.link == LINK_UNRESOLVED {
                        format!("hand-off of {} has no recorded other side: {}", h.key, h.basis)
                    } else {
                        format!("hand-off {} is inferred: {}", h.key, h.basis)
                    },
                    collect: "the repository's reflog or the remote's push/pull audit log showing the same commit on both hosts".into(),
                    ..Default::default()
                });
            }
        }
        if out.len() > 500 {
            self.omit("missing_evidence", out.len() - 500);
            out.truncate(500);
        }
        self.report.missing = out;
    }

    fn finish(mut self) -> Report {
        let mut segs = self.segs.clone();
        segs.sort_by(seg_less);
        self.report.segments = segs;
        self.report.delegations.sort_by(|a, b| {
            a.case
                .cmp(&b.case)
                .then(a.time.cmp(&b.time))
                .then(a.parent.cmp(&b.parent))
                .then(a.child.cmp(&b.child))
        });
        self.report.handoffs.sort_by(|a, b| {
            a.to_time
                .cmp(&b.to_time)
                .then(a.kind.cmp(&b.kind))
                .then(a.key.cmp(&b.key))
                .then(a.from.cmp(&b.from))
                .then(a.to.cmp(&b.to))
        });
        let mut hosts: HashSet<String> = HashSet::new();
        let mut sessions: HashSet<String> = HashSet::new();
        let mut agents: HashSet<String> = HashSet::new();
        for ci in &self.input.cases {
            hosts.insert(ci.host.clone());
            for e in &ci.events {
                if !s(&e.session_id).is_empty() {
                    sessions.insert(format!("{}|{}", ci.label, s(&e.session_id)));
                }
                if !s(&e.agent_id).is_empty() {
                    agents.insert(format!("{}|{}", ci.label, s(&e.agent_id)));
                }
            }
        }
        self.report.summary = Summary {
            cases: self.input.cases.len(),
            hosts: hosts.len(),
            sessions: sessions.len(),
            agents: agents.len(),
            segments: self.report.segments.len(),
            timeline_entries: self.report.timeline.len(),
            delegations: self.report.delegations.len(),
            handoffs: self.report.handoffs.len(),
            links: self.report.links.len(),
            stage_items: self.report.stage_items.len(),
            verified_edges: self
                .report
                .stage_edges
                .iter()
                .filter(|e| e.link == LINK_VERIFIED)
                .count(),
            inferred_edges: self
                .report
                .stage_edges
                .iter()
                .filter(|e| e.link == LINK_INFERRED)
                .count(),
            unstaged: self.unstaged,
            missing: self.report.missing.len(),
        };
        self.report.limits = vec![
            "deterministic correlation only: no narrative is generated".into(),
            "identities stay separate: a shared attribute links segments, it does not prove one caused the other".into(),
            "a stage edge is verified only when explicit evidence (same finding, session, spawn, process lineage or hand-off) joins the two items".into(),
            "stages come from chain step names and the ATT&CK technique of HIGH/CRITICAL findings".into(),
            "absence is not evidence: a missing record never disproves a step".into(),
        ];
        self.report.notes.sort();
        self.report
    }
}

fn first_ts(events: &[Event]) -> Option<(i64, u32)> {
    events
        .iter()
        .filter_map(|e| parse_ts(s(&e.timestamp)))
        .min()
}

fn first_segment(segs: &[Segment], agent: &str, _session: &str) -> String {
    segs.iter()
        .find(|sg| sg.agent == agent)
        .map(|sg| sg.id.clone())
        .unwrap_or_default()
}

fn finding_event(by_id: &HashMap<String, Event>, f: &Finding) -> Option<Event> {
    for step in &f.chain_steps {
        if let Some(ev) = by_id.get(&step.event_id) {
            return Some(ev.clone());
        }
    }
    None
}

fn event_summary(e: &Event) -> String {
    match e.event_type.as_str() {
        agentdfir_schema::EVENT_TOOL_CALL => {
            let full = e.full_command();
            if !full.is_empty() {
                format!("{}: {}", s(&e.tool), mask_truncate(full, 160))
            } else if let Some(f) = &e.file {
                format!("{}: {}", s(&e.tool), mask_truncate(f, 160))
            } else if let Some(d) = &e.network_destination {
                format!("{}: {}", s(&e.tool), mask_truncate(d, 160))
            } else if let Some(m) = &e.mcp_server {
                format!("{} (MCP {})", s(&e.tool), mask_truncate(m, 60))
            } else {
                s(&e.tool).to_string()
            }
        }
        agentdfir_schema::EVENT_AGENT_SPAWN => {
            if let Some(t) = &e.task_id {
                format!("spawned {t}")
            } else {
                mask_truncate(s(&e.summary), 160)
            }
        }
        _ => mask_truncate(s(&e.summary), 160),
    }
}

fn agent_cli_re() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?:^|[\s;&|/(])(claude|codex|gemini|cursor-agent|copilot)(?:\s|$)")
            .unwrap()
    })
}

fn is_export_product(p: &str) -> bool {
    let p = p.to_ascii_lowercase();
    matches!(
        p.as_str(),
        "chatgpt" | "claude-ai" | "deepseek" | "gemini" | "ai-export"
    ) || p.starts_with("ai-export")
}

fn positional(rest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut toks = rest.split_whitespace().peekable();
    while let Some(tok) = toks.next() {
        if tok.starts_with('-') {
            if matches!(
                tok,
                "-b" | "-B" | "-c" | "-C" | "-t" | "--track" | "-o" | "--push-option" | "--depth"
            ) {
                toks.next();
            }
            continue;
        }
        if tok.contains('>') {
            break;
        }
        out.push(tok.to_string());
        if out.len() >= 2 {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Load
// ---------------------------------------------------------------------------

pub fn run(pkgs: &[PathBuf], o: Options) -> Result<Report, String> {
    let input = load_input(pkgs, o)?;
    Ok(build(input))
}

/// Go-named alias for [`run`].
#[allow(non_snake_case)]
pub fn Run(pkgs: &[PathBuf], o: Options) -> Result<Report, String> {
    run(pkgs, o)
}

pub fn load_input(pkgs: &[PathBuf], o: Options) -> Result<Input, String> {
    if pkgs.is_empty() {
        return Err("need at least one package".into());
    }
    let mut cases: Vec<CaseInput> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut integrity: HashMap<String, String> = HashMap::new();
    if pkgs.len() >= 2 {
        let refs: Vec<&Path> = pkgs.iter().map(PathBuf::as_path).collect();
        let verify = o.verify.unwrap_or(agentdfir_crosscase::verify_package);
        let rep = agentdfir_crosscase::run(
            &refs,
            &agentdfir_crosscase::Options {
                allow_unverified: o.allow_unverified,
                include_common: o.include_common,
                verify: Some(verify),
                ..Default::default()
            },
        )
        .map_err(|e| e.to_string())?;
        notes.extend(rep.notes.clone());
        for c in &rep.cases {
            integrity.insert(
                c.label.clone(),
                if c.unverified {
                    "FAILED".into()
                } else {
                    "VERIFIED".into()
                },
            );
        }
        for pkg in pkgs {
            let label = pkg
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let mut ci = load_case(&label, pkg)?;
            ci.integrity = integrity.get(&label).cloned().unwrap_or_default();
            cases.push(ci);
        }
        let cross = Cross {
            shared: rep
                .shared
                .iter()
                .map(|sh| SharedItem {
                    kind: sh.kind.clone(),
                    key: sh.key.clone(),
                    display: sh
                        .occurrences
                        .first()
                        .map(|o| o.display.clone())
                        .unwrap_or_default(),
                    note: String::new(),
                    cases: sh.cases.clone(),
                })
                .collect(),
            identity_links: rep
                .identity_links
                .iter()
                .map(|l| IdentityLink {
                    kind: l.kind.clone(),
                    key: l.key.clone(),
                    cases: l.cases.clone(),
                })
                .collect(),
            notes: Vec::new(),
        };
        return Ok(Input {
            cases,
            cross: Some(cross),
            notes,
        });
    }
    let pkg = &pkgs[0];
    let label = pkg
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "C1".into());
    let why = agentdfir_analysis::stale_reason(pkg);
    if !why.is_empty() {
        return Err(format!(
            "{label} ({}) : analysis is not current ({why}). Run: agentdfir analyze {}",
            pkg.display(),
            pkg.display()
        ));
    }
    let verify = o.verify.unwrap_or(agentdfir_crosscase::verify_package);
    let res = verify(pkg);
    if res.result != "VERIFIED" && !o.allow_unverified {
        return Err(format!("{label} ({}) : seal does not verify ({}). Pass --allow-unverified to reconstruct it anyway; every result is then marked.", pkg.display(), res.problems.join("; ")));
    }
    let mut ci = load_case(&label, pkg)?;
    ci.integrity = res.result.clone();
    Ok(Input {
        cases: vec![ci],
        cross: None,
        notes,
    })
}

/// Go-named alias for [`load_input`].
#[allow(non_snake_case)]
pub fn LoadInput(pkgs: &[PathBuf], o: Options) -> Result<Input, String> {
    load_input(pkgs, o)
}

pub fn load_case(label: &str, pkg: &Path) -> Result<CaseInput, String> {
    let man = read_manifest(pkg).map_err(|e| format!("{e}"))?;
    let mut ci = CaseInput {
        label: label.to_string(),
        path: pkg.display().to_string(),
        case_id: man.case_id.clone(),
        host: man.host.clone(),
        os: man.os.clone(),
        ..Default::default()
    };
    let mut users: BTreeSet<String> = BTreeSet::new();
    for a in man.current() {
        if !a.user.is_empty() {
            users.insert(a.user.clone());
        }
    }
    ci.os_users = users.into_iter().collect();
    ci.events = agentdfir_analysis::load_events(pkg);
    ci.findings = agentdfir_analysis::load_findings(pkg);
    ci.correlation = agentdfir_analysis::load_correlation(pkg);
    ci.coverage = agentdfir_analysis::load_coverage(pkg).map(|c| Coverage {
        witness_sources: Vec::new(),
        items: c
            .gaps
            .iter()
            .map(|g| CoverageItem {
                status: "unknown".into(),
                category: g.area.clone(),
                text: g.missing.clone(),
                collect: g.suggestion.clone(),
                ..Default::default()
            })
            .collect(),
    });
    ci.lineage = stored_lineage(pkg).or_else(|| {
        let li = agentdfir_analysis::lineage_input(pkg, None, None, ci.correlation.as_ref());
        agentdfir_lineage::build(
            agentdfir_lineage::Input {
                case_id: li.case_id.clone(),
                events: li.events.clone(),
                findings: li.findings.clone(),
                correlation: li.correlation.clone(),
                account: None,
            },
            agentdfir_lineage::Options::default(),
        )
        .ok()
    });
    Ok(ci)
}

/// Go-named alias for [`load_case`].
#[allow(non_snake_case)]
pub fn LoadCase(label: &str, pkg: &Path) -> Result<CaseInput, String> {
    load_case(label, pkg)
}

fn stored_lineage(pkg: &Path) -> Option<Graph> {
    let data = agentdfir_overlay::read_file(
        &pkg.join("normalized")
            .join(agentdfir_analysis::LINEAGE_FILE),
    )
    .ok()?;
    let g: Graph = serde_json::from_slice(&data).ok()?;
    if g.schema == agentdfir_lineage::SCHEMA {
        Some(g)
    } else {
        None
    }
}

pub fn write_overlay(pkg: &Path, r: &Report) -> Result<(), String> {
    agentdfir_overlay::write_json(&pkg.join("normalized").join(OVERLAY_FILE), r)
        .map_err(|e| e.to_string())
}

/// Go-named alias for [`write_overlay`].
#[allow(non_snake_case)]
pub fn WriteOverlay(pkg: &Path, r: &Report) -> Result<(), String> {
    write_overlay(pkg, r)
}

pub fn load_overlay(pkg: &Path) -> Option<Report> {
    let data = agentdfir_overlay::read_file(&pkg.join("normalized").join(OVERLAY_FILE)).ok()?;
    let r: Report = serde_json::from_slice(&data).ok()?;
    if r.schema == SCHEMA {
        Some(r)
    } else {
        None
    }
}

/// Go-named alias for [`load_overlay`].
#[allow(non_snake_case)]
pub fn LoadOverlay(pkg: &Path) -> Option<Report> {
    load_overlay(pkg)
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn t(s: &str) -> String {
    agentdfir_sanitize::terminal(&mask_secrets(s))
}

pub fn write_text<W: std::io::Write>(w: &mut W, r: &Report) -> std::io::Result<()> {
    writeln!(
        w,
        "INCIDENT RECONSTRUCTION (deterministic correlation; no narrative)"
    )?;
    if r.unverified {
        writeln!(w, "WARNING: one or more cases are unverified")?;
    }
    writeln!(w, "== Summary")?;
    writeln!(w, "  {} case(s), {} segment(s), {} timeline entr(ies), {} delegation(s), {} hand-off(s), {} link(s), {} stage item(s), {} missing evidence item(s)", r.summary.cases, r.summary.segments, r.summary.timeline_entries, r.summary.delegations, r.summary.handoffs, r.summary.links, r.summary.stage_items, r.summary.missing)?;
    for c in &r.cases {
        writeln!(
            w,
            "  case {}: {} (host {}, {} event(s), {} finding(s))",
            t(&c.label),
            t(&c.package_id),
            t(&c.host),
            c.events,
            c.findings
        )?;
    }
    if !r.identities.notes.is_empty() {
        writeln!(w, "== Identities")?;
        for n in &r.identities.notes {
            writeln!(w, "  note: {}", t(n))?;
        }
    }
    writeln!(w, "== Timeline")?;
    for (i, e) in r.timeline.iter().enumerate() {
        if i >= 400 {
            writeln!(
                w,
                "  … {} more entr(ies) in the JSON output",
                r.timeline.len() - 400
            )?;
            break;
        }
        let when = e.time.as_deref().unwrap_or("(untimed)");
        let what = if e.kind == "finding" {
            format!("{} {}", e.severity, e.rule_id)
        } else {
            e.summary.clone()
        };
        writeln!(
            w,
            "  {:>4} {}  {} {}  {}  {}: {}",
            e.seq,
            when,
            t(&e.case),
            t(&e.host),
            t(&e.segment),
            t(&what),
            t(&e.summary)
        )?;
    }
    if !r.delegations.is_empty() {
        writeln!(w, "== Delegation")?;
        for d in &r.delegations {
            writeln!(
                w,
                "  [{}] {} {} -> {} ({})",
                d.link.to_ascii_uppercase(),
                t(&d.case),
                t(&d.parent),
                t(&d.child),
                t(&d.kind)
            )?;
            writeln!(w, "      {}", t(&d.basis))?;
            for ref_ in &d.refs {
                writeln!(w, "      Evidence: {}", t(ref_))?;
            }
        }
    }
    if !r.handoffs.is_empty() {
        writeln!(w, "== Hand-offs")?;
        for h in &r.handoffs {
            writeln!(
                w,
                "  [{}] {} {}: {} -> {} {}",
                h.link.to_ascii_uppercase(),
                t(&h.kind),
                t(&h.key),
                t(&h.from),
                t(&h.to),
                t(&h.relation)
            )?;
            writeln!(w, "      {}", t(&h.basis))?;
            for ref_ in &h.refs {
                writeln!(w, "      Evidence: {}", t(ref_))?;
            }
        }
    }
    if !r.links.is_empty() {
        writeln!(w, "== Cross-host links")?;
        for l in &r.links {
            writeln!(
                w,
                "  [{}] {}: {} · cases {}",
                l.class.to_ascii_uppercase(),
                t(&l.kind),
                t(&l.display),
                t(&l.cases.join(", "))
            )?;
            if !l.segments.is_empty() {
                writeln!(w, "      segments: {}", t(&l.segments.join(", ")))?;
            }
            if !l.note.is_empty() {
                writeln!(w, "      {}", t(&l.note))?;
            }
        }
    }
    if !r.stages.is_empty() {
        writeln!(w, "== Attack stages")?;
        for st in &r.stages {
            writeln!(
                w,
                "  {}. {} ({} item(s))",
                st.order,
                st.stage.replace('_', " ").to_ascii_uppercase(),
                st.items
            )?;
            for it in r.stage_items.iter().filter(|it| it.stage == st.stage) {
                writeln!(
                    w,
                    "     {} {} {} {} · {} {} {}",
                    it.id,
                    it.time.as_deref().unwrap_or("-"),
                    t(&it.case),
                    t(&it.rule_id),
                    t(&it.segment),
                    agentdfir_schema::label(&or_unknown(&it.state)),
                    t(&it.title)
                )?;
            }
        }
        for e in &r.stage_edges {
            writeln!(
                w,
                "  [{}] {} -> {}: {}",
                e.link.to_ascii_uppercase(),
                e.from,
                e.to,
                t(&e.basis)
            )?;
        }
    }
    if !r.missing.is_empty() {
        writeln!(w, "== Missing evidence")?;
        for m in &r.missing {
            writeln!(
                w,
                "  [{}] {} {}: {}",
                m.status.replace('_', " ").to_ascii_uppercase(),
                t(&m.scope),
                t(&m.target),
                t(&m.text)
            )?;
            writeln!(w, "      collect: {}", t(&m.collect))?;
        }
    }
    for n in &r.notes {
        writeln!(w, "note: {}", t(n))?;
    }
    Ok(())
}

/// Go-named alias for [`write_text`].
#[allow(non_snake_case)]
pub fn WriteText<W: std::io::Write>(w: &mut W, r: &Report) -> std::io::Result<()> {
    write_text(w, r)
}

fn m_text(s: &str) -> String {
    let mut out = mask_truncate(&agentdfir_sanitize::terminal(s), 90);
    out = out
        .replace('#', "#35;")
        .replace('"', "#quot;")
        .replace(['\n', '\r'], " ")
        .replace('|', "#124;")
        .replace('<', "#lt;")
        .replace('>', "#gt;")
        .replace('`', "'");
    out
}

fn d_text(s: &str) -> String {
    let mut out = mask_truncate(&agentdfir_sanitize::terminal(s), 90);
    out = out
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\n', '\r'], " ");
    out
}

pub fn write_mermaid<W: std::io::Write>(w: &mut W, r: &Report) -> std::io::Result<()> {
    writeln!(w, "flowchart LR")?;
    let mut ids: HashMap<String, String> = HashMap::new();
    for (i, seg) in r.segments.iter().enumerate() {
        let id = format!("g{i}");
        ids.insert(seg.id.clone(), id.clone());
        let label = if seg.product.is_empty() {
            seg.id.clone()
        } else {
            format!("{} · {}", seg.id, seg.product)
        };
        writeln!(w, "  {id}[\"{label}\"]", label = m_text(&label))?;
    }
    for d in &r.delegations {
        if let (Some(a), Some(b)) = (ids.get(&d.parent_segment), ids.get(&d.child_segment)) {
            let arrow = if d.link == LINK_VERIFIED {
                "-->"
            } else {
                "-.->"
            };
            writeln!(w, "  {a} {arrow}|\"delegated · {}\"| {b}", m_text(&d.link))?;
        }
    }
    for h in &r.handoffs {
        if let (Some(a), Some(b)) = (ids.get(&h.from), ids.get(&h.to)) {
            let arrow = if h.link == LINK_VERIFIED {
                "-->"
            } else {
                "-.->"
            };
            writeln!(
                w,
                "  {a} {arrow}|\"{} · {}\"| {b}",
                m_text(&h.kind),
                m_text(&h.link)
            )?;
        }
    }
    for l in &r.links {
        if l.segments.len() >= 2 {
            if let (Some(a), Some(b)) = (ids.get(&l.segments[0]), ids.get(&l.segments[1])) {
                writeln!(w, "  {a} -.-|\"{}\"| {b}", m_text(&l.display))?;
            }
        }
    }
    writeln!(w, "  subgraph stages[\"attack stages\"]")?;
    for it in &r.stage_items {
        writeln!(
            w,
            "    {}[{{\"{}\"}}",
            it.id,
            m_text(&format!("{} · {} · {}", it.stage, it.case, it.rule_id))
        )?;
    }
    writeln!(w, "  end")?;
    for e in &r.stage_edges {
        let arrow = if e.link == LINK_VERIFIED {
            "-->"
        } else {
            "-.->"
        };
        writeln!(w, "  {} {arrow}|\"{}\"| {}", e.from, m_text(&e.link), e.to)?;
    }
    Ok(())
}

/// Go-named alias for [`write_mermaid`].
#[allow(non_snake_case)]
pub fn WriteMermaid<W: std::io::Write>(w: &mut W, r: &Report) -> std::io::Result<()> {
    write_mermaid(w, r)
}

pub fn write_dot<W: std::io::Write>(w: &mut W, r: &Report) -> std::io::Result<()> {
    writeln!(w, "digraph reconstruct {{")?;
    writeln!(w, "  rankdir=LR;")?;
    writeln!(w, "  node [fontname=\"sans-serif\"];")?;
    for seg in &r.segments {
        writeln!(
            w,
            "  \"{}\" [label=\"{}\", shape=box];",
            seg.id,
            d_text(&seg.id)
        )?;
    }
    for d in &r.delegations {
        if !d.parent_segment.is_empty() && !d.child_segment.is_empty() {
            writeln!(
                w,
                "  \"{}\" -> \"{}\" [label=\"{}\", style={}];",
                d.parent_segment,
                d.child_segment,
                d_text(&format!("delegated · {}", d.link)),
                if d.link == LINK_VERIFIED {
                    "solid"
                } else {
                    "dashed"
                }
            )?;
        }
    }
    for h in &r.handoffs {
        if !h.from.is_empty() && !h.to.is_empty() {
            writeln!(
                w,
                "  \"{}\" -> \"{}\" [label=\"{}\", style={}];",
                h.from,
                h.to,
                d_text(&format!("{} · {}", h.kind, h.link)),
                if h.link == LINK_VERIFIED {
                    "solid"
                } else {
                    "dashed"
                }
            )?;
        }
    }
    for it in &r.stage_items {
        writeln!(
            w,
            "  \"{}\" [label=\"{}\", shape=hexagon];",
            it.id,
            d_text(&format!("{} {} · {}", it.id, it.stage, it.case))
        )?;
    }
    for e in &r.stage_edges {
        writeln!(
            w,
            "  \"{}\" -> \"{}\" [label=\"{}\", style={}];",
            e.from,
            e.to,
            d_text(&e.link),
            if e.link == LINK_VERIFIED {
                "solid"
            } else {
                "dashed"
            }
        )?;
    }
    writeln!(w, "}}")?;
    Ok(())
}

/// Go-named alias for [`write_dot`].
#[allow(non_snake_case)]
pub fn WriteDOT<W: std::io::Write>(w: &mut W, r: &Report) -> std::io::Result<()> {
    write_dot(w, r)
}

// ---------------------------------------------------------------------------
// Legacy API (kept)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub timestamp: String,
    pub host: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub events: Vec<TimelineEvent>,
    pub missing_evidence: Vec<String>,
}

pub fn reconstruct(id: &str, mut events: Vec<TimelineEvent>) -> Incident {
    events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
    let missing = if events.is_empty() {
        vec!["no events".to_string()]
    } else {
        Vec::new()
    };
    Incident {
        id: id.to_string(),
        events,
        missing_evidence: missing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_schema::Event;

    fn ev(id: &str, etype: &str, ts: &str, session: &str, agent: &str, path: &str) -> Event {
        Event {
            event_id: id.into(),
            event_type: etype.into(),
            timestamp: Some(ts.into()),
            session_id: Some(session.into()),
            agent_id: Some(agent.into()),
            host: Some("h1".into()),
            source_logical_path: Some(path.into()),
            source_line: 1,
            corroboration_state: agentdfir_schema::STATE_OBSERVED.into(),
            ..Default::default()
        }
    }

    #[test]
    fn stages_map_techniques_and_steps() {
        assert_eq!(technique_stage_pub("T1059.001"), Some(STAGE_EXECUTION));
        assert_eq!(technique_stage_pub("T1485"), Some(STAGE_IMPACT));
        assert_eq!(technique_stage_pub("T9999"), None);
        assert_eq!(
            step_stage("the agent wrote its own instructions file"),
            Some(STAGE_PERSISTENCE)
        );
        assert_eq!(step_stage("logs deleted"), Some(STAGE_ANTI_FORENSICS));
        assert_eq!(step_stage("unrelated"), None);
    }

    #[test]
    fn build_segments_and_timeline() {
        let input = Input {
            cases: vec![CaseInput {
                label: "C1".into(),
                path: "/tmp/C1".into(),
                case_id: "case1".into(),
                host: "h1".into(),
                events: vec![
                    ev(
                        "e1",
                        agentdfir_schema::EVENT_HUMAN_PROMPT,
                        "2026-08-30T10:00:00Z",
                        "s1",
                        "main:s1",
                        "p/s1.jsonl",
                    ),
                    ev(
                        "e2",
                        agentdfir_schema::EVENT_TOOL_CALL,
                        "2026-08-30T10:00:05Z",
                        "s1",
                        "main:s1",
                        "p/s1.jsonl",
                    ),
                ],
                ..Default::default()
            }],
            ..Default::default()
        };
        let r = build(input);
        assert_eq!(r.segments.len(), 1);
        assert_eq!(r.segments[0].tool_calls, 1);
        assert_eq!(r.timeline.len(), 2);
        assert_eq!(r.timeline[0].seq, 1);
        assert_eq!(r.summary.segments, 1);
    }

    #[test]
    fn legacy_reconstruct_sorts() {
        let inc = reconstruct(
            "x",
            vec![
                TimelineEvent {
                    timestamp: "2026-01-02T00:00:00Z".into(),
                    host: "h".into(),
                    summary: "b".into(),
                },
                TimelineEvent {
                    timestamp: "2026-01-01T00:00:00Z".into(),
                    host: "h".into(),
                    summary: "a".into(),
                },
            ],
        );
        assert_eq!(inc.events[0].summary, "a");
        assert!(inc.missing_evidence.is_empty());
    }

    #[test]
    fn renderers_write() {
        let r = Report {
            schema: SCHEMA.into(),
            narrative: narrative(),
            ..Default::default()
        };
        let mut buf = Vec::new();
        write_text(&mut buf, &r).unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("INCIDENT RECONSTRUCTION"));
        let mut buf = Vec::new();
        write_mermaid(&mut buf, &r).unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("flowchart LR"));
        let mut buf = Vec::new();
        write_dot(&mut buf, &r).unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("digraph reconstruct"));
    }
}
