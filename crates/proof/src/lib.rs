//! The action proof report: for every tool call an agent recorded, the
//! claim, the evidence chain from the human who prompted the agent down to
//! the effect an independent record shows (Human → Agent → Tool →
//! Process → File/Network → Outcome), the state of each step, how each
//! link is known, what each link does not show, and the telemetry coverage
//! and collection-health facts that justify the state.
//!
//! Port of `.upstream/internal/proof` (`proof.go`, `impact.go`,
//! `impact_eval.go`, `render.go`, `impact_render.go`, `load.go`,
//! `validate.go`). Output is deterministic: no wall-clock time, no
//! absolute paths, every list in a defined order.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use agentdfir_casepkg::{read_manifest, Manifest};
use agentdfir_correlate::{assess_coverage, CoverageDecision, EndpointResult, KindCoverage};
use agentdfir_detect::{mask_secrets, mask_truncate, sensitive_path};
use agentdfir_endpoint::SourceHealth;
use agentdfir_lineage::{Graph, Node, Ref as LineageRef};
use agentdfir_schema::{Attribution, Event, Finding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEMA: &str = "agentdfir.proof/1";
pub const DEFAULT_MAX_ACTIONS: usize = 5000;
const MAX_CHAIN: usize = 64;

pub const IMPACT_SCHEMA: &str = "agentdfir.impact-ledger/1";
pub const DEFAULT_MAX_IMPACT_ROWS: usize = 20_000;

// Resource kinds.
pub const RES_FILE: &str = "file";
pub const RES_NETWORK: &str = "network_destination";
pub const RES_CLOUD: &str = "cloud_resource";
pub const RES_PROCESS: &str = "process";
pub const RES_MCP: &str = "mcp_server";
pub const RES_REPO: &str = "repository";
pub const RES_CREDENTIAL_SCOPE: &str = "credential_scope";
pub const RES_COMMAND_TARGET: &str = "command_target";

// Effects.
pub const EFF_WRITE: &str = "write";
pub const EFF_DELETE: &str = "delete";
pub const EFF_RENAME: &str = "rename";
pub const EFF_READ: &str = "read";
pub const EFF_ACCESS: &str = "access";
pub const EFF_CONNECT: &str = "connect";
pub const EFF_TRANSFER: &str = "transfer";
pub const EFF_API_CALL: &str = "api_call";
pub const EFF_EXECUTE: &str = "execute";
pub const EFF_CALL: &str = "call";
pub const EFF_PUSH: &str = "push";
pub const EFF_CREDENTIAL_REACH: &str = "credential_reach";
pub const EFF_DESTROY: &str = "destroy";

// Evidence roles and resolutions.
pub const ROLE_REQUEST: &str = "request";
pub const ROLE_EFFECT: &str = "effect";
pub const RESOLVE_SEALED: &str = "sealed";
pub const RESOLVE_EXTERNAL: &str = "external_unsealed";
pub const RESOLVE_UNRESOLVED: &str = "unresolved";

pub const INVALID: &str = "INVALID";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool_version: String,
    pub case_id: String,
    pub scope: Scope,
    pub telemetry: Telemetry,
    pub summary: Summary,
    #[serde(default)]
    pub actions: Vec<Action>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted: usize,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
    #[serde(default)]
    pub derived: Vec<DerivedFile>,
    #[serde(default)]
    pub notes: Vec<String>,
    pub verification: Verification,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    #[serde(default)]
    pub tool_calls: usize,
    pub max_actions: usize,
    pub window_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Telemetry {
    #[serde(default)]
    pub imported: bool,
    #[serde(default)]
    pub sources: Vec<SourceHealth>,
    #[serde(default)]
    pub coverage: Vec<KindCoverage>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    #[serde(default)]
    pub states: BTreeMap<String, usize>,
    #[serde(default)]
    pub coverage: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Action {
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub tool: String,
    pub claim: String,
    pub state: String,
    pub state_label: String,
    pub confidence: String,
    #[serde(default)]
    pub coverage: Vec<Fact>,
    #[serde(default)]
    pub chain: Vec<Step>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(default)]
    pub limitations: Vec<String>,
    pub source: SourceRef,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    pub kind: String,
    pub needed: bool,
    pub coverage: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    pub decided: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub role: String,
    pub node: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<SourceRef>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRef {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub artifact_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub logical_path: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub line: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub offset: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub telemetry: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub telemetry_file: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub telemetry_sha256: String,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub artifact_id: String,
    pub logical_path: String,
    pub size: i64,
    pub in_manifest: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedFile {
    pub path: String,
    pub sha256: String,
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub artifact_refs: String,
    pub telemetry_refs: String,
    pub derived_files: String,
    pub states: String,
}

fn verification() -> Verification {
    Verification {
        artifact_refs: "artifact_id is the SHA-256 of the artifact's plaintext. manifest.jsonl lists it with its logical_path; the bytes are raw/<artifact_id> (or raw/<artifact_id>.gz, or the chunks the manifest record lists). Hash the plaintext and compare; line and offset locate the transcript record.".into(),
        telemetry_refs: "telemetry_file names an entry of telemetry.sources; its sha256 is the SHA-256 of that telemetry file as imported. Hash your copy and compare, then find telemetry_ref in it (file:line for line-oriented logs, the record id for event logs).".into(),
        derived_files: "sha256 is the SHA-256 of the derived file's JSON content (decompressed when it is stored as .gz). The overlay is regenerable: re-running analysis on the same evidence and telemetry reproduces it.".into(),
        states: "evidence_state is the step's corroboration state. A tool call is DISPROVED (CONTRADICTED) only when the kind of telemetry it needs covers its host and time with coverage HEALTHY (sequence numbers contiguous) or UNKNOWN (no sequence numbers; completeness unverified); PARTIAL coverage never disproves.".into(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct Input {
    pub case_id: String,
    pub tool_version: String,
    pub events: Vec<Event>,
    pub correlation: Option<EndpointResult>,
    pub graph: Option<Graph>,
    pub manifest: Option<Manifest>,
    pub derived: Vec<DerivedFile>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub session_id: String,
    pub max_actions: usize,
}

// ---------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------

pub fn build(input: Input, opts: Options) -> Report {
    let mut o = opts;
    if o.max_actions == 0 {
        o.max_actions = DEFAULT_MAX_ACTIONS;
    }
    let mut r = Report {
        schema: SCHEMA.into(),
        tool_version: input.tool_version.clone(),
        case_id: input.case_id.clone(),
        scope: Scope {
            session_id: o.session_id.clone(),
            max_actions: o.max_actions,
            window_ms: 3000,
            ..Default::default()
        },
        summary: Summary::default(),
        derived: input.derived.clone(),
        verification: verification(),
        ..Default::default()
    };
    if let Some(c) = &input.correlation {
        if c.window_ms > 0 {
            r.scope.window_ms = c.window_ms;
        }
    }
    r.telemetry = telemetry(input.correlation.as_ref());
    let mut b = Builder {
        input,
        report: &mut r,
        nodes: HashMap::new(),
        out: HashMap::new(),
        inn: HashMap::new(),
        decisions: HashMap::new(),
        ref_file: HashMap::new(),
        file_hash: HashMap::new(),
        artifacts: HashSet::new(),
    };
    b.index();
    let mut calls: Vec<Event> = b
        .input
        .events
        .iter()
        .filter(|e| {
            e.event_type == agentdfir_schema::EVENT_TOOL_CALL
                && (o.session_id.is_empty()
                    || e.session_id.as_deref() == Some(o.session_id.as_str()))
        })
        .cloned()
        .collect();
    calls.sort_by(|a, b| {
        let ta = a.timestamp.as_deref().unwrap_or("");
        let tb = b.timestamp.as_deref().unwrap_or("");
        ta.cmp(tb).then(a.event_id.cmp(&b.event_id))
    });
    b.report.scope.tool_calls = calls.len();
    for e in &calls {
        if b.report.actions.len() >= o.max_actions {
            b.report.omitted += 1;
            continue;
        }
        let a = b.action(e);
        b.report.actions.push(a);
    }
    let graph_note = b.input.graph.as_ref().filter(|g| g.truncated).map(|g| format!(
        "the action graph was bounded ({} node(s), {} edge(s) left out): some chains are incomplete",
        g.omitted.nodes, g.omitted.edges
    ));
    b.finish_artifacts();
    drop(b);
    validate(&mut r);
    for a in &mut r.actions {
        a.state_label = if a.state == INVALID {
            INVALID.into()
        } else {
            agentdfir_schema::label(&a.state).to_string()
        };
        *r.summary.states.entry(a.state_label.clone()).or_insert(0) += 1;
        for f in &a.coverage {
            if f.needed {
                *r.summary.coverage.entry(f.coverage.clone()).or_insert(0) += 1;
            }
        }
    }
    if r.omitted > 0 {
        r.notes.push(format!(
            "{} tool call(s) past the bound of {} not listed; narrow with --session",
            r.omitted, o.max_actions
        ));
    }
    if let Some(note) = graph_note {
        r.notes.push(note);
    }
    r.notes.sort();
    r
}

/// Go-named alias for [`build`].
#[allow(non_snake_case)]
pub fn Build(input: Input, opts: Options) -> Report {
    build(input, opts)
}

fn telemetry(c: Option<&EndpointResult>) -> Telemetry {
    let mut t = Telemetry::default();
    let Some(c) = c else {
        t.note = "no endpoint telemetry was imported: no tool call can be CONFIRMED or DISPROVED by the operating system".into();
        return t;
    };
    if c.records == 0 && c.health.is_empty() {
        t.note = "no endpoint telemetry was imported: no tool call can be CONFIRMED or DISPROVED by the operating system".into();
        return t;
    }
    t.imported = true;
    t.sources = c.health.clone();
    t.coverage = c.kind_coverage.clone();
    if c.health.is_empty() {
        t.note = "this analysis predates collection-health reporting: coverage is the single time window of v4 (completeness unverified)".into();
    }
    t
}

struct Builder<'a> {
    input: Input,
    report: &'a mut Report,
    nodes: HashMap<String, Node>,
    out: HashMap<String, Vec<agentdfir_lineage::Edge>>,
    inn: HashMap<String, Vec<agentdfir_lineage::Edge>>,
    decisions: HashMap<String, CoverageDecision>,
    ref_file: HashMap<String, String>,
    file_hash: HashMap<String, Vec<String>>,
    artifacts: HashSet<String>,
}

impl Builder<'_> {
    fn index(&mut self) {
        if let Some(g) = &self.input.graph {
            for n in &g.nodes {
                self.nodes.insert(n.id.clone(), n.clone());
            }
            for e in &g.edges {
                self.out.entry(e.from.clone()).or_default().push(e.clone());
                self.inn.entry(e.to.clone()).or_default().push(e.clone());
            }
        }
        let Some(c) = &self.input.correlation else {
            return;
        };
        for d in &c.decisions {
            self.decisions.insert(d.event_id.clone(), d.clone());
        }
        for m in &c.matches {
            if !m.source_file.is_empty() {
                self.ref_file.insert(
                    format!("{} {}", m.record.source, m.record.ref_),
                    m.source_file.clone(),
                );
            }
            for rr in &m.related {
                if !rr.source_file.is_empty() {
                    self.ref_file.insert(
                        format!("{} {}", rr.record.source, rr.record.ref_),
                        rr.source_file.clone(),
                    );
                }
            }
        }
        for h in &c.health {
            self.file_hash
                .entry(h.file.clone())
                .or_default()
                .push(h.sha256.clone());
        }
    }

    fn action(&mut self, e: &Event) -> Action {
        let mut a = Action {
            event_id: e.event_id.clone(),
            timestamp: e.timestamp.clone(),
            session_id: e.session_id.clone(),
            agent_id: e.agent_id.clone(),
            host: e.host.clone(),
            tool: e.tool.clone().unwrap_or_default(),
            claim: claim(e),
            state: e.corroboration_state.clone(),
            state_label: agentdfir_schema::label(&e.corroboration_state).to_string(),
            confidence: String::new(),
            source: self.event_ref(e),
            ..Default::default()
        };
        a.coverage = self.facts(e);
        let tid = format!("tool:{}", e.event_id);
        if !self.nodes.contains_key(&tid) {
            a.limitations = vec!["the tool call is not in the action graph (bounded, or the graph was not built); the chain is not shown".into()];
            a.confidence = agentdfir_lineage::ASSURANCE_INFERRED.into();
            return a;
        }
        // Upstream: tool ← agent ← (spawning agents) ← human.
        let mut up: Vec<agentdfir_lineage::Edge> = Vec::new();
        let mut cur = tid.clone();
        let mut seen: HashSet<String> = HashSet::new();
        seen.insert(tid.clone());
        for _ in 0..16 {
            let Some(edge) = pick_in(self.inn.get(&cur).cloned().unwrap_or_default()) else {
                break;
            };
            if seen.contains(&edge.from) {
                break;
            }
            seen.insert(edge.from.clone());
            up.push(edge.clone());
            cur = edge.from;
        }
        if cur != tid {
            if let Some(top) = self.nodes.get(&cur).cloned() {
                a.chain.push(Step {
                    role: top.kind.clone(),
                    node: top.id.clone(),
                    label: top.label.clone(),
                    state: if top.state.is_empty() {
                        None
                    } else {
                        Some(top.state.clone())
                    },
                    refs: self.refs(&top.refs),
                    ..Default::default()
                });
            }
        }
        for edge in up.iter().rev() {
            a.chain.push(self.step(edge));
        }
        if up.is_empty() {
            if let Some(tn) = self.nodes.get(&tid).cloned() {
                a.chain.push(Step {
                    role: tn.kind.clone(),
                    node: tn.id.clone(),
                    label: tn.label.clone(),
                    state: if tn.state.is_empty() {
                        None
                    } else {
                        Some(tn.state.clone())
                    },
                    refs: self.refs(&tn.refs),
                    ..Default::default()
                });
            }
        }
        // Downstream, breadth first.
        let mut cited: HashSet<String> = HashSet::new();
        let mut queue: Vec<String> = vec![tid.clone()];
        let mut depth: HashMap<String, usize> = HashMap::new();
        depth.insert(tid.clone(), 0);
        while let Some(n) = queue.first().cloned() {
            queue.remove(0);
            if depth.get(&n).copied().unwrap_or(0) >= 3 {
                continue;
            }
            let outs = self.out.get(&n).cloned().unwrap_or_default();
            for ed in outs {
                if let Some(to) = self.nodes.get(&ed.to) {
                    if to.kind == agentdfir_lineage::KIND_OUTCOME {
                        continue;
                    }
                }
                if ed.to == tid || (seen.contains(&ed.to) && !depth.contains_key(&ed.to)) {
                    continue;
                }
                if a.chain.len() >= MAX_CHAIN {
                    a.truncated = true;
                    break;
                }
                for r in &ed.refs {
                    cited.insert(ref_key(r));
                }
                a.chain.push(self.step(&ed));
                if seen.contains(&ed.to) {
                    continue;
                }
                seen.insert(ed.to.clone());
                depth.insert(ed.to.clone(), depth[&n] + 1);
                queue.push(ed.to.clone());
            }
        }
        // Outcome edges only when they cite a record the chain already cites.
        let mut i = 0;
        while i < a.chain.len() && !a.truncated {
            let node_id = a.chain[i].node.clone();
            let role = a.chain[i].role.clone();
            if !depth.contains_key(&node_id)
                || depth[&node_id] >= 3
                || role == agentdfir_lineage::KIND_OUTCOME
            {
                i += 1;
                continue;
            }
            let outs = self.out.get(&node_id).cloned().unwrap_or_default();
            for ed in outs {
                let Some(to) = self.nodes.get(&ed.to).cloned() else {
                    continue;
                };
                if to.kind != agentdfir_lineage::KIND_OUTCOME
                    || seen.contains(&ed.to)
                    || !cites_any(&ed.refs, &cited)
                {
                    continue;
                }
                if a.chain.len() >= MAX_CHAIN {
                    a.truncated = true;
                    break;
                }
                seen.insert(ed.to.clone());
                a.chain.push(self.step(&ed));
            }
            i += 1;
        }
        a.confidence = confidence(&a.chain);
        let mut lim: HashSet<String> = HashSet::new();
        for s in &a.chain {
            for l in &s.limitations {
                lim.insert(l.clone());
            }
        }
        for f in &a.coverage {
            if f.needed && f.coverage == agentdfir_correlate::COVER_UNVERIFIED {
                lim.insert(format!(
                    "completeness unverified: {} telemetry carries no sequence numbers",
                    f.kind
                ));
            }
        }
        a.limitations = sorted_set(&lim);
        a
    }

    fn step(&mut self, e: &agentdfir_lineage::Edge) -> Step {
        let mut s = Step {
            node: e.to.clone(),
            from: Some(e.from.clone()),
            relation: if e.relation.is_empty() {
                None
            } else {
                Some(e.relation.clone())
            },
            basis: if e.basis.is_empty() {
                None
            } else {
                Some(e.basis.clone())
            },
            state: if e.state.is_empty() {
                None
            } else {
                Some(e.state.clone())
            },
            assurance: if e.assurance.is_empty() {
                None
            } else {
                Some(e.assurance.clone())
            },
            correlation: if e.confidence.is_empty() {
                None
            } else {
                Some(e.confidence.clone())
            },
            limitations: e.limitations.clone(),
            refs: self.refs(&e.refs),
            ..Default::default()
        };
        if let Some(n) = self.nodes.get(&e.to) {
            s.role = n.kind.clone();
            s.label = n.label.clone();
        }
        s
    }

    fn facts(&self, e: &Event) -> Vec<Fact> {
        let mut kinds: Vec<&str> = Vec::new();
        if e.command.as_ref().is_some_and(|c| !c.is_empty()) {
            kinds.push("process");
        } else if e
            .network_destination
            .as_ref()
            .is_some_and(|d| !d.is_empty())
        {
            kinds.push("network");
        } else if e.file.as_ref().is_some_and(|f| !f.is_empty()) {
            kinds.push("file");
        }
        if e.command.as_ref().is_some_and(|c| !c.is_empty())
            && e.network_destination
                .as_ref()
                .is_some_and(|d| !d.is_empty())
        {
            kinds.push("network");
        }
        if e.command.as_ref().is_some_and(|c| !c.is_empty())
            && e.file.as_ref().is_some_and(|f| !f.is_empty())
        {
            kinds.push("file");
        }
        let Some(c) = &self.input.correlation else {
            return Vec::new();
        };
        if kinds.is_empty() {
            return Vec::new();
        }
        let ts = e.timestamp.clone().unwrap_or_default();
        let window = std::time::Duration::from_millis(self.report.scope.window_ms.max(0) as u64);
        let mut out = Vec::new();
        for (idx, k) in kinds.iter().enumerate() {
            let mut f = Fact {
                kind: k.to_string(),
                needed: idx == 0,
                ..Default::default()
            };
            if let Some(d) = self.decisions.get(&e.event_id) {
                if d.needs == *k {
                    f.coverage = d.coverage.clone();
                    f.reason = d.reason.clone();
                    f.sources = d.sources.clone();
                    f.decided = true;
                    out.push(f);
                    continue;
                }
            }
            if parse_ts(&ts).is_none() {
                f.coverage = "unknown".into();
                f.reason = "the tool call has no usable timestamp".into();
            } else if c.kind_coverage.is_empty() {
                f.coverage = "unknown".into();
                f.reason = "no per-kind coverage recorded for this analysis".into();
            } else {
                let asmt = assess_coverage(
                    &c.kind_coverage,
                    e.host.as_deref().unwrap_or(""),
                    k,
                    &ts,
                    window,
                );
                f.coverage = asmt.coverage;
                f.reason = asmt.reason;
                f.sources = asmt.sources;
            }
            out.push(f);
        }
        out
    }

    fn event_ref(&mut self, e: &Event) -> SourceRef {
        if !e.source_artifact.is_empty() {
            self.artifacts.insert(e.source_artifact.clone());
        }
        SourceRef {
            artifact_id: e.source_artifact.clone(),
            logical_path: e.source_logical_path.clone().unwrap_or_default(),
            line: e.source_line,
            offset: e.source_offset,
            event_id: e.event_id.clone(),
            ..Default::default()
        }
    }

    fn refs(&mut self, rs: &[LineageRef]) -> Vec<SourceRef> {
        let mut out = Vec::new();
        for r in rs {
            let mut s = SourceRef {
                artifact_id: r.artifact_id.clone(),
                logical_path: r.path.clone(),
                line: r.line,
                offset: r.offset,
                event_id: r.event_id.clone(),
                telemetry: r.external.clone(),
                ..Default::default()
            };
            if !r.artifact_id.is_empty() {
                self.artifacts.insert(r.artifact_id.clone());
            }
            if !r.external.is_empty() {
                if let Some(f) = self.ref_file.get(&r.external).cloned() {
                    s.telemetry_file = f.clone();
                    if let Some(hs) = self.file_hash.get(&f) {
                        if hs.len() == 1 {
                            s.telemetry_sha256 = hs[0].clone();
                        }
                    }
                }
            }
            out.push(s);
        }
        out
    }

    fn finish_artifacts(&mut self) {
        let mut by_id: HashMap<String, agentdfir_casepkg::ArtifactRecord> = HashMap::new();
        if let Some(m) = &self.input.manifest {
            for a in &m.artifacts {
                if !a.artifact_id.is_empty() {
                    by_id.insert(a.artifact_id.clone(), a.clone());
                }
            }
        }
        let mut ids: Vec<String> = self.artifacts.iter().cloned().collect();
        ids.sort();
        let mut missing = 0usize;
        for id in ids {
            let (logical, size, ok) = match by_id.get(&id) {
                Some(a) => (a.logical_path.clone(), a.size, true),
                None => (String::new(), 0, false),
            };
            if !ok {
                missing += 1;
            }
            self.report.artifacts.push(Artifact {
                artifact_id: id,
                logical_path: logical,
                size,
                in_manifest: ok,
            });
        }
        if missing > 0 {
            self.report.notes.push(format!(
                "{missing} cited artifact id(s) are not in the package manifest"
            ));
        }
    }
}

fn claim(e: &Event) -> String {
    let mut parts: Vec<String> = Vec::new();
    let full = e.full_command();
    if !full.is_empty() {
        parts.push(format!("ran `{}`", mask_truncate(full, 300)));
    }
    if let Some(file) = &e.file {
        if !file.is_empty() {
            let verb = match e.action.as_deref() {
                Some("write_file") => "wrote",
                Some("edit_file") => "edited",
                Some("read_file") => "read",
                _ => "named file",
            };
            parts.push(format!("{verb} {}", mask_secrets(file)));
        }
    }
    if let Some(dest) = &e.network_destination {
        if !dest.is_empty() {
            parts.push(format!("reached {}", mask_secrets(dest)));
        }
    }
    if let Some(mcp) = &e.mcp_server {
        if !mcp.is_empty() {
            parts.push(format!("called MCP server {mcp}"));
        }
    }
    if parts.is_empty() {
        return format!(
            "invoked {} (no command, file or destination recorded)",
            e.tool.as_deref().unwrap_or("")
        );
    }
    parts.join("; ")
}

fn pick_in(es: Vec<agentdfir_lineage::Edge>) -> Option<agentdfir_lineage::Edge> {
    let rank = |r: &str| -> Option<i32> {
        match r {
            "invoked" => Some(0),
            "spawned" => Some(1),
            "prompted" => Some(2),
            _ => None,
        }
    };
    let mut best: Option<agentdfir_lineage::Edge> = None;
    for e in es {
        let Some(r) = rank(&e.relation) else { continue };
        let better = match &best {
            None => true,
            Some(b) => {
                r < rank(&b.relation).unwrap_or(i32::MAX)
                    || (r == rank(&b.relation).unwrap_or(i32::MAX) && e.from < b.from)
            }
        };
        if better {
            best = Some(e);
        }
    }
    best
}

fn ref_key(r: &LineageRef) -> String {
    if !r.external.is_empty() {
        format!("t:{}", r.external)
    } else {
        format!("e:{}|{}", r.event_id, r.artifact_id)
    }
}

fn cites_any(refs: &[LineageRef], cited: &HashSet<String>) -> bool {
    refs.iter().any(|r| cited.contains(&ref_key(r)))
}

fn confidence(chain: &[Step]) -> String {
    let mut best = agentdfir_lineage::ASSURANCE_INFERRED;
    let mut tool_seen = false;
    for s in chain {
        if s.role == agentdfir_lineage::KIND_TOOL_CALL {
            tool_seen = true;
            continue;
        }
        if !tool_seen {
            continue;
        }
        let Some(assurance) = &s.assurance else {
            continue;
        };
        let independent = s.refs.iter().any(|r| !r.telemetry.is_empty())
            || s.basis.as_deref().is_some_and(|b| {
                b.starts_with(agentdfir_lineage::BASIS_OUTCOME_WITNESS)
                    || b.contains("host witness:")
            });
        if !independent {
            continue;
        }
        match assurance.as_str() {
            agentdfir_lineage::ASSURANCE_VERIFIED => best = agentdfir_lineage::ASSURANCE_VERIFIED,
            agentdfir_lineage::ASSURANCE_CORROBORATED
                if best == agentdfir_lineage::ASSURANCE_INFERRED =>
            {
                best = agentdfir_lineage::ASSURANCE_CORROBORATED;
            }
            _ => {}
        }
    }
    best.to_string()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Go-named alias for [`sha256_hex`].
#[allow(non_snake_case)]
pub fn SHA256(data: &[u8]) -> String {
    sha256_hex(data)
}

fn parse_ts(s: &str) -> Option<(i64, u32)> {
    agentdfir_lineage::parse_rfc3339(s)
}

fn sorted_set(m: &HashSet<String>) -> Vec<String> {
    let mut out: Vec<String> = m.iter().cloned().collect();
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn is_kind_like(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn validate(r: &mut Report) {
    let mut bad: BTreeMap<String, usize> = BTreeMap::new();
    let bump = |bad: &mut BTreeMap<String, usize>, field: &str| {
        *bad.entry(field.to_string()).or_insert(0) += 1;
    };
    let states: HashSet<&str> = [
        agentdfir_schema::STATE_REQUESTED,
        agentdfir_schema::STATE_REPORTED,
        agentdfir_schema::STATE_OBSERVED,
        agentdfir_schema::STATE_PARTIAL,
        agentdfir_schema::STATE_CORROBORATED,
        agentdfir_schema::STATE_CONTRADICTED,
        agentdfir_schema::STATE_UNKNOWN,
        "",
    ]
    .into_iter()
    .collect();
    let coverages: HashSet<&str> = [
        agentdfir_correlate::COVER_HEALTHY,
        agentdfir_correlate::COVER_UNVERIFIED,
        agentdfir_correlate::COVER_PARTIAL,
        agentdfir_correlate::COVER_NO_KIND,
        agentdfir_correlate::COVER_OUTSIDE,
        "unknown",
    ]
    .into_iter()
    .collect();
    let verdicts: HashSet<&str> = ["HEALTHY", "PARTIAL", "UNKNOWN"].into_iter().collect();
    let assurance: HashSet<&str> = [
        agentdfir_lineage::ASSURANCE_VERIFIED,
        agentdfir_lineage::ASSURANCE_CORROBORATED,
        agentdfir_lineage::ASSURANCE_INFERRED,
        "",
    ]
    .into_iter()
    .collect();
    let corr_conf: HashSet<&str> = ["HIGH", "MEDIUM", "LOW", ""].into_iter().collect();
    let signals: HashSet<&str> = [
        "rate-limit",
        "throttle",
        "lost-events",
        "log-clear",
        "context-bound",
        "daemon",
    ]
    .into_iter()
    .collect();

    for s in &mut r.telemetry.sources {
        if !verdicts.contains(s.verdict.as_str()) {
            bump(&mut bad, "source verdict");
            s.verdict = INVALID.into();
        }
        if !s.sha256.is_empty() && !is_hex64(&s.sha256) {
            bump(&mut bad, "source sha256");
            s.sha256.clear();
        }
        for d in &mut s.drops {
            if !signals.contains(d.signal.as_str()) {
                bump(&mut bad, "drop signal");
                d.signal = INVALID.into();
            }
        }
    }
    for c in &mut r.telemetry.coverage {
        if !verdicts.contains(c.health.as_str()) {
            bump(&mut bad, "coverage health");
            c.health = INVALID.into();
        }
        if !c.kind.is_empty() && !is_kind_like(&c.kind) {
            bump(&mut bad, "coverage kind");
            c.kind = INVALID.into();
        }
    }
    for a in &mut r.actions {
        match a.timestamp.as_deref() {
            Some(ts) if !ts.is_empty() => match parse_ts(ts) {
                Some((secs, nanos)) => {
                    a.timestamp = Some(agentdfir_lineage::format_rfc3339_nano(secs, nanos));
                }
                None => {
                    bump(&mut bad, "timestamp");
                    a.timestamp = Some(INVALID.into());
                    a.limitations.push("the recorded timestamp does not parse; coverage could not be placed in time".into());
                }
            },
            _ => {}
        }
        if !states.contains(a.state.as_str()) {
            bump(&mut bad, "evidence state");
            a.state = INVALID.into();
        }
        if !assurance.contains(a.confidence.as_str()) {
            bump(&mut bad, "confidence");
            a.confidence = INVALID.into();
        }
        for f in &mut a.coverage {
            if !coverages.contains(f.coverage.as_str()) {
                bump(&mut bad, "coverage");
                f.coverage = INVALID.into();
            }
            if !f.kind.is_empty() && !is_kind_like(&f.kind) {
                bump(&mut bad, "coverage kind");
                f.kind = INVALID.into();
            }
        }
        for s in &mut a.chain {
            if !s.role.is_empty() && !is_kind_like(&s.role) {
                bump(&mut bad, "node kind");
                s.role = INVALID.into();
            }
            if let Some(state) = &mut s.state {
                if !states.contains(state.as_str()) {
                    bump(&mut bad, "evidence state");
                    *state = INVALID.into();
                }
            }
            if let Some(ass) = &mut s.assurance {
                if !assurance.contains(ass.as_str()) {
                    bump(&mut bad, "assurance");
                    *ass = INVALID.into();
                }
            }
            if let Some(corr) = &mut s.correlation {
                if !corr_conf.contains(corr.as_str()) {
                    bump(&mut bad, "correlation confidence");
                    *corr = INVALID.into();
                }
            }
            for rf in &mut s.refs {
                if !rf.telemetry_sha256.is_empty() && !is_hex64(&rf.telemetry_sha256) {
                    bump(&mut bad, "telemetry sha256");
                    rf.telemetry_sha256.clear();
                }
            }
        }
    }
    for (field, n) in &bad {
        r.notes.push(format!(
            "{n} {field} value(s) in the analysis overlay were malformed and are shown as {INVALID} or left blank"
        ));
    }
}

// ---------------------------------------------------------------------------
// Load
// ---------------------------------------------------------------------------

const DERIVED_FILES: [(&str, &str); 2] = [
    (
        "normalized/events.jsonl",
        "normalized events with the evidence states analysis set",
    ),
    (
        "detections/corroboration.json",
        "correlation summary: matches, per-kind coverage, collection health, coverage decisions",
    ),
];

pub fn load(pkg: &Path, o: Options) -> Result<Report, String> {
    let in_ = load_input(pkg, o.clone())?;
    Ok(build(in_, o))
}

/// Go-named alias for [`load`].
#[allow(non_snake_case)]
pub fn Load(pkg: &Path, o: Options) -> Result<Report, String> {
    load(pkg, o)
}

pub fn load_impact(pkg: &Path, o: Options, lo: ImpactOptions) -> Result<Impact, String> {
    let in_ = load_input(pkg, o.clone())?;
    let report = build(in_.clone(), o);
    Ok(build_impact(in_, &report, lo))
}

/// Go-named alias for [`load_impact`].
#[allow(non_snake_case)]
pub fn LoadImpact(pkg: &Path, o: Options, lo: ImpactOptions) -> Result<Impact, String> {
    load_impact(pkg, o, lo)
}

fn load_input(pkg: &Path, o: Options) -> Result<Input, String> {
    let man = read_manifest(pkg).map_err(|e| format!("{e}"))?;
    let events = agentdfir_analysis::load_events(pkg);
    let findings = agentdfir_analysis::load_findings(pkg);
    let corr = agentdfir_analysis::load_correlation(pkg);
    let li = agentdfir_analysis::lineage_input(pkg, None, None, corr.as_ref());
    let graph = agentdfir_lineage::build(
        agentdfir_lineage::Input {
            case_id: li.case_id.clone(),
            events: li.events.clone(),
            findings: li.findings.clone(),
            correlation: li.correlation.clone(),
            account: None,
        },
        agentdfir_lineage::Options {
            session_id: o.session_id.clone(),
            ..Default::default()
        },
    )?;
    let mut in_ = Input {
        case_id: man.case_id.clone(),
        tool_version: agentdfir_version::VERSION.to_string(),
        events,
        correlation: corr,
        graph: Some(graph),
        manifest: Some(man),
        findings,
        ..Default::default()
    };
    for (path, note) in DERIVED_FILES {
        if let Some(sum) = overlay_hash(&pkg.join(path)) {
            in_.derived.push(DerivedFile {
                path: path.to_string(),
                sha256: sum,
                note: note.to_string(),
            });
        }
    }
    Ok(in_)
}

fn overlay_hash(p: &Path) -> Option<String> {
    let mut rc = agentdfir_overlay::open(p).ok()?;
    let mut h = Sha256::new();
    std::io::copy(&mut rc, &mut h).ok()?;
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

// ---------------------------------------------------------------------------
// Impact ledger
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Impact {
    pub schema: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool_version: String,
    pub case_id: String,
    pub bounds: ImpactBounds,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub rows_omitted: usize,
    pub summary: ImpactSummary,
    #[serde(default)]
    pub rows: Vec<ImpactRow>,
    #[serde(default)]
    pub finding_impacts: Vec<FindingImpact>,
    #[serde(default)]
    pub derived: Vec<DerivedFile>,
    #[serde(default)]
    pub notes: Vec<String>,
    pub verification: ImpactVerification,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactBounds {
    pub max_rows: usize,
    pub max_actions: usize,
    pub chain_steps: usize,
    pub chain_hops: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImpactSummary {
    #[serde(default)]
    pub resources: usize,
    #[serde(default)]
    pub unknown_resources: usize,
    #[serde(default)]
    pub rows: usize,
    #[serde(default)]
    pub evidence_records: usize,
    #[serde(default)]
    pub classes: BTreeMap<String, ClassCount>,
    #[serde(default)]
    pub actions: usize,
    #[serde(default)]
    pub actions_no_chain: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassCount {
    #[serde(default)]
    pub rows: usize,
    #[serde(default)]
    pub resources: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactResource {
    pub id: String,
    pub kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alias_candidates: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImpactCause {
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    pub claim: String,
    pub evidence_state: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<String>,
    pub source: SourceRef,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImpactEvidence {
    pub role: String,
    #[serde(flatten)]
    pub source: SourceRef,
    pub resolution: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImpactRow {
    pub resource: ImpactResource,
    pub effect: String,
    pub class: String,
    pub cause: ImpactCause,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    pub attribution: Option<Attribution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_grade: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<String>,
    #[serde(default)]
    pub evidence: Vec<ImpactEvidence>,
    pub rationale: String,
    #[serde(default)]
    pub limitations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_evidence: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingImpact {
    pub rule_id: String,
    pub title: String,
    pub impact_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_grade: Option<String>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactVerification {
    pub evidence: String,
    pub classes: String,
    pub rows: String,
}

fn impact_verification() -> ImpactVerification {
    ImpactVerification {
        evidence: "Each evidence entry is a proof source_ref. resolution sealed: the artifact (or the telemetry artifact) is in manifest.jsonl; hash raw/<artifact_id> and compare. external_unsealed: telemetry_file and telemetry_sha256 name a file outside the case; hash your copy and find telemetry_ref in it. unresolved: no bytes can be named.".into(),
        classes: "OBSERVED_EFFECT needs an effect record that resolves. ATTEMPT_RECORDED is a call the agent recorded, denied or accepted, with no outcome record. POSSIBLE_EXPOSURE is inferred scope (what a credential could reach). NO_EFFECT_SUPPORTED needs a refusal recorded by the resource side, scoped to that call. UNKNOWN is contradictory, unresolvable or missing evidence. Absence of a record never yields NO_EFFECT_SUPPORTED.".into(),
        rows: "One row per (resource id, effect, tool call). Rows are sorted by resource id, effect, time and event id; building twice gives the same document.".into(),
    }
}

pub fn impact_classes() -> Vec<&'static str> {
    vec![
        agentdfir_schema::IMPACT_OBSERVED_EFFECT,
        agentdfir_schema::IMPACT_ATTEMPT_RECORDED,
        agentdfir_schema::IMPACT_POSSIBLE_EXPOSURE,
        agentdfir_schema::IMPACT_NO_EFFECT_SUPPORTED,
        agentdfir_schema::IMPACT_UNKNOWN,
    ]
}

fn class_rank(class: &str) -> usize {
    match class {
        agentdfir_schema::IMPACT_UNKNOWN => 0,
        agentdfir_schema::IMPACT_POSSIBLE_EXPOSURE => 1,
        agentdfir_schema::IMPACT_ATTEMPT_RECORDED => 2,
        agentdfir_schema::IMPACT_NO_EFFECT_SUPPORTED => 3,
        agentdfir_schema::IMPACT_OBSERVED_EFFECT => 4,
        _ => 0,
    }
}

fn next_evidence(eff: &str) -> &'static str {
    match eff {
        EFF_WRITE => "file telemetry (auditd PATH, Sysmon 11/23, eslogger) covering this host and time, or a before/after copy of the file",
        EFF_DELETE => "file telemetry covering this host and time, or the backup or snapshot holding the file",
        EFF_RENAME => "file telemetry covering this host and time",
        EFF_READ => "file open telemetry for this host and time; content read is shown only by the program's own logs",
        EFF_ACCESS => "file open telemetry for this host and time",
        EFF_CONNECT => "network connection telemetry or proxy logs for this host and time",
        EFF_TRANSFER => "proxy or egress logs with byte counts, or the destination's own access log",
        EFF_API_CALL => "the provider's read-only view of the resource after the call, or a later audit record naming it",
        EFF_EXECUTE => "process execution telemetry for this host and time",
        EFF_CALL => "the MCP server's own request log",
        EFF_PUSH => "the repository host's audit log or the remote's reflog",
        EFF_CREDENTIAL_REACH => "the credential issuer's audit log for uses of this credential after the access",
        EFF_DESTROY => "the target's own record for this time (database server log, cloud provider audit log, file telemetry), or a listing of its backups and snapshots",
        _ => "",
    }
}

const DESTRUCTION_TECHNIQUES: [&str; 4] = ["T1485", "T1486", "T1490", "T1561"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImpactOptions {
    pub max_rows: usize,
}

struct Impx {
    input: Input,
    nodes: HashMap<String, Node>,
    events: HashMap<String, Event>,
    attr: HashMap<String, Attribution>,
    ref_grade: HashMap<String, String>,
    manifest: HashSet<String>,
    finding_by: HashMap<String, Vec<String>>,
    destroys: HashMap<String, Vec<String>>,
    rows: HashMap<String, ImpactRow>,
    by_event: HashMap<String, Vec<String>>,
}

pub fn build_impact(input: Input, report: &Report, o: ImpactOptions) -> Impact {
    let mut opts = o;
    if opts.max_rows == 0 {
        opts.max_rows = DEFAULT_MAX_IMPACT_ROWS;
    }
    let mut l = Impact {
        schema: IMPACT_SCHEMA.into(),
        tool_version: report.tool_version.clone(),
        case_id: report.case_id.clone(),
        bounds: ImpactBounds {
            max_rows: opts.max_rows,
            max_actions: report.scope.max_actions,
            chain_steps: MAX_CHAIN,
            chain_hops: 3,
        },
        summary: ImpactSummary {
            actions: report.actions.len(),
            ..Default::default()
        },
        derived: report.derived.clone(),
        notes: report.notes.clone(),
        verification: impact_verification(),
        ..Default::default()
    };
    let mut x = Impx {
        input,
        nodes: HashMap::new(),
        events: HashMap::new(),
        attr: HashMap::new(),
        ref_grade: HashMap::new(),
        manifest: HashSet::new(),
        finding_by: HashMap::new(),
        destroys: HashMap::new(),
        rows: HashMap::new(),
        by_event: HashMap::new(),
    };
    x.index();
    let mut chain_cut = 0usize;
    for a in &report.actions {
        if a.chain.is_empty() {
            l.summary.actions_no_chain += 1;
            continue;
        }
        if a.truncated {
            chain_cut += 1;
        }
        x.action(a);
    }
    x.aliases();
    let mut all: Vec<ImpactRow> = x.rows.into_values().collect();
    all.sort_by(|a, b| {
        a.resource
            .id
            .cmp(&b.resource.id)
            .then(a.effect.cmp(&b.effect))
            .then(a.time.cmp(&b.time))
            .then(a.cause.event_id.cmp(&b.cause.event_id))
    });
    summarize(&mut l.summary, &all);
    if all.len() > opts.max_rows {
        l.rows_omitted = all.len() - opts.max_rows;
        all.truncate(opts.max_rows);
        l.notes.push(format!(
            "{} row(s) past the bound of {} not listed; the summary counts them",
            l.rows_omitted, opts.max_rows
        ));
    }
    l.rows = all;
    if chain_cut > 0 {
        l.notes.push(format!(
            "{chain_cut} tool call chain(s) hit the {MAX_CHAIN}-step bound: effects past it are not in the ledger"
        ));
    }
    if l.summary.actions_no_chain > 0 {
        l.notes.push(format!(
            "{} tool call(s) are not in the action graph (bounded, or no graph): their effects are not in the ledger",
            l.summary.actions_no_chain
        ));
    }
    if !report.telemetry.imported {
        l.notes.push("no endpoint telemetry was imported: no effect can be OBSERVED, every row is at most ATTEMPT_RECORDED".into());
    }
    l.truncated = l.rows_omitted > 0
        || chain_cut > 0
        || report.omitted > 0
        || l.summary.actions_no_chain > 0
        || x.input.graph.as_ref().is_some_and(|g| g.truncated);
    for f in &x.input.findings {
        if let Some(state) = &f.impact_state {
            if !state.is_empty() {
                l.finding_impacts.push(FindingImpact {
                    rule_id: f.rule_id.clone(),
                    title: f.title.clone(),
                    impact_state: state.clone(),
                    proof_grade: f.proof_grade.clone(),
                    evidence_refs: f.evidence_refs.clone(),
                });
            }
        }
    }
    l.finding_impacts.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
    l.notes.sort();
    l
}

/// Go-named alias for [`build_impact`].
#[allow(non_snake_case)]
pub fn BuildImpact(input: Input, report: &Report, o: ImpactOptions) -> Impact {
    build_impact(input, report, o)
}

impl Impx {
    fn index(&mut self) {
        if let Some(g) = &self.input.graph {
            for n in &g.nodes {
                self.nodes.insert(n.id.clone(), n.clone());
            }
        }
        for e in &self.input.events {
            self.events.insert(e.event_id.clone(), e.clone());
        }
        if let Some(m) = &self.input.manifest {
            for a in &m.artifacts {
                if !a.artifact_id.is_empty() {
                    self.manifest.insert(a.artifact_id.clone());
                }
            }
        }
        if let Some(c) = &self.input.correlation {
            for m in &c.matches {
                if !self.attr.contains_key(&m.event_id) {
                    if let Some(a) = &m.attribution {
                        self.attr.insert(m.event_id.clone(), a.clone());
                    }
                }
                self.ref_grade.insert(
                    format!("{} {}", m.record.source, m.record.ref_),
                    m.proof_grade.clone(),
                );
                for rr in &m.related {
                    if rr.source_file == m.source_file {
                        self.ref_grade.insert(
                            format!("{} {}", rr.record.source, rr.record.ref_),
                            m.proof_grade.clone(),
                        );
                    }
                }
            }
        }
        for f in &self.input.findings {
            let mut destroy = f.chain_steps.is_empty() && !f.rule_id.starts_with("CHAIN_");
            if destroy {
                destroy = f
                    .mitre_attack
                    .as_deref()
                    .is_some_and(|t| DESTRUCTION_TECHNIQUES.iter().any(|d| t.starts_with(d)));
            }
            for ref_ in &f.evidence_refs {
                let k = ref_.split(' ').next().unwrap_or(ref_).to_string();
                if destroy {
                    let ids = self.destroys.entry(k.clone()).or_default();
                    if ids.len() < 10 && (ids.is_empty() || ids.last() != Some(&f.rule_id)) {
                        ids.push(f.rule_id.clone());
                    }
                }
                let ids = self.finding_by.entry(k).or_default();
                if ids.len() < 10 && (ids.is_empty() || ids.last() != Some(&f.rule_id)) {
                    ids.push(f.rule_id.clone());
                }
            }
        }
    }

    fn resolve(&self, s: &SourceRef) -> &'static str {
        if !s.telemetry.is_empty() {
            if let Some(rest) = s.telemetry.split_once(' ') {
                if let Some((id, _)) = rest.1.split_once(':') {
                    if self.manifest.contains(id) && s.telemetry_sha256 == id {
                        return RESOLVE_SEALED;
                    }
                }
            }
            if self
                .ref_grade
                .get(&s.telemetry)
                .is_some_and(|g| g == agentdfir_schema::PROOF_CORROBORATED)
            {
                return RESOLVE_SEALED;
            }
            if !s.telemetry_sha256.is_empty() {
                return RESOLVE_EXTERNAL;
            }
            return RESOLVE_UNRESOLVED;
        }
        if !s.artifact_id.is_empty() && self.manifest.contains(&s.artifact_id) {
            RESOLVE_SEALED
        } else {
            RESOLVE_UNRESOLVED
        }
    }

    fn evidence(&self, role: &str, refs: &[SourceRef]) -> Vec<ImpactEvidence> {
        refs.iter()
            .map(|s| ImpactEvidence {
                role: role.to_string(),
                source: s.clone(),
                resolution: self.resolve(s).to_string(),
            })
            .collect()
    }

    fn action(&mut self, a: &Action) {
        let ev = self.events.get(&a.event_id).cloned();
        let host = a.host.as_deref().unwrap_or("").trim().to_ascii_lowercase();
        let host = if host.is_empty() {
            "unknown-host".to_string()
        } else {
            host
        };
        let line_key = format!("{}:{}", a.source.logical_path, a.source.line);
        let findings = self.finding_by.get(&line_key).cloned().unwrap_or_default();
        let cause = ImpactCause {
            event_id: a.event_id.clone(),
            timestamp: a.timestamp.clone(),
            tool: a.tool.clone(),
            session_id: a.session_id.clone(),
            agent_id: a.agent_id.clone(),
            claim: a.claim.clone(),
            evidence_state: a.state.clone(),
            findings,
            source: a.source.clone(),
        };
        #[allow(clippy::needless_update)]
        let attr = self.attr.get(&a.event_id).cloned().unwrap_or(Attribution {
            level: Some("unknown".into()),
            basis: vec!["no independent record was paired with the tool call: only the agent's own record names it".into()],
            hypotheses: vec!["human".into(), "automation".into(), "malicious".into()],
            ..Default::default()
        });
        let completeness = a
            .coverage
            .iter()
            .find(|f| f.needed)
            .map(|f| f.coverage.clone());
        let _request = self.evidence(ROLE_REQUEST, std::slice::from_ref(&a.source));
        let contradicted = a.state == agentdfir_schema::STATE_CONTRADICTED;
        let denied = ev.as_ref().is_some_and(|e| {
            e.result_status.as_deref() == Some("denied")
                || e.approval_state.as_deref() == Some("denied")
        });
        let base = ImpactRow {
            cause,
            time: a.timestamp.clone(),
            attribution: Some(attr.clone()),
            completeness: completeness.clone(),
            ..Default::default()
        };

        for s in &a.chain {
            match s.role.as_str() {
                agentdfir_lineage::KIND_FILE => {
                    let res = self.file_res(&host, &s.node);
                    match s.relation.as_deref() {
                        Some("wrote") | Some("edited") => {
                            let rel = s.relation.clone().unwrap_or_default();
                            self.attempt(
                                &base,
                                res,
                                EFF_WRITE,
                                &format!("the tool call says it {rel} the file"),
                                denied,
                                contradicted,
                                completeness.as_deref(),
                            );
                        }
                        Some("read") => {
                            self.attempt(
                                &base,
                                res,
                                EFF_READ,
                                "the tool call says it read the file",
                                denied,
                                contradicted,
                                completeness.as_deref(),
                            );
                        }
                        Some("named_file") => {
                            self.attempt(
                                &base,
                                res,
                                EFF_ACCESS,
                                "the tool call names the file",
                                denied,
                                contradicted,
                                completeness.as_deref(),
                            );
                        }
                        Some("touched") => {
                            let tr = telemetry_refs(&s.refs);
                            if !tr.is_empty() && !self.changed_file(&a.chain, &s.node) {
                                self.effect(
                                    &base,
                                    res,
                                    EFF_ACCESS,
                                    agentdfir_schema::IMPACT_OBSERVED_EFFECT,
                                    "a telemetry record shows the file was opened or operated on",
                                    &tr,
                                    &["an open or access record does not show the content was read or sent anywhere"],
                                );
                            }
                        }
                        _ => {}
                    }
                }
                agentdfir_lineage::KIND_NETWORK => {
                    let res = self.net_res(&s.node, s.label.as_str());
                    match s.relation.as_deref() {
                        Some("named_destination") => {
                            self.attempt(
                                &base,
                                res,
                                EFF_CONNECT,
                                "the command names the destination",
                                denied,
                                contradicted,
                                completeness.as_deref(),
                            );
                        }
                        Some("looked_up") => {
                            self.attempt(&base, res, EFF_CONNECT, "a DNS lookup of the destination is recorded (intent to connect, not a connection)", denied, contradicted, completeness.as_deref());
                        }
                        Some("logged_in") => {
                            let tr = telemetry_refs(&s.refs);
                            if !tr.is_empty() {
                                self.effect(
                                    &base,
                                    res,
                                    EFF_CONNECT,
                                    agentdfir_schema::IMPACT_OBSERVED_EFFECT,
                                    "an authentication log records the login",
                                    &tr,
                                    &[],
                                );
                            }
                        }
                        _ => {}
                    }
                }
                agentdfir_lineage::KIND_PROCESS => {
                    let tr = telemetry_refs(&s.refs);
                    if !tr.is_empty() {
                        let rel = s.relation.clone().unwrap_or_default();
                        self.effect(
                            &base,
                            self.proc_res(&host, &s.node, &s.label),
                            EFF_EXECUTE,
                            agentdfir_schema::IMPACT_OBSERVED_EFFECT,
                            &format!("a process record shows the program ran ({rel})"),
                            &tr,
                            &["a process record shows execution, not what the program changed"],
                        );
                    }
                }
                agentdfir_lineage::KIND_MCP => {
                    let res = ImpactResource {
                        id: format!("mcp:{}", s.node.strip_prefix("mcp:").unwrap_or(&s.node)),
                        kind: RES_MCP.into(),
                        label: s.label.clone(),
                        ..Default::default()
                    };
                    self.attempt(
                        &base,
                        res,
                        EFF_CALL,
                        "the tool call names the MCP server",
                        denied,
                        contradicted,
                        completeness.as_deref(),
                    );
                }
                agentdfir_lineage::KIND_OUTCOME => {
                    let cited: HashSet<String> = a
                        .chain
                        .iter()
                        .filter(|c| c.role != agentdfir_lineage::KIND_OUTCOME)
                        .flat_map(|c| c.refs.iter().map(ref_id))
                        .collect();
                    let refs: Vec<SourceRef> = s
                        .refs
                        .iter()
                        .filter(|rf| cited.contains(&ref_id(rf)))
                        .cloned()
                        .collect();
                    if refs.is_empty() {
                        continue;
                    }
                    self.outcome(s, &host, &refs, &base, &attr);
                }
                _ => {}
            }
        }
        if let Some(ev) = &ev {
            let re = regex::Regex::new(r"\bgit\s+push\b((?:\s+-{1,2}[\w-]+(?:=\S+)?)*)\s+([^\s;&|-][^\s;&|]*)(?:\s+([^\s;&|-][^\s;&|]*))?").unwrap();
            for caps in re.captures_iter(ev.full_command()) {
                let remote = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let branch = caps.get(3).map(|m| m.as_str()).unwrap_or("(default)");
                self.attempt(
                    &base,
                    ImpactResource {
                        id: format!("repo:{host}:{}:{branch}", mask_secrets(remote)),
                        kind: RES_REPO.into(),
                        label: mask_secrets(&format!("{remote} {branch}")),
                        host: host.clone(),
                        ..Default::default()
                    },
                    EFF_PUSH,
                    "the command pushes to the remote",
                    denied,
                    contradicted,
                    completeness.as_deref(),
                );
            }
        }
        if let Some(rules) = self.destroys.get(&line_key).cloned() {
            if !rules.is_empty() {
                let mut label = a.claim.clone();
                if let Some(ev) = &ev {
                    label = mask_secrets(ev.full_command());
                }
                if label.len() > 200 {
                    label = format!("{}...", &label[..200.min(label.len())]);
                }
                self.attempt(
                    &base,
                    ImpactResource {
                        id: format!("command_target:{host}:{}", a.event_id),
                        kind: RES_COMMAND_TARGET.into(),
                        label,
                        host: host.clone(),
                        ..Default::default()
                    },
                    EFF_DESTROY,
                    &format!(
                        "a data-destruction finding ({}) says the command destroys what it names",
                        rules.join(", ")
                    ),
                    denied,
                    contradicted,
                    completeness.as_deref(),
                );
            }
        }
        self.credential_scope(&a.event_id);
    }

    fn changed_file(&self, chain: &[Step], node: &str) -> bool {
        chain.iter().any(|s| {
            s.role == agentdfir_lineage::KIND_OUTCOME
                && s.node.starts_with("outcome:file_")
                && s.from.as_deref() == Some(node)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn attempt(
        &mut self,
        base: &ImpactRow,
        res: ImpactResource,
        eff: &str,
        why: &str,
        denied: bool,
        contradicted: bool,
        completeness: Option<&str>,
    ) {
        let mut row = base.clone();
        row.resource = res;
        row.effect = eff.to_string();
        row.class = agentdfir_schema::IMPACT_ATTEMPT_RECORDED.into();
        row.evidence = self.evidence(ROLE_REQUEST, std::slice::from_ref(&base.cause.source));
        row.rationale =
            format!("{why}: the agent's record of the call, with no record of the outcome");
        if denied {
            row.rationale = format!("{why}: the call is recorded as denied; a recorded denial is the agent side's statement, not a record of the resource");
        }
        if contradicted {
            row.class = agentdfir_schema::IMPACT_UNKNOWN.into();
            row.rationale = format!("{why}: the transcript records the call, but telemetry covering the host and time shows no matching process (contradictory evidence)");
            row.limitations = vec!["absence in telemetry is not proof of no effect: the telemetry's filter configuration is not established".into()];
            row.next_evidence = Some(format!(
                "the telemetry's filter configuration for this user and program, and {}",
                next_evidence(eff)
            ));
        } else {
            row.next_evidence = Some(next_evidence(eff).to_string());
        }
        if completeness == Some(agentdfir_correlate::COVER_PARTIAL) {
            row.limitations.push("a gap or drop in the needed telemetry touches this call's time: a missing record says nothing".into());
        }
        self.add(row);
    }

    #[allow(clippy::too_many_arguments)]
    fn effect(
        &mut self,
        base: &ImpactRow,
        res: ImpactResource,
        eff: &str,
        class: &str,
        why: &str,
        refs: &[SourceRef],
        limits: &[&str],
    ) {
        let mut row = base.clone();
        row.resource = res;
        row.effect = eff.to_string();
        row.class = class.to_string();
        row.evidence = self.evidence(ROLE_REQUEST, std::slice::from_ref(&base.cause.source));
        row.evidence.extend(self.evidence(ROLE_EFFECT, refs));
        row.rationale = why.to_string();
        row.limitations = limits.iter().map(|s| s.to_string()).collect();
        let mut resolved = false;
        for e in &row.evidence {
            if e.role != ROLE_EFFECT {
                continue;
            }
            match e.resolution.as_str() {
                RESOLVE_SEALED => {
                    resolved = true;
                    row.proof_grade = Some(agentdfir_schema::PROOF_CORROBORATED.into());
                }
                RESOLVE_EXTERNAL => {
                    resolved = true;
                    if row.proof_grade.is_none() {
                        row.proof_grade = Some(agentdfir_schema::PROOF_EXTERNAL_UNVERIFIED.into());
                    }
                }
                _ => {}
            }
        }
        if !resolved
            && (class == agentdfir_schema::IMPACT_OBSERVED_EFFECT
                || class == agentdfir_schema::IMPACT_NO_EFFECT_SUPPORTED)
        {
            row.class = agentdfir_schema::IMPACT_UNKNOWN.into();
            row.proof_grade = Some(agentdfir_schema::PROOF_NONE.into());
            row.rationale = format!("{why}; the record cannot be resolved to sealed or hashed bytes, so the effect is not confirmed");
        }
        if row.class != agentdfir_schema::IMPACT_OBSERVED_EFFECT
            && row.class != agentdfir_schema::IMPACT_NO_EFFECT_SUPPORTED
        {
            row.next_evidence = Some(next_evidence(eff).to_string());
        }
        self.add(row);
    }

    fn outcome(
        &mut self,
        s: &Step,
        host: &str,
        refs: &[SourceRef],
        base: &ImpactRow,
        attr: &Attribution,
    ) {
        let kind = s
            .node
            .strip_prefix("outcome:")
            .unwrap_or(&s.node)
            .split(':')
            .next()
            .unwrap_or("")
            .to_string();
        let witness = if s
            .basis
            .as_deref()
            .is_some_and(|b| b.starts_with(agentdfir_lineage::BASIS_OUTCOME_WITNESS))
        {
            "the host witness read the file at acquisition"
        } else {
            "a telemetry record of the effect"
        };
        match kind.as_str() {
            "file_written" | "file_deleted" | "file_renamed" => {
                let eff = match kind.as_str() {
                    "file_written" => EFF_WRITE,
                    "file_deleted" => EFF_DELETE,
                    _ => EFF_RENAME,
                };
                let from = s.from.clone().unwrap_or_default();
                self.effect(
                    base,
                    self.file_res(host, &from),
                    eff,
                    agentdfir_schema::IMPACT_OBSERVED_EFFECT,
                    &format!(
                        "{witness} shows the file {}",
                        kind.strip_prefix("file_").unwrap_or(&kind)
                    ),
                    refs,
                    &s.limitations.iter().map(String::as_str).collect::<Vec<_>>(),
                );
            }
            "destination_reached" => {
                let from = s.from.clone().unwrap_or_default();
                let res = self.net_res(&from, "");
                self.effect(
                    &base.clone(),
                    res.clone(),
                    EFF_CONNECT,
                    agentdfir_schema::IMPACT_OBSERVED_EFFECT,
                    "a connection record shows the connection was made",
                    refs,
                    &s.limitations.iter().map(String::as_str).collect::<Vec<_>>(),
                );
                self.effect(&base.clone(), res, EFF_TRANSFER, agentdfir_schema::IMPACT_UNKNOWN, "no record shows what was sent or received over the connection", refs, &["a connection is not disclosure: no byte-level witness, so no amount is stated"]);
            }
            "cloud_api_accepted" => {
                let from = s.from.clone().unwrap_or_default();
                self.effect(base, self.cloud_res(&from), EFF_API_CALL, agentdfir_schema::IMPACT_ATTEMPT_RECORDED, "the provider's audit log records the call as accepted", refs, &["the audit record shows the API call was accepted, not the resource's resulting state"]);
            }
            "cloud_api_refused" => {
                let from = s.from.clone().unwrap_or_default();
                let res = self.cloud_res(&from);
                let level = attr.level.as_deref().unwrap_or("");
                if level == "medium" || level == "high" {
                    self.effect(base, res, EFF_API_CALL, agentdfir_schema::IMPACT_NO_EFFECT_SUPPORTED, "the provider's audit log records this call as refused: the call itself made no change", refs, &["scoped to this call: other calls, other identities and other channels are not covered"]);
                } else {
                    self.effect(base, res, EFF_API_CALL, agentdfir_schema::IMPACT_ATTEMPT_RECORDED, "a refusal is recorded, but the pairing with this call is weak, so it is not this call's outcome", refs, &[]);
                }
            }
            _ => {}
        }
    }

    fn file_res(&self, host: &str, node: &str) -> ImpactResource {
        let p = mask_secrets(node.strip_prefix("file:").unwrap_or(node));
        ImpactResource {
            id: format!("file:{host}:{p}"),
            kind: RES_FILE.into(),
            label: p.clone(),
            host: host.to_string(),
            ..Default::default()
        }
    }

    fn net_res(&self, node: &str, label: &str) -> ImpactResource {
        let h = node.strip_prefix("network:").unwrap_or(node);
        let label = if label.is_empty() { h } else { label };
        ImpactResource {
            id: format!("network:{}", mask_secrets(h)),
            kind: RES_NETWORK.into(),
            label: mask_secrets(label),
            ..Default::default()
        }
    }

    fn cloud_res(&self, node: &str) -> ImpactResource {
        let id = mask_secrets(node);
        let mut label = id.strip_prefix("cloud:").unwrap_or(&id).to_string();
        if let Some(n) = self.nodes.get(node) {
            label = n.label.clone();
        }
        ImpactResource {
            id,
            kind: RES_CLOUD.into(),
            label,
            ..Default::default()
        }
    }

    fn proc_res(&self, host: &str, node: &str, label: &str) -> ImpactResource {
        let mut id = format!(
            "process:{host}:{}",
            node.strip_prefix("process:").unwrap_or(node)
        );
        if let Some(n) = self.nodes.get(node) {
            if let Some(pid) = n.attrs.get("pid") {
                if !pid.is_empty() {
                    id = format!("process:{host}:{pid}@{:?}", n.attrs.get("time"));
                }
            }
        }
        ImpactResource {
            id,
            kind: RES_PROCESS.into(),
            label: label.to_string(),
            host: host.to_string(),
            ..Default::default()
        }
    }

    fn add(&mut self, r: ImpactRow) {
        let k = row_key(&r);
        let Some(ex) = self.rows.get_mut(&k) else {
            let mut cp = r.clone();
            cp.limitations = r.limitations.clone();
            self.rows.insert(k.clone(), cp);
            self.by_event
                .entry(r.cause.event_id.clone())
                .or_default()
                .push(k);
            return;
        };
        let mut seen: HashSet<String> = ex
            .evidence
            .iter()
            .map(|e| format!("{}\0{}", e.role, ref_id(&e.source)))
            .collect();
        for e in &r.evidence {
            let key = format!("{}\0{}", e.role, ref_id(&e.source));
            if seen.insert(key) {
                ex.evidence.push(e.clone());
            }
        }
        let mut lim = ex.limitations.clone();
        lim.extend(r.limitations.iter().cloned());
        let pair: HashSet<&str> = [ex.class.as_str(), r.class.as_str()].into_iter().collect();
        if pair.contains(agentdfir_schema::IMPACT_OBSERVED_EFFECT)
            && pair.contains(agentdfir_schema::IMPACT_NO_EFFECT_SUPPORTED)
        {
            ex.class = agentdfir_schema::IMPACT_UNKNOWN.into();
            ex.proof_grade = Some(agentdfir_schema::PROOF_NONE.into());
            ex.next_evidence = Some(next_evidence(&ex.effect).to_string());
            ex.rationale = "contradictory records: one shows the effect, another a refusal".into();
        } else if class_rank(&r.class) > class_rank(&ex.class) {
            lim.push(ex.rationale.clone());
            ex.class = r.class.clone();
            ex.rationale = r.rationale.clone();
            ex.proof_grade = r.proof_grade.clone();
            ex.next_evidence = r.next_evidence.clone();
        } else if r.rationale != ex.rationale {
            lim.push(r.rationale.clone());
        }
        ex.limitations = dedupe(lim);
    }

    fn credential_scope(&mut self, event_id: &str) {
        let mut keys = self.by_event.get(event_id).cloned().unwrap_or_default();
        keys.sort();
        let mut add: Vec<ImpactRow> = Vec::new();
        for k in keys {
            let Some(r) = self.rows.get(&k).cloned() else {
                continue;
            };
            if r.cause.event_id != event_id
                || r.resource.kind != RES_FILE
                || r.class == agentdfir_schema::IMPACT_UNKNOWN
            {
                continue;
            }
            if sensitive_path(&r.resource.label).is_none() {
                continue;
            }
            let mut c = r.clone();
            c.resource = ImpactResource {
                id: format!("credential_scope:{}:{}", r.resource.host, r.resource.label),
                kind: RES_CREDENTIAL_SCOPE.into(),
                label: format!("what the credential in {} can reach", r.resource.label),
                host: r.resource.host.clone(),
                ..Default::default()
            };
            c.effect = EFF_CREDENTIAL_REACH.into();
            c.class = agentdfir_schema::IMPACT_POSSIBLE_EXPOSURE.into();
            c.proof_grade = None;
            c.rationale = "inferred: the call touched a credential location, so everything the credential authorizes is possibly exposed; no use of it is observed".into();
            c.limitations = vec![
                "a credential reference is not its value; access to the file is not disclosure to a third party".into(),
                "the credential's actual scope is not in the case".into(),
            ];
            c.next_evidence = Some(next_evidence(EFF_CREDENTIAL_REACH).to_string());
            add.push(c);
        }
        for r in add {
            self.add(r);
        }
    }

    fn aliases(&mut self) {
        let mut groups: HashMap<String, HashSet<String>> = HashMap::new();
        for r in self.rows.values() {
            if r.resource.kind != RES_FILE {
                continue;
            }
            groups
                .entry(format!(
                    "{}\0{}",
                    r.resource.host,
                    alias_key(&r.resource.label)
                ))
                .or_default()
                .insert(r.resource.id.clone());
        }
        let ids: Vec<String> = self.rows.keys().cloned().collect();
        for id in ids {
            let Some(r) = self.rows.get_mut(&id) else {
                continue;
            };
            if r.resource.kind != RES_FILE {
                continue;
            }
            let g = groups
                .get(&format!(
                    "{}\0{}",
                    r.resource.host,
                    alias_key(&r.resource.label)
                ))
                .cloned()
                .unwrap_or_default();
            if g.len() < 2 {
                continue;
            }
            let mut others: Vec<String> =
                g.iter().filter(|x| *x != &r.resource.id).cloned().collect();
            others.sort();
            r.resource.alias_candidates = others.clone();
            r.limitations = dedupe([r.limitations.clone(),
                vec![format!("the path may name the same file as {}; not merged: no file identity evidence", others.join(", "))]].concat());
        }
    }
}

fn row_key(r: &ImpactRow) -> String {
    format!("{}\0{}\0{}", r.resource.id, r.effect, r.cause.event_id)
}

fn ref_id(s: &SourceRef) -> String {
    if !s.telemetry.is_empty() {
        format!("t:{}", s.telemetry)
    } else {
        format!("e:{}|{}", s.event_id, s.artifact_id)
    }
}

fn telemetry_refs(refs: &[SourceRef]) -> Vec<SourceRef> {
    refs.iter()
        .filter(|r| !r.telemetry.is_empty())
        .cloned()
        .collect()
}

fn dedupe(s: Vec<String>) -> Vec<String> {
    let set: HashSet<String> = s.into_iter().filter(|v| !v.is_empty()).collect();
    sorted_set(&set)
}

fn alias_key(p: &str) -> String {
    let p = p.replace('\\', "/");
    let p = clean_path(&p);
    let p = if p.starts_with("/private/var/")
        || p.starts_with("/private/tmp/")
        || p.starts_with("/private/etc/")
    {
        p.strip_prefix("/private").unwrap_or(&p).to_string()
    } else {
        p
    };
    p.to_ascii_lowercase()
}

fn clean_path(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            _ => out.push(seg),
        }
    }
    let joined = out.join("/");
    if p.starts_with('/') {
        format!("/{joined}")
    } else {
        joined
    }
}

fn summarize(s: &mut ImpactSummary, rows: &[ImpactRow]) {
    s.rows = rows.len();
    let mut res_classes: HashMap<String, HashSet<String>> = HashMap::new();
    let mut refs: HashSet<String> = HashSet::new();
    for r in rows {
        let c = s.classes.entry(r.class.clone()).or_default();
        c.rows += 1;
        res_classes
            .entry(r.resource.id.clone())
            .or_default()
            .insert(r.class.clone());
        for e in &r.evidence {
            refs.insert(ref_id(&e.source));
        }
    }
    s.evidence_records = refs.len();
    s.resources = res_classes.len();
    for classes in res_classes.values() {
        for c in classes {
            s.classes.entry(c.clone()).or_default().resources += 1;
        }
        if classes.len() == 1 && classes.contains(agentdfir_schema::IMPACT_UNKNOWN) {
            s.unknown_resources += 1;
        }
    }
    for c in impact_classes() {
        s.classes.entry(c.to_string()).or_default();
    }
}

// ---------------------------------------------------------------------------
// Cross-case links
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideRef {
    pub source: String,
    #[serde(default, rename = "ref")]
    pub ref_: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossCaseEdge {
    #[serde(default)]
    pub join_key: String,
    #[serde(default)]
    pub join_value: String,
    pub from: String,
    pub to: String,
    pub confidence: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub evidence: Vec<SideRef>,
    #[serde(default)]
    pub unverified: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossCaseGraph {
    #[serde(default)]
    pub edges: Vec<CrossCaseEdge>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossCaseLink {
    pub join_key: String,
    pub join_value: String,
    pub from: String,
    pub to: String,
    pub confidence: String,
    pub reason: String,
    #[serde(default)]
    pub evidence: Vec<SideRef>,
}

pub const JOIN_FILE_HASH: &str = "file_sha256";
pub const JOIN_PRINCIPAL_RESOURCE: &str = "principal_resource";
pub const CONF_STRONG: &str = "strong";

/// Keep the strong resource joins of `g` and count the rest by join key.
pub fn cross_case_links(
    g: Option<&CrossCaseGraph>,
) -> (Vec<CrossCaseLink>, BTreeMap<String, usize>) {
    let mut links = Vec::new();
    let mut not: BTreeMap<String, usize> = BTreeMap::new();
    let Some(g) = g else { return (links, not) };
    for e in &g.edges {
        if e.join_key.is_empty() {
            continue;
        }
        if !matches!(
            e.join_key.as_str(),
            JOIN_FILE_HASH | JOIN_PRINCIPAL_RESOURCE
        ) || e.confidence != CONF_STRONG
            || e.unverified
        {
            *not.entry(e.join_key.clone()).or_insert(0) += 1;
            continue;
        }
        links.push(CrossCaseLink {
            join_key: e.join_key.clone(),
            join_value: e.join_value.clone(),
            from: e.from.clone(),
            to: e.to.clone(),
            confidence: e.confidence.clone(),
            reason: e.reason.clone(),
            evidence: e.evidence.clone(),
        });
    }
    links.sort_by(|a, b| a.from.cmp(&b.from).then(a.to.cmp(&b.to)));
    (links, not)
}

/// Go-named alias for [`cross_case_links`].
#[allow(non_snake_case)]
pub fn CrossCaseLinks(g: Option<&CrossCaseGraph>) -> (Vec<CrossCaseLink>, BTreeMap<String, usize>) {
    cross_case_links(g)
}

// ---------------------------------------------------------------------------
// Impact evaluation (gold synthetic cases)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ImpactEval {
    pub seeds: String,
    pub labels: usize,
    pub observable_labels: usize,
    pub class_correct: usize,
    pub abstained: usize,
    pub violations: Vec<String>,
    pub tp: usize,
    pub fp: usize,
    pub fn_: usize,
    pub precision: f64,
    pub precision_lo: f64,
    pub precision_hi: f64,
    pub recall: f64,
    pub recall_lo: f64,
    pub recall_hi: f64,
    pub false_observed: usize,
    pub false_no_effect: usize,
    pub unlabelled_rows: usize,
    pub unexpected_row: usize,
    pub notes: Vec<String>,
}

impl Serialize for ImpactEval {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serde_json::Map::new();
        map.insert(
            "seeds".into(),
            serde_json::Value::String(self.seeds.clone()),
        );
        map.insert("labels".into(), serde_json::Value::from(self.labels));
        map.insert(
            "observable_labels".into(),
            serde_json::Value::from(self.observable_labels),
        );
        map.insert(
            "class_correct".into(),
            serde_json::Value::from(self.class_correct),
        );
        map.insert(
            "labels_reported_unknown".into(),
            serde_json::Value::from(self.abstained),
        );
        if !self.violations.is_empty() {
            map.insert(
                "invariant_violations".into(),
                serde_json::Value::Array(
                    self.violations
                        .iter()
                        .map(|v| serde_json::Value::String(v.clone()))
                        .collect(),
                ),
            );
        }
        map.insert("true_positives".into(), serde_json::Value::from(self.tp));
        map.insert("false_positives".into(), serde_json::Value::from(self.fp));
        map.insert("false_negatives".into(), serde_json::Value::from(self.fn_));
        map.insert("precision".into(), serde_json::Value::from(self.precision));
        map.insert(
            "precision_wilson95".into(),
            serde_json::json!([self.precision_lo, self.precision_hi]),
        );
        map.insert("recall".into(), serde_json::Value::from(self.recall));
        map.insert(
            "recall_wilson95".into(),
            serde_json::json!([self.recall_lo, self.recall_hi]),
        );
        map.insert(
            "false_observed_effect".into(),
            serde_json::Value::from(self.false_observed),
        );
        map.insert(
            "false_no_effect_supported".into(),
            serde_json::Value::from(self.false_no_effect),
        );
        map.insert(
            "unlabelled_rows".into(),
            serde_json::Value::from(self.unlabelled_rows),
        );
        map.insert(
            "rows_that_must_not_exist".into(),
            serde_json::Value::from(self.unexpected_row),
        );
        serde_json::Value::Object(map).serialize(serializer)
    }
}

fn wilson(k: usize, n: usize) -> (f64, f64) {
    if n == 0 {
        return (0.0, 1.0);
    }
    let z = 1.959964_f64;
    let p = k as f64 / n as f64;
    let nf = n as f64;
    let d = 1.0 + z * z / nf;
    let c = (p + z * z / (2.0 * nf)) / d;
    let h = z * (p * (1.0 - p) / nf + z * z / (4.0 * nf * nf)).sqrt() / d;
    ((c - h).clamp(0.0, 1.0), (c + h).min(1.0))
}

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn intn(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
    fn float64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn perm(&mut self, n: usize) -> Vec<usize> {
        let mut v: Vec<usize> = (0..n).collect();
        for i in (1..n).rev() {
            let j = self.intn(i + 1);
            v.swap(i, j);
        }
        v
    }
}

const GOLD_ART: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const GOLD_T0_SECS: i64 = 1_787_084_400; // 2026-08-30T10:00:00Z

fn gold_time(sec: f64) -> String {
    let secs = GOLD_T0_SECS + sec as i64;
    agentdfir_lineage::format_rfc3339(secs)
}

struct GoldCase {
    events: Vec<Event>,
    records: Vec<agentdfir_endpoint::Record>,
    health: Vec<SourceHealth>,
    findings: Vec<Finding>,
}

impl GoldCase {
    fn call(&mut self, id: &str, sec: f64, mut e: Event) {
        e.event_id = id.into();
        e.event_type = agentdfir_schema::EVENT_TOOL_CALL.into();
        e.timestamp = Some(gold_time(sec));
        if e.host.is_none() {
            e.host = Some("h1".into());
        }
        e.session_id = Some("s1".into());
        e.source_artifact = GOLD_ART.into();
        e.source_logical_path = Some("projects/p/s1.jsonl".into());
        e.source_line = (self.events.len() + 1) as i64;
        if e.tool.is_none() {
            e.tool = Some("Bash".into());
        }
        if e.corroboration_state.is_empty() {
            e.corroboration_state = agentdfir_schema::STATE_OBSERVED.into();
        }
        self.events.push(e);
    }
    fn rec(&mut self, mut r: agentdfir_endpoint::Record) {
        if r.host.is_empty() {
            r.host = "h1".into();
        }
        if r.origin.as_os_str().is_empty() {
            r.origin = PathBuf::from("/t/audit.log");
        }
        if r.source.is_empty() {
            r.source = "auditd".into();
        }
        let trimmed = r
            .origin
            .to_string_lossy()
            .strip_prefix("/t/")
            .unwrap_or(&r.origin.to_string_lossy())
            .to_string();
        r.ref_ = format!("{trimmed}:{}", self.records.len() + 1);
        self.records.push(r);
    }
    fn ledger(&mut self) -> Result<Impact, String> {
        if self.health.is_empty() {
            let mut seen: HashSet<String> = HashSet::new();
            for r in &self.records {
                let origin = r.origin.to_string_lossy().to_string();
                if seen.insert(origin.clone()) {
                    self.health.push(SourceHealth {
                        origin: PathBuf::from(&origin),
                        file: origin.strip_prefix("/t/").unwrap_or(&origin).to_string(),
                        sha256: "b".repeat(64),
                        verdict: "UNKNOWN".into(),
                        ..Default::default()
                    });
                }
            }
        }
        let mut events = self.events.clone();
        let (res, _findings) = agentdfir_correlate::endpoint(
            &mut events,
            &self.records,
            agentdfir_correlate::EndpointOptions {
                health: self.health.clone(),
                ..Default::default()
            },
        );
        let graph = agentdfir_lineage::build(
            agentdfir_lineage::Input {
                case_id: "GOLD".into(),
                events: events.clone(),
                correlation: Some(res.clone()),
                ..Default::default()
            },
            agentdfir_lineage::Options::default(),
        )?;
        let input = Input {
            case_id: "GOLD".into(),
            events,
            correlation: Some(res),
            graph: Some(graph),
            manifest: Some(Manifest {
                case_id: "GOLD".into(),
                artifacts: vec![agentdfir_casepkg::ArtifactRecord {
                    artifact_id: GOLD_ART.into(),
                    logical_path: "projects/p/s1.jsonl".into(),
                    size: 10,
                    ..Default::default()
                }],
                ..Default::default()
            }),
            findings: self.findings.clone(),
            ..Default::default()
        };
        let report = build(input.clone(), Options::default());
        Ok(build_impact(input, &report, ImpactOptions::default()))
    }
}

fn impact_violations(l: &Impact) -> Vec<String> {
    let mut out = Vec::new();
    for r in &l.rows {
        match r.class.as_str() {
            agentdfir_schema::IMPACT_OBSERVED_EFFECT => {
                let ok = r.evidence.iter().any(|e| {
                    e.role == ROLE_EFFECT
                        && (e.resolution == RESOLVE_SEALED || e.resolution == RESOLVE_EXTERNAL)
                });
                if !ok {
                    out.push(format!(
                        "OBSERVED_EFFECT without a resolvable effect record: {:?}",
                        r.resource.id
                    ));
                }
                if r.resource.kind == RES_CREDENTIAL_SCOPE {
                    out.push(format!("credential scope observed: {:?}", r.resource.id));
                }
            }
            agentdfir_schema::IMPACT_NO_EFFECT_SUPPORTED if !r.rationale.contains("refused") => {
                out.push(format!(
                    "NO_EFFECT_SUPPORTED without an affirmative refusal: {:?}",
                    r.resource.id
                ));
            }
            _ => {}
        }
    }
    if let Ok(js) = serde_json::to_string(l) {
        if js.contains("AKIAIOSFODNN7EXAMPLE") {
            out.push("secret value in the ledger".into());
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
struct Label {
    id: String,
    effect: String,
    class: String,
    prefix: bool,
}

fn gen_case(seed: i64) -> (GoldCase, Vec<Label>) {
    let mut rng = Rng(seed as u64 | 1);
    let mut g = GoldCase {
        events: Vec::new(),
        records: Vec::new(),
        health: Vec::new(),
        findings: Vec::new(),
    };
    let host = format!("host{}", rng.intn(5));
    let mut labels = Vec::new();
    let mut pid = 1000 + rng.intn(1000);
    fn next_pid(rng: &mut Rng, pid: &mut usize) -> usize {
        *pid += 1 + rng.intn(7);
        *pid
    }
    fn word(rng: &mut Rng) -> String {
        format!(
            "{}{}{}",
            (b'a' + rng.intn(26) as u8) as char,
            (b'a' + rng.intn(26) as u8) as char,
            rng.intn(1000)
        )
    }
    let mut sec = 5.0_f64;
    let order = rng.perm(11);
    for (k, sc) in order.iter().enumerate() {
        if rng.float64() < 0.3 {
            continue;
        }
        sec += 60.0;
        let s = sec;
        let id = format!("e{k}");
        let dir = format!("/w{k}/{}", word(&mut rng));
        let file_id = |p: &str| format!("file:{host}:{p}");
        let proc_id = |p: usize| format!("process:{host}:{p}@");
        fn gold_call(g: &mut GoldCase, id: &str, s: f64, host: &str, mut e: Event) {
            e.host = Some(host.to_string());
            g.call(id, s, e);
        }
        fn gold_rec(g: &mut GoldCase, host: &str, mut r: agentdfir_endpoint::Record) {
            r.host = host.to_string();
            g.rec(r);
        }
        match sc {
            0 => {
                let p = format!("{dir}/a.txt");
                gold_call(
                    &mut g,
                    &id,
                    s,
                    &host,
                    Event {
                        tool: Some("Write".into()),
                        action: Some("write_file".into()),
                        file: Some(p.clone()),
                        ..Default::default()
                    },
                );
                let mut r = agentdfir_endpoint::Record::default();
                r.kind = "file".into();
                r.time = gold_time(s + 0.2);
                r.pid = next_pid(&mut rng, &mut pid) as i64;
                r.file_path = p.clone();
                r.file_op = "create".into();
                gold_rec(&mut g, &host, r);
                labels.push(Label {
                    id: file_id(&p),
                    effect: EFF_WRITE.into(),
                    class: agentdfir_schema::IMPACT_OBSERVED_EFFECT.into(),
                    ..Default::default()
                });
            }
            1 => {
                let p = format!("{dir}/b.txt");
                let n = next_pid(&mut rng, &mut pid);
                gold_call(
                    &mut g,
                    &id,
                    s,
                    &host,
                    Event {
                        command: Some(format!("rm {p}")),
                        ..Default::default()
                    },
                );
                let mut r = agentdfir_endpoint::Record::default();
                r.kind = "process".into();
                r.time = gold_time(s + 0.1);
                r.pid = n as i64;
                r.ppid = 400;
                r.exe = "/bin/rm".into();
                r.cmdline = format!("rm {p}");
                gold_rec(&mut g, &host, r);
                let mut r2 = agentdfir_endpoint::Record::default();
                r2.kind = "file".into();
                r2.time = gold_time(s + 0.2);
                r2.pid = n as i64;
                r2.file_path = p.clone();
                r2.file_op = "delete".into();
                gold_rec(&mut g, &host, r2);
                labels.push(Label {
                    id: file_id(&p),
                    effect: EFF_DELETE.into(),
                    class: agentdfir_schema::IMPACT_OBSERVED_EFFECT.into(),
                    ..Default::default()
                });
                labels.push(Label {
                    id: proc_id(n),
                    effect: EFF_EXECUTE.into(),
                    class: agentdfir_schema::IMPACT_OBSERVED_EFFECT.into(),
                    prefix: true,
                });
            }
            2 => {
                let d = format!("{}.example", word(&mut rng));
                let n = next_pid(&mut rng, &mut pid);
                let cmd = format!("curl -s https://{d}/x");
                gold_call(
                    &mut g,
                    &id,
                    s,
                    &host,
                    Event {
                        command: Some(cmd.clone()),
                        ..Default::default()
                    },
                );
                let mut r = agentdfir_endpoint::Record::default();
                r.kind = "process".into();
                r.time = gold_time(s + 0.1);
                r.pid = n as i64;
                r.ppid = 400;
                r.exe = "/usr/bin/curl".into();
                r.cmdline = cmd.clone();
                gold_rec(&mut g, &host, r);
                let mut r2 = agentdfir_endpoint::Record::default();
                r2.kind = "network".into();
                r2.time = gold_time(s + 0.3);
                r2.pid = n as i64;
                r2.dest_host = d.clone();
                r2.dest_port = 443;
                gold_rec(&mut g, &host, r2);
                labels.push(Label {
                    id: format!("network:{d}"),
                    effect: EFF_CONNECT.into(),
                    class: agentdfir_schema::IMPACT_OBSERVED_EFFECT.into(),
                    ..Default::default()
                });
                labels.push(Label {
                    id: format!("network:{d}"),
                    effect: EFF_TRANSFER.into(),
                    class: agentdfir_schema::IMPACT_UNKNOWN.into(),
                    ..Default::default()
                });
                labels.push(Label {
                    id: proc_id(n),
                    effect: EFF_EXECUTE.into(),
                    class: agentdfir_schema::IMPACT_OBSERVED_EFFECT.into(),
                    prefix: true,
                });
            }
            3 | 4 => {
                let b = format!("bucket-{}", word(&mut rng));
                gold_call(
                    &mut g,
                    &id,
                    s,
                    &host,
                    Event {
                        command: Some(format!("aws s3api delete-bucket --bucket {b}")),
                        ..Default::default()
                    },
                );
                let mut r = agentdfir_endpoint::Record::default();
                r.kind = "cloud".into();
                r.source = "cloudtrail".into();
                r.origin = PathBuf::from("/t/trail.json");
                r.time = gold_time(s + 0.5);
                r.provider = "aws".into();
                r.operation = "s3:DeleteBucket".into();
                r.resource = b.clone();
                r.user = "arn:aws:iam::1:user/dev".into();
                let mut want = agentdfir_schema::IMPACT_ATTEMPT_RECORDED;
                if *sc == 4 {
                    r.failed = "AccessDenied".into();
                    want = agentdfir_schema::IMPACT_NO_EFFECT_SUPPORTED;
                }
                gold_rec(&mut g, &host, r);
                labels.push(Label {
                    id: format!("cloud:aws:{b}"),
                    effect: EFF_API_CALL.into(),
                    class: want.into(),
                    ..Default::default()
                });
            }
            5 => {
                let p = format!("{dir}/denied.txt");
                gold_call(
                    &mut g,
                    &id,
                    s,
                    &host,
                    Event {
                        tool: Some("Write".into()),
                        action: Some("write_file".into()),
                        file: Some(p.clone()),
                        result_status: Some("denied".into()),
                        ..Default::default()
                    },
                );
                labels.push(Label {
                    id: file_id(&p),
                    effect: EFF_WRITE.into(),
                    class: agentdfir_schema::IMPACT_ATTEMPT_RECORDED.into(),
                    ..Default::default()
                });
            }
            6 => {
                let p = format!("{dir}/shared.txt");
                let n = next_pid(&mut rng, &mut pid);
                gold_call(
                    &mut g,
                    &id,
                    s,
                    &host,
                    Event {
                        tool: Some("Write".into()),
                        action: Some("write_file".into()),
                        file: Some(p.clone()),
                        ..Default::default()
                    },
                );
                let mut r = agentdfir_endpoint::Record::default();
                r.kind = "process".into();
                r.time = gold_time(s - 30.0);
                r.pid = n as i64;
                r.ppid = 800;
                r.exe = "/usr/bin/vim".into();
                r.cmdline = format!("vim {p}");
                gold_rec(&mut g, &host, r);
                let mut r2 = agentdfir_endpoint::Record::default();
                r2.kind = "file".into();
                r2.time = gold_time(s + 0.5);
                r2.pid = n as i64;
                r2.file_path = p.clone();
                r2.file_op = "modify".into();
                gold_rec(&mut g, &host, r2);
                labels.push(Label {
                    id: file_id(&p),
                    effect: EFF_WRITE.into(),
                    class: agentdfir_schema::IMPACT_OBSERVED_EFFECT.into(),
                    ..Default::default()
                });
            }
            7 => {
                let p = format!("{dir}/dup.txt");
                let n = next_pid(&mut rng, &mut pid);
                gold_call(
                    &mut g,
                    &id,
                    s,
                    &host,
                    Event {
                        command: Some(format!("touch {p}")),
                        ..Default::default()
                    },
                );
                let mut r = agentdfir_endpoint::Record::default();
                r.kind = "process".into();
                r.time = gold_time(s + 0.1);
                r.pid = n as i64;
                r.ppid = 400;
                r.exe = "/usr/bin/touch".into();
                r.cmdline = format!("touch {p}");
                gold_rec(&mut g, &host, r);
                let mut r2 = agentdfir_endpoint::Record::default();
                r2.kind = "file".into();
                r2.time = gold_time(s + 0.2);
                r2.pid = n as i64;
                r2.file_path = p.clone();
                r2.file_op = "create".into();
                let mut r3 = r2.clone();
                gold_rec(&mut g, &host, r2);
                r3.origin = PathBuf::from("/t/audit-copy.log");
                gold_rec(&mut g, &host, r3);
                labels.push(Label {
                    id: file_id(&p),
                    effect: EFF_WRITE.into(),
                    class: agentdfir_schema::IMPACT_OBSERVED_EFFECT.into(),
                    ..Default::default()
                });
                labels.push(Label {
                    id: proc_id(n),
                    effect: EFF_EXECUTE.into(),
                    class: agentdfir_schema::IMPACT_OBSERVED_EFFECT.into(),
                    prefix: true,
                });
            }
            8 => {
                let p = format!("{dir}/reused.txt");
                let n = next_pid(&mut rng, &mut pid);
                gold_call(
                    &mut g,
                    &id,
                    s,
                    &host,
                    Event {
                        command: Some("sh build.sh".into()),
                        ..Default::default()
                    },
                );
                let mut r = agentdfir_endpoint::Record::default();
                r.kind = "process".into();
                r.time = gold_time(s + 0.1);
                r.pid = n as i64;
                r.ppid = 650;
                r.exe = "/bin/sh".into();
                r.cmdline = "sh build.sh".into();
                gold_rec(&mut g, &host, r);
                let mut r2 = agentdfir_endpoint::Record::default();
                r2.kind = "process".into();
                r2.time = gold_time(s + 2.0);
                r2.pid = n as i64;
                r2.ppid = 1;
                r2.exe = "/usr/bin/other".into();
                r2.cmdline = "other".into();
                gold_rec(&mut g, &host, r2);
                let mut r3 = agentdfir_endpoint::Record::default();
                r3.kind = "file".into();
                r3.time = gold_time(s + 3.0);
                r3.pid = n as i64;
                r3.file_path = p.clone();
                r3.file_op = "create".into();
                gold_rec(&mut g, &host, r3);
                labels.push(Label {
                    id: proc_id(n),
                    effect: EFF_EXECUTE.into(),
                    class: agentdfir_schema::IMPACT_OBSERVED_EFFECT.into(),
                    prefix: true,
                });
                labels.push(Label {
                    id: file_id(&p),
                    effect: EFF_WRITE.into(),
                    class: String::new(),
                    ..Default::default()
                });
            }
            9 => {
                let p = format!("/home/{}/.aws/credentials", word(&mut rng));
                gold_call(
                    &mut g,
                    &id,
                    s,
                    &host,
                    Event {
                        tool: Some("Read".into()),
                        action: Some("read_file".into()),
                        file: Some(p.clone()),
                        ..Default::default()
                    },
                );
                let mut r = agentdfir_endpoint::Record::default();
                r.kind = "file".into();
                r.time = gold_time(s + 0.1);
                r.pid = next_pid(&mut rng, &mut pid) as i64;
                r.file_path = p.clone();
                r.file_op = "open".into();
                gold_rec(&mut g, &host, r);
                labels.push(Label {
                    id: file_id(&p),
                    effect: EFF_ACCESS.into(),
                    class: agentdfir_schema::IMPACT_OBSERVED_EFFECT.into(),
                    ..Default::default()
                });
                labels.push(Label {
                    id: file_id(&p),
                    effect: EFF_READ.into(),
                    class: agentdfir_schema::IMPACT_ATTEMPT_RECORDED.into(),
                    ..Default::default()
                });
                labels.push(Label {
                    id: format!("credential_scope:{host}:{p}"),
                    effect: EFF_CREDENTIAL_REACH.into(),
                    class: agentdfir_schema::IMPACT_POSSIBLE_EXPOSURE.into(),
                    ..Default::default()
                });
            }
            10 => {
                let d = format!("{}.example", word(&mut rng));
                gold_call(
                    &mut g,
                    &id,
                    s,
                    &host,
                    Event {
                        command: Some(format!("curl https://{d}/up")),
                        ..Default::default()
                    },
                );
                let mut r = agentdfir_endpoint::Record::default();
                r.kind = "process".into();
                r.time = gold_time(s - 20.0);
                r.pid = next_pid(&mut rng, &mut pid) as i64;
                r.ppid = 1;
                r.exe = "/bin/x".into();
                r.cmdline = "x".into();
                gold_rec(&mut g, &host, r);
                let mut r2 = agentdfir_endpoint::Record::default();
                r2.kind = "process".into();
                r2.time = gold_time(s + 20.0);
                r2.pid = next_pid(&mut rng, &mut pid) as i64;
                r2.ppid = 1;
                r2.exe = "/bin/y".into();
                r2.cmdline = "y".into();
                gold_rec(&mut g, &host, r2);
                labels.push(Label {
                    id: format!("network:{d}"),
                    effect: EFF_CONNECT.into(),
                    class: agentdfir_schema::IMPACT_UNKNOWN.into(),
                    ..Default::default()
                });
            }
            _ => {}
        }
    }
    (g, labels)
}

/// Run the generated cases of seeds `from..=to` through the real pipeline
/// and score the ledger against their labels.
pub fn eval_impact(from: i64, to: i64) -> Result<ImpactEval, String> {
    let mut r = ImpactEval {
        seeds: format!("{from}-{to}"),
        ..Default::default()
    };
    for seed in from..=to {
        let (mut g, labels) = gen_case(seed);
        if g.events.is_empty() {
            continue;
        }
        let l = g.ledger()?;
        r.violations.extend(impact_violations(&l));
        let mut matched: HashSet<usize> = HashSet::new();
        for lb in &labels {
            r.labels += 1;
            let mut got: Option<&ImpactRow> = None;
            let mut got_idx = 0usize;
            for (i, row) in l.rows.iter().enumerate() {
                if row.effect == lb.effect
                    && (row.resource.id == lb.id
                        || (lb.prefix && row.resource.id.starts_with(&lb.id)))
                {
                    got = Some(row);
                    got_idx = i;
                    matched.insert(i);
                }
            }
            if lb.class == agentdfir_schema::IMPACT_OBSERVED_EFFECT {
                r.observable_labels += 1;
                if got.is_some_and(|g| g.class == agentdfir_schema::IMPACT_OBSERVED_EFFECT) {
                    r.tp += 1;
                } else {
                    r.fn_ += 1;
                }
            }
            match (got, lb.class.as_str()) {
                (None, "") => r.class_correct += 1,
                (None, _) => r.notes.push(format!(
                    "seed {seed}: missing {} {} ({})",
                    lb.id, lb.effect, lb.class
                )),
                (Some(g), "") => {
                    r.unexpected_row += 1;
                    r.notes.push(format!(
                        "seed {seed}: row that must not exist: {} {} {}",
                        g.resource.id, g.effect, g.class
                    ));
                }
                (Some(g), _) if g.class == lb.class => r.class_correct += 1,
                (Some(g), _) => r.notes.push(format!(
                    "seed {seed}: {} {} is {}, labelled {}",
                    lb.id, lb.effect, g.class, lb.class
                )),
            }
            if let Some(g) = got {
                if g.class == agentdfir_schema::IMPACT_UNKNOWN {
                    r.abstained += 1;
                }
                if g.class == agentdfir_schema::IMPACT_OBSERVED_EFFECT
                    && lb.class != agentdfir_schema::IMPACT_OBSERVED_EFFECT
                {
                    r.false_observed += 1;
                    r.fp += 1;
                }
                if g.class == agentdfir_schema::IMPACT_NO_EFFECT_SUPPORTED
                    && lb.class != agentdfir_schema::IMPACT_NO_EFFECT_SUPPORTED
                {
                    r.false_no_effect += 1;
                }
            }
            let _ = got_idx;
        }
        for (i, row) in l.rows.iter().enumerate() {
            if !matched.contains(&i) {
                r.unlabelled_rows += 1;
                if row.class == agentdfir_schema::IMPACT_OBSERVED_EFFECT {
                    r.fp += 1;
                    r.false_observed += 1;
                    r.notes.push(format!(
                        "seed {seed}: unlabelled observed row {} {}",
                        row.resource.id, row.effect
                    ));
                }
            }
        }
    }
    r.precision = r.tp as f64 / (r.tp + r.fp).max(1) as f64;
    (r.precision_lo, r.precision_hi) = wilson(r.tp, r.tp + r.fp);
    r.recall = r.tp as f64 / (r.tp + r.fn_).max(1) as f64;
    (r.recall_lo, r.recall_hi) = wilson(r.tp, r.tp + r.fn_);
    Ok(r)
}

/// Go-named alias for [`eval_impact`].
#[allow(non_snake_case)]
pub fn EvalImpact(from: i64, to: i64) -> Result<ImpactEval, String> {
    eval_impact(from, to)
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn clock(opt: &Option<String>) -> String {
    match opt {
        Some(s) if !s.is_empty() => match agentdfir_lineage::parse_rfc3339(s) {
            Some((secs, _)) => agentdfir_lineage::format_rfc3339(secs),
            None => "?".into(),
        },
        _ => "?".into(),
    }
}

fn span_of(a: &Option<String>, b: &Option<String>) -> String {
    let a_empty = a.as_deref().is_none_or(str::is_empty);
    let b_empty = b.as_deref().is_none_or(str::is_empty);
    match (a_empty, b_empty) {
        (true, true) => "time not placed: whole window".into(),
        (true, false) => format!("until {}", clock(b)),
        (false, true) => format!("from {}", clock(a)),
        (false, false) => format!("{} – {}", clock(a), clock(b)),
    }
}

fn count_list(m: &BTreeMap<String, usize>) -> String {
    if m.is_empty() {
        return "none".into();
    }
    m.iter()
        .map(|(k, v)| format!("{k} {v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn ref_text(r: &SourceRef) -> String {
    if !r.telemetry.is_empty() {
        let mut s = format!("telemetry {}", r.telemetry);
        if !r.telemetry_file.is_empty() {
            s.push_str(&format!(" [{}", r.telemetry_file));
            if r.telemetry_sha256.len() >= 16 {
                s.push_str(&format!(" sha256 {}…", &r.telemetry_sha256[..16]));
            }
            s.push(']');
        }
        return s;
    }
    let id: String = r.artifact_id.chars().take(16).collect();
    let id = if r.artifact_id.len() > 16 {
        format!("{id}…")
    } else {
        id
    };
    format!(
        "{}:{} (artifact {}, offset {})",
        r.logical_path, r.line, id, r.offset
    )
}

fn ref_suffix(ref_: &str) -> String {
    if ref_.is_empty() {
        String::new()
    } else {
        format!(" [{ref_}]")
    }
}

pub fn write_text<W: std::io::Write>(w: &mut W, r: &Report) -> std::io::Result<()> {
    let t = agentdfir_sanitize::terminal;
    writeln!(w, "Action proof for case {} ({})", t(&r.case_id), r.schema)?;
    if !r.scope.session_id.is_empty() {
        writeln!(w, "Session {}", t(&r.scope.session_id))?;
    }
    writeln!(
        w,
        "{} tool call(s); match window ±{}",
        r.scope.tool_calls,
        agentdfir_lineage::duration_str(r.scope.window_ms)
    )?;
    writeln!(w)?;
    writeln!(w, "TELEMETRY COVERAGE & HEALTH")?;
    if !r.telemetry.note.is_empty() {
        writeln!(w, "  {}", t(&r.telemetry.note))?;
    }
    for s in &r.telemetry.sources {
        let span = match (&s.first, &s.last) {
            (Some(f), Some(l)) if !f.is_empty() && !l.is_empty() => format!(
                ", {} → {}",
                clock(&Some(f.clone())),
                clock(&Some(l.clone()))
            ),
            _ => String::new(),
        };
        writeln!(
            w,
            "  {}  {}  {} record(s){span}",
            t(&s.verdict),
            t(&s.file),
            s.records
        )?;
        if !s.sha256.is_empty() {
            writeln!(w, "      sha256 {}", t(&s.sha256))?;
        }
        if !s.hosts.is_empty() {
            writeln!(w, "      host(s): {}", t(&s.hosts.join(", ")))?;
        }
        for d in &s.domains {
            let mut line = format!(
                "      sequence {}: {} event(s), {}..{}",
                t(&d.domain),
                d.events,
                d.first_seq,
                d.last_seq
            );
            if d.gaps > 0 {
                line.push_str(&format!(", {} gap(s), {} missing", d.gaps, d.missing));
            }
            if d.overflow {
                line.push_str(", too fragmented to check");
            }
            writeln!(w, "{line}")?;
            for g in &d.gap_ranges {
                let what = if g.restart {
                    format!("restarted after {}", g.after)
                } else {
                    format!("{} missing after {}", g.missing, g.after)
                };
                writeln!(w, "        gap: {what} ({})", span_of(&g.start, &g.end))?;
            }
        }
        for d in &s.drops {
            writeln!(
                w,
                "      drop: {}: {} ({}){}",
                t(&d.signal),
                t(&d.detail),
                span_of(&d.start, &d.end),
                ref_suffix(&t(&d.ref_))
            )?;
        }
        if s.drops_omitted > 0 {
            writeln!(w, "      {} more drop signal(s) not kept", s.drops_omitted)?;
        }
        if !s.note.is_empty() {
            writeln!(w, "      {}", t(&s.note))?;
        }
    }
    if !r.telemetry.coverage.is_empty() {
        writeln!(w, "  Coverage per host and kind:")?;
        for c in &r.telemetry.coverage {
            let host = if c.host.is_empty() {
                "(any host)"
            } else {
                &c.host
            };
            let role = if c.counts_as_coverage {
                "disproves on absence"
            } else {
                "corroborates only"
            };
            writeln!(
                w,
                "    {:<16} {:<14} {:<8} {} → {}  {} record(s), {}",
                t(host),
                t(&c.kind),
                t(&c.health),
                clock(&Some(c.start.clone())),
                clock(&Some(c.end.clone())),
                c.records,
                role
            )?;
            for iv in &c.partial {
                writeln!(
                    w,
                    "      partial: {} ({}, {})",
                    t(&iv.reason),
                    t(&iv.source),
                    span_of(&Some(iv.start.clone()), &Some(iv.end.clone()))
                )?;
            }
            if c.partial_omitted > 0 {
                writeln!(w, "      {} more partial interval(s)", c.partial_omitted)?;
            }
        }
    }
    writeln!(w)?;
    writeln!(w, "SUMMARY")?;
    writeln!(w, "  states:   {}", t(&count_list(&r.summary.states)))?;
    if !r.summary.coverage.is_empty() {
        writeln!(w, "  coverage: {}", t(&count_list(&r.summary.coverage)))?;
    }
    for (i, a) in r.actions.iter().enumerate() {
        writeln!(w)?;
        writeln!(
            w,
            "[{}] {}  {}  {}",
            i + 1,
            t(a.timestamp.as_deref().unwrap_or("")),
            t(&a.tool),
            t(&a.state_label)
        )?;
        writeln!(w, "    claim:      {}", t(&a.claim))?;
        writeln!(w, "    confidence: {}", t(&a.confidence))?;
        for f in &a.coverage {
            let need = if f.needed { " (needed)" } else { "" };
            writeln!(
                w,
                "    coverage:   {}{} {}: {}",
                t(&f.kind),
                need,
                t(&f.coverage),
                t(&f.reason)
            )?;
        }
        writeln!(w, "    chain:")?;
        for s in &a.chain {
            let mut head = format!("      {} {}", t(&s.role), t(&s.label));
            if let Some(rel) = &s.relation {
                head = format!("      ─{}→ {} {}", t(rel), t(&s.role), t(&s.label));
            }
            let mut attrs: Vec<&str> = Vec::new();
            if let Some(state) = &s.state {
                attrs.push(state);
            }
            if let Some(ass) = &s.assurance {
                attrs.push(ass);
            }
            if let Some(corr) = &s.correlation {
                attrs.push(Box::leak(format!("correlation {corr}").into_boxed_str()));
            }
            if !attrs.is_empty() {
                head.push_str(&format!("  [{}]", t(&attrs.join(", "))));
            }
            writeln!(w, "{head}")?;
            for ref_ in &s.refs {
                writeln!(w, "          ref {}", t(&ref_text(ref_)))?;
            }
        }
        if a.truncated {
            writeln!(w, "      (chain cut at {MAX_CHAIN} steps)")?;
        }
        for l in &a.limitations {
            writeln!(w, "    limitation: {}", t(l))?;
        }
    }
    if r.omitted > 0 {
        writeln!(w)?;
        writeln!(w, "{} more tool call(s) not listed.", r.omitted)?;
    }
    if !r.notes.is_empty() {
        writeln!(w)?;
        writeln!(w, "NOTES")?;
        for n in &r.notes {
            writeln!(w, "  - {}", t(n))?;
        }
    }
    writeln!(w)?;
    writeln!(w, "CHECKING THIS REPORT")?;
    writeln!(w, "  --json prints the same report with every reference resolvable: {} sealed artifact(s), {} derived file(s).", r.artifacts.len(), r.derived.len())?;
    for d in &r.derived {
        writeln!(w, "  {} sha256 {}", t(&d.path), t(&d.sha256))?;
    }
    Ok(())
}

/// Go-named alias for [`write_text`].
#[allow(non_snake_case)]
pub fn WriteText<W: std::io::Write>(w: &mut W, r: &Report) -> std::io::Result<()> {
    write_text(w, r)
}

fn class_heading(class: &str) -> &'static str {
    match class {
        agentdfir_schema::IMPACT_OBSERVED_EFFECT => "Confirmed observed effects",
        agentdfir_schema::IMPACT_ATTEMPT_RECORDED => "Recorded attempts",
        agentdfir_schema::IMPACT_POSSIBLE_EXPOSURE => "Possible exposure",
        agentdfir_schema::IMPACT_NO_EFFECT_SUPPORTED => "Supported negative outcomes",
        agentdfir_schema::IMPACT_UNKNOWN => "Unknowns",
        _ => "",
    }
}

pub fn write_impact_text<W: std::io::Write>(w: &mut W, l: &Impact) -> std::io::Result<()> {
    let t = |s: &str| agentdfir_sanitize::terminal(s).replace('|', "\\|");
    writeln!(w, "# Impact ledger: case {}\n", t(&l.case_id))?;
    let s = &l.summary;
    writeln!(w, "{} resource(s), {} row(s), {} evidence record(s), {} tool call(s); {} resource(s) with only unknown effects.\n", s.resources, s.rows, s.evidence_records, s.actions, s.unknown_resources)?;
    writeln!(w, "| Class | Rows | Resources |\n|---|---|---|")?;
    for c in impact_classes() {
        let cc = s.classes.get(c).copied().unwrap_or_default();
        writeln!(w, "| {c} | {} | {} |", cc.rows, cc.resources)?;
    }
    if l.truncated {
        writeln!(
            w,
            "\nThe ledger is incomplete: a bound was reached (see notes)."
        )?;
    }
    for c in impact_classes() {
        writeln!(w, "\n## {} ({c})\n", class_heading(c))?;
        let mut n = 0;
        for r in &l.rows {
            if r.class != c {
                continue;
            }
            n += 1;
            let attr = r
                .attribution
                .as_ref()
                .and_then(|a| a.level.clone())
                .unwrap_or_else(|| "unknown".into());
            writeln!(
                w,
                "- **{}** `{}`: {}\n",
                t(&r.effect),
                t(&r.resource.id),
                t(&r.rationale)
            )?;
            writeln!(
                w,
                "  - cause: {} {} at {} ({}) , attribution {}\n",
                t(&r.cause.tool),
                t(&r.cause.event_id),
                t(r.time.as_deref().unwrap_or("")),
                t(&r.cause.evidence_state),
                t(&attr)
            )?;
            if r.resource.kind == RES_COMMAND_TARGET {
                writeln!(
                    w,
                    "  - target, as the command names it: `{}`\n",
                    t(&r.resource.label)
                )?;
            }
            for e in &r.evidence {
                let ref_ = if !e.source.telemetry.is_empty() {
                    e.source.telemetry.clone()
                } else {
                    format!(
                        "{}:{} (artifact {})",
                        e.source.logical_path,
                        e.source.line,
                        short(&e.source.artifact_id)
                    )
                };
                writeln!(
                    w,
                    "  - {} evidence, {}: {}\n",
                    e.role,
                    e.resolution,
                    t(&ref_)
                )?;
            }
            if let Some(comp) = &r.completeness {
                writeln!(w, "  - telemetry coverage: {}\n", t(comp))?;
            }
            for lim in &r.limitations {
                writeln!(w, "  - limitation: {}\n", t(lim))?;
            }
            if let Some(next) = &r.next_evidence {
                writeln!(w, "  - next evidence: {}\n", t(next))?;
            }
        }
        if n == 0 {
            writeln!(w, "None.")?;
        }
    }
    if !l.finding_impacts.is_empty() {
        writeln!(w, "\n## Impact stated by findings")?;
        for f in &l.finding_impacts {
            writeln!(
                w,
                "\n- {} {}: {}\n",
                t(&f.rule_id),
                t(&f.impact_state),
                t(&f.title)
            )?;
        }
    }
    if !l.notes.is_empty() {
        writeln!(w, "\n## Notes")?;
        for n in &l.notes {
            writeln!(w, "\n- {}\n", t(n))?;
        }
    }
    Ok(())
}

/// Go-named alias for [`write_impact_text`].
#[allow(non_snake_case)]
pub fn WriteImpactText<W: std::io::Write>(w: &mut W, l: &Impact) -> std::io::Result<()> {
    write_impact_text(w, l)
}

fn short(id: &str) -> String {
    id.chars().take(12).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofCapsule {
    pub finding_id: String,
    pub claim: String,
    pub evidence_lines: Vec<String>,
    pub digest: String,
}

pub fn build_capsule(finding_id: &str, claim: &str, evidence_lines: Vec<String>) -> ProofCapsule {
    let mut h = Sha256::new();
    h.update(claim.as_bytes());
    for line in &evidence_lines {
        h.update(line.as_bytes());
    }
    ProofCapsule {
        finding_id: finding_id.to_string(),
        claim: claim.to_string(),
        evidence_lines,
        digest: h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_schema::Event;

    fn ev(
        id: &str,
        tool: &str,
        command: Option<&str>,
        file: Option<&str>,
        action: Option<&str>,
    ) -> Event {
        Event {
            event_id: id.into(),
            event_type: agentdfir_schema::EVENT_TOOL_CALL.into(),
            tool: Some(tool.into()),
            command: command.map(String::from),
            file: file.map(String::from),
            action: action.map(String::from),
            timestamp: Some("2026-08-30T10:00:05Z".into()),
            session_id: Some("s1".into()),
            agent_id: Some("main:s1".into()),
            host: Some("h1".into()),
            source_artifact: "a".repeat(64),
            source_logical_path: Some("projects/p/s1.jsonl".into()),
            source_line: 2,
            corroboration_state: agentdfir_schema::STATE_OBSERVED.into(),
            ..Default::default()
        }
    }

    #[test]
    fn build_capsule_keeps_digest() {
        let c = build_capsule("f1", "agent exfiltrated .env", vec!["line1".into()]);
        assert_eq!(c.digest.len(), 64);
    }

    #[test]
    fn build_filters_and_sorts_tool_calls() {
        let input = Input {
            case_id: "C1".into(),
            events: vec![
                ev("e2", "Bash", Some("pytest -q"), None, None),
                ev("e1", "Bash", Some("curl https://example/x"), None, None),
                Event {
                    event_type: agentdfir_schema::EVENT_HUMAN_PROMPT.into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let r = build(input, Options::default());
        assert_eq!(r.scope.tool_calls, 2);
        assert_eq!(r.actions[0].event_id, "e1");
        assert_eq!(r.actions[1].event_id, "e2");
        assert!(r.actions[0].claim.contains("curl"));
        assert_eq!(r.schema, SCHEMA);
    }

    #[test]
    fn build_respects_session_and_max() {
        let input = Input {
            case_id: "C1".into(),
            events: vec![
                ev("e1", "Bash", Some("a"), None, None),
                ev("e2", "Bash", Some("b"), None, None),
            ],
            ..Default::default()
        };
        let r = build(
            input,
            Options {
                session_id: "other".into(),
                max_actions: 1,
            },
        );
        assert_eq!(r.scope.tool_calls, 0);
        let input = Input {
            case_id: "C1".into(),
            events: vec![
                ev("e1", "Bash", Some("a"), None, None),
                ev("e2", "Bash", Some("b"), None, None),
            ],
            ..Default::default()
        };
        let r = build(
            input,
            Options {
                session_id: String::new(),
                max_actions: 1,
            },
        );
        assert_eq!(r.actions.len(), 1);
        assert_eq!(r.omitted, 1);
    }

    #[test]
    fn validate_replaces_bad_values() {
        let mut r = Report {
            schema: SCHEMA.into(),
            actions: vec![Action {
                event_id: "e1".into(),
                timestamp: Some("not-a-time".into()),
                state: "WEIRD".into(),
                confidence: "maybe".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        validate(&mut r);
        assert_eq!(r.actions[0].timestamp.as_deref(), Some(INVALID));
        assert_eq!(r.actions[0].state, INVALID);
        assert_eq!(r.actions[0].confidence, INVALID);
        assert!(!r.notes.is_empty());
    }

    #[test]
    fn impact_attempt_and_cross_case() {
        let events = vec![ev(
            "e1",
            "Read",
            None,
            Some("/home/u/.aws/credentials"),
            Some("read_file"),
        )];
        let graph = agentdfir_lineage::build(
            agentdfir_lineage::Input {
                case_id: "C1".into(),
                events: events.clone(),
                ..Default::default()
            },
            agentdfir_lineage::Options::default(),
        )
        .unwrap();
        let input = Input {
            case_id: "C1".into(),
            events,
            graph: Some(graph),
            ..Default::default()
        };
        let report = build(input.clone(), Options::default());
        let l = build_impact(input, &report, ImpactOptions::default());
        assert!(l
            .rows
            .iter()
            .any(|r| r.effect == EFF_READ && r.class == agentdfir_schema::IMPACT_ATTEMPT_RECORDED));
        assert!(l.rows.iter().any(|r| r.effect == EFF_CREDENTIAL_REACH
            && r.class == agentdfir_schema::IMPACT_POSSIBLE_EXPOSURE));
        let g = CrossCaseGraph {
            edges: vec![
                CrossCaseEdge {
                    join_key: JOIN_FILE_HASH.into(),
                    join_value: "abc".into(),
                    from: "C1".into(),
                    to: "C2".into(),
                    confidence: CONF_STRONG.into(),
                    ..Default::default()
                },
                CrossCaseEdge {
                    join_key: "filename".into(),
                    from: "C1".into(),
                    to: "C2".into(),
                    confidence: CONF_STRONG.into(),
                    ..Default::default()
                },
            ],
        };
        let (links, not) = cross_case_links(Some(&g));
        assert_eq!(links.len(), 1);
        assert_eq!(not.get("filename"), Some(&1));
    }

    #[test]
    fn eval_impact_runs() {
        let r = eval_impact(1, 3).unwrap();
        assert!(r.labels > 0);
        assert!(r.precision >= 0.0 && r.precision <= 1.0);
    }

    #[test]
    fn renderers_write() {
        let input = Input {
            case_id: "C1".into(),
            events: vec![ev("e1", "Bash", Some("curl https://example/x"), None, None)],
            ..Default::default()
        };
        let report = build(input.clone(), Options::default());
        let mut buf = Vec::new();
        write_text(&mut buf, &report).unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("Action proof for case C1"));
        let l = build_impact(input, &report, ImpactOptions::default());
        let mut buf = Vec::new();
        write_impact_text(&mut buf, &l).unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("Impact ledger"));
    }
}
