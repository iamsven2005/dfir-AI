//! Coverage: what a case does not show.
//!
//! Port of `.upstream/internal/gaps`. Every other part of the analysis
//! reports what the evidence holds; this reports where it is silent: the
//! hours inside a session with no transcript record, the products whose
//! newest record is days older than the collection, the shell commands no
//! second witness was in a position to confirm, the clocks that disagree,
//! the subagents whose parent was never collected. Nothing here speculates.

use agentdfir_casepkg::{
    ArtifactRecord, CaseInfo, Manifest, STATUS_ACCESS_DENIED, STATUS_NOT_PRESENT, STATUS_OK,
    STATUS_SKIPPED_BOUND, STATUS_SKIPPED_POLICY,
};
use agentdfir_correlate::{
    EndpointResult, KindCoverage, Match, COVER_NO_KIND, COVER_PARTIAL, WITNESS_CLOUD,
    WITNESS_ENDPOINT, WITNESS_PROCESS_IMAGE, WITNESS_SCRIPT, WITNESS_SIGHTING,
};
use agentdfir_endpoint::SourceHealth;
use agentdfir_schema::{
    Event, Finding, EVENT_AGENT_SPAWN, EVENT_MODEL_RESPONSE, EVENT_SESSION_META, EVENT_TOOL_CALL,
    EVENT_TOOL_RESULT, EVENT_TRACE_GAP, STATE_CONTRADICTED, STATE_CORROBORATED, STATE_PARTIAL,
    STATE_REPORTED,
};
use agentdfir_witness::{self as witness};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Write as IoWrite};
use std::path::Path;
use std::time::Duration;

/// Schema identifies the document this package writes.
pub const SCHEMA: &str = "agentdfir.coverage/1";

/// Item statuses, in reporting order.
pub const KNOWN: &str = "known";
pub const UNKNOWN: &str = "unknown";
pub const VERIFY_NEXT: &str = "verify_next";

/// Item categories.
pub const CAT_TRANSCRIPT: &str = "transcript";
pub const CAT_ACQUISITION: &str = "acquisition";
pub const CAT_WITNESS: &str = "second_witness";
pub const CAT_CLOCK: &str = "clock";
pub const CAT_CHAIN: &str = "agent_chain";

/// Reasons a tool call stays unverified.
pub const REASON_NO_TELEMETRY: &str = "no_telemetry_in_window";
pub const REASON_NO_MATCH: &str = "telemetry_present_no_match";
pub const REASON_NO_TIMESTAMP: &str = "no_timestamp";
pub const REASON_NOT_CHECKABLE: &str = "nothing_a_witness_can_check";
pub const REASON_WITNESS_NO_MATCH: &str = "host_witness_inconclusive";
pub const REASON_PARTIAL: &str = "telemetry_partial";
pub const REASON_NO_KIND: &str = "no_telemetry_of_that_kind";

const SRC_SIGHTINGS: &str = "DNS, proxy, auth and journal logs";
const SRC_EVENT_LOG: &str = "Windows event log (script block or image-only process creation)";

/// Everything coverage is computed from. Every field but events may be
/// absent; a missing input becomes a stated limit, not a silent zero.
#[derive(Debug, Clone, Default)]
pub struct Input {
    pub case_id: String,
    pub host: String,
    pub manifest: Option<Manifest>,
    pub case_info: Option<CaseInfo>,
    pub events: Vec<Event>,
    pub findings: Vec<Finding>,
    pub correlation: Option<EndpointResult>,
    pub witness: Option<witness::Record>,
}

/// Options tune the thresholds. Zero values take the defaults.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub min_gap: Duration,
    pub cadence_factor: usize,
    pub clock_tolerance: Duration,
    pub activity_join: Duration,
    pub max_gaps_per_session: usize,
    pub max_ranges: usize,
    pub max_items_per_kind: usize,
    pub max_examples: usize,
}

impl Options {
    fn defaults(&mut self) {
        if self.min_gap.is_zero() {
            self.min_gap = Duration::from_secs(15 * 60);
        }
        if self.cadence_factor == 0 {
            self.cadence_factor = 30;
        }
        if self.clock_tolerance.is_zero() {
            self.clock_tolerance = Duration::from_secs(5 * 60);
        }
        if self.activity_join.is_zero() {
            self.activity_join = Duration::from_secs(30 * 60);
        }
        if self.max_gaps_per_session == 0 {
            self.max_gaps_per_session = 20;
        }
        if self.max_ranges == 0 {
            self.max_ranges = 200;
        }
        if self.max_items_per_kind == 0 {
            self.max_items_per_kind = 25;
        }
        if self.max_examples == 0 {
            self.max_examples = 5;
        }
    }
}

/// The coverage report (`normalized/coverage.json`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub case_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default)]
    pub thresholds: Thresholds,
    #[serde(default)]
    pub summary: Summary,
    #[serde(default)]
    pub sessions: Vec<SessionCoverage>,
    #[serde(default, rename = "transcript_integrity")]
    pub integrity: Vec<Signal>,
    #[serde(default)]
    pub acquisition: Acquisition,
    #[serde(default, rename = "second_witness")]
    pub witness: WitnessCoverage,
    #[serde(default)]
    pub clock: Clock,
    #[serde(default, rename = "agent_chains")]
    pub chains: Chains,
    #[serde(default)]
    pub items: Vec<Item>,
    #[serde(default)]
    pub limits: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Thresholds {
    #[serde(default)]
    pub min_gap_seconds: i64,
    #[serde(default)]
    pub cadence_factor: usize,
    #[serde(default)]
    pub clock_tolerance_seconds: i64,
    #[serde(default)]
    pub activity_join_seconds: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    #[serde(default)]
    pub sessions: usize,
    #[serde(default, rename = "tool_calls")]
    pub tool_calls: usize,
    #[serde(default, rename = "tool_calls_verified")]
    pub verified: usize,
    #[serde(
        default,
        rename = "tool_calls_partial",
        skip_serializing_if = "is_zero"
    )]
    pub partial: usize,
    #[serde(default, rename = "tool_calls_disproved")]
    pub disproved: usize,
    #[serde(default, rename = "tool_calls_unverified")]
    pub unverified: usize,
    #[serde(default, rename = "time_gaps")]
    pub time_gaps: usize,
    #[serde(default)]
    pub known: usize,
    #[serde(default)]
    pub unknown: usize,
    #[serde(default, rename = "verify_next")]
    pub verify_next: usize,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionCoverage {
    #[serde(default)]
    pub session_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub product: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub start: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub end: String,
    #[serde(default)]
    pub events: usize,
    #[serde(
        default,
        rename = "events_without_timestamp",
        skip_serializing_if = "is_zero"
    )]
    pub untimed: usize,
    #[serde(default, rename = "median_spacing_seconds")]
    pub cadence_seconds: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<TimeGap>,
    #[serde(default, rename = "time_gaps_omitted", skip_serializing_if = "is_zero")]
    pub gaps_omitted: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TimeGap {
    #[serde(default)]
    pub start: String,
    #[serde(default)]
    pub end: String,
    #[serde(default)]
    pub seconds: i64,
    #[serde(default, rename = "last_record_before")]
    pub before_ref: String,
    #[serde(default, rename = "first_record_after")]
    pub after_ref: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Signal {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence_ref: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Acquisition {
    #[serde(default)]
    pub rounds: Vec<Round>,
    #[serde(default)]
    pub products: Vec<ProductWindow>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Round {
    #[serde(default)]
    pub round: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub started_utc: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub completed_utc: String,
    #[serde(default, rename = "artifacts_ok")]
    pub fresh: i32,
    #[serde(default, rename = "artifacts_carried_forward")]
    pub carried: i32,
    #[serde(default, rename = "artifacts_not_acquired")]
    pub failed: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProductWindow {
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub events: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub earliest_evidence: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub latest_evidence: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub first_collected: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_collected: String,
    #[serde(
        default,
        rename = "collection_lag_seconds",
        skip_serializing_if = "is_zero_i64"
    )]
    pub lag_seconds: i64,
    #[serde(default)]
    pub artifacts: usize,
    #[serde(default, rename = "artifacts_fresh")]
    pub fresh: usize,
    #[serde(default, rename = "artifacts_carried_forward")]
    pub carried: usize,
    #[serde(default, rename = "paths_not_present", skip_serializing_if = "is_zero")]
    pub not_present: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub not_acquired: BTreeMap<String, usize>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WitnessCoverage {
    #[serde(default)]
    pub sources: Vec<WitnessSource>,
    #[serde(default)]
    pub activity: Vec<ActivityRange>,
    #[serde(default, rename = "activity_omitted", skip_serializing_if = "is_zero")]
    pub activity_omitted: usize,
    #[serde(default)]
    pub actions: Vec<ActionCoverage>,
    #[serde(default, rename = "narrative_claims")]
    pub narrative_claims: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kind_coverage: Vec<KindCoverage>,
    #[serde(
        default,
        rename = "collection_health",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub collection_health: Vec<SourceHealth>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WitnessSource {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub start: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub end: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub records: usize,
    #[serde(default, rename = "tool_calls_verified")]
    pub verified: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ActivityRange {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default)]
    pub start: String,
    #[serde(default)]
    pub end: String,
    #[serde(default, rename = "tool_calls")]
    pub tool_calls: usize,
    #[serde(default, rename = "shell_commands")]
    pub shell: usize,
    #[serde(default, rename = "network_actions")]
    pub network: usize,
    #[serde(default, rename = "cloud_commands")]
    pub cloud: usize,
    #[serde(default, rename = "file_writes")]
    pub file_writes: usize,
    #[serde(default, rename = "endpoint_coverage")]
    pub coverage: String,
    #[serde(default)]
    pub unverified: usize,
    #[serde(default, rename = "verified_by", skip_serializing_if = "Vec::is_empty")]
    pub verified_by: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ActionCoverage {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub verified: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub partial: usize,
    #[serde(default)]
    pub disproved: usize,
    #[serde(default)]
    pub unverified: usize,
    #[serde(
        default,
        rename = "unverified_reasons",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub reasons: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Clock {
    #[serde(default, rename = "events_after_collection")]
    pub future_events: usize,
    #[serde(
        default,
        rename = "events_after_collection_examples",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub future_examples: Vec<ClockExample>,
    #[serde(default, rename = "out_of_order")]
    pub out_of_order: Vec<OutOfOrder>,
    #[serde(default, rename = "transcript_mtime_before_last_record")]
    pub transcript_mtime: Vec<ClockExample>,
    #[serde(
        default,
        rename = "endpoint_offset",
        skip_serializing_if = "Option::is_none"
    )]
    pub endpoint_offset: Option<Offset>,
    #[serde(default, rename = "witness_mtime_before_write")]
    pub witness_files: Vec<ClockExample>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub omitted: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClockExample {
    #[serde(default, rename = "evidence_ref")]
    pub evidence_ref: String,
    #[serde(default)]
    pub recorded: String,
    #[serde(default)]
    pub reference: String,
    #[serde(default)]
    pub basis: String,
    #[serde(default)]
    pub seconds: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OutOfOrder {
    #[serde(default, rename = "logical_path")]
    pub path: String,
    #[serde(default)]
    pub count: usize,
    #[serde(default, rename = "max_step_back_seconds")]
    pub max_step_back_secs: i64,
    #[serde(default, rename = "example_ref")]
    pub example_ref: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Offset {
    #[serde(default)]
    pub pairs: usize,
    #[serde(default, rename = "median_ms")]
    pub median_ms: i64,
    #[serde(default, rename = "min_ms")]
    pub min_ms: i64,
    #[serde(default, rename = "max_ms")]
    pub max_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Chains {
    #[serde(default, rename = "orphan_agents")]
    pub orphans: Vec<AgentRef>,
    #[serde(default, rename = "spawned_agents_without_records")]
    pub missing_subagents: Vec<AgentRef>,
    #[serde(default, rename = "spawns_citing_unknown_tool_call")]
    pub spawn_without_call: Vec<AgentRef>,
    #[serde(default, rename = "parent_agent_not_in_evidence")]
    pub unknown_parents: Vec<AgentRef>,
    #[serde(default, rename = "tool_results_without_call")]
    pub results_without_call: Vec<SessionRef>,
    #[serde(default, rename = "conversation_chain_breaks")]
    pub broken_dag: Vec<SessionRef>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentRef {
    #[serde(default, rename = "agent_id")]
    pub agent_id: String,
    #[serde(
        default,
        rename = "parent_agent_id",
        skip_serializing_if = "String::is_empty"
    )]
    pub parent_agent_id: String,
    #[serde(
        default,
        rename = "tool_call_id",
        skip_serializing_if = "String::is_empty"
    )]
    pub tool_call_id: String,
    #[serde(
        default,
        rename = "session_id",
        skip_serializing_if = "String::is_empty"
    )]
    pub session_id: String,
    #[serde(
        default,
        rename = "evidence_ref",
        skip_serializing_if = "String::is_empty"
    )]
    pub evidence_ref: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionRef {
    #[serde(default, rename = "session_id")]
    pub session_id: String,
    #[serde(default)]
    pub count: usize,
    #[serde(default, rename = "example_ref")]
    pub example_ref: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Item {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub collect: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub count: usize,
    #[serde(
        default,
        rename = "evidence_refs",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub refs: Vec<String>,
}

/// Compute the coverage report. It never fails: input it cannot use
/// becomes a limit in the report.
pub fn build(in_: Input, mut o: Options) -> Report {
    o.defaults();
    let mut r = Report {
        schema: SCHEMA.to_string(),
        case_id: in_.case_id.clone(),
        host: in_.host.clone(),
        thresholds: Thresholds {
            min_gap_seconds: o.min_gap.as_secs() as i64,
            cadence_factor: o.cadence_factor,
            clock_tolerance_seconds: o.clock_tolerance.as_secs() as i64,
            activity_join_seconds: o.activity_join.as_secs() as i64,
        },
        ..Default::default()
    };
    let mut b = Builder {
        in_: &in_,
        o: &o,
        r: &mut r,
        ts: Vec::new(),
        by_id: HashMap::new(),
        art_by_id: HashMap::new(),
        match_by: HashMap::new(),
        verified: HashMap::new(),
        decisions: HashMap::new(),
    };
    b.index();
    b.sessions();
    b.integrity();
    b.acquisition();
    b.witness();
    b.clock();
    b.chains();
    b.limits();
    b.finish();
    r
}

/// Go-named alias for [`build`].
#[allow(non_snake_case)]
pub fn Build(in_: Input, o: Options) -> Report {
    build(in_, o)
}

/// The evidence reference format every finding uses.
pub fn evidence_ref(ev: &Event) -> String {
    let id: String = ev.source_artifact.chars().take(12).collect();
    format!(
        "{}:{} (artifact {}, offset {})",
        ev.source_logical_path.as_deref().unwrap_or(""),
        ev.source_line,
        id,
        ev.source_offset
    )
}

/// Go-named alias for [`evidence_ref`].
#[allow(non_snake_case)]
pub fn Ref(ev: &Event) -> String {
    evidence_ref(ev)
}

/// Print the report for a terminal: the summary line, then the
/// known / unknown / verify-next items, then the limits.
pub fn write_text<W: IoWrite>(w: &mut W, r: &Report) -> io::Result<()> {
    let host = if r.host.is_empty() {
        String::new()
    } else {
        format!(" (host {})", agentdfir_sanitize::terminal(&r.host))
    };
    writeln!(
        w,
        "Coverage for case {}{}",
        agentdfir_sanitize::terminal(&r.case_id),
        host
    )?;
    let s = &r.summary;
    let partly = if s.partial > 0 {
        format!(" ({} only partly)", s.partial)
    } else {
        String::new()
    };
    writeln!(
        w,
        "  {} session(s) · {} tool call(s): {} confirmed{}, {} disproved, {} unverified · {} time gap(s)",
        s.sessions, s.tool_calls, s.verified, partly, s.disproved, s.unverified, s.time_gaps
    )?;
    for (status, title) in [
        (KNOWN, "KNOWN"),
        (UNKNOWN, "UNKNOWN"),
        (VERIFY_NEXT, "VERIFY NEXT — what to collect"),
    ] {
        let mut n = 0;
        for it in &r.items {
            if it.status != status {
                continue;
            }
            if n == 0 {
                writeln!(w, "\n{title}")?;
            }
            n += 1;
            writeln!(
                w,
                "  - [{}] {}",
                it.category,
                agentdfir_sanitize::terminal(&it.text)
            )?;
            if !it.collect.is_empty() {
                writeln!(
                    w,
                    "      Collect: {}",
                    agentdfir_sanitize::terminal(&it.collect)
                )?;
            }
            for reference in &it.refs {
                writeln!(
                    w,
                    "      Evidence: {}",
                    agentdfir_sanitize::terminal(reference)
                )?;
            }
        }
    }
    if r.truncated {
        writeln!(
            w,
            "\nSome lists were cut at their bound; --json prints the full structured report."
        )?;
    }
    writeln!(w, "\nLimits")?;
    for l in &r.limits {
        writeln!(w, "  - {l}")?;
    }
    Ok(())
}

/// Go-named alias for [`write_text`].
#[allow(non_snake_case)]
pub fn WriteText<W: IoWrite>(w: &mut W, r: &Report) -> io::Result<()> {
    write_text(w, r)
}

struct Builder<'a> {
    in_: &'a Input,
    o: &'a Options,
    r: &'a mut Report,
    ts: Vec<Option<i64>>,
    by_id: HashMap<String, usize>,
    art_by_id: HashMap<String, ArtifactRecord>,
    match_by: HashMap<String, Match>,
    verified: HashMap<String, String>,
    decisions: HashMap<String, String>,
}

impl<'a> Builder<'a> {
    fn add(&mut self, it: Item) {
        let mut it = it;
        if it.refs.len() > self.o.max_examples {
            it.refs.truncate(self.o.max_examples);
        }
        self.r.items.push(it);
    }

    fn index(&mut self) {
        self.ts = self
            .in_
            .events
            .iter()
            .map(|ev| parse_ts(ev.timestamp.as_deref().unwrap_or("")))
            .collect();
        for (i, ev) in self.in_.events.iter().enumerate() {
            self.by_id.insert(ev.event_id.clone(), i);
        }
        if let Some(man) = &self.in_.manifest {
            for a in man.current() {
                if !a.artifact_id.is_empty() {
                    self.art_by_id.insert(a.artifact_id.clone(), a);
                }
            }
        }
        if let Some(c) = &self.in_.correlation {
            for m in &c.matches {
                self.match_by.insert(m.event_id.clone(), m.clone());
            }
        }
        for ev in &self.in_.events {
            if ev.event_type != EVENT_TOOL_CALL || !is_verified(ev) {
                continue;
            }
            self.verified
                .insert(ev.event_id.clone(), verified_by(ev, &self.match_by));
        }
    }

    fn sessions(&mut self) {
        struct Acc {
            product: String,
            idx: Vec<usize>,
            untimed: usize,
        }
        let mut by_sess: HashMap<String, Acc> = HashMap::new();
        for (i, ev) in self.in_.events.iter().enumerate() {
            let Some(sid) = ev.session_id.as_deref().filter(|s| !s.is_empty()) else {
                continue;
            };
            let entry = by_sess.entry(sid.to_string()).or_insert_with(|| Acc {
                product: ev.product.as_deref().unwrap_or("").to_string(),
                idx: Vec::new(),
                untimed: 0,
            });
            if self.ts[i].is_none() {
                entry.untimed += 1;
                continue;
            }
            entry.idx.push(i);
        }
        let mut gap_items: Vec<Item> = Vec::new();
        for sid in sorted_keys(&by_sess) {
            let a = &by_sess[&sid];
            let mut sc = SessionCoverage {
                session_id: sid.clone(),
                product: a.product.clone(),
                events: a.idx.len() + a.untimed,
                untimed: a.untimed,
                ..Default::default()
            };
            let mut idx = a.idx.clone();
            idx.sort_by(|&x, &y| self.ts[x].cmp(&self.ts[y]));
            if let (Some(first), Some(last)) = (idx.first(), idx.last()) {
                sc.start = rfc(self.ts[*first].unwrap());
                sc.end = rfc(self.ts[*last].unwrap());
            }
            let mut deltas: Vec<i64> = Vec::new();
            for k in 1..idx.len() {
                let d = self.ts[idx[k]].unwrap() - self.ts[idx[k - 1]].unwrap();
                if d > 0 {
                    deltas.push(d);
                }
            }
            let med = median_i64(&deltas);
            sc.cadence_seconds = med as f64;
            let mut threshold = self.o.min_gap.as_secs() as i64;
            if let Some(f) = med.checked_mul(self.o.cadence_factor as i64) {
                if f > threshold {
                    threshold = f;
                }
            }
            for k in 1..idx.len() {
                let prev = &self.in_.events[idx[k - 1]];
                let next = &self.in_.events[idx[k]];
                let d = self.ts[idx[k]].unwrap() - self.ts[idx[k - 1]].unwrap();
                if d < threshold {
                    continue;
                }
                self.r.summary.time_gaps += 1;
                if sc.gaps.len() >= self.o.max_gaps_per_session {
                    sc.gaps_omitted += 1;
                    self.r.truncated = true;
                    continue;
                }
                let g = TimeGap {
                    start: rfc(self.ts[idx[k - 1]].unwrap()),
                    end: rfc(self.ts[idx[k]].unwrap()),
                    seconds: d,
                    before_ref: evidence_ref(prev),
                    after_ref: evidence_ref(next),
                };
                sc.gaps.push(g.clone());
                gap_items.push(Item {
                    status: UNKNOWN.to_string(),
                    category: CAT_TRANSCRIPT.to_string(),
                    text: format!(
                        "Session {sid} has no transcript records for {} ({} to {}); its median spacing is {}. The session may have been idle or records may be missing; the transcript alone cannot say which.",
                        human_secs(d),
                        clock(self.ts[idx[k - 1]].unwrap()),
                        clock(self.ts[idx[k]].unwrap()),
                        human_secs(med)
                    ),
                    refs: vec![g.before_ref, g.after_ref],
                    ..Default::default()
                });
            }
            if a.untimed > 0 {
                gap_items.push(Item {
                    status: UNKNOWN.to_string(),
                    category: CAT_TRANSCRIPT.to_string(),
                    count: a.untimed,
                    text: format!(
                        "Session {sid} has {} record(s) without a usable timestamp; they cannot be placed in time.",
                        a.untimed
                    ),
                    ..Default::default()
                });
            }
            self.r.sessions.push(sc);
        }
        self.add_bounded(gap_items, "time gap");
    }

    fn add_bounded(&mut self, items: Vec<Item>, kind: &str) {
        let total = items.len();
        for (i, it) in items.into_iter().enumerate() {
            if i >= self.o.max_items_per_kind {
                let rest = total - i;
                self.r.truncated = true;
                self.add(Item {
                    status: it.status,
                    category: it.category,
                    count: rest,
                    text: format!(
                        "{rest} more {kind} item(s) not listed here; the structured sections above list them."
                    ),
                    ..Default::default()
                });
                return;
            }
            self.add(it);
        }
    }

    fn integrity(&mut self) {
        let mut sigs: Vec<Signal> = Vec::new();
        for ev in &self.in_.events {
            match ev.event_type.as_str() {
                x if x == EVENT_TRACE_GAP => sigs.push(Signal {
                    session_id: ev.session_id.clone().unwrap_or_default(),
                    code: "TRACE_GAP".to_string(),
                    detail: "malformed or truncated region in the transcript".to_string(),
                    evidence_ref: evidence_ref(ev),
                }),
                x if x == EVENT_SESSION_META && ev.result.as_deref() == Some("chain_break") => sigs
                    .push(Signal {
                        session_id: ev.session_id.clone().unwrap_or_default(),
                        code: "CHAIN_BREAK".to_string(),
                        detail: "a record names a parent record that is not in the transcript"
                            .to_string(),
                        evidence_ref: evidence_ref(ev),
                    }),
                _ => {}
            }
        }
        let rules: HashMap<&str, &str> = [
            (
                "TRANSCRIPT_REWRITTEN",
                "the transcript differs from what the monitor journal recorded",
            ),
            (
                "TRANSCRIPT_TRUNCATED",
                "the transcript is shorter than the monitor journal recorded",
            ),
            (
                "TRANSCRIPT_REPLACED",
                "the transcript file was replaced after the monitor journal recorded it",
            ),
            (
                "TRANSCRIPT_DELETED",
                "a transcript the monitor journal recorded is gone",
            ),
            ("SESSION_TAMPERING", "the transcript shows signs of editing"),
        ]
        .into_iter()
        .collect();
        for f in &self.in_.findings {
            let Some(detail) = rules.get(f.rule_id.as_str()) else {
                continue;
            };
            let reference = f.evidence_refs.first().cloned().unwrap_or_default();
            sigs.push(Signal {
                session_id: f.session_id.clone().unwrap_or_default(),
                code: f.rule_id.clone(),
                detail: detail.to_string(),
                evidence_ref: reference,
            });
        }
        sigs.sort_by(|a, b| {
            a.session_id
                .cmp(&b.session_id)
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.evidence_ref.cmp(&b.evidence_ref))
        });
        self.r.integrity = sigs.clone();
        // One item per session and code.
        let mut grouped: Vec<((String, String), Vec<Signal>)> = Vec::new();
        for s in &sigs {
            let key = (s.session_id.clone(), s.code.clone());
            match grouped.iter_mut().find(|(k, _)| *k == key) {
                Some((_, v)) => v.push(s.clone()),
                None => grouped.push((key, vec![s.clone()])),
            }
        }
        let mut items: Vec<Item> = Vec::new();
        for ((sess, code), g) in &grouped {
            let where_ = if sess.is_empty() {
                "A transcript".to_string()
            } else {
                format!("Session {sess}")
            };
            items.push(Item {
                status: UNKNOWN.to_string(),
                category: CAT_TRANSCRIPT.to_string(),
                count: g.len(),
                refs: g.iter().map(|s| s.evidence_ref.clone()).collect(),
                text: format!(
                    "{where_}: {} ({code}, {} record(s)). What was in the affected part is not in the case.",
                    g[0].detail,
                    g.len()
                ),
                ..Default::default()
            });
        }
        self.add_bounded(items, "transcript integrity");
    }

    fn acquisition(&mut self) {
        if let Some(ci) = &self.in_.case_info {
            for rd in &ci.rounds {
                self.r.acquisition.rounds.push(Round {
                    round: rd.round,
                    started_utc: rd.started_utc.clone(),
                    completed_utc: rd.completed_utc.clone(),
                    fresh: rd.artifacts_ok,
                    carried: rd.artifacts_carried_forward,
                    failed: rd.artifacts_not_acquired,
                });
            }
        }
        let mut prods: BTreeMap<String, ProductWindow> = BTreeMap::new();
        let mut ev_min: HashMap<String, i64> = HashMap::new();
        let mut ev_max: HashMap<String, i64> = HashMap::new();
        for (i, ev) in self.in_.events.iter().enumerate() {
            let key = product_key(ev.product.as_deref().unwrap_or(""));
            let w = prods.entry(key.clone()).or_insert_with(|| ProductWindow {
                product: key.clone(),
                ..Default::default()
            });
            w.events += 1;
            if let Some(t) = self.ts[i] {
                ev_min
                    .entry(key.clone())
                    .and_modify(|m| *m = (*m).min(t))
                    .or_insert(t);
                ev_max
                    .entry(key.clone())
                    .and_modify(|m| *m = (*m).max(t))
                    .or_insert(t);
            }
        }
        let mut col_min: HashMap<String, i64> = HashMap::new();
        let mut col_max: HashMap<String, i64> = HashMap::new();
        if let Some(man) = &self.in_.manifest {
            for a in man.current() {
                let key = product_key(&a.product);
                let w = prods.entry(key.clone()).or_insert_with(|| ProductWindow {
                    product: key.clone(),
                    ..Default::default()
                });
                match a.status.as_str() {
                    x if x == STATUS_OK => {
                        w.artifacts += 1;
                        if a.acquired_in_round != 0 && a.round != 0 && a.acquired_in_round < a.round
                        {
                            w.carried += 1;
                        } else {
                            w.fresh += 1;
                        }
                    }
                    x if x == STATUS_NOT_PRESENT => w.not_present += 1,
                    _ => {
                        *w.not_acquired.entry(a.status.clone()).or_insert(0) += 1;
                    }
                }
                if let Some(t) = parse_ts(&a.collected_utc) {
                    col_min
                        .entry(key.clone())
                        .and_modify(|m| *m = (*m).min(t))
                        .or_insert(t);
                    col_max
                        .entry(key.clone())
                        .and_modify(|m| *m = (*m).max(t))
                        .or_insert(t);
                }
            }
        }
        let mut known: Vec<Item> = Vec::new();
        let mut unknown: Vec<Item> = Vec::new();
        let mut next: Vec<Item> = Vec::new();
        for (p, mut w) in prods {
            if let Some(t) = ev_min.get(&p) {
                w.earliest_evidence = rfc(*t);
            }
            if let Some(t) = ev_max.get(&p) {
                w.latest_evidence = rfc(*t);
            }
            if let Some(t) = col_min.get(&p) {
                w.first_collected = rfc(*t);
            }
            if let Some(t) = col_max.get(&p) {
                w.last_collected = rfc(*t);
                if let Some(e) = ev_max.get(&p) {
                    w.lag_seconds = t - e;
                }
            }
            if w.events > 0 && !w.earliest_evidence.is_empty() {
                let mut txt = format!(
                    "{}: transcript evidence spans {} to {} ({} events).",
                    p,
                    clock(ev_min[&p]),
                    clock(ev_max[&p]),
                    w.events
                );
                if !w.last_collected.is_empty() {
                    txt += &format!(" Last collected {}.", clock(col_max[&p]));
                }
                known.push(Item {
                    status: KNOWN.to_string(),
                    category: CAT_ACQUISITION.to_string(),
                    text: txt,
                    ..Default::default()
                });
            }
            if w.artifacts > 0 {
                let mut txt = format!(
                    "{}: {} artifact(s) in the case, {} read in the round that recorded them",
                    p, w.artifacts, w.fresh
                );
                if w.carried > 0 {
                    txt += &format!(
                        ", {} carried forward unchanged from an earlier round (preserved then, not re-read since)",
                        w.carried
                    );
                }
                known.push(Item {
                    status: KNOWN.to_string(),
                    category: CAT_ACQUISITION.to_string(),
                    text: format!("{txt}."),
                    ..Default::default()
                });
            }
            let n: usize = w.not_acquired.values().sum();
            if n > 0 {
                unknown.push(Item {
                    status: UNKNOWN.to_string(),
                    category: CAT_ACQUISITION.to_string(),
                    count: n,
                    text: format!(
                        "{}: {} artifact(s) were found but not acquired ({}); their content is not in the case.",
                        p,
                        n,
                        map_list(&w.not_acquired)
                    ),
                    ..Default::default()
                });
                next.push(Item {
                    status: VERIFY_NEXT.to_string(),
                    category: CAT_ACQUISITION.to_string(),
                    count: n,
                    text: format!("{p}: {n} artifact(s) were not acquired."),
                    collect: not_acquired_advice(&w.not_acquired),
                    ..Default::default()
                });
            }
            self.r.acquisition.products.push(w);
        }
        self.add_bounded(known, "acquisition");
        self.add_bounded(unknown, "acquisition");
        self.add_bounded(next, "acquisition");
    }

    fn witness(&mut self) {
        let c = self.in_.correlation.as_ref();
        let mut ep_start: Option<i64> = None;
        let mut ep_end: Option<i64> = None;
        let mut window = Duration::from_secs(3);
        let mut verified_by: BTreeMap<String, usize> = BTreeMap::new();
        for src in self.verified.values() {
            *verified_by.entry(src.clone()).or_insert(0) += 1;
        }
        if let Some(c) = c {
            if let Some(s) = parse_ts(&c.coverage_start) {
                ep_start = Some(s);
                ep_end = parse_ts(&c.coverage_end);
                for m in &c.matches {
                    if m.witness == WITNESS_ENDPOINT && m.window_ms > 0 {
                        window = Duration::from_millis(m.window_ms as u64);
                        break;
                    }
                }
                self.r.witness.sources.push(WitnessSource {
                    name: "endpoint telemetry".to_string(),
                    start: rfc(s),
                    end: ep_end.map(rfc).unwrap_or_default(),
                    records: c
                        .records
                        .saturating_sub(c.cloud_records)
                        .saturating_sub(c.witness_records)
                        .saturating_sub(c.context_records),
                    verified: verified_by.get("endpoint telemetry").copied().unwrap_or(0),
                    note: "process, file and network records imported with --endpoint; inside this range a command with no matching process is DISPROVED".to_string(),

                });
            }
            if c.cloud_records > 0 {
                self.r.witness.sources.push(WitnessSource {
                    name: "cloud audit log".to_string(),
                    start: c.cloud_coverage_start.clone(),
                    end: c.cloud_coverage_end.clone(),
                    records: c.cloud_records,
                    verified: verified_by.get("cloud audit log").copied().unwrap_or(0),
                    note: "control-plane records; a miss is never a contradiction (the export may cover another account)".to_string(),

                });
            }
            if c.witness_records > 0 || verified_by.get(SRC_SIGHTINGS).is_some_and(|&n| n > 0) {
                self.r.witness.sources.push(WitnessSource {
                    name: SRC_SIGHTINGS.to_string(),
                    records: c.witness_records,
                    verified: verified_by.get(SRC_SIGHTINGS).copied().unwrap_or(0),
                    note: "partial-coverage logs: they corroborate, never contradict and never widen coverage; a DNS lookup or ssh login only PARTLY CONFIRMS".to_string(),
                    ..Default::default()
                });
            }
            if c.context_records > 0 {
                let kinds: Vec<String> = c
                    .context_kinds
                    .iter()
                    .map(|(k, n)| format!("{k} {n}"))
                    .collect();
                self.r.witness.sources.push(WitnessSource {
                    name: "Windows event log context".to_string(),
                    records: c.context_records,
                    note: format!(
                        "telemetry present: {}; read by the Windows persistence and credential rules, never used to confirm or disprove a tool call",
                        kinds.join(", ")
                    ),
                    ..Default::default()
                });
            }
            if let Some(&n) = verified_by.get(SRC_EVENT_LOG) {
                if n > 0 {
                    self.r.witness.sources.push(WitnessSource {
                        name: SRC_EVENT_LOG.to_string(),
                        verified: n,
                        note: "PowerShell 4104 script blocks and 4688 without a command line; corroborate only, an image name only PARTLY CONFIRMS".to_string(),
                        ..Default::default()
                    });
                }
            }
        }
        if let Some(wr) = &self.in_.witness {
            self.r.witness.sources.push(WitnessSource {
                name: "host witness".to_string(),
                start: wr.gathered_utc.clone(),
                end: wr.gathered_utc.clone(),
                records: wr.files.len() + wr.repos.len(),
                verified: verified_by.get("host witness").copied().unwrap_or(0),
                note: "file state at acquisition: confirms that claimed writes are on disk, not when they happened".to_string(),

            });
        }
        if let Some(&n) = verified_by.get("shell history") {
            if n > 0 {
                self.r.witness.sources.push(WitnessSource {
                    name: "shell history".to_string(),
                    verified: n,
                    note: "history lines carry no reliable time; never contradicts".to_string(),
                    ..Default::default()
                });
            }
        }
        if let Some(&n) = verified_by.get("independent source (not named on the event)") {
            if n > 0 {
                self.r.witness.sources.push(WitnessSource {
                    name: "independent source (not named on the event)".to_string(),
                    verified: n,
                    ..Default::default()
                });
            }
        }
        if let Some(c) = c {
            self.r.witness.kind_coverage = c.kind_coverage.clone();
            self.r.witness.collection_health = c.health.clone();
            for d in &c.decisions {
                self.decisions
                    .insert(d.event_id.clone(), d.coverage.clone());
            }
            for h in &c.health {
                match h.verdict.as_str() {
                    "PARTIAL" => self.add(Item {
                        status: UNKNOWN.to_string(),
                        category: CAT_WITNESS.to_string(),
                        count: h.gaps + h.drops.len() + h.drops_omitted,
                        text: format!(
                            "Telemetry {} is PARTIAL: {} sequence gap(s) and {} drop signal(s). Inside the affected intervals a missing record proves nothing, so no tool call there is DISPROVED.",
                            h.file,
                            h.gaps,
                            h.drops.len() + h.drops_omitted
                        ),
                        ..Default::default()
                    }),
                    "UNKNOWN" => self.add(Item {
                        status: UNKNOWN.to_string(),
                        category: CAT_WITNESS.to_string(),
                        text: format!(
                            "Telemetry {} carries no sequence numbers: its completeness is unverified (absence is still evaluated inside its coverage, as before).",
                            h.file
                        ),
                        ..Default::default()
                    }),
                    _ => {}
                }
            }
        }
        let window_secs = window.as_secs() as i64;
        let in_ep = |t: i64| -> bool {
            match (ep_start, ep_end) {
                (Some(s), Some(e)) => t >= s - window_secs && t <= e + window_secs,
                _ => false,
            }
        };
        let mut actions: BTreeMap<String, ActionCoverage> = BTreeMap::new();
        let mut timed: Vec<(usize, String)> = Vec::new();
        for (i, ev) in self.in_.events.iter().enumerate() {
            if ev.event_type == EVENT_MODEL_RESPONSE && ev.corroboration_state == STATE_REPORTED {
                self.r.witness.narrative_claims += 1;
            }
            if ev.event_type != EVENT_TOOL_CALL {
                continue;
            }
            self.r.summary.tool_calls += 1;
            let act = action_of(ev);
            let ac = actions
                .entry(act.clone())
                .or_insert_with(|| ActionCoverage {
                    action: act.clone(),
                    ..Default::default()
                });
            ac.total += 1;
            if is_verified(ev) {
                ac.verified += 1;
                self.r.summary.verified += 1;
                if ev.corroboration_state == STATE_PARTIAL {
                    ac.partial += 1;
                    self.r.summary.partial += 1;
                }
            } else if ev.corroboration_state == STATE_CONTRADICTED {
                ac.disproved += 1;
                self.r.summary.disproved += 1;
            } else {
                ac.unverified += 1;
                self.r.summary.unverified += 1;
                *ac.reasons.entry(self.reason(i, &act, &in_ep)).or_insert(0) += 1;
            }
            if self.ts[i].is_some() {
                timed.push((i, act));
            }
        }
        self.r.witness.actions = actions.into_values().collect();
        // Activity ranges: per host, tool calls joined while the silence
        // between them stays under ActivityJoin.
        timed.sort_by(|&(x, _), &(y, _)| {
            let hx = self.in_.events[x].host.as_deref().unwrap_or("");
            let hy = self.in_.events[y].host.as_deref().unwrap_or("");
            hx.cmp(hy).then_with(|| self.ts[x].cmp(&self.ts[y]))
        });
        let mut ranges: Vec<ActivityRange> = Vec::new();
        let mut cur: Option<ActivityRange> = None;
        let mut cur_start: i64 = 0;
        let mut cur_end: i64 = 0;
        let mut cur_verified: HashSet<String> = HashSet::new();
        let flush = |cur: &mut Option<ActivityRange>,
                     cur_start: &mut i64,
                     cur_end: &mut i64,
                     cur_verified: &mut HashSet<String>,
                     ranges: &mut Vec<ActivityRange>| {
            let Some(mut range) = cur.take() else {
                return;
            };
            range.start = rfc(*cur_start);
            range.end = rfc(*cur_end);
            range.coverage = match (ep_start, ep_end) {
                (Some(_), Some(_)) if in_ep(*cur_start) && in_ep(*cur_end) => "full".to_string(),
                (Some(s), Some(e))
                    if *cur_end >= s - window_secs && *cur_start <= e + window_secs =>
                {
                    "partial".to_string()
                }
                _ => "none".to_string(),
            };
            range.verified_by = cur_verified.iter().cloned().collect();
            range.verified_by.sort();
            ranges.push(range);
            *cur_start = 0;
            *cur_end = 0;
            cur_verified.clear();
        };
        for (i, act) in &timed {
            let ev = &self.in_.events[*i];
            let t = self.ts[*i].unwrap();
            let host = ev.host.as_deref().unwrap_or("");
            if cur.is_none()
                || host != cur.as_ref().map(|c| c.host.as_str()).unwrap_or("")
                || t - cur_end > self.o.activity_join.as_secs() as i64
            {
                flush(
                    &mut cur,
                    &mut cur_start,
                    &mut cur_end,
                    &mut cur_verified,
                    &mut ranges,
                );
                cur = Some(ActivityRange {
                    host: host.to_string(),
                    ..Default::default()
                });
                cur_start = t;
                cur_verified.clear();
            }
            cur_end = t;
            let range = cur.as_mut().unwrap();
            range.tool_calls += 1;
            match act.as_str() {
                "shell_command" => range.shell += 1,
                "network" => range.network += 1,
                "cloud_command" => range.cloud += 1,
                "file_write" => range.file_writes += 1,
                _ => {}
            }
            if let Some(src) = self.verified.get(&ev.event_id) {
                cur_verified.insert(src.clone());
            } else if ev.corroboration_state != STATE_CONTRADICTED {
                range.unverified += 1;
            }
        }
        flush(
            &mut cur,
            &mut cur_start,
            &mut cur_end,
            &mut cur_verified,
            &mut ranges,
        );
        self.next_from_ranges(&ranges);
        if ranges.len() > self.o.max_ranges {
            self.r.witness.activity_omitted = ranges.len() - self.o.max_ranges;
            ranges.truncate(self.o.max_ranges);
            self.r.truncated = true;
        }
        self.r.witness.activity = ranges;
        let s = self.r.summary.clone();
        if s.tool_calls > 0 {
            let mut txt = format!(
                "{} of {} tool call(s) are CONFIRMED by an independent source",
                s.verified, s.tool_calls
            );
            if s.partial > 0 {
                txt = format!(
                    "{} of {} tool call(s) are checked by an independent source: {} CONFIRMED, {} PARTLY CONFIRMED",
                    s.verified, s.tool_calls, s.verified - s.partial, s.partial
                );
            }
            if !verified_by.is_empty() {
                txt += &format!(" ({})", map_list(&verified_by));
            }
            self.add(Item {
                status: KNOWN.to_string(),
                category: CAT_WITNESS.to_string(),
                count: s.verified,
                text: format!("{txt}."),
                ..Default::default()
            });
        }
        if s.disproved > 0 {
            self.add(Item {
                status: KNOWN.to_string(),
                category: CAT_WITNESS.to_string(),
                count: s.disproved,
                text: format!(
                    "{} tool call(s) are DISPROVED: endpoint telemetry covering their time shows no matching process.",
                    s.disproved
                ),
                ..Default::default()
            });
        }
        let actions_snapshot = self.r.witness.actions.clone();
        for ac in &actions_snapshot {
            if ac.unverified == 0 {
                continue;
            }
            self.add(Item {
                status: UNKNOWN.to_string(),
                category: CAT_WITNESS.to_string(),
                count: ac.unverified,
                text: format!(
                    "{} {} tool call(s) are unverified: {}.",
                    ac.unverified,
                    ac.action.replace('_', " "),
                    reason_list(&ac.reasons)
                ),
                ..Default::default()
            });
        }
        if self.r.witness.narrative_claims > 0 {
            self.add(Item {
                status: UNKNOWN.to_string(),
                category: CAT_WITNESS.to_string(),
                count: self.r.witness.narrative_claims,
                text: format!(
                    "{} model response(s) are narrative (CLAIMED). What the model said it did is checked only where a tool call records it.",
                    self.r.witness.narrative_claims
                ),
                ..Default::default()
            });
        }
        if ep_start.is_none() && s.tool_calls > 0 {
            self.add(Item {
                status: VERIFY_NEXT.to_string(),
                category: CAT_WITNESS.to_string(),
                count: s.unverified,
                text: "No endpoint telemetry was imported, so no tool call could be confirmed or disproved by the operating system.".to_string(),
                collect: "Process, file and network telemetry from the host for the activity ranges listed (Sysmon, auditd, EDR export, eslogger), then: agentdfir analyze <case> --endpoint <log>.".to_string(),
                ..Default::default()
            });
        }
        if self.in_.witness.is_none() && s.tool_calls > 0 {
            self.add(Item {
                status: VERIFY_NEXT.to_string(),
                category: CAT_WITNESS.to_string(),
                text: "The case has no host witness, so no claimed file write was checked against the disk.".to_string(),
                collect: "Collect on the live host with agentdfir run (or collect --live), which records the state of every file the agent claimed to write.".to_string(),
                ..Default::default()
            });
        }
    }

    fn reason(&self, i: usize, act: &str, in_ep: &dyn Fn(i64) -> bool) -> String {
        let ev = &self.in_.events[i];
        if self.ts[i].is_none() {
            return REASON_NO_TIMESTAMP.to_string();
        }
        if ev.command.as_deref().unwrap_or("").is_empty()
            && ev.file.as_deref().unwrap_or("").is_empty()
            && ev.network_destination.as_deref().unwrap_or("").is_empty()
        {
            return REASON_NOT_CHECKABLE.to_string();
        }
        if !ev.witness_note.as_deref().unwrap_or("").is_empty() && act == "file_write" {
            return REASON_WITNESS_NO_MATCH.to_string();
        }
        match self.decisions.get(&ev.event_id).map(String::as_str) {
            Some(x) if x == COVER_PARTIAL => return REASON_PARTIAL.to_string(),
            Some(x) if x == COVER_NO_KIND => return REASON_NO_KIND.to_string(),
            _ => {}
        }
        if in_ep(self.ts[i].unwrap()) {
            REASON_NO_MATCH.to_string()
        } else {
            REASON_NO_TELEMETRY.to_string()
        }
    }

    fn next_from_ranges(&mut self, ranges: &[ActivityRange]) {
        let mut items: Vec<Item> = Vec::new();
        for rg in ranges {
            if rg.coverage == "full" || rg.unverified == 0 {
                continue;
            }
            let host = if rg.host.is_empty() {
                "the collected host".to_string()
            } else {
                rg.host.clone()
            };
            let (Some(start), Some(end)) = (parse_ts(&rg.start), parse_ts(&rg.end)) else {
                continue;
            };
            let mut span = format!(
                "{}–{} UTC on host {host}",
                fmt_minute(start),
                fmt_time_only(ceil_minute(end))
            );
            if fmt_date(start) != fmt_date(end) {
                span = format!(
                    "{} – {} UTC on host {host}",
                    fmt_minute(start),
                    fmt_minute(ceil_minute(end))
                );
            }
            if rg.coverage == "partial" {
                span += " (partly outside the imported telemetry)";
            }
            let add = |n: usize, what: &str, source: &str, items: &mut Vec<Item>| {
                if n == 0 {
                    return;
                }
                items.push(Item {
                    status: VERIFY_NEXT.to_string(),
                    category: CAT_WITNESS.to_string(),
                    count: n,
                    text: format!("{n} {what} at {span} have no second witness."),
                    collect: format!("{source} covering {span} would verify {n} {what}."),
                    ..Default::default()
                });
            };
            add(
                rg.shell,
                "shell command(s)",
                "Process telemetry (Sysmon event 1, auditd EXECVE, EDR process events)",
                &mut items,
            );
            add(
                rg.network,
                "network action(s)",
                "DNS, proxy or firewall logs (or Sysmon event 3/22)",
                &mut items,
            );
            add(
                rg.cloud,
                "cloud CLI command(s)",
                "Cloud audit logs (CloudTrail, Azure Activity Log, GCP Cloud Audit Logs)",
                &mut items,
            );
            add(
                rg.file_writes,
                "file write(s)",
                "File telemetry (Sysmon event 11, auditd PATH records, EDR file events)",
                &mut items,
            );
        }
        self.add_bounded(items, "collection");
    }

    fn clock(&mut self) {
        let tol = self.o.clock_tolerance.as_secs() as i64;
        let mut omit: BTreeMap<String, usize> = BTreeMap::new();
        let keep = |kind: &str,
                    list: &mut Vec<ClockExample>,
                    ex: ClockExample,
                    omit: &mut BTreeMap<String, usize>| {
            if list.len() >= self.o.max_examples {
                *omit.entry(kind.to_string()).or_insert(0) += 1;
            } else {
                list.push(ex);
            }
        };
        struct Order {
            last: Option<i64>,
            count: usize,
            max_back: i64,
            example: String,
        }
        let mut by_art: BTreeMap<(String, String), Order> = BTreeMap::new();
        let mut last_by_art: HashMap<String, i64> = HashMap::new();
        let mut ref_by_art: HashMap<String, String> = HashMap::new();
        for (i, ev) in self.in_.events.iter().enumerate() {
            let Some(t) = self.ts[i] else {
                continue;
            };
            if ev.source_artifact.is_empty() {
                continue;
            }
            if let Some(a) = self.art_by_id.get(&ev.source_artifact) {
                if let Some(col) = parse_ts(&a.collected_utc) {
                    if t > col + tol {
                        self.r.clock.future_events += 1;
                        let ex = ClockExample {
                            evidence_ref: evidence_ref(ev),
                            recorded: rfc(t),
                            reference: rfc(col),
                            basis: "event timestamp vs collection time of its transcript"
                                .to_string(),
                            seconds: t - col,
                        };
                        keep(
                            "events_after_collection",
                            &mut self.r.clock.future_examples,
                            ex,
                            &mut omit,
                        );
                    }
                }
            }
            let key = (
                ev.source_artifact.clone(),
                ev.source_logical_path.clone().unwrap_or_default(),
            );
            let o = by_art.entry(key).or_insert_with(|| Order {
                last: None,
                count: 0,
                max_back: 0,
                example: String::new(),
            });
            if let Some(last) = o.last {
                if t < last - 60 {
                    o.count += 1;
                    if last - t > o.max_back {
                        o.max_back = last - t;
                        o.example = evidence_ref(ev);
                    }
                }
            }
            if o.last.is_none_or(|last| t > last) {
                o.last = Some(t);
            }
            if last_by_art.get(&ev.source_artifact).is_none_or(|&m| t > m) {
                last_by_art.insert(ev.source_artifact.clone(), t);
                ref_by_art.insert(ev.source_artifact.clone(), evidence_ref(ev));
            }
        }
        for ((_, path), o) in &by_art {
            if o.count == 0 {
                continue;
            }
            self.r.clock.out_of_order.push(OutOfOrder {
                path: path.clone(),
                count: o.count,
                max_step_back_secs: o.max_back,
                example_ref: o.example.clone(),
            });
        }
        if self.r.clock.out_of_order.len() > self.o.max_items_per_kind {
            omit.insert(
                "out_of_order".to_string(),
                self.r.clock.out_of_order.len() - self.o.max_items_per_kind,
            );
            self.r
                .clock
                .out_of_order
                .truncate(self.o.max_items_per_kind);
        }
        for id in sorted_keys(&last_by_art) {
            let Some(a) = self.art_by_id.get(&id) else {
                continue;
            };
            let Some(mt) = parse_ts(&a.mtime_utc) else {
                continue;
            };
            let last = last_by_art[&id];
            if mt < last - tol {
                let ex = ClockExample {
                    evidence_ref: ref_by_art[&id].clone(),
                    recorded: rfc(last),
                    reference: rfc(mt),
                    basis: "last record in the transcript vs the file's modification time"
                        .to_string(),
                    seconds: last - mt,
                };
                keep(
                    "transcript_mtime",
                    &mut self.r.clock.transcript_mtime,
                    ex,
                    &mut omit,
                );
            }
        }
        if let Some(c) = &self.in_.correlation {
            let mut d: Vec<i64> = c
                .matches
                .iter()
                .filter(|m| m.witness == WITNESS_ENDPOINT)
                .map(|m| m.delta_ms)
                .collect();
            if !d.is_empty() {
                d.sort_unstable();
                self.r.clock.endpoint_offset = Some(Offset {
                    pairs: d.len(),
                    median_ms: d[d.len() / 2],
                    min_ms: d[0],
                    max_ms: d[d.len() - 1],
                });
            }
        }
        if let Some(wr) = &self.in_.witness {
            let files: HashMap<&str, &witness::File> =
                wr.files.iter().map(|f| (f.path.as_str(), f)).collect();
            for (i, ev) in self.in_.events.iter().enumerate() {
                let action = ev.action.as_deref().unwrap_or("");
                if (action != "write_file" && action != "edit_file")
                    || self.ts[i].is_none()
                    || !is_verified(ev)
                {
                    continue;
                }
                let Some(f) = files.get(clean_abs(ev.file.as_deref().unwrap_or("")).as_str())
                else {
                    continue;
                };
                if !f.exists {
                    continue;
                }
                let Some(mt) = parse_ts(&f.mod_time_utc) else {
                    continue;
                };
                let t = self.ts[i].unwrap();
                if mt < t - tol {
                    let ex = ClockExample {
                        evidence_ref: evidence_ref(ev),
                        recorded: rfc(t),
                        reference: rfc(mt),
                        basis: "write time in the transcript vs the file's modification time on the host (content confirmed)".to_string(),
                        seconds: t - mt,
                    };
                    keep(
                        "witness_mtime",
                        &mut self.r.clock.witness_files,
                        ex,
                        &mut omit,
                    );
                }
            }
        }
        if !omit.is_empty() {
            self.r.clock.omitted = omit;
            self.r.truncated = true;
        }
        // Items.
        if self.r.clock.future_events > 0 {
            let refs: Vec<String> = self
                .r
                .clock
                .future_examples
                .iter()
                .map(|e| e.evidence_ref.clone())
                .collect();
            self.add(Item {
                status: UNKNOWN.to_string(),
                category: CAT_CLOCK.to_string(),
                count: self.r.clock.future_events,
                refs,
                text: format!(
                    "{} event(s) are timestamped more than {} after their transcript was collected. Either the recording clock was ahead or the timestamps were written by something other than the agent.",
                    self.r.clock.future_events,
                    human_secs(tol)
                ),
                ..Default::default()
            });
        }
        let out_of_order = self.r.clock.out_of_order.clone();
        for o in &out_of_order {
            self.add(Item {
                status: UNKNOWN.to_string(),
                category: CAT_CLOCK.to_string(),
                count: o.count,
                refs: vec![o.example_ref.clone()],
                text: format!(
                    "{}: timestamps go backwards {} time(s), by up to {}, in a file that is only ever appended to. The clock changed while it was written, or lines were inserted.",
                    o.path,
                    o.count,
                    human_secs(o.max_step_back_secs)
                ),
                ..Default::default()
            });
        }
        let transcript_mtime = self.r.clock.transcript_mtime.clone();
        for e in &transcript_mtime {
            self.add(Item {
                status: UNKNOWN.to_string(),
                category: CAT_CLOCK.to_string(),
                refs: vec![e.evidence_ref.clone()],
                text: format!(
                    "A transcript was last modified {} before its own last record ({} vs {}): the file clock and the transcript clock disagree, or the modification time was set.",
                    human_secs(e.seconds),
                    clock_s(&e.reference),
                    clock_s(&e.recorded)
                ),
                ..Default::default()
            });
        }
        if let Some(off) = &self.r.clock.endpoint_offset {
            let mut txt = format!(
                "Across {} matched pair(s), endpoint records are {} from the transcript timestamps (median; range {} to {}).",
                off.pairs,
                signed_ms(off.median_ms),
                signed_ms(off.min_ms),
                signed_ms(off.max_ms)
            );
            let st = if off.median_ms.unsigned_abs() > tol as u64 * 1000 {
                UNKNOWN
            } else {
                KNOWN
            };
            if st == UNKNOWN {
                txt += " The two clocks disagree by more than the tolerance; times from the two sources should not be compared directly.";
            }
            self.add(Item {
                status: st.to_string(),
                category: CAT_CLOCK.to_string(),
                count: off.pairs,
                text: txt,
                ..Default::default()
            });
        }
        let witness_files = self.r.clock.witness_files.clone();
        for e in &witness_files {
            self.add(Item {
                status: UNKNOWN.to_string(),
                category: CAT_CLOCK.to_string(),
                refs: vec![e.evidence_ref.clone()],
                text: format!(
                    "A file the agent wrote (content confirmed on the host) carries a modification time {} before the write was recorded: the host's file clock and the transcript clock disagree.",
                    human_secs(e.seconds)
                ),
                ..Default::default()
            });
        }
    }

    fn chains(&mut self) {
        let mut agents_with_events: HashSet<String> = HashSet::new();
        let mut tool_calls: HashSet<String> = HashSet::new();
        for ev in &self.in_.events {
            if !ev.agent_id.as_deref().unwrap_or("").is_empty()
                && ev.event_type != EVENT_AGENT_SPAWN
            {
                agents_with_events.insert(ev.agent_id.clone().unwrap());
            }
            if ev.event_type == EVENT_TOOL_CALL {
                if let Some(id) = &ev.tool_call_id {
                    if !id.is_empty() {
                        tool_calls.insert(id.clone());
                    }
                }
            }
        }
        for f in &self.in_.findings {
            if f.rule_id == "ORPHAN_AGENT" {
                if let Some(agent) = &f.agent_id {
                    if !agent.is_empty() {
                        self.r.chains.orphans.push(AgentRef {
                            agent_id: agent.clone(),
                            parent_agent_id: "UNKNOWN".to_string(),
                            session_id: f.session_id.clone().unwrap_or_default(),
                            evidence_ref: f.evidence_refs.first().cloned().unwrap_or_default(),
                            ..Default::default()
                        });
                    }
                }
            }
        }
        let mut seen_child: HashSet<String> = HashSet::new();
        let mut seen_parent: HashSet<String> = HashSet::new();
        let mut results: BTreeMap<String, SessionRef> = BTreeMap::new();
        let mut breaks: BTreeMap<String, SessionRef> = BTreeMap::new();
        for ev in &self.in_.events {
            match ev.event_type.as_str() {
                x if x == EVENT_AGENT_SPAWN => {
                    if let Some(task) = &ev.task_id {
                        if !task.is_empty() {
                            if !agents_with_events.contains(task) && seen_child.insert(task.clone())
                            {
                                self.r.chains.missing_subagents.push(AgentRef {
                                    agent_id: task.clone(),
                                    parent_agent_id: ev.agent_id.clone().unwrap_or_default(),
                                    tool_call_id: ev.tool_call_id.clone().unwrap_or_default(),
                                    session_id: ev.session_id.clone().unwrap_or_default(),
                                    evidence_ref: evidence_ref(ev),
                                });
                            }
                            if let Some(call) = &ev.tool_call_id {
                                if !call.is_empty() && !tool_calls.contains(call) {
                                    self.r.chains.spawn_without_call.push(AgentRef {
                                        agent_id: task.clone(),
                                        parent_agent_id: ev.agent_id.clone().unwrap_or_default(),
                                        tool_call_id: call.clone(),
                                        session_id: ev.session_id.clone().unwrap_or_default(),
                                        evidence_ref: evidence_ref(ev),
                                    });
                                }
                            }
                        }
                    }
                }
                x if x == EVENT_TOOL_RESULT => {
                    if let Some(call) = &ev.tool_call_id {
                        if !call.is_empty() && !tool_calls.contains(call) {
                            let sid = ev.session_id.clone().unwrap_or_default();
                            let entry = results.entry(sid.clone()).or_insert_with(|| SessionRef {
                                session_id: sid,
                                example_ref: evidence_ref(ev),
                                ..Default::default()
                            });
                            entry.count += 1;
                        }
                    }
                }
                x if x == EVENT_SESSION_META && ev.result.as_deref() == Some("chain_break") => {
                    let sid = ev.session_id.clone().unwrap_or_default();
                    let entry = breaks.entry(sid.clone()).or_insert_with(|| SessionRef {
                        session_id: sid,
                        example_ref: evidence_ref(ev),
                        ..Default::default()
                    });
                    entry.count += 1;
                }
                _ => {}
            }
            if let Some(p) = &ev.parent_agent_id {
                if !p.is_empty() && p != "UNKNOWN" && !agents_with_events.contains(p) {
                    if let Some(agent) = &ev.agent_id {
                        if seen_parent.insert(agent.clone()) {
                            self.r.chains.unknown_parents.push(AgentRef {
                                agent_id: agent.clone(),
                                parent_agent_id: p.clone(),
                                session_id: ev.session_id.clone().unwrap_or_default(),
                                evidence_ref: evidence_ref(ev),
                                ..Default::default()
                            });
                        }
                    }
                }
            }
        }
        self.r.chains.results_without_call = results.into_values().collect();
        self.r.chains.broken_dag = breaks.into_values().collect();
        for list in [
            &mut self.r.chains.orphans,
            &mut self.r.chains.missing_subagents,
            &mut self.r.chains.spawn_without_call,
            &mut self.r.chains.unknown_parents,
        ] {
            list.sort_by(|a, b| {
                a.agent_id
                    .cmp(&b.agent_id)
                    .then_with(|| a.evidence_ref.cmp(&b.evidence_ref))
            });
        }
        let taken = std::mem::take(&mut self.r.chains.orphans);
        self.r.chains.orphans = self.cap_agents(taken);
        let taken = std::mem::take(&mut self.r.chains.missing_subagents);
        self.r.chains.missing_subagents = self.cap_agents(taken);
        let taken = std::mem::take(&mut self.r.chains.spawn_without_call);
        self.r.chains.spawn_without_call = self.cap_agents(taken);
        let taken = std::mem::take(&mut self.r.chains.unknown_parents);
        self.r.chains.unknown_parents = self.cap_agents(taken);
        if self.r.chains.results_without_call.len() > self.o.max_items_per_kind {
            self.r.chains.omitted +=
                self.r.chains.results_without_call.len() - self.o.max_items_per_kind;
            self.r
                .chains
                .results_without_call
                .truncate(self.o.max_items_per_kind);
        }
        if self.r.chains.omitted > 0 {
            self.r.truncated = true;
        }
        let mut items: Vec<Item> = Vec::new();
        for a in &self.r.chains.orphans {
            items.push(Item {
                status: UNKNOWN.to_string(),
                category: CAT_CHAIN.to_string(),
                refs: vec![a.evidence_ref.clone()],
                text: format!(
                    "Agent {} (session {}) has records but nothing in the case shows which agent started it.",
                    a.agent_id, a.session_id
                ),
                ..Default::default()
            });
            items.push(Item {
                status: VERIFY_NEXT.to_string(),
                category: CAT_CHAIN.to_string(),
                refs: vec![a.evidence_ref.clone()],
                text: format!("The parent of agent {} is not in the case.", a.agent_id),
                collect: format!(
                    "Collect every session of the same profile and project as session {} (agentdfir run collects all of them); the parent transcript holds the spawn record.",
                    a.session_id
                ),
                ..Default::default()
            });
        }
        for a in &self.r.chains.missing_subagents {
            items.push(Item {
                status: UNKNOWN.to_string(),
                category: CAT_CHAIN.to_string(),
                refs: vec![a.evidence_ref.clone()],
                text: format!(
                    "Agent {} started subagent {}, but the case holds no record of what the subagent did.",
                    a.parent_agent_id, a.agent_id
                ),
                ..Default::default()
            });
            items.push(Item {
                status: VERIFY_NEXT.to_string(),
                category: CAT_CHAIN.to_string(),
                refs: vec![a.evidence_ref.clone()],
                text: format!("Subagent {}'s own transcript is missing.", a.agent_id),
                collect: format!(
                    "Collect the subagent transcript of session {} (for Claude Code, agent-{}.jsonl or subagents/ next to the session file).",
                    a.session_id, a.agent_id
                ),
                ..Default::default()
            });
        }
        for a in &self.r.chains.spawn_without_call {
            items.push(Item {
                status: UNKNOWN.to_string(),
                category: CAT_CHAIN.to_string(),
                refs: vec![a.evidence_ref.clone()],
                text: format!(
                    "Subagent {}'s launch result cites tool call {}, which is not in the case: the request that started it is missing.",
                    a.agent_id, a.tool_call_id
                ),
                ..Default::default()
            });
        }
        for a in &self.r.chains.unknown_parents {
            items.push(Item {
                status: UNKNOWN.to_string(),
                category: CAT_CHAIN.to_string(),
                refs: vec![a.evidence_ref.clone()],
                text: format!(
                    "Agent {} names parent agent {}, which has no records in the case.",
                    a.agent_id, a.parent_agent_id
                ),
                ..Default::default()
            });
        }
        for s in &self.r.chains.results_without_call {
            items.push(Item {
                status: UNKNOWN.to_string(),
                category: CAT_CHAIN.to_string(),
                count: s.count,
                refs: vec![s.example_ref.clone()],
                text: format!(
                    "Session {} has {} tool result(s) whose tool call is not in the case.",
                    s.session_id, s.count
                ),
                ..Default::default()
            });
        }
        for s in &self.r.chains.broken_dag {
            items.push(Item {
                status: UNKNOWN.to_string(),
                category: CAT_CHAIN.to_string(),
                count: s.count,
                refs: vec![s.example_ref.clone()],
                text: format!(
                    "Session {} has {} record(s) pointing at a previous record that is not in the transcript.",
                    s.session_id, s.count
                ),
                ..Default::default()
            });
        }
        self.add_bounded(items, "agent chain");
    }

    fn cap_agents(&mut self, mut l: Vec<AgentRef>) -> Vec<AgentRef> {
        if l.len() > self.o.max_items_per_kind {
            self.r.chains.omitted += l.len() - self.o.max_items_per_kind;
            l.truncate(self.o.max_items_per_kind);
        }
        l
    }

    fn limits(&mut self) {
        let mut l = vec![
            "Time gaps are measured from transcript timestamps alone. A gap means nothing was recorded; it does not mean anything was hidden.".to_string(),
            "Second-witness coverage counts only sources in this case: telemetry imported with --endpoint at analysis time, the host witness recorded at acquisition, and shell history. Telemetry that exists elsewhere is not known to the case.".to_string(),
            "Cloud audit logs and shell history can confirm an action but never disprove one: their absence of a record is not evidence.".to_string(),
            "Clock checks compare timestamps the evidence carries; no clock is assumed correct.".to_string(),
        ];
        if self.in_.manifest.is_none() {
            l.push("The manifest could not be read: acquisition windows and file-time checks are missing.".to_string());
        }
        if self.in_.correlation.is_none() {
            l.push("No endpoint correlation results are in the case.".to_string());
        }
        self.r.limits = l;
    }

    fn finish(&mut self) {
        let rank = |it: &Item| -> (usize, usize) {
            let status = match it.status.as_str() {
                KNOWN => 0,
                UNKNOWN => 1,
                _ => 2,
            };
            let cat = match it.category.as_str() {
                CAT_ACQUISITION => 0,
                CAT_TRANSCRIPT => 1,
                CAT_WITNESS => 2,
                CAT_CLOCK => 3,
                _ => 4,
            };
            (status, cat)
        };
        self.r.items.sort_by_key(|a| rank(a));
        for it in &self.r.items {
            match it.status.as_str() {
                KNOWN => self.r.summary.known += 1,
                UNKNOWN => self.r.summary.unknown += 1,
                VERIFY_NEXT => self.r.summary.verify_next += 1,
                _ => {}
            }
        }
    }
}

fn product_key(p: &str) -> String {
    if p.is_empty() {
        "unknown".to_string()
    } else {
        p.to_string()
    }
}

fn is_verified(ev: &Event) -> bool {
    ev.corroboration_state == STATE_CORROBORATED || ev.corroboration_state == STATE_PARTIAL
}

fn verified_by(ev: &Event, matches: &HashMap<String, Match>) -> String {
    if let Some(m) = matches.get(&ev.event_id) {
        return match m.witness.as_str() {
            WITNESS_CLOUD => "cloud audit log".to_string(),
            WITNESS_SIGHTING => SRC_SIGHTINGS.to_string(),
            WITNESS_SCRIPT | WITNESS_PROCESS_IMAGE => SRC_EVENT_LOG.to_string(),
            _ => "endpoint telemetry".to_string(),
        };
    }
    let note = ev.witness_note.as_deref().unwrap_or("");
    let summary = ev.summary.as_deref().unwrap_or("");
    if note.contains("host witness:") {
        "host witness".to_string()
    } else if summary.contains("corroborated by shell_history") {
        "shell history".to_string()
    } else if summary.contains("corroborated by ") {
        "endpoint telemetry".to_string()
    } else {
        "independent source (not named on the event)".to_string()
    }
}

fn action_of(ev: &Event) -> String {
    if !ev.command.as_deref().unwrap_or("").is_empty() && is_cloud_command(ev.full_command()) {
        "cloud_command".to_string()
    } else if !ev.network_destination.as_deref().unwrap_or("").is_empty() {
        "network".to_string()
    } else if !ev.command.as_deref().unwrap_or("").is_empty() {
        "shell_command".to_string()
    } else {
        match ev.action.as_deref().unwrap_or("") {
            "write_file" | "edit_file" => "file_write".to_string(),
            "read_file" => "file_read".to_string(),
            _ => {
                if !ev.mcp_server.as_deref().unwrap_or("").is_empty() {
                    "mcp_call".to_string()
                } else {
                    "other".to_string()
                }
            }
        }
    }
}

fn is_cloud_command(cmd: &str) -> bool {
    for seg in cmd.split([';', '|', '&', '\n']) {
        let mut fields: Vec<&str> = seg.split_whitespace().collect();
        while let Some(first) = fields.first() {
            if *first == "sudo" || first.contains('=') {
                fields.remove(0);
            } else {
                break;
            }
        }
        if let Some(first) = fields.first() {
            match first.to_ascii_lowercase().as_str() {
                "aws" | "az" | "gcloud" | "gsutil" | "bq" => return true,
                _ => {}
            }
        }
    }
    false
}

fn not_acquired_advice(m: &BTreeMap<String, usize>) -> String {
    let mut parts: Vec<String> = Vec::new();
    if m.get(STATUS_ACCESS_DENIED).is_some_and(|&n| n > 0) {
        parts.push(
            "re-collect as the profile owner or an administrator for the ACCESS_DENIED paths"
                .to_string(),
        );
    }
    if m.get(STATUS_SKIPPED_BOUND).is_some_and(|&n| n > 0) {
        parts.push(
            "re-collect with a larger --max-file-mb for the files over the size bound".to_string(),
        );
    }
    if m.get(STATUS_SKIPPED_POLICY).is_some_and(|&n| n > 0) {
        parts.push("re-collect with --full-plugins if the policy-skipped trees matter".to_string());
    }
    if parts.is_empty() {
        parts.push(
            "re-collect the listed paths (see the manifest's status and error fields)".to_string(),
        );
    }
    format!("{}.", parts.join("; "))
}

fn reason_list(m: &BTreeMap<String, usize>) -> String {
    let text: HashMap<&str, &str> = [
        (REASON_NO_TELEMETRY, "no telemetry covers their time"),
        (
            REASON_NO_MATCH,
            "telemetry covers their time but no record matched",
        ),
        (REASON_NO_TIMESTAMP, "no timestamp to match on"),
        (
            REASON_NOT_CHECKABLE,
            "no command, file or destination for a witness to check",
        ),
        (
            REASON_WITNESS_NO_MATCH,
            "the host witness could not confirm the content",
        ),
        (
            REASON_PARTIAL,
            "the telemetry for their time is incomplete (sequence gap or drop)",
        ),
        (
            REASON_NO_KIND,
            "no telemetry of the kind they need on that host",
        ),
    ]
    .into_iter()
    .collect();
    m.iter()
        .map(|(k, n)| format!("{n} {}", text.get(k.as_str()).copied().unwrap_or("")))
        .collect::<Vec<_>>()
        .join(", ")
}

fn map_list(m: &BTreeMap<String, usize>) -> String {
    m.iter()
        .map(|(k, n)| format!("{k} {n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn clean_abs(p: &str) -> String {
    if p.is_empty() || !Path::new(p).is_absolute() {
        return String::new();
    }
    witness::clean_path(p)
}

fn sorted_keys<V>(m: &HashMap<String, V>) -> Vec<String> {
    let mut out: Vec<String> = m.keys().cloned().collect();
    out.sort();
    out
}

fn median_i64(d: &[i64]) -> i64 {
    if d.is_empty() {
        return 0;
    }
    let mut c = d.to_vec();
    c.sort_unstable();
    c[c.len() / 2]
}

// ---------------------------------------------------------------------------
// Time helpers (no chrono dependency).
// ---------------------------------------------------------------------------

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn parse_ts(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (date, rest) = s.split_once('T')?;
    let mut parts = date.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let mo: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let (time_part, offset) = match rest.rsplit_once(['Z', 'z']) {
        Some((t, _)) if rest.ends_with('Z') || rest.ends_with('z') => (t, 0i64),
        _ => {
            // ±hh:mm or ±hhmm at the end.
            let sign_pos = rest.rfind(['+', '-']);
            match sign_pos {
                Some(i) if i > 0 => {
                    let (t, off) = rest.split_at(i);
                    let off_secs = parse_offset(off)?;
                    (t, off_secs)
                }
                _ => return None,
            }
        }
    };
    let mut segs = time_part.split(':');
    let hh: i64 = segs.next()?.parse().ok()?;
    let mm: i64 = segs.next()?.parse().ok()?;
    let sec_part = segs.next()?;
    if segs.next().is_some() {
        return None;
    }
    let (ss, _frac) = match sec_part.split_once('.') {
        Some((a, b)) => (a, b),
        None => (sec_part, ""),
    };
    let ss: i64 = ss.parse().ok()?;
    if !(1..=12).contains(&mo) || d == 0 || d > 31 || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + hh * 3600 + mm * 60 + ss - offset)
}

fn parse_offset(off: &str) -> Option<i64> {
    let sign: i64 = if off.starts_with('+') {
        1
    } else if off.starts_with('-') {
        -1
    } else {
        return None;
    };
    let body = &off[1..];
    let (h, m) = match body.split_once(':') {
        Some((h, m)) => (h, m),
        None => {
            if body.len() != 4 {
                return None;
            }
            (&body[..2], &body[2..])
        }
    };
    let hh: i64 = h.parse().ok()?;
    let mm: i64 = m.parse().ok()?;
    Some(sign * (hh * 3600 + mm * 60))
}

fn rfc(epoch: i64) -> String {
    let (y, m, d) = civil_from_days(epoch.div_euclid(86_400));
    let secs_of_day = epoch.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

fn clock(epoch: i64) -> String {
    let (y, m, d) = civil_from_days(epoch.div_euclid(86_400));
    let secs_of_day = epoch.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

fn clock_s(s: &str) -> String {
    match parse_ts(s) {
        Some(t) => clock(t),
        None => s.to_string(),
    }
}

fn fmt_minute(epoch: i64) -> String {
    let (y, m, d) = civil_from_days(epoch.div_euclid(86_400));
    let secs_of_day = epoch.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60
    )
}

fn fmt_time_only(epoch: i64) -> String {
    let secs_of_day = epoch.rem_euclid(86_400);
    format!("{:02}:{:02}", secs_of_day / 3600, (secs_of_day % 3600) / 60)
}

fn fmt_date(epoch: i64) -> String {
    let (y, m, d) = civil_from_days(epoch.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

fn ceil_minute(epoch: i64) -> i64 {
    if epoch % 60 == 0 {
        epoch
    } else {
        epoch + (60 - epoch.rem_euclid(60))
    }
}

/// Render a duration in seconds the way a report reads it: 2h10m, 45m, 7s.
fn human_secs(d: i64) -> String {
    let d = d.abs();
    if d >= 48 * 3600 {
        format!("{}d{}h", d / 86_400, (d % 86_400) / 3600)
    } else if d >= 3600 {
        format!("{}h{:02}m", d / 3600, (d % 3600) / 60)
    } else if d >= 60 {
        format!("{}m{:02}s", d / 60, d % 60)
    } else if d >= 1 {
        format!("{d}s")
    } else {
        format!("{}ms", d * 1000)
    }
}

fn signed_ms(ms: i64) -> String {
    let s = human_secs(ms.div_euclid(1000));
    if ms < 0 {
        format!("-{s}")
    } else {
        format!("+{s}")
    }
}

// ---------------------------------------------------------------------------
// Legacy helper (pre-existing API).
// ---------------------------------------------------------------------------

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
    use agentdfir_casepkg::{
        ArtifactRecord, CaseInfo, Manifest, Round as CaseRound, STATUS_OK, STATUS_SKIPPED_BOUND,
    };
    use agentdfir_correlate::{EndpointResult, Match};
    use agentdfir_endpoint::SourceHealth;
    use agentdfir_schema::{
        EVENT_HUMAN_PROMPT, EVENT_MODEL_RESPONSE, EVENT_TOOL_CALL, EVENT_TOOL_RESULT,
        STATE_CONTRADICTED, STATE_CORROBORATED, STATE_OBSERVED, STATE_PARTIAL, STATE_REPORTED,
    };
    use std::collections::BTreeMap;

    const T0: i64 = 1_794_000_000; // 2026-10-02T13:00:00Z-ish; tests use offsets from it

    fn at(offset_secs: i64) -> String {
        rfc(T0 + offset_secs)
    }

    fn ev(id: &str, typ: &str, offset_secs: i64) -> Event {
        let n: i64 = id.trim_start_matches('e').parse().unwrap_or(0);
        Event {
            event_id: id.to_string(),
            event_type: typ.to_string(),
            timestamp: Some(at(offset_secs)),
            session_id: Some("S1".to_string()),
            agent_id: Some("main:S1".to_string()),
            host: Some("hostx".to_string()),
            product: Some("claude-code".to_string()),
            source_artifact: "aaaaaaaaaaaaaaaa".to_string(),
            source_logical_path: Some(".claude/projects/p/S1.jsonl".to_string()),
            source_line: n,
            source_offset: 0,
            corroboration_state: STATE_OBSERVED.to_string(),
            ..Default::default()
        }
    }

    fn cmd(e: &mut Event, command: &str) {
        e.command = Some(command.to_string());
        e.action = Some("shell_execution".to_string());
        e.tool = Some("Bash".to_string());
    }

    fn base_input() -> Input {
        let man = Manifest {
            case_id: "C1".to_string(),
            host: "hostx".to_string(),
            artifacts: vec![
                ArtifactRecord {
                    artifact_id: "aaaaaaaaaaaaaaaa".to_string(),
                    source_path: "/h/.claude/projects/p/S1.jsonl".to_string(),
                    logical_path: ".claude/projects/p/S1.jsonl".to_string(),
                    product: "claude-code".to_string(),
                    status: STATUS_OK.to_string(),
                    collected_utc: at(5 * 3600),
                    mtime_utc: at(4 * 3600),
                    round: 2,
                    acquired_in_round: 1,
                    ..Default::default()
                },
                ArtifactRecord {
                    artifact_id: "bbbbbbbbbbbbbbbb".to_string(),
                    source_path: "/h/.claude/settings.json".to_string(),
                    logical_path: ".claude/settings.json".to_string(),
                    product: "claude-code".to_string(),
                    status: STATUS_OK.to_string(),
                    collected_utc: at(5 * 3600),
                    round: 2,
                    acquired_in_round: 2,
                    ..Default::default()
                },
                ArtifactRecord {
                    source_path: "/h/.claude/big.jsonl".to_string(),
                    logical_path: ".claude/big.jsonl".to_string(),
                    product: "claude-code".to_string(),
                    status: STATUS_SKIPPED_BOUND.to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let mut e2 = ev("e2", EVENT_TOOL_CALL, 7);
        cmd(&mut e2, "ls -la");
        let mut e3 = ev("e3", EVENT_TOOL_CALL, 14);
        cmd(&mut e3, "make build");
        let mut e4 = ev("e4", EVENT_TOOL_CALL, 21);
        cmd(&mut e4, "curl https://x.example/a");
        e4.network_destination = Some("x.example".to_string());
        let mut e5 = ev("e5", EVENT_TOOL_CALL, 2 * 3600 + 41 * 60);
        cmd(&mut e5, "aws s3 rb s3://bucket --force");
        let mut e6 = ev("e6", EVENT_TOOL_CALL, 2 * 3600 + 41 * 60 + 7);
        cmd(&mut e6, "rm -rf build");
        let mut e7 = ev("e7", EVENT_MODEL_RESPONSE, 2 * 3600 + 41 * 60 + 14);
        e7.corroboration_state = STATE_REPORTED.to_string();
        Input {
            case_id: "C1".to_string(),
            host: "hostx".to_string(),
            manifest: Some(man),
            case_info: Some(CaseInfo {
                rounds: vec![
                    CaseRound {
                        round: 1,
                        artifacts_ok: 2,
                        ..Default::default()
                    },
                    CaseRound {
                        round: 2,
                        artifacts_ok: 1,
                        artifacts_carried_forward: 1,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
            events: vec![ev("e1", EVENT_HUMAN_PROMPT, 0), e2, e3, e4, e5, e6, e7],
            ..Default::default()
        }
    }

    fn items<'a>(r: &'a Report, status: &str) -> Vec<&'a Item> {
        r.items.iter().filter(|i| i.status == status).collect()
    }

    fn has_item(r: &Report, status: &str, sub: &str) -> bool {
        items(r, status)
            .iter()
            .any(|i| i.text.contains(sub) || i.collect.contains(sub))
    }

    #[test]
    fn reports_missing_areas() {
        assert_eq!(find_gaps(&[]).len(), 3);
        assert!(find_gaps(&["endpoint".into(), "mcp".into(), "browser".into()]).is_empty());
    }

    #[test]
    fn time_gap_relative_to_cadence() {
        let r = build(base_input(), Options::default());
        assert_eq!(r.sessions.len(), 1);
        let s = &r.sessions[0];
        assert_eq!(s.gaps.len(), 1);
        assert_eq!(s.gaps[0].seconds, 2 * 3600 + 41 * 60 - 21);
        assert_eq!(s.cadence_seconds, 7.0);
        assert!(s.gaps[0].before_ref.contains(":4 "));
        assert!(s.gaps[0].after_ref.contains(":5 "));
        assert!(has_item(&r, UNKNOWN, "no transcript records for 2h40m"));
        let mut in_ = base_input();
        for (i, e) in in_.events.iter_mut().enumerate() {
            e.timestamp = Some(at(i as i64 * 600));
        }
        assert_eq!(build(in_, Options::default()).summary.time_gaps, 0);
    }

    #[test]
    fn acquisition_windows_and_carried_forward() {
        let r = build(base_input(), Options::default());
        assert_eq!(r.acquisition.rounds.len(), 2);
        let w = r
            .acquisition
            .products
            .iter()
            .find(|p| p.product == "claude-code")
            .unwrap();
        assert_eq!(w.artifacts, 2);
        assert_eq!(w.carried, 1);
        assert_eq!(w.fresh, 1);
        assert_eq!(w.not_acquired.get(STATUS_SKIPPED_BOUND), Some(&1));
        assert_eq!(w.earliest_evidence, at(0));
        assert_eq!(w.last_collected, at(5 * 3600));
        assert!(w.lag_seconds > 0);
        assert!(has_item(&r, VERIFY_NEXT, "--max-file-mb"));
        assert!(has_item(&r, KNOWN, "carried forward"));
    }

    #[test]
    fn witness_coverage_reasons_and_collect_next() {
        let mut in_ = base_input();
        in_.events[2].corroboration_state = STATE_CORROBORATED.to_string();
        in_.events[1].corroboration_state = STATE_CONTRADICTED.to_string();
        in_.correlation = Some(EndpointResult {
            records: 10,
            coverage_start: at(0),
            coverage_end: at(60),
            matches: vec![Match {
                event_id: "e3".to_string(),
                witness: WITNESS_ENDPOINT.to_string(),
                score: 100,
                window_ms: 3000,
                delta_ms: 1200,
                ..Default::default()
            }],
            ..Default::default()
        });
        let r = build(in_, Options::default());
        assert_eq!(r.summary.verified, 1);
        assert_eq!(r.summary.disproved, 1);
        assert_eq!(r.summary.unverified, 3);
        let mut reasons: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
        for a in &r.witness.actions {
            reasons.insert(a.action.clone(), a.reasons.clone());
        }
        assert_eq!(reasons["network"].get(REASON_NO_MATCH), Some(&1));
        assert_eq!(reasons["cloud_command"].get(REASON_NO_TELEMETRY), Some(&1));
        assert_eq!(reasons["shell_command"].get(REASON_NO_TELEMETRY), Some(&1));
        assert_eq!(r.witness.activity.len(), 2);
        assert_eq!(r.witness.activity[0].coverage, "full");
        assert_eq!(r.witness.activity[1].coverage, "none");
        assert!(has_item(
            &r,
            VERIFY_NEXT,
            "Process telemetry (Sysmon event 1, auditd EXECVE, EDR process events) covering"
        ));
        assert!(has_item(&r, VERIFY_NEXT, "Cloud audit logs"));
        assert_eq!(r.clock.endpoint_offset.as_ref().unwrap().median_ms, 1200);
        assert!(has_item(&r, KNOWN, "1 of 5 tool call(s) are CONFIRMED"));
    }

    #[test]
    fn no_telemetry_is_a_stated_gap() {
        let r = build(base_input(), Options::default());
        assert!(has_item(
            &r,
            VERIFY_NEXT,
            "No endpoint telemetry was imported"
        ));
        assert!(has_item(&r, VERIFY_NEXT, "no host witness"));
        assert_eq!(r.witness.narrative_claims, 1);
    }

    #[test]
    fn clock_consistency() {
        let mut in_ = base_input();
        in_.events.push(ev("e8", EVENT_TOOL_RESULT, 9 * 3600));
        in_.events.push(ev("e9", EVENT_TOOL_RESULT, 3600));
        let out = std::env::temp_dir()
            .join(format!("adfir-gaps-{}", std::process::id()))
            .join("out.txt");
        in_.witness = Some(witness::Record {
            gathered_utc: at(5 * 3600),
            files: vec![witness::File {
                path: out.to_string_lossy().into_owned(),
                exists: true,
                sha256: "x".to_string(),
                mod_time_utc: at(-3600),
                ..Default::default()
            }],
            ..Default::default()
        });
        let mut e10 = ev("e10", EVENT_TOOL_CALL, 30);
        e10.corroboration_state = STATE_CORROBORATED.to_string();
        e10.action = Some("write_file".to_string());
        e10.file = Some(out.to_string_lossy().into_owned());
        e10.witness_note = Some("host witness: out.txt exists".to_string());
        in_.events.push(e10);
        let r = build(in_, Options::default());
        assert_eq!(r.clock.future_events, 1);
        assert_eq!(r.clock.out_of_order.len(), 1);
        assert!(r.clock.out_of_order[0].count >= 1);
        assert_eq!(r.clock.transcript_mtime.len(), 1);
        assert_eq!(r.clock.witness_files.len(), 1);
        assert!(has_item(&r, UNKNOWN, "timestamps go backwards"));
    }

    #[test]
    fn agent_chains() {
        let mut in_ = base_input();
        let mut e20 = ev("e20", EVENT_AGENT_SPAWN, 60);
        e20.task_id = Some("ghost".to_string());
        e20.tool_call_id = Some("toolu_x".to_string());
        let mut e21 = ev("e21", EVENT_TOOL_RESULT, 60);
        e21.tool_call_id = Some("toolu_missing".to_string());
        let mut e22 = ev("e22", EVENT_SESSION_META, 60);
        e22.result = Some("chain_break".to_string());
        let mut e23 = ev("e23", EVENT_TOOL_CALL, 60);
        e23.agent_id = Some("child".to_string());
        e23.parent_agent_id = Some("nobody".to_string());
        in_.events.extend([e20, e21, e22, e23]);
        in_.findings = vec![
            Finding {
                rule_id: "ORPHAN_AGENT".to_string(),
                agent_id: Some("orph".to_string()),
                session_id: Some("S2".to_string()),
                evidence_refs: vec!["x.jsonl:1 (artifact a, offset 0)".to_string()],
                ..Default::default()
            },
            Finding {
                rule_id: "TRANSCRIPT_REWRITTEN".to_string(),
                session_id: Some("S1".to_string()),
                evidence_refs: vec!["S1.jsonl:3".to_string()],
                ..Default::default()
            },
        ];
        let r = build(in_, Options::default());
        assert_eq!(r.chains.orphans.len(), 1);
        assert_eq!(r.chains.missing_subagents.len(), 1);
        assert_eq!(r.chains.spawn_without_call.len(), 1);
        assert_eq!(r.chains.results_without_call.len(), 1);
        assert_eq!(r.chains.broken_dag.len(), 1);
        assert_eq!(r.chains.unknown_parents.len(), 1);
        assert!(has_item(&r, VERIFY_NEXT, "agent-ghost.jsonl"));
        assert!(has_item(
            &r,
            VERIFY_NEXT,
            "parent transcript holds the spawn record"
        ));
        assert!(r
            .integrity
            .iter()
            .any(|s| s.code == "TRANSCRIPT_REWRITTEN" && s.session_id == "S1"));
    }

    #[test]
    fn deterministic() {
        let a = serde_json::to_string(&build(base_input(), Options::default())).unwrap();
        for _ in 0..5 {
            assert_eq!(
                a,
                serde_json::to_string(&build(base_input(), Options::default())).unwrap()
            );
        }
    }

    #[test]
    fn empty_and_hostile_input() {
        let r = build(Input::default(), Options::default());
        assert_eq!(r.schema, SCHEMA);
        assert!(!r.items.is_empty() || r.sessions.is_empty());
        assert!(!r.limits.is_empty());
        let mut evs: Vec<Event> = (0..2000)
            .map(|i| {
                let mut e = ev(&format!("e{i}"), EVENT_TOOL_CALL, i * 3600);
                cmd(&mut e, "x");
                if i % 7 == 0 {
                    e.timestamp = Some("not-a-time".to_string());
                }
                e
            })
            .collect();
        evs.push(Event {
            event_type: EVENT_TOOL_CALL.to_string(),
            ..Default::default()
        });
        let r = build(
            Input {
                events: evs,
                ..Default::default()
            },
            Options::default(),
        );
        assert!(r.sessions[0].gaps.len() <= 20);
        assert!(r.truncated);
        let mut buf = Vec::new();
        write_text(&mut buf, &r).unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("UNKNOWN"));
    }

    #[test]
    fn sighting_and_event_log_matches_counted_by_source() {
        let mut in_ = base_input();
        in_.events[3].corroboration_state = STATE_PARTIAL.to_string();
        in_.events[2].corroboration_state = STATE_CORROBORATED.to_string();
        in_.events[5].corroboration_state = STATE_PARTIAL.to_string();
        in_.correlation = Some(EndpointResult {
            records: 3,
            witness_records: 1,
            matches: vec![
                Match {
                    event_id: "e4".to_string(),
                    witness: WITNESS_SIGHTING.to_string(),
                    score: 40,
                    window_ms: 120_000,
                    ..Default::default()
                },
                Match {
                    event_id: "e3".to_string(),
                    witness: WITNESS_SCRIPT.to_string(),
                    score: 100,
                    window_ms: 3000,
                    ..Default::default()
                },
                Match {
                    event_id: "e6".to_string(),
                    witness: WITNESS_PROCESS_IMAGE.to_string(),
                    score: 50,
                    window_ms: 3000,
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        let r = build(in_, Options::default());
        assert_eq!(r.summary.verified, 3);
        assert_eq!(r.summary.partial, 2);
        let src: BTreeMap<String, usize> = r
            .witness
            .sources
            .iter()
            .map(|s| (s.name.clone(), s.verified))
            .collect();
        assert_eq!(src.get(SRC_SIGHTINGS), Some(&1));
        assert_eq!(src.get(SRC_EVENT_LOG), Some(&2));
        assert_eq!(src.get("endpoint telemetry"), None);
        assert!(has_item(&r, KNOWN, "1 CONFIRMED, 2 PARTLY CONFIRMED"));
        let mut buf = Vec::new();
        write_text(&mut buf, &r).unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("3 confirmed (2 only partly)"));
    }

    #[test]
    fn windows_context_kinds_listed() {
        let mut in_ = base_input();
        in_.correlation = Some(EndpointResult {
            records: 7,
            context_records: 4,
            context_kinds: BTreeMap::from([
                ("registry".to_string(), 2),
                ("wmi".to_string(), 1),
                ("scheduled-task".to_string(), 1),
            ]),
            coverage_start: at(0),
            coverage_end: at(3600),
            ..Default::default()
        });
        let r = build(in_, Options::default());
        let ctx = r
            .witness
            .sources
            .iter()
            .find(|s| s.name == "Windows event log context")
            .unwrap();
        assert_eq!(ctx.records, 4);
        assert!(ctx.note.contains("registry 2, scheduled-task 1, wmi 1"));
        let ep = r
            .witness
            .sources
            .iter()
            .find(|s| s.name == "endpoint telemetry")
            .unwrap();
        assert_eq!(ep.records, 3);
    }

    #[test]
    fn kind_coverage_and_health_listed() {
        let mut in_ = base_input();
        in_.correlation = Some(EndpointResult {
            records: 2,
            coverage_start: at(0),
            coverage_end: at(3600),
            kind_coverage: vec![KindCoverage {
                host: "desk-01".to_string(),
                kind: "process".to_string(),
                counts_as_coverage: true,
                health: "PARTIAL".to_string(),
                ..Default::default()
            }],
            health: vec![SourceHealth {
                file: "Sysmon.evtx".to_string(),
                gaps: 1,
                verdict: "PARTIAL".to_string(),
                ..Default::default()
            }],
            decisions: vec![agentdfir_correlate::CoverageDecision {
                event_id: "e3".to_string(),
                needs: "process".to_string(),
                coverage: COVER_PARTIAL.to_string(),
                ..Default::default()
            }],
            ..Default::default()
        });
        let r = build(in_, Options::default());
        assert_eq!(r.witness.kind_coverage.len(), 1);
        assert_eq!(r.witness.collection_health.len(), 1);
        assert!(has_item(&r, UNKNOWN, "Sysmon.evtx is PARTIAL"));
        let ac = r
            .witness
            .actions
            .iter()
            .find(|a| a.action == "shell_command")
            .unwrap();
        assert_eq!(ac.reasons.get(REASON_PARTIAL), Some(&1));
    }
}
