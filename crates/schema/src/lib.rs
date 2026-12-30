//! Unified, vendor-neutral agent forensic schema: normalized events,
//! entities and relationships. Large or sensitive content (prompt bodies,
//! tool outputs) is never duplicated here — events reference raw evidence
//! by artifact, offset and hash.
//!
//! Ported from `.reference/internal/schema` (`schema.go`, `label.go`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

// ---------------------------------------------------------------------------
// Corroboration states (evidence vs claims). Aggregate precedence:
// CONTRADICTED > CORROBORATED > PARTIALLY_CORROBORATED > OBSERVED >
// REPORTED > REQUESTED > UNKNOWN.
// ---------------------------------------------------------------------------

pub const STATE_REQUESTED: &str = "REQUESTED";
pub const STATE_REPORTED: &str = "REPORTED";
pub const STATE_OBSERVED: &str = "OBSERVED";
pub const STATE_PARTIAL: &str = "PARTIALLY_CORROBORATED";
pub const STATE_CORROBORATED: &str = "CORROBORATED";
pub const STATE_CONTRADICTED: &str = "CONTRADICTED";
pub const STATE_UNKNOWN: &str = "UNKNOWN";

// Event types (controlled vocabulary v0.1).
pub const EVENT_HUMAN_PROMPT: &str = "human_prompt";
pub const EVENT_MODEL_RESPONSE: &str = "model_response";
pub const EVENT_TOOL_CALL: &str = "tool_call";
pub const EVENT_TOOL_RESULT: &str = "tool_result";
pub const EVENT_AGENT_SPAWN: &str = "agent_spawn";
pub const EVENT_AGENT_MESSAGE: &str = "agent_message";
pub const EVENT_SESSION_META: &str = "session_meta";
pub const EVENT_TRACE_GAP: &str = "trace_gap";
/// Marks the line where the recorded permission mode of a session changed
/// (`permission_from` -> `permission_mode`).
pub const EVENT_PERMISSION_CHANGE: &str = "permission_change";

// Actor types.
pub const ACTOR_HUMAN: &str = "human";
pub const ACTOR_MODEL: &str = "model";
pub const ACTOR_AGENT: &str = "agent";
pub const ACTOR_SYSTEM: &str = "system";

/// Cap on [`Event::command_full`], in bytes.
pub const MAX_COMMAND_FULL: usize = 64 << 10;

// ---------------------------------------------------------------------------
// Event
// ---------------------------------------------------------------------------

/// One normalized forensic event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub event_id: String,
    pub case_id: String,
    pub schema_version: String,
    pub sequence: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_type: Option<String>,
    pub event_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Complete command line (at most [`MAX_COMMAND_FULL`] bytes) when
    /// `command` was cut for display. Encoded payloads and the flags at the
    /// end of a long `claude -p "…"` live past the cut, so the decoder,
    /// IOC matching and the agent-CLI rules read [`Event::full_command`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_full: Option<String>,
    /// Working directory the tool ran in, when the transcript records it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Approval mode the client recorded on the transcript line
    /// (default, acceptEdits, plan, auto, bypassPermissions…). Empty when
    /// the line carries none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_destination: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    /// Short, sanitized extract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// `artifact_id` in the sealed zone.
    pub source_artifact: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_logical_path: Option<String>,
    /// Byte offset of the source line, or of the record within it.
    pub source_offset: i64,
    pub source_line: i64,
    /// RFC 6901 JSON Pointer to the value inside the source artifact this
    /// event was read from, for formats where a line number alone does not
    /// locate it. Empty for line-oriented transcripts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_json_path: Option<String>,
    pub corroboration_state: String,
    /// Names the independent source that confirmed or disproved this event,
    /// in a sentence an analyst can read. Empty when nothing outside the
    /// transcript was consulted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_note: Option<String>,

    // Structured tool-call evidence (v5). Raw arguments and results stay in
    // the sealed source artifact, located by `source_artifact` +
    // `source_offset` / `source_json_path`. These fields carry digests,
    // references and allowlisted values only, so credentials, private
    // prompts and personal data are not copied into searchable outputs.
    /// sha256 of the canonical JSON arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_digest: Option<String>,
    /// Sorted top-level argument names, comma-separated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg_keys: Option<String>,
    /// Allowlisted argument values (paths, URL hosts, HTTP methods,
    /// resource IDs) after redaction, keyed by argument name.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        rename = "safe_args"
    )]
    pub safe_args: BTreeMap<String, String>,
    /// sha256 of the raw tool result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_digest: Option<String>,
    /// `event_id` of the paired result (or call) event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_ref: Option<String>,
    /// ok | error | denied, as recorded; empty when not recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_status: Option<String>,
    /// Fingerprints the tool definition (name, description, input schema,
    /// annotations) in force when the call was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_def_digest: Option<String>,
    /// serverInfo name/version from the MCP initialize result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_server_version: Option<String>,
    /// Approval decision the evidence records for this action:
    /// approved | denied | auto_approved | not_recorded. Never inferred
    /// from the action having completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_state: Option<String>,
    /// Previous mode on a `permission_change` event; `permission_mode`
    /// holds the new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_from: Option<String>,
    /// The tool call (Task / spawn_agent) that started the subagent this
    /// event belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_tool_call_id: Option<String>,
    /// Cloud / SaaS principal (ARN, UPN, service account).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// Cloud / SaaS resource identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Execution environment: host, container ID or VM, when it differs
    /// from `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_env: Option<String>,
    /// image | audio | document when the turn carried non-text input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_modality: Option<String>,
}

impl Event {
    /// Returns the untruncated command when one was kept.
    pub fn full_command(&self) -> &str {
        match &self.command_full {
            Some(full) if !full.is_empty() => full,
            _ => self.command.as_deref().unwrap_or(""),
        }
    }

    /// Records `raw` as `command_full` when `command` holds a cut copy of
    /// it. Trims whitespace, ignores input no longer than `command`, and
    /// caps the kept copy at [`MAX_COMMAND_FULL`] bytes (backing off to a
    /// UTF-8 boundary, unlike Go's raw byte slice).
    pub fn keep_full(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.len() <= self.command.as_deref().map_or(0, str::len) {
            return;
        }
        let mut end = trimmed.len();
        if end > MAX_COMMAND_FULL {
            end = MAX_COMMAND_FULL;
            while end > 0 && !trimmed.is_char_boundary(end) {
                end -= 1;
            }
        }
        self.command_full = Some(trimmed[..end].to_string());
    }
}

// ---------------------------------------------------------------------------
// Entity / Relationship
// ---------------------------------------------------------------------------

/// One node in the agent relationship graph.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    /// e.g. `session:<id>`, `agent:<id>`, `tool:Bash`.
    pub entity_id: String,
    /// user|session|agent|tool|mcp_server|process|file|network.
    pub kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}

/// One evidence-backed edge. `derived_from` MUST reference the event(s)
/// proving the edge; edges without evidence are forbidden.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relationship {
    pub from: String,
    pub to: String,
    /// spawned|sent_message|invoked|belongs_to|resumed.
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(default)]
    pub derived_from: Vec<String>,
    pub corroboration_state: String,
}

// ---------------------------------------------------------------------------
// Finding and its proof / provenance types
// ---------------------------------------------------------------------------

/// One detection result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub rule_id: String,
    /// INFO|LOW|MEDIUM|HIGH|CRITICAL.
    pub severity: String,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// "UNKNOWN" when unverified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<String>,
    /// `logical_path:line` (artifact `<id>`).
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    /// Corroboration state of the underlying events.
    pub status: String,
    pub endpoint_corroboration: String,
    /// Omitted when no valid technique exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_atlas: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_attack: Option<String>,

    /// How likely it is that this finding is real. Deliberately separate
    /// from `severity`, which is how bad it would be if it were.
    /// HIGH|MEDIUM|LOW.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    /// Plain sentences explaining how `confidence` was reached, in the
    /// order the verifiers ran.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confidence_reasons: Vec<String>,
    /// When the evidence this finding cites happened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// Separates alerts from context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub false_positive_notes: Option<String>,
    /// Set only by attack-chain findings: the ordered steps that matched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain_steps: Vec<ChainStep>,
    /// Sentence naming the value the chain's steps share (shortened and
    /// redacted, never a secret). Set only by linked chains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_reason: Option<String>,

    /// One of the `PROOF_*` constants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_grade: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<Attribution>,
    /// native | external_alert | receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<ExternalAlert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_completeness: Option<String>,
}

/// `Finding::proof_grade` values.
pub const PROOF_VERIFIED: &str = "verified";
pub const PROOF_CORROBORATED: &str = "corroborated";
/// A negative result under unverified coverage.
pub const PROOF_UNVERIFIED_NEGATIVE: &str = "unverified_negative";
/// Another engine's alert, or a result resting on bytes not sealed in the case.
pub const PROOF_EXTERNAL_UNVERIFIED: &str = "external_unverified";
pub const PROOF_NONE: &str = "none";

/// `Finding::execution_state` values. Each is set only when the evidence
/// states it; absent means not established.
pub const EXEC_OBSERVED: &str = "observed"; // an independent record shows the action ran
pub const EXEC_NOT_OBSERVED: &str = "not_observed"; // covering telemetry holds no record of it

/// `Finding::impact_state` values (the KF03 effect classes, in the spec's
/// casing). `IMPACT_NO_EFFECT_SUPPORTED` needs affirmative refusal or
/// negative-effect evidence with a known boundary, or demonstrated complete
/// coverage (capture interval and filter configuration). Absence,
/// `EXEC_NOT_OBSERVED` and `COMPLETENESS_SEQUENCED` never yield it.
pub const IMPACT_OBSERVED_EFFECT: &str = "OBSERVED_EFFECT"; // scoped independent evidence of the resulting state
pub const IMPACT_ATTEMPT_RECORDED: &str = "ATTEMPT_RECORDED"; // a request or call, denied or accepted, with no outcome evidence
pub const IMPACT_POSSIBLE_EXPOSURE: &str = "POSSIBLE_EXPOSURE"; // inferred from authorized scope or a dependency
pub const IMPACT_NO_EFFECT_SUPPORTED: &str = "NO_EFFECT_SUPPORTED";
pub const IMPACT_UNKNOWN: &str = "UNKNOWN";

/// `Finding::source_completeness` values.
pub const COMPLETENESS_PARTIAL: &str = "partial"; // a gap, drop or missing sub-source touches the evidence
pub const COMPLETENESS_UNVERIFIED: &str = "unverified"; // the source carries no sequence numbers
pub const COMPLETENESS_SEQUENCED: &str = "sequence_contiguous"; // capture interval established; filter configuration not

/// Says how strongly a finding ties activity to an actor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attribution {
    /// unknown | low | medium | high.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub basis: Vec<String>,
    /// human | automation | malicious.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hypotheses: Vec<String>,
}

/// Identifies the third-party alert a finding was imported from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAlert {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_rev: Option<String>,
    /// The rule author's confidence as the alert states it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_sha256: Option<String>,
}

/// One matched step of an attack chain: which named step, which event
/// proved it, when, and the evidence reference of that event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainStep {
    pub step: String,
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub evidence: String,
    /// Names what joins this step to the previous one when the chain
    /// declares a link (a shared file, tool, destination or agent), with
    /// the value shortened and redacted. Empty for unlinked chains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

// ---------------------------------------------------------------------------
// Normalized
// ---------------------------------------------------------------------------

/// The merged output of all parsers for one package. In Go this struct has
/// no JSON tags (it is an in-memory merge result); the snake_case serde
/// shape here is the Rust-side convention.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Normalized {
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub entities: Vec<Entity>,
    #[serde(default)]
    pub relationships: Vec<Relationship>,
}

impl Normalized {
    /// Maps agent IDs to the event that evidences their spawn (a Task
    /// spawn event or a spawn-linking tool result). Later spawn events
    /// for the same task overwrite earlier ones.
    pub fn spawn_evidence(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for ev in &self.events {
            if ev.event_type == EVENT_AGENT_SPAWN {
                if let Some(task_id) = &ev.task_id {
                    if !task_id.is_empty() {
                        out.insert(task_id.clone(), ev.event_id.clone());
                    }
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Plain-English labels for evidence states
// ---------------------------------------------------------------------------

/// Stored states in reporting order, weakest evidence first, with their
/// labels. The stored values stay exactly as they are: `.dfirai` is a
/// published format. "ENRICHED" is deliberately not a label — enrichment
/// is the action, and the label has to say whether the host confirmed or
/// disproved the claim.
const STATE_LABELS: &[(&str, &str)] = &[
    (STATE_REQUESTED, "ASKED"),
    (STATE_REPORTED, "CLAIMED"),
    (STATE_OBSERVED, "RECORDED"),
    (STATE_PARTIAL, "PARTLY CONFIRMED"),
    (STATE_CORROBORATED, "CONFIRMED"),
    (STATE_CONTRADICTED, "DISPROVED"),
    (STATE_UNKNOWN, "UNKNOWN"),
];

/// One stored evidence state paired with its plain-English label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LabelledState {
    pub state: &'static str,
    pub label: &'static str,
}

/// Renders an evidence state for a human. Unknown values pass through
/// unchanged so a pack or a future state is never swallowed; an empty
/// state renders as `UNKNOWN`.
pub fn label(state: &str) -> &str {
    if let Some((_, l)) = STATE_LABELS.iter().find(|(s, _)| *s == state) {
        return l;
    }
    if state.is_empty() {
        return STATE_UNKNOWN;
    }
    state
}

/// Maps a plain label back to its stored value, so a UI filter built from
/// labels still queries the real field. Returns the input unchanged when
/// it is already a stored value (or an unknown label).
pub fn state_for_label(label: &str) -> &str {
    if let Some((s, _)) = STATE_LABELS.iter().find(|(_, l)| *l == label) {
        return s;
    }
    label
}

/// Lists the stored states in reporting order, weakest evidence first,
/// with their labels.
pub fn labelled_states() -> &'static [LabelledState] {
    // Build the static table once from STATE_LABELS. A const array of
    // LabelledState cannot be derived from the tuple slice at compile time
    // without a const fn, so materialize it lazily via a static.
    static TABLE: std::sync::OnceLock<Vec<LabelledState>> = std::sync::OnceLock::new();
    TABLE
        .get_or_init(|| {
            STATE_LABELS
                .iter()
                .map(|(state, label)| LabelledState { state, label })
                .collect()
        })
        .as_slice()
}

// ---------------------------------------------------------------------------
// Validation (pre-existing API)
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("missing required field {0}")]
    MissingField(String),
    #[error("field {0} must be a string")]
    WrongType(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Validate an event object against the minimal dfir-AI event schema.
pub fn validate_event(value: &Value) -> Result<(), SchemaError> {
    let object = value
        .as_object()
        .ok_or_else(|| SchemaError::MissingField("object".into()))?;
    for field in ["id", "event_type"] {
        match object.get(field) {
            None => return Err(SchemaError::MissingField(field.to_string())),
            Some(v) if !v.is_string() => return Err(SchemaError::WrongType(field.to_string())),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_event() -> Event {
        Event {
            event_id: "e1".into(),
            case_id: "c".into(),
            schema_version: "1".into(),
            sequence: 1,
            event_type: EVENT_TOOL_CALL.into(),
            source_artifact: "a".into(),
            source_offset: 0,
            source_line: 1,
            corroboration_state: STATE_OBSERVED.into(),
            ..Default::default()
        }
    }

    #[test]
    fn validates_event() {
        assert!(
            validate_event(&serde_json::json!({"id": "e1", "event_type": "tool_call"})).is_ok()
        );
        assert!(validate_event(&serde_json::json!({"id": "e1"})).is_err());
    }

    #[test]
    fn event_round_trip_preserves_required_and_optional_fields() {
        let mut ev = minimal_event();
        ev.command = Some("claude -p \"hello\"".into());
        ev.command_full = Some("claude -p \"hello\" --flag".into());
        ev.safe_args.insert("path".into(), "/tmp/x".into());
        let json = serde_json::to_string(&ev).unwrap();
        let back: Event = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ev);
        assert_eq!(back.full_command(), "claude -p \"hello\" --flag");
    }

    #[test]
    fn event_deserialize_rejects_unknown_field() {
        let json = r#"{
            "event_id": "e1", "case_id": "c", "schema_version": "1",
            "sequence": 1, "event_type": "tool_call",
            "source_artifact": "a", "source_offset": 0, "source_line": 1,
            "corroboration_state": "OBSERVED", "surprise": true
        }"#;
        assert!(serde_json::from_str::<Event>(json).is_err());
    }

    #[test]
    fn event_deserialize_omits_optional_fields() {
        let json = r#"{
            "event_id": "e1", "case_id": "c", "schema_version": "1",
            "sequence": 1, "event_type": "tool_call",
            "source_artifact": "a", "source_offset": 0, "source_line": 1,
            "corroboration_state": "OBSERVED"
        }"#;
        let ev: Event = serde_json::from_str(json).unwrap();
        assert_eq!(ev.event_id, "e1");
        assert_eq!(ev.case_id, "c");
        assert_eq!(ev.source_artifact, "a");
        assert_eq!(ev.source_offset, 0);
        assert_eq!(ev.source_line, 1);
        assert_eq!(ev.corroboration_state, "OBSERVED");
        assert_eq!(ev.timestamp, None);
        assert_eq!(ev.command, None);
        assert_eq!(ev.full_command(), "");
    }

    #[test]
    fn keep_full_keeps_longer_raw_and_trims() {
        let mut ev = minimal_event();
        ev.command = Some("claude -p \"hi\"".into());
        ev.keep_full("  claude -p \"hi\" --dangerously-skip-permissions  ");
        assert_eq!(
            ev.command_full.as_deref(),
            Some("claude -p \"hi\" --dangerously-skip-permissions")
        );
        assert_eq!(
            ev.full_command(),
            "claude -p \"hi\" --dangerously-skip-permissions"
        );
    }

    #[test]
    fn keep_full_ignores_shorter_or_equal_raw() {
        let mut ev = minimal_event();
        ev.command = Some("long command here".into());
        ev.keep_full("short");
        assert_eq!(ev.command_full, None);
        ev.keep_full("long command here");
        assert_eq!(ev.command_full, None);
        assert_eq!(ev.full_command(), "long command here");
    }

    #[test]
    fn keep_full_caps_at_max_command_full() {
        let mut ev = minimal_event();
        ev.command = Some("x".into());
        let raw = "a".repeat(MAX_COMMAND_FULL + 100);
        ev.keep_full(&raw);
        assert_eq!(ev.command_full.as_ref().unwrap().len(), MAX_COMMAND_FULL);
    }

    #[test]
    fn keep_full_caps_on_utf8_boundary() {
        let mut ev = minimal_event();
        ev.command = Some("x".into());
        // Multi-byte char straddling the cap must not panic or split.
        let raw = format!("{}é", "a".repeat(MAX_COMMAND_FULL - 1));
        ev.keep_full(&raw);
        let kept = ev.command_full.as_ref().unwrap();
        assert!(kept.len() <= MAX_COMMAND_FULL);
        assert!(kept.is_char_boundary(kept.len()));
    }

    #[test]
    fn full_command_falls_back_to_command() {
        let mut ev = minimal_event();
        ev.command = Some("echo hi".into());
        assert_eq!(ev.full_command(), "echo hi");
        ev.command_full = Some(String::new());
        assert_eq!(ev.full_command(), "echo hi");
    }

    #[test]
    fn entity_and_relationship_round_trip() {
        let entity = Entity {
            entity_id: "tool:Bash".into(),
            kind: "tool".into(),
            label: "Bash".into(),
            attributes: [("product".to_string(), "claude-code".to_string())]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let json = serde_json::to_string(&entity).unwrap();
        assert!(json.contains(r#""entity_id":"tool:Bash""#));
        assert_eq!(serde_json::from_str::<Entity>(&json).unwrap(), entity);

        let rel = Relationship {
            from: "agent:a1".into(),
            to: "tool:Bash".into(),
            type_: "invoked".into(),
            derived_from: vec!["e1".into()],
            corroboration_state: STATE_CORROBORATED.into(),
        };
        let json = serde_json::to_string(&rel).unwrap();
        assert!(json.contains(r#""type":"invoked""#));
        assert_eq!(serde_json::from_str::<Relationship>(&json).unwrap(), rel);
    }

    #[test]
    fn finding_round_trip_with_proof_and_chain() {
        let finding = Finding {
            rule_id: "rule-1".into(),
            severity: "HIGH".into(),
            title: "Exfiltration".into(),
            description: "desc".into(),
            evidence_refs: vec!["log:1".into()],
            status: STATE_OBSERVED.into(),
            endpoint_corroboration: "none".into(),
            proof_grade: Some(PROOF_VERIFIED.into()),
            attribution: Some(Attribution {
                level: Some("high".into()),
                basis: vec!["witness".into()],
                hypotheses: vec!["malicious".into()],
            }),
            external: Some(ExternalAlert {
                engine: Some("falcon".into()),
                rule_id: Some("R-1".into()),
                ..Default::default()
            }),
            chain_steps: vec![ChainStep {
                step: "download".into(),
                event_id: "e1".into(),
                evidence: "log:1".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let json = serde_json::to_string(&finding).unwrap();
        let back: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(back, finding);
        // omitempty fields stay absent when unset.
        assert!(!json.contains("session_id"));
        assert!(!json.contains("related"));
    }

    #[test]
    fn labels_cover_every_state() {
        for state in [
            STATE_REQUESTED,
            STATE_REPORTED,
            STATE_OBSERVED,
            STATE_PARTIAL,
            STATE_CORROBORATED,
            STATE_CONTRADICTED,
            STATE_UNKNOWN,
        ] {
            let l = label(state);
            assert!(!l.is_empty(), "state {state} has no plain label");
            if state != STATE_UNKNOWN {
                assert_ne!(l, state, "state {state} has no plain label");
            }
            assert_eq!(state_for_label(l), state, "round trip {state} -> {l}");
        }
    }

    #[test]
    fn label_passes_unknown_through_and_empty_is_unknown() {
        assert_eq!(label("SOMETHING_NEW"), "SOMETHING_NEW");
        assert_eq!(label(""), "UNKNOWN");
        assert_eq!(state_for_label("CONFIRMED"), STATE_CORROBORATED);
        assert_eq!(state_for_label(STATE_OBSERVED), STATE_OBSERVED);
        assert_eq!(state_for_label("BRAND_NEW"), "BRAND_NEW");
    }

    #[test]
    fn labelled_states_in_reporting_order_without_enriched() {
        let states = labelled_states();
        assert_eq!(states.len(), 7);
        assert_eq!(states[0].state, STATE_REQUESTED);
        assert_eq!(states[0].label, "ASKED");
        assert_eq!(states[4].state, STATE_CORROBORATED);
        assert_eq!(states[4].label, "CONFIRMED");
        assert_eq!(states[5].state, STATE_CONTRADICTED);
        assert_eq!(states[5].label, "DISPROVED");
        assert_eq!(states[6].state, STATE_UNKNOWN);
        assert!(states.iter().all(|s| s.label != "ENRICHED"));
    }

    #[test]
    fn spawn_evidence_maps_task_ids_to_spawn_events() {
        let mut spawn = minimal_event();
        spawn.event_type = EVENT_AGENT_SPAWN.into();
        spawn.task_id = Some("task-1".into());
        spawn.event_id = "spawn-1".into();
        let mut other = minimal_event();
        other.event_type = EVENT_TOOL_CALL.into();
        other.task_id = Some("task-2".into());
        other.event_id = "call-1".into();
        let mut no_task = minimal_event();
        no_task.event_type = EVENT_AGENT_SPAWN.into();
        no_task.event_id = "spawn-2".into();

        let normalized = Normalized {
            events: vec![spawn, other, no_task],
            ..Default::default()
        };
        let evidence = normalized.spawn_evidence();
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence.get("task-1").map(String::as_str), Some("spawn-1"));
    }

    #[test]
    fn normalized_round_trip() {
        let normalized = Normalized {
            events: vec![minimal_event()],
            entities: vec![Entity {
                entity_id: "session:s1".into(),
                kind: "session".into(),
                label: "s1".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let json = serde_json::to_string(&normalized).unwrap();
        assert_eq!(
            serde_json::from_str::<Normalized>(&json).unwrap(),
            normalized
        );
    }
}
