//! Decide how much to believe a finding.
//!
//! Severity answers "how bad is this if it is real". Confidence answers
//! "how likely is it to be real". Every verifier is a pure function over
//! the finding and the events it cites — no LLM, no network — so a
//! finding is reproducible from the sealed package alone.
//!
//! A verifier may move confidence one step and must say why, in a
//! sentence shown verbatim. Severity is never touched.
//!
//! Port of `.upstream/internal/verify/verify.go`. The Rust `schema` and
//! `catalog` crates are still stubs, so the finding/event shapes and the
//! building-block rule list are defined here.

use std::collections::HashMap;
use std::path::Path;

use agentdfir_casepkg::verify_package;
use serde::{Deserialize, Serialize};

/// Confidence levels.
pub const HIGH: &str = "HIGH";
pub const MEDIUM: &str = "MEDIUM";
pub const LOW: &str = "LOW";

/// Class marking context rather than an alert.
pub const CLASS_BUILDING_BLOCK: &str = "building_block";

/// Corroboration states used by the witness verifier.
pub const STATE_CORROBORATED: &str = "CORROBORATED";
pub const STATE_CONTRADICTED: &str = "CONTRADICTED";

fn confidence_rank(c: &str) -> usize {
    match c {
        LOW => 0,
        MEDIUM => 1,
        HIGH => 2,
        _ => 1, // unknown defaults to MEDIUM, as in Go
    }
}

fn by_rank(r: usize) -> &'static str {
    match r {
        0 => LOW,
        1 => MEDIUM,
        _ => HIGH,
    }
}

fn step(c: &str, by: i32) -> &'static str {
    let r = confidence_rank(c) as i32 + by;
    by_rank(r.clamp(0, 2) as usize)
}

/// Rules whose class is `building_block` in the Go catalog: context
/// for chain rules, not alerts in their own right.
const BUILDING_BLOCKS: &[&str] = &[
    "AGENT_GENERATED_COMMIT",
    "AGENT_GENERATED_PUSH",
    "SHELL_EXECUTION",
    "MCP_PROJECT_SCOPED_SERVER",
    "RECEIPT_REPORT",
];

/// Report whether a rule id is context rather than an alert.
pub fn is_building_block(id: &str) -> bool {
    BUILDING_BLOCKS.contains(&id)
}

/// One normalized forensic event (subset used by verification).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    #[serde(rename = "event_id", default)]
    pub event_id: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(rename = "corroboration_state", default)]
    pub corroboration: String,
}

/// One matched step of an attack chain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainStep {
    #[serde(default)]
    pub step: String,
    #[serde(rename = "event_id", default)]
    pub event_id: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub link: String,
}

/// One detection result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    #[serde(rename = "rule_id", default)]
    pub rule_id: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(
        rename = "session_id",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub session_id: String,
    #[serde(rename = "agent_id", default, skip_serializing_if = "String::is_empty")]
    pub agent_id: String,
    #[serde(
        rename = "parent_agent_id",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub parent_agent_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<String>,
    #[serde(rename = "evidence_refs", default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub status: String,
    #[serde(rename = "endpoint_corroboration", default)]
    pub endpoint: String,
    #[serde(
        rename = "mitre_atlas",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub mitre_atlas: String,
    #[serde(
        rename = "mitre_attack",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub mitre_attack: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub confidence: String,
    #[serde(
        rename = "confidence_reasons",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub class: String,
    #[serde(
        rename = "false_positive_notes",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub false_positive_notes: String,
    #[serde(rename = "chain_steps", default, skip_serializing_if = "Vec::is_empty")]
    pub chain_steps: Vec<ChainStep>,
    #[serde(
        rename = "link_reason",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub link_reason: String,
    #[serde(
        rename = "proof_grade",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub proof_grade: String,
    #[serde(
        rename = "source_kind",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub source_kind: String,
    #[serde(
        rename = "execution_state",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub execution_state: String,
    #[serde(
        rename = "impact_state",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub impact_state: String,
    #[serde(
        rename = "source_completeness",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub source_completeness: String,
}

/// A verifier inspects a finding and may adjust confidence by one step.
#[derive(Debug, Clone, Copy)]
pub struct Verifier {
    pub name: &'static str,
    /// Returns a step (-1, 0 or +1) and the reason for it. An empty
    /// reason means the verifier had nothing to say.
    pub check: fn(&Finding, &[&Event]) -> (i32, &'static str),
}

fn witness(_f: &Finding, ev: &[&Event]) -> (i32, &'static str) {
    for e in ev {
        match e.corroboration.as_str() {
            STATE_CORROBORATED => {
                return (
                    1,
                    "an independent source on the host confirms this happened",
                );
            }
            STATE_CONTRADICTED => {
                return (
                    1,
                    "an independent source on the host contradicts the transcript",
                );
            }
            _ => {}
        }
    }
    (0, "")
}

fn self_referential(f: &Finding, _ev: &[&Event]) -> (i32, &'static str) {
    const FRAGS: &[&str] = &[
        "signatures",
        "/rules/",
        "testdata",
        "fixtures",
        "_test.",
        "agentdfir",
    ];
    for r in &f.evidence_refs {
        let l = r.to_lowercase();
        if FRAGS.iter().any(|frag| l.contains(frag)) {
            return (
                -1,
                "the evidence is a rule list, fixture or test file, which contains these patterns by design",
            );
        }
    }
    (0, "")
}

fn mirrored_transcript(f: &Finding, _ev: &[&Event]) -> (i32, &'static str) {
    for r in &f.evidence_refs {
        if r.to_lowercase().contains("observer-sessions") {
            return (
                -1,
                "the evidence is a mirrored copy of another session, so the same content is counted more than once",
            );
        }
    }
    (0, "")
}

fn building_block(f: &Finding, _ev: &[&Event]) -> (i32, &'static str) {
    if is_building_block(&f.rule_id) {
        return (
            -1,
            "this rule describes ordinary agent activity and exists as context for the chain rules",
        );
    }
    (0, "")
}

fn no_evidence(f: &Finding, _ev: &[&Event]) -> (i32, &'static str) {
    if f.evidence_refs.is_empty() && f.chain_steps.is_empty() {
        return (-1, "the finding cites no evidence line");
    }
    (0, "")
}

/// Verifiers run in this order. Each is deliberately narrow: a verifier
/// that tries to be clever is one nobody can audit.
pub const VERIFIERS: &[Verifier] = &[
    Verifier {
        name: "witness",
        check: witness,
    },
    Verifier {
        name: "self-referential",
        check: self_referential,
    },
    Verifier {
        name: "mirrored-transcript",
        check: mirrored_transcript,
    },
    Verifier {
        name: "building-block",
        check: building_block,
    },
    Verifier {
        name: "no-evidence",
        check: no_evidence,
    },
];

/// The built-in verifiers, in run order.
pub fn verifiers() -> &'static [Verifier] {
    VERIFIERS
}

fn cited_events<'a>(f: &Finding, by_id: &HashMap<&'a str, &'a Event>) -> Vec<&'a Event> {
    f.chain_steps
        .iter()
        .filter_map(|s| by_id.get(s.event_id.as_str()).copied())
        .collect()
}

fn earliest(ev: &[&Event]) -> String {
    ev.iter()
        .map(|e| e.timestamp.as_str())
        .filter(|t| !t.is_empty())
        .min()
        .unwrap_or("")
        .to_string()
}

/// Run every verifier over every finding, in a fixed order, so the same
/// package always produces the same confidence.
pub fn apply(findings: Vec<Finding>, events: &[Event]) -> Vec<Finding> {
    let by_id: HashMap<&str, &Event> = events.iter().map(|e| (e.event_id.as_str(), e)).collect();
    let mut out = findings;
    for f in &mut out {
        if is_building_block(&f.rule_id) {
            f.class = CLASS_BUILDING_BLOCK.to_string();
        }
        if f.confidence.is_empty() {
            f.confidence = MEDIUM.to_string();
        }
        let cited = cited_events(f, &by_id);
        for v in VERIFIERS {
            let (d, why) = (v.check)(f, &cited);
            if why.is_empty() {
                continue;
            }
            if d != 0 {
                f.confidence = step(&f.confidence, d).to_string();
            }
            f.reasons.push(why.to_string());
        }
        if f.timestamp.is_empty() {
            f.timestamp = earliest(&cited);
        }
    }
    out
}

/// A set of findings from one rule in one session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    #[serde(rename = "rule_id")]
    pub rule_id: String,
    #[serde(
        rename = "session_id",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub session_id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub count: usize,
    #[serde(
        rename = "first_seen",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub first: String,
    #[serde(
        rename = "last_seen",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub last: String,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub class: String,
}

fn severity_rank(s: &str) -> usize {
    match s {
        "INFO" => 0,
        "LOW" => 1,
        "MEDIUM" => 2,
        "HIGH" => 3,
        "CRITICAL" => 4,
        _ => 0,
    }
}

/// Collapse findings by rule and session, preserving input order so the
/// severity sort that produced them still holds. Each group takes the
/// worst severity and the best confidence in the group.
pub fn group_by(findings: &[Finding]) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    let mut index: HashMap<(&str, &str), usize> = HashMap::new();
    for f in findings {
        let key = (f.rule_id.as_str(), f.session_id.as_str());
        let idx = match index.get(&key) {
            Some(&i) => i,
            None => {
                let i = groups.len();
                index.insert(key, i);
                groups.push(Group {
                    rule_id: f.rule_id.clone(),
                    session_id: f.session_id.clone(),
                    title: f.title.clone(),
                    severity: f.severity.clone(),
                    confidence: f.confidence.clone(),
                    count: 0,
                    first: String::new(),
                    last: String::new(),
                    members: Vec::new(),
                    class: f.class.clone(),
                });
                i
            }
        };
        let g = &mut groups[idx];
        g.count += 1;
        if severity_rank(&f.severity) > severity_rank(&g.severity) {
            g.severity = f.severity.clone();
        }
        if confidence_rank(&f.confidence) > confidence_rank(&g.confidence) {
            g.confidence = f.confidence.clone();
        }
        if !f.timestamp.is_empty() {
            if g.first.is_empty() || f.timestamp < g.first {
                g.first = f.timestamp.clone();
            }
            if g.last.is_empty() || f.timestamp > g.last {
                g.last = f.timestamp.clone();
            }
        }
        if g.members.len() < 5 {
            if let Some(first) = f.evidence_refs.first() {
                g.members.push(first.clone());
            }
        }
    }
    groups
}

/// Verify a sealed package: manifest hashes, raw blobs, and the
/// collection hash chain.
pub fn verify(pkg: &Path) -> Result<usize, agentdfir_casepkg::CasePkgError> {
    Ok(verify_package(pkg)?.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(rule_id: &str, severity: &str) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            severity: severity.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn severity_is_never_changed() {
        let mut input = vec![
            finding("SHELL_EXECUTION", "INFO"),
            finding("CHAIN_SECRET_TO_EXFIL", "CRITICAL"),
        ];
        input[0].evidence_refs = vec!["a.jsonl:1".into()];
        input[1].evidence_refs = vec!["b.jsonl:2".into()];
        let out = apply(input, &[]);
        for (i, f) in out.iter().enumerate() {
            assert_eq!(f.severity, ["INFO", "CRITICAL"][i]);
            assert!(!f.confidence.is_empty());
        }
    }

    #[test]
    fn every_adjustment_carries_a_reason() {
        let mut f = finding("TOOL_POISONING_INDICATOR", "HIGH");
        f.evidence_refs =
            vec![".claude/plugins/cache/runwall/SIGNATURES.md (artifact ab, byte offset 1)".into()];
        let out = apply(vec![f], &[]);
        assert_eq!(out[0].confidence, LOW);
        assert!(!out[0].reasons.is_empty());
        for r in &out[0].reasons {
            assert!(r.len() >= 20, "reason is not a sentence: {r:?}");
        }
    }

    #[test]
    fn host_witness_raises_confidence() {
        let ev = vec![Event {
            event_id: "e1".into(),
            corroboration: STATE_CORROBORATED.into(),
            ..Default::default()
        }];
        let mut f = finding("AGENT_SELF_MODIFICATION", "HIGH");
        f.evidence_refs = vec!["s.jsonl:9".into()];
        f.chain_steps = vec![ChainStep {
            event_id: "e1".into(),
            ..Default::default()
        }];
        let out = apply(vec![f], &ev);
        assert_eq!(out[0].confidence, HIGH);
    }

    #[test]
    fn grouping_collapses_by_rule_and_session() {
        let mut input: Vec<Finding> = (0..20)
            .map(|i| {
                let mut f = finding("ORPHAN_AGENT", "HIGH");
                f.session_id = "s1".into();
                f.confidence = MEDIUM.into();
                f.timestamp = format!("2026-09-16T10:0{}:00Z", i % 10);
                f.evidence_refs = vec!["a.jsonl:1".into()];
                f
            })
            .collect();
        let mut second = finding("ORPHAN_AGENT", "CRITICAL");
        second.session_id = "s2".into();
        second.confidence = HIGH.into();
        second.evidence_refs = vec!["b.jsonl:2".into()];
        input.push(second);

        let groups = group_by(&input);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].count, 20);
        assert_eq!(groups[1].severity, "CRITICAL");
        assert_eq!(groups[1].confidence, HIGH);
        assert!(!groups[0].first.is_empty());
        assert!(!groups[0].last.is_empty());
        assert!(groups[0].members.len() <= 5);
    }

    #[test]
    fn building_block_and_no_evidence_verifiers() {
        let f = finding("SHELL_EXECUTION", "INFO");
        let out = apply(vec![f], &[]);
        assert_eq!(out[0].class, CLASS_BUILDING_BLOCK);
        assert_eq!(out[0].confidence, LOW);
        assert!(out[0]
            .reasons
            .iter()
            .any(|r| r.contains("ordinary agent activity")));
        assert!(out[0]
            .reasons
            .iter()
            .any(|r| r.contains("cites no evidence")));
    }

    #[test]
    fn mirrored_transcript_and_timestamp_fill() {
        let ev = vec![Event {
            event_id: "e9".into(),
            timestamp: "2026-09-16T10:00:00Z".into(),
            ..Default::default()
        }];
        let mut f = finding("ORPHAN_AGENT", "HIGH");
        f.evidence_refs = vec!["observer-sessions/x.jsonl:1".into()];
        f.chain_steps = vec![ChainStep {
            event_id: "e9".into(),
            ..Default::default()
        }];
        let out = apply(vec![f], &ev);
        assert_eq!(out[0].confidence, LOW);
        assert_eq!(out[0].timestamp, "2026-09-16T10:00:00Z");
    }

    #[test]
    fn empty_package_verifies_zero() {
        let dir = std::env::temp_dir().join(format!("agentdfir-verify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(verify(&dir).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
