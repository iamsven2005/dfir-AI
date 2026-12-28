//! Receipt verification findings and alert-severity mapping.

use agentdfir_schema::{Finding, STATE_REPORTED};
use serde::{Deserialize, Serialize};

/// One receipt verification result (the fields `Receipts` reads).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptResult {
    pub line: usize,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chain_status: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptReport {
    pub results: Vec<ReceiptResult>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chain_status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parser_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<ReceiptConflict>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptConflict {
    pub action_id: String,
    pub verdicts: Vec<String>,
    pub lines: Vec<usize>,
}

pub const RECEIPT_PROVES: &str = "what the mediator decided, never what happened";

/// Map another engine's severity onto ours, capped at HIGH: an
/// unverified claim never becomes CRITICAL.
pub fn alert_severity(source: &str, s: &str) -> String {
    if source == "suricata" {
        return match s {
            "1" => "HIGH".into(),
            "2" => "MEDIUM".into(),
            _ => "LOW".into(),
        };
    }
    if source == "wazuh-alert" {
        return match s.parse::<i64>() {
            Ok(lvl) if lvl >= 12 => "HIGH".into(),
            Ok(lvl) if lvl >= 8 => "MEDIUM".into(),
            Ok(lvl) if lvl >= 4 => "LOW".into(),
            _ => "INFO".into(),
        };
    }
    match s.to_ascii_lowercase().as_str() {
        "critical" | "fatal" | "high" | "4" | "5" | "6" => "HIGH".into(),
        "medium" | "3" => "MEDIUM".into(),
        "low" | "2" => "LOW".into(),
        _ => "INFO".into(),
    }
}

/// Go-named alias for [`alert_severity`].
#[allow(non_snake_case)]
#[allow(dead_code)]
pub fn AlertSeverity(source: &str, s: &str) -> String {
    alert_severity(source, s)
}

/// Turn one receipt file's verification report into findings with source
/// kind `receipt`. A receipt shows what a mediator decided, never what
/// happened, so the findings carry proof grade `none`: one INFO summary
/// per file, and one HIGH finding when any receipt fails its signature,
/// trust, chain or consistency checks. `ref` maps a receipt's line to
/// its evidence reference.
pub fn receipts(rep: &ReceiptReport, ref_: &dyn Fn(usize) -> String) -> Vec<Finding> {
    if rep.results.is_empty() {
        return Vec::new();
    }
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut bad: Vec<String> = Vec::new();
    let mut bad_refs: Vec<String> = Vec::new();
    for r in &rep.results {
        *counts.entry(r.status.clone()).or_default() += 1;
        let mut problem = String::new();
        if !matches!(r.status.as_str(), "trusted" | "valid_unknown_issuer") {
            problem = r.status.clone();
        }
        if !r.chain_status.is_empty()
            && r.chain_status != "ok"
            && r.chain_status != "not_applicable"
        {
            problem = if problem.is_empty() {
                format!("chain {}", r.chain_status)
            } else {
                format!("{problem}, chain {}", r.chain_status)
            };
        }
        if !problem.is_empty() && bad_refs.len() < 20 {
            bad.push(format!("line {}: {problem}", r.line));
            bad_refs.push(ref_(r.line));
        }
    }
    let keys: Vec<String> = counts.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let mut summary = Finding {
        rule_id: "RECEIPT_REPORT".into(),
        severity: "INFO".into(),
        title: "Signed decision receipts verified".into(),
        description: format!(
            "{} receipt(s) checked with {} ({}): {}; chain {}. A receipt proves {}.",
            rep.results.len(),
            rep.parser_version,
            rep.algorithm,
            keys.join(", "),
            rep.chain_status,
            RECEIPT_PROVES
        ),
        evidence_refs: vec![ref_(rep.results[0].line)],
        status: STATE_REPORTED.into(),
        endpoint_corroboration: STATE_REPORTED.into(),
        source_kind: Some("receipt".into()),
        proof_grade: Some(agentdfir_schema::PROOF_NONE.into()),
        ..Default::default()
    };
    let _ = &mut summary;
    let mut out = vec![summary];
    if bad.is_empty() && rep.conflicts.is_empty() {
        return out;
    }
    for c in &rep.conflicts {
        bad.push(format!(
            "action {} has conflicting verdicts {}",
            crate::trim_str(&c.action_id, 80),
            c.verdicts.join("/")
        ));
        for l in &c.lines {
            if bad_refs.len() < 20 {
                bad_refs.push(ref_(*l));
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    let refs: Vec<String> = bad_refs
        .into_iter()
        .filter(|r| seen.insert(r.clone()))
        .collect();
    out.push(Finding {
        rule_id: "RECEIPT_VERIFICATION_FAILED".into(),
        severity: "HIGH".into(),
        title: "Decision Receipts Fail Verification".into(),
        description: format!(
            "Receipts in this file fail signature, trust, chain or consistency checks: {}. The record of what the mediator decided is not intact; it says nothing either way about what the action did.",
            bad.join("; ")
        ),
        evidence_refs: refs,
        status: STATE_REPORTED.into(),
        endpoint_corroboration: STATE_REPORTED.into(),
        source_kind: Some("receipt".into()),
        proof_grade: Some(agentdfir_schema::PROOF_NONE.into()),
        mitre_attack: Some("T1565.001".into()),
        false_positive_notes: Some("A key rotated without a key_transition marker, or receipts from two runs concatenated into one file.".into()),
        ..Default::default()
    });
    out
}

/// Go-named alias for [`receipts`].
#[allow(non_snake_case)]
pub fn Receipts(rep: &ReceiptReport, ref_: &dyn Fn(usize) -> String) -> Vec<Finding> {
    receipts(rep, ref_)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_severity_maps() {
        assert_eq!(alert_severity("suricata", "1"), "HIGH");
        assert_eq!(alert_severity("suricata", "9"), "LOW");
        assert_eq!(alert_severity("wazuh-alert", "12"), "HIGH");
        assert_eq!(alert_severity("wazuh-alert", "8"), "MEDIUM");
        assert_eq!(alert_severity("wazuh-alert", "4"), "LOW");
        assert_eq!(alert_severity("wazuh-alert", "1"), "INFO");
        assert_eq!(alert_severity("other", "critical"), "HIGH");
        assert_eq!(alert_severity("other", "3"), "MEDIUM");
        assert_eq!(alert_severity("other", "weird"), "INFO");
    }

    #[test]
    fn receipts_clean_summary_only() {
        let rep = ReceiptReport {
            results: vec![ReceiptResult {
                line: 1,
                status: "trusted".into(),
                chain_status: "ok".into(),
            }],
            chain_status: "ok".into(),
            parser_version: "1".into(),
            algorithm: "ed25519".into(),
            conflicts: Vec::new(),
        };
        let out = receipts(&rep, &|l| format!("art:{l}"));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].rule_id, "RECEIPT_REPORT");
    }

    #[test]
    fn receipts_bad_status_adds_high_finding() {
        let rep = ReceiptReport {
            results: vec![ReceiptResult {
                line: 2,
                status: "bad_signature".into(),
                chain_status: "ok".into(),
            }],
            chain_status: "ok".into(),
            parser_version: "1".into(),
            algorithm: "ed25519".into(),
            conflicts: Vec::new(),
        };
        let out = receipts(&rep, &|l| format!("art:{l}"));
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].rule_id, "RECEIPT_VERIFICATION_FAILED");
        assert_eq!(out[1].severity, "HIGH");
    }
}
