//! Assess findings against the guardrail packs: which packs apply, which
//! findings each pack covers, and which findings stay uncovered.

use crate::ledger::State;
use crate::packs::{packs, packs_for_rule};
use crate::rules::mode_of;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub class: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleRow {
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    pub timestamp: String,
    pub class: String,
    pub covered: bool,
    pub pack: String,
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackRow {
    pub id: String,
    pub title: String,
    pub level: String,
    pub default_on: bool,
    pub rules: Vec<String>,
    pub covers: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    pub rules: Vec<RuleRow>,
    pub packs: Vec<PackRow>,
    pub uncovered: Vec<String>,
    pub applied: Vec<State>,
    pub generated_utc: String,
}

pub fn assess(
    findings: &[Finding],
    cleared: &dyn Fn(&Finding) -> bool,
    states: &[State],
) -> Assessment {
    let mut rules: Vec<RuleRow> = Vec::new();
    let mut uncovered: Vec<String> = Vec::new();
    let mut pack_rows: Vec<PackRow> = Vec::new();
    for p in packs() {
        pack_rows.push(PackRow {
            id: p.id.clone(),
            title: p.title.clone(),
            level: p.level.as_str().to_string(),
            default_on: p.default_on,
            rules: p.rules.clone(),
            covers: Vec::new(),
        });
    }
    for f in findings {
        if cleared(f) {
            continue;
        }
        let mut covered = false;
        for row in &mut pack_rows {
            if row.rules.contains(&f.rule_id) {
                covered = true;
                row.covers.push(f.rule_id.clone());
                break;
            }
        }
        let mode = mode_of(&f.rule_id);
        let pack = packs_for_rule(&f.rule_id)
            .first()
            .cloned()
            .unwrap_or_default();
        rules.push(RuleRow {
            rule_id: f.rule_id.clone(),
            severity: f.severity.clone(),
            title: f.title.clone(),
            timestamp: f.timestamp.clone(),
            class: f.class.clone(),
            covered,
            pack,
            mode: mode.as_str().to_string(),
        });
        if !covered {
            uncovered.push(f.rule_id.clone());
        }
    }
    // Deduplicate covers while preserving order.
    for row in &mut pack_rows {
        let mut seen = Vec::new();
        row.covers.retain(|r| {
            if seen.contains(r) {
                false
            } else {
                seen.push(r.clone());
                true
            }
        });
    }
    Assessment {
        rules,
        packs: pack_rows,
        uncovered,
        applied: states.to_vec(),
        generated_utc: crate::ledger::now_utc(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn assess_covers_and_uncovered() {
        let findings = vec![
            Finding {
                rule_id: "SECRET_ACCESS".into(),
                severity: "high".into(),
                title: "commit".into(),
                timestamp: String::new(),
                class: String::new(),
            },
            Finding {
                rule_id: "SOMETHING_ELSE".into(),
                severity: "low".into(),
                title: "other".into(),
                timestamp: String::new(),
                class: String::new(),
            },
        ];
        let a = assess(&findings, &|_| false, &[]);
        assert_eq!(a.rules.len(), 2);
        assert!(a.rules[0].covered);
        assert!(!a.rules[1].covered);
        assert_eq!(a.uncovered, vec!["SOMETHING_ELSE"]);
        assert!(!a.packs.is_empty());
    }
}
