//! `--freeze-on` criteria: which live findings place a preservation hold
//! via the recorder's `Freezer`.
//!
//! A spec is either a rule id (`CURL_FILE_UPLOAD`) matched exactly,
//! or `severity:<LEVEL>` matched at-or-above that level (so
//! `severity:HIGH` catches CRITICAL too).

use dfir_ai_detect::{Finding, Severity};
use dfir_ai_recorder::Trigger;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreezeSpec {
    RuleId(String),
    SeverityAtLeast(Severity),
}

impl FreezeSpec {
    pub fn parse(spec: &str) -> Result<Self, String> {
        if let Some(level) = spec.strip_prefix("severity:") {
            return match level.to_ascii_uppercase().as_str() {
                "INFO" => Ok(Self::SeverityAtLeast(Severity::Info)),
                "LOW" => Ok(Self::SeverityAtLeast(Severity::Low)),
                "MEDIUM" => Ok(Self::SeverityAtLeast(Severity::Medium)),
                "HIGH" => Ok(Self::SeverityAtLeast(Severity::High)),
                "CRITICAL" => Ok(Self::SeverityAtLeast(Severity::Critical)),
                _ => Err(format!("unknown severity level: {level}")),
            };
        }
        if spec.is_empty() {
            return Err("empty --freeze-on spec".into());
        }
        Ok(Self::RuleId(spec.to_string()))
    }
}

fn rank(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

#[derive(Debug, Clone, Default)]
pub struct FreezeOn {
    specs: Vec<FreezeSpec>,
}

impl FreezeOn {
    pub fn new(specs: Vec<String>) -> Result<Self, String> {
        let mut parsed = Vec::with_capacity(specs.len());
        for spec in specs {
            parsed.push(FreezeSpec::parse(&spec)?);
        }
        Ok(Self { specs: parsed })
    }

    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    pub fn matches(&self, f: &Finding) -> bool {
        self.specs.iter().any(|spec| match spec {
            FreezeSpec::RuleId(id) => &f.rule_id == id,
            FreezeSpec::SeverityAtLeast(level) => rank(f.severity) >= rank(*level),
        })
    }

    /// The first spec that matched, for the trigger's reason.
    fn matched_spec(&self, f: &Finding) -> String {
        self.specs
            .iter()
            .find(|spec| match spec {
                FreezeSpec::RuleId(id) => &f.rule_id == id,
                FreezeSpec::SeverityAtLeast(level) => rank(f.severity) >= rank(*level),
            })
            .map(|spec| match spec {
                FreezeSpec::RuleId(id) => id.clone(),
                FreezeSpec::SeverityAtLeast(level) => {
                    format!("severity:{level:?}")
                }
            })
            .unwrap_or_default()
    }

    /// Build the `Freezer` trigger for a matched finding. The id is
    /// stable per (rule, first event) so a re-evaluated event dedups
    /// instead of opening a second incident.
    pub fn trigger(&self, f: &Finding, host: &str) -> Trigger {
        let first_event = f.event_ids.first().cloned().unwrap_or_default();
        let summary = format!("{}: {}", f.rule_id, f.title);
        let summary: String = summary.chars().take(200).collect();
        Trigger {
            id: format!("{}-{}", f.rule_id, first_event),
            source: "detection".into(),
            rule_id: f.rule_id.clone(),
            severity: format!("{:?}", f.severity),
            summary,
            reason: format!("matched --freeze-on {}", self.matched_spec(f)),
            refs: f.event_ids.clone(),
            event_utc: f.timestamp.clone(),
            received_utc: dfir_ai_recorder::format_rfc3339_nano(std::time::SystemTime::now()),
            host: host.to_string(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dfir_ai_detect::Finding;

    fn finding(rule_id: &str, severity: Severity) -> Finding {
        Finding {
            rule_id: rule_id.into(),
            severity,
            event_ids: vec!["rc-4".into()],
            ..Default::default()
        }
    }

    #[test]
    fn matches_rule_id_exactly() {
        let on = FreezeOn::new(vec!["CURL_FILE_UPLOAD".into()]).unwrap();
        assert!(on.matches(&finding("CURL_FILE_UPLOAD", Severity::High)));
        assert!(!on.matches(&finding("SECRET_ACCESS", Severity::High)));
    }

    #[test]
    fn severity_matches_at_or_above() {
        let on = FreezeOn::new(vec!["severity:HIGH".into()]).unwrap();
        assert!(on.matches(&finding("x", Severity::High)));
        assert!(on.matches(&finding("x", Severity::Critical)));
        assert!(!on.matches(&finding("x", Severity::Medium)));
    }

    #[test]
    fn trigger_is_stable_and_bounded() {
        let on = FreezeOn::new(vec!["severity:HIGH".into()]).unwrap();
        let t = on.trigger(&finding("CURL_FILE_UPLOAD", Severity::High), "host1");
        assert_eq!(t.id, "CURL_FILE_UPLOAD-rc-4");
        assert_eq!(t.rule_id, "CURL_FILE_UPLOAD");
        assert_eq!(t.severity, "High");
        assert_eq!(t.host, "host1");
        assert!(t.reason.contains("severity:High"));
        assert_eq!(t.refs, vec!["rc-4".to_string()]);
    }

    #[test]
    fn bad_spec_rejected() {
        assert!(FreezeOn::new(vec!["severity:URGENT".into()]).is_err());
        assert!(FreezeOn::new(vec!["".into()]).is_err());
    }
}
