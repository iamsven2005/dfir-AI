use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseSummary {
    pub case_id: String,
    pub event_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedEvent {
    pub event_id: String,
    pub cases: Vec<String>,
}

/// Find events shared across several cases.
pub fn correlate_cases(cases: &[CaseSummary]) -> Vec<SharedEvent> {
    let mut shared: Vec<SharedEvent> = Vec::new();
    for case in cases {
        for event_id in &case.event_ids {
            if let Some(existing) = shared.iter_mut().find(|s| &s.event_id == event_id) {
                if !existing.cases.contains(&case.case_id) {
                    existing.cases.push(case.case_id.clone());
                }
            } else {
                shared.push(SharedEvent {
                    event_id: event_id.clone(),
                    cases: vec![case.case_id.clone()],
                });
            }
        }
    }
    shared.into_iter().filter(|s| s.cases.len() > 1).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_shared_events() {
        let cases = vec![
            CaseSummary {
                case_id: "a".into(),
                event_ids: vec!["e1".into()],
            },
            CaseSummary {
                case_id: "b".into(),
                event_ids: vec!["e1".into()],
            },
        ];
        assert_eq!(correlate_cases(&cases).len(), 1);
    }
}
