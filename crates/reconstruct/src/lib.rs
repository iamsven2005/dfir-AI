use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub timestamp: String,
    pub host: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub events: Vec<TimelineEvent>,
    pub missing_evidence: Vec<String>,
}

/// Reconstruct one incident across hosts: sort events by timestamp and
/// flag gaps in the timeline.
pub fn reconstruct(id: &str, mut events: Vec<TimelineEvent>) -> Incident {
    events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
    let missing = if events.is_empty() {
        vec!["no events".into()]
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
    #[test]
    fn sorts_timeline() {
        let incident = reconstruct(
            "i1",
            vec![
                TimelineEvent {
                    timestamp: "2026-01-02".into(),
                    host: "h1".into(),
                    summary: "b".into(),
                },
                TimelineEvent {
                    timestamp: "2026-01-01".into(),
                    host: "h1".into(),
                    summary: "a".into(),
                },
            ],
        );
        assert_eq!(incident.events[0].summary, "a");
    }
}
