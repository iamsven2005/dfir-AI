use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Correlation {
    pub event_id: String,
    pub endpoint_id: String,
    pub confidence: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrelateInput {
    pub event_id: String,
    pub command: String,
    pub file: String,
}

/// Match agent events against endpoint events by command or file. Exact
/// matches score 1.0; substring matches score 0.5.
pub fn correlate(events: &[CorrelateInput], endpoint: &[CorrelateInput]) -> Vec<Correlation> {
    let mut out = Vec::new();
    for event in events {
        for ep in endpoint {
            let score = if (!event.command.is_empty() && event.command == ep.command)
                || (!event.file.is_empty() && event.file == ep.file)
            {
                1.0
            } else if !event.command.is_empty() && ep.command.contains(&event.command) {
                0.5
            } else {
                continue;
            };
            out.push(Correlation {
                event_id: event.event_id.clone(),
                endpoint_id: ep.event_id.clone(),
                confidence: score,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn correlates_exact_command() {
        let events = vec![CorrelateInput {
            event_id: "e1".into(),
            command: "curl".into(),
            file: String::new(),
        }];
        let endpoint = vec![CorrelateInput {
            event_id: "p1".into(),
            command: "curl".into(),
            file: String::new(),
        }];
        let correlations = correlate(&events, &endpoint);
        assert_eq!(correlations.len(), 1);
        assert_eq!(correlations[0].confidence, 1.0);
    }
}
