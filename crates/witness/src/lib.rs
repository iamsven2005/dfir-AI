use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceState {
    Claimed,
    Confirmed,
    Disproved,
    Absent,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessResult {
    pub checked: usize,
    pub confirmed: usize,
    pub disproved: usize,
    pub absent: usize,
    pub unknown: usize,
}

/// Corroborate claimed events against endpoint evidence. A claim whose
/// command appears in endpoint telemetry is confirmed; a claim with no
/// endpoint trace is disproved only when the endpoint source was present.
pub fn apply_witness(
    claims: &[String],
    endpoint_commands: &[String],
    endpoint_present: bool,
) -> WitnessResult {
    let mut result = WitnessResult {
        checked: claims.len(),
        confirmed: 0,
        disproved: 0,
        absent: 0,
        unknown: 0,
    };
    for claim in claims {
        if endpoint_commands.iter().any(|c| c == claim) {
            result.confirmed += 1;
        } else if endpoint_present {
            result.disproved += 1;
        } else {
            result.unknown += 1;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confirms_and_disproves() {
        let r = apply_witness(&["curl".into(), "wget".into()], &["curl".into()], true);
        assert_eq!(r.confirmed, 1);
        assert_eq!(r.disproved, 1);
    }
}
