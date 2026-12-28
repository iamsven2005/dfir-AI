use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolatileEvidence {
    pub kind: String,
    pub value: String,
}

/// Collect volatile evidence first (RFC 3227 order): processes, then
/// memory, then disk.
pub fn volatile_order() -> Vec<&'static str> {
    vec!["processes", "memory", "disk"]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn orders_volatile_first() {
        assert_eq!(volatile_order()[0], "processes");
    }
}
