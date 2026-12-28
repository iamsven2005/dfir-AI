use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub by: String,
    pub basis: String,
    pub at: String,
}

/// Record who authorized an acquisition.
pub fn authorize(by: &str, basis: &str, at: &str) -> Authorization {
    Authorization {
        by: by.to_string(),
        basis: basis.to_string(),
        at: at.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authorizes() {
        let auth = authorize("analyst", "ticket-42", "2026-01-01");
        assert_eq!(auth.by, "analyst");
    }
}
