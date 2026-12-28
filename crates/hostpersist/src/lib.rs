use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Persistence {
    pub kind: String,
    pub path: String,
}

/// Known host persistence locations for agents.
pub fn known_locations() -> Vec<Persistence> {
    vec![
        Persistence {
            kind: "launchd".into(),
            path: "~/Library/LaunchAgents".into(),
        },
        Persistence {
            kind: "systemd".into(),
            path: "~/.config/systemd/user".into(),
        },
        Persistence {
            kind: "cron".into(),
            path: "~/crontab".into(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lists_locations() {
        assert_eq!(known_locations().len(), 3);
    }
}
