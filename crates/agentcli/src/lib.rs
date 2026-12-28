use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCli {
    pub name: String,
    pub binary: String,
    pub config_dir: String,
}

/// Known agent CLIs and their config locations.
pub fn known_agents() -> Vec<AgentCli> {
    vec![
        AgentCli {
            name: "Claude Code".into(),
            binary: "claude".into(),
            config_dir: ".claude".into(),
        },
        AgentCli {
            name: "Codex CLI".into(),
            binary: "codex".into(),
            config_dir: ".codex".into(),
        },
        AgentCli {
            name: "Gemini CLI".into(),
            binary: "gemini".into(),
            config_dir: ".gemini".into(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lists_agents() {
        assert_eq!(known_agents().len(), 3);
    }
}
