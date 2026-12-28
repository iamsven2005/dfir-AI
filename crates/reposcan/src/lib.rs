use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoFinding {
    pub path: String,
    pub issue: String,
    pub severity: String,
}

/// Scan a repository for agent-execution surfaces: hooks, MCP config,
/// injected instructions, and settings files.
pub fn scan_repo(root: &Path) -> Vec<RepoFinding> {
    let mut findings = Vec::new();
    for path in walk(root) {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.contains("hook") || name == ".mcp.json" || name == "settings.json" {
            findings.push(RepoFinding {
                path: path.display().to_string(),
                issue: "agent execution surface".into(),
                severity: "HIGH".into(),
            });
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            if text.contains("mcpServers") {
                findings.push(RepoFinding {
                    path: path.display().to_string(),
                    issue: "MCP servers configured".into(),
                    severity: "MEDIUM".into(),
                });
            }
            if text.contains("ignore previous instructions") {
                findings.push(RepoFinding {
                    path: path.display().to_string(),
                    issue: "injected instruction".into(),
                    severity: "HIGH".into(),
                });
            }
        }
    }
    findings
}

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(path) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_hook_surface() {
        let dir = std::env::temp_dir().join(format!("agentdfir-repo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hook.sh"), "#!/bin/sh").unwrap();
        let findings = scan_repo(&dir);
        assert!(!findings.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
