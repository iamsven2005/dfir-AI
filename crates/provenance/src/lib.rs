use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteTarget {
    pub path: String,
    pub method: String,
}

/// Extract the file an agent wrote from a tool call. Handles Write/Edit
/// shapes, apply_patch hunks, and shell redirects.
pub fn extract_write_target(tool: &str, input: &serde_json::Value) -> Option<WriteTarget> {
    if let Some(path) = input
        .get("file_path")
        .or_else(|| input.get("path"))
        .or_else(|| input.get("target_file"))
        .and_then(|v| v.as_str())
    {
        return Some(WriteTarget {
            path: path.to_string(),
            method: tool.to_string(),
        });
    }
    if let Some(command) = input.get("command").and_then(|v| v.as_str()) {
        if let Some(path) = shell_redirect_target(command) {
            return Some(WriteTarget {
                path,
                method: "shell".into(),
            });
        }
        if let Some(path) = apply_patch_target(command) {
            return Some(WriteTarget {
                path,
                method: "apply_patch".into(),
            });
        }
    }
    None
}

fn shell_redirect_target(command: &str) -> Option<String> {
    // `> path` or `>> path` or `tee path`
    let parts: Vec<&str> = command.split_whitespace().collect();
    for (i, part) in parts.iter().enumerate() {
        if (*part == ">" || *part == ">>") && i + 1 < parts.len() {
            return Some(parts[i + 1].to_string());
        }
        if *part == "tee" && i + 1 < parts.len() {
            return Some(parts[i + 1].to_string());
        }
    }
    None
}

fn apply_patch_target(command: &str) -> Option<String> {
    for line in command.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("*** Update File:") {
            return Some(rest.trim().to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("*** Add File:") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_write_path() {
        let input = serde_json::json!({"file_path": "src/main.rs", "content": "x"});
        let target = extract_write_target("Write", &input).unwrap();
        assert_eq!(target.path, "src/main.rs");
    }
    #[test]
    fn extracts_shell_redirect() {
        let input = serde_json::json!({"command": "echo hi > out.txt"});
        let target = extract_write_target("shell", &input).unwrap();
        assert_eq!(target.path, "out.txt");
    }
}
