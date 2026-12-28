use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub passed: bool,
}

/// Static self-check: the collector core must not spawn processes,
/// must not use `unsafe`, and must not open network sockets.
pub fn run_checks(root: &Path) -> Vec<Check> {
    let mut checks = Vec::new();
    let mut has_unsafe = false;
    let mut has_command = false;
    let mut has_network = false;
    for path in walk(root) {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if text.contains("unsafe") {
                has_unsafe = true;
            }
            if text.contains("Command::new") {
                has_command = true;
            }
            if text.contains("TcpStream") || text.contains("TcpListener") {
                has_network = true;
            }
        }
    }
    checks.push(Check {
        name: "no unsafe".into(),
        passed: !has_unsafe,
    });
    checks.push(Check {
        name: "no spawned processes".into(),
        passed: !has_command,
    });
    checks.push(Check {
        name: "no network sockets".into(),
        passed: !has_network,
    });
    checks
}

fn walk(root: &Path) -> Vec<std::path::PathBuf> {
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
            } else if path.extension().map(|e| e == "rs").unwrap_or(false) {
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
    fn checks_empty_dir() {
        let dir = std::env::temp_dir().join(format!("agentdfir-self-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(run_checks(&dir).iter().all(|c| c.passed));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
