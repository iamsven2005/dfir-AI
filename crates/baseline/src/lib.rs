use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drift {
    pub path: String,
    pub kind: String,
}

/// Create a known-good baseline of config files under `root`.
pub fn create(root: &Path) -> Baseline {
    let mut files = BTreeMap::new();
    for path in walk(root) {
        if let Ok(bytes) = std::fs::read(&path) {
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            files.insert(
                path.strip_prefix(root)
                    .unwrap_or(&path)
                    .display()
                    .to_string(),
                hex_encode(&hasher.finalize()),
            );
        }
    }
    Baseline { files }
}

pub fn check(baseline: &Baseline, root: &Path) -> Vec<Drift> {
    let current = create(root);
    let mut drift = Vec::new();
    for (path, hash) in &baseline.files {
        match current.files.get(path) {
            None => drift.push(Drift {
                path: path.clone(),
                kind: "missing".into(),
            }),
            Some(current_hash) if current_hash != hash => drift.push(Drift {
                path: path.clone(),
                kind: "changed".into(),
            }),
            _ => {}
        }
    }
    for path in current.files.keys() {
        if !baseline.files.contains_key(path) {
            drift.push(Drift {
                path: path.clone(),
                kind: "added".into(),
            });
        }
    }
    drift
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
            } else if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_drift() {
        let dir = std::env::temp_dir().join(format!("agentdfir-base-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("settings.json"), "{}").unwrap();
        let baseline = create(&dir);
        std::fs::write(dir.join("settings.json"), "{\"x\":1}").unwrap();
        assert_eq!(check(&baseline, &dir).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
