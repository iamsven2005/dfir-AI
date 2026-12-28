use std::path::Path;

/// Watch a directory for new transcript files (polling).
pub fn poll_new_files(
    dir: &Path,
    known: &mut std::collections::HashSet<String>,
) -> Vec<std::path::PathBuf> {
    let mut new_files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let key = path.display().to_string();
                if known.insert(key) {
                    new_files.push(path);
                }
            }
        }
    }
    new_files
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn polls_new_files() {
        let dir = std::env::temp_dir().join(format!("agentdfir-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.jsonl"), "{}").unwrap();
        let mut known = std::collections::HashSet::new();
        assert_eq!(poll_new_files(&dir, &mut known).len(), 1);
        assert!(poll_new_files(&dir, &mut known).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
