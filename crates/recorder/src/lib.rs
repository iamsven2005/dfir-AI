use std::path::{Path, PathBuf};

use agentdfir_hashchain::append_chain;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaptureRecord {
    pub source: String,
    pub line: String,
}

/// Append-only capture series: one file per source, journaled through
/// the hash chain on every flush.
pub fn capture(dir: &Path, source: &str, line: &str) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{source}.capture"));
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    use std::io::Write;
    writeln!(file, "{line}")?;
    let _ = append_chain(
        dir.join("journal.jsonl"),
        &[CaptureRecord {
            source: source.to_string(),
            line: line.to_string(),
        }],
    );
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn captures_line() {
        let dir = std::env::temp_dir().join(format!("agentdfir-rec-{}", std::process::id()));
        capture(&dir, "auditd", "type=SYSCALL").unwrap();
        assert!(dir.join("auditd.capture").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
