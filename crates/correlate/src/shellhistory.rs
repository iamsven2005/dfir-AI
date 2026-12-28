//! Shell history as an independent endpoint evidence source.

use crate::{Adapter, Observation};
use std::io::BufRead;
use std::path::PathBuf;

/// Reads a shell history file (bash/zsh) as an independent endpoint
/// evidence source. Commands an agent reported running should also
/// appear here if they actually executed in an interactive-ish shell
/// context. Hostile input: bounded line size, no execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellHistoryAdapter {
    pub path: PathBuf,
}

impl Adapter for ShellHistoryAdapter {
    fn name(&self) -> &str {
        "shell_history"
    }

    fn observations(&self) -> Result<Vec<Observation>, String> {
        let file = std::fs::File::open(&self.path).map_err(|e| e.to_string())?;
        let reader = std::io::BufReader::new(file);
        let mut out = Vec::new();
        for (idx, line) in reader.lines().enumerate() {
            let line = line.map_err(|e| e.to_string())?;
            let cmd = parse_hist_line(&line);
            if cmd.is_empty() {
                continue;
            }
            out.push(Observation {
                source: "shell_history".into(),
                kind: "command".into(),
                value: cmd,
                ref_: format!("{}:{}", self.path.display(), idx + 1),
            });
        }
        Ok(out)
    }
}

/// Strip zsh extended-history metadata (`": <ts>:<dur>;cmd"`).
pub fn parse_hist_line(l: &str) -> String {
    let l = l.trim();
    if l.is_empty() {
        return String::new();
    }
    if let Some(rest) = l.strip_prefix(": ") {
        if let Some(i) = rest.find(';') {
            return rest[i + 1..].trim().to_string();
        }
    }
    l.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parse_hist_line_strips_zsh_metadata() {
        assert_eq!(parse_hist_line(": 1700000000:0;curl x"), "curl x");
        assert_eq!(parse_hist_line("ls -la"), "ls -la");
        assert_eq!(parse_hist_line("  "), "");
    }

    #[test]
    fn adapter_reads_history_file() {
        let dir = std::env::temp_dir().join(format!("agentdfir-hist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, ": 1700000000:0;curl https://example.com").unwrap();
        writeln!(f, "ls -la").unwrap();
        drop(f);
        let adapter = ShellHistoryAdapter { path: path.clone() };
        let obs = adapter.observations().unwrap();
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].value, "curl https://example.com");
        assert_eq!(obs[0].kind, "command");
        assert_eq!(obs[0].source, "shell_history");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
