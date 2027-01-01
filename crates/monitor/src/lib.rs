#![allow(clippy::type_complexity)]
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;

use dfir_ai_hashchain::{append_chain, verify_chain, HashChainError};
use serde::Serialize;
use thiserror::Error;

pub mod freeze;
pub mod freeze_build;
pub mod live;
pub mod transcript;

pub use live::{
    parse_monitor_args, run_record, run_status, MonitorCommand, RecordConfig, RunSummary,
};

#[derive(Debug, Error)]
pub enum MonitorError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("hash chain error: {0}")]
    HashChain(#[from] HashChainError),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("{0}")]
    Msg(String),
}

impl MonitorError {
    pub fn msg(s: String) -> Self {
        MonitorError::Msg(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JournalRecord {
    pub seq: u64,
    pub text: String,
    pub source: String,
}

pub fn append_event(
    journal_path: &Path,
    seq: u64,
    source: &str,
    text: &str,
) -> Result<(), MonitorError> {
    append_chain(
        journal_path,
        &[JournalRecord {
            seq,
            text: text.to_string(),
            source: source.to_string(),
        }],
    )?;
    Ok(())
}

pub fn verify_journal(journal_path: &Path) -> Result<dfir_ai_hashchain::ChainState, MonitorError> {
    Ok(verify_chain(journal_path)?)
}

/// Read lines appended since `offset` (byte position). Returns the new
/// offset and the lines read. Used by the monitor loop.
pub fn read_new_lines(path: &Path, offset: u64) -> Result<(u64, Vec<String>), MonitorError> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut lines = Vec::new();
    for line in BufReader::new(&mut file).lines() {
        lines.push(line?);
    }
    let new_offset = file.stream_position()?;
    Ok((new_offset, lines))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_append_and_verify() {
        let dir = std::env::temp_dir().join(format!("dfir-ai-monitor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let journal = dir.join("journal.jsonl");
        append_event(&journal, 1, "transcript", "hello").unwrap();
        append_event(&journal, 2, "transcript", "world").unwrap();
        let state = verify_journal(&journal).unwrap();
        assert_eq!(state.count, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_new_lines_tracks_offset() {
        let dir = std::env::temp_dir().join(format!("dfir-ai-monitor2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.txt");
        std::fs::write(&path, "one\ntwo\n").unwrap();
        let (offset, lines) = read_new_lines(&path, 0).unwrap();
        assert_eq!(lines, vec!["one", "two"]);
        let (_, rest) = read_new_lines(&path, offset).unwrap();
        assert!(rest.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
