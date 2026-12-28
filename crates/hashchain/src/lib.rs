use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum HashChainError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Serialize(#[from] serde_json::Error),

    #[error("invalid json at line {line}: {source}")]
    Json {
        line: usize,
        #[source]
        source: serde_json::Error,
    },

    #[error("chain broken at line {line}: expected prev {expected}, found {found}")]
    BrokenChain {
        line: usize,
        expected: String,
        found: String,
    },

    #[error("record at line {line} is not a JSON object")]
    NotObject { line: usize },

    #[error("record at line {line} has no string prev field")]
    MissingPrev { line: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainState {
    pub count: usize,
    pub last_hash: String,
}

/// Replace (truncate) a chain file with the given records.
pub fn write_chain<P: AsRef<Path>, R: Serialize>(
    path: P,
    records: &[R],
) -> Result<ChainState, HashChainError> {
    let mut prev = GENESIS.to_string();
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path.as_ref())?;

    for record in records {
        let mut value = serde_json::to_value(record)?;
        let line = encode_record(&mut value, &prev)?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        prev = sha256_hex(line.as_bytes());
    }

    Ok(ChainState {
        count: records.len(),
        last_hash: prev,
    })
}

/// Append records, verifying the existing chain first so a broken chain is
/// never silently extended.
pub fn append_chain<P: AsRef<Path>, R: Serialize>(
    path: P,
    records: &[R],
) -> Result<ChainState, HashChainError> {
    let state = verify_chain(path.as_ref())?;
    let mut prev = state.last_hash;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path.as_ref())?;

    for record in records {
        let mut value = serde_json::to_value(record)?;
        let line = encode_record(&mut value, &prev)?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        prev = sha256_hex(line.as_bytes());
    }

    Ok(ChainState {
        count: state.count + records.len(),
        last_hash: prev,
    })
}

pub fn verify_chain<P: AsRef<Path>>(path: P) -> Result<ChainState, HashChainError> {
    let file = match std::fs::File::open(path.as_ref()) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ChainState {
                count: 0,
                last_hash: GENESIS.to_string(),
            });
        }
        Err(error) => return Err(error.into()),
    };

    let mut expected_prev = GENESIS.to_string();
    let mut count = 0usize;
    let mut last_hash = GENESIS.to_string();

    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }

        let value: Value = serde_json::from_str(&line).map_err(|source| HashChainError::Json {
            line: index + 1,
            source,
        })?;

        let object = value
            .as_object()
            .ok_or(HashChainError::NotObject { line: index + 1 })?;
        let found = object
            .get("prev")
            .and_then(Value::as_str)
            .ok_or(HashChainError::MissingPrev { line: index + 1 })?;

        if found != expected_prev {
            return Err(HashChainError::BrokenChain {
                line: index + 1,
                expected: expected_prev,
                found: found.to_string(),
            });
        }

        last_hash = sha256_hex(line.as_bytes());
        expected_prev = last_hash.clone();
        count += 1;
    }

    Ok(ChainState { count, last_hash })
}

fn encode_record(value: &mut Value, prev: &str) -> Result<String, HashChainError> {
    let object = value
        .as_object_mut()
        .ok_or(HashChainError::NotObject { line: 0 })?;
    object.insert("prev".to_string(), Value::String(prev.to_string()));
    Ok(serde_json::to_string(value)?)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let mut out = String::with_capacity(64);
    for byte in hasher.finalize() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Serialize)]
    struct Record {
        seq: usize,
        note: String,
    }

    fn temp_path() -> std::path::PathBuf {
        // Monotonic counter + pid + nanos: parallel tests in this binary
        // must never share a path (a collision truncates the other test's
        // file mid-append, making verify_chain see 0 records).
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "agentdfir-chain-{}-{unique}-{nanos}.jsonl",
            std::process::id()
        ))
    }

    #[test]
    fn append_and_verify() {
        let path = temp_path();
        write_chain(
            &path,
            &[Record {
                seq: 1,
                note: "first".into(),
            }],
        )
        .unwrap();
        append_chain(
            &path,
            &[Record {
                seq: 2,
                note: "second".into(),
            }],
        )
        .unwrap();

        let state = verify_chain(&path).unwrap();
        assert_eq!(state.count, 2);
        assert_ne!(state.last_hash, GENESIS);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tampered_line_breaks_chain() {
        let path = temp_path();
        write_chain(
            &path,
            &[
                Record {
                    seq: 1,
                    note: "first".into(),
                },
                Record {
                    seq: 2,
                    note: "second".into(),
                },
            ],
        )
        .unwrap();

        let mut text = std::fs::read_to_string(&path).unwrap();
        text = text.replacen("first", "FIRST", 1);
        std::fs::write(&path, text).unwrap();

        assert!(matches!(
            verify_chain(&path),
            Err(HashChainError::BrokenChain { .. })
        ));
        let _ = std::fs::remove_file(&path);
    }
}
