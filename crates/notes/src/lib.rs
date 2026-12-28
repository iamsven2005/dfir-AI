//! The analyst's case file: verdicts on findings, free-text notes, pinned
//! events and session tags. Port of `internal/notes`.
//!
//! Records are appended to `<pkg>/notes/notes.jsonl` as a hash chain
//! (same construction as the custody log), outside the sealed evidence
//! zone, so the evidence stays untouched while every analyst action is
//! itself tamper-evident and attributable.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Record kinds.
pub const KIND_VERDICT: &str = "verdict";
pub const KIND_NOTE: &str = "note";
pub const KIND_PIN: &str = "pin";
pub const KIND_TAG: &str = "tag";

/// Maximum note text length in bytes.
pub const MAX_TEXT_BYTES: usize = 8000;

#[derive(Debug, Error)]
pub enum NotesError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("notes: kind and target are required")]
    MissingKindOrTarget,
    #[error("notes: text too long")]
    TextTooLong,
}

/// One appended analyst action (plus the chain fields seq/ts_utc/prev).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub seq: u64,
    pub ts_utc: String,
    pub prev: String,
    #[serde(default)]
    pub operator: String,
    pub kind: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
}

/// The folded state of one finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub verdict: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(default)]
    pub operator: String,
    #[serde(default)]
    pub ts_utc: String,
}

/// One pinned event or chain node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(default)]
    pub operator: String,
    #[serde(default)]
    pub ts_utc: String,
}

/// The current case file, folded from the record history.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    /// Finding key → verdict.
    #[serde(default)]
    pub verdicts: HashMap<String, Verdict>,
    /// Target → notes in order.
    #[serde(default)]
    pub notes: HashMap<String, Vec<Record>>,
    pub pins: Vec<Pin>,
    /// Session id → tags.
    #[serde(default)]
    pub tags: HashMap<String, Vec<String>>,
    pub records: usize,
    pub chain_ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chain_error: String,
}

/// The notes file of one package.
pub struct Store {
    path: PathBuf,
    mu: Mutex<()>,
}

impl Store {
    /// The store for a package; the file is created on first append.
    pub fn open(pkg: &Path) -> Store {
        Store {
            path: pkg.join("notes").join("notes.jsonl"),
            mu: Mutex::new(()),
        }
    }

    /// The notes file location.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Add one record to the chain, continuing from the last record's hash.
    pub fn append(
        &self,
        kind: &str,
        target: &str,
        value: &str,
        text: &str,
    ) -> Result<Record, NotesError> {
        let _guard = self.mu.lock().unwrap();
        if kind.is_empty() || target.is_empty() {
            return Err(NotesError::MissingKindOrTarget);
        }
        if text.len() > MAX_TEXT_BYTES {
            return Err(NotesError::TextTooLong);
        }
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let (prev, seq) = match last_line(&self.path)? {
            Some((last, n)) => (sha256_hex(&last), n as u64),
            None => (agentdfir_hashchain::GENESIS.to_string(), 0),
        };
        let rec = Record {
            seq,
            ts_utc: format_rfc3339_nano(SystemTime::now()),
            prev,
            operator: std::env::var("USERNAME")
                .or_else(|_| std::env::var("USER"))
                .unwrap_or_default(),
            kind: kind.to_string(),
            target: target.to_string(),
            value: value.to_string(),
            text: text.to_string(),
        };
        let line = serde_json::to_string(&rec)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        Ok(rec)
    }

    /// Read and fold the record history; a broken chain is reported, not hidden.
    pub fn load(&self) -> (State, Vec<Record>) {
        let mut recs = Vec::new();
        let mut raw_lines: Vec<Vec<u8>> = Vec::new();
        if let Ok(f) = File::open(&self.path) {
            for line in BufReader::new(f).lines() {
                match line {
                    Ok(l) if !l.is_empty() => {
                        raw_lines.push(l.clone().into_bytes());
                        if let Ok(r) = serde_json::from_str::<Record>(&l) {
                            recs.push(r);
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut st = State {
            verdicts: HashMap::new(),
            notes: HashMap::new(),
            pins: Vec::new(),
            tags: HashMap::new(),
            records: 0,
            chain_ok: true,
            chain_error: String::new(),
        };
        // Verify the chain: prev linkage and seq, as hashchain.Verify does.
        let mut expect = agentdfir_hashchain::GENESIS.to_string();
        for (i, line) in raw_lines.iter().enumerate() {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(line) else {
                st.chain_ok = false;
                st.chain_error = format!("record {i}: invalid JSON");
                break;
            };
            let prev = v
                .get("prev")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let seq = v
                .get("seq")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(u64::MAX);
            if prev != expect || seq != i as u64 {
                st.chain_ok = false;
                st.chain_error =
                    format!("record {i} (seq {seq}): chain broken: prev={prev} want={expect}");
                break;
            }
            expect = sha256_hex(line);
        }
        let mut pins: HashMap<String, Pin> = HashMap::new();
        for r in &recs {
            st.records += 1;
            match r.kind.as_str() {
                KIND_VERDICT => {
                    if r.value.is_empty() {
                        st.verdicts.remove(&r.target);
                    } else {
                        st.verdicts.insert(
                            r.target.clone(),
                            Verdict {
                                verdict: r.value.clone(),
                                note: r.text.clone(),
                                operator: r.operator.clone(),
                                ts_utc: r.ts_utc.clone(),
                            },
                        );
                    }
                }
                KIND_NOTE => {
                    st.notes
                        .entry(r.target.clone())
                        .or_default()
                        .push(r.clone());
                }
                KIND_PIN => {
                    if r.value == "off" {
                        pins.remove(&r.target);
                    } else {
                        pins.insert(
                            r.target.clone(),
                            Pin {
                                target: r.target.clone(),
                                note: r.text.clone(),
                                operator: r.operator.clone(),
                                ts_utc: r.ts_utc.clone(),
                            },
                        );
                    }
                }
                KIND_TAG => {
                    let sid = r
                        .target
                        .strip_prefix("session:")
                        .unwrap_or(&r.target)
                        .to_string();
                    let tags = st.tags.entry(sid).or_default();
                    if r.value == "remove" {
                        tags.retain(|t| t != &r.text);
                    } else if !r.text.is_empty() && !tags.contains(&r.text) {
                        tags.push(r.text.clone());
                    }
                }
                _ => {}
            }
        }
        st.pins = pins.into_values().collect();
        st.pins.sort_by(|a, b| a.ts_utc.cmp(&b.ts_utc));
        (st, recs)
    }
}

/// Identify a finding across re-analyses: rule plus first evidence
/// reference (indexes shift when findings are re-sorted or re-generated).
pub fn finding_key(rule_id: &str, evidence: &[String]) -> String {
    let first = evidence.first().map(String::as_str).unwrap_or("");
    format!("finding:{rule_id}|{first}")
}

/// The last non-empty line of the file and the count of non-empty lines.
fn last_line(path: &Path) -> Result<Option<(Vec<u8>, usize)>, NotesError> {
    let Ok(f) = File::open(path) else {
        return Ok(None);
    };
    let mut last: Option<Vec<u8>> = None;
    let mut n = 0usize;
    for line in BufReader::new(f).lines() {
        match line {
            Ok(l) if !l.is_empty() => {
                last = Some(l.into_bytes());
                n += 1;
            }
            _ => {}
        }
    }
    Ok(last.map(|l| (l, n)))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn format_rfc3339_nano(t: SystemTime) -> String {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = dur.as_secs() as i64;
    let nanos = dur.subsec_nanos();
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    let frac = if nanos == 0 {
        String::new()
    } else {
        let mut s = format!("{nanos:09}");
        while s.ends_with('0') {
            s.pop();
        }
        format!(".{s}")
    };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}{frac}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A case note (kept from the original crate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseNote {
    pub author: String,
    pub text: String,
}

/// Append a case note.
pub fn add_note(author: &str, text: &str) -> CaseNote {
    CaseNote {
        author: author.to_string(),
        text: text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_pkg(name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "agentdfir-notes-{}-{unique}-{name}",
            std::process::id()
        ))
    }

    #[test]
    fn append_fold_and_chain() {
        let pkg = temp_pkg("fold");
        let s = Store::open(&pkg);
        let key = finding_key(
            "ORPHAN_AGENT",
            &["a.jsonl:1 (artifact x, offset 0)".to_string()],
        );
        s.append(KIND_VERDICT, &key, "needs_review", "look again")
            .unwrap();
        s.append(KIND_VERDICT, &key, "true_positive", "confirmed via auditd")
            .unwrap();
        s.append(KIND_PIN, "event:evt-000001", "on", "").unwrap();
        s.append(KIND_PIN, "event:evt-000002", "on", "").unwrap();
        s.append(KIND_PIN, "event:evt-000001", "off", "").unwrap();
        s.append(KIND_TAG, "session:S1", "add", "compromised")
            .unwrap();
        s.append(KIND_TAG, "session:S1", "add", "compromised")
            .unwrap();
        s.append(KIND_NOTE, "session:S1", "", "attacker used vendor docs")
            .unwrap();
        // Reopen: chain must continue from the last hash, not restart.
        let s2 = Store::open(&pkg);
        s2.append(KIND_TAG, "session:S1", "remove", "compromised")
            .unwrap();
        let (st, recs) = s2.load();
        assert!(st.chain_ok, "chain broken: {}", st.chain_error);
        assert_eq!(recs.len(), 9);
        assert_eq!(recs[8].seq, 8);
        let v = &st.verdicts[&key];
        assert_eq!(v.verdict, "true_positive");
        assert_eq!(v.note, "confirmed via auditd");
        assert_eq!(st.pins.len(), 1);
        assert_eq!(st.pins[0].target, "event:evt-000002");
        assert!(st.tags["S1"].is_empty(), "tags fold wrong: {:?}", st.tags);
        assert_eq!(st.notes["session:S1"].len(), 1);
        // Tamper: edit a middle record → chain reported broken.
        let path = s2.path().to_path_buf();
        let mut data = std::fs::read(&path).unwrap();
        let mid = data.len() / 2;
        data[mid] = b'X';
        std::fs::write(&path, &data).unwrap();
        let (st3, _) = Store::open(&pkg).load();
        assert!(!st3.chain_ok, "tampered notes chain reported OK");
        let _ = std::fs::remove_dir_all(&pkg);
    }

    #[test]
    fn empty_store() {
        let pkg = temp_pkg("empty");
        let (st, recs) = Store::open(&pkg).load();
        assert!(st.chain_ok);
        assert!(recs.is_empty());
        assert_eq!(st.records, 0);
        let _ = std::fs::remove_dir_all(&pkg);
    }

    #[test]
    fn append_validation() {
        let pkg = temp_pkg("valid");
        let s = Store::open(&pkg);
        assert!(s.append("", "t", "", "").is_err());
        assert!(s.append(KIND_NOTE, "", "", "x").is_err());
        assert!(s
            .append(KIND_NOTE, "t", "", &"x".repeat(MAX_TEXT_BYTES + 1))
            .is_err());
        let _ = std::fs::remove_dir_all(&pkg);
    }

    #[test]
    fn verdict_clear_and_finding_key() {
        assert_eq!(
            finding_key("R", &["e1".to_string(), "e2".to_string()]),
            "finding:R|e1"
        );
        assert_eq!(finding_key("R", &[]), "finding:R|");
        let pkg = temp_pkg("clear");
        let s = Store::open(&pkg);
        let key = finding_key("R", &[]);
        s.append(KIND_VERDICT, &key, "benign", "").unwrap();
        s.append(KIND_VERDICT, &key, "", "").unwrap();
        let (st, _) = s.load();
        assert!(!st.verdicts.contains_key(&key));
        let _ = std::fs::remove_dir_all(&pkg);
    }

    #[test]
    fn adds_note() {
        assert_eq!(add_note("a", "n").author, "a");
    }
}
