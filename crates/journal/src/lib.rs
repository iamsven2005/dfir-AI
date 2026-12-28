//! Tamper-evident journal of agent transcripts while `agentdfir monitor`
//! runs. Port of `internal/journal`.
//!
//! The journal records, as the monitor watches each append-only JSONL
//! transcript grow, the byte range, its SHA-256, a running SHA-256 of the
//! whole prefix and the file's device:inode, in a hash-chained log.
//! Analysis then checks the collected transcripts against it.
//!
//! Honest scope: the journal lives on the watched host. It detects edits
//! made by anything that does not know it exists or cannot rewrite it
//! consistently. An attacker running as the same user who knows about it
//! can rebuild the chain; what defeats that is the chain head leaving the
//! file — every seal is written to the system log (macOS unified log /
//! syslog), and [`Journal::anchor`] can send it elsewhere, and
//! [`verify_anchor`] checks a head recorded elsewhere is still in the chain.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// How often a seal record (and an off-file anchor) is written.
pub const SEAL_EVERY: Duration = Duration::from_secs(10 * 60);

/// Bounds the journal read at analysis.
pub const MAX_JOURNAL: usize = 256 << 20;

/// Bounds the full-content hash taken of a file that already exists when
/// monitoring starts.
pub const MAX_BASELINE_HASH: u64 = 512 << 20;

/// File states reported by [`verify_files`].
pub const FILE_OK: &str = "OK";
pub const FILE_PRUNED: &str = "PRUNED";
pub const FILE_DELETED: &str = "DELETED";
pub const FILE_REWRITTEN: &str = "REWRITTEN";
pub const FILE_TRUNCATED: &str = "TRUNCATED";
pub const FILE_REPLACED: &str = "REPLACED";
pub const FILE_PRUNE_MISMATCH: &str = "PRUNE_MISMATCH";

/// Finding states used by [`check`].
pub const STATE_OBSERVED: &str = "observed";
pub const STATE_UNKNOWN: &str = "unknown";
pub const STATE_CONTRADICTED: &str = "contradicted";

/// Where the monitor keeps its journal; the Claude manifest collects it
/// (`agentdfir.monitor_journal`).
pub fn default_path(home: &Path) -> PathBuf {
    home.join(".agentdfir")
        .join("monitor")
        .join("journal.jsonl")
}

#[derive(Debug, Error)]
pub enum JournalError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("chain broken: {0}")]
    ChainBroken(String),
}

/// One journal record, as parsed back from the file.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Rec {
    #[serde(default, rename = "kind")]
    pub kind: String,
    #[serde(default, rename = "path")]
    pub path: String,
    #[serde(default, rename = "size")]
    pub size: i64,
    #[serde(default, rename = "offset")]
    pub offset: i64,
    #[serde(default, rename = "len")]
    pub len: i64,
    #[serde(default, rename = "sha256")]
    pub sha256: String,
    #[serde(default, rename = "prefix_sha256")]
    pub prefix: String,
    #[serde(default, rename = "file_id")]
    pub file_id: String,
    #[serde(default, rename = "old_file_id")]
    pub old_id: String,
    #[serde(default, rename = "new_file_id")]
    pub new_id: String,
    #[serde(default, rename = "old_size")]
    pub old_size: i64,
    #[serde(default, rename = "was")]
    pub was: i64,
    #[serde(default, rename = "now")]
    pub now: i64,
    #[serde(default, rename = "monitor_utc")]
    pub at: String,
    #[serde(default, rename = "previous_chain_broken")]
    pub prev_broken: String,
    #[serde(default, rename = "store")]
    pub store: String,
    #[serde(default, rename = "reason")]
    pub reason: String,
    #[serde(default, rename = "journaled_size")]
    pub journaled_size: Option<i64>,
    #[serde(default, rename = "prune_prefix_size")]
    pub prune_prefix_size: Option<i64>,
    #[serde(default, rename = "prune_prefix_sha256")]
    pub prune_prefix: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn hash_hex(h: &Sha256) -> String {
    h.clone()
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---- RFC3339Nano formatting / parsing (no chrono dependency) ----

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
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
        let mut s = format!("{:09}", nanos);
        while s.ends_with('0') {
            s.pop();
        }
        format!(".{s}")
    };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}{frac}Z")
}

fn parse_rfc3339_nano(s: &str) -> Option<SystemTime> {
    let (main, offset_secs) = if let Some(rest) = s.strip_suffix('Z') {
        (rest, 0i64)
    } else {
        let idx = s.rfind(['+', '-']).filter(|&i| i > 10)?;
        let (main, off) = s.split_at(idx);
        let sign: i64 = if off.starts_with('-') { -1 } else { 1 };
        let digits: String = off[1..].chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() != 4 {
            return None;
        }
        let oh: i64 = digits[..2].parse().ok()?;
        let om: i64 = digits[2..].parse().ok()?;
        (main, sign * (oh * 3600 + om * 60))
    };
    let (date, time) = main.split_once('T')?;
    let mut parts = date.splitn(3, '-');
    let y: i64 = parts.next()?.parse().ok()?;
    let mo: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let (tpart, frac) = match time.split_once('.') {
        Some((t, f)) => (t, Some(f)),
        None => (time, None),
    };
    let mut tp = tpart.splitn(3, ':');
    let hh: i64 = tp.next()?.parse().ok()?;
    let mi: i64 = tp.next()?.parse().ok()?;
    let ss: i64 = tp.next()?.parse().ok()?;
    if tp.next().is_some() {
        return None;
    }
    let mut nanos: u32 = 0;
    if let Some(f) = frac {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut digits = f.to_string();
        digits.truncate(9);
        while digits.len() < 9 {
            digits.push('0');
        }
        nanos = digits.parse().ok()?;
    }
    let epoch = days_from_civil(y, mo, d) * 86_400 + hh * 3600 + mi * 60 + ss - offset_secs;
    if epoch < 0 {
        return None;
    }
    Some(UNIX_EPOCH + Duration::new(epoch as u64, nanos))
}

// ---- hash-chained writer ----

struct ChainWriter {
    file: File,
    prev: String,
    seq: u64,
}

impl ChainWriter {
    fn new(path: &Path) -> Result<Self, JournalError> {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        Ok(Self {
            file,
            prev: agentdfir_hashchain::GENESIS.to_string(),
            seq: 0,
        })
    }

    /// Open an existing chain, verifying it first. A broken chain is
    /// refused so a correctly-linked tail cannot hide the break.
    fn appender(path: &Path) -> Result<Self, JournalError> {
        let data = std::fs::read(path)?;
        let mut expect = agentdfir_hashchain::GENESIS.to_string();
        let mut seq: u64 = 0;
        for line in data.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let v: Value = serde_json::from_slice(line).map_err(|e| {
                JournalError::ChainBroken(format!("record {seq}: invalid JSON: {e}"))
            })?;
            let prev = v.get("prev").and_then(Value::as_str).unwrap_or("");
            let rec_seq = v.get("seq").and_then(Value::as_u64).unwrap_or(u64::MAX);
            if prev != expect || rec_seq != seq {
                return Err(JournalError::ChainBroken(format!(
                    "chain broken at record {seq}: prev={prev} want={expect} seq={rec_seq}"
                )));
            }
            expect = sha256_hex(line);
            seq += 1;
        }
        let file = OpenOptions::new().append(true).open(path)?;
        Ok(Self {
            file,
            prev: expect,
            seq,
        })
    }

    fn append(&mut self, mut rec: Value) -> Result<(), JournalError> {
        if let Value::Object(map) = &mut rec {
            map.insert("seq".into(), Value::from(self.seq));
            map.insert("prev".into(), Value::String(self.prev.clone()));
        }
        let line = serde_json::to_string(&rec)?;
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.prev = sha256_hex(line.as_bytes());
        self.seq += 1;
        Ok(())
    }

    fn close(&mut self) -> io::Result<()> {
        self.file.sync_all()
    }
}

// ---- Journal ----

struct FileState {
    id: String,
    size: i64,
    h: Sha256,
}

pub struct Journal {
    writer: Mutex<ChainWriter>,
    path: PathBuf,
    files: Mutex<HashMap<String, FileState>>,
    last_seal: SystemTime,
    closed: bool,
    records: usize,
    head: String,
    /// Extra anchor sink (stderr, --journal-anchor file).
    pub anchor: Option<Box<dyn FnMut(String) + Send>>,
    /// Clock source; defaults to [`SystemTime::now`].
    pub now: Box<dyn Fn() -> SystemTime + Send>,
}

impl Journal {
    /// Continue the journal at `path`, or start one. A journal whose
    /// chain is already broken is kept aside (`journal.broken-<ts>.jsonl`)
    /// and the new one records that it was.
    pub fn open(path: &Path) -> Result<Self, JournalError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut prev_broken: Option<String> = None;
        let writer = if path.exists() {
            match ChainWriter::appender(path) {
                Ok(w) => w,
                Err(e) => {
                    let aside = path.with_file_name(format!(
                        "journal.broken-{}.jsonl",
                        format_rfc3339_nano(SystemTime::now())
                            .trim_end_matches('Z')
                            .replace(['-', ':', '.', 'T'], "")
                    ));
                    let _ = std::fs::rename(path, aside);
                    prev_broken = Some(e.to_string());
                    ChainWriter::new(path)?
                }
            }
        } else {
            ChainWriter::new(path)?
        };
        let mut j = Journal {
            writer: Mutex::new(writer),
            path: path.to_path_buf(),
            files: Mutex::new(HashMap::new()),
            last_seal: SystemTime::now(),
            closed: false,
            records: 0,
            head: String::new(),
            anchor: None,
            now: Box::new(SystemTime::now),
        };
        let mut rec = Map::new();
        rec.insert("kind".into(), Value::String("start".into()));
        rec.insert(
            "host".into(),
            Value::String(
                std::env::var("HOSTNAME")
                    .or_else(|_| std::env::var("COMPUTERNAME"))
                    .unwrap_or_default(),
            ),
        );
        rec.insert("pid".into(), Value::from(std::process::id()));
        if let Some(broken) = prev_broken {
            rec.insert("previous_chain_broken".into(), Value::String(broken));
        }
        j.append_value(Value::Object(rec))?;
        j.last_seal = (j.now)();
        Ok(j)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn records(&self) -> usize {
        self.records
    }

    pub fn head(&self) -> &str {
        &self.head
    }

    fn append_value(&mut self, mut rec: Value) -> Result<(), JournalError> {
        if let Value::Object(map) = &mut rec {
            map.insert(
                "monitor_utc".into(),
                Value::String(format_rfc3339_nano((self.now)())),
            );
        }
        self.writer.lock().unwrap().append(rec)?;
        self.records += 1;
        Ok(())
    }

    /// Record a file that already exists: its size, full-content SHA-256
    /// and identity. Later appends continue its prefix hash.
    pub fn baseline(&mut self, path: &Path) {
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        if !meta.is_file() {
            return;
        }
        let mut h = Sha256::new();
        let Ok(mut f) = File::open(path) else {
            return;
        };
        let mut buf = [0u8; 64 * 1024];
        let mut n: i64 = 0;
        loop {
            let want = (MAX_BASELINE_HASH as i64 - n).min(buf.len() as i64);
            if want <= 0 {
                break;
            }
            match f.read(&mut buf[..want as usize]) {
                Ok(0) => break,
                Ok(k) => {
                    h.update(&buf[..k]);
                    n += k as i64;
                }
                Err(_) => break,
            }
        }
        let id = file_id(&meta);
        let digest = hash_hex(&h);
        self.files.lock().unwrap().insert(
            path.to_string_lossy().into_owned(),
            FileState {
                id: id.clone(),
                size: n,
                h,
            },
        );
        let mut rec = Map::new();
        rec.insert("kind".into(), Value::String("baseline".into()));
        rec.insert(
            "path".into(),
            Value::String(path.to_string_lossy().into_owned()),
        );
        rec.insert("size".into(), Value::from(n));
        rec.insert("sha256".into(), Value::String(digest));
        rec.insert("file_id".into(), Value::String(id));
        let _ = self.append_value(Value::Object(rec));
    }

    /// Record the bytes `[from, to)` appended to `path`.
    pub fn grow(&mut self, path: &Path, from: i64, to: i64) {
        if self.closed {
            return;
        }
        let key = path.to_string_lossy().into_owned();
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        let id = file_id(&meta);
        let mut files = self.files.lock().unwrap();
        let mut from = from;
        if let Some(st) = files.get(&key) {
            if !st.id.is_empty() && !id.is_empty() && id != st.id {
                let old = (st.id.clone(), st.size);
                let mut rec = Map::new();
                rec.insert("kind".into(), Value::String("replaced".into()));
                rec.insert("path".into(), Value::String(key.clone()));
                rec.insert("old_file_id".into(), Value::String(old.0));
                rec.insert("new_file_id".into(), Value::String(id.clone()));
                rec.insert("old_size".into(), Value::from(old.1));
                drop(files);
                let _ = self.append_value(Value::Object(rec));
                files = self.files.lock().unwrap();
                files.insert(
                    key.clone(),
                    FileState {
                        id: id.clone(),
                        size: 0,
                        h: Sha256::new(),
                    },
                );
                from = 0;
            }
        }
        let state = match files.get_mut(&key) {
            Some(st) => {
                if from != st.size {
                    from = st.size;
                }
                st
            }
            None => {
                from = 0;
                files.insert(
                    key.clone(),
                    FileState {
                        id: id.clone(),
                        size: 0,
                        h: Sha256::new(),
                    },
                );
                files.get_mut(&key).unwrap()
            }
        };
        if to <= from {
            return;
        }
        let Ok(mut f) = File::open(path) else {
            return;
        };
        if f.seek(SeekFrom::Start(from as u64)).is_err() {
            return;
        }
        let mut chunk = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut n: i64 = 0;
        loop {
            let want = (to - from - n).min(buf.len() as i64);
            if want <= 0 {
                break;
            }
            match f.read(&mut buf[..want as usize]) {
                Ok(0) => break,
                Ok(k) => {
                    chunk.update(&buf[..k]);
                    state.h.update(&buf[..k]);
                    n += k as i64;
                }
                Err(_) => break,
            }
        }
        if n == 0 {
            return;
        }
        state.size = from + n;
        let mut rec = Map::new();
        rec.insert("kind".into(), Value::String("append".into()));
        rec.insert("path".into(), Value::String(key));
        rec.insert("offset".into(), Value::from(from));
        rec.insert("len".into(), Value::from(n));
        rec.insert("sha256".into(), Value::String(hash_hex(&chunk)));
        rec.insert("prefix_sha256".into(), Value::String(hash_hex(&state.h)));
        rec.insert("file_id".into(), Value::String(id));
        drop(files);
        let _ = self.append_value(Value::Object(rec));
        self.maybe_seal();
    }

    /// Record a file that got shorter than what was journaled.
    pub fn shrink(&mut self, path: &Path, was: i64, now: i64) {
        if self.closed {
            return;
        }
        let mut rec = Map::new();
        rec.insert("kind".into(), Value::String("truncate".into()));
        rec.insert(
            "path".into(),
            Value::String(path.to_string_lossy().into_owned()),
        );
        rec.insert("was".into(), Value::from(was));
        rec.insert("now".into(), Value::from(now));
        let _ = self.append_value(Value::Object(rec));
        self.files
            .lock()
            .unwrap()
            .remove(&path.to_string_lossy().into_owned());
    }

    /// Record one live snapshot of a whole-file JSON or SQLite agent
    /// store: whether it was read consistently, a hash of the bytes parsed,
    /// and how many new events and unparsed rows it held.
    pub fn store(
        &mut self,
        path: &str,
        state: &str,
        sha256hex: &str,
        size: i64,
        new_events: i64,
        gaps: i64,
    ) {
        if self.closed {
            return;
        }
        let mut rec = Map::new();
        rec.insert("kind".into(), Value::String("store_snapshot".into()));
        rec.insert("store".into(), Value::String(path.into()));
        rec.insert("state".into(), Value::String(state.into()));
        rec.insert("sha256".into(), Value::String(sha256hex.into()));
        rec.insert("size".into(), Value::from(size));
        rec.insert("new_events".into(), Value::from(new_events));
        rec.insert("gaps".into(), Value::from(gaps));
        let _ = self.append_value(Value::Object(rec));
        self.maybe_seal();
    }

    /// Record one AutoFreeze event. `fields` never carry a `"path"` key:
    /// the transcript verifiers group byte ranges by path, and these
    /// records carry none.
    pub fn freeze(&mut self, kind: &str, fields: &Map<String, Value>) {
        if self.closed {
            return;
        }
        let mut rec = Map::new();
        for (k, v) in fields {
            if k != "path" && k != "kind" && !v.is_null() && v.as_str() != Some("") {
                rec.insert(k.clone(), v.clone());
            }
        }
        rec.insert("kind".into(), Value::String(kind.into()));
        let _ = self.append_value(Value::Object(rec));
        self.maybe_seal();
    }

    /// Record a journaled file that disappeared.
    pub fn gone(&mut self, path: &Path) {
        if self.closed {
            return;
        }
        let key = path.to_string_lossy().into_owned();
        let mut files = self.files.lock().unwrap();
        if let Some(st) = files.remove(&key) {
            drop(files);
            let mut rec = Map::new();
            rec.insert("kind".into(), Value::String("deleted".into()));
            rec.insert("path".into(), Value::String(key));
            rec.insert("size".into(), Value::from(st.size));
            let _ = self.append_value(Value::Object(rec));
        }
    }

    /// Record that a retention policy is about to delete `path`: its size
    /// and full-content SHA-256 at deletion, and why. When the file was
    /// journaled by this monitor, the record also carries what the journal
    /// had for it (size and running prefix hash).
    pub fn prune(
        &mut self,
        path: &Path,
        size: i64,
        sha256hex: &str,
        prefix_size: i64,
        prefix_sha: &str,
        reason: &str,
    ) {
        if self.closed {
            return;
        }
        let key = path.to_string_lossy().into_owned();
        let mut rec = Map::new();
        rec.insert("kind".into(), Value::String("prune".into()));
        rec.insert("path".into(), Value::String(key.clone()));
        rec.insert("size".into(), Value::from(size));
        rec.insert("sha256".into(), Value::String(sha256hex.into()));
        rec.insert("reason".into(), Value::String(reason.into()));
        if !prefix_sha.is_empty() {
            rec.insert("prune_prefix_size".into(), Value::from(prefix_size));
            rec.insert(
                "prune_prefix_sha256".into(),
                Value::String(prefix_sha.into()),
            );
        }
        let mut files = self.files.lock().unwrap();
        if let Some(st) = files.remove(&key) {
            rec.insert("journaled_size".into(), Value::from(st.size));
            rec.insert("prefix_sha256".into(), Value::String(hash_hex(&st.h)));
        }
        drop(files);
        let _ = self.append_value(Value::Object(rec));
        self.maybe_seal();
    }

    /// How many bytes of `path` this journal recorded in the current
    /// session (`None` when it has not journaled the file since it opened).
    pub fn journaled_size(&self, path: &Path) -> Option<i64> {
        self.files
            .lock()
            .unwrap()
            .get(&path.to_string_lossy().into_owned())
            .map(|st| st.size)
    }

    /// Record that a prune recorded just before did not delete the file.
    pub fn prune_failed(&mut self, path: &Path, reason: &str) {
        if self.closed {
            return;
        }
        let mut rec = Map::new();
        rec.insert("kind".into(), Value::String("prune_failed".into()));
        rec.insert(
            "path".into(),
            Value::String(path.to_string_lossy().into_owned()),
        );
        rec.insert("reason".into(), Value::String(reason.into()));
        let _ = self.append_value(Value::Object(rec));
    }

    fn maybe_seal(&mut self) {
        if (self.now)()
            .duration_since(self.last_seal)
            .unwrap_or_default()
            >= SEAL_EVERY
        {
            self.seal();
        }
    }

    fn seal(&mut self) {
        let mut rec = Map::new();
        rec.insert("kind".into(), Value::String("seal".into()));
        rec.insert("records".into(), Value::from(self.records));
        rec.insert(
            "files".into(),
            Value::from(self.files.lock().unwrap().len()),
        );
        let _ = self.append_value(Value::Object(rec));
        self.last_seal = (self.now)();
        self.head = head(&self.path).unwrap_or_default();
        anchor_syslog(&format!(
            "agentdfir journal {} head {} records {}",
            self.path.display(),
            self.head,
            self.records
        ));
        if let Some(anchor) = &mut self.anchor {
            anchor(self.head.clone());
        }
    }

    /// Write a final seal and a stop record.
    pub fn close(&mut self) -> Result<(), JournalError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        self.seal();
        let mut rec = Map::new();
        rec.insert("kind".into(), Value::String("stop".into()));
        let _ = self.append_value(Value::Object(rec));
        self.writer.lock().unwrap().close()?;
        Ok(())
    }
}

/// The device:inode identity the journal records for a file (`""` where
/// the platform does not expose it from metadata).
pub fn file_id(meta: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        format!("{}:{}", meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        String::new()
    }
}

#[cfg(unix)]
fn anchor_syslog(msg: &str) {
    use std::os::unix::net::UnixDatagram;
    if let Ok(sock) = UnixDatagram::unbound() {
        let _ = sock.connect("/dev/log");
        let _ = sock.send(format!("<13>agentdfir-monitor: {msg}").as_bytes());
    }
}

#[cfg(not(unix))]
fn anchor_syslog(_msg: &str) {}

/// The SHA-256 of the journal's last line: the value an anchor must match.
pub fn head(path: &Path) -> Result<String, JournalError> {
    let b = std::fs::read(path)?;
    let mut end = b.len();
    while end > 0 && (b[end - 1] == b'\n' || b[end - 1] == b'\r') {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && b[start - 1] != b'\n' {
        start -= 1;
    }
    Ok(sha256_hex(&b[start..end]))
}

/// Report whether a chain head recorded elsewhere is still a line of the
/// journal (a rebuilt chain would not contain it).
pub fn verify_anchor(journal_path: &Path, head: &str) -> Result<(bool, usize), JournalError> {
    let data = std::fs::read(journal_path)?;
    let want = head.trim().to_ascii_lowercase();
    let mut n = 0usize;
    for line in data.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        n += 1;
        if sha256_hex(line) == want {
            return Ok((true, n));
        }
    }
    Ok((false, n))
}

// ---- read-back helpers ----

fn read_recs(path: &Path) -> Result<Vec<Rec>, JournalError> {
    let data = std::fs::read(path)?;
    let data = &data[..data.len().min(MAX_JOURNAL)];
    let mut out = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        if let Ok(r) = serde_json::from_slice::<Rec>(line) {
            out.push(r);
        }
    }
    Ok(out)
}

/// What the journal holds for one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournaledFile {
    /// First baseline/append record.
    pub first: SystemTime,
    /// End of the last journaled range.
    pub size: i64,
}

/// Every path the journal recorded content for (baseline or append):
/// when it was first journaled and how many bytes were journaled.
pub fn journaled_paths(
    journal_path: &Path,
) -> Result<HashMap<String, JournaledFile>, JournalError> {
    let mut out: HashMap<String, JournaledFile> = HashMap::new();
    for r in read_recs(journal_path)? {
        if r.path.is_empty() {
            continue;
        }
        let entry = out.entry(r.path.clone()).or_insert(JournaledFile {
            first: UNIX_EPOCH,
            size: 0,
        });
        match r.kind.as_str() {
            "baseline" => entry.size = r.size,
            "append" => entry.size = r.offset + r.len,
            "replaced" | "truncate" => entry.size = 0,
            _ => continue,
        }
        if entry.first == UNIX_EPOCH {
            if let Some(t) = parse_rfc3339_nano(&r.at) {
                entry.first = t;
            }
        }
    }
    Ok(out)
}

/// The SHA-256 the journal recorded for the first `size` bytes of `path`
/// (an append ending exactly there, or a baseline of that size), from the
/// file's current identity. `ok` is false when no record ends at `size`.
pub fn prefix_at(
    journal_path: &Path,
    path: &str,
    size: i64,
) -> Result<(String, bool), JournalError> {
    let mut sum = String::new();
    let mut ok = false;
    for r in read_recs(journal_path)? {
        if r.path != path {
            continue;
        }
        match r.kind.as_str() {
            "baseline" => {
                sum = String::new();
                ok = false;
                if r.size == size {
                    sum = r.sha256;
                    ok = true;
                }
            }
            "append" => {
                if r.offset + r.len == size {
                    sum = r.prefix;
                    ok = true;
                }
            }
            "replaced" | "truncate" | "deleted" => {
                sum = String::new();
                ok = false;
            }
            _ => {}
        }
    }
    Ok((sum, ok))
}

/// Files (agent transcripts, not recorder captures) the journal saw grow
/// between `from` and `to`, and the agent stores it snapshotted then.
pub fn window_paths(
    journal_path: &Path,
    from: SystemTime,
    to: SystemTime,
) -> Result<(Vec<String>, Vec<String>), JournalError> {
    let mut files = Vec::new();
    let mut stores = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for r in read_recs(journal_path)? {
        let Some(at) = parse_rfc3339_nano(&r.at) else {
            continue;
        };
        if at < from || at > to {
            continue;
        }
        match r.kind.as_str() {
            "append" | "baseline" => {
                if !r.path.is_empty()
                    && !is_recorder_capture(&r.path)
                    && seen.insert(r.path.clone())
                {
                    files.push(r.path);
                }
            }
            "store_snapshot" => {
                if !r.store.is_empty() && seen.insert(r.store.clone()) {
                    stores.push(r.store);
                }
            }
            _ => {}
        }
    }
    Ok((files, stores))
}

/// Whether a base name is a recorder capture file.
pub fn is_capture_name(base: &str) -> bool {
    let Some(dot) = base.rfind('.') else {
        return false;
    };
    let ext = &base[dot + 1..];
    if !matches!(ext, "jsonl" | "log" | "xml") {
        return false;
    }
    let stem = &base[..dot];
    // Find "-YYYYMMDDTHHMMSSZ" in the stem.
    let Some(dash) = stem.find("-") else {
        return false;
    };
    let prefix = &stem[..dash];
    if prefix.is_empty()
        || !prefix
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        || !prefix.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        || prefix.starts_with("journal")
    {
        return false;
    }
    let rest = &stem[dash + 1..];
    let Some(z) = rest.find('Z') else {
        return false;
    };
    let ts = &rest[..z];
    if ts.len() != 15
        || !ts[..8].bytes().all(|b| b.is_ascii_digit())
        || ts.as_bytes()[8] != b'T'
        || !ts[9..].bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let suffix = &rest[z + 1..];
    suffix.is_empty()
        || (suffix.starts_with('-')
            && (1..=3).contains(&(suffix.len() - 1))
            && suffix[1..].bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `p` is a capture file the monitor itself wrote
/// (`~/.agentdfir/monitor/<source>-<UTC>.<ext>`), as opposed to an agent
/// transcript.
pub fn is_recorder_capture(p: &str) -> bool {
    let p = p.replace('\\', "/");
    let (dir, base) = match p.rfind('/') {
        Some(i) => (&p[..=i], &p[i + 1..]),
        None => ("", p.as_str()),
    };
    dir.ends_with("/.agentdfir/monitor/") && is_capture_name(base)
}

// ---- VerifyFiles ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCheck {
    /// As recorded in the journal.
    pub path: String,
    /// Where it was looked for.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local: String,
    /// One of the `FILE_*` constants.
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    pub journaled: i64,
    pub problem: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesReport {
    pub files: Vec<FileCheck>,
    pub ok: usize,
    pub pruned: usize,
    pub problems: usize,
}

/// Check every file the journal recorded whose path `resolve` accepts:
/// still-present files are re-hashed range by range against the journal;
/// missing files must be covered by a prune record, or they are reported
/// `DELETED`. `resolve` maps a recorded path to where the file is now and
/// returns `false` for paths outside the check.
pub fn verify_files(
    journal_path: &Path,
    resolve: impl Fn(&str) -> (String, bool),
) -> Result<FilesReport, JournalError> {
    let mut by_path: HashMap<String, Option<Vec<Rec>>> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for r in read_recs(journal_path)? {
        if r.path.is_empty() {
            continue;
        }
        match by_path.get(&r.path) {
            None => {
                if !resolve(&r.path).1 {
                    by_path.insert(r.path.clone(), None);
                    continue;
                }
                order.push(r.path.clone());
                by_path.insert(r.path.clone(), Some(vec![r]));
            }
            Some(None) => {}
            Some(Some(_)) => {
                by_path.get_mut(&r.path).unwrap().as_mut().unwrap().push(r);
            }
        }
    }
    order.sort();
    let mut rep = FilesReport::default();
    for p in &order {
        let (local, _) = resolve(p);
        let rs = by_path
            .get(p)
            .and_then(|v| v.as_ref())
            .cloned()
            .unwrap_or_default();
        let fc = verify_one(p, &local, &rs);
        match (fc.problem, fc.state.as_str()) {
            (true, _) => rep.problems += 1,
            (_, FILE_PRUNED) => rep.pruned += 1,
            _ => rep.ok += 1,
        }
        rep.files.push(fc);
    }
    Ok(rep)
}

fn verify_one(p: &str, local: &str, rs: &[Rec]) -> FileCheck {
    let mut fc = FileCheck {
        path: p.to_string(),
        local: local.to_string(),
        state: String::new(),
        detail: String::new(),
        journaled: 0,
        problem: false,
    };
    // Ranges since the last replacement or truncation; the earlier ones
    // describe a file that no longer exists by design of the event.
    let mut ranges: Vec<Rec> = Vec::new();
    let mut last_prefix = String::new();
    let mut journaled: i64 = 0;
    let mut prune: Option<Rec> = None;
    let mut prune_failed = false;
    for r in rs {
        match r.kind.as_str() {
            "baseline" => {
                ranges.push(r.clone());
                journaled = r.size;
                last_prefix = r.sha256.clone();
            }
            "append" => {
                ranges.push(r.clone());
                journaled = r.offset + r.len;
                last_prefix = r.prefix.clone();
            }
            "replaced" | "truncate" => {
                fc.state = FILE_REPLACED.to_string();
                fc.problem = true;
                fc.detail = format!("{} recorded at {}", r.kind, r.at);
                ranges.clear();
                journaled = 0;
                last_prefix = String::new();
            }
            "prune" => {
                prune = Some(r.clone());
                prune_failed = false;
            }
            "prune_failed" => prune_failed = true,
            _ => {}
        }
    }
    fc.journaled = journaled;
    if fc.problem {
        return fc;
    }
    if std::fs::metadata(local).is_err() {
        if prune.is_none() || prune_failed {
            fc.state = FILE_DELETED.to_string();
            fc.problem = true;
            fc.detail = format!(
                "{journaled} journaled bytes; the file is gone and no prune record accounts for it"
            );
            return fc;
        }
        let prune = prune.unwrap();
        fc.state = FILE_PRUNED.to_string();
        fc.detail = format!("pruned at {} ({})", prune.at, prune.reason);
        let why = prune_verdict(journaled, &last_prefix, &prune);
        if !why.is_empty() {
            fc.state = FILE_PRUNE_MISMATCH.to_string();
            fc.problem = true;
            fc.detail = format!("pruned at {}, but {why}", prune.at);
        } else if journaled > 0 && !last_prefix.is_empty() {
            fc.detail += "; content at deletion matches the journal";
            if prune.size > journaled {
                fc.detail += &format!(
                    " ({} bytes past the last journaled range were never journaled)",
                    prune.size - journaled
                );
            }
        }
        return fc;
    }
    if prune.is_some() && !prune_failed {
        fc.detail =
            "a prune was journaled but the file is present again; checked as a new file".into();
    }
    let Ok(mut fh) = File::open(local) else {
        fc.state = FILE_DELETED.to_string();
        fc.problem = true;
        fc.detail = format!("cannot open: {local}");
        return fc;
    };
    let file_size = std::fs::metadata(local)
        .map(|m| m.len() as i64)
        .unwrap_or(0);
    for r in &ranges {
        let (off, n, want) = if r.kind == "baseline" {
            (0, r.size, r.sha256.clone())
        } else {
            (r.offset, r.len, r.sha256.clone())
        };
        if off + n > file_size {
            fc.state = FILE_TRUNCATED.to_string();
            fc.problem = true;
            fc.detail = format!(
                "{file_size} bytes on disk; {} were journaled by {}",
                off + n,
                r.at
            );
            return fc;
        }
        let mut h = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut got: i64 = 0;
        let mut remaining = n;
        if fh.seek(SeekFrom::Start(off as u64)).is_err() {
            fc.state = FILE_TRUNCATED.to_string();
            fc.problem = true;
            fc.detail = format!("bytes {off}–{} unreadable", off + n);
            return fc;
        }
        while remaining > 0 {
            let want_read = remaining.min(buf.len() as i64) as usize;
            match fh.read(&mut buf[..want_read]) {
                Ok(0) => break,
                Ok(k) => {
                    h.update(&buf[..k]);
                    got += k as i64;
                    remaining -= k as i64;
                }
                Err(_) => break,
            }
        }
        if got < n {
            fc.state = FILE_TRUNCATED.to_string();
            fc.problem = true;
            fc.detail = format!("bytes {off}–{} unreadable", off + n);
            return fc;
        }
        if hash_hex(&h) != want {
            fc.state = FILE_REWRITTEN.to_string();
            fc.problem = true;
            fc.detail = format!(
                "bytes {off}–{} no longer match the SHA-256 journaled at {}",
                off + n,
                r.at
            );
            return fc;
        }
    }
    fc.state = FILE_OK.to_string();
    if fc.detail.is_empty() {
        fc.detail = format!("{} range(s), {journaled} bytes verified", ranges.len());
    }
    fc
}

/// Compare the last prune record of a capture with the last range
/// journaled before it; `""` when the deleted file is what the journal
/// recorded.
pub fn prune_mismatch(rs: &[Rec]) -> String {
    let mut journaled: i64 = 0;
    let mut prefix = String::new();
    let mut prune: Option<Rec> = None;
    for r in rs {
        match r.kind.as_str() {
            "baseline" => {
                journaled = r.size;
                prefix = r.sha256.clone();
            }
            "append" => {
                journaled = r.offset + r.len;
                prefix = r.prefix.clone();
            }
            "prune" => prune = Some(r.clone()),
            _ => {}
        }
    }
    match prune {
        Some(p) => prune_verdict(journaled, &prefix, &p),
        None => String::new(),
    }
}

/// Check a prune record against the journal's last range for the file
/// (journaled bytes, running prefix hash). Returns `""` only when the
/// deleted file's journaled bytes are shown to be what was journaled; a
/// prune that cannot be checked is reported, never accepted quietly.
pub fn prune_verdict(journaled: i64, prefix: &str, prune: &Rec) -> String {
    if let Some(js) = prune.journaled_size {
        if js != journaled || (!prune.prefix.is_empty() && prune.prefix != prefix) {
            return format!(
                "its prune record claims {js} journaled bytes with a different running hash than the journal's last range ({journaled} bytes)"
            );
        }
    }
    if journaled == 0 || prefix.is_empty() {
        return String::new();
    }
    if prune.size < journaled {
        return format!(
            "it had {} bytes at deletion while {journaled} had been journaled",
            prune.size
        );
    }
    if let (Some(sz), true) = (prune.prune_prefix_size, !prune.prune_prefix.is_empty()) {
        if sz == journaled {
            if prune.prune_prefix != prefix {
                return format!(
                    "the SHA-256 of its first {journaled} bytes at deletion differs from the journaled content"
                );
            }
            return String::new();
        }
    }
    if prune.size == journaled {
        if prune.sha256 != prefix {
            return "its SHA-256 at deletion differs from the journaled content".into();
        }
        return String::new();
    }
    if !prune.prune_prefix.is_empty() {
        return format!(
            "its prune record hashes the first {} bytes, but {journaled} were journaled: the journaled range cannot be checked",
            prune.prune_prefix_size.unwrap_or(0)
        );
    }
    format!(
        "it had {} bytes at deletion, {journaled} journaled, and its prune record has no hash of the journaled range: the deleted bytes cannot be checked",
        prune.size
    )
}

// ---- Check ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactStatus {
    Ok,
    Other(String),
}

impl ArtifactStatus {
    pub fn is_ok(&self) -> bool {
        matches!(self, ArtifactStatus::Ok)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRecord {
    pub logical_path: String,
    pub source_path: String,
    pub artifact_id: String,
    pub status: ArtifactStatus,
    pub size: i64,
}

#[derive(Debug, Clone, Default)]
pub struct Manifest {
    pub current: Vec<ArtifactRecord>,
}

impl Manifest {
    pub fn current(&self) -> &[ArtifactRecord] {
        &self.current
    }
}

/// A collected case package's store, as [`check`] needs it.
pub trait Store {
    fn read_all(&self, artifact_id: &str, max: usize) -> io::Result<Vec<u8>>;
    fn open_at(&self, artifact_id: &str, offset: i64) -> io::Result<Box<dyn Read + Send>>;
    fn read_range(&self, artifact_id: &str, offset: i64, n: i64) -> io::Result<Vec<u8>> {
        let mut f = self.open_at(artifact_id, offset)?;
        let mut buf = Vec::new();
        let _ = f.by_ref().take(n.max(0) as u64).read_to_end(&mut buf);
        Ok(buf)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<String>,
    pub status: String,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mitre_attack: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mitre_atlas: String,
}

#[allow(clippy::too_many_arguments)]
fn finding(
    rule_id: &str,
    severity: &str,
    title: &str,
    description: String,
    evidence_refs: Vec<String>,
    related: Vec<String>,
    status: &str,
    mitre_attack: &str,
    mitre_atlas: &str,
) -> Finding {
    Finding {
        rule_id: rule_id.into(),
        severity: severity.into(),
        title: title.into(),
        description,
        evidence_refs,
        related,
        status: status.into(),
        endpoint: STATE_UNKNOWN.into(),
        mitre_attack: mitre_attack.into(),
        mitre_atlas: mitre_atlas.into(),
    }
}

fn base_name(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

/// Verify the collected transcripts of a package against the monitor
/// journal collected with them. No journal: no findings.
pub fn check(manifest: &Manifest, store: &dyn Store) -> Vec<Finding> {
    let mut journal: Option<&ArtifactRecord> = None;
    let mut by_source: HashMap<String, ArtifactRecord> = HashMap::new();
    for a in manifest.current() {
        let lp = a.logical_path.replace('\\', "/");
        if lp.ends_with(".agentdfir/monitor/journal.jsonl") && a.status.is_ok() {
            journal = Some(a);
        }
        if a.status.is_ok() {
            by_source.insert(a.source_path.clone(), a.clone());
        }
    }
    let Some(ja) = journal else {
        return Vec::new();
    };
    let Ok(data) = store.read_all(&ja.artifact_id, MAX_JOURNAL) else {
        return Vec::new();
    };
    let jref = format!("{} (artifact {:.12})", ja.logical_path, ja.artifact_id);
    let mut out = Vec::new();
    // Chain verification over the raw bytes.
    let mut expect = agentdfir_hashchain::GENESIS.to_string();
    let mut n: usize = 0;
    let mut chain_err: Option<String> = None;
    for line in data.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            chain_err = Some(format!("record {n}: invalid JSON"));
            break;
        };
        let prev = v.get("prev").and_then(Value::as_str).unwrap_or("");
        let seq = v.get("seq").and_then(Value::as_u64).unwrap_or(u64::MAX);
        if prev != expect || seq != n as u64 {
            chain_err = Some(format!(
                "record {n} (seq {seq}): chain broken: prev={prev} want={expect}"
            ));
            break;
        }
        expect = sha256_hex(line);
        n += 1;
    }
    if let Some(err) = chain_err {
        out.push(finding(
            "JOURNAL_TAMPERED",
            "CRITICAL",
            "Monitor Journal Was Edited",
            format!(
                "The monitor's hash-chained transcript journal is broken after record {n} ({err}). Records before the break still hold; everything after it is unproven."
            ),
            vec![jref.clone()],
            Vec::new(),
            STATE_OBSERVED,
            "T1070",
            "",
        ));
    }
    let mut recs: Vec<Rec> = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        if let Ok(r) = serde_json::from_slice::<Rec>(line) {
            recs.push(r);
        }
    }
    let mut last_kind = String::new();
    for r in &recs {
        if r.kind == "start" {
            if !r.prev_broken.is_empty() {
                out.push(finding(
                    "JOURNAL_TAMPERED",
                    "CRITICAL",
                    "Monitor Found Its Previous Journal Broken",
                    format!(
                        "When the monitor started at {} the existing journal's chain did not verify ({}); it was set aside and a new one begun. Something edited the journal while the monitor was not running.",
                        r.at, r.prev_broken
                    ),
                    vec![jref.clone()],
                    Vec::new(),
                    STATE_OBSERVED,
                    "T1070",
                    "",
                ));
            }
            if !last_kind.is_empty() && last_kind != "stop" {
                out.push(finding(
                    "MONITOR_GAP",
                    "INFO",
                    "Monitor Stopped Without Closing Its Journal",
                    format!(
                        "The monitor was restarted at {} without a stop record before it: it was killed or the host went down. Transcript changes in that gap are not journaled.",
                        r.at
                    ),
                    vec![jref.clone()],
                    Vec::new(),
                    STATE_OBSERVED,
                    "",
                    "",
                ));
            }
        }
        last_kind = r.kind.clone();
    }
    let mut by_path: HashMap<String, Vec<Rec>> = HashMap::new();
    for r in recs {
        if r.path.is_empty() {
            continue;
        }
        by_path.entry(r.path.clone()).or_default().push(r);
    }
    let mut paths: Vec<String> = by_path.keys().cloned().collect();
    paths.sort();
    for p in paths {
        out.extend(check_path(&p, &by_path[&p], &by_source, store, &jref));
    }
    out
}

fn check_path(
    p: &str,
    rs: &[Rec],
    by_source: &HashMap<String, ArtifactRecord>,
    store: &dyn Store,
    jref: &str,
) -> Vec<Finding> {
    let mut out = Vec::new();
    // Retention only ever prunes the recorder's own capture files. A prune
    // record naming anything else (a transcript) is an attempt to make a
    // deletion look like housekeeping.
    if !is_recorder_capture(p) {
        for r in rs {
            if r.kind == "prune" || r.kind == "prune_failed" {
                out.push(finding(
                    "TRANSCRIPT_DELETED",
                    "HIGH",
                    "Prune Record for a File the Recorder Does Not Own",
                    format!(
                        "The journal has a retention prune record for {p} at {}, but retention only deletes the recorder's own capture files (~/.agentdfir/monitor/<source>-<UTC>.<ext>). The record does not account for this file; treat its absence or change as unexplained.",
                        r.at
                    ),
                    vec![jref.to_string()],
                    vec![format!("path: {p}")],
                    STATE_OBSERVED,
                    "T1070.004",
                    "",
                ));
                break;
            }
        }
    }
    let mut start = 0usize;
    for (i, r) in rs.iter().enumerate() {
        match r.kind.as_str() {
            "replaced" => {
                out.push(finding(
                    "TRANSCRIPT_REPLACED",
                    "HIGH",
                    "Transcript File Was Replaced While Monitored",
                    format!(
                        "{} was swapped for a different file ({} → {}) at {}, after {} bytes had been journaled. Atomic replacement is how a transcript is rewritten without truncating it in place.",
                        base_name(p), r.old_id, r.new_id, r.at, r.old_size
                    ),
                    vec![jref.to_string()],
                    vec![format!("path: {p}")],
                    STATE_OBSERVED,
                    "T1070",
                    "",
                ));
                start = i + 1;
            }
            "truncate" => {
                out.push(finding(
                    "TRANSCRIPT_TRUNCATED",
                    "HIGH",
                    "Transcript Shrank While Monitored",
                    format!(
                        "The monitor saw {} shrink from {} to {} bytes at {}. Agent transcripts are append-only; a shrinking one was edited or cut.",
                        base_name(p), r.was, r.now, r.at
                    ),
                    vec![jref.to_string()],
                    vec![format!("path: {p}")],
                    STATE_OBSERVED,
                    "T1070",
                    "",
                ));
                start = i + 1;
            }
            _ => {}
        }
        // A baseline does NOT reset: a monitor restarted after an edit
        // baselines the edited file, and the appends journaled before the
        // restart still say what the bytes were. Every range is checked.
    }
    let rs = &rs[start..];
    if rs.is_empty() {
        return out;
    }
    let Some(a) = by_source.get(p) else {
        let last = rs.last().unwrap();
        if last.kind == "prune" && is_recorder_capture(p) {
            let why = prune_mismatch(rs);
            if !why.is_empty() {
                out.push(finding(
                    "TRANSCRIPT_DELETED",
                    "HIGH",
                    "Pruned Capture Does Not Match What Was Journaled",
                    format!(
                        "{} was pruned by retention at {}, but {}. The capture was changed before it was deleted.",
                        base_name(p), last.at, why
                    ),
                    vec![jref.to_string()],
                    vec![format!("path: {p}")],
                    STATE_OBSERVED,
                    "T1070.004",
                    "",
                ));
            }
            return out;
        }
        if last.kind == "prune" {
            return out; // already reported above
        }
        if matches!(
            last.kind.as_str(),
            "deleted" | "append" | "baseline" | "prune_failed"
        ) && is_recorder_capture(p)
        {
            out.push(finding(
                "TRANSCRIPT_DELETED",
                "HIGH",
                "Recorded Capture Deleted Without a Prune Record",
                format!(
                    "{p} is a black-box recorder capture the monitor journaled, and it is not among the collected files. Retention journals every file it prunes; this one has no prune record, so something else removed it (or it was not collected).",
                ),
                vec![jref.to_string()],
                vec![format!("path: {p}")],
                STATE_OBSERVED,
                "T1070.004",
                "",
            ));
        } else if matches!(last.kind.as_str(), "deleted" | "append" | "baseline") {
            out.push(finding(
                "TRANSCRIPT_DELETED",
                "INFO",
                "Journaled Transcript Not in the Case",
                format!(
                    "{p} was journaled by the monitor but is not among the collected files. Agents clean up old sessions on their own (Claude Code: cleanupPeriodDays); check whether this one was due.",
                ),
                vec![jref.to_string()],
                vec![format!("path: {p}")],
                STATE_OBSERVED,
                "T1070.004",
                "",
            ));
        }
        return out;
    };
    let aref = format!("{} (artifact {:.12})", a.logical_path, a.artifact_id);
    for r in rs {
        let (off, n, want) = match r.kind.as_str() {
            "baseline" => (0, r.size, r.sha256.clone()),
            "append" => (r.offset, r.len, r.sha256.clone()),
            _ => continue,
        };
        if off + n > a.size {
            out.push(truncated(p, &aref, jref, a.size, off + n, &r.at));
            return out;
        }
        let Ok(bytes) = store.read_range(&a.artifact_id, off, n) else {
            return out;
        };
        if (bytes.len() as i64) < n {
            out.push(truncated(p, &aref, jref, a.size, off + n, &r.at));
            return out;
        }
        if sha256_hex(&bytes[..n as usize]) != want {
            out.push(finding(
                "TRANSCRIPT_REWRITTEN",
                "CRITICAL",
                "Transcript Differs From What the Monitor Recorded",
                format!(
                    "Bytes {off}–{} of {} no longer match the SHA-256 the monitor journaled at {}. The transcript was edited after it was written: what it says now is not what the agent logged.",
                    off + n,
                    base_name(p),
                    r.at
                ),
                vec![aref.clone(), jref.to_string()],
                vec![format!("path: {p}")],
                STATE_CONTRADICTED,
                "T1070",
                "AML.T0101",
            ));
            return out;
        }
    }
    out
}

fn truncated(p: &str, aref: &str, jref: &str, have: i64, want: i64, at: &str) -> Finding {
    finding(
        "TRANSCRIPT_TRUNCATED",
        "HIGH",
        "Transcript Is Shorter Than the Monitor Recorded",
        format!(
            "{} is {have} bytes; the monitor journaled {want} bytes of it by {at}. Journaled content is missing.",
            base_name(p)
        ),
        vec![aref.to_string(), jref.to_string()],
        vec![format!("path: {p}")],
        STATE_CONTRADICTED,
        "T1070",
        "",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Cursor;

    fn temp_path(name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "agentdfir-journal-{}-{unique}-{name}",
            std::process::id()
        ))
    }

    fn read_recs_file(p: &Path) -> Vec<Rec> {
        read_recs(p).unwrap()
    }

    #[test]
    fn chain_and_anchor() {
        let dir = temp_path("chain");
        std::fs::create_dir_all(&dir).unwrap();
        let tr = dir.join("s.jsonl");
        std::fs::write(&tr, b"{\"a\":1}\n").unwrap();
        let jp = dir.join("j").join("journal.jsonl");
        let mut j = Journal::open(&jp).unwrap();
        j.baseline(&tr);
        let mut f = std::fs::OpenOptions::new().append(true).open(&tr).unwrap();
        f.write_all(b"{\"b\":2}\n").unwrap();
        drop(f);
        j.grow(&tr, 8, 16);
        let anchored = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let anchored2 = anchored.clone();
        j.anchor = Some(Box::new(move |h: String| *anchored2.lock().unwrap() = h));
        j.close().unwrap();
        assert!(!anchored.lock().unwrap().is_empty(), "no anchor on close");
        let anchored = anchored.lock().unwrap().clone();
        let (ok, _) = verify_anchor(&jp, &anchored).unwrap();
        assert!(ok, "anchor not found in chain");
        // Reopen continues the chain; editing it makes the next Open set it aside.
        let mut b = std::fs::read(&jp).unwrap();
        b[20] ^= 1;
        std::fs::write(&jp, &b).unwrap();
        let mut j2 = Journal::open(&jp).unwrap();
        j2.close().unwrap();
        let aside: Vec<_> = std::fs::read_dir(dir.join("j"))
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("journal.broken-")
            })
            .collect();
        assert_eq!(aside.len(), 1, "broken journal not set aside");
        let (ok, _) = verify_anchor(&jp, &anchored).unwrap();
        assert!(!ok, "anchor from the old chain found in the new one");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restart_after_edit_still_caught() {
        let dir = temp_path("restart");
        std::fs::create_dir_all(&dir).unwrap();
        let tr = dir.join("s.jsonl");
        std::fs::write(&tr, b"").unwrap();
        let jp = dir.join("journal.jsonl");
        let mut j = Journal::open(&jp).unwrap();
        j.baseline(&tr);
        std::fs::write(&tr, b"{\"cmd\":\"curl 169.254.169.254\"}\n").unwrap();
        j.grow(&tr, 0, 30);
        j.close().unwrap();
        std::fs::write(&tr, b"{\"cmd\":\"ls                 \"}\n").unwrap();
        let mut j2 = Journal::open(&jp).unwrap();
        j2.baseline(&tr);
        j2.close().unwrap();
        let rs = read_recs_file(&jp);
        let append = rs
            .iter()
            .find(|r| r.kind == "append")
            .expect("append not journaled");
        let data = std::fs::read(&tr).unwrap();
        assert_ne!(
            sha256_hex(&data[append.offset as usize..(append.offset + append.len) as usize]),
            append.sha256,
            "edit not visible in the pre-restart append hash"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn freeze_records_and_window_lookups() {
        let dir = temp_path("freeze");
        std::fs::create_dir_all(&dir).unwrap();
        let jp = dir.join("journal.jsonl");
        let mut j = Journal::open(&jp).unwrap();
        let tr = dir.join("session.jsonl");
        std::fs::write(&tr, b"{\"a\":1}\n").unwrap();
        j.grow(&tr, 0, 8);
        let mut f = std::fs::OpenOptions::new().append(true).open(&tr).unwrap();
        f.write_all(b"{\"b\":2}\n").unwrap();
        drop(f);
        j.grow(&tr, 8, 16);
        j.store("/x/store.json", "complete", "abc", 10, 1, 0);
        let mut fields = Map::new();
        fields.insert("incident".into(), Value::String("inc-1".into()));
        fields.insert("path".into(), Value::String("must not appear".into()));
        fields.insert(
            "segments".into(),
            Value::Array(vec![Value::String("a".into())]),
        );
        j.freeze("freeze_hold", &fields);
        j.close().unwrap();
        let raw = std::fs::read_to_string(&jp).unwrap();
        assert!(
            raw.contains("\"kind\":\"freeze_hold\""),
            "freeze record: {raw}"
        );
        assert!(!raw.contains("must not appear"));
        let data = std::fs::read(&tr).unwrap();
        let (got, ok) = prefix_at(&jp, &tr.to_string_lossy(), 16).unwrap();
        assert!(ok && got == sha256_hex(&data), "PrefixAt(16) = {got} {ok}");
        let (got8, ok8) = prefix_at(&jp, &tr.to_string_lossy(), 8).unwrap();
        assert!(
            ok8 && got8 == sha256_hex(&data[..8]),
            "PrefixAt(8) = {got8} {ok8}"
        );
        let (_, ok12) = prefix_at(&jp, &tr.to_string_lossy(), 12).unwrap();
        assert!(!ok12, "no record ends at 12 bytes");
        let now = SystemTime::now();
        let (files, stores) = window_paths(
            &jp,
            now - Duration::from_secs(60),
            now + Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(files, vec![tr.to_string_lossy().into_owned()]);
        assert_eq!(stores, vec!["/x/store.json".to_string()]);
        let (files, _) = window_paths(
            &jp,
            now + Duration::from_secs(3600),
            now + Duration::from_secs(7200),
        )
        .unwrap();
        assert!(files.is_empty(), "outside the window: {files:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_verdict_cases() {
        let mk = |size: i64, sha: &str, js: Option<i64>, psz: Option<i64>, pp: &str| Rec {
            size,
            sha256: sha.into(),
            journaled_size: js,
            prune_prefix_size: psz,
            prune_prefix: pp.into(),
            ..Default::default()
        };
        let cases: Vec<(&str, Rec, bool)> = vec![
            ("same size, same hash", mk(10, "aa", None, None, ""), true),
            ("same size, other hash", mk(10, "bb", None, None, ""), false),
            ("shorter than journaled", mk(9, "aa", None, None, ""), false),
            (
                "longer, prefix matches",
                mk(20, "cc", None, Some(10), "aa"),
                true,
            ),
            (
                "longer, prefix differs",
                mk(20, "cc", None, Some(10), "bb"),
                false,
            ),
            (
                "longer, no prefix hash",
                mk(20, "cc", None, None, ""),
                false,
            ),
            (
                "longer, prefix of the wrong size",
                mk(20, "cc", None, Some(5), "aa"),
                false,
            ),
            (
                "claimed journaled size differs",
                mk(10, "aa", Some(8), None, ""),
                false,
            ),
        ];
        for (name, r, want) in cases {
            let got = prune_verdict(10, "aa", &r).is_empty();
            assert_eq!(got, want, "{name}: accepted={got}, want {want}");
        }
    }

    #[test]
    fn capture_name_detection() {
        assert!(is_capture_name("claude-20260101T120000Z.jsonl"));
        assert!(is_capture_name("claude-20260101T120000Z-12.log"));
        assert!(!is_capture_name("journal-20260101T120000Z.jsonl"));
        assert!(!is_capture_name("session.jsonl"));
        assert!(!is_capture_name("claude-20260101T120000Z.txt"));
        assert!(is_recorder_capture(
            "/home/u/.agentdfir/monitor/claude-20260101T120000Z.jsonl"
        ));
        assert!(!is_recorder_capture(
            "/home/u/.agentdfir/monitor/journal-20260101T120000Z.jsonl"
        ));
        assert!(!is_recorder_capture(
            "/home/u/sessions/claude-20260101T120000Z.jsonl"
        ));
    }

    #[test]
    fn verify_files_ok_and_deleted() {
        let dir = temp_path("verifyfiles");
        std::fs::create_dir_all(&dir).unwrap();
        let tr = dir.join("s.jsonl");
        std::fs::write(&tr, b"hello\n").unwrap();
        let jp = dir.join("journal.jsonl");
        let mut j = Journal::open(&jp).unwrap();
        j.baseline(&tr);
        j.close().unwrap();
        let resolve = |p: &str| (p.to_string(), true);
        let rep = verify_files(&jp, resolve).unwrap();
        assert_eq!(rep.ok, 1, "{rep:?}");
        assert_eq!(rep.files[0].state, FILE_OK);
        std::fs::remove_file(&tr).unwrap();
        let rep = verify_files(&jp, resolve).unwrap();
        assert_eq!(rep.files[0].state, FILE_DELETED);
        assert!(rep.files[0].problem);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn journaled_paths_and_journaled_size() {
        let dir = temp_path("journaled");
        std::fs::create_dir_all(&dir).unwrap();
        let tr = dir.join("s.jsonl");
        std::fs::write(&tr, b"abc").unwrap();
        let jp = dir.join("journal.jsonl");
        let mut j = Journal::open(&jp).unwrap();
        j.baseline(&tr);
        assert_eq!(j.journaled_size(&tr), Some(3));
        j.close().unwrap();
        let paths = journaled_paths(&jp).unwrap();
        let jf = paths.get(&tr.to_string_lossy().into_owned()).unwrap();
        assert_eq!(jf.size, 3);
        assert_ne!(jf.first, UNIX_EPOCH);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn head_is_last_line_hash() {
        let dir = temp_path("head");
        std::fs::create_dir_all(&dir).unwrap();
        let jp = dir.join("journal.jsonl");
        let mut j = Journal::open(&jp).unwrap();
        j.close().unwrap();
        let h = head(&jp).unwrap();
        let data = std::fs::read(&jp).unwrap();
        let last = data
            .split(|&b| b == b'\n')
            .rfind(|l| !l.is_empty())
            .unwrap();
        assert_eq!(h, sha256_hex(last));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_path_layout() {
        assert_eq!(
            default_path(Path::new("/home/u")),
            Path::new("/home/u/.agentdfir/monitor/journal.jsonl")
        );
    }

    #[test]
    fn check_detects_rewritten_transcript() {
        let dir = temp_path("check");
        std::fs::create_dir_all(&dir).unwrap();
        let tr = dir.join("s.jsonl");
        std::fs::write(&tr, b"{\"a\":1}\n").unwrap();
        let jp = dir.join("journal.jsonl");
        let mut j = Journal::open(&jp).unwrap();
        j.baseline(&tr);
        j.close().unwrap();
        let journal_bytes = std::fs::read(&jp).unwrap();
        let mut files: HashMap<String, Vec<u8>> = HashMap::new();
        files.insert("journal".into(), journal_bytes);
        files.insert("transcript".into(), b"{\"a\":2}\n".to_vec());
        struct MemStore(HashMap<String, Vec<u8>>);
        impl Store for MemStore {
            fn read_all(&self, id: &str, max: usize) -> io::Result<Vec<u8>> {
                Ok(self.0.get(id).cloned().unwrap_or_default()
                    [..max.min(self.0.get(id).map(|v| v.len()).unwrap_or(0))]
                    .to_vec())
            }
            fn open_at(&self, id: &str, offset: i64) -> io::Result<Box<dyn Read + Send>> {
                let data = self.0.get(id).cloned().unwrap_or_default();
                let start = offset.max(0) as usize;
                Ok(Box::new(Cursor::new(
                    data[start.min(data.len())..].to_vec(),
                )))
            }
        }
        let manifest = Manifest {
            current: vec![
                ArtifactRecord {
                    logical_path: ".agentdfir/monitor/journal.jsonl".into(),
                    source_path: jp.to_string_lossy().into_owned(),
                    artifact_id: "journal".into(),
                    status: ArtifactStatus::Ok,
                    size: 0,
                },
                ArtifactRecord {
                    logical_path: "s.jsonl".into(),
                    source_path: tr.to_string_lossy().into_owned(),
                    artifact_id: "transcript".into(),
                    status: ArtifactStatus::Ok,
                    size: 8,
                },
            ],
        };
        let findings = check(&manifest, &MemStore(files));
        assert!(
            findings.iter().any(|f| f.rule_id == "TRANSCRIPT_REWRITTEN"),
            "findings: {findings:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
