//! Live detection on tailed sources: a [`RecordTap`] sees the bytes a
//! [`Tailer`] copies, cuts them into complete lines, and at the end of
//! every poll parses the new lines with the endpoint importer and hands
//! the records on. A checkpoint after every poll lets a restarted monitor
//! resume where it stopped instead of skipping or re-reading.
//!
//! Port of `.reference/internal/recorder/live.go`.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use dfir_ai_endpoint::{load, parse_format, Format, Record};
use serde::{Deserialize, Serialize};

use crate::source::{parse_seq, Source, SEQ_AUDIT_SERIAL};
use crate::tail::Tap;
use crate::timefmt::format_rfc3339_nano;

/// One tailed line bound.
pub const MAX_LIVE_LINE: usize = 4 << 20;

/// Live-detection accounting of one tailed source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectStatus {
    pub records: i64,
    pub findings: i64,
    pub parse_skipped: i64,
    pub overlong: i64,
    pub not_evaluated: i64,
    #[serde(default)]
    pub loss: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resume: String,
}

/// One session's captured scope, persisted with the checkpoint so a
/// restarted monitor still checks tool calls against it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeCheckpoint {
    pub session_id: String,
    pub scope_json: String,
}

/// Where live detection stopped reading one input.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub input: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file_id: String,
    pub size: i64,
    pub offset: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_line_sha256: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_line_len: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_utc: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<ScopeCheckpoint>,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

/// Checkpoint file of a source in a state directory.
pub fn checkpoint_path(dir: &Path, source: &str) -> PathBuf {
    dir.join(format!("checkpoint-{source}.json"))
}

/// Read a checkpoint; a missing, oversized or malformed file is an
/// error and the caller starts as if there were none.
pub fn load_checkpoint(p: &Path) -> Result<Checkpoint, std::io::Error> {
    let mut f = File::open(p)?;
    let mut b = Vec::new();
    Read::by_ref(&mut f)
        .take(64 * 1024 + 1)
        .read_to_end(&mut b)?;
    if b.len() > 64 << 10 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "checkpoint over bound",
        ));
    }
    let c: Checkpoint = serde_json::from_slice(&b)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    if c.offset < 0
        || c.last_line_len < 0
        || c.last_line_len > c.offset
        || c.last_line_len > MAX_LIVE_LINE as i64
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "checkpoint inconsistent",
        ));
    }
    Ok(c)
}

pub fn save_checkpoint(c: &Checkpoint, p: &Path) -> std::io::Result<()> {
    let b = serde_json::to_vec(c).map_err(|e| std::io::Error::other(e.to_string()))?;
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut f = tempfile_in(parent_of(p), "checkpoint-*.tmp")?;
    f.file.write_all(&b)?;
    f.file.write_all(b"\n")?;
    let tmp = f.path().to_path_buf();
    drop(f);
    std::fs::rename(&tmp, p)
}

fn parent_of(p: &Path) -> &Path {
    p.parent().unwrap_or(Path::new("."))
}

struct TempFile {
    path: PathBuf,
    file: File,
}
impl TempFile {
    fn path(&self) -> &Path {
        &self.path
    }
}
fn tempfile_in(dir: &Path, _pattern: &str) -> std::io::Result<TempFile> {
    let name = format!(
        "checkpoint-{}.tmp",
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let path = dir.join(name);
    let file = File::create(&path)?;
    Ok(TempFile { path, file })
}

/// Turns tailed bytes into endpoint records.
pub struct RecordTap {
    pub input: String,
    pub src: Arc<Source>,
    pub checkpoint: PathBuf,
    pub batch_file: PathBuf,
    pub on_records: Option<Arc<dyn Fn(Vec<Record>, SystemTime) -> i64 + Send + Sync>>,
    now: Box<dyn Fn() -> SystemTime + Send>,

    carry: Vec<u8>,
    carry_off: i64,
    over: bool,
    lines: Vec<Vec<u8>>,
    offs: Vec<i64>,
    held_at: i64,
    no_hold: bool,
    last_fi: Option<std::fs::Metadata>,
    last_off: i64,
    last_sum: String,
    last_len: i64,
    saved: Checkpoint,
    st: DetectStatus,
    noted: bool,
}

pub fn new_record_tap(
    dir: &Path,
    src: Arc<Source>,
    input: &str,
    on_records: Option<Arc<dyn Fn(Vec<Record>, SystemTime) -> i64 + Send + Sync>>,
) -> RecordTap {
    let name = src.name();
    let t = RecordTap {
        input: input.to_string(),
        src,
        checkpoint: checkpoint_path(dir, &name),
        batch_file: dir.join(format!(".detect-{name}.tmp")),
        on_records,
        now: Box::new(SystemTime::now),
        carry: Vec::new(),
        carry_off: 0,
        over: false,
        lines: Vec::new(),
        offs: Vec::new(),
        held_at: -1,
        no_hold: false,
        last_fi: None,
        last_off: 0,
        last_sum: String::new(),
        last_len: 0,
        saved: Checkpoint::default(),
        st: DetectStatus {
            loss: "none known".into(),
            ..Default::default()
        },
        noted: false,
    };
    t.src.set_detect(t.st.clone());
    t
}

impl RecordTap {
    pub fn set_clock(&mut self, now: Box<dyn Fn() -> SystemTime + Send>) {
        self.now = now;
    }

    fn end_line(&mut self) {
        if self.over {
            self.st.overlong += 1;
            self.over = false;
            self.carry.clear();
            return;
        }
        let sum = sha256_hex(&self.carry);
        self.last_sum = sum;
        self.last_len = self.carry.len() as i64 + 1;
        if !self.carry.iter().all(|b| b.is_ascii_whitespace()) {
            self.lines.push(self.carry.clone());
            self.offs.push(self.carry_off);
        }
        self.carry.clear();
    }

    fn hold_audit(&mut self) -> usize {
        if self.no_hold || self.lines.is_empty() {
            return 0;
        }
        if self.src.format() != "auditd" {
            return 0;
        }
        let Some(last) = parse_seq(SEQ_AUDIT_SERIAL, &self.lines[self.lines.len() - 1]) else {
            return 0;
        };
        let mut k = 0usize;
        while k < self.lines.len() {
            match parse_seq(SEQ_AUDIT_SERIAL, &self.lines[self.lines.len() - 1 - k]) {
                Some(v) if v == last => k += 1,
                _ => break,
            }
        }
        if self.offs[self.offs.len() - k] == self.held_at {
            return 0; // held for a poll already
        }
        self.held_at = self.offs[self.offs.len() - k];
        k
    }

    fn flush_batch(&mut self, n: usize) {
        let mut batch = Vec::new();
        for l in &self.lines[..n] {
            batch.extend_from_slice(l);
            batch.push(b'\n');
        }
        let offs: Vec<i64> = self.offs[..n].to_vec();
        self.lines.drain(..n);
        self.offs.drain(..n);
        let format_str = self.src.format();
        let format = parse_format(&format_str);
        match format {
            None => {
                self.st.not_evaluated += n as i64;
                if !self.noted {
                    self.noted = true;
                    self.src.problem(&format!(
                        "live detection cannot read format {format_str:?}; lines are recorded, not evaluated"
                    ));
                }
            }
            Some(Format::Evtx) => {
                self.st.not_evaluated += n as i64;
            }
            Some(f) => {
                if let Err(e) = std::fs::write(&self.batch_file, &batch) {
                    self.st.not_evaluated += n as i64;
                    self.src
                        .problem(&format!("live detection scratch file: {e}"));
                    return;
                }
                let res = load(&self.batch_file, f);
                let _ = std::fs::remove_file(&self.batch_file);
                match res {
                    Err(e) => {
                        self.st.parse_skipped += n as i64;
                        self.src.problem(&format!("live detection: {e}"));
                    }
                    Ok(lr) => {
                        self.st.parse_skipped += lr.skipped as i64;
                        let base = self
                            .batch_file
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let in_name = Path::new(&self.input)
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let mut records = lr.records;
                        for r in &mut records {
                            r.origin = PathBuf::from(&self.input);
                            r.ref_ = map_ref(&r.ref_, &base, &in_name, &offs);
                            r.seq_domain = r.seq_domain.replace(&base, &in_name);
                        }
                        self.st.records += records.len() as i64;
                        if let Some(cb) = &self.on_records {
                            if !records.is_empty() {
                                self.st.findings += cb(records, (self.now)());
                            }
                        }
                    }
                }
            }
        }
    }

    /// The `Tailer::resume` that continues from the tap's checkpoint.
    pub fn resume_func(&self) -> Box<dyn Fn(&File, &std::fs::Metadata) -> (i64, bool) + Send> {
        let checkpoint = self.checkpoint.clone();
        let input = self.input.clone();
        let src = Arc::clone(&self.src);
        Box::new(move |f: &File, fi: &std::fs::Metadata| {
            let Ok(c) = load_checkpoint(&checkpoint) else {
                return (0, false);
            };
            if c.input != input {
                return (0, false);
            }
            let from_start = |why: &str| -> (i64, bool) {
                src.set_detect(DetectStatus {
                    resume: format!("{why}; read from the start"),
                    loss: format!("UNKNOWN: {why} while the monitor was stopped; the old file's unread lines are not accounted"),
                    ..Default::default()
                });
                (0, true)
            };
            let id = dfir_ai_journal::file_id(fi);
            if !c.file_id.is_empty() && !id.is_empty() && id != c.file_id {
                return from_start("input replaced (device:inode changed)");
            }
            if (fi.len() as i64) < c.offset {
                return from_start("input shorter than the checkpoint (truncated)");
            }
            if c.last_line_len > 0 {
                let mut b = vec![0u8; c.last_line_len as usize];
                let read_ok = {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::FileExt;
                        f.read_at(&mut b, (c.offset - c.last_line_len) as u64)
                            .is_ok()
                    }
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::FileExt;
                        f.seek_read(&mut b, (c.offset - c.last_line_len) as u64)
                            .is_ok()
                    }
                };
                if !read_ok {
                    return from_start("line before the checkpoint unreadable");
                }
                let trimmed = b.strip_suffix(b"\n").unwrap_or(&b);
                if sha256_hex(trimmed) != c.last_line_sha256 {
                    return from_start("line before the checkpoint changed");
                }
            }
            (c.offset, true)
        })
    }
}

impl Tap for RecordTap {
    fn data(&mut self, p: &[u8], off: i64) {
        let mut rest = p;
        let mut cur_off = off;
        while !rest.is_empty() {
            if self.carry.is_empty() && !self.over {
                self.carry_off = cur_off;
            }
            let (seg, nl) = match rest.iter().position(|&b| b == b'\n') {
                Some(i) => (&rest[..i], true),
                None => (rest, false),
            };
            if !self.over && self.carry.len() + seg.len() > MAX_LIVE_LINE {
                self.over = true;
                self.carry.clear();
            }
            if !self.over {
                self.carry.extend_from_slice(seg);
            }
            if !nl {
                return;
            }
            self.end_line();
            cur_off += seg.len() as i64 + 1;
            rest = &rest[seg.len() + 1..];
        }
    }

    fn restart(&mut self, why: &str, lost: bool) {
        if !self.carry.is_empty() || self.over {
            self.end_line();
        }
        self.last_sum.clear();
        self.last_len = 0;
        self.no_hold = true;
        if lost {
            self.st.loss = format!(
                "UNKNOWN: {why}; lines written between the last poll and the truncation were not read"
            );
        }
    }

    fn polled(&mut self, fi: &std::fs::Metadata, off: i64) {
        self.last_fi = Some(fi.clone());
        self.last_off = off;
        let n = self.lines.len().saturating_sub(self.hold_audit());
        if n > 0 {
            self.flush_batch(n);
        }
        self.no_hold = false;
        self.src.set_detect(self.st.clone());
        if self.checkpoint.as_os_str().is_empty() {
            return;
        }
        let mut at = off - self.carry.len() as i64;
        if self.over || !self.carry.is_empty() {
            at = self.carry_off;
        }
        let mut c = Checkpoint {
            input: self.input.clone(),
            file_id: dfir_ai_journal::file_id(fi),
            size: fi.len() as i64,
            offset: at,
            last_line_sha256: self.last_sum.clone(),
            last_line_len: self.last_len,
            updated_utc: String::new(),
            scopes: Vec::new(),
        };
        if !self.offs.is_empty() {
            c.offset = self.offs[0];
            c.last_line_sha256.clear();
            c.last_line_len = 0;
            if let Some(line) = line_before(&self.input, c.offset) {
                c.last_line_sha256 = sha256_hex(&line);
                c.last_line_len = line.len() as i64 + 1;
            }
            at = c.offset;
        }
        if c.last_line_len > at {
            c.last_line_sha256.clear();
            c.last_line_len = 0;
        }
        if c.last_line_len == 0 && at > 0 {
            if let Some(line) = line_before(&self.input, at) {
                self.last_sum = sha256_hex(&line);
                self.last_len = line.len() as i64 + 1;
                c.last_line_sha256 = self.last_sum.clone();
                c.last_line_len = self.last_len;
            }
        }
        if c.offset == self.saved.offset
            && c.file_id == self.saved.file_id
            && c.size == self.saved.size
        {
            return;
        }
        c.updated_utc = format_rfc3339_nano((self.now)());
        if let Err(e) = save_checkpoint(&c, &self.checkpoint) {
            self.src.problem(&format!("checkpoint: {e}"));
            return;
        }
        self.saved = c;
    }
}

impl RecordTap {
    /// Evaluate the lines still held back, move the checkpoint past
    /// them, and remove the scratch file.
    pub fn close(&mut self) {
        if !self.lines.is_empty() {
            self.no_hold = true;
            let (fi, off) = (self.last_fi.clone(), self.last_off);
            if let Some(fi) = fi {
                self.polled(&fi, off);
            }
        }
        let _ = std::fs::remove_file(&self.batch_file);
    }
}

fn map_ref(ref_: &str, base: &str, input: &str, offs: &[i64]) -> String {
    if let Some(rest) = ref_.strip_prefix(&format!("{base}:")) {
        let d = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if let Ok(n) = rest[..d].parse::<usize>() {
            if n >= 1 && n <= offs.len() {
                return format!("{input}@{}{}", offs[n - 1], &rest[d..]);
            }
        }
    }
    ref_.replace(base, &format!("{input} (live batch)"))
}

/// Read the line that ends (with its newline) at `off`, when it is at
/// most 64 KiB long.
pub fn line_before(path: &str, off: i64) -> Option<Vec<u8>> {
    let f = File::open(path).ok()?;
    let n = off.min(64 << 10) as usize;
    let mut b = vec![0u8; n];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        f.read_at(&mut b, (off - n as i64) as u64).ok()?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        f.seek_read(&mut b, (off - n as i64) as u64).ok()?;
    }
    if b.is_empty() || b[b.len() - 1] != b'\n' {
        return None;
    }
    b.pop();
    let i = b.iter().rposition(|&x| x == b'\n');
    match i {
        Some(idx) => Some(b[idx + 1..].to_vec()),
        None if n < off as usize => None,
        None => Some(b),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("dfirai-tap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn checkpoint_roundtrip() {
        let dir = tmp("ckpt");
        let p = dir.join("checkpoint-x.json");
        let c = Checkpoint {
            input: "in.log".into(),
            file_id: "1:2".into(),
            size: 10,
            offset: 5,
            last_line_sha256: "abc".into(),
            last_line_len: 5,
            updated_utc: "2026-01-01T00:00:00Z".into(),
            scopes: Vec::new(),
        };
        save_checkpoint(&c, &p).unwrap();
        assert_eq!(load_checkpoint(&p).unwrap(), c);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tap_cuts_lines_and_counts_overlong() {
        let dir = tmp("lines");
        let src = Arc::new(crate::new_source("auditd", "auditd", "in.log"));
        let mut tap = new_record_tap(&dir, src.clone(), "in.log", None);
        tap.data(b"one\ntwo", 0);
        tap.data(b"\nthree\n", 7);
        assert_eq!(tap.lines.len(), 3);
        assert_eq!(tap.lines[0], b"one");
        assert_eq!(tap.lines[2], b"three");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn line_before_reads_preceding_line() {
        let dir = tmp("before");
        let p = dir.join("x.log");
        std::fs::write(&p, b"first\nsecond\n").unwrap();
        assert_eq!(line_before(p.to_str().unwrap(), 6), Some(b"first".to_vec()));
        assert_eq!(
            line_before(p.to_str().unwrap(), 13),
            Some(b"second".to_vec())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn map_ref_rewrites_batch_refs() {
        assert_eq!(
            map_ref("batch.tmp:2 rest", "batch.tmp", "in.log", &[10, 20]),
            "in.log@20 rest"
        );
        assert_eq!(map_ref("other:1", "batch.tmp", "in.log", &[10]), "other:1");
    }
}
