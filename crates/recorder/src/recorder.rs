//! Recorder driver: polls every recording source once per tick,
//! flushes captures to the journal, applies retention when due and
//! rewrites status.json when due.
//!
//! Port of `.reference/internal/recorder/recorder.go`.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::capture::{Capture, Journal};
use crate::freeze::{Freezer, Holds};
use crate::live_tap::new_record_tap;
use crate::mcpconfig::MCPConfigWatcher;
use crate::retention::{Retention, RetentionState};
use crate::source::{new_source, Source, SourceStatus, SEQ_AUDIT_SERIAL};
use crate::tail::Tailer;
use crate::timefmt::format_rfc3339;

pub const STATUS_FILE: &str = "status.json";
pub const STATUS_SCHEMA: &str = "dfir-ai.monitor.status/1";

/// How often the recorder rewrites status.json and applies retention.
pub const STATUS_EVERY: Duration = Duration::from_secs(10);
pub const PRUNE_EVERY: Duration = Duration::from_secs(60);

/// The monitor state directory under a user's home.
pub fn dir(home: &Path) -> PathBuf {
    home.join(".dfir-ai").join("monitor")
}

/// Capture-file name pattern: `<source>-<UTC>[-n].<ext>`.
pub fn is_capture_name(base: &str) -> bool {
    let Some((stem, ext)) = base.rsplit_once('.') else {
        return false;
    };
    if !matches!(ext, "jsonl" | "log" | "xml") {
        return false;
    }
    // Find "-<YYYYMMDDTHHMMSSZ>" (the source prefix may itself contain
    // dashes, e.g. "tail-x-...").
    let Some((dash, ts)) = find_stamp(stem) else {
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
    let suffix = &stem[ts.end..];
    suffix.is_empty()
        || (suffix.starts_with('-')
            && (1..=3).contains(&(suffix.len() - 1))
            && suffix[1..].bytes().all(|b| b.is_ascii_digit()))
}

/// Locate `-<15-char stamp>` in `stem`; returns (dash index, stamp span).
fn find_stamp(stem: &str) -> Option<(usize, std::ops::Range<usize>)> {
    let bytes = stem.as_bytes();
    for i in 0..bytes.len().saturating_sub(16) {
        if bytes[i] != b'-' {
            continue;
        }
        let ts = &stem[i + 1..i + 16];
        if ts.len() == 15
            && ts.as_bytes()[8] == b'T'
            && bytes[i + 16] == b'Z'
            && ts[..8].bytes().all(|b| b.is_ascii_digit())
            && ts[9..].bytes().all(|b| b.is_ascii_digit())
        {
            return Some((i, i + 1..i + 17));
        }
    }
    None
}

/// The source part of a capture file name.
pub fn capture_source(base: &str) -> String {
    let Some((stem, _)) = base.rsplit_once('.') else {
        return String::new();
    };
    let Some(dash) = stem.find('-') else {
        return String::new();
    };
    let prefix = &stem[..dash];
    if is_capture_name(base) {
        prefix.to_string()
    } else {
        String::new()
    }
}

/// List the capture files in `dir`, sorted by name.
pub fn capture_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .map(|e| e.path())
        .filter(|p| is_capture_name(&p.file_name().unwrap_or_default().to_string_lossy()))
        .collect();
    out.sort();
    out
}

/// Whether `dir` looks like a monitor state directory (journal or
/// status file present, and not a case package).
pub fn is_state_dir(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    if dir.join("manifest.jsonl").exists() || dir.join("manifest.json").exists() {
        return false;
    }
    if dir.join("journal.jsonl").exists() || dir.join(STATUS_FILE).exists() {
        return true;
    }
    !capture_files(dir).is_empty()
}

/// Capture files in a state directory that the endpoint importer can
/// read, sniffed by content, and a notice for every capture it leaves
/// out (MCP config records are not OS telemetry; an empty or
/// unrecognized capture is reported UNSUPPORTED, never dropped quietly).
pub fn endpoint_files(dir: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let mut files = Vec::new();
    let mut notices = Vec::new();
    for p in capture_files(dir) {
        let base = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if capture_source(&base) == "mcp-config" {
            notices.push(format!(
                "{base}: MCP config change records (not OS telemetry); verified by journal verify, not imported"
            ));
            continue;
        }
        let Ok(fi) = std::fs::metadata(&p) else {
            continue;
        };
        if fi.len() == 0 {
            notices.push(format!("{base}: empty capture, nothing to import"));
            continue;
        }
        match dfir_ai_endpoint::sniff(&p) {
            Ok(_) => files.push(p),
            Err(e) => notices.push(format!("{base}: UNSUPPORTED: {e}")),
        }
    }
    (files, notices)
}

/// Status.json.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub schema: String,
    pub host: String,
    pub pid: u32,
    pub started_utc: String,
    pub updated_utc: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stopped_utc: String,
    pub interval_sec: f64,
    #[serde(default)]
    pub sources: Vec<SourceStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<RetentionState>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub journal: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub anchor_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze: Option<crate::freeze::FreezeSummary>,
}

impl Status {
    /// Whether the monitor that wrote `self` is still updating it.
    pub fn live(&self, now: SystemTime) -> bool {
        if !self.stopped_utc.is_empty() {
            return false;
        }
        let Some(updated) = crate::timefmt::parse_rfc3339(&self.updated_utc) else {
            return false;
        };
        let mut stale = Duration::from_secs_f64(3.0 * self.interval_sec);
        if stale < STATUS_EVERY * 3 {
            stale = STATUS_EVERY * 3;
        }
        now.duration_since(updated).unwrap_or(Duration::ZERO) <= stale
    }
}

/// Load status.json from a state directory.
pub fn load_status(dir: &Path) -> Result<Status, std::io::Error> {
    let b = std::fs::read(dir.join(STATUS_FILE))?;
    if b.len() > 16 << 20 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "status file over bound",
        ));
    }
    serde_json::from_slice(&b).map_err(std::io::Error::other)
}

struct TailEntry {
    tail: Tailer,
    cap: Arc<Capture>,
    kind: String,
}

/// Drives the recording sources on a ticker.
pub struct Recorder {
    pub dir: PathBuf,
    pub journal: Option<Arc<Mutex<dyn Journal>>>,
    pub interval: Duration,
    pub retention: Option<Retention>,
    pub journal_log: String,
    pub anchor_file: String,
    pub on_tick: Option<Box<dyn Fn(SystemTime) + Send>>,
    pub holds: Option<Arc<Holds>>,
    pub freezer: Option<Arc<Freezer>>,

    sources: Vec<Arc<Source>>,
    tails: Vec<TailEntry>,
    mcp: Option<MCPConfigWatcher>,
    captures: Vec<Arc<Capture>>,
    ret_state: Option<RetentionState>,
    known: Option<HashMap<PathBuf, dfir_ai_journal::JournaledFile>>,
    started: SystemTime,
    last_save: SystemTime,
    last_prune: SystemTime,
    now: Box<dyn Fn() -> SystemTime + Send>,
}

impl Recorder {
    pub fn new(dir: &Path, journal: Option<Arc<Mutex<dyn Journal>>>) -> Self {
        Self {
            dir: dir.to_path_buf(),
            journal,
            interval: Duration::from_secs(2),
            retention: None,
            journal_log: String::new(),
            anchor_file: String::new(),
            on_tick: None,
            holds: None,
            freezer: None,
            sources: Vec::new(),
            tails: Vec::new(),
            mcp: None,
            captures: Vec::new(),
            ret_state: None,
            known: None,
            started: SystemTime::now(),
            last_save: SystemTime::now(),
            last_prune: SystemTime::now(),
            now: Box::new(SystemTime::now),
        }
    }

    pub fn set_clock(&mut self, now: Box<dyn Fn() -> SystemTime + Send>) {
        self.now = now;
    }

    /// Register a source whose counters the caller updates.
    pub fn add_source(&mut self, name: &str, kind: &str, input: &str) -> Arc<Source> {
        let unique = self.unique(name);
        let s = Arc::new(new_source(&unique, kind, input));
        self.sources.push(Arc::clone(&s));
        s
    }

    fn unique(&self, name: &str) -> String {
        let mut n = name.to_string();
        let mut i = 2;
        while self.sources.iter().any(|s| s.name() == n) {
            n = format!("{name}-{i}");
            i += 1;
        }
        n
    }

    /// Make a capture series the recorder flushes, protects from
    /// retention while it is open, and closes on stop.
    pub fn new_capture(&mut self, src: &Arc<Source>, ext: &str) -> Arc<Capture> {
        let c = Arc::new(Capture::new(
            &self.dir,
            &src.name(),
            ext,
            self.journal.clone(),
            Some(Arc::clone(src)),
        ));
        self.captures.push(Arc::clone(&c));
        c
    }

    /// Record a growing endpoint log. `kind` is "auditd" (source name
    /// auditd) or "tail" (source tail-<file name>).
    pub fn add_tail(&mut self, path: &Path, kind: &str, from_start: bool) -> Arc<Source> {
        let name = if kind == "auditd" {
            "auditd".to_string()
        } else {
            let base = path
                .file_stem()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let cleaned: String = base
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            let trimmed = cleaned.trim_matches(['-', '.']);
            let trimmed = if trimmed.is_empty() { "file" } else { trimmed };
            let trimmed: String = trimmed.chars().take(40).collect();
            format!("tail-{trimmed}")
        };
        let src = self.add_source(&name, kind, &path.to_string_lossy());
        let ext = if kind == "auditd" { ".log" } else { ".jsonl" };
        if kind == "auditd" {
            src.set_seq(SEQ_AUDIT_SERIAL);
        }
        let cap = self.new_capture(&src, ext);
        let t = Tailer::new(
            path.to_path_buf(),
            Arc::clone(&src),
            Box::new(crate::capture::CaptureWriter(Arc::clone(&cap))),
            from_start,
        );
        self.tails.push(TailEntry {
            tail: t,
            cap,
            kind: kind.to_string(),
        });
        src
    }

    /// Record a growing agent-transcript file (JSONL). The caller
    /// attaches a transcript tap with [`Recorder::attach_tap`]; without
    /// one the bytes are captured and journaled only.
    pub fn add_transcript_tail(&mut self, path: &Path, from_start: bool) -> Arc<Source> {
        let base = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let cleaned: String = base
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let trimmed = cleaned.trim_matches(['-', '.']);
        let trimmed = if trimmed.is_empty() { "file" } else { trimmed };
        let trimmed: String = trimmed.chars().take(40).collect();
        let src = self.add_source(
            &format!("transcript-{trimmed}"),
            "transcript",
            &path.to_string_lossy(),
        );
        src.set_format("transcript");
        let cap = self.new_capture(&src, ".jsonl");
        let t = Tailer::new(
            path.to_path_buf(),
            Arc::clone(&src),
            Box::new(crate::capture::CaptureWriter(Arc::clone(&cap))),
            from_start,
        );
        self.tails.push(TailEntry {
            tail: t,
            cap,
            kind: "transcript".to_string(),
        });
        src
    }

    /// Attach a tap (and optional resume function) to the tail whose
    /// source is named `source_name`.
    pub fn attach_tap(
        &mut self,
        source_name: &str,
        tap: Box<dyn crate::tail::Tap>,
        resume: Option<Box<dyn Fn(&std::fs::File, &std::fs::Metadata) -> (i64, bool) + Send>>,
    ) {
        for te in &mut self.tails {
            if te.tail.src.name() == source_name {
                te.tail.tap = Some(tap);
                te.tail.resume = resume;
                return;
            }
        }
    }

    /// Restore a source's highest sequence number from a previous run's
    /// status, matched by input path.
    pub fn restore_seq(&mut self, input: &str, max_seq: u64) {
        for s in &self.sources {
            if s.snapshot().input == input {
                s.restore_seq(max_seq);
            }
        }
    }
    /// Attach live detection to every endpoint tailed source added so
    /// far (transcript tails get their own tap via `attach_tap`).
    pub fn detect_tails(
        &mut self,
        on: Arc<dyn Fn(Vec<dfir_ai_endpoint::Record>, SystemTime) -> i64 + Send + Sync>,
    ) {
        for te in &mut self.tails {
            if te.kind == "transcript" {
                continue;
            }
            let tap = new_record_tap(
                &self.dir,
                Arc::clone(&te.tail.src),
                &te.tail.path.to_string_lossy(),
                Some(Arc::clone(&on)),
            );
            let resume = tap.resume_func();
            te.tail.tap = Some(Box::new(tap));
            te.tail.resume = Some(resume);
        }
    }

    /// Poll every recorder-owned source once, flush captures to the
    /// journal, apply retention when due and rewrite status.json
    /// when due.
    pub fn tick(&mut self) {
        for te in &mut self.tails {
            if te.tail.src.format().is_empty() || te.tail.src.format().starts_with("unknown") {
                sniff_tail(&te.tail.path, &te.kind, &te.tail.src, &te.cap);
            }
            te.tail.poll();
            te.tail.polled();
        }
        if let Some(mcp) = &mut self.mcp {
            mcp.poll();
        }
        if let Some(freezer) = &self.freezer {
            freezer.poll();
        }
        self.flush();
        let now = (self.now)();
        if let Some(cb) = &self.on_tick {
            cb(now);
        }
        if self.retention.is_some()
            && now.duration_since(self.last_prune).unwrap_or_default() >= PRUNE_EVERY
        {
            self.prune();
        }
        if now.duration_since(self.last_save).unwrap_or_default() >= STATUS_EVERY {
            let _ = self.save();
        }
    }

    fn flush(&self) {
        for c in &self.captures {
            c.flush();
        }
    }

    /// Journal every capture's unflushed bytes now.
    pub fn flush_captures(&self) {
        self.flush();
    }

    /// Apply the retention policy now.
    pub fn prune(&mut self) -> Vec<crate::retention::Pruned> {
        let Some(ret) = self.retention.clone() else {
            return Vec::new();
        };
        if self.ret_state.is_none() {
            self.ret_state = Some(RetentionState {
                policy: ret.spec.clone(),
                max_age_sec: ret.max_age.as_secs() as i64,
                max_bytes: ret.max_bytes,
                ..Default::default()
            });
        }
        let active: HashSet<PathBuf> = self
            .captures
            .iter()
            .filter_map(|c| {
                let a = c.active();
                if a.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(a))
                }
            })
            .collect();
        let mut ret = ret;
        ret.held = self.holds.clone();
        self.flush();
        let now = (self.now)();
        let known = self.known_captures();
        let Some(jn) = self.journal.clone() else {
            return Vec::new();
        };
        let (pruned, problems) = {
            let mut j = jn.lock().unwrap();
            ret.prune(&self.dir, &known, &active, &mut *j, now)
        };
        self.last_prune = now;
        if let Some(st) = &mut self.ret_state {
            for p in &pruned {
                st.pruned_files += 1;
                st.pruned_bytes += p.size;
                st.last_prune_utc = format_rfc3339(now);
                st.last_reason = p.reason.clone();
            }
            for p in problems {
                if !st.problems.contains(&p) && st.problems.len() < 10 {
                    st.problems.push(p);
                }
            }
            st.files = 0;
            st.bytes = 0;
            for p in capture_files(&self.dir) {
                if let Ok(fi) = std::fs::metadata(&p) {
                    st.files += 1;
                    st.bytes += fi.len() as i64;
                }
            }
        }
        pruned
    }

    fn known_captures(&mut self) -> HashMap<PathBuf, dfir_ai_journal::JournaledFile> {
        if self.known.is_none() {
            let mut m = HashMap::new();
            if !self.journal_log.is_empty() {
                if let Ok(jp) = dfir_ai_journal::journaled_paths(Path::new(&self.journal_log)) {
                    for (p, t) in jp {
                        if Path::new(&p).parent() == Some(self.dir.as_path()) {
                            m.insert(PathBuf::from(p), t);
                        }
                    }
                }
            }
            self.known = Some(m);
        }
        if let Some(known) = &mut self.known {
            for c in &self.captures {
                for p in c.paths() {
                    if !known.contains_key(Path::new(&p)) && self.journal.is_some() {
                        known.insert(
                            PathBuf::from(&p),
                            dfir_ai_journal::JournaledFile {
                                first: std::time::UNIX_EPOCH,
                                size: 0,
                            },
                        );
                    }
                }
            }
        }
        self.known.clone().unwrap_or_default()
    }

    /// Assemble the current status.
    pub fn status(&self) -> Status {
        let mut st = Status {
            schema: STATUS_SCHEMA.into(),
            host: std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("COMPUTERNAME"))
                .unwrap_or_default(),
            pid: std::process::id(),
            started_utc: format_rfc3339(self.started),
            updated_utc: format_rfc3339((self.now)()),
            interval_sec: self.interval.as_secs_f64(),
            journal: self.journal_log.clone(),
            anchor_file: self.anchor_file.clone(),
            ..Default::default()
        };
        st.sources = self.sources.iter().map(|s| s.snapshot()).collect();
        if let Some(rs) = &self.ret_state {
            st.retention = Some(rs.clone());
        } else if let Some(r) = &self.retention {
            st.retention = Some(RetentionState {
                policy: r.spec.clone(),
                max_age_sec: r.max_age.as_secs() as i64,
                max_bytes: r.max_bytes,
                ..Default::default()
            });
        }
        if let Some(f) = &self.freezer {
            st.freeze = Some(f.summary());
        }
        st
    }

    /// Write status.json atomically (temp file + rename).
    pub fn save(&self) -> std::io::Result<()> {
        let st = self.status();
        std::fs::create_dir_all(&self.dir)?;
        let b = serde_json::to_vec_pretty(&st).map_err(std::io::Error::other)?;
        let tmp = self.dir.join(format!(
            "status-{}.tmp",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&b)?;
            f.write_all(b"\n")?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, self.dir.join(STATUS_FILE))
    }

    /// Start the tick loop. Returns immediately; use [`Recorder::stop`].
    pub fn start(&mut self) {
        let interval = if self.interval.is_zero() {
            Duration::from_secs(2)
        } else {
            self.interval
        };
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || loop {
            std::thread::sleep(interval);
            if rx.try_recv().is_ok() {
                break;
            }
        });
        let _ = tx;
    }

    /// Stop the loop, read each source one last time, close the
    /// captures and write the final status. Safe more than once.
    pub fn stop(&mut self) {
        for te in &mut self.tails {
            te.tail.poll();
            te.tail.polled();
            te.tail.close();
        }
        if let Some(mcp) = &mut self.mcp {
            mcp.poll();
        }
        if let Some(freezer) = &self.freezer {
            freezer.poll();
        }
        for c in &self.captures {
            let _ = c.close();
        }
        for s in &self.sources {
            let state = s.snapshot().state;
            if state == "running" || state == "waiting" {
                s.set_state("stopped");
            }
        }
        let _ = self.save();
    }
}

/// Refuse a state directory a root monitor must not write into: one
/// that is a symlink, or not owned by the effective uid.
pub fn check_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if std::env::var("USER").is_ok_and(|u| u == "root") {
            let fi = std::fs::symlink_metadata(dir)?;
            if fi.file_type().is_symlink() || !fi.is_dir() {
                return Err(std::io::Error::other(format!(
                    "refusing state dir {}: not a plain directory",
                    dir.display()
                )));
            }
            if fi.uid() != 0 {
                return Err(std::io::Error::other(format!(
                    "refusing state dir {}: owned by uid {}, the monitor runs as uid 0",
                    dir.display(),
                    fi.uid()
                )));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn sniff_tail(path: &Path, kind: &str, src: &Arc<Source>, cap: &Arc<Capture>) {
    let Ok(fi) = std::fs::metadata(path) else {
        if src.format().is_empty() {
            src.set_format("unknown (empty so far)");
        }
        return;
    };
    if fi.len() == 0 {
        if src.format().is_empty() {
            src.set_format("unknown (empty so far)");
        }
        return;
    }
    match dfir_ai_endpoint::sniff(path) {
        Err(e) => {
            src.set_format("UNSUPPORTED");
            src.problem(&format!(
                "format not recognized by the endpoint importer ({e}); raw bytes are still recorded and journaled"
            ));
        }
        Ok(f) => {
            src.set_format(f.as_str());
            match f {
                dfir_ai_endpoint::Format::Auditd => {
                    src.set_seq(SEQ_AUDIT_SERIAL);
                    cap.set_ext(".log");
                }
                dfir_ai_endpoint::Format::Sysmon => cap.set_ext(".xml"),
                dfir_ai_endpoint::Format::Eslogger => src.set_seq(crate::source::SEQ_ES_GLOBAL),
                dfir_ai_endpoint::Format::Evtx => {
                    src.problem("binary .evtx files are not tailed (records are not appended as lines); export them or pass the file to --endpoint")
                }
                _ => {}
            }
            if kind == "auditd" && f != dfir_ai_endpoint::Format::Auditd {
                src.problem(&format!(
                    "--auditd input sniffed as {}, not an auditd log",
                    f.as_str()
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::parse_retention;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("dfirai-rec-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn capture_name_rules() {
        assert!(is_capture_name("auditd-20260102T150405Z.log"));
        assert!(is_capture_name("tail-x-20260102T150405Z-12.jsonl"));
        assert!(!is_capture_name("journal-20260102T150405Z.log"));
        assert!(!is_capture_name("random.txt"));
        assert_eq!(capture_source("auditd-20260102T150405Z.log"), "auditd");
        assert_eq!(capture_source("random.txt"), "");
    }

    #[test]
    fn dir_and_state_dir() {
        assert_eq!(
            dir(Path::new("/home/u")),
            PathBuf::from("/home/u/.dfir-ai/monitor")
        );
        let d = tmp("state");
        assert!(!is_state_dir(&d));
        std::fs::write(d.join("journal.jsonl"), b"").unwrap();
        assert!(is_state_dir(&d));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn status_lifecycle() {
        let d = tmp("status");
        let mut r = Recorder::new(&d, None);
        r.add_source("auditd", "auditd", "/var/log/audit/audit.log");
        r.save().unwrap();
        let st = load_status(&d).unwrap();
        assert_eq!(st.schema, STATUS_SCHEMA);
        assert_eq!(st.sources.len(), 1);
        assert_eq!(st.sources[0].name, "auditd");
        assert!(st.live(SystemTime::now()));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn parse_retention_via_recorder() {
        let r = parse_retention("7d,2GB").unwrap();
        assert_eq!(r.max_bytes, 2 << 30);
    }

    #[test]
    fn check_dir_accepts_plain() {
        let d = tmp("check");
        assert!(check_dir(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}
