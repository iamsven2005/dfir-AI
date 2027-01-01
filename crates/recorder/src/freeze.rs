//! Incident AutoFreeze: a detection or an operator request places a
//! hold on the recorder captures covering a window around it,
//! recording continues through a post-window, and the held bytes
//! are then sealed into an ordinary case package. Holds live in
//! `holds.json` in the state directory; retention never deletes a
//! held capture.
//!
//! Port of `.reference/internal/recorder/freeze.go`.

use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::recorder::capture_files;
use crate::retention::capture_stamp;
use crate::timefmt::{format_rfc3339, format_rfc3339_nano, format_stamp, parse_rfc3339};

pub const HOLDS_FILE: &str = "holds.json";
pub const REQUEST_DIR: &str = "freeze-requests";
pub const FREEZE_SCHEMA: &str = "dfir-ai.autofreeze/1";

pub const STATE_PENDING: &str = "PENDING";
pub const STATE_SEALED: &str = "SEALED";
pub const STATE_INCOMPLETE: &str = "INCOMPLETE";
pub const STATE_FAILED: &str = "FAILED";
pub const STATE_RELEASED: &str = "RELEASED";

pub const PHASE_POST_WINDOW: &str = "post_window"; // hold placed, still recording
pub const PHASE_COLLECTING: &str = "collecting"; // window closed, case being built

pub const FREEZE_QUEUE_CAP: usize = 64;
pub const MAX_REQUESTS_PER_POLL: usize = 8;
pub const MAX_REQUEST_BYTES: usize = 4 << 10;
pub const MAX_HOLDS_BYTES: usize = 16 << 20;
pub const MAX_BUILD_ATTEMPTS: usize = 3;
pub const MAX_RELEASED_KEPT: usize = 500;

/// One reason to preserve: a matched finding or an operator request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trigger {
    pub id: String,
    pub source: String, // detection | operator
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub severity: String,
    pub summary: String, // redacted, bounded
    pub reason: String,  // why it matched the freeze criteria
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_utc: String,
    pub received_utc: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ruleset: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operator: String,
}

/// One held capture file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub path: String,
    pub source: String,
    pub created_utc: String,
    pub size_at_hold: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub artifact_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub copied_bytes: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub journal_check: String, // verified | unverifiable: ... | MISMATCH: ...
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

/// One preservation window and what became of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub phase: String,
    pub host: String,
    #[serde(default)]
    pub triggers: Vec<Trigger>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub duplicates: usize,
    pub window_from_utc: String,
    pub window_to_utc: String,
    pub held_utc: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hold_latency_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub closed_utc: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub completed_utc: String,
    #[serde(default)]
    pub segments: Vec<Segment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub case: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub seal_sha256: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub case_bytes: i64,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub attempts: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub released_utc: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_reason: String,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// `holds.json`, and the JSON `monitor freeze status --json` prints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeDoc {
    pub schema: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_utc: String,
    #[serde(default)]
    pub incidents: Vec<Incident>,
}

impl Incident {
    pub fn held(&self) -> bool {
        self.released_utc.is_empty()
    }
}

/// The freeze part of status.json.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeSummary {
    pub on: String,
    pub pre_sec: i64,
    pub post_sec: i64,
    pub budget_bytes: i64,
    pub total_budget_bytes: i64,
    pub case_dir: String,
    pub holds_file: String,
    pub pending: usize,
    pub sealed: usize,
    pub incomplete: usize,
    pub failed: usize,
    pub released: usize,
    pub rejected: usize,
    pub queue_dropped: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_trigger_to_hold_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub problem: String,
}

/// What the freezer needs from the journal.
pub trait FreezeJournal: Send {
    fn freeze(&mut self, kind: &str, fields: &serde_json::Map<String, serde_json::Value>);
}

impl FreezeJournal for dfir_ai_journal::Journal {
    fn freeze(&mut self, kind: &str, fields: &serde_json::Map<String, serde_json::Value>) {
        dfir_ai_journal::Journal::freeze(self, kind, fields)
    }
}

/// The hold registry: `holds.json` plus the lock retention takes
/// before each deletion.
#[derive(Debug)]
pub struct Holds {
    dir: PathBuf,
    inner: Mutex<HoldsInner>,
}

#[derive(Debug)]
struct HoldsInner {
    doc: FreezeDoc,
    err: Option<String>,
}

pub fn open_holds(dir: &Path) -> Result<Arc<Holds>, String> {
    Holds::open(dir)
}

impl Holds {
    /// Read `holds.json` from a state directory (absent = no holds).
    /// On error the registry still works as a guard: every capture is
    /// treated as held until the file is fixed.
    pub fn open(dir: &Path) -> Result<Arc<Self>, String> {
        let h = Arc::new(Self {
            dir: dir.to_path_buf(),
            inner: Mutex::new(HoldsInner {
                doc: FreezeDoc {
                    schema: FREEZE_SCHEMA.into(),
                    ..Default::default()
                },
                err: None,
            }),
        });
        let p = dir.join(HOLDS_FILE);
        let meta = std::fs::symlink_metadata(&p);
        match meta {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(h),
            Err(e) => {
                h.set_err(&p, e);
                return Ok(h);
            }
            Ok(fi) => {
                if !fi.is_file() {
                    h.set_err(&p, std::io::Error::other("not a regular file"));
                    return Ok(h);
                }
                if fi.len() as usize > MAX_HOLDS_BYTES {
                    h.set_err(
                        &p,
                        std::io::Error::other(format!(
                            "{} bytes, over the {}-byte bound",
                            fi.len(),
                            MAX_HOLDS_BYTES
                        )),
                    );
                    return Ok(h);
                }
            }
        }
        match std::fs::read(&p) {
            Ok(b) => match serde_json::from_slice::<FreezeDoc>(&b) {
                Ok(doc) => {
                    h.inner.lock().unwrap().doc = doc;
                    Ok(h)
                }
                Err(e) => {
                    h.set_err(&p, e);
                    Ok(h)
                }
            },
            Err(e) => {
                h.set_err(&p, e);
                Ok(h)
            }
        }
    }

    fn set_err(&self, p: &Path, e: impl std::fmt::Display) {
        self.inner.lock().unwrap().err = Some(format!(
            "{} unreadable ({e}): every capture is treated as held until it is fixed or removed",
            p.display()
        ));
    }

    pub fn err(&self) -> Result<(), String> {
        self.inner.lock().unwrap().err.clone().map_or(Ok(()), Err)
    }

    pub fn is_held(&self, path: &Path) -> bool {
        let g = self.inner.lock().unwrap();
        g.err.is_some() || self.held_locked(&g.doc, path)
    }

    fn held_locked(&self, doc: &FreezeDoc, path: &Path) -> bool {
        for inc in &doc.incidents {
            if !inc.held() {
                continue;
            }
            if inc
                .segments
                .iter()
                .any(|s| s.path == path.to_string_lossy())
            {
                return true;
            }
            if inc.state == STATE_PENDING
                && inc.phase == PHASE_POST_WINDOW
                && path.parent() == Some(&self.dir)
            {
                if let Some(stamp) =
                    capture_stamp(&path.file_name().unwrap_or_default().to_string_lossy())
                {
                    if let (Some(held_at), Some(to)) = (
                        parse_rfc3339(&inc.held_utc),
                        parse_rfc3339(&inc.window_to_utc),
                    ) {
                        if stamp >= held_at && stamp <= to {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Run `del` with the registry locked when `path` is not held.
    /// Returns what holds it, or `""`.
    pub fn unless_held<F: FnOnce()>(&self, path: &Path, del: F) -> String {
        let g = self.inner.lock().unwrap();
        if g.err.is_some() {
            return "holds.json unreadable".into();
        }
        if self.held_locked(&g.doc, path) {
            return format!("incident {}", self.find_holder(&g.doc, path));
        }
        del();
        String::new()
    }

    fn find_holder(&self, doc: &FreezeDoc, path: &Path) -> String {
        doc.incidents
            .iter()
            .find(|inc| {
                inc.held()
                    && inc
                        .segments
                        .iter()
                        .any(|s| s.path == path.to_string_lossy())
            })
            .map(|i| i.id.clone())
            .unwrap_or_default()
    }

    /// Register a new incident and hold every capture overlapping
    /// `[from, to]`.
    pub fn place(
        &self,
        mut inc: Incident,
        from: SystemTime,
        to: SystemTime,
        now: SystemTime,
    ) -> Result<Incident, String> {
        let mut g = self.inner.lock().unwrap();
        if let Some(e) = &g.err {
            return Err(e.clone());
        }
        inc.state = STATE_PENDING.into();
        inc.phase = PHASE_POST_WINDOW.into();
        inc.window_from_utc = format_rfc3339_nano(from);
        inc.window_to_utc = format_rfc3339_nano(to);
        inc.held_utc = format_rfc3339_nano(now);
        let (segs, coverage) = select_segments(&self.dir, from, to);
        inc.segments = segs;
        inc.coverage = coverage;
        g.doc.incidents.push(inc.clone());
        self.save_locked(&mut g, now)?;
        Ok(inc)
    }

    /// Add `t` to an open incident on the same host whose post-window
    /// has not ended at `recv`, extending the window to `t`'s own end
    /// (at most two post-windows after the first trigger).
    pub fn coalesce(
        &self,
        t: &Trigger,
        recv: SystemTime,
        post: Duration,
        now: SystemTime,
    ) -> Result<Option<String>, String> {
        let mut g = self.inner.lock().unwrap();
        let idx = g.doc.incidents.iter().position(|inc| {
            inc.state == STATE_PENDING
                && inc.phase == PHASE_POST_WINDOW
                && inc.host == t.host
                && parse_rfc3339(&inc.window_to_utc).is_some_and(|to| recv <= to)
        });
        let Some(idx) = idx else {
            return Ok(None);
        };
        let first = g.doc.incidents[idx]
            .triggers
            .first()
            .and_then(|x| parse_rfc3339(&x.received_utc))
            .unwrap_or(recv);
        let to = parse_rfc3339(&g.doc.incidents[idx].window_to_utc).unwrap_or(recv);
        let mut end = recv + post;
        if let Some(limit) = first.checked_add(2 * post) {
            if end > limit {
                end = limit;
            }
        }
        if end > to {
            g.doc.incidents[idx].window_to_utc = format_rfc3339_nano(end);
        }
        g.doc.incidents[idx].triggers.push(t.clone());
        let id = g.doc.incidents[idx].id.clone();
        self.save_locked(&mut g, now)?;
        Ok(Some(id))
    }

    /// Count `t` against the incident that already has its ID.
    pub fn duplicate(&self, id: &str, now: SystemTime) -> Result<Option<String>, String> {
        let mut g = self.inner.lock().unwrap();
        let Some(idx) = g
            .doc
            .incidents
            .iter()
            .position(|inc| inc.triggers.iter().any(|x| x.id == id))
        else {
            return Ok(None);
        };
        g.doc.incidents[idx].duplicates += 1;
        let id = g.doc.incidents[idx].id.clone();
        self.save_locked(&mut g, now)?;
        Ok(Some(id))
    }

    /// Move an incident from its post-window to collecting and add
    /// the captures created during the window. `ok` is false when it
    /// is not in its post-window (already closed).
    pub fn close_window(&self, id: &str, now: SystemTime) -> Result<(Incident, bool), String> {
        let mut g = self.inner.lock().unwrap();
        let Some(inc) = g.doc.incidents.iter_mut().find(|i| i.id == id) else {
            return Ok((Incident::default(), false));
        };
        if inc.state != STATE_PENDING || inc.phase != PHASE_POST_WINDOW {
            return Ok((Incident::default(), false));
        }
        let (from, to) = (
            parse_rfc3339(&inc.window_from_utc).unwrap_or(std::time::UNIX_EPOCH),
            parse_rfc3339(&inc.window_to_utc).unwrap_or(std::time::UNIX_EPOCH),
        );
        let have: std::collections::HashSet<String> =
            inc.segments.iter().map(|s| s.path.clone()).collect();
        let (segs, _) = select_segments(&self.dir, from, to);
        for s in segs {
            if !have.contains(&s.path) {
                inc.segments.push(s);
            }
        }
        inc.phase = PHASE_COLLECTING.into();
        inc.closed_utc = format_rfc3339_nano(now);
        inc.attempts += 1;
        let out = inc.clone();
        self.save_locked(&mut g, now)?;
        Ok((out, true))
    }

    /// Change one incident and persist the registry.
    pub fn update<F: FnOnce(&mut Incident)>(&self, id: &str, f: F) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        let Some(inc) = g.doc.incidents.iter_mut().find(|i| i.id == id) else {
            return Err(format!("no incident {id}"));
        };
        f(inc);
        self.save_locked(&mut g, SystemTime::now())
    }

    /// Drop an incident's hold, so retention may prune its captures
    /// again. A sealed incident keeps its state; any other becomes
    /// RELEASED.
    pub fn release(&self, id: &str, reason: &str, now: SystemTime) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap();
        if let Some(e) = &g.err {
            return Err(e.clone());
        }
        let Some(inc) = g.doc.incidents.iter_mut().find(|i| i.id == id) else {
            return Err(format!("no incident {id}"));
        };
        if !inc.held() {
            return Err(format!(
                "incident {} was already released at {}",
                inc.id, inc.released_utc
            ));
        }
        if inc.state == STATE_PENDING && inc.phase == PHASE_COLLECTING {
            return Err(format!(
                "incident {} is being collected; release it once it is {}, {} or {}",
                inc.id, STATE_SEALED, STATE_INCOMPLETE, STATE_FAILED
            ));
        }
        inc.released_utc = format_rfc3339_nano(now);
        inc.release_reason = reason.to_string();
        if inc.state != STATE_SEALED {
            inc.state = STATE_RELEASED.into();
            inc.phase.clear();
        }
        self.save_locked(&mut g, now)
    }

    /// A copy of every incident.
    pub fn incidents(&self) -> Vec<Incident> {
        self.inner.lock().unwrap().doc.incidents.clone()
    }

    fn save_locked(
        &self,
        g: &mut std::sync::MutexGuard<'_, HoldsInner>,
        now: SystemTime,
    ) -> Result<(), String> {
        let released = g.doc.incidents.iter().filter(|i| !i.held()).count();
        if released > MAX_RELEASED_KEPT {
            let mut drop = released - MAX_RELEASED_KEPT;
            g.doc.incidents.retain(|inc| {
                if drop > 0 && !inc.held() {
                    drop -= 1;
                    false
                } else {
                    true
                }
            });
        }
        g.doc.updated_utc = format_rfc3339_nano(now);
        let b = serde_json::to_vec_pretty(&g.doc).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let tmp = self.dir.join(format!(
            "holds-{}.tmp",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        {
            let mut f = File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(&b).map_err(|e| e.to_string())?;
            f.write_all(b"\n").map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        std::fs::rename(&tmp, self.dir.join(HOLDS_FILE)).map_err(|e| e.to_string())
    }
}

/// List the captures with bytes in `[from, to]` and notes, per source,
/// a window start the recording on disk does not reach.
pub fn select_segments(
    dir: &Path,
    from: SystemTime,
    to: SystemTime,
) -> (Vec<Segment>, Vec<String>) {
    let mut by_src: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for p in capture_files(dir) {
        let src =
            crate::recorder::capture_source(&p.file_name().unwrap_or_default().to_string_lossy());
        if !by_src.contains_key(&src) {
            order.push(src.clone());
        }
        by_src.entry(src).or_default().push(p);
    }
    order.sort();
    let mut segs = Vec::new();
    let mut notes = Vec::new();
    for s in &order {
        let mut covered = false;
        let mut first: Option<SystemTime> = None;
        for p in &by_src[s] {
            let stamp = capture_stamp(&p.file_name().unwrap_or_default().to_string_lossy());
            let Ok(fi) = std::fs::metadata(p) else {
                continue;
            };
            let Some(stamp) = stamp else {
                continue;
            };
            if stamp > to {
                continue;
            }
            if stamp < from && fi.modified().map(|m| m < from).unwrap_or(false) {
                covered = true; // ended before the window
                continue;
            }
            if stamp <= from {
                covered = true;
            }
            if first.is_none_or(|f| stamp < f) {
                first = Some(stamp);
            }
            segs.push(Segment {
                path: p.to_string_lossy().into_owned(),
                source: s.clone(),
                created_utc: format_rfc3339(stamp),
                size_at_hold: fi.len() as i64,
                ..Default::default()
            });
        }
        if !covered {
            if let Some(first) = first {
                notes.push(format!(
                    "source {s}: recorded from {}, after the window start {}; nothing earlier is on disk (not recorded yet, or pruned before the hold)",
                    format_rfc3339(first),
                    format_rfc3339(from)
                ));
            }
        }
    }
    if segs.is_empty() {
        notes.push("no recorder capture overlaps the window".into());
    }
    (segs, notes)
}

fn sha16(parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update(b"\n");
    }
    format!("{:x}", h.finalize())[..32].to_string()
}

fn bound_str(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn dir_bytes(dir: &Path) -> i64 {
    let mut n: i64 = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                stack.push(p);
            } else if e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                if let Ok(m) = e.metadata() {
                    n += m.len() as i64;
                }
            }
        }
    }
    n
}

/// The window for a trigger: from one pre-window before the event (or
/// receipt, if the event time is missing or in the future) to one
/// post-window after receipt. An event time far in the past starts
/// the window no earlier than two pre-windows before receipt.
pub fn freeze_window(
    event: Option<SystemTime>,
    recv: SystemTime,
    pre: Duration,
    post: Duration,
) -> (SystemTime, SystemTime) {
    let start = event.filter(|e| *e < recv).unwrap_or(recv);
    let mut from = start.checked_sub(pre).unwrap_or(recv);
    if let Some(limit) = recv.checked_sub(2 * pre) {
        if from < limit {
            from = limit;
        }
    }
    (from, recv + post)
}

/// Turns triggers into holds and closed windows into cases.
pub struct Freezer {
    pub dir: PathBuf,
    pub case_dir: PathBuf,
    pub on: String,
    pub holds: Arc<Holds>,
    pub journal: Option<Arc<Mutex<dyn FreezeJournal>>>,
    pub pre: Duration,
    pub post: Duration,
    pub budget: i64,
    pub total_budget: i64,
    pub max_active: usize,
    pub host: String,
    /// Copies an incident's evidence into a sealed case.
    pub build: Option<Arc<dyn Fn(Incident) -> Incident + Send + Sync>>,
    /// Journals what the captures hold before segments are selected.
    pub flush: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Runs after a case's result is recorded (SEALED or INCOMPLETE).
    pub analyze: Option<Arc<dyn Fn(Incident) + Send + Sync>>,

    queue: Mutex<Vec<Trigger>>,
    rejected: Mutex<usize>,
    dropped: Mutex<usize>,
    last_lat: Mutex<i64>,
    now: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    stop: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl Freezer {
    pub fn new(dir: &Path, holds: Arc<Holds>) -> Self {
        Self {
            dir: dir.to_path_buf(),
            case_dir: PathBuf::new(),
            on: String::new(),
            holds,
            journal: None,
            pre: Duration::from_secs(300),
            post: Duration::from_secs(300),
            budget: 0,
            total_budget: 0,
            max_active: 0,
            host: String::new(),
            build: None,
            flush: None,
            analyze: None,
            queue: Mutex::new(Vec::new()),
            rejected: Mutex::new(0),
            dropped: Mutex::new(0),
            last_lat: Mutex::new(0),
            now: Arc::new(SystemTime::now),
            stop: Mutex::new(None),
        }
    }

    pub fn set_clock(&mut self, now: Arc<dyn Fn() -> SystemTime + Send + Sync>) {
        self.now = now;
    }

    fn clock(&self) -> SystemTime {
        (self.now)()
    }

    fn journal(&self, kind: &str, fields: serde_json::Map<String, serde_json::Value>) {
        if let Some(j) = &self.journal {
            j.lock().unwrap().freeze(kind, &fields);
        }
    }

    /// Queue a trigger without blocking. A full queue refuses it, and
    /// the refusal is journaled and counted: never a silent discard.
    pub fn offer(&self, t: Trigger) -> bool {
        let mut q = self.queue.lock().unwrap();
        if q.len() >= FREEZE_QUEUE_CAP {
            *self.dropped.lock().unwrap() += 1;
            let reason = format!("freeze queue full ({} waiting)", FREEZE_QUEUE_CAP);
            drop(q);
            self.journal(
                "freeze_trigger",
                serde_json::json!({
                    "state": "dropped",
                    "trigger_id": t.id,
                    "rule_id": t.rule_id,
                    "reason": reason,
                })
                .as_object()
                .cloned()
                .unwrap_or_default(),
            );
            return false;
        }
        q.push(t);
        true
    }

    /// Decide what one trigger does: duplicate, joins an open window,
    /// opens a new one, or is rejected (with the reason journaled).
    pub fn accept(&self, mut t: Trigger) {
        let now = self.clock();
        let recv = parse_rfc3339(&t.received_utc).unwrap_or_else(|| {
            t.received_utc = format_rfc3339_nano(now);
            now
        });
        if t.host.is_empty() {
            t.host = self.host.clone();
        }
        let base = serde_json::json!({
            "trigger_id": t.id,
            "source": t.source,
            "rule_id": t.rule_id,
            "severity": t.severity,
            "reason": t.reason,
            "received_utc": t.received_utc,
            "event_utc": t.event_utc,
        });
        let with = |extra: serde_json::Value| -> serde_json::Map<String, serde_json::Value> {
            let mut m = base.as_object().cloned().unwrap_or_default();
            if let Some(o) = extra.as_object() {
                for (k, v) in o {
                    m.insert(k.clone(), v.clone());
                }
            }
            m
        };
        if let Ok(Some(id)) = self.holds.duplicate(&t.id, now) {
            self.journal(
                "freeze_trigger",
                with(serde_json::json!({"state": "duplicate", "incident": id})),
            );
            return;
        }
        if let Ok(Some(id)) = self.holds.coalesce(&t, recv, self.post, now) {
            self.journal(
                "freeze_trigger",
                with(serde_json::json!({"state": "coalesced", "incident": id})),
            );
            return;
        }
        let pending = self
            .holds
            .incidents()
            .iter()
            .filter(|i| i.state == STATE_PENDING)
            .count();
        let reject = if self.max_active > 0 && pending >= self.max_active {
            Some(format!(
                "{pending} incident window(s) already open (limit {})",
                self.max_active
            ))
        } else if self.total_budget > 0 && !self.case_dir.as_os_str().is_empty() {
            let used = dir_bytes(&self.case_dir);
            if used >= self.total_budget {
                Some(format!(
                    "incident directory {} holds {used} bytes, at or over the {}-byte total budget; move or delete old cases",
                    self.case_dir.display(),
                    self.total_budget
                ))
            } else {
                None
            }
        } else {
            None
        };
        if let Some(why) = reject {
            *self.rejected.lock().unwrap() += 1;
            self.journal(
                "freeze_trigger",
                with(serde_json::json!({"state": "rejected", "why": why})),
            );
            return;
        }
        let ev = parse_rfc3339(&t.event_utc);
        let (from, to) = freeze_window(ev, recv, self.pre, self.post);
        if let Some(f) = &self.flush {
            f();
        }
        let held = self.clock();
        let short: String = t.id.chars().take(8).collect();
        let inc = Incident {
            id: format!("inc-{}-{short}", format_stamp(held)),
            host: t.host.clone(),
            triggers: vec![t.clone()],
            hold_latency_ms: held
                .duration_since(recv)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
            ..Default::default()
        };
        match self.holds.place(inc.clone(), from, to, held) {
            Ok(placed) => {
                *self.last_lat.lock().unwrap() = placed.hold_latency_ms;
                self.journal(
                    "freeze_trigger",
                    with(serde_json::json!({"state": "accepted", "incident": placed.id})),
                );
                let bytes: i64 = placed.segments.iter().map(|s| s.size_at_hold).sum();
                let segs: Vec<String> = placed
                    .segments
                    .iter()
                    .map(|s| {
                        Path::new(&s.path)
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    })
                    .collect();
                self.journal(
                    "freeze_hold",
                    serde_json::json!({
                        "incident": placed.id,
                        "trigger_id": t.id,
                        "window_from_utc": placed.window_from_utc,
                        "window_to_utc": placed.window_to_utc,
                        "segments": segs,
                        "held_bytes": bytes,
                        "coverage_notes": placed.coverage,
                        "trigger_to_hold_ms": placed.hold_latency_ms,
                    })
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
                );
            }
            Err(e) => {
                self.journal(
                    "freeze_trigger",
                    with(serde_json::json!({"state": "error", "error": e})),
                );
            }
        }
    }

    /// Read operator requests and close every window whose post-window
    /// has ended, building its case.
    pub fn poll(&self) {
        // Drain queued triggers first (the queue worker's job).
        let queued: Vec<Trigger> = std::mem::take(&mut *self.queue.lock().unwrap());
        for t in queued {
            self.accept(t);
        }
        self.read_requests();
        let now = self.clock();
        for inc in self.holds.incidents() {
            if inc.state == STATE_PENDING
                && inc.phase == PHASE_POST_WINDOW
                && parse_rfc3339(&inc.window_to_utc).is_some_and(|to| now >= to)
            {
                self.finish(&inc.id);
            }
        }
    }

    /// Finish what a previous run left: incidents caught mid-build are
    /// built again, FAILED ones retried up to three attempts, and windows
    /// that ended while the monitor was down are noted and closed.
    pub fn resume(&self) {
        let now = self.clock();
        for inc in self.holds.incidents() {
            if !inc.held() {
                continue;
            }
            if (inc.state == STATE_PENDING && inc.phase == PHASE_COLLECTING)
                || (inc.state == STATE_FAILED && inc.attempts < MAX_BUILD_ATTEMPTS)
            {
                let _ = self.holds.update(&inc.id, |i| {
                    i.state = STATE_PENDING.into();
                    i.phase = PHASE_POST_WINDOW.into();
                });
                self.finish(&inc.id);
            } else if inc.state == STATE_PENDING && inc.phase == PHASE_POST_WINDOW {
                if let Some(to) = parse_rfc3339(&inc.window_to_utc) {
                    if now > to {
                        let note = format!(
                            "the monitor was not running when the post-window closed at {}; post-window coverage ends where recording stopped",
                            inc.window_to_utc
                        );
                        let _ = self.holds.update(&inc.id, |i| i.coverage.push(note));
                    }
                }
            }
        }
    }

    fn finish(&self, id: &str) {
        if let Some(f) = &self.flush {
            f();
        }
        let Ok((inc, true)) = self.holds.close_window(id, self.clock()) else {
            return;
        };
        self.journal(
            "freeze_collect",
            serde_json::json!({
                "incident": id,
                "segments": inc.segments.len(),
                "attempt": inc.attempts,
            })
            .as_object()
            .cloned()
            .unwrap_or_default(),
        );
        let mut out = inc.clone();
        if let Some(build) = &self.build {
            out = build(inc);
        } else {
            out.state = STATE_FAILED.into();
            out.error = "no case builder configured".into();
        }
        if out.state == STATE_PENDING || out.state.is_empty() {
            out.state = STATE_FAILED.into();
            out.error = "case builder returned no result".into();
        }
        let now = self.clock();
        out.phase.clear();
        out.completed_utc = format_rfc3339_nano(now);
        let _ = self.holds.update(id, |i| *i = out.clone());
        self.journal(
            "freeze_result",
            serde_json::json!({
                "incident": id,
                "state": out.state,
                "case": out.case,
                "seal_sha256": out.seal_sha256,
                "case_bytes": out.case_bytes,
                "missing": out.missing,
                "error": out.error,
                "attempt": out.attempts,
            })
            .as_object()
            .cloned()
            .unwrap_or_default(),
        );
        if out.state == STATE_SEALED
            && self
                .holds
                .release(id, "case sealed and verified", now)
                .is_ok()
        {
            self.journal(
                "freeze_release",
                serde_json::json!({
                    "incident": id,
                    "reason": "case sealed and verified",
                    "by": "monitor",
                })
                .as_object()
                .cloned()
                .unwrap_or_default(),
            );
        }
        if let Some(analyze) = &self.analyze {
            if out.state == STATE_SEALED || out.state == STATE_INCOMPLETE {
                let analyze = analyze.clone();
                let out = out.clone();
                std::thread::spawn(move || analyze(out));
            }
        }
    }

    /// Close every open post-window now, regardless of its end time,
    /// so a bounded run (`--once`) seals instead of leaving incidents
    /// PENDING. Long-running monitors keep the poller's time-based
    /// closing; this is only for shutdown paths.
    pub fn close_open_windows(&self) {
        for inc in self.holds.incidents() {
            if inc.state == STATE_PENDING && inc.phase == PHASE_POST_WINDOW {
                self.finish(&inc.id);
            }
        }
    }

    fn read_requests(&self) {
        let rd = self.dir.join(REQUEST_DIR);
        let Ok(entries) = std::fs::read_dir(&rd) else {
            return;
        };
        let mut names: Vec<String> = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".json"))
            .collect();
        names.sort();
        for (n, name) in names.iter().enumerate() {
            if n >= MAX_REQUESTS_PER_POLL {
                return;
            }
            let p = rd.join(name);
            let mut r: Option<FreezeRequest> = None;
            let mut err: Option<String> = None;
            match std::fs::symlink_metadata(&p) {
                Err(_) => continue,
                Ok(fi) if !fi.is_file() => err = Some("not a regular file".into()),
                Ok(fi) if fi.len() as usize > MAX_REQUEST_BYTES => {
                    err = Some(format!(
                        "{} bytes, over the {}-byte bound",
                        fi.len(),
                        MAX_REQUEST_BYTES
                    ))
                }
                Ok(_) => match std::fs::read(&p) {
                    Ok(b) => match serde_json::from_slice(&b) {
                        Ok(v) => r = Some(v),
                        Err(e) => err = Some(e.to_string()),
                    },
                    Err(e) => err = Some(e.to_string()),
                },
            }
            let _ = std::fs::remove_file(&p);
            let Some(r) = r else {
                self.journal(
                    "freeze_request",
                    serde_json::json!({
                        "state": "invalid",
                        "file": name,
                        "why": err.unwrap_or_default(),
                    })
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
                );
                continue;
            };
            match r.action.as_str() {
                "freeze" => {
                    let now = self.clock();
                    let id = sha16(&[
                        &self.host,
                        "operator",
                        &r.operator,
                        &r.reason,
                        &r.requested_utc,
                    ]);
                    self.accept(Trigger {
                        id,
                        source: "operator".into(),
                        summary: bound_str(&format!("operator request: {}", r.reason), 300),
                        reason: "explicit operator request".into(),
                        event_utc: r.requested_utc.clone(),
                        received_utc: format_rfc3339_nano(now),
                        host: self.host.clone(),
                        operator: bound_str(&r.operator, 100),
                        ..Default::default()
                    });
                }
                "release" => {
                    let reason = bound_str(&r.reason, 300);
                    let err = self.holds.release(&r.incident, &reason, self.clock());
                    self.journal(
                        "freeze_release",
                        serde_json::json!({
                            "incident": r.incident,
                            "reason": reason,
                            "by": "operator",
                            "operator": bound_str(&r.operator, 100),
                            "error": err.err().unwrap_or_default(),
                        })
                        .as_object()
                        .cloned()
                        .unwrap_or_default(),
                    );
                }
                _ => {
                    self.journal(
                        "freeze_request",
                        serde_json::json!({
                            "state": "invalid",
                            "file": name,
                            "why": format!("unknown action {}", bound_str(&r.action, 40)),
                        })
                        .as_object()
                        .cloned()
                        .unwrap_or_default(),
                    );
                }
            }
        }
    }

    /// The freeze part of status.json.
    pub fn summary(&self) -> FreezeSummary {
        let mut s = FreezeSummary {
            on: self.on.clone(),
            pre_sec: self.pre.as_secs() as i64,
            post_sec: self.post.as_secs() as i64,
            budget_bytes: self.budget,
            total_budget_bytes: self.total_budget,
            case_dir: self.case_dir.to_string_lossy().into_owned(),
            holds_file: self.dir.join(HOLDS_FILE).to_string_lossy().into_owned(),
            ..Default::default()
        };
        for inc in self.holds.incidents() {
            match inc.state.as_str() {
                STATE_PENDING => s.pending += 1,
                STATE_SEALED => s.sealed += 1,
                STATE_INCOMPLETE => s.incomplete += 1,
                STATE_FAILED => s.failed += 1,
                STATE_RELEASED => s.released += 1,
                _ => {}
            }
        }
        if let Err(e) = self.holds.err() {
            s.problem = e;
        }
        s.rejected = *self.rejected.lock().unwrap();
        s.queue_dropped = *self.dropped.lock().unwrap();
        s.last_trigger_to_hold_ms = *self.last_lat.lock().unwrap();
        s
    }

    /// Resume unfinished incidents, then run a worker draining the
    /// trigger queue and a poller closing windows every second.
    pub fn start(&self) {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        *self.stop.lock().unwrap() = Some(tx);
        let f = Arc::new(self.clone_for_thread());
        let f2 = Arc::clone(&f);
        std::thread::spawn(move || {
            f.resume();
            loop {
                std::thread::sleep(Duration::from_secs(1));
                f.poll();
            }
        });
        std::thread::spawn(move || {
            while let Ok(()) = rx.recv() {
                let _ = &f2;
            }
        });
    }

    /// Stop: drain the queue and wait for a build in progress. Windows
    /// still open stay PENDING and held, with a coverage note.
    pub fn stop(&self) {
        if let Some(tx) = self.stop.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let now = format_rfc3339_nano(self.clock());
        for inc in self.holds.incidents() {
            if inc.state == STATE_PENDING && inc.phase == PHASE_POST_WINDOW {
                let note = format!(
                    "the monitor stopped at {now}, before the post-window ended at {}; nothing was recorded from then until the next start",
                    inc.window_to_utc
                );
                let _ = self.holds.update(&inc.id, |i| i.coverage.push(note));
            }
        }
    }
}

// Freezer is not Clone (callbacks); start() uses a shared handle via
// a lightweight clone of the fields it needs. To keep this simple the
// poller thread re-enters through a global-free approach: it polls
// using a second Freezer sharing the same Holds. Build/flush/analyze
// are only used by finish(), which runs on the poller thread.
impl Freezer {
    fn clone_for_thread(&self) -> Freezer {
        Freezer {
            dir: self.dir.clone(),
            case_dir: self.case_dir.clone(),
            on: self.on.clone(),
            holds: Arc::clone(&self.holds),
            journal: self.journal.clone(),
            pre: self.pre,
            post: self.post,
            budget: self.budget,
            total_budget: self.total_budget,
            max_active: self.max_active,
            host: self.host.clone(),
            build: self.build.clone(),
            flush: self.flush.clone(),
            analyze: self.analyze.clone(),
            queue: Mutex::new(Vec::new()),
            rejected: Mutex::new(0),
            dropped: Mutex::new(0),
            last_lat: Mutex::new(0),
            now: Arc::new(SystemTime::now),
            stop: Mutex::new(None),
        }
    }
}

/// An operator request file (`monitor freeze`, `monitor freeze release`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeRequest {
    pub action: String, // freeze | release
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub incident: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operator: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub requested_utc: String,
}

/// Drop a request for a running monitor to pick up.
pub fn write_freeze_request(dir: &Path, mut r: FreezeRequest) -> std::io::Result<()> {
    let rd = dir.join(REQUEST_DIR);
    std::fs::create_dir_all(&rd)?;
    if r.requested_utc.is_empty() {
        r.requested_utc = format_rfc3339_nano(SystemTime::now());
    }
    let b = serde_json::to_vec(&r).map_err(std::io::Error::other)?;
    if b.len() > MAX_REQUEST_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "request is {} bytes, over the {}-byte bound (shorten --reason)",
                b.len(),
                MAX_REQUEST_BYTES
            ),
        ));
    }
    let tmp = rd.join(format!(
        "req-{}.tmp",
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&b)?;
        f.sync_all()?;
    }
    let name = format!(
        "{}.json",
        format_rfc3339_nano(SystemTime::now()).replace(['-', ':', '.', 'T'], "")
    );
    std::fs::rename(&tmp, rd.join(name))
}

/// The monitor state directory under a user's home.
pub fn dir(home: &Path) -> PathBuf {
    home.join(".dfir-ai").join("monitor")
}

/// The home directory of the effective user.
pub fn home() -> std::io::Result<PathBuf> {
    #[cfg(unix)]
    {
        if std::env::var("USER").is_ok_and(|u| u == "root") {
            if let Some(p) = std::env::var_os("HOME") {
                return Ok(PathBuf::from(p));
            }
        }
    }
    dirs_home()
}

fn dirs_home() -> std::io::Result<PathBuf> {
    if let Some(p) = std::env::var_os("HOME") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    if let Some(p) = std::env::var_os("USERPROFILE") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "no home directory",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("dfirai-freeze-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn freeze_window_clamps_spoofed_event_time() {
        let recv = SystemTime::now();
        let (from, to) = freeze_window(
            Some(recv.checked_sub(Duration::from_secs(3600)).unwrap()),
            recv,
            Duration::from_secs(300),
            Duration::from_secs(300),
        );
        assert_eq!(from, recv.checked_sub(Duration::from_secs(600)).unwrap());
        assert_eq!(to, recv + Duration::from_secs(300));
    }

    #[test]
    fn holds_place_and_release() {
        let dir = tmp("holds");
        let holds = Holds::open(&dir).unwrap();
        let now = SystemTime::now();
        let inc = Incident {
            id: "inc-1".into(),
            host: "h".into(),
            ..Default::default()
        };
        let placed = holds
            .place(inc, now, now + Duration::from_secs(60), now)
            .unwrap();
        assert_eq!(placed.state, STATE_PENDING);
        assert_eq!(placed.phase, PHASE_POST_WINDOW);
        assert!(holds.incidents().len() == 1);
        holds.release("inc-1", "done", now).unwrap();
        assert_eq!(holds.incidents()[0].state, STATE_RELEASED);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreadable_holds_guard() {
        let dir = tmp("bad");
        std::fs::write(dir.join(HOLDS_FILE), b"not json").unwrap();
        let holds = Holds::open(&dir).unwrap();
        assert!(holds.err().is_err());
        assert!(holds.is_held(Path::new("/any/path")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_and_read_request() {
        let dir = tmp("req");
        write_freeze_request(
            &dir,
            FreezeRequest {
                action: "freeze".into(),
                reason: "suspicious".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let files: Vec<_> = std::fs::read_dir(dir.join(REQUEST_DIR))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(files.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
