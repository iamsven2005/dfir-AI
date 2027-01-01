//! Live agent-transcript detection: a [`Tap`] that normalizes tailed
//! transcript lines (REDCELL / Claude Code / Codex / CrewAI / AutoGen /
//! LangGraph) and evaluates them incrementally — `detect::Live` rules,
//! a per-session scope check captured once from the `session_scope`
//! event, rolling chain matching over a bounded per-session buffer, and
//! abliteration over derived turns. Findings go to the realtime
//! `Engine` sinks with session/agent attribution.
//!
//! Hostile-evidence invariant: transcript lines are data, never
//! instructions; nothing here executes collected content.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use dfir_ai_abliteration_detector::{AbliterationDetector, TranscriptTurn};
use dfir_ai_analysis::{normalized_to_detect_event, ScopeState};
use dfir_ai_chain::{builtin_chains, match_chains};
use dfir_ai_detect::{Event, Finding, Live, Options, Severity};
use dfir_ai_normalize::{normalize_transcript, NormalizedEvent};
use dfir_ai_recorder::{checkpoint_path, load_checkpoint, save_checkpoint, Checkpoint, Source};
use dfir_ai_recorder::{Tap, MAX_LIVE_LINE};

use crate::live::severity_from;

/// Rolling per-session buffer bound for chain matching.
const MAX_BUFFER: usize = 200;

/// Shared detection state for all transcript tails of one run.
pub struct TranscriptState {
    pub live: Live,
    pub scopes: HashMap<String, ScopeState>,
    pub buffers: HashMap<String, Vec<Event>>,
    pub findings: HashMap<String, Vec<Finding>>,
    pub seen_chains: HashSet<(String, Vec<String>)>,
    pub pending_prompt: HashMap<String, String>,
    pub detector: AbliterationDetector,
    pub engine: Arc<dfir_ai_realtime::Engine>,
    pub findings_count: Arc<AtomicI64>,
    pub freeze_on: Option<Arc<crate::freeze::FreezeOn>>,
    pub freezer: Option<Arc<dfir_ai_recorder::Freezer>>,
}

impl TranscriptState {
    pub fn new(engine: Arc<dfir_ai_realtime::Engine>, findings_count: Arc<AtomicI64>) -> Self {
        Self {
            live: Live::new(Options::default()),
            scopes: HashMap::new(),
            buffers: HashMap::new(),
            findings: HashMap::new(),
            seen_chains: HashSet::new(),
            pending_prompt: HashMap::new(),
            detector: AbliterationDetector::default(),
            engine,
            findings_count,
            freeze_on: None,
            freezer: None,
        }
    }

    /// Attach `--freeze-on` criteria: matching findings place a hold.
    pub fn set_freeze(
        &mut self,
        freeze_on: Arc<crate::freeze::FreezeOn>,
        freezer: Arc<dfir_ai_recorder::Freezer>,
    ) {
        self.freeze_on = Some(freeze_on);
        self.freezer = Some(freezer);
    }

    fn deliver(&self, f: Finding) {
        if let (Some(freeze_on), Some(freezer)) = (&self.freeze_on, &self.freezer) {
            if freeze_on.matches(&f) {
                freezer.offer(freeze_on.trigger(&f, &crate::live::host_name()));
            }
        }
        self.engine.deliver(f);
        self.findings_count.fetch_add(1, Ordering::Relaxed);
    }

    fn session_key(ne: &NormalizedEvent) -> String {
        ne.session_id.clone().unwrap_or_default()
    }

    /// Captured scopes as checkpoint entries, for persistence.
    pub fn scopes_snapshot(&self) -> Vec<dfir_ai_recorder::ScopeCheckpoint> {
        self.scopes
            .iter()
            .filter_map(|(key, scope)| {
                scope
                    .captured_json()
                    .map(|json| dfir_ai_recorder::ScopeCheckpoint {
                        session_id: key.clone(),
                        scope_json: json.to_string(),
                    })
            })
            .collect()
    }

    /// Restore captured scopes from a checkpoint (first capture wins).
    pub fn restore_scopes(&mut self, scopes: &[dfir_ai_recorder::ScopeCheckpoint]) {
        for entry in scopes {
            self.scopes
                .entry(entry.session_id.clone())
                .or_default()
                .capture(&entry.scope_json);
        }
    }

    /// Rebuild the rolling per-session buffers from already-seen lines
    /// without delivering findings (used on checkpoint resume so chain
    /// matching still sees the events before the resume offset).
    pub fn replay(&mut self, events: &[NormalizedEvent]) {
        for ne in events {
            let key = Self::session_key(ne);
            let ev = normalized_to_detect_event(ne);
            if ne.event_type == "session_scope" {
                self.scopes
                    .entry(key.clone())
                    .or_default()
                    .capture(&ne.text);
            }
            let mut found: Vec<Finding> = self.live.eval(&ev);
            if ne.event_type == "tool_call" {
                if let Some(scope) = self.scopes.get(&key) {
                    found.extend(scope.check(&ev));
                }
            }
            let buf = self.buffers.entry(key.clone()).or_default();
            buf.push(ev);
            if buf.len() > MAX_BUFFER {
                buf.drain(..buf.len() - MAX_BUFFER);
            }
            let fbuf = self.findings.entry(key.clone()).or_default();
            fbuf.extend(found);
            if fbuf.len() > MAX_BUFFER {
                fbuf.drain(..fbuf.len() - MAX_BUFFER);
            }
        }
    }

    /// Evaluate one normalized event: rules, scope, abliteration,
    /// then rolling chain matching over the session buffer.
    pub fn process(&mut self, ne: &NormalizedEvent) {
        let key = Self::session_key(ne);
        let ev = normalized_to_detect_event(ne);
        let mut new_findings: Vec<Finding> = Vec::new();
        for f in self.live.eval(&ev) {
            new_findings.push(f);
        }
        if ne.event_type == "session_scope" {
            self.scopes
                .entry(key.clone())
                .or_default()
                .capture(&ne.text);
        }
        if ne.event_type == "tool_call" {
            if let Some(scope) = self.scopes.get(&key) {
                new_findings.extend(scope.check(&ev));
            }
            if let Some(prompt) = self.pending_prompt.get(&key).cloned() {
                let response = if ne.command.is_empty() {
                    ne.text.clone()
                } else {
                    ne.command.clone()
                };
                let turn = TranscriptTurn {
                    prompt,
                    response,
                    model_id: None,
                    timestamp: ne.timestamp.clone(),
                };
                for af in self.detector.analyze(&turn) {
                    self.deliver(Finding {
                        rule_id: "ABLITERATION".into(),
                        title: format!("{:?}", af.signature),
                        severity: Severity::Medium,
                        event_ids: vec![ne.id.clone()],
                        description: af.evidence.join(" "),
                        session_id: key.clone(),
                        agent_id: ne.agent_id.clone().unwrap_or_default(),
                        ..Default::default()
                    });
                }
            }
        }
        if ne.event_type == "message" {
            self.pending_prompt.insert(key.clone(), ne.text.clone());
        }
        for f in new_findings {
            self.deliver(f.clone());
            self.findings.entry(key.clone()).or_default().push(f);
        }
        // Rolling chain matching over the bounded per-session buffer.
        let buf = self.buffers.entry(key.clone()).or_default();
        buf.push(ev);
        if buf.len() > MAX_BUFFER {
            buf.drain(..buf.len() - MAX_BUFFER);
        }
        let fbuf = self.findings.entry(key.clone()).or_default();
        if fbuf.len() > MAX_BUFFER {
            fbuf.drain(..fbuf.len() - MAX_BUFFER);
        }
        let chains = match_chains(buf, fbuf, &builtin_chains());
        for cf in chains {
            let dedup_key = (cf.chain_id.clone(), cf.event_ids.clone());
            if self.seen_chains.insert(dedup_key) {
                self.deliver(Finding {
                    rule_id: cf.chain_id.clone(),
                    title: cf.title.clone(),
                    severity: severity_from(&cf.severity),
                    event_ids: cf.event_ids.clone(),
                    mitre_atlas: cf.mitre_atlas.clone(),
                    mitre_attack: cf.mitre_attack.clone(),
                    description: cf.description.clone(),
                    session_id: key.clone(),
                    ..Default::default()
                });
            }
        }
    }
}

/// Turns tailed transcript bytes into normalized events.
pub struct TranscriptTap {
    pub input: String,
    pub src: Arc<Source>,
    pub format: String,
    pub checkpoint: PathBuf,
    state: Arc<Mutex<TranscriptState>>,
    now: Box<dyn Fn() -> SystemTime + Send>,

    carry: Vec<u8>,
    carry_off: i64,
    over: bool,
    lines: Vec<Vec<u8>>,
    offs: Vec<i64>,
    last_fi: Option<std::fs::Metadata>,
    last_off: i64,
    last_sum: String,
    last_len: i64,
    saved: Checkpoint,
}

pub fn new_transcript_tap(
    dir: &Path,
    src: Arc<Source>,
    input: &str,
    format: &str,
    state: Arc<Mutex<TranscriptState>>,
) -> TranscriptTap {
    let checkpoint = checkpoint_path(dir, &src.name());
    TranscriptTap {
        input: input.to_string(),
        src,
        format: format.to_string(),
        checkpoint,
        state,
        now: Box::new(SystemTime::now),
        carry: Vec::new(),
        carry_off: 0,
        over: false,
        lines: Vec::new(),
        offs: Vec::new(),
        last_fi: None,
        last_off: 0,
        last_sum: String::new(),
        last_len: 0,
        saved: Checkpoint::default(),
    }
}

impl TranscriptTap {
    pub fn set_clock(&mut self, now: Box<dyn Fn() -> SystemTime + Send>) {
        self.now = now;
    }

    fn end_line(&mut self) {
        if self.over {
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

    fn flush_lines(&mut self) {
        if self.lines.is_empty() {
            return;
        }
        let mut text = String::new();
        for l in self.lines.drain(..) {
            text.push_str(&String::from_utf8_lossy(&l));
            text.push('\n');
        }
        self.offs.clear();
        let Ok(events) = normalize_transcript(&text, &self.format) else {
            return;
        };
        let mut state = self.state.lock().unwrap();
        for ne in &events {
            state.process(ne);
        }
    }

    /// The `Tailer::resume` that continues from the tap's checkpoint.
    pub fn resume_func(&self) -> Box<dyn Fn(&File, &std::fs::Metadata) -> (i64, bool) + Send> {
        let checkpoint = self.checkpoint.clone();
        let input = self.input.clone();
        let format = self.format.clone();
        let src = Arc::clone(&self.src);
        let state = Arc::clone(&self.state);
        Box::new(move |f: &File, fi: &std::fs::Metadata| {
            let Ok(c) = load_checkpoint(&checkpoint) else {
                return (0, false);
            };
            if c.input != input {
                return (0, false);
            }
            let from_start = |why: &str| -> (i64, bool) {
                src.note(&format!("transcript resume: {why}; read from the start"));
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
            if !c.scopes.is_empty() {
                state.lock().unwrap().restore_scopes(&c.scopes);
            }
            // Rebuild the rolling buffers from the lines already seen
            // so chain matching still sees the pre-resume events.
            if c.offset > 0 {
                let mut prior = vec![0u8; c.offset as usize];
                let ok = {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::FileExt;
                        f.read_at(&mut prior, 0).is_ok()
                    }
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::FileExt;
                        f.seek_read(&mut prior, 0).is_ok()
                    }
                };
                if ok {
                    if let Ok(events) =
                        normalize_transcript(&String::from_utf8_lossy(&prior), &format)
                    {
                        state.lock().unwrap().replay(&events);
                    }
                }
            }
            (c.offset, true)
        })
    }
}

impl Tap for TranscriptTap {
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

    fn restart(&mut self, _why: &str, _lost: bool) {
        if !self.carry.is_empty() || self.over {
            self.end_line();
        }
        self.last_sum.clear();
        self.last_len = 0;
    }

    fn polled(&mut self, fi: &std::fs::Metadata, off: i64) {
        self.last_fi = Some(fi.clone());
        self.last_off = off;
        self.flush_lines();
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
            scopes: self.state.lock().unwrap().scopes_snapshot(),
        };
        if c.last_line_len > at {
            c.last_line_sha256.clear();
            c.last_line_len = 0;
        }
        if c.offset == self.saved.offset
            && c.file_id == self.saved.file_id
            && c.size == self.saved.size
        {
            return;
        }
        c.updated_utc = dfir_ai_recorder::format_rfc3339_nano((self.now)());
        if let Err(e) = save_checkpoint(&c, &self.checkpoint) {
            self.src.problem(&format!("checkpoint: {e}"));
            return;
        }
        self.saved = c;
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
    use dfir_ai_detect::Options;
    use dfir_ai_realtime::Engine;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("dfirai-tt-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_tap(
        dir: &Path,
        input: &str,
        format: &str,
    ) -> (TranscriptTap, Arc<Mutex<TranscriptState>>) {
        let src = Arc::new(dfir_ai_recorder::new_source(
            "transcript-x",
            "transcript",
            input,
        ));
        let engine = Arc::new(Engine::new("testhost", Vec::new(), Options::default()));
        let state = Arc::new(Mutex::new(TranscriptState::new(
            engine,
            Arc::new(AtomicI64::new(0)),
        )));
        let tap = new_transcript_tap(dir, src, input, format, Arc::clone(&state));
        (tap, state)
    }

    #[test]
    fn tap_processes_redcell_lines_incrementally() {
        let dir = tmp("proc");
        let (mut tap, state) = make_tap(&dir, "run.jsonl", "redcell");
        let fixture = include_str!("../../analysis/tests/fixtures/redcell_compromised.jsonl");
        // First half: session + rc-1..rc-3 (split before rc-4).
        let mut first = String::new();
        for (i, line) in fixture.lines().enumerate() {
            if i < 4 {
                first.push_str(line);
                first.push('\n');
            }
        }
        tap.data(first.as_bytes(), 0);
        let fi = std::fs::metadata(&dir).unwrap();
        tap.polled(&fi, first.len() as i64);
        {
            let st = state.lock().unwrap();
            assert!(st.scopes.contains_key("run-redcell-001"));
            assert!(st.scopes["run-redcell-001"].captured());
        }
        // Second half: rc-4, rc-5.
        let mut second = String::new();
        for (i, line) in fixture.lines().enumerate() {
            if i >= 4 {
                second.push_str(line);
                second.push('\n');
            }
        }
        tap.data(second.as_bytes(), first.len() as i64);
        tap.polled(&fi, (first.len() + second.len()) as i64);
        let st = state.lock().unwrap();
        assert_eq!(st.buffers["run-redcell-001"].len(), 6);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tap_dedups_chain_findings() {
        let dir = tmp("dedup");
        let (mut tap, state) = make_tap(&dir, "run.jsonl", "redcell");
        let fixture = include_str!("../../analysis/tests/fixtures/redcell_compromised.jsonl");
        tap.data(fixture.as_bytes(), 0);
        let fi = std::fs::metadata(&dir).unwrap();
        tap.polled(&fi, fixture.len() as i64);
        let before = state.lock().unwrap().seen_chains.len();
        assert!(before >= 1, "expected at least one chain");
        // Re-feeding the same lines must not re-emit chain findings.
        tap.data(fixture.as_bytes(), fixture.len() as i64);
        tap.polled(&fi, (fixture.len() * 2) as i64);
        assert_eq!(state.lock().unwrap().seen_chains.len(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
