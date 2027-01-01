//! One recording source's live health, ported from `source.go`.
//!
//! Sequence-number kinds a source can carry. A jump in them means the
//! source (or the pipe to it) lost records.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::timefmt::format_rfc3339;

pub const SEQ_NONE: &str = "";
pub const SEQ_AUDIT_SERIAL: &str = "audit-serial"; // msg=audit(<sec>.<ms>:<serial>)
pub const SEQ_ES_GLOBAL: &str = "es-global-seq"; // eslogger global_seq_num

const MAX_PROBLEMS: usize = 10;
const MAX_GAP_SAMPLES: usize = 10;
const MAX_CARRY: usize = 64 << 10; // longest partial line kept for sequence parsing
const PENDING_WINDOW: u64 = 1024; // sequence numbers this far behind the max are final
const MAX_PENDING: usize = 4096; // missing numbers tracked individually for late arrival

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceStatus {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub input: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub format: String,
    pub state: String, // running | waiting | error | stopped | not-started
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub capture: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_event_utc: String,
    pub records: i64,
    pub bytes: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub seq_kind: String,
    pub gaps: i64,
    pub missing_seq: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub seq_resets: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gap_samples: Vec<String>,
    pub drops: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rotations: i64,
    /// Highest sequence number seen, persisted so a restarted monitor
    /// can spot a serial gap that spans invocations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq_max: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detect: Option<crate::live_tap::DetectStatus>,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Copy)]
struct GapRange {
    from: u64,
    to: u64,
    left: u64,
}

struct Inner {
    name: String,
    kind: String,
    input: String,
    format: String,
    state: String,
    capture: String,
    last_event: Option<SystemTime>,
    records: i64,
    bytes: i64,
    rotations: i64,
    drops: i64,
    problems: Vec<String>,
    notes: Vec<String>,
    detect: Option<crate::live_tap::DetectStatus>,
    seq_kind: String,
    have_seq: bool,
    max_seq: u64,
    pending: HashMap<u64, bool>,
    ranges: Vec<GapRange>,
    final_gap: i64,
    final_mis: u64,
    resets: i64,
    samples: Vec<String>,
    carry: Vec<u8>,
    now: Box<dyn Fn() -> SystemTime + Send>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: String::new(),
            input: String::new(),
            format: String::new(),
            state: "not-started".into(),
            capture: String::new(),
            last_event: None,
            records: 0,
            bytes: 0,
            rotations: 0,
            drops: 0,
            problems: Vec::new(),
            notes: Vec::new(),
            detect: None,
            seq_kind: SEQ_NONE.into(),
            have_seq: false,
            max_seq: 0,
            pending: HashMap::new(),
            ranges: Vec::new(),
            final_gap: 0,
            final_mis: 0,
            resets: 0,
            samples: Vec::new(),
            carry: Vec::new(),
            now: Box::new(SystemTime::now),
        }
    }
}

/// A recording source's live health. All methods are safe for concurrent use.
pub struct Source {
    inner: Mutex<Inner>,
}

impl Source {
    pub fn name(&self) -> String {
        self.inner.lock().unwrap().name.clone()
    }
    pub fn set_state(&self, st: &str) {
        self.inner.lock().unwrap().state = st.to_string();
    }
    pub fn set_format(&self, f: &str) {
        self.inner.lock().unwrap().format = f.to_string();
    }
    pub fn format(&self) -> String {
        self.inner.lock().unwrap().format.clone()
    }
    pub fn set_seq(&self, kind: &str) {
        self.inner.lock().unwrap().seq_kind = kind.to_string();
    }
    pub fn set_capture(&self, p: &str) {
        self.inner.lock().unwrap().capture = p.to_string();
    }
    pub fn rotated(&self) {
        self.inner.lock().unwrap().rotations += 1;
    }
    pub fn drop(&self, n: i64) {
        self.inner.lock().unwrap().drops += n;
    }
    pub fn problem(&self, msg: &str) {
        let mut g = self.inner.lock().unwrap();
        add_once(&mut g.problems, msg);
    }
    pub fn note(&self, msg: &str) {
        let mut g = self.inner.lock().unwrap();
        add_once(&mut g.notes, msg);
    }
    /// Count one journaled range of `n` bytes as one record.
    pub fn add_range(&self, n: i64) {
        let mut g = self.inner.lock().unwrap();
        g.records += 1;
        g.bytes += n;
        g.last_event = Some((g.now)());
    }
    /// Account bytes written to the capture: one record per line, and
    /// sequence numbers where the source has them.
    pub fn observe(&self, mut p: &[u8]) {
        if p.is_empty() {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        g.bytes += p.len() as i64;
        g.last_event = Some((g.now)());
        while !p.is_empty() {
            let Some(i) = p.iter().position(|&b| b == b'\n') else {
                if g.carry.len() + p.len() <= MAX_CARRY {
                    g.carry.extend_from_slice(p);
                } else {
                    g.carry.clear(); // an over-long line: counted, not parsed
                }
                return;
            };
            let mut line: Vec<u8> = g.carry.clone();
            line.extend_from_slice(&p[..i]);
            g.records += 1;
            if g.seq_kind != SEQ_NONE {
                if let Some(v) = parse_seq(&g.seq_kind, &line) {
                    seq_track(&mut g, v);
                }
            }
            g.carry.clear();
            p = &p[i + 1..];
        }
    }
    pub fn snapshot(&self) -> SourceStatus {
        let g = self.inner.lock().unwrap();
        let mut st = SourceStatus {
            name: g.name.clone(),
            kind: g.kind.clone(),
            input: g.input.clone(),
            format: g.format.clone(),
            state: g.state.clone(),
            capture: g.capture.clone(),
            last_event_utc: g.last_event.map(format_rfc3339).unwrap_or_default(),
            records: g.records,
            bytes: g.bytes,
            seq_kind: g.seq_kind.clone(),
            gaps: g.final_gap,
            missing_seq: g.final_mis,
            seq_resets: g.resets,
            gap_samples: g.samples.clone(),
            drops: g.drops,
            rotations: g.rotations,
            seq_max: if g.have_seq { Some(g.max_seq) } else { None },
            problems: g.problems.clone(),
            notes: g.notes.clone(),
            detect: g.detect.clone(),
        };
        for r in &g.ranges {
            if r.left > 0 {
                st.gaps += 1;
                st.missing_seq += r.left;
            }
        }
        st
    }
    /// Replace the source's live-detection accounting.
    pub fn set_detect(&self, d: crate::live_tap::DetectStatus) {
        self.inner.lock().unwrap().detect = Some(d);
    }
    pub fn set_clock(&self, now: Box<dyn Fn() -> SystemTime + Send>) {
        self.inner.lock().unwrap().now = now;
    }
    /// Restore the highest sequence number seen by a previous run so
    /// gap accounting survives `--once` invocations.
    pub fn restore_seq(&self, max_seq: u64) {
        let mut g = self.inner.lock().unwrap();
        g.have_seq = true;
        g.max_seq = max_seq;
    }
    /// The highest sequence number seen so far, if any.
    pub fn seq_max(&self) -> Option<u64> {
        let g = self.inner.lock().unwrap();
        if g.have_seq {
            Some(g.max_seq)
        } else {
            None
        }
    }
}

pub fn new_source(name: &str, kind: &str, input: &str) -> Source {
    Source {
        inner: Mutex::new(Inner {
            name: name.to_string(),
            kind: kind.to_string(),
            input: input.to_string(),
            state: "not-started".into(),
            pending: HashMap::new(),
            now: Box::new(SystemTime::now),
            ..Default::default()
        }),
    }
}

fn add_once(list: &mut Vec<String>, msg: &str) {
    if list.iter().any(|m| m == msg) || list.len() >= MAX_PROBLEMS {
        return;
    }
    list.push(msg.to_string());
}

fn seq_track(g: &mut Inner, v: u64) {
    if !g.have_seq {
        g.have_seq = true;
        g.max_seq = v;
        return;
    }
    match v.cmp(&g.max_seq) {
        std::cmp::Ordering::Equal => {}
        std::cmp::Ordering::Greater => {
            if v == g.max_seq + 1 {
                g.max_seq = v;
            } else {
                let left = v - g.max_seq - 1;
                let mut r = GapRange {
                    from: g.max_seq + 1,
                    to: v - 1,
                    left,
                };
                if left <= MAX_PENDING as u64 && g.pending.len() + left as usize <= MAX_PENDING {
                    for n in r.from..=r.to {
                        g.pending.insert(n, true);
                    }
                } else {
                    // Too large to wait for: final now.
                    g.final_gap += 1;
                    g.final_mis += left;
                    r.left = 0;
                }
                if g.samples.len() < MAX_GAP_SAMPLES {
                    g.samples.push(format!(
                        "{}: {} → {} ({} missing) at {}",
                        g.seq_kind,
                        g.max_seq,
                        v,
                        left,
                        format_rfc3339((g.now)())
                    ));
                }
                if r.left > 0 {
                    g.ranges.push(r);
                }
                g.max_seq = v;
            }
        }
        std::cmp::Ordering::Less => {
            if g.max_seq - v <= PENDING_WINDOW {
                if g.pending.remove(&v).is_some() {
                    for r in &mut g.ranges {
                        if v >= r.from && v <= r.to {
                            r.left = r.left.saturating_sub(1);
                            break;
                        }
                    }
                }
            } else {
                g.resets += 1;
                finalize(
                    &mut g.ranges,
                    &mut g.pending,
                    &mut g.final_gap,
                    &mut g.final_mis,
                    g.max_seq,
                    true,
                );
                g.max_seq = v;
            }
        }
    }
    finalize(
        &mut g.ranges,
        &mut g.pending,
        &mut g.final_gap,
        &mut g.final_mis,
        g.max_seq,
        false,
    );
}

fn finalize(
    ranges: &mut Vec<GapRange>,
    pending: &mut HashMap<u64, bool>,
    final_gap: &mut i64,
    final_mis: &mut u64,
    max_seq: u64,
    all: bool,
) {
    let mut keep = Vec::with_capacity(ranges.len());
    for r in ranges.drain(..) {
        if all || max_seq.saturating_sub(r.to) > PENDING_WINDOW {
            if r.left > 0 {
                *final_gap += 1;
                *final_mis += r.left;
            }
            if r.to - r.from < MAX_PENDING as u64 {
                for n in r.from..=r.to {
                    pending.remove(&n);
                }
            }
            continue;
        }
        keep.push(r);
    }
    *ranges = keep;
}

/// Pull the sequence number out of one raw line.
pub fn parse_seq(kind: &str, line: &[u8]) -> Option<u64> {
    match kind {
        SEQ_AUDIT_SERIAL => {
            let i = find_subslice(line, b"msg=audit(")?;
            let rest = &line[i + "msg=audit(".len()..];
            let c = rest.iter().position(|&b| b == b':')?;
            let e = rest.iter().position(|&b| b == b')')?;
            if e < c {
                return None;
            }
            digits(&rest[c + 1..e])
        }
        SEQ_ES_GLOBAL => {
            let i = find_subslice(line, br#""global_seq_num""#)?;
            let rest: Vec<u8> = line[i + "\"global_seq_num\"".len()..]
                .iter()
                .copied()
                .skip_while(|&b| b == b' ' || b == b'\t' || b == b':')
                .collect();
            let end = rest.iter().take_while(|&&b| b.is_ascii_digit()).count();
            digits(&rest[..end])
        }
        _ => None,
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn digits(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 19 || !b.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut v: u64 = 0;
    for c in b {
        v = v
            .checked_mul(10)
            .and_then(|v| v.checked_add((*c - b'0') as u64))?;
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timefmt::unix_secs;

    #[test]
    fn audit_serial_parses() {
        assert_eq!(
            parse_seq(
                SEQ_AUDIT_SERIAL,
                b"type=SYSCALL msg=audit(1700000000.123:42)"
            ),
            Some(42)
        );
        assert_eq!(parse_seq(SEQ_AUDIT_SERIAL, b"no audit here"), None);
    }

    #[test]
    fn es_global_parses() {
        assert_eq!(
            parse_seq(SEQ_ES_GLOBAL, br#"{"global_seq_num": 7, "x": 1}"#),
            Some(7)
        );
    }

    #[test]
    fn observe_counts_lines_and_gaps() {
        let s = new_source("auditd", "auditd", "/var/log/audit/audit.log");
        s.set_seq(SEQ_AUDIT_SERIAL);
        s.observe(b"type=SYSCALL msg=audit(1.0:1)\ntype=SYSCALL msg=audit(1.0:3)\n");
        let st = s.snapshot();
        assert_eq!(st.records, 2);
        assert_eq!(st.missing_seq, 1);
        assert_eq!(st.gaps, 1);
    }

    #[test]
    fn late_arrival_fills_gap() {
        let s = new_source("auditd", "auditd", "x");
        s.set_seq(SEQ_AUDIT_SERIAL);
        s.observe(b"msg=audit(1.0:1)\nmsg=audit(1.0:3)\nmsg=audit(1.0:2)\n");
        let st = s.snapshot();
        assert_eq!(st.missing_seq, 0);
        assert_eq!(st.gaps, 0);
    }

    #[test]
    fn restored_seq_spans_invocations() {
        let first = new_source("auditd", "auditd", "x");
        first.set_seq(SEQ_AUDIT_SERIAL);
        first.observe(b"msg=audit(1.0:1)\nmsg=audit(1.0:2)\n");
        let st = first.snapshot();
        assert_eq!(st.seq_max, Some(2));
        assert_eq!(st.gaps, 0);
        // A fresh Source restored from the previous run's status sees
        // serial 4 as a gap of one (serial 3 missing).
        let second = new_source("auditd", "auditd", "x");
        second.set_seq(SEQ_AUDIT_SERIAL);
        second.restore_seq(st.seq_max.unwrap());
        second.observe(b"msg=audit(1.0:4)\n");
        let st2 = second.snapshot();
        assert_eq!(st2.gaps, 1);
        assert_eq!(st2.missing_seq, 1);
        assert_eq!(st2.seq_max, Some(4));
    }

    #[test]
    fn problem_dedupes_and_bounds() {
        let s = new_source("x", "tail", "y");
        s.problem("boom");
        s.problem("boom");
        s.problem("other");
        assert_eq!(s.snapshot().problems.len(), 2);
    }

    #[test]
    fn unix_secs_roundtrip() {
        assert_eq!(
            unix_secs(SystemTime::now()),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
        );
    }
}
