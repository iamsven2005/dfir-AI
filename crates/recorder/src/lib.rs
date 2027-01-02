#![allow(clippy::type_complexity)]
//! Recorder: the black-box side of `monitor --record`.
//!
//! Port of `.reference/internal/recorder`: OS telemetry captured next to
//! the agent transcripts, tamper-evident via the hash-chained journal,
//! bounded by a retention policy, with a status file read offline.
//! Layout of the state directory (`~/.dfir-ai/monitor`):
//!
//! * `journal.jsonl` — hash-chained journal
//! * `status.json` — collection health, rewritten while running
//! * `<source>-<UTC>[-n].<ext>` — raw captures

pub mod capture;
pub mod freeze;
pub mod live_tap;
pub mod mcpconfig;
pub mod recorder;
pub mod retention;
pub mod source;
pub mod tail;

pub use capture::{capture, new_capture, Capture, CaptureRecord};
pub use freeze::dir as Dir;
pub use freeze::home as Home;
pub use freeze::open_holds as OpenHolds;
pub use freeze::write_freeze_request as WriteFreezeRequest;
pub use freeze::{
    dir, home, open_holds, write_freeze_request, FreezeDoc, FreezeRequest, FreezeSummary, Freezer,
    Holds, Incident, Segment, Trigger, FREEZE_SCHEMA, HOLDS_FILE, MAX_BUILD_ATTEMPTS,
    PHASE_COLLECTING, PHASE_POST_WINDOW, REQUEST_DIR, STATE_PENDING, STATE_SEALED,
};
pub use live_tap::{
    checkpoint_path, load_checkpoint, new_record_tap, save_checkpoint, Checkpoint, DetectStatus,
    RecordTap, ScopeCheckpoint, MAX_LIVE_LINE,
};
pub use mcpconfig::{hash_file, MCPConfigWatcher};
pub use recorder::capture_files as CaptureFiles;
pub use recorder::capture_source as CaptureSource;
pub use recorder::check_dir as CheckDir;
pub use recorder::is_capture_name as IsCaptureName;
pub use recorder::is_state_dir as IsStateDir;
pub use recorder::load_status as LoadStatus;
pub use recorder::STATUS_FILE as StatusFile;
pub use recorder::STATUS_SCHEMA as StatusSchema;
pub use recorder::{
    capture_files, capture_source, check_dir, dir as state_dir, endpoint_files, is_capture_name,
    is_state_dir, load_status, Recorder, Status, STATUS_FILE, STATUS_SCHEMA,
};
pub use retention::capture_stamp as CaptureStamp;
pub use retention::parse_retention as ParseRetention;
pub use retention::{capture_stamp, parse_retention, Pruned, Retention, RetentionState};
pub use source::{
    new_source, parse_seq, Source, SourceStatus, SEQ_AUDIT_SERIAL, SEQ_ES_GLOBAL, SEQ_NONE,
};
pub use tail::{open_tailed, Tailer, Tap};
pub use timefmt::{format_rfc3339, format_rfc3339_nano, parse_rfc3339};

/// Time helpers shared by the recorder modules.
pub mod timefmt {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    pub fn unix_secs(t: SystemTime) -> i64 {
        t.duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
        let z = z + 719_468;
        let era = if z >= 0 { z } else { z - 146_097 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        (if m <= 2 { y + 1 } else { y }, m, d)
    }

    pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
        let y_adj = if m <= 2 { y - 1 } else { y };
        let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
        let yoe = y_adj - era * 400;
        let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
        let doy = (153 * mp + 2) / 5 + d as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    pub fn format_rfc3339(t: SystemTime) -> String {
        let secs = unix_secs(t);
        let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
        let tod = secs.rem_euclid(86_400);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            y,
            m,
            d,
            tod / 3600,
            (tod % 3600) / 60,
            tod % 60
        )
    }

    pub fn format_rfc3339_nano(t: SystemTime) -> String {
        let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
        let secs = dur.as_secs() as i64;
        let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
        let tod = secs.rem_euclid(86_400);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
            y,
            m,
            d,
            tod / 3600,
            (tod % 3600) / 60,
            tod % 60,
            dur.subsec_nanos()
        )
    }

    /// `YYYYMMDDTHHMMSSZ` stamp used in capture file names.
    pub fn format_stamp(t: SystemTime) -> String {
        let secs = unix_secs(t);
        let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
        let tod = secs.rem_euclid(86_400);
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            y,
            m,
            d,
            tod / 3600,
            (tod % 3600) / 60,
            tod % 60
        )
    }

    pub fn parse_rfc3339(s: &str) -> Option<SystemTime> {
        let bytes = s.as_bytes();
        if bytes.len() < 20 {
            return None;
        }
        let num = |a: usize, b: usize| -> Option<i64> { s.get(a..b)?.parse().ok() };
        let (y, mo, d, h, mi, sec) = (
            num(0, 4)?,
            num(5, 7)?,
            num(8, 10)?,
            num(11, 13)?,
            num(14, 16)?,
            num(17, 19)?,
        );
        let mut offset = 0i64;
        let mut rest = &s[19..];
        if let Some(frac) = rest.strip_prefix('.') {
            let digits: String = frac.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                return None;
            }
            rest = &frac[digits.len()..];
        }
        if let Some(off) = rest.strip_prefix('+') {
            offset = off.get(0..2)?.parse::<i64>().ok()? * 3600
                + off.get(3..5)?.parse::<i64>().ok()? * 60;
        } else if let Some(off) = rest.strip_prefix('-') {
            offset = -(off.get(0..2)?.parse::<i64>().ok()? * 3600
                + off.get(3..5)?.parse::<i64>().ok()? * 60);
        } else if rest != "Z" && !rest.is_empty() {
            return None;
        }
        let days = days_from_civil(y, mo as u32, d as u32);
        let secs = days * 86_400 + h * 3600 + mi * 60 + sec - offset;
        UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
    }

    pub fn parse_stamp(s: &str) -> Option<SystemTime> {
        // `20060102T150405Z`
        if s.len() != 16 || !s.ends_with('Z') || s.as_bytes().get(8) != Some(&b'T') {
            return None;
        }
        let num = |a: usize, b: usize| -> Option<i64> { s.get(a..b)?.parse().ok() };
        let (y, mo, d, h, mi, sec) = (
            num(0, 4)?,
            num(4, 6)?,
            num(6, 8)?,
            num(9, 11)?,
            num(11, 13)?,
            num(13, 15)?,
        );
        let secs = days_from_civil(y, mo as u32, d as u32) * 86_400 + h * 3600 + mi * 60 + sec;
        UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
    }
}
