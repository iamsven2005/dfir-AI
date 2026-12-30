//! Endpoint telemetry: auditd, Sysmon XML, generic JSON/CSV exports,
//! Zeek, Squid, Falco, unified log, eslogger, cloud audit logs and
//! external alerts, normalized into one [`Record`] model.
//!
//! Port of `.reference/internal/endpoint` (Go). Inputs are hostile evidence:
//! bounded reads, no execution, tolerant parsing that records problems
//! instead of aborting. Times are stored as normalized RFC 3339 UTC
//! strings in [`Record::time`] (empty when the source gave none); the
//! epoch helpers below parse the shapes endpoint tools emit.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const MAX_LOG_BYTES: u64 = 2 << 30; // 2 GiB streaming bound
pub const MAX_LINE_BYTES: usize = 4 << 20;
pub const MAX_RAW_KEYS: usize = 256;
pub const MAX_RAW_BYTES: usize = 64 << 10;
pub const MAX_CONTEXT_PER_KIND: usize = 100_000;
pub const OCSF_DETECTION_FINDING: &str = "2004";

pub const KIND_PROCESS_EXIT: &str = "process-exit";
pub const KIND_REGISTRY: &str = "registry";
pub const KIND_AUTH: &str = "auth";
pub const KIND_SCHEDULED_TASK: &str = "scheduled-task";
pub const KIND_WMI: &str = "wmi";
pub const KIND_PROCESS_FORK: &str = "process-fork";
pub const KIND_PERSISTENCE: &str = "persistence";
pub const KIND_TCC: &str = "tcc";
pub const KIND_AV: &str = "av";
pub const KIND_IPC: &str = "ipc";
pub const KIND_SIGNAL: &str = "signal";
pub const KIND_LOG: &str = "log";
pub const KIND_PROCESS_IMAGE: &str = "process-image";
pub const KIND_EXTERNAL_ALERT: &str = "external-alert";
pub const KIND_IDENTITY: &str = "identity";
pub const KIND_SPAN: &str = "span";

#[derive(Debug, Error)]
pub enum EndpointError {
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unknown endpoint format {0:?}")]
    UnknownFormat(String),
    #[error("{path} exceeds {bound}-byte bound")]
    TooLarge { path: String, bound: u64 },
    #[error("cannot determine endpoint log format; pass --format auditd|sysmon-xml|evtx|jsonl|csv|cloud-audit|zeek|squid|falco|unifiedlog|eslogger|pcap|tetragon|k8s-audit|m365-ual|plaso|external-alert-v1")]
    CannotDetermine,
    #[error("unsupported format {format}: {detail}")]
    Unsupported { format: String, detail: String },
    #[error("{0}")]
    Message(String),
}

impl From<EndpointError> for std::io::Error {
    fn from(e: EndpointError) -> Self {
        std::io::Error::other(e.to_string())
    }
}

/// Adapter format. Serializes to the Go `Format` string values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Format {
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "auditd")]
    Auditd,
    #[serde(rename = "sysmon-xml")]
    Sysmon,
    #[serde(rename = "jsonl")]
    Jsonl,
    #[serde(rename = "csv")]
    Csv,
    #[serde(rename = "cloud-audit")]
    Cloud,
    #[serde(rename = "evtx")]
    Evtx,
    #[serde(rename = "zeek")]
    Zeek,
    #[serde(rename = "squid")]
    Squid,
    #[serde(rename = "falco")]
    Falco,
    #[serde(rename = "unifiedlog")]
    UnifiedLog,
    #[serde(rename = "eslogger")]
    Eslogger,
    #[serde(rename = "pcap")]
    Pcap,
    #[serde(rename = "tetragon")]
    Tetragon,
    #[serde(rename = "k8s-audit")]
    K8s,
    #[serde(rename = "m365-ual")]
    M365,
    #[serde(rename = "plaso")]
    Plaso,
    #[serde(rename = "external-alert-v1")]
    ExternalAlertV1,
}

impl Format {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Auditd => "auditd",
            Self::Sysmon => "sysmon-xml",
            Self::Jsonl => "jsonl",
            Self::Csv => "csv",
            Self::Cloud => "cloud-audit",
            Self::Evtx => "evtx",
            Self::Zeek => "zeek",
            Self::Squid => "squid",
            Self::Falco => "falco",
            Self::UnifiedLog => "unifiedlog",
            Self::Eslogger => "eslogger",
            Self::Pcap => "pcap",
            Self::Tetragon => "tetragon",
            Self::K8s => "k8s-audit",
            Self::M365 => "m365-ual",
            Self::Plaso => "plaso",
            Self::ExternalAlertV1 => "external-alert-v1",
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Format {
    type Err = EndpointError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "auditd" => Ok(Self::Auditd),
            "sysmon-xml" => Ok(Self::Sysmon),
            "jsonl" => Ok(Self::Jsonl),
            "csv" => Ok(Self::Csv),
            "cloud-audit" => Ok(Self::Cloud),
            "evtx" => Ok(Self::Evtx),
            "zeek" => Ok(Self::Zeek),
            "squid" => Ok(Self::Squid),
            "falco" => Ok(Self::Falco),
            "unifiedlog" => Ok(Self::UnifiedLog),
            "eslogger" => Ok(Self::Eslogger),
            "pcap" => Ok(Self::Pcap),
            "tetragon" => Ok(Self::Tetragon),
            "k8s-audit" => Ok(Self::K8s),
            "m365-ual" => Ok(Self::M365),
            "plaso" => Ok(Self::Plaso),
            "external-alert-v1" => Ok(Self::ExternalAlertV1),
            other => Err(EndpointError::UnknownFormat(other.to_string())),
        }
    }
}

pub fn parse_format(s: &str) -> Option<Format> {
    Format::from_str(s).ok()
}

// ---------------------------------------------------------------------------
// Record
// ---------------------------------------------------------------------------

/// One endpoint observation. Mirrors the Go `Record`; `time` is a
/// normalized RFC 3339 UTC string (empty when unknown). In-memory-only
/// fields (`origin`, `raw`, `raw_truncated`, `lineage`, `alert_sha256`)
/// are never serialized, as in Go.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Record {
    #[serde(default)]
    pub time: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pid: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ppid: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exe: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cmdline: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_exe: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dest_ip: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dest_port: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dest_host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file_op: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub answers: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operation: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resource: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub failed: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub details: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subject_user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub logon_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub container_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub container_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub container_image: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pod: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub k8s_namespace: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub pid_ns: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub mnt_ns: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub net_ns: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exec_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_exec_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub caps: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tty: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub priv_from: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub priv_to: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detection: String,
    #[serde(default)]
    pub source: String,
    #[serde(default, rename = "ref")]
    pub ref_: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub orig_ppid: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub resp_pid: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub audit_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signing_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub team_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cdhash: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub platform_binary: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub euid: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub proc_session: i64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub seq: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub seq_domain: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub global_seq: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(skip)]
    pub origin: PathBuf,
    #[serde(skip)]
    pub raw: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    pub raw_truncated: usize,
    #[serde(skip)]
    pub lineage: String,
    #[serde(skip)]
    pub alert_sha256: String,
    #[serde(skip)]
    raw_bytes: usize,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}

impl Record {
    /// Append values under `key`, honoring the per-record caps.
    pub fn set_raw(&mut self, key: &str, vals: &[&str]) {
        for v in vals {
            let known = self.raw.contains_key(key);
            if (!known && self.raw.len() >= MAX_RAW_KEYS)
                || self.raw_bytes + key.len() + v.len() > MAX_RAW_BYTES
            {
                self.raw_truncated += 1;
                continue;
            }
            self.raw
                .entry(key.to_string())
                .or_default()
                .push((*v).to_string());
            self.raw_bytes += key.len() + v.len();
        }
    }

    /// The record without its Raw view, for comparing normalized mappings.
    pub fn without_raw(&self) -> Record {
        let mut r = self.clone();
        r.raw.clear();
        r.raw_truncated = 0;
        r.raw_bytes = 0;
        r
    }
}

pub fn is_external_alert(r: &Record) -> bool {
    r.kind == KIND_EXTERNAL_ALERT
}

/// Bounds for a YARA tree scan (see `yaranative.go` in Go). Zero means default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraLimits {
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub label: String,
}

impl Default for YaraLimits {
    fn default() -> Self {
        Self {
            max_entries: 500_000,
            max_file_bytes: 512 << 20,
            label: String::new(),
        }
    }
}

impl YaraLimits {
    pub fn resolved(&self) -> (usize, u64) {
        (
            if self.max_entries == 0 {
                500_000
            } else {
                self.max_entries
            },
            if self.max_file_bytes == 0 {
                512 << 20
            } else {
                self.max_file_bytes
            },
        )
    }
}

// ---------------------------------------------------------------------------
// Time parsing / formatting (no chrono dependency)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedTime {
    pub epoch: i64,
    pub nanos: u32,
}

impl ParsedTime {
    pub fn normalized(&self) -> String {
        format_epoch(self.epoch, self.nanos)
    }
    pub fn key(&self) -> (i64, u32) {
        (self.epoch, self.nanos)
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn format_epoch(epoch: i64, nanos: u32) -> String {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let mut out = format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}");
    if nanos != 0 {
        let mut frac = format!("{nanos:09}");
        while frac.ends_with('0') {
            frac.pop();
        }
        out.push('.');
        out.push_str(&frac);
    }
    out.push('Z');
    out
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn month_num(name: &str) -> Option<u32> {
    Some(match name {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

fn parse_frac(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut digits = s.to_string();
    while digits.len() < 9 {
        digits.push('0');
    }
    digits.truncate(9);
    digits.parse().ok()
}

/// Parse `HH:MM:SS[.frac]` plus an optional offset suffix.
/// Returns (epoch, nanos) in UTC.
fn parse_hms_offset(hms: &str) -> Option<(i64, u32)> {
    let (hms, offset_secs) = split_offset(hms)?;
    let (time_part, frac) = match hms.split_once('.') {
        Some((t, f)) => (t, parse_frac(f)?),
        None => (hms, 0),
    };
    let mut it = time_part.split(':');
    let h: u32 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let s: u32 = it.next()?.parse().ok()?;
    if it.next().is_some() || h > 23 || m > 59 || s > 60 {
        return None;
    }
    let epoch = h as i64 * 3600 + m as i64 * 60 + s as i64 - offset_secs;
    Some((epoch, frac))
}

fn split_offset(s: &str) -> Option<(&str, i64)> {
    // Z / z suffix
    if let Some(t) = s.strip_suffix(['Z', 'z']) {
        return Some((t, 0));
    }
    // Find last + or - that is not at position 0 (date part handled elsewhere)
    if let Some(idx) = s.rfind(['+', '-']) {
        if idx > 0 {
            let (t, off) = s.split_at(idx);
            let sign = if off.starts_with('+') { 1i64 } else { -1i64 };
            let digits = &off[1..];
            let (oh, om) = if digits.len() == 4 {
                (
                    digits[..2].parse::<i64>().ok()?,
                    digits[2..].parse::<i64>().ok()?,
                )
            } else if digits.len() == 2 {
                (digits.parse::<i64>().ok()?, 0)
            } else if digits.len() == 5 && digits.as_bytes().get(2) == Some(&b':') {
                (
                    digits[..2].parse::<i64>().ok()?,
                    digits[3..].parse::<i64>().ok()?,
                )
            } else {
                return None;
            };
            if oh > 23 || om > 59 {
                return None;
            }
            return Some((t, sign * (oh * 3600 + om * 60)));
        }
    }
    Some((s, 0))
}

fn make_time(y: i64, mo: u32, d: u32, epoch_of_day: i64, nanos: u32) -> Option<ParsedTime> {
    if !(1..=12).contains(&mo) || d == 0 || d > days_in_month(y, mo) {
        return None;
    }
    let epoch = days_from_civil(y, mo, d) * 86_400 + epoch_of_day;
    Some(ParsedTime { epoch, nanos })
}

/// Parse a timestamp in the shapes endpoint tools emit. `year_ref` is the
/// year used for year-less syslog timestamps (file mtime in Go).
pub fn parse_time_with_year(s: &str, year_ref: Option<i64>) -> Option<ParsedTime> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    // Numeric epoch (seconds / ms / us / ns), parsed as integers so the
    // fractional part stays exact.
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'+'))
        && s.matches('.').count() <= 1
    {
        let (int_part, frac) = match s.split_once('.') {
            Some((i, f)) => (i, f),
            None => (s, ""),
        };
        if let Ok(int_val) = int_part.parse::<i64>() {
            let digits = int_part.trim_start_matches(['-', '+']).len();
            if digits >= 19 {
                return Some(ParsedTime {
                    epoch: int_val.div_euclid(1_000_000_000),
                    nanos: (int_val.rem_euclid(1_000_000_000)) as u32,
                });
            }
            if digits >= 15 {
                return Some(ParsedTime {
                    epoch: int_val.div_euclid(1_000_000),
                    nanos: ((int_val.rem_euclid(1_000_000)) * 1000) as u32,
                });
            }
            if digits >= 12 {
                return Some(ParsedTime {
                    epoch: int_val.div_euclid(1000),
                    nanos: ((int_val.rem_euclid(1000)) * 1_000_000) as u32,
                });
            }
            if int_val > 1_000_000_000 {
                let mut frac9 = frac.to_string();
                frac9.truncate(9);
                while frac9.len() < 9 {
                    frac9.push('0');
                }
                let nanos: u32 = frac9.parse().unwrap_or(0);
                return Some(ParsedTime {
                    epoch: int_val,
                    nanos,
                });
            }
        }
    }
    if let Some(pt) = parse_slash_month(s) {
        return Some(pt);
    }
    if let Some(pt) = parse_dash_month(s) {
        return Some(pt);
    }
    // Date + time separated by 'T' or space.
    let (date_part, time_part) = if let Some((d, t)) = s.split_once('T') {
        (d, t)
    } else if let Some((d, t)) = s.split_once(' ') {
        // Only treat as date+time when the date looks like YYYY-... or
        // YYYY/... or MM/DD/YYYY; otherwise fall through to syslog.
        if d.len() == 10
            && (d.as_bytes().get(4) == Some(&b'-')
                || d.as_bytes().get(4) == Some(&b'/')
                || d.as_bytes().get(2) == Some(&b'/'))
        {
            (d, t)
        } else {
            return parse_syslog(s, year_ref);
        }
    } else {
        return None;
    };
    let (y, mo, d) = parse_date_part(date_part)?;
    let (tod, nanos) = parse_hms_offset(time_part)?;
    make_time(y, mo, d, tod, nanos)
}

fn parse_slash_month(s: &str) -> Option<ParsedTime> {
    // 25/Oct/2026:10:00:00 +0000
    let (date, rest) = s.split_once(':')?;
    let mut it = date.split('/');
    let d: u32 = it.next()?.parse().ok()?;
    let mo = month_num(it.next()?)?;
    let y: i64 = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    let rest = rest.trim_start();
    let (time_part, off) = rest.split_once(' ')?;
    let (tod, nanos) = parse_hms_offset(time_part)?;
    let (oh, om) = if off.len() == 5 {
        (off[..3].parse::<i64>().ok()?, off[3..].parse::<i64>().ok()?)
    } else {
        return None;
    };
    let sign = if off.starts_with('+') { 1i64 } else { -1i64 };
    let epoch_of_day = tod - sign * (oh * 3600 + om * 60);
    make_time(y, mo, d, epoch_of_day, nanos)
}

fn parse_dash_month(s: &str) -> Option<ParsedTime> {
    // 02-Jan-2006 15:04:05[.frac]
    let (date, time_part) = s.split_once(' ')?;
    let mut it = date.split('-');
    let d: u32 = it.next()?.parse().ok()?;
    let mo = month_num(it.next()?)?;
    let y: i64 = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    let (tod, nanos) = parse_hms_offset(time_part)?;
    make_time(y, mo, d, tod, nanos)
}

fn parse_date_part(s: &str) -> Option<(i64, u32, u32)> {
    if s.len() == 10 && s.as_bytes().get(4) == Some(&b'-') {
        let y: i64 = s[..4].parse().ok()?;
        let mo: u32 = s[5..7].parse().ok()?;
        let d: u32 = s[8..10].parse().ok()?;
        return Some((y, mo, d));
    }
    if s.len() == 10 && s.as_bytes().get(4) == Some(&b'/') {
        let y: i64 = s[..4].parse().ok()?;
        let mo: u32 = s[5..7].parse().ok()?;
        let d: u32 = s[8..10].parse().ok()?;
        return Some((y, mo, d));
    }
    if s.len() == 10 && s.as_bytes().get(2) == Some(&b'/') {
        let mo: u32 = s[..2].parse().ok()?;
        let d: u32 = s[3..5].parse().ok()?;
        let y: i64 = s[6..10].parse().ok()?;
        return Some((y, mo, d));
    }
    None
}

fn parse_syslog(s: &str, year_ref: Option<i64>) -> Option<ParsedTime> {
    // "Oct 25 10:00:05" or "Oct  5 10:00:05" (extra space before day).
    let mut parts = s.split_whitespace();
    let mon = parts.next()?;
    let mo = month_num(mon)?;
    let d: u32 = parts.next()?.parse().ok()?;
    let time_part = parts.next()?;
    let (tod, nanos) = parse_hms_offset(time_part)?;
    let year = year_ref.unwrap_or_else(current_year);
    let mut pt = make_time(year, mo, d, tod, nanos)?;
    if let Some(ref_epoch) = year_ref {
        // A December line in a file written in January belongs to last year.
        if pt.epoch > ref_epoch + 48 * 3600 {
            pt = make_time(year - 1, mo, d, tod, nanos)?;
        }
    }
    Some(pt)
}

fn current_year() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    civil_from_days(secs.div_euclid(86_400)).0
}

pub fn parse_time(s: &str) -> Option<ParsedTime> {
    parse_time_with_year(s, None)
}

fn epoch_millis(s: &str) -> Option<ParsedTime> {
    if let Ok(ms) = s.trim().parse::<i64>() {
        if ms > 0 {
            return Some(ParsedTime {
                epoch: ms.div_euclid(1000),
                nanos: ((ms.rem_euclid(1000)) * 1_000_000) as u32,
            });
        }
    }
    parse_time(s)
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

pub fn first_non_empty(vals: &[&str]) -> String {
    for v in vals {
        if !v.is_empty() {
            return (*v).to_string();
        }
    }
    String::new()
}

pub fn first_of(vals: &[&str]) -> String {
    first_non_empty(vals)
}

pub fn trim_text(s: &str, n: usize) -> String {
    if s.len() > n {
        s[..n].to_string()
    } else {
        s.to_string()
    }
}

/// Clip at `n` bytes on a char boundary, appending an ellipsis (Go `clip`).
pub fn clip(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut cut = n;
    while cut > 0 && cut < s.len() && s.as_bytes()[cut] & 0xC0 == 0x80 {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

pub fn base_name(p: &str) -> String {
    match p.rfind(['/', '\\']) {
        Some(i) => p[i + 1..].to_string(),
        None => p.to_string(),
    }
}

pub fn norm_name(s: &str) -> String {
    s.trim().trim_end_matches('.').to_lowercase()
}

pub fn first_field(s: &str) -> String {
    s.split_whitespace().next().unwrap_or("").to_string()
}

pub fn dash(s: &str) -> String {
    if s == "-" {
        String::new()
    } else {
        s.to_string()
    }
}

/// Split a host:port / URL authority. Returns (host, port, path).
pub fn host_of_url(u: &str) -> (String, i64, String) {
    let mut rest = u;
    if let Some(i) = rest.find("://") {
        rest = &rest[i + 3..];
    }
    let mut path = String::new();
    if let Some(i) = rest.find(['/', '?', '#']) {
        path = rest[i..].to_string();
        rest = &rest[..i];
    }
    if let Some(i) = rest.rfind('@') {
        rest = &rest[i + 1..];
    }
    let host = rest;
    if let Some(stripped) = host.strip_prefix('[') {
        if let Some(j) = stripped.find(']') {
            let mut port = 0i64;
            if stripped[j + 1..].starts_with(':') {
                port = stripped[j + 2..].parse().unwrap_or(0);
            }
            return (stripped[..j].to_lowercase(), port, path);
        }
    }
    if host.matches(':').count() == 1 {
        if let Some((h, p)) = host.rsplit_once(':') {
            if let Ok(port) = p.parse::<i64>() {
                return (h.to_lowercase(), port, path);
            }
        }
    }
    (host.to_lowercase(), 0, path)
}

pub fn split_host_port(s: &str) -> (String, i64) {
    let s = s.trim();
    if let Some(i) = s.rfind(':') {
        if i > 0 {
            return (
                s[..i].trim_matches(['[', ']']).to_string(),
                s[i + 1..].parse().unwrap_or(0),
            );
        }
    }
    (s.trim_matches(['[', ']', ' ']).to_string(), 0)
}

pub fn unescape_log(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'x' if i + 3 < bytes.len() => {
                    if let Ok(v) = u8::from_str_radix(&s[i + 2..i + 4], 16) {
                        out.push(v as char);
                        i += 4;
                        continue;
                    }
                }
                b'"' | b'\\' => {
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let digest = h.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn file_sha256<P: AsRef<Path>>(path: P) -> Result<String, EndpointError> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Lineage key of one source line: `sha256:` + SHA-256 of the trimmed line.
pub fn lineage_of(line: &str) -> String {
    let t = line.trim();
    if t.is_empty() {
        return String::new();
    }
    format!("sha256:{}", sha256_hex(t.as_bytes()))
}

/// Give each line-referenced record the lineage key of its source line.
pub fn assign_lineage(records: &mut [Record]) {
    let mut origins: HashSet<PathBuf> = HashSet::new();
    let mut want = false;
    for r in records.iter() {
        origins.insert(r.origin.clone());
        want = want || (is_external_alert(r) && !r.lineage.is_empty());
    }
    if !want || origins.len() < 2 {
        return;
    }
    // origin -> line number -> record indexes
    let mut by_origin: HashMap<PathBuf, HashMap<usize, Vec<usize>>> = HashMap::new();
    for (i, r) in records.iter().enumerate() {
        if is_external_alert(r) || !r.lineage.is_empty() || r.origin.as_os_str().is_empty() {
            continue;
        }
        let Some(j) = r.ref_.rfind(':') else { continue };
        if r.ref_[..j] != base_name(r.origin.to_str().unwrap_or("")) {
            continue;
        }
        let Ok(n) = r.ref_[j + 1..].parse::<usize>() else {
            continue;
        };
        if n == 0 {
            continue;
        }
        by_origin
            .entry(r.origin.clone())
            .or_default()
            .entry(n)
            .or_default()
            .push(i);
    }
    for (origin, lines) in by_origin {
        if let Ok(content) = std::fs::read_to_string(&origin) {
            for (n, line) in content.lines().enumerate() {
                let n = n + 1;
                if let Some(idxs) = lines.get(&n) {
                    for &i in idxs {
                        records[i].lineage = lineage_of(line.trim_end_matches('\r'));
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// JSON value helpers
// ---------------------------------------------------------------------------

pub fn dig_value<'a>(v: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut cur = v;
    for part in path.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

pub fn any_str(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f.fract() == 0.0 && f.abs() < 9.007e15 {
                    format!("{}", f as i64)
                } else {
                    format!("{f}")
                }
            } else {
                n.to_string()
            }
        }
        serde_json::Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

pub fn leaf(v: &serde_json::Value, path: &str) -> String {
    dig_value(v, path).map(any_str).unwrap_or_default()
}

pub fn num_value(v: Option<&serde_json::Value>) -> i64 {
    match v {
        Some(serde_json::Value::Number(n)) => n
            .as_i64()
            .unwrap_or_else(|| n.as_f64().map(|f| f as i64).unwrap_or(0)),
        Some(serde_json::Value::String(s)) => {
            let mut end = 0;
            for (i, c) in s.char_indices() {
                if c.is_ascii_digit() || (i == 0 && (c == '-' || c == '+')) {
                    end = i + c.len_utf8();
                } else if i > 0 {
                    break;
                }
            }
            s[..end].parse().unwrap_or(0)
        }
        _ => 0,
    }
}

pub fn unum_value(v: Option<&serde_json::Value>) -> u64 {
    match v {
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .unwrap_or_else(|| n.as_f64().map(|f| f as u64).unwrap_or(0)),
        Some(serde_json::Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

pub fn flatten_json(v: &serde_json::Value, prefix: &str, out: &mut BTreeMap<String, String>) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_json(val, &key, out);
            }
        }
        serde_json::Value::Array(_) => {
            if !prefix.is_empty() {
                out.insert(
                    prefix.to_string(),
                    serde_json::to_string(v).unwrap_or_default(),
                );
            }
        }
        serde_json::Value::Null => {}
        _ => {
            if !prefix.is_empty() {
                out.insert(prefix.to_string(), any_str(v));
            }
        }
    }
}

fn py_float(f: f64) -> String {
    if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e16 {
        format!("{}", f as i64)
    } else {
        format!("{f}")
    }
}

fn py_repr(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Object(map) => {
            let mut parts = Vec::new();
            for (k, val) in map {
                parts.push(format!("{}: {}", py_str_repr(k), py_repr(val)));
            }
            format!("{{{}}}", parts.join(", "))
        }
        serde_json::Value::Array(arr) => {
            format!(
                "[{}]",
                arr.iter().map(py_repr).collect::<Vec<_>>().join(", ")
            )
        }
        serde_json::Value::String(s) => py_str_repr(s),
        serde_json::Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                py_float(f)
            } else {
                n.to_string()
            }
        }
        serde_json::Value::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        serde_json::Value::Null => "None".to_string(),
    }
}

fn py_str_repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(q);
    for c in s.chars() {
        match c {
            _ if c == q || c == '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c if !c.is_alphanumeric()
                && (c as u32) < 0x80
                && !matches!(c, ' ' | '_' | '-' | '.' | '/' | ':' | '@' | '#') =>
            {
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out.push(q);
    out
}

fn raw_json(r: &mut Record, prefix: &str, v: &serde_json::Value) {
    raw_walk(r, prefix, v, 0);
}

fn raw_walk(r: &mut Record, prefix: &str, v: &serde_json::Value, depth: usize) {
    if depth > 32 {
        r.raw_truncated += 1;
        return;
    }
    match v {
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                raw_walk(r, &key, val, depth + 1);
            }
        }
        serde_json::Value::Array(arr) => {
            for e in arr {
                if e.is_object() || e.is_array() {
                    r.set_raw(prefix, &[&py_repr(e)]);
                }
                raw_walk(r, prefix, e, depth + 1);
            }
        }
        serde_json::Value::Null => {}
        _ => {
            if !prefix.is_empty() {
                r.set_raw(prefix, &[&any_str(v)]);
            }
        }
    }
}

fn raw_map(r: &mut Record, m: &BTreeMap<String, String>) {
    for (k, v) in m {
        if !v.is_empty() {
            r.set_raw(k, &[v.as_str()]);
        }
    }
}

fn alias(r: &mut Record, key: &str, val: &str) {
    if !val.is_empty() {
        r.set_raw(key, &[val]);
    }
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SeqGap {
    #[serde(rename = "after_seq")]
    pub after: u64,
    #[serde(rename = "before_seq")]
    pub before: u64,
    pub missing: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub restart: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SeqDomainHealth {
    pub domain: String,
    #[serde(default)]
    pub events: usize,
    #[serde(default)]
    pub first_seq: u64,
    #[serde(default)]
    pub last_seq: u64,
    #[serde(default)]
    pub gaps: usize,
    #[serde(default)]
    pub missing: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gap_ranges: Vec<SeqGap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub overflow: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DropSignal {
    pub signal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ref_: String,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SourceHealth {
    #[serde(skip)]
    pub origin: PathBuf,
    #[serde(default)]
    pub file: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub format: String,
    #[serde(default)]
    pub records: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub kinds: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<SeqDomainHealth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drops: Vec<DropSignal>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub drops_omitted: usize,
    #[serde(default)]
    pub gaps: usize,
    #[serde(default)]
    pub verdict: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

impl SourceHealth {
    pub fn sequenced(&self, kind: &str) -> bool {
        self.domains.iter().any(|d| {
            d.events > 0 && !d.overflow && (d.kinds.is_empty() || d.kinds.iter().any(|k| k == kind))
        })
    }
}

#[derive(Debug, Clone)]
struct SeqRun {
    lo: u64,
    hi: u64,
    lo_epoch: i64,
    lo_nanos: u32,
    hi_epoch: i64,
    hi_nanos: u32,
}

#[derive(Debug, Clone, Default)]
struct SeqDomain {
    sortable: bool,
    runs: Vec<SeqRun>,
    events: usize,
    overflow: bool,
    kinds: BTreeSet<String>,
}

#[derive(Debug, Default)]
struct SeqTracker {
    domains: HashMap<String, SeqDomain>,
    order: Vec<String>,
}

const MAX_SEQ_RUNS: usize = 1 << 16;
const MAX_SEQ_DOMAINS: usize = 1024;
const MAX_GAP_RANGES: usize = 50;
const MAX_DROP_SIGNALS: usize = 200;
const SEQ_DOMAIN_GLOBAL: &str = "/global";

// ---------------------------------------------------------------------------
// LoadResult
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct LoadResult {
    pub format: Format,
    pub records: Vec<Record>,
    pub skipped: usize,
    pub problems: Vec<String>,
    pub notices: Vec<String>,
    pub context_dropped: BTreeMap<String, usize>,
    pub unsupported: BTreeMap<String, usize>,
    pub health: Option<SourceHealth>,
    seqs: Option<SeqTracker>,
    drops: Vec<DropSignal>,
    drops_omitted: usize,
    hash_docs: bool,
    doc_sha: String,
    ctx_kept: BTreeMap<String, usize>,
    ctx_noted: HashSet<String>,
}

impl Default for LoadResult {
    fn default() -> Self {
        Self {
            format: Format::Auto,
            records: Vec::new(),
            skipped: 0,
            problems: Vec::new(),
            notices: Vec::new(),
            context_dropped: BTreeMap::new(),
            unsupported: BTreeMap::new(),
            health: None,
            seqs: None,
            drops: Vec::new(),
            drops_omitted: 0,
            hash_docs: false,
            doc_sha: String::new(),
            ctx_kept: BTreeMap::new(),
            ctx_noted: HashSet::new(),
        }
    }
}

impl LoadResult {
    pub fn problem(&mut self, msg: String) {
        self.skipped += 1;
        if self.problems.len() < 5 {
            self.problems.push(msg);
        }
    }

    pub fn note(&mut self, msg: String) {
        if self.problems.len() < 10 {
            self.problems.push(msg);
        }
    }

    pub fn notice(&mut self, msg: String) {
        if self.notices.len() < 50 {
            self.notices.push(msg);
        }
    }

    pub fn ignore(&mut self) {
        self.skipped += 1;
    }

    pub fn seq_observe(&mut self, domain: &str, n: u64, time: &str, sortable: bool) {
        if domain.is_empty() {
            return;
        }
        let pt = parse_time(time);
        let (epoch, nanos) = pt.map(|p| (p.epoch, p.nanos)).unwrap_or((0, 0));
        let tracker = self.seqs.get_or_insert_with(SeqTracker::default);
        if !tracker.domains.contains_key(domain) {
            if tracker.domains.len() >= MAX_SEQ_DOMAINS {
                return;
            }
            tracker.domains.insert(
                domain.to_string(),
                SeqDomain {
                    sortable,
                    ..Default::default()
                },
            );
            tracker.order.push(domain.to_string());
        }
        let d = tracker.domains.get_mut(domain).unwrap();
        d.events += 1;
        if d.overflow {
            return;
        }
        if let Some(last) = d.runs.last_mut() {
            if n == last.hi + 1 {
                last.hi = n;
                last.hi_epoch = epoch;
                last.hi_nanos = nanos;
                return;
            }
            if n == last.hi {
                return;
            }
        }
        if d.runs.len() >= MAX_SEQ_RUNS {
            d.overflow = true;
            return;
        }
        d.runs.push(SeqRun {
            lo: n,
            hi: n,
            lo_epoch: epoch,
            lo_nanos: nanos,
            hi_epoch: epoch,
            hi_nanos: nanos,
        });
    }

    pub fn seq_kind(&mut self, domain: &str, kind: &str) {
        if let Some(d) = self.seqs.as_mut().and_then(|t| t.domains.get_mut(domain)) {
            d.kinds.insert(kind.to_string());
        }
    }

    pub fn drop_signal(&mut self, d: DropSignal) {
        if self.drops.len() >= MAX_DROP_SIGNALS {
            self.drops_omitted += 1;
            return;
        }
        self.drops.push(d);
    }

    fn keep_context(&mut self, bucket: &str) -> bool {
        let kept = self.ctx_kept.entry(bucket.to_string()).or_insert(0);
        if *kept < MAX_CONTEXT_PER_KIND {
            *kept += 1;
            return true;
        }
        *self.context_dropped.entry(bucket.to_string()).or_insert(0) += 1;
        if self.ctx_noted.insert(bucket.to_string()) {
            self.note(format!(
                "windows event log: more than {MAX_CONTEXT_PER_KIND} {bucket} record(s) in one file; later ones counted as skipped, not kept: {bucket} coverage is INCOMPLETE (records the Windows rules act on are always kept)"
            ));
        }
        self.skipped += 1;
        false
    }

    fn health(&mut self, path: &Path) -> SourceHealth {
        let mut h = SourceHealth {
            origin: path.to_path_buf(),
            file: base_name(&path.to_string_lossy()),
            format: self.format.as_str().to_string(),
            ..Default::default()
        };
        if self.seqs.is_none() {
            self.fill_seq_from_records();
        }
        if let Some(tracker) = &self.seqs {
            for name in &tracker.order {
                if let Some(d) = tracker.domains.get(name) {
                    h.domains.push(analyze_domain(name, d));
                }
            }
        }
        h.drops = self.drops.clone();
        h.drops_omitted = self.drops_omitted;
        for (k, count) in &self.context_dropped {
            let kind = k.split('/').next().unwrap_or(k).to_string();
            h.drops.push(DropSignal {
                signal: "context-bound".to_string(),
                count: *count,
                kinds: vec![kind],
                detail: format!("{count} {k} record(s) past the per-file bound were not kept: coverage of that kind is incomplete"),
                ..Default::default()
            });
        }
        finish_health(&mut h, &self.records);
        h
    }

    fn fill_seq_from_records(&mut self) {
        let records: Vec<(String, String, u64, String)> = self
            .records
            .iter()
            .filter(|r| r.seq != 0 && !r.seq_domain.is_empty())
            .map(|r| (r.seq_domain.clone(), r.time.clone(), r.seq, r.kind.clone()))
            .collect();
        for (domain, time, seq, kind) in records {
            self.seq_observe(&domain, seq, &time, domain.starts_with("evtx/"));
            self.seq_kind(&domain, &kind);
        }
        let globals: Vec<(String, String, u64)> = self
            .records
            .iter()
            .filter(|r| r.global_seq != 0)
            .map(|r| {
                (
                    format!("{}{SEQ_DOMAIN_GLOBAL}", r.source),
                    r.time.clone(),
                    r.global_seq,
                )
            })
            .collect();
        for (domain, time, seq) in globals {
            self.seq_observe(&domain, seq, &time, false);
        }
    }
}

fn analyze_domain(name: &str, d: &SeqDomain) -> SeqDomainHealth {
    let mut h = SeqDomainHealth {
        domain: name.to_string(),
        events: d.events,
        overflow: d.overflow,
        kinds: d.kinds.iter().cloned().collect(),
        ..Default::default()
    };
    if d.runs.is_empty() {
        return h;
    }
    let mut runs = d.runs.clone();
    if d.sortable {
        runs.sort_by_key(|r| r.lo);
    }
    h.first_seq = runs[0].lo;
    h.last_seq = runs[0].hi;
    h.first = Some(format_epoch(runs[0].lo_epoch, runs[0].lo_nanos));
    h.last = Some(format_epoch(runs[0].hi_epoch, runs[0].hi_nanos));
    let mut prev = runs[0].clone();
    for cur in &runs[1..] {
        if cur.hi > h.last_seq {
            h.last_seq = cur.hi;
        }
        if cur.lo < h.first_seq {
            h.first_seq = cur.lo;
        }
        let cur_first = format_epoch(cur.lo_epoch, cur.lo_nanos);
        let cur_last = format_epoch(cur.hi_epoch, cur.hi_nanos);
        if h.first.as_deref().is_none_or(|f| cur_first.as_str() < f) {
            h.first = Some(cur_first);
        }
        if cur_last > h.last.clone().unwrap_or_default() {
            h.last = Some(cur_last);
        }
        let gap: Option<SeqGap> = if cur.lo > prev.hi + 1 {
            Some(SeqGap {
                after: prev.hi,
                before: cur.lo,
                missing: cur.lo - prev.hi - 1,
                start: Some(format_epoch(prev.hi_epoch, prev.hi_nanos)),
                end: Some(format_epoch(cur.lo_epoch, cur.lo_nanos)),
                restart: false,
            })
        } else if d.sortable {
            if cur.hi > prev.hi {
                prev = cur.clone();
            }
            continue;
        } else {
            Some(SeqGap {
                after: prev.hi,
                before: cur.lo,
                start: Some(format_epoch(prev.hi_epoch, prev.hi_nanos)),
                end: Some(format_epoch(cur.lo_epoch, cur.lo_nanos)),
                restart: true,
                ..Default::default()
            })
        };
        if let Some(mut g) = gap {
            if let (Some(s), Some(e)) = (&g.start, &g.end) {
                if e < s {
                    g.start = None;
                    g.end = None;
                }
            }
            h.gaps += 1;
            h.missing += g.missing;
            if h.gap_ranges.len() < MAX_GAP_RANGES {
                h.gap_ranges.push(g);
            }
        }
        prev = cur.clone();
    }
    h
}

fn finish_health(h: &mut SourceHealth, recs: &[Record]) {
    h.records = recs.len();
    let mut hosts: HashSet<String> = HashSet::new();
    for rec in recs {
        let Some(pt) = parse_time(&rec.time) else {
            continue;
        };
        let norm = pt.normalized();
        if h.first.as_deref().is_none_or(|f| norm.as_str() < f) {
            h.first = Some(norm.clone());
        }
        if norm > h.last.clone().unwrap_or_default() {
            h.last = Some(norm);
        }
        *h.kinds.entry(rec.kind.clone()).or_insert(0) += 1;
        if !rec.host.is_empty() && hosts.len() < 64 {
            hosts.insert(rec.host.clone());
        }
        if rec.kind == "log-clear" {
            if h.drops.len() < MAX_DROP_SIGNALS {
                h.drops.push(DropSignal {
                    signal: "log-clear".to_string(),
                    end: Some(pt.normalized()),
                    ref_: rec.ref_.clone(),
                    detail: "event log cleared: records before this time were deleted".to_string(),
                    ..Default::default()
                });
            } else {
                h.drops_omitted += 1;
            }
        }
    }
    h.hosts = hosts.into_iter().collect();
    h.hosts.sort();
    let mut sequenced = false;
    for d in &h.domains {
        h.gaps += d.gaps;
        if d.overflow {
            h.gaps += 1;
        }
        if d.events > 0 {
            sequenced = true;
        }
    }
    if h.gaps > 0 || !h.drops.is_empty() || h.drops_omitted > 0 {
        h.verdict = "PARTIAL".to_string();
    } else if sequenced {
        h.verdict = "HEALTHY".to_string();
    } else {
        h.verdict = "UNKNOWN".to_string();
        h.note = "completeness not established: the source carries no sequence numbers".to_string();
    }
}

/// Health report derived from records alone (their Seq / SeqDomain /
/// GlobalSeq fields and log-clear records).
pub fn records_health(origin: &str, recs: &[Record]) -> SourceHealth {
    let mut tmp = LoadResult {
        records: recs.to_vec(),
        ..Default::default()
    };
    tmp.fill_seq_from_records();
    let mut h = SourceHealth {
        origin: PathBuf::from(origin),
        file: base_name(origin),
        ..Default::default()
    };
    if let Some(tracker) = &tmp.seqs {
        for name in &tracker.order {
            if let Some(d) = tracker.domains.get(name) {
                h.domains.push(analyze_domain(name, d));
            }
        }
    }
    finish_health(&mut h, recs);
    h
}

// ---------------------------------------------------------------------------
// Loading / sniffing
// ---------------------------------------------------------------------------

pub fn load<P: AsRef<Path>>(path: P, format: Format) -> Result<LoadResult, EndpointError> {
    let path = path.as_ref();
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_LOG_BYTES {
        return Err(EndpointError::TooLarge {
            path: path.display().to_string(),
            bound: MAX_LOG_BYTES,
        });
    }
    let format = if format == Format::Auto {
        sniff_path(path)?
    } else {
        format
    };
    let mut res = match format {
        Format::Auditd => load_auditd(path)?,
        Format::Sysmon => load_sysmon_xml(path)?,
        Format::Jsonl => load_jsonl(path)?,
        Format::Csv => load_csv(path)?,
        Format::Cloud => load_cloud(path)?,
        Format::Zeek => load_zeek(path)?,
        Format::Squid => load_squid(path)?,
        Format::Falco => load_falco(path)?,
        Format::UnifiedLog => load_unified_log(path)?,
        Format::Eslogger => load_eslogger(path)?,
        Format::ExternalAlertV1 => load_external_alert_v1(path)?,
        Format::Evtx => load_evtx(path)?,
        Format::Pcap => load_pcap(path)?,
        Format::K8s => load_k8s_audit(path)?,
        Format::M365 => load_m365(path)?,
        Format::Plaso => load_plaso(path)?,
        Format::Tetragon => load_tetragon(path)?,
        Format::Auto => unreachable!("auto resolved above"),
    };
    res.format = format;
    res.records.sort_by_cached_key(|r| {
        parse_time(&r.time)
            .map(|p| p.key())
            .unwrap_or((i64::MIN, 0))
    });
    for r in &mut res.records {
        r.origin = path.to_path_buf();
    }
    let health = res.health(path);
    res.health = Some(health);
    if let Ok(sum) = file_sha256(path) {
        if let Some(h) = &mut res.health {
            h.sha256 = sum;
        }
    }
    Ok(res)
}

fn read_head(path: &Path, n: usize) -> Result<Vec<u8>, EndpointError> {
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; n];
    let mut read = 0;
    while read < n {
        match f.read(&mut buf[read..]) {
            Ok(0) => break,
            Ok(m) => read += m,
            Err(e) => return Err(e.into()),
        }
    }
    buf.truncate(read);
    Ok(buf)
}

fn trim_bom_ws(head: &[u8]) -> &[u8] {
    let mut h = head;
    if h.starts_with(&[0xef, 0xbb, 0xbf]) {
        h = &h[3..];
    }
    while !h.is_empty() && matches!(h[0], b' ' | b'\t' | b'\r' | b'\n') {
        h = &h[1..];
    }
    h
}

fn head_contains(head: &[u8], needle: &str) -> bool {
    head.windows(needle.len()).any(|w| w == needle.as_bytes())
}

fn sniff_pcap(head: &[u8]) -> bool {
    head.len() >= 4
        && matches!(
            &head[..4],
            [0xd4, 0xc3, 0xb2, 0xa1]
                | [0xa1, 0xb2, 0xc3, 0xd4]
                | [0x4d, 0x3c, 0xb2, 0xa1]
                | [0xa1, 0xb2, 0x3c, 0x4d]
                | [0x0a, 0x0d, 0x0d, 0x0a]
        )
}

fn looks_like_cloud_audit(head: &[u8]) -> bool {
    let has = |k: &str| head_contains(head, &format!("\"{k}\""));
    (has("eventSource") && has("eventName"))
        || (has("protoPayload") && has("methodName"))
        || (has("operationName") && (has("resourceId") || has("caller") || has("eventTimestamp")))
}

fn sniff_external(head: &[u8]) -> Option<Format> {
    if !head.starts_with(b"{") && !head.starts_with(b"[") {
        return None;
    }
    let first = first_json_record(head);
    let has = |k: &str| head_contains(first, &format!("\"{k}\""));
    if has("resourceSpans") {
        return Some(Format::ExternalAlertV1); // OTLP handled as external-alert fallback below
    }
    if has("rule") && has("decoder") && has("agent") && has("manager") {
        return Some(Format::ExternalAlertV1);
    }
    if (has("engine") && has("rule_id") && has("time")) || (has("class_uid") && has("finding_info"))
    {
        return Some(Format::ExternalAlertV1);
    }
    if has("eventType") && has("actor") && has("outcome") && (has("published") || has("uuid")) {
        return Some(Format::ExternalAlertV1);
    }
    if has("event_type") && has("timestamp") && (has("src_ip") || has("stats")) {
        return Some(Format::ExternalAlertV1);
    }
    if (has("matches") && has("version") && has("rule") && has("file"))
        || (has("path") && has("rules") && has("identifier"))
    {
        return Some(Format::ExternalAlertV1);
    }
    if has("c-uri") || has("cs-host") || has("c-useragent") {
        return Some(Format::ExternalAlertV1);
    }
    None
}

fn first_json_record(head: &[u8]) -> &[u8] {
    if head.starts_with(b"{") {
        if let Some(i) = head.iter().position(|&b| b == b'\n') {
            let first = &head[..i];
            if first.len() > 1 {
                return first;
            }
        }
    }
    head
}

fn sniff_telemetry_json(head: &[u8]) -> Option<Format> {
    let has = |k: &str| head_contains(head, &format!("\"{k}\""));
    // Tetragon: first key is a process_* / rate_limit_info object.
    if [
        "process_exec",
        "process_exit",
        "process_kprobe",
        "process_tracepoint",
        "process_uprobe",
        "process_lsm",
        "process_loader",
        "process_throttle",
        "rate_limit_info",
    ]
    .iter()
    .any(|k| has(k))
    {
        return Some(Format::Tetragon);
    }
    if has("auditID") && has("verb") && (has("objectRef") || head_contains(head, "audit.k8s.io")) {
        return Some(Format::K8s);
    }
    if has("CreationTime") && has("Workload") && has("RecordType") && has("Operation") {
        return Some(Format::M365);
    }
    // Plaso psort json_line: data_type + timestamp + timestamp_desc/parser.
    if has("data_type") && has("timestamp") && (has("timestamp_desc") || has("parser")) {
        return Some(Format::Plaso);
    }
    if has("id.orig_h")
        && (has("query")
            || has("uri")
            || has("server_name")
            || has("conn_state")
            || has("note")
            || has("request_type")
            || has("fuid")
            || has("kex_alg")
            || has("auth_attempts"))
    {
        return Some(Format::Zeek);
    }
    if has("certificate.subject") && has("certificate.issuer") {
        return Some(Format::Zeek);
    }
    None
}

fn sniff_macos(head: &[u8]) -> Option<Format> {
    if sniff_eslogger(head) {
        return Some(Format::Eslogger);
    }
    if (head.starts_with(b"{") || head.starts_with(b"["))
        && head_contains(head, "\"eventMessage\"")
        && head_contains(head, "\"processImagePath\"")
    {
        return Some(Format::UnifiedLog);
    }
    None
}

fn sniff_eslogger(head: &[u8]) -> bool {
    let first = match head.iter().position(|&b| b == b'\n') {
        Some(i) => &head[..i],
        None => head,
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(first) else {
        return head.starts_with(b"{")
            && head_contains(first, "\"schema_version\":")
            && head_contains(first, "\"mach_time\":")
            && head_contains(first, "\"event\":{");
    };
    let Some(obj) = v.as_object() else {
        return false;
    };
    obj.contains_key("schema_version")
        && obj
            .get("event")
            .and_then(|e| e.as_object())
            .is_some_and(|e| e.len() == 1)
        && obj.get("process").is_some_and(|p| !p.is_null())
        && obj
            .get("time")
            .and_then(|t| t.as_str())
            .is_some_and(|t| !t.is_empty())
}

fn sniff_path(path: &Path) -> Result<Format, EndpointError> {
    let head = read_head(path, 64 << 10)?;
    if sniff_pcap(&head) {
        return Ok(Format::Pcap);
    }
    if head.starts_with(b"ElfFile") {
        return Ok(Format::Evtx);
    }
    let trimmed = trim_bom_ws(&head);
    if let Some(f) = sniff_external(trimmed) {
        return Ok(f);
    }
    if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
        if let Some(f) = sniff_telemetry_json(trimmed) {
            return Ok(f);
        }
        if let Some(f) = sniff_macos(trimmed) {
            return Ok(f);
        }
        // Falco: rule + priority + output_fields on the first line.
        let first = first_json_record(trimmed);
        if head_contains(first, "\"rule\"")
            && head_contains(first, "\"priority\"")
            && head_contains(first, "\"output\"")
        {
            return Ok(Format::Falco);
        }
        if looks_like_cloud_audit(trimmed) {
            return Ok(Format::Cloud);
        }
        return Ok(Format::Jsonl);
    }
    if trimmed.starts_with(b"type=")
        || head[..head.len().min(4096)]
            .windows(6)
            .any(|w| w == b"\ntype=")
    {
        return Ok(Format::Auditd);
    }
    if trimmed.starts_with(b"<")
        && (head_contains(&head, "<Event") || head_contains(&head, "<Events"))
    {
        return Ok(Format::Sysmon);
    }
    let first_line = trimmed.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let first_str = String::from_utf8_lossy(first_line)
        .trim_end_matches('\r')
        .to_string();
    if first_str.starts_with("#separator")
        || first_str.starts_with("#fields")
        || first_str.starts_with("#path")
    {
        return Ok(Format::Zeek);
    }
    if squid_line_kind(&first_str).is_some() {
        return Ok(Format::Squid);
    }
    if first_str.eq_ignore_ascii_case(PLASO_L2TCSV_HEADER) {
        return Ok(Format::Plaso);
    }
    if first_str.matches(',').count() >= 2 {
        return Ok(Format::Csv);
    }
    Err(EndpointError::CannotDetermine)
}

pub fn sniff<P: AsRef<Path>>(path: P) -> Result<Format, EndpointError> {
    sniff_path(path.as_ref())
}

/// Stream a text file line by line, bounded at [`MAX_LINE_BYTES`].
/// The closure receives the result, the line, its 1-based number, and
/// whether the line exceeded the bound (overlong lines are still delivered,
/// flagged, so callers can record a problem and skip them).
fn scan_lines<F: FnMut(&mut LoadResult, &str, usize, bool)>(
    path: &Path,
    res: &mut LoadResult,
    mut f: F,
) -> Result<(), EndpointError> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 << 10, file);
    let mut buf: Vec<u8> = Vec::new();
    let mut n = 0usize;
    loop {
        buf.clear();
        let read = reader.read_until(b'\n', &mut buf)?;
        if read == 0 {
            return Ok(());
        }
        n += 1;
        let over = buf.len() > MAX_LINE_BYTES + 1;
        let mut line = String::from_utf8_lossy(&buf).into_owned();
        if line.ends_with('\n') {
            line.pop();
        }
        if line.ends_with('\r') {
            line.pop();
        }
        f(res, &line, n, over);
    }
}

// ---------------------------------------------------------------------------
// auditd
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct AuditEvent {
    epoch: i64,
    nanos: u32,
    serial: String,
    syscall: BTreeMap<String, String>,
    execve: BTreeMap<String, String>,
    cwd: String,
    paths: Vec<BTreeMap<String, String>>,
    saddr: String,
    ttys: Vec<(String, BTreeMap<String, String>)>,
    contid: String,
    cont_auth: bool,
    line: usize,
}

fn parse_kv(body: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // skip whitespace
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        if i == start || i >= bytes.len() || bytes[i] != b'=' {
            // advance to next whitespace to resync
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        let key = &body[start..i];
        i += 1; // '='
        let value = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut str = String::new();
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' if i + 1 < bytes.len() => {
                        str.push(bytes[i + 1] as char);
                        i += 2;
                    }
                    b'"' => {
                        i += 1;
                        break;
                    }
                    c => {
                        str.push(c as char);
                        i += 1;
                    }
                }
            }
            str
        } else {
            let vstart = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            body[vstart..i].to_string()
        };
        out.insert(key.to_string(), value);
    }
    out
}

fn unq(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].replace("\\\"", "\"")
    } else {
        s.to_string()
    }
}

fn decode_audit_arg(v: &str) -> String {
    if v.starts_with('"') {
        return unq(v);
    }
    if let Some(b) = hex_decode(v) {
        return String::from_utf8_lossy(&b).into_owned();
    }
    v.to_string()
}

fn decode_saddr(h: &str) -> (String, i64) {
    let Some(b) = hex_decode(h) else {
        return (String::new(), 0);
    };
    if b.len() < 2 {
        return (String::new(), 0);
    }
    let fam = b[0] as usize + ((b[1] as usize) << 8);
    match fam {
        2 if b.len() >= 8 => (
            format!("{}.{}.{}.{}", b[4], b[5], b[6], b[7]),
            ((b[2] as i64) << 8 | b[3] as i64),
        ),
        10 if b.len() >= 24 => {
            let parts: Vec<String> = (8..24)
                .step_by(2)
                .map(|i| format!("{:x}", (b[i] as u16) << 8 | b[i + 1] as u16))
                .collect();
            (parts.join(":"), ((b[2] as i64) << 8 | b[3] as i64))
        }
        _ => (String::new(), 0),
    }
}

fn audit_container_id(typ: &str, fields: &BTreeMap<String, String>) -> (String, bool) {
    if typ == "CONTAINER_ID" || typ == "CONTAINER_OP" {
        if let Some(c) = fields.get("contid") {
            let c = unq(c);
            if !c.is_empty() && c != "-1" && c != "18446744073709551615" {
                return (c, true);
            }
        }
    }
    if let Some(cg) = fields.get("cgroup") {
        return (container_id_from_cgroup(&unq(cg)), false);
    }
    (String::new(), false)
}

fn open_flags(sc: &BTreeMap<String, String>) -> Option<u64> {
    let flags_hex = match sc.get("syscall").map(String::as_str) {
        Some("2") | Some("open") => sc.get("a1")?,
        Some("257") | Some("openat") | Some("437") | Some("openat2") => sc.get("a2")?,
        _ => return None,
    };
    u64::from_str_radix(flags_hex.trim_start_matches("0x"), 16).ok()
}

fn is_write_syscall(sc: &BTreeMap<String, String>) -> bool {
    open_flags(sc).is_some_and(|v| v & 0x3 != 0 || v & 0x40 != 0 || v & 0x200 != 0)
}

fn audit_read_key(sc: &BTreeMap<String, String>) -> String {
    if open_flags(sc).is_none()
        || is_write_syscall(sc)
        || sc.get("success").map(String::as_str) == Some("no")
    {
        return String::new();
    }
    let k = decode_audit_arg(sc.get("key").map(String::as_str).unwrap_or_default());
    if k == "(null)" {
        String::new()
    } else {
        k
    }
}

fn audit_drop_signal(
    res: &mut LoadResult,
    typ: &str,
    fields: &BTreeMap<String, String>,
    time: &str,
    ref_: &str,
) {
    let mut lost = 0i64;
    for k in ["lost", "audit_lost"] {
        if let Some(v) = fields.get(k) {
            if let Ok(n) = unq(v).parse::<i64>() {
                lost = lost.max(n);
            }
        }
    }
    if typ == "DAEMON_ERR" || typ == "DAEMON_ABORT" {
        res.drop_signal(DropSignal {
            signal: "daemon".to_string(),
            start: Some(time.to_string()),
            detail: format!("auditd {typ}: events after this point may not have been written"),
            ref_: ref_.to_string(),
            ..Default::default()
        });
    } else if lost > 0 {
        res.drop_signal(DropSignal {
            signal: "lost-events".to_string(),
            end: Some(time.to_string()),
            count: lost as usize,
            detail: format!(
                "audit lost counter is {lost}: the kernel dropped events before this record"
            ),
            ref_: ref_.to_string(),
            ..Default::default()
        });
    }
}

fn audit_put(r: &mut Record, typ: &str, m: &BTreeMap<String, String>, dec: bool) {
    for (k, v) in m {
        let val =
            if dec && k.len() > 1 && k.as_bytes()[0] == b'a' && k.as_bytes()[1].is_ascii_digit() {
                decode_audit_arg(v)
            } else {
                unq(v)
            };
        r.set_raw(&format!("{typ}.{k}"), &[val.as_str()]);
    }
}

fn audit_raw(r: &mut Record, ev: &AuditEvent) {
    let exe = r.exe.clone();
    alias(r, "Image", &exe);
    match r.kind.as_str() {
        "process" => {
            let cmd = r.cmdline.clone();
            alias(r, "CommandLine", &cmd);
            alias(r, "CurrentDirectory", &ev.cwd);
        }
        "file" => {
            let fp = r.file_path.clone();
            alias(r, "TargetFilename", &fp);
            if r.file_op == "read" {
                alias(r, "key", &audit_read_key(&ev.syscall));
            }
        }
        _ => {}
    }
    audit_put(r, "SYSCALL", &ev.syscall, false);
    audit_put(r, "EXECVE", &ev.execve, true);
    alias(r, "CWD.cwd", &ev.cwd);
    for p in &ev.paths {
        audit_put(r, "PATH", p, false);
    }
    alias(r, "SOCKADDR.saddr", &ev.saddr);
}

fn load_auditd(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut res = LoadResult::default();
    let mut events: HashMap<String, AuditEvent> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    scan_lines(path, &mut res, |res, line, n, over| {
        if over {
            res.problem(format!(
                "{}:{}: line exceeds {MAX_LINE_BYTES} bytes, not read",
                base_name(&path.to_string_lossy()),
                n
            ));
            return;
        }

        let Some(rest) = line.strip_prefix("type=") else {
            if !line.trim().is_empty() {
                res.problem(format!("line {n}: not an audit record"));
            }
            return;
        };
        let Some((typ, body)) = rest.split_once(" msg=audit(") else {
            if !line.trim().is_empty() {
                res.problem(format!("line {n}: not an audit record"));
            }
            return;
        };
        let Some((hdr, body)) = body.split_once("):") else {
            res.problem(format!("line {n}: not an audit record"));
            return;
        };
        let Some((sec_ms, serial)) = hdr.split_once(':') else {
            res.problem(format!("line {n}: not an audit record"));
            return;
        };
        let Some((sec, ms)) = sec_ms.split_once('.') else {
            res.problem(format!("line {n}: not an audit record"));
            return;
        };
        let Ok(sec) = sec.parse::<i64>() else { return };
        let Ok(ms) = ms.parse::<i64>() else { return };
        let key = format!("{sec}:{serial}");
        let ev = events.entry(key.clone()).or_insert_with(|| AuditEvent {
            epoch: sec,
            nanos: (ms * 1_000_000) as u32,
            serial: serial.to_string(),
            line: n,
            ..Default::default()
        });
        if !order.contains(&key) {
            order.push(key);
        }
        let fields = parse_kv(body);
        let time = format_epoch(ev.epoch, ev.nanos);
        audit_drop_signal(
            res,
            typ,
            &fields,
            &time,
            &format!(
                "{}:{n} (serial {serial})",
                base_name(&path.to_string_lossy())
            ),
        );
        let (cid, auth) = audit_container_id(typ, &fields);
        if !cid.is_empty() && !ev.cont_auth && (auth || ev.contid.is_empty()) {
            ev.contid = cid;
            ev.cont_auth = auth;
        }
        match typ {
            "SYSCALL" => ev.syscall = fields,
            "EXECVE" => ev.execve = fields,
            "CWD" => ev.cwd = unq(fields.get("cwd").map(String::as_str).unwrap_or_default()),
            "PATH" => ev.paths.push(fields),
            "SOCKADDR" => ev.saddr = fields.get("saddr").cloned().unwrap_or_default(),
            "TTY" | "USER_TTY" => ev.ttys.push((typ.to_string(), fields)),
            _ => {}
        }
    })?;
    let domain = format!("auditd/{}", base_name(&path.to_string_lossy()));
    for key in &order {
        if let Some(ev) = events.get(key) {
            if let Ok(sn) = ev.serial.parse::<u64>() {
                if sn > 0 {
                    res.seq_observe(&domain, sn, &format_epoch(ev.epoch, ev.nanos), true);
                }
            }
        }
    }
    for key in &order {
        let Some(ev) = events.get(key).cloned() else {
            continue;
        };
        let time = format_epoch(ev.epoch, ev.nanos);
        let ref_ = format!(
            "{}:{} (serial {})",
            base_name(&path.to_string_lossy()),
            ev.line,
            ev.serial
        );
        let n0 = res.records.len();
        let pid = ev
            .syscall
            .get("pid")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let ppid = ev
            .syscall
            .get("ppid")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let exe = unq(ev
            .syscall
            .get("exe")
            .map(String::as_str)
            .unwrap_or_default());
        let mut user = ev.syscall.get("auid").cloned().unwrap_or_default();
        if let Some(u) = ev.syscall.get("uid") {
            if !u.is_empty() {
                user = u.clone();
            }
        }
        if !ev.execve.is_empty() {
            let argc: usize = ev
                .execve
                .get("argc")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut argv: Vec<String> = Vec::new();
            let mut i = 0;
            loop {
                if i >= argc && !(argc == 0 && i < 64) {
                    break;
                }
                match ev.execve.get(&format!("a{i}")) {
                    Some(v) => argv.push(decode_audit_arg(v)),
                    None => {
                        if argc == 0 {
                            break;
                        }
                    }
                }
                i += 1;
            }
            res.records.push(Record {
                time: time.clone(),
                kind: "process".into(),
                pid,
                ppid,
                exe: exe.clone(),
                cmdline: argv.join(" "),
                user: user.clone(),
                cwd: ev.cwd.clone(),
                container_id: ev.contid.clone(),
                source: "auditd".into(),
                ref_: ref_.clone(),
                ..Default::default()
            });
        } else if !ev.saddr.is_empty() {
            let (ip, port) = decode_saddr(&ev.saddr);
            if !ip.is_empty() {
                res.records.push(Record {
                    time: time.clone(),
                    kind: "network".into(),
                    pid,
                    ppid,
                    exe: exe.clone(),
                    cmdline: unq(ev
                        .syscall
                        .get("comm")
                        .map(String::as_str)
                        .unwrap_or_default()),
                    dest_ip: ip,
                    dest_port: port,
                    user: user.clone(),
                    container_id: ev.contid.clone(),
                    source: "auditd".into(),
                    ref_: ref_.clone(),
                    ..Default::default()
                });
            }
        } else if !ev.paths.is_empty() {
            for p in &ev.paths {
                let op = match p
                    .get("nametype")
                    .map(String::as_str)
                    .unwrap_or_default()
                    .to_uppercase()
                    .as_str()
                {
                    "CREATE" => "create",
                    "DELETE" => "delete",
                    "NORMAL" => {
                        if is_write_syscall(&ev.syscall) {
                            "modify"
                        } else if !audit_read_key(&ev.syscall).is_empty() {
                            "read"
                        } else {
                            ""
                        }
                    }
                    _ => "",
                };
                if op.is_empty() {
                    continue;
                }
                let mut name = unq(p.get("name").map(String::as_str).unwrap_or_default());
                if !name.starts_with('/') && !ev.cwd.is_empty() {
                    name = format!("{}/{}", ev.cwd.trim_end_matches('/'), name);
                }
                res.records.push(Record {
                    time: time.clone(),
                    kind: "file".into(),
                    pid,
                    ppid,
                    exe: exe.clone(),
                    cmdline: unq(ev
                        .syscall
                        .get("comm")
                        .map(String::as_str)
                        .unwrap_or_default()),
                    file_path: name,
                    file_op: op.to_string(),
                    user: user.clone(),
                    container_id: ev.contid.clone(),
                    source: "auditd".into(),
                    ref_: ref_.clone(),
                    ..Default::default()
                });
            }
        } else if let Some(k) = {
            let key = audit_read_key(&ev.syscall);
            if key.is_empty() {
                None
            } else {
                Some(key)
            }
        } {
            let _ = k;
            res.records.push(Record {
                time: time.clone(),
                kind: "file".into(),
                pid,
                ppid,
                exe: exe.clone(),
                cmdline: unq(ev
                    .syscall
                    .get("comm")
                    .map(String::as_str)
                    .unwrap_or_default()),
                file_op: "read".into(),
                user: user.clone(),
                container_id: ev.contid.clone(),
                source: "auditd".into(),
                ref_: ref_.clone(),
                ..Default::default()
            });
        }
        for r in &mut res.records[n0..] {
            audit_raw(r, &ev);
        }
        for (typ, fields) in &ev.ttys {
            let mut r = Record {
                time: time.clone(),
                kind: "tty".into(),
                user: first_non_empty(&[
                    fields.get("uid").map(String::as_str).unwrap_or_default(),
                    fields.get("auid").map(String::as_str).unwrap_or_default(),
                ]),
                source: "auditd".into(),
                ref_: ref_.clone(),
                ..Default::default()
            };
            r.pid = fields.get("pid").and_then(|v| v.parse().ok()).unwrap_or(0);
            alias(
                &mut r,
                "data",
                &decode_audit_arg(fields.get("data").map(String::as_str).unwrap_or_default()),
            );
            audit_put(&mut r, typ, fields, false);
            res.records.push(r);
        }
        if let Ok(sn) = ev.serial.parse::<u64>() {
            if sn > 0 {
                for r in &mut res.records[n0..] {
                    r.seq = sn;
                    r.seq_domain = domain.clone();
                }
                let kinds: Vec<String> = res.records[n0..].iter().map(|r| r.kind.clone()).collect();
                for kind in kinds {
                    res.seq_kind(&domain, &kind);
                }
            }
        }
    }
    Ok(res)
}

// ---------------------------------------------------------------------------
// Sysmon XML
// ---------------------------------------------------------------------------

fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let Some(semi) = rest[i..].find(';') else {
            out.push_str(&rest[i..]);
            return out;
        };
        let ent = &rest[i + 1..i + semi];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                if let Ok(n) = u32::from_str_radix(&ent[2..], 16) {
                    out.push(char::from_u32(n).unwrap_or('\u{fffd}'));
                }
            }
            _ if ent.starts_with('#') => {
                if let Ok(n) = ent[1..].parse::<u32>() {
                    out.push(char::from_u32(n).unwrap_or('\u{fffd}'));
                }
            }
            _ => out.push_str(&rest[i..=i + semi]),
        }
        rest = &rest[i + semi + 1..];
    }
    out.push_str(rest);
    out
}

fn xml_tag_text(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = block.find(&open)?;
    let gt = block[start..].find('>')?;
    let inner_start = start + gt + 1;
    let close = format!("</{tag}>");
    let end = block[inner_start..].find(&close)?;
    Some(xml_unescape(block[inner_start..inner_start + end].trim()))
}

fn xml_attr(block: &str, tag: &str, attr: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = block.find(&open)?;
    let gt = block[start..].find('>')?;
    let tag_text = &block[start..start + gt];
    let needle = format!("{attr}=\"");
    let i = tag_text.find(&needle)?;
    let rest = &tag_text[i + needle.len()..];
    let end = rest.find('"')?;
    Some(xml_unescape(&rest[..end]))
}

fn xml_data_fields(block: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut rest = block;
    while let Some(i) = rest.find("<Data") {
        let after = &rest[i..];
        let Some(gt) = after.find('>') else { break };
        let tag_text = &after[..=gt];
        let Some(name) = tag_text
            .split_once("Name=\"")
            .and_then(|(_, r)| r.split_once('"'))
            .map(|(n, _)| n.to_string())
        else {
            rest = &after[gt + 1..];
            continue;
        };
        let inner = &after[gt + 1..];
        let Some(end) = inner.find("</Data>") else {
            break;
        };
        out.insert(name, xml_unescape(inner[..end].trim()));
        rest = &inner[end + 7..];
    }
    out
}

fn xml_userdata_fields(block: &str) -> BTreeMap<String, String> {
    let Some(start) = block.find("<UserData") else {
        return BTreeMap::new();
    };
    let Some(gt) = block[start..].find('>') else {
        return BTreeMap::new();
    };
    let inner = &block[start + gt + 1..];
    let Some(end) = inner.find("</UserData>") else {
        return BTreeMap::new();
    };
    let inner = &inner[..end];
    let mut out = BTreeMap::new();
    let mut rest = inner;
    while let Some(lt) = rest.find('<') {
        let Some(gt) = rest[lt..].find('>') else {
            break;
        };
        let tag_text = &rest[lt..lt + gt];
        let name = tag_text
            .trim_start_matches('<')
            .split([' ', '/'])
            .next()
            .unwrap_or("");
        if name.is_empty() || name.starts_with('/') || name == "UserData" {
            rest = &rest[lt + gt + 1..];
            continue;
        }
        let close = format!("</{name}>");
        if let Some(end) = rest[lt + gt + 1..].find(&close) {
            let text = xml_unescape(rest[lt + gt + 1..lt + gt + 1 + end].trim());
            out.entry(name.to_string()).or_insert(text);
            rest = &rest[lt + gt + 1 + end + close.len()..];
        } else {
            rest = &rest[lt + gt + 1..];
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
struct WinEvent {
    provider: String,
    event_id: String,
    time_created: String,
    record_id: String,
    channel: String,
    process_id: String,
    computer: String,
    data: BTreeMap<String, String>,
}

fn add_sysmon(
    res: &mut LoadResult,
    event_id: &str,
    record_id: &str,
    system_time: &str,
    d: &BTreeMap<String, String>,
) {
    let ts = first_non_empty(&[
        d.get("UtcTime").map(String::as_str).unwrap_or_default(),
        system_time,
    ]);
    let Some(pt) = parse_time(&ts) else {
        res.problem(format!("event {record_id}: no timestamp"));
        return;
    };
    let ref_ = format!("sysmon:{event_id} (record {record_id})");
    let mut base = Record {
        time: pt.normalized(),
        pid: d.get("ProcessId").and_then(|v| v.parse().ok()).unwrap_or(0),
        exe: d.get("Image").cloned().unwrap_or_default(),
        user: d.get("User").cloned().unwrap_or_default(),
        source: "sysmon".into(),
        ref_: ref_.clone(),
        ..Default::default()
    };
    match event_id {
        "1" => {
            base.kind = "process".into();
            base.cmdline = d.get("CommandLine").cloned().unwrap_or_default();
            base.ppid = d
                .get("ParentProcessId")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            base.parent_exe = d.get("ParentImage").cloned().unwrap_or_default();
            res.records.push(base);
        }
        "3" => {
            base.kind = "network".into();
            base.dest_ip = d.get("DestinationIp").cloned().unwrap_or_default();
            base.dest_port = d
                .get("DestinationPort")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            base.dest_host = d.get("DestinationHostname").cloned().unwrap_or_default();
            res.records.push(base);
        }
        "22" => {
            let Some(q) = d.get("QueryName") else {
                res.problem(format!("{ref_}: DNS query without a name"));
                return;
            };
            if q.is_empty() {
                res.problem(format!("{ref_}: DNS query without a name"));
                return;
            }
            base.kind = "network".into();
            base.dest_host = q.clone();
            base.ref_ = format!("sysmon:{event_id} (record {record_id}, dns)");
            res.records.push(base);
        }
        "11" | "2" | "23" | "26" => {
            base.kind = "file".into();
            base.file_path = d.get("TargetFilename").cloned().unwrap_or_default();
            base.file_op = match event_id {
                "11" => "create",
                "23" | "26" => "delete",
                _ => "modify",
            }
            .to_string();
            res.records.push(base);
        }
        _ => {}
    }
}

fn load_sysmon_xml(path: &Path) -> Result<LoadResult, EndpointError> {
    let text = std::fs::read_to_string(path)?;
    let mut res = LoadResult::default();
    let mut rest = text.as_str();
    while let Some(start) = rest.find("<Event") {
        let after = &rest[start..];
        let Some(end) = after.find("</Event>") else {
            break;
        };
        let block = &after[..end + "</Event>".len()];
        rest = &after[end + "</Event>".len()..];
        let mut d = xml_data_fields(block);
        for (k, v) in xml_userdata_fields(block) {
            d.entry(k).or_insert(v);
        }
        let provider = xml_attr(block, "Provider", "Name").unwrap_or_default();
        let ev = WinEvent {
            provider: if provider.is_empty() {
                "Microsoft-Windows-Sysmon".into()
            } else {
                provider
            },
            event_id: xml_tag_text(block, "EventID").unwrap_or_default(),
            time_created: xml_attr(block, "TimeCreated", "SystemTime").unwrap_or_default(),
            record_id: xml_tag_text(block, "EventRecordID").unwrap_or_default(),
            channel: xml_tag_text(block, "Channel").unwrap_or_default(),
            process_id: xml_attr(block, "Execution", "ProcessID").unwrap_or_default(),
            computer: xml_tag_text(block, "Computer").unwrap_or_default(),
            data: d.clone(),
        };
        let n = res.records.len();
        if !add_win_context(
            &mut res,
            &ev,
            &format!("file {}", base_name(&path.to_string_lossy())),
        ) {
            add_sysmon(&mut res, &ev.event_id, &ev.record_id, &ev.time_created, &d);
        }
        // winRaw: aliases from the event's own fields.
        for r in &mut res.records[n..] {
            alias(r, "EventID", &ev.event_id);
            alias(r, "Channel", &ev.channel);
            alias(r, "Provider_Name", &ev.provider);
            alias(r, "Computer", &ev.computer);
            raw_map(r, &d);
        }
    }
    Ok(res)
}

// ---------------------------------------------------------------------------
// Windows context events (shared by sysmon-xml and jsonl)
// ---------------------------------------------------------------------------

fn is_context_event(provider: &str, id: &str) -> bool {
    match provider.to_lowercase().as_str() {
        "microsoft-windows-sysmon" => matches!(id, "5" | "12" | "13" | "14"),
        "microsoft-windows-security-auditing" => matches!(
            id,
            "4689"
                | "4625"
                | "4648"
                | "4672"
                | "4697"
                | "4624"
                | "4662"
                | "4663"
                | "4768"
                | "4769"
                | "4771"
        ),
        "microsoft-windows-powershell" => id == "4103",
        "microsoft-windows-taskscheduler" => matches!(id, "106" | "140" | "141" | "200" | "201"),
        "microsoft-windows-wmi-activity" => {
            matches!(id, "5857" | "5858" | "5859" | "5860" | "5861")
        }
        _ => false,
    }
}

fn reg_operation(event_type: &str, id: &str) -> String {
    match event_type.to_lowercase().as_str() {
        "createkey" => "create-key",
        "deletekey" => "delete-key",
        "setvalue" => "set-value",
        "deletevalue" => "delete-value",
        "createvalue" => "create-value",
        "renamekey" => "rename-key",
        _ => match id {
            "12" => "create-or-delete",
            "13" => "set-value",
            "14" => "rename-key",
            _ => "",
        },
    }
    .to_string()
}

fn win_user(domain: &str, user: &str) -> String {
    if !domain.is_empty() && !user.is_empty() {
        format!("{domain}\\{user}")
    } else {
        user.to_string()
    }
}

fn win_pid(s: &str) -> i64 {
    s.parse().unwrap_or(0)
}

fn skip_security_event(ev: &WinEvent) -> bool {
    if !ev
        .provider
        .eq_ignore_ascii_case("microsoft-windows-security-auditing")
    {
        return false;
    }
    match ev.event_id.as_str() {
        "4624" => {
            ev.data.get("LogonType").map(String::as_str) != Some("3")
                && ev.data.get("LogonType").map(String::as_str) != Some("10")
        }
        "4663" => {
            let mask = ev
                .data
                .get("AccessMask")
                .and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok());
            ev.data.get("ObjectType").map(String::as_str) != Some("File")
                || mask.is_none()
                || mask.unwrap() & 0x1 == 0
                || mask.unwrap() & 0x10006 != 0
        }
        _ => false,
    }
}

fn context_bucket(kind: &str, prov: &str, id: &str) -> String {
    if prov == "microsoft-windows-security-auditing" {
        match id {
            "4624" => return format!("{KIND_AUTH}/logon"),
            "4662" | "4768" | "4769" | "4771" => return format!("{KIND_AUTH}/kerberos"),
            _ => {}
        }
    }
    kind.to_string()
}

fn add_win_context(res: &mut LoadResult, ev: &WinEvent, at: &str) -> bool {
    if !is_context_event(&ev.provider, &ev.event_id) || skip_security_event(ev) {
        return false;
    }
    let prov = ev.provider.to_lowercase();
    let prefix = match prov.as_str() {
        "microsoft-windows-sysmon" => "sysmon",
        "microsoft-windows-security-auditing" => "security",
        "microsoft-windows-powershell" => "powershell",
        "microsoft-windows-taskscheduler" => "taskscheduler",
        "microsoft-windows-wmi-activity" => "wmi",
        _ => "windows",
    };
    let ts_text = if prov == "microsoft-windows-sysmon" {
        first_non_empty(&[
            ev.data
                .get("UtcTime")
                .map(String::as_str)
                .unwrap_or_default(),
            &ev.time_created,
        ])
    } else {
        ev.time_created.clone()
    };
    let Some(pt) = parse_time(&ts_text) else {
        res.problem(format!(
            "{prefix}:{} (record {}): no timestamp",
            ev.event_id,
            first_non_empty(&[&ev.record_id, "?"])
        ));
        return true;
    };
    let ref_ = format!(
        "{prefix}:{} (record {}, {at})",
        ev.event_id,
        first_non_empty(&[&ev.record_id, "?"])
    );
    let exec_pid = win_pid(&ev.process_id);
    let d = &ev.data;
    let mut r = Record {
        time: pt.normalized(),
        source: prefix.to_string(),
        ref_: ref_.clone(),
        ..Default::default()
    };
    match prov.as_str() {
        "microsoft-windows-sysmon" => {
            r.pid = d.get("ProcessId").and_then(|v| v.parse().ok()).unwrap_or(0);
            r.exe = d.get("Image").cloned().unwrap_or_default();
            r.user = d.get("User").cloned().unwrap_or_default();
            if ev.event_id == "5" {
                r.kind = KIND_PROCESS_EXIT.to_string();
            } else {
                let Some(target) = d.get("TargetObject").filter(|v| !v.is_empty()) else {
                    res.problem(format!("{ref_}: registry event without TargetObject"));
                    return true;
                };
                r.kind = KIND_REGISTRY.to_string();
                r.operation = reg_operation(
                    d.get("EventType").map(String::as_str).unwrap_or_default(),
                    &ev.event_id,
                );
                r.resource = target.clone();
                if matches!(
                    r.operation.as_str(),
                    "set-value" | "delete-value" | "create-value"
                ) {
                    if let Some(i) = target.rfind('\\') {
                        if i > 0 {
                            r.resource = target[..i].to_string();
                            r.value_name = target[i + 1..].to_string();
                        }
                    }
                }
                if ev.event_id == "13" {
                    r.details = trim_text(
                        d.get("Details").map(String::as_str).unwrap_or_default(),
                        4096,
                    );
                }
                if ev.event_id == "14" {
                    r.details = trim_text(
                        d.get("NewName").map(String::as_str).unwrap_or_default(),
                        4096,
                    );
                }
            }
        }
        "microsoft-windows-security-auditing" => {
            r.pid = win_pid(d.get("ProcessId").map(String::as_str).unwrap_or_default());
            r.exe = d.get("ProcessName").cloned().unwrap_or_default();
            let subject = win_user(
                d.get("SubjectDomainName")
                    .map(String::as_str)
                    .unwrap_or_default(),
                d.get("SubjectUserName")
                    .map(String::as_str)
                    .unwrap_or_default(),
            );
            match ev.event_id.as_str() {
                "4689" => {
                    r.kind = KIND_PROCESS_EXIT.to_string();
                    r.user = subject;
                    if let Some(st) = d.get("Status") {
                        if !st.is_empty() && st != "0x0" && st != "0" {
                            r.details = format!("exit status {st}");
                        }
                    }
                }
                "4697" => {
                    r.kind = "service".into();
                    r.exe = d.get("ServiceFileName").cloned().unwrap_or_default();
                    r.cmdline = r.exe.clone();
                    r.user = first_non_empty(&[
                        d.get("ServiceAccount")
                            .map(String::as_str)
                            .unwrap_or_default(),
                        &subject,
                    ]);
                    r.subject_user = subject.clone();
                    r.pid = 0;
                    res.notice(format!(
                        "{} service {:?} installed: {} (account {}, by {}) [{}]",
                        pt.normalized(),
                        d.get("ServiceName").map(String::as_str).unwrap_or_default(),
                        trim_text(
                            d.get("ServiceFileName")
                                .map(String::as_str)
                                .unwrap_or_default(),
                            4096
                        ),
                        d.get("ServiceAccount")
                            .map(String::as_str)
                            .unwrap_or_default(),
                        first_non_empty(&[&subject, "unknown user"]),
                        ref_
                    ));
                }
                "4663" => {
                    r.kind = "file".into();
                    r.file_op = "read".into();
                    r.file_path = d.get("ObjectName").cloned().unwrap_or_default();
                    r.user = subject;
                }
                _ => {
                    r.kind = KIND_AUTH.to_string();
                    r.subject_user = subject.clone();
                    r.user = win_user(
                        d.get("TargetDomainName")
                            .map(String::as_str)
                            .unwrap_or_default(),
                        d.get("TargetUserName")
                            .map(String::as_str)
                            .unwrap_or_default(),
                    );
                    r.logon_type = d.get("LogonType").cloned().unwrap_or_default();
                    if let Some(ip) = d.get("IpAddress") {
                        if ip != "-" {
                            r.source_ip = ip.clone();
                        }
                    }
                    match ev.event_id.as_str() {
                        "4625" => {
                            r.operation = "logon-failed".into();
                            r.failed = first_non_empty(&[
                                d.get("FailureReason")
                                    .map(|v| v.trim().to_string())
                                    .unwrap_or_default()
                                    .as_str(),
                                d.get("SubStatus").map(String::as_str).unwrap_or_default(),
                                d.get("Status").map(String::as_str).unwrap_or_default(),
                                "logon failed",
                            ]);
                        }
                        "4648" => {
                            r.operation = "explicit-credentials".into();
                            r.resource = first_non_empty(&[
                                d.get("TargetServerName")
                                    .map(String::as_str)
                                    .unwrap_or_default(),
                                d.get("TargetInfo").map(String::as_str).unwrap_or_default(),
                            ]);
                        }
                        "4672" => {
                            r.operation = "special-privileges".into();
                            r.user = subject;
                            r.subject_user = String::new();
                            r.details = d
                                .get("PrivilegeList")
                                .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
                                .unwrap_or_default();
                        }
                        "4624" => r.operation = "logon".into(),
                        "4768" => r.operation = "kerberos-tgt".into(),
                        "4769" => r.operation = "kerberos-service-ticket".into(),
                        "4771" => r.operation = "kerberos-preauth-failed".into(),
                        "4662" => {
                            r.operation = "directory-access".into();
                            r.user = subject;
                            r.subject_user = String::new();
                            r.resource = d.get("ObjectName").cloned().unwrap_or_default();
                            r.details = trim_text(
                                d.get("Properties").map(String::as_str).unwrap_or_default(),
                                4096,
                            );
                        }
                        _ => {}
                    }
                    if matches!(ev.event_id.as_str(), "4768" | "4769" | "4771") {
                        r.resource = d.get("ServiceName").cloned().unwrap_or_default();
                        if let Some(st) = d.get("Status") {
                            if !st.is_empty() && st != "0x0" && st != "0" {
                                r.failed = st.clone();
                            }
                        }
                    }
                }
            }
        }
        "microsoft-windows-powershell" => {
            let payload = first_non_empty(&[
                d.get("Payload").map(String::as_str).unwrap_or_default(),
                d.get("Data[2]").map(String::as_str).unwrap_or_default(),
            ]);
            if payload.is_empty() {
                res.problem(format!("{ref_}: module log without payload"));
                return true;
            }
            r.kind = "script".into();
            r.operation = "module".into();
            r.pid = exec_pid;
            r.exe = "powershell.exe".into();
            r.cmdline = trim_text(&payload, 4096);
        }
        "microsoft-windows-taskscheduler" => {
            r.kind = KIND_SCHEDULED_TASK.to_string();
            r.resource = d.get("TaskName").cloned().unwrap_or_default();
            r.user = first_non_empty(&[
                d.get("UserContext").map(String::as_str).unwrap_or_default(),
                d.get("UserName").map(String::as_str).unwrap_or_default(),
            ]);
            r.operation = match ev.event_id.as_str() {
                "106" => "registered",
                "140" => "updated",
                "141" => "deleted",
                "200" => "action-started",
                "201" => "action-completed",
                _ => "",
            }
            .to_string();
            r.exe = d.get("ActionName").cloned().unwrap_or_default();
            r.pid = win_pid(d.get("EnginePID").map(String::as_str).unwrap_or_default());
            if let Some(rc) = d.get("ResultCode") {
                if !rc.is_empty() && rc != "0" && rc != "0x0" {
                    r.failed = format!("result {rc}");
                }
            }
            if r.resource.is_empty() {
                res.problem(format!("{ref_}: task event without TaskName"));
                return true;
            }
        }
        "microsoft-windows-wmi-activity" => {
            r.kind = KIND_WMI.to_string();
            r.user = d.get("User").cloned().unwrap_or_default();
            r.pid = first_non_empty(&[
                d.get("ClientProcessId")
                    .map(String::as_str)
                    .unwrap_or_default(),
                d.get("processid").map(String::as_str).unwrap_or_default(),
                d.get("ProcessID").map(String::as_str).unwrap_or_default(),
            ])
            .parse()
            .unwrap_or(0);
            match ev.event_id.as_str() {
                "5857" => {
                    r.operation = "provider-started".into();
                    r.resource = d.get("ProviderName").cloned().unwrap_or_default();
                    r.exe = d.get("ProviderPath").cloned().unwrap_or_default();
                    r.details = trim_text(
                        d.get("HostProcess").map(String::as_str).unwrap_or_default(),
                        4096,
                    );
                }
                "5858" => {
                    r.operation = "client-failure".into();
                    r.resource = d.get("Operation").cloned().unwrap_or_default();
                    r.failed = first_non_empty(&[
                        d.get("ResultCode").map(String::as_str).unwrap_or_default(),
                        "error",
                    ]);
                    r.details = trim_text(
                        d.get("ClientMachine")
                            .map(String::as_str)
                            .unwrap_or_default(),
                        4096,
                    );
                }
                "5859" => {
                    r.operation = "permanent-subscription".into();
                    r.resource = d.get("NamespaceName").cloned().unwrap_or_default();
                    r.details =
                        trim_text(d.get("Query").map(String::as_str).unwrap_or_default(), 4096);
                }
                "5860" => {
                    r.operation = "temporary-subscription".into();
                    r.resource = d.get("NamespaceName").cloned().unwrap_or_default();
                    r.details =
                        trim_text(d.get("Query").map(String::as_str).unwrap_or_default(), 4096);
                }
                "5861" => {
                    r.operation = "consumer-binding".into();
                    r.resource = format!(
                        "{} ← {}",
                        d.get("CONSUMER").map(String::as_str).unwrap_or_default(),
                        d.get("ESS").map(String::as_str).unwrap_or_default()
                    );
                    r.details = trim_text(
                        first_non_empty(&[
                            d.get("PossibleCause")
                                .map(String::as_str)
                                .unwrap_or_default(),
                            d.get("CONSUMER").map(String::as_str).unwrap_or_default(),
                        ])
                        .as_str(),
                        4096,
                    );
                }
                _ => {}
            }
        }
        _ => return false,
    }
    if !rule_actionable(&r) && !res.keep_context(&context_bucket(&r.kind, &prov, &ev.event_id)) {
        return true;
    }
    res.records.push(r);
    true
}

pub fn is_context(r: &Record) -> bool {
    match r.kind.as_str() {
        KIND_PROCESS_EXIT | KIND_REGISTRY | KIND_SCHEDULED_TASK | KIND_WMI => true,
        KIND_AUTH => !is_sighting(r),
        _ => false,
    }
}

pub fn is_sighting(r: &Record) -> bool {
    matches!(
        r.source.as_str(),
        "zeek-dns"
            | "zeek-http"
            | "zeek-ssl"
            | "zeek-conn"
            | "zeek-notice"
            | "zeek-kerberos"
            | "zeek-x509"
            | "zeek-files"
            | "zeek-ssh"
            | "bind"
            | "dnsmasq"
            | "pihole"
            | "unbound"
            | "windows-dns"
            | "squid"
            | "proxy-export"
            | "authlog"
            | "journald"
            | "plaso"
            | "unifiedlog"
            | "osquery"
            | "falco"
            | "bpftrace"
            | "docker-events"
            | "podman-events"
            | "webaccess"
            | "proxy-json"
            | "iis-w3c"
            | "suricata"
            | "okta"
            | "wazuh-alert"
            | "yara"
            | "otlp"
            | "external-alert-v1"
            | "pcap"
    )
}

pub fn is_witness_cloud(r: &Record) -> bool {
    r.kind == "cloud"
        && matches!(
            r.provider.as_str(),
            "k8s" | "github" | "gitlab" | "s3" | "gcs" | "azure-storage" | "m365"
        )
}

/// Classify a registry record that installs autostart persistence.
pub fn persistence_key(r: &Record) -> String {
    if r.kind != KIND_REGISTRY {
        return String::new();
    }
    let lower = r.resource.to_lowercase();
    if r.operation == "set-value"
        && (lower.ends_with("\\microsoft\\windows\\currentversion\\run")
            || lower.ends_with("\\microsoft\\windows\\currentversion\\runonce")
            || lower.ends_with("\\microsoft\\windows\\currentversion\\runonceex")
            || lower.ends_with("\\microsoft\\windows\\currentversion\\runservices")
            || lower.ends_with("\\microsoft\\windows\\currentversion\\runservicesonce")
            || lower.ends_with("\\microsoft\\windows\\currentversion\\policies\\explorer\\run"))
    {
        return "run".to_string();
    }
    if lower.contains("\\services\\")
        && (r.operation == "create-key"
            || (r.operation == "set-value"
                && (r.value_name.eq_ignore_ascii_case("ImagePath")
                    || r.value_name.eq_ignore_ascii_case("ServiceDll"))))
    {
        return "service".to_string();
    }
    String::new()
}

pub fn rule_actionable(r: &Record) -> bool {
    match r.kind.as_str() {
        KIND_REGISTRY => !persistence_key(r).is_empty(),
        KIND_AUTH => r.operation == "explicit-credentials",
        KIND_SCHEDULED_TASK => matches!(r.operation.as_str(), "registered" | "updated"),
        KIND_WMI => r.operation == "consumer-binding",
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Generic JSONL / CSV
// ---------------------------------------------------------------------------

fn alias_get(flat: &BTreeMap<String, String>, key: &str) -> String {
    for a in aliases(key) {
        if let Some(v) = flat.get(*a) {
            if !v.is_empty() {
                return v.clone();
            }
        }
    }
    String::new()
}

fn aliases(key: &str) -> &'static [&'static str] {
    match key {
        "time" => &[
            "time",
            "ts",
            "timestamp",
            "Timestamp",
            "UtcTime",
            "EventTime",
            "event_time",
            "unixTime",
            "@timestamp",
            "System.TimeCreated.SystemTime",
            "Event.System.TimeCreated.#attributes.SystemTime",
            "datetime",
            "created_utc",
            "StartTime",
            "start_time",
        ],
        "pid" => &[
            "event.exec.target.audit_token.pid",
            "pid",
            "Pid",
            "ProcessId",
            "ProcessID",
            "process_id",
            "process.pid",
            "process.audit_token.pid",
            "Event.EventData.ProcessId",
        ],
        "ppid" => &[
            "event.exec.target.ppid",
            "ppid",
            "Ppid",
            "ParentProcessId",
            "parent_pid",
            "parent",
            "process.ppid",
            "process.parent_audit_token.pid",
            "Event.EventData.ParentProcessId",
        ],
        "exe" => &[
            "event.exec.target.executable.path",
            "exe",
            "Exe",
            "Image",
            "path",
            "Path",
            "executable",
            "process.executable.path",
            "Event.EventData.Image",
            "ImagePath",
            "image",
        ],
        "cmdline" => &[
            "cmdline",
            "Cmdline",
            "CommandLine",
            "command_line",
            "commandline",
            "argv",
            "args",
            "event.exec.args",
            "Event.EventData.CommandLine",
            "Command",
            "cmd",
        ],
        "parent_exe" => &[
            "ParentImage",
            "parent_path",
            "parent_exe",
            "ParentPath",
            "process.parent.executable.path",
            "Event.EventData.ParentImage",
            "parent_image",
        ],
        "user" => &[
            "user",
            "User",
            "Username",
            "username",
            "uid",
            "process.audit_token.euid",
            "Event.EventData.User",
        ],
        "dest_ip" => &[
            "DestinationIp",
            "dest_ip",
            "remote_address",
            "daddr",
            "dst_ip",
            "destination.ip",
            "Event.EventData.DestinationIp",
            "raddr",
        ],
        "dest_port" => &[
            "DestinationPort",
            "dest_port",
            "remote_port",
            "dport",
            "dst_port",
            "destination.port",
            "Event.EventData.DestinationPort",
            "rport",
        ],
        "dest_host" => &[
            "DestinationHostname",
            "dest_host",
            "hostname",
            "destination.domain",
            "Event.EventData.DestinationHostname",
            "domain",
        ],
        "file_path" => &[
            "TargetFilename",
            "target_path",
            "file_path",
            "filename",
            "FileName",
            "file.path",
            "event.create.destination.existing_file.path",
            "event.create.destination.new_path.filename",
            "event.unlink.target.path",
            "event.open.file.path",
            "Event.EventData.TargetFilename",
        ],
        "event_id" => &[
            "EventID",
            "event_id",
            "System.EventID",
            "Event.System.EventID",
            "EventId",
        ],
        "url" => &[
            "url",
            "URL",
            "request_url",
            "requestUrl",
            "url.full",
            "url.original",
            "http.url",
            "cs-uri",
            "request.url",
            "uri",
        ],
        "event_type" => &[
            "event_type",
            "type",
            "action",
            "kind",
            "Type",
            "Action",
            "Operation",
            "operation",
        ],
        _ => &[],
    }
}

fn flat_win_event(flat: &BTreeMap<String, String>) -> Option<WinEvent> {
    for root in ["Event.", ""] {
        let Some(prov) = flat.get(&format!("{root}System.Provider.#attributes.Name")) else {
            continue;
        };
        let mut ev = WinEvent {
            provider: prov.clone(),
            event_id: first_non_empty(&[
                flat.get(&format!("{root}System.EventID"))
                    .map(String::as_str)
                    .unwrap_or_default(),
                flat.get(&format!("{root}System.EventID.#text"))
                    .map(String::as_str)
                    .unwrap_or_default(),
            ]),
            time_created: flat
                .get(&format!("{root}System.TimeCreated.#attributes.SystemTime"))
                .cloned()
                .unwrap_or_default(),
            record_id: flat
                .get(&format!("{root}System.EventRecordID"))
                .cloned()
                .unwrap_or_default(),
            channel: flat
                .get(&format!("{root}System.Channel"))
                .cloned()
                .unwrap_or_default(),
            process_id: flat
                .get(&format!("{root}System.Execution.#attributes.ProcessID"))
                .cloned()
                .unwrap_or_default(),
            computer: flat
                .get(&format!("{root}System.Computer"))
                .cloned()
                .unwrap_or_default(),
            data: BTreeMap::new(),
        };
        if !is_context_event(&ev.provider, &ev.event_id) {
            return None;
        }
        for (k, v) in flat {
            if let Some(name) = k.strip_prefix(&format!("{root}EventData.")) {
                if !name.starts_with('#') {
                    ev.data.insert(name.to_string(), v.clone());
                }
            } else if let Some(rest) = k.strip_prefix(&format!("{root}UserData.")) {
                if let Some((_, field)) = rest.split_once('.') {
                    if !field.starts_with('#') && !field.contains('.') {
                        ev.data.insert(field.to_string(), v.clone());
                    }
                }
            }
        }
        return Some(ev);
    }
    None
}

fn add_osquery(res: &mut LoadResult, doc: &serde_json::Value, ref_: &str) -> bool {
    let Some(name) = doc.get("name").and_then(|v| v.as_str()) else {
        return false;
    };
    if doc.get("hostIdentifier").is_none() {
        return false;
    }
    let rows: Vec<&serde_json::Value> = if let Some(cols) = doc.get("columns") {
        vec![cols]
    } else if let Some(snap) = doc.get("snapshot").and_then(|v| v.as_array()) {
        snap.iter().collect()
    } else {
        return false;
    };
    let Some(pt) = doc
        .get("unixTime")
        .and_then(|v| v.as_str())
        .and_then(parse_time)
    else {
        res.problem(format!("{ref_}: no recognizable timestamp"));
        return true;
    };
    for (i, row) in rows.iter().enumerate() {
        let Some(cols) = row.as_object() else {
            res.problem(format!("{ref_}: osquery row {} is not an object", i + 1));
            continue;
        };
        let mut r = Record {
            time: pt.normalized(),
            kind: "osquery".into(),
            source: "osquery".into(),
            host: leaf(doc, "hostIdentifier"),
            operation: leaf(doc, "action"),
            resource: name.to_string(),
            ref_: if doc.get("snapshot").is_some() {
                format!("{ref_} row {}", i + 1)
            } else {
                ref_.to_string()
            },
            ..Default::default()
        };
        raw_json(&mut r, "", &serde_json::Value::Object(cols.clone()));
        r.set_raw("osquery.query", &[name]);
        res.records.push(r);
    }
    true
}

fn add_generic(
    res: &mut LoadResult,
    flat: &BTreeMap<String, String>,
    doc: Option<&serde_json::Value>,
    ref_: &str,
) {
    if let Some(doc) = doc {
        if add_osquery(res, doc, ref_) {
            return;
        }
    }
    if let Some(ev) = flat_win_event(flat) {
        let n = res.records.len();
        if add_win_context(res, &ev, ref_) {
            for r in &mut res.records[n..] {
                alias(r, "EventID", &ev.event_id);
                alias(r, "Channel", &ev.channel);
                alias(r, "Provider_Name", &ev.provider);
                alias(r, "Computer", &ev.computer);
                raw_map(r, &ev.data);
            }
            return;
        }
    }
    let Some(pt) = parse_time(&alias_get(flat, "time")) else {
        res.problem(format!("{ref_}: no recognizable timestamp"));
        return;
    };
    let mut rec = Record {
        time: pt.normalized(),
        source: "export".into(),
        ref_: ref_.to_string(),
        exe: alias_get(flat, "exe"),
        cmdline: alias_get(flat, "cmdline"),
        parent_exe: alias_get(flat, "parent_exe"),
        user: alias_get(flat, "user"),
        ..Default::default()
    };
    rec.pid = alias_get(flat, "pid").parse().unwrap_or(0);
    rec.ppid = alias_get(flat, "ppid").parse().unwrap_or(0);
    if let Some(target) = flat.get("event.exec.target.executable.path") {
        if !target.is_empty() {
            rec.parent_exe = flat
                .get("process.executable.path")
                .cloned()
                .unwrap_or_default();
            if rec.ppid == 0 {
                rec.ppid = flat
                    .get("process.audit_token.pid")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
            }
        }
    }
    if rec.cmdline.starts_with('[') {
        if let Ok(parts) = serde_json::from_str::<Vec<String>>(&rec.cmdline) {
            rec.cmdline = parts.join(" ");
        }
    }
    let ev_id = alias_get(flat, "event_id");
    let ev_type = alias_get(flat, "event_type").to_lowercase();
    let dest_ip = alias_get(flat, "dest_ip");
    let dest_host = alias_get(flat, "dest_host");
    let file_path = alias_get(flat, "file_path");
    let url = alias_get(flat, "url");
    if !dest_ip.is_empty()
        || !dest_host.is_empty()
        || ev_id == "3"
        || ev_type.contains("network")
        || ev_type.contains("connect")
        || ev_type.contains("socket")
    {
        rec.kind = "network".into();
        rec.dest_ip = dest_ip;
        rec.dest_port = alias_get(flat, "dest_port").parse().unwrap_or(0);
        rec.dest_host = dest_host;
        rec.url = url;
        if rec.dest_ip.is_empty() && rec.dest_host.is_empty() {
            res.problem(format!("{ref_}: network event without destination"));
            return;
        }
    } else if !file_path.is_empty()
        || ev_id == "11"
        || ev_id == "23"
        || ev_type.contains("file")
        || ev_type.contains("unlink")
    {
        rec.kind = "file".into();
        rec.file_path = file_path;
        rec.file_op = if ev_id == "23" || ev_type.contains("delete") || ev_type.contains("unlink") {
            "delete".into()
        } else if ev_id == "11" || ev_type.contains("create") {
            "create".into()
        } else {
            "modify".into()
        };
        if rec.file_path.is_empty() {
            res.problem(format!("{ref_}: file event without path"));
            return;
        }
    } else if rec.cmdline.is_empty() && !url_host(&url).is_empty() {
        rec.kind = "network".into();
        rec.source = "proxy-export".into();
        rec.url = url.clone();
        let (host, port, _) = host_of_url(&url);
        rec.dest_host = host;
        rec.dest_port = port;
        if rec.user.is_empty() {
            rec.user = flat.get("user_name").cloned().unwrap_or_default();
        }
    } else if !rec.cmdline.is_empty() || !rec.exe.is_empty() {
        rec.kind = "process".into();
        if rec.cmdline.is_empty() {
            rec.cmdline = rec.exe.clone();
        }
    } else {
        res.problem(format!("{ref_}: not a process/network/file event"));
        return;
    }
    let mut keys: Vec<&String> = flat
        .keys()
        .filter(|k| k.starts_with("Event.EventData.") || k.starts_with("EventData."))
        .collect();
    keys.sort();
    for k in keys {
        let name = k.rsplit('.').next().unwrap_or(k);
        if !name.starts_with('#') {
            alias(&mut rec, name, &flat[k]);
        }
    }
    if let Some(doc) = doc {
        raw_json(&mut rec, "", doc);
    } else {
        raw_map(&mut rec, flat);
    }
    res.records.push(rec);
}

fn url_host(u: &str) -> String {
    let l = u.to_lowercase();
    if !l.starts_with("http://") && !l.starts_with("https://") {
        return String::new();
    }
    host_of_url(u).0
}

fn load_jsonl(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut res = LoadResult::default();
    let first = read_head(path, 1)?;
    if first.first() == Some(&b'[') {
        let text = std::fs::read_to_string(path)?;
        let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&text) else {
            return Err(EndpointError::Message(
                "json array: invalid JSON array".into(),
            ));
        };
        for (i, doc) in arr.iter().enumerate() {
            let mut flat = BTreeMap::new();
            flatten_json(doc, "", &mut flat);
            add_generic(
                &mut res,
                &flat,
                Some(doc),
                &format!("{}[{}]", base_name(&path.to_string_lossy()), i),
            );
        }
        return Ok(res);
    }
    scan_lines(path, &mut res, |res, line, n, over| {
        if over {
            res.problem(format!(
                "{}:{}: line exceeds {MAX_LINE_BYTES} bytes, not read",
                base_name(&path.to_string_lossy()),
                n
            ));
            return;
        }

        let line = line.trim();
        if line.is_empty() {
            return;
        }
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(line) else {
            res.problem(format!("line {n}: invalid JSON"));
            return;
        };
        let mut flat = BTreeMap::new();
        flatten_json(&doc, "", &mut flat);
        add_generic(
            res,
            &flat,
            Some(&doc),
            &format!("{}:{n}", base_name(&path.to_string_lossy())),
        );
    })?;
    Ok(res)
}

fn parse_csv_records(text: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut field = String::new();
    let mut record: Vec<String> = Vec::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            match c {
                '"' => {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        field.push('"');
                    } else {
                        in_quotes = false;
                    }
                }
                _ => field.push(c),
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => {
                    record.push(std::mem::take(&mut field));
                }
                '\n' => {
                    record.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut record));
                }
                '\r' => {}
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    records
}

fn load_csv(path: &Path) -> Result<LoadResult, EndpointError> {
    let text = std::fs::read_to_string(path)?;
    let mut res = LoadResult::default();
    let mut rows = parse_csv_records(&text).into_iter();
    let Some(header) = rows.next() else {
        return Err(EndpointError::Message("csv header: empty file".into()));
    };
    let header: Vec<String> = header
        .iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').trim().to_string())
        .collect();
    for (idx, row) in rows.enumerate() {
        let n = idx + 2;
        let mut flat = BTreeMap::new();
        for (i, v) in row.iter().enumerate() {
            if let Some(h) = header.get(i) {
                flat.insert(h.clone(), v.clone());
            }
        }
        add_generic(
            &mut res,
            &flat,
            None,
            &format!("{}:{n}", base_name(&path.to_string_lossy())),
        );
    }
    Ok(res)
}

// ---------------------------------------------------------------------------
// Zeek
// ---------------------------------------------------------------------------

fn zeek_path_of(f: &BTreeMap<String, String>) -> String {
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or_default();
    if !get("query").is_empty() || !get("qtype_name").is_empty() {
        "dns".into()
    } else if !get("uri").is_empty() || !get("method").is_empty() {
        "http".into()
    } else if !get("request_type").is_empty() {
        "kerberos".into()
    } else if !get("server_name").is_empty()
        || !get("ssl_history").is_empty()
        || !get("cipher").is_empty()
    {
        "ssl".into()
    } else if !get("note").is_empty() {
        "notice".into()
    } else if !get("conn_state").is_empty() || !get("history").is_empty() {
        "conn".into()
    } else if !get("certificate.subject").is_empty() || !get("certificate.serial").is_empty() {
        "x509".into()
    } else if !get("fuid").is_empty() && !get("source").is_empty() {
        "files".into()
    } else if !get("kex_alg").is_empty()
        || !get("auth_attempts").is_empty()
        || !get("host_key").is_empty()
    {
        "ssh".into()
    } else {
        String::new()
    }
}

fn zeek_false(v: &str) -> bool {
    v == "F" || v == "false"
}

fn http_alias(
    r: &mut Record,
    host: &str,
    uri: &str,
    method: &str,
    ua: &str,
    referrer: &str,
    status: &str,
) {
    alias(r, "cs-host", host);
    alias(r, "cs-method", method);
    alias(r, "cs-uri", uri);
    let (stem, query) = match uri.split_once('?') {
        Some((s, q)) => (s, Some(q)),
        None => (uri, None),
    };
    alias(r, "cs-uri-stem", stem);
    if let Some(q) = query {
        alias(r, "cs-uri-query", q);
    }
    alias(r, "cs-user-agent", ua);
    alias(r, "cs-referer", referrer);
    alias(r, "sc-status", status);
    alias(r, "c-useragent", ua);
    alias(r, "cs-referrer", referrer);
    let mut full = uri.to_string();
    if !host.is_empty() && uri.starts_with('/') {
        full = format!("http://{host}{uri}");
    }
    alias(r, "c-uri", &full);
}

fn zeek_record(res: &mut LoadResult, log_path: &str, f: &BTreeMap<String, String>, at: &str) {
    let get = |k: &str| f.get(k).cloned().unwrap_or_default();
    let Some(pt) = parse_time(&get("ts")) else {
        res.problem(format!("{at}: no recognizable timestamp"));
        return;
    };
    let port: i64 = get("id.resp_p").parse().unwrap_or(0);
    match log_path {
        "dns" => {
            if get("query").is_empty() {
                res.ignore();
                return;
            }
            res.records.push(Record {
                time: pt.normalized(),
                kind: "dns".into(),
                dest_host: norm_name(&get("query")),
                source_ip: get("id.orig_h"),
                operation: get("qtype_name"),
                answers: get("answers").replace(',', " "),
                source: "zeek-dns".into(),
                ref_: at.to_string(),
                ..Default::default()
            });
        }
        "http" => {
            let mut host = get("host");
            let (h, _, _) = host_of_url(&host);
            if !h.is_empty() {
                host = h;
            }
            if host.is_empty() {
                host = get("id.resp_h");
            }
            if host.is_empty() {
                res.problem(format!("{at}: http record without host"));
                return;
            }
            let mut r = Record {
                time: pt.normalized(),
                kind: "network".into(),
                dest_host: host.to_lowercase(),
                dest_ip: get("id.resp_h"),
                dest_port: port,
                source_ip: get("id.orig_h"),
                operation: get("method"),
                url: get("uri"),
                source: "zeek-http".into(),
                ref_: at.to_string(),
                ..Default::default()
            };
            if let Ok(c) = get("status_code").parse::<i64>() {
                if c >= 400 {
                    r.failed = format!("HTTP {}", get("status_code"));
                }
            }
            res.records.push(r);
        }
        "ssl" => {
            if get("server_name").is_empty() {
                res.ignore();
                return;
            }
            res.records.push(Record {
                time: pt.normalized(),
                kind: "network".into(),
                dest_host: norm_name(&get("server_name")),
                dest_ip: get("id.resp_h"),
                dest_port: port,
                source_ip: get("id.orig_h"),
                operation: "TLS".into(),
                source: "zeek-ssl".into(),
                ref_: at.to_string(),
                ..Default::default()
            });
        }
        "conn" => {
            if get("id.resp_h").is_empty() {
                res.problem(format!("{at}: conn record without id.resp_h"));
                return;
            }
            res.records.push(Record {
                time: pt.normalized(),
                kind: "network".into(),
                dest_ip: get("id.resp_h"),
                dest_port: port,
                source_ip: get("id.orig_h"),
                operation: get("proto"),
                source: "zeek-conn".into(),
                ref_: at.to_string(),
                ..Default::default()
            });
        }
        "notice" => {
            if get("note").is_empty() {
                res.problem(format!("{at}: notice without note"));
                return;
            }
            let mut p = port;
            if p == 0 {
                if let Ok(v) = get("p").parse::<i64>() {
                    p = v;
                }
            }
            res.records.push(Record {
                time: pt.normalized(),
                kind: KIND_EXTERNAL_ALERT.into(),
                dest_ip: first_non_empty(&[&get("dst"), &get("id.resp_h")]),
                dest_port: p,
                source_ip: first_non_empty(&[&get("src"), &get("id.orig_h")]),
                operation: get("note"),
                source: "zeek-notice".into(),
                ref_: at.to_string(),
                detection: format!("zeek notice {} {:?} (third-party detection)", get("note"), trim_text(&get("msg"), 240)),
                ..Default::default()
            });
        }
        "kerberos" => {
            let mut r = Record {
                time: pt.normalized(),
                kind: "auth".into(),
                dest_ip: get("id.resp_h"),
                dest_port: port,
                source_ip: get("id.orig_h"),
                operation: get("request_type"),
                user: get("client"),
                resource: get("service"),
                source: "zeek-kerberos".into(),
                ref_: at.to_string(),
                ..Default::default()
            };
            if zeek_false(&get("success")) {
                r.failed = first_non_empty(&[&get("error_msg"), "failed"]);
            }
            res.records.push(r);
        }
        "x509" => res.records.push(Record {
            time: pt.normalized(),
            kind: "network".into(),
            operation: "X509".into(),
            source: "zeek-x509".into(),
            ref_: at.to_string(),
            ..Default::default()
        }),
        "files" => res.records.push(Record {
            time: pt.normalized(),
            kind: "file".into(),
            dest_ip: get("id.resp_h"),
            dest_port: port,
            source_ip: get("id.orig_h"),
            operation: get("source"),
            source: "zeek-files".into(),
            ref_: at.to_string(),
            ..Default::default()
        }),
        "ssh" => {
            let mut r = Record {
                time: pt.normalized(),
                kind: "network".into(),
                dest_ip: get("id.resp_h"),
                dest_port: port,
                source_ip: get("id.orig_h"),
                operation: "SSH".into(),
                source: "zeek-ssh".into(),
                ref_: at.to_string(),
                ..Default::default()
            };
            if zeek_false(&get("auth_success")) {
                r.failed = "auth failed".into();
            }
            res.records.push(r);
        }
        _ => res.problem(format!("{at}: UNSUPPORTED Zeek record (not dns, http, ssl, conn, notice, kerberos, x509, files and ssh)")),
    }
}

fn load_zeek(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut res = LoadResult::default();
    let base = base_name(&path.to_string_lossy());
    let mut sep = '\t';
    let mut unset = "-".to_string();
    let mut empty = "(empty)".to_string();
    let mut fields: Vec<String> = Vec::new();
    let mut types: Vec<String> = Vec::new();
    let mut set_sep = ",".to_string();
    let mut log_path = String::new();
    let mut unsupported = false;
    scan_lines(path, &mut res, |res, line, n, over| {
        if over {
            res.problem(format!(
                "{}:{}: line exceeds {MAX_LINE_BYTES} bytes, not read",
                base_name(&path.to_string_lossy()),
                n
            ));
            return;
        }

        let at = format!("{base}:{n}");
        if line.trim().is_empty() {
            return;
        }
        if line.starts_with('{') {
            let Ok(doc) = serde_json::from_str::<serde_json::Value>(line) else {
                res.problem(format!("line {n}: invalid JSON"));
                return;
            };
            let mut flat = BTreeMap::new();
            if let Some(obj) = doc.as_object() {
                for (k, v) in obj {
                    if let Some(arr) = v.as_array() {
                        flat.insert(
                            k.clone(),
                            arr.iter().map(any_str).collect::<Vec<_>>().join(","),
                        );
                    } else {
                        flat.insert(k.clone(), any_str(v));
                    }
                }
            }
            let p = if log_path.is_empty() {
                zeek_path_of(&flat)
            } else {
                log_path.clone()
            };
            let n0 = res.records.len();
            zeek_record(res, &p, &flat, &at);
            if res.records.len() > n0 {
                let r = &mut res.records[n0];
                if r.source == "zeek-dns" {
                    alias(r, "QueryName", &r.dest_host.clone());
                } else if r.source == "zeek-http" {
                    let host = r.dest_host.clone();
                    let uri = r.url.clone();
                    let method = r.operation.clone();
                    let status = flat.get("status_code").cloned().unwrap_or_default();
                    http_alias(
                        r,
                        &host,
                        &uri,
                        &method,
                        flat.get("user_agent")
                            .map(String::as_str)
                            .unwrap_or_default(),
                        flat.get("referrer").map(String::as_str).unwrap_or_default(),
                        &status,
                    );
                }
                raw_json(r, "", &doc);
            }
            return;
        }
        if line.starts_with('#') {
            let Some(rest) = line.strip_prefix('#') else {
                return;
            };
            let (key, val) = rest.split_once(sep).unwrap_or((rest, ""));
            if line.starts_with("#separator") {
                if let Ok(s) = serde_json::from_str::<String>(&format!("\"{}\"", val.trim())) {
                    if !s.is_empty() {
                        sep = s.chars().next().unwrap_or('\t');
                    }
                }
                return;
            }
            match key {
                "path" => {
                    log_path = val.to_string();
                    unsupported = !matches!(
                        log_path.as_str(),
                        "dns"
                            | "http"
                            | "ssl"
                            | "conn"
                            | "notice"
                            | "kerberos"
                            | "x509"
                            | "files"
                            | "ssh"
                    );
                    if unsupported {
                        res.problem(format!("UNSUPPORTED: Zeek {log_path}.log is not read (dns, http, ssl, conn, notice, kerberos, x509, files and ssh are)"));
                    }
                }
                "fields" => fields = val.split(sep).map(str::to_string).collect(),
                "types" => types = val.split(sep).map(str::to_string).collect(),
                "set_separator" => set_sep = val.to_string(),
                "unset_field" => unset = val.to_string(),
                "empty_field" => empty = val.to_string(),
                _ => {}
            }
            return;
        }
        if unsupported {
            res.ignore();
            return;
        }
        if fields.is_empty() {
            res.problem(format!("{at}: data line before the #fields header"));
            return;
        }
        let vals: Vec<&str> = line.split(sep).collect();
        if vals.len() != fields.len() {
            res.problem(format!(
                "{at}: {} fields, header has {}",
                vals.len(),
                fields.len()
            ));
            return;
        }
        let mut flat = BTreeMap::new();
        for (f, v) in fields.iter().zip(vals) {
            if *v != unset && *v != empty {
                flat.insert(f.clone(), v.to_string());
            }
        }
        let p = if log_path.is_empty() {
            zeek_path_of(&flat)
        } else {
            log_path.clone()
        };
        let n0 = res.records.len();
        zeek_record(res, &p, &flat, &at);
        if res.records.len() > n0 {
            let r = &mut res.records[n0];
            if r.source == "zeek-dns" {
                alias(r, "QueryName", &r.dest_host.clone());
            } else if r.source == "zeek-http" {
                let host = r.dest_host.clone();
                let uri = r.url.clone();
                let method = r.operation.clone();
                let status = flat.get("status_code").cloned().unwrap_or_default();
                http_alias(
                    r,
                    &host,
                    &uri,
                    &method,
                    flat.get("user_agent")
                        .map(String::as_str)
                        .unwrap_or_default(),
                    flat.get("referrer").map(String::as_str).unwrap_or_default(),
                    &status,
                );
            }
            for (i, f) in fields.iter().enumerate() {
                if let Some(v) = flat.get(f) {
                    if i < types.len()
                        && (types[i].starts_with("set[") || types[i].starts_with("vector["))
                    {
                        let parts: Vec<&str> = v.split(&set_sep).collect();
                        r.set_raw(f, &parts);
                    } else {
                        r.set_raw(f, &[v.as_str()]);
                    }
                }
            }
        }
    })?;
    Ok(res)
}

// ---------------------------------------------------------------------------
// Squid
// ---------------------------------------------------------------------------

fn squid_line_kind(line: &str) -> Option<&'static str> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() >= 7
        && fields[0].bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && fields[0].contains('.')
        && fields[3].contains('/')
        && fields[3]
            .split('/')
            .nth(1)
            .is_some_and(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return Some("native");
    }
    // common: ip user [date] "METHOD URL ..." status size [result]
    if let Some((before, after)) = line.split_once('[') {
        if let Some((_, rest)) = after.split_once(']') {
            if before.split_whitespace().count() >= 2
                && rest.contains('"')
                && rest.contains(" HTTP")
            {
                return Some("common");
            }
        }
    }
    None
}

fn squid_failure(code: &str, status: &str) -> String {
    if code.contains("DENIED") {
        return code.to_string();
    }
    if let Ok(s) = status.parse::<i64>() {
        if s >= 400 {
            return format!("HTTP {status}");
        }
    }
    String::new()
}

fn squid_raw(r: &mut Record, host: &str) {
    alias(r, "c-ip", &r.source_ip.clone());
    alias(r, "src_ip", &r.source_ip.clone());
    alias(r, "cs-method", &r.operation.clone());
    alias(r, "c-uri", &r.url.clone());
    alias(r, "cs-host", host);
    alias(r, "cs-username", &r.user.clone());
}

fn load_squid(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut res = LoadResult::default();
    let base = base_name(&path.to_string_lossy());
    scan_lines(path, &mut res, |res, line, n, over| {
        if over {
            res.problem(format!(
                "{}:{}: line exceeds {MAX_LINE_BYTES} bytes, not read",
                base_name(&path.to_string_lossy()),
                n
            ));
            return;
        }

        if line.trim().is_empty() {
            return;
        }
        let at = format!("{base}:{n}");
        match squid_line_kind(line) {
            Some("native") => {
                let f: Vec<&str> = line.split_whitespace().collect();
                let Some(pt) = parse_time(f[0]) else {
                    res.problem(format!("{at}: unreadable timestamp"));
                    return;
                };
                let (code, status) = f[3].split_once('/').unwrap_or((f[3], ""));
                let mut r = Record {
                    time: pt.normalized(),
                    source_ip: f[2].to_string(),
                    operation: f[5].to_string(),
                    url: f[6].to_string(),
                    ..Default::default()
                };
                if f.len() > 7 && f[7] != "-" {
                    r.user = f[7].to_string();
                }
                if f.len() > 8 {
                    if let Some((_, ip)) = f[8].split_once('/') {
                        if ip != "-" && !ip.is_empty() {
                            r.dest_ip = ip.to_string();
                        }
                    }
                }
                r.failed = squid_failure(code, status);
                alias(&mut r, "timestamp", f[0]);
                alias(&mut r, "sc-status", status);
                alias(&mut r, "sc-bytes", f[4]);
                alias(&mut r, "x-squid-result", code);
                if f.len() > 8 {
                    alias(&mut r, "x-squid-hierarchy", f[8]);
                }
                let (host, port, _) = host_of_url(&r.url);
                if host.is_empty() || host == "-" {
                    res.problem(format!("{at}: request without a host"));
                    return;
                }
                r.kind = "network".into();
                r.dest_host = host;
                r.dest_port = port;
                r.source = "squid".into();
                r.ref_ = at;
                let host = r.dest_host.clone();
                squid_raw(&mut r, &host);
                if r.operation == "CONNECT" && r.dest_port == 0 {
                    r.dest_port = 443;
                }
                res.records.push(r);
            }
            Some("common") => {
                // ip user [date] "METHOD URL ..." status size [result]
                let Some(bracket) = line.find('[') else {
                    return;
                };
                let Some(close) = line[bracket..].find(']') else {
                    return;
                };
                let date = &line[bracket + 1..bracket + close];
                let Some(pt) = parse_time(date) else {
                    res.problem(format!("{at}: unreadable timestamp {date}"));
                    return;
                };
                let head = &line[..bracket].trim_end();
                let mut head_it = head.split_whitespace();
                let ip = head_it.next().unwrap_or_default().to_string();
                let user = head_it.next().unwrap_or_default().to_string();
                let rest = &line[bracket + close + 1..].trim_start();
                let Some(q1) = rest.find('"') else { return };
                let Some(q2) = rest[q1 + 1..].find('"') else {
                    return;
                };
                let request = &rest[q1 + 1..q1 + 1 + q2];
                let mut parts = request.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let url = parts.next().unwrap_or_default().to_string();
                let tail: Vec<&str> = rest[q1 + 1 + q2 + 1..].split_whitespace().collect();
                let status = tail.first().copied().unwrap_or_default().to_string();
                let size = tail.get(1).copied().unwrap_or_default().to_string();
                let result = tail.get(2).copied().unwrap_or_default().to_string();
                // combined: "referer" "user-agent" follow the size
                if tail.len() >= 4 {
                    if let Some((_, after)) = rest[q1 + 1 + q2 + 1..].split_once('"') {
                        let _ = after;
                    }
                }
                let mut r = Record {
                    time: pt.normalized(),
                    source_ip: ip,
                    operation: method,
                    url,
                    ..Default::default()
                };
                if user != "-" {
                    r.user = user;
                }
                let code = result.split(':').next().unwrap_or_default().to_string();
                r.failed = squid_failure(&code, &status);
                alias(&mut r, "timestamp", date);
                alias(&mut r, "sc-status", &status);
                alias(&mut r, "sc-bytes", &dash(&size));
                alias(&mut r, "x-squid-result", &code);
                let (host, port, _) = host_of_url(&r.url);
                if host.is_empty() || host == "-" {
                    res.problem(format!("{at}: request without a host"));
                    return;
                }
                r.kind = "network".into();
                r.dest_host = host;
                r.dest_port = port;
                r.source = "squid".into();
                r.ref_ = at;
                let host = r.dest_host.clone();
                squid_raw(&mut r, &host);
                if r.operation == "CONNECT" && r.dest_port == 0 {
                    r.dest_port = 443;
                }
                res.records.push(r);
            }
            _ => res.problem(format!("{at}: not a Squid access.log line")),
        }
    })?;
    Ok(res)
}

// ---------------------------------------------------------------------------
// JSON document iteration (shared by falco / cloud / external)
// ---------------------------------------------------------------------------

fn json_lines_probe(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let mut reader = BufReader::with_capacity(64 << 10, file);
    let mut seen = 0;
    let mut buf = String::new();
    loop {
        buf.clear();
        let Ok(n) = reader.read_line(&mut buf) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        let line = buf.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        if seen == 0 && !(line.starts_with('{') && line.len() > 1) {
            return false;
        }
        seen += 1;
        if serde_json::from_str::<serde_json::Value>(line).is_ok() {
            return true;
        }
        if seen >= 5 {
            return false;
        }
    }
}

fn for_each_json_doc<F: FnMut(&mut LoadResult, &serde_json::Value, &str)>(
    path: &Path,
    res: &mut LoadResult,
    wrap_keys: &[&str],
    mut f: F,
) -> Result<(), EndpointError> {
    let base = base_name(&path.to_string_lossy());
    if json_lines_probe(path) {
        return scan_lines(path, res, |res, line, n, over| {
            if over {
                res.problem(format!(
                    "{}:{}: line exceeds {MAX_LINE_BYTES} bytes, not read",
                    base_name(&path.to_string_lossy()),
                    n
                ));
                return;
            }

            let line = line.trim().trim_start_matches('\u{feff}').trim();
            if line.is_empty() {
                return;
            }
            let Ok(doc) = serde_json::from_str::<serde_json::Value>(line) else {
                res.problem(format!("line {n}: invalid JSON"));
                return;
            };
            if res.hash_docs {
                res.doc_sha = sha256_hex(line.as_bytes());
            }
            f(res, &doc, &format!("{base}:{n}"));
        });
    }
    let text = std::fs::read_to_string(path)?;
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        res.problem("json: invalid document".into());
        return Ok(());
    };
    let mut counter = 0usize;
    fn visit(
        v: &serde_json::Value,
        wrap_keys: &[&str],
        res: &mut LoadResult,
        base: &str,
        counter: &mut usize,
        f: &mut dyn FnMut(&mut LoadResult, &serde_json::Value, &str),
    ) {
        match v {
            serde_json::Value::Array(arr) => {
                for e in arr {
                    visit(e, wrap_keys, res, base, counter, f);
                }
            }
            serde_json::Value::Object(_) => {
                for k in wrap_keys {
                    if let Some(inner) = v.get(*k) {
                        if inner.is_array() {
                            visit(inner, wrap_keys, res, base, counter, f);
                            return;
                        }
                    }
                }
                *counter += 1;
                if res.hash_docs {
                    res.doc_sha = sha256_hex(v.to_string().as_bytes());
                }
                f(res, v, &format!("{base} record {counter}"));
            }
            _ => {}
        }
    }
    visit(&value, wrap_keys, res, &base, &mut counter, &mut f);
    Ok(())
}

// ---------------------------------------------------------------------------
// Falco
// ---------------------------------------------------------------------------

fn load_falco(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut res = LoadResult::default();
    let mut unsupported: BTreeMap<String, usize> = BTreeMap::new();
    let mut rules: BTreeMap<String, usize> = BTreeMap::new();
    for_each_json_doc(path, &mut res, &[], |res, doc, ref_| {
        let rule = leaf(doc, "rule");
        let prio = leaf(doc, "priority");
        if rule.is_empty() || prio.is_empty() {
            res.problem(format!("{ref_}: not a Falco alert (no rule/priority)"));
            return;
        }
        let src = leaf(doc, "source");
        if !src.is_empty() && src != "syscall" {
            *unsupported
                .entry(format!("falco source {src}"))
                .or_insert(0) += 1;
            res.skipped += 1;
            return;
        }
        let Some(pt) = parse_time(&first_non_empty(&[
            &leaf(doc, "time"),
            &leaf(doc, "evt.time"),
        ])) else {
            res.problem(format!("{ref_}: no recognizable time"));
            return;
        };
        let of = doc
            .get("output_fields")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let get = |k: &str| of.get(k).map(any_str).unwrap_or_default();
        let mut r = Record {
            time: pt.normalized(),
            source: "falco".into(),
            ref_: ref_.to_string(),
            pid: num_value(of.get("proc.pid")),
            ppid: num_value(of.get("proc.ppid")),
            exe: first_non_empty(&[&get("proc.exepath"), &get("proc.exe")]),
            cmdline: get("proc.cmdline"),
            parent_exe: first_non_empty(&[&get("proc.pexepath"), &get("proc.pname")]),
            user: first_non_empty(&[&get("user.name"), &get("user.uid")]),
            cwd: get("proc.cwd"),
            tty: get("proc.tty"),
            pod: get("k8s.pod.name"),
            k8s_namespace: get("k8s.ns.name"),
            container_id: norm_container_id(&get("container.id")),
            container_name: get("container.name"),
            detection: format!("falco rule {rule:?} priority {prio} (third-party detection)"),
            host: leaf(doc, "hostname"),
            ..Default::default()
        };
        if r.tty == "0" {
            r.tty.clear();
        }
        if r.container_name == "host" {
            r.container_name.clear();
        }
        let mut img =
            first_non_empty(&[&get("container.image.repository"), &get("container.image")]);
        if !img.is_empty() && img != "<NA>" {
            let tag = get("container.image.tag");
            if !tag.is_empty() && tag != "<NA>" {
                img.push(':');
                img.push_str(&tag);
            }
            r.container_image = img;
        }
        let fd_name = get("fd.name");
        let typ = get("evt.type").to_lowercase();
        match typ.as_str() {
            "execve" | "execveat" => r.kind = "process".into(),
            "connect" | "sendto" | "sendmsg" => {
                let mut ip = first_non_empty(&[&get("fd.sip"), &get("fd.rip")]);
                let mut port = num_value(of.get("fd.sport"));
                if port == 0 {
                    port = num_value(of.get("fd.rport"));
                }
                if ip.is_empty() && fd_name.contains("->") {
                    let (h, p) = split_host_port(&fd_name[fd_name.rfind("->").unwrap() + 2..]);
                    ip = h;
                    port = p;
                }
                if (get("fd.type") == "unix" || (fd_name.contains('/') && ip.is_empty()))
                    && fd_name.contains('/')
                {
                    r.kind = "file".into();
                    r.file_op = "open".into();
                    r.operation = typ.clone();
                    if let Some(i) = fd_name.rfind("->") {
                        let tail = &fd_name[i + 2..];
                        if let Some(s) = tail.split_whitespace().next() {
                            r.file_path = s.to_string();
                        }
                    } else if let Some(s) = fd_name.split_whitespace().next() {
                        r.file_path = s.to_string();
                    }
                } else if !ip.is_empty() {
                    r.kind = "network".into();
                    r.dest_ip = ip;
                    r.dest_port = port;
                } else {
                    r.kind = "syscall".into();
                    r.operation = typ.clone();
                    r.resource = fd_name.clone();
                }
            }
            "open" | "openat" | "openat2" | "creat" | "unlink" | "unlinkat" | "rename"
            | "renameat" | "renameat2" | "chmod" | "fchmodat" | "truncate" => {
                let p = first_non_empty(&[
                    &fd_name,
                    &get("evt.arg.name"),
                    &get("evt.arg.path"),
                    &get("fs.path.name"),
                ]);
                if p.is_empty() {
                    r.kind = "syscall".into();
                    r.operation = typ.clone();
                } else {
                    r.kind = "file".into();
                    r.file_path = p;
                    let flags = get("evt.arg.flags");
                    r.file_op = if typ.starts_with("unlink") {
                        "delete".into()
                    } else if typ == "creat" || flags.contains("O_CREAT") {
                        "create".into()
                    } else if typ.starts_with("open")
                        && !flags.contains("O_WRONLY")
                        && !flags.contains("O_RDWR")
                        && !flags.contains("O_TRUNC")
                    {
                        "open".into()
                    } else {
                        "modify".into()
                    };
                }
            }
            "" => {
                if r.cmdline.is_empty() && r.exe.is_empty() {
                    res.problem(format!(
                        "{ref_}: Falco alert without evt.type or process fields"
                    ));
                    return;
                }
                r.kind = "process".into();
            }
            _ => {
                r.kind = "syscall".into();
                r.operation = typ.clone();
                let mut parts: Vec<String> = Vec::new();
                if let Some(obj) = of.as_object() {
                    for (k, v) in obj {
                        if let Some(arg) = k.strip_prefix("evt.arg.") {
                            let s = any_str(v);
                            if !s.is_empty() {
                                parts.push(format!("{arg}={s}"));
                            }
                        }
                    }
                }
                parts.sort();
                if !fd_name.is_empty() {
                    parts.push(fd_name.clone());
                }
                r.resource = trim_text(&parts.join(" "), 512);
            }
        }
        if r.kind == "process" && r.cmdline.is_empty() {
            r.cmdline = first_non_empty(&[&r.exe.clone(), &get("proc.name")]);
        }
        if *rules.entry(rule.clone()).or_insert(0) == 0 {
            res.notice(format!(
                "Falco (third-party detection, not an dfir-AI finding): rule {rule:?} [{prio}] first at {}: {}",
                pt.normalized(),
                trim_text(&leaf(doc, "output"), 240)
            ));
        }
        *rules.get_mut(&rule).unwrap() += 1;
        alias(&mut r, "Image", &get("proc.exepath"));
        alias(&mut r, "ParentImage", &get("proc.pexepath"));
        let cwd = r.cwd.clone();
        alias(&mut r, "CurrentDirectory", &cwd);
        match r.kind.as_str() {
            "process" => alias(&mut r, "CommandLine", &get("proc.cmdline")),
            "file" => {
                let fp = r.file_path.clone();
                alias(&mut r, "TargetFilename", &fp);
            }
            _ => {}
        }
        raw_json(&mut r, "", doc);
        res.records.push(r);
    })?;
    for (k, v) in &unsupported {
        res.note(format!("UNSUPPORTED: {v} {k} record(s): Falco plugin events are not host telemetry; import that source's own log instead"));
    }
    Ok(res)
}

// ---------------------------------------------------------------------------
// Cloud audit
// ---------------------------------------------------------------------------

fn resource_names(m: &serde_json::Map<String, serde_json::Value>) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in m {
        let lk = k.to_lowercase();
        if !(lk.contains("name")
            || lk.ends_with("id")
            || lk.contains("identifier")
            || lk.contains("arn")
            || lk == "bucket")
        {
            continue;
        }
        match v {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Object(inner) => {
                if let Some(items) = inner.get("items").and_then(|v| v.as_array()) {
                    for it in items {
                        if let Some(obj) = it.as_object() {
                            out.extend(resource_names(obj));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out.sort();
    out
}

fn cloud_record(doc: &serde_json::Value) -> Option<Record> {
    if !leaf(doc, "eventSource").is_empty() && !leaf(doc, "eventName").is_empty() {
        cloud_trail(doc)
    } else if doc.get("protoPayload").is_some() {
        gcp_audit(doc)
    } else if doc.get("operationName").is_some() {
        azure_activity(doc)
    } else {
        None
    }
}

fn cloud_trail(doc: &serde_json::Value) -> Option<Record> {
    let pt = parse_time(&leaf(doc, "eventTime"))?;
    let svc = leaf(doc, "eventSource")
        .trim_end_matches(".amazonaws.com")
        .to_string();
    let mut names: Vec<String> = Vec::new();
    if let Some(rp) = doc.get("requestParameters").and_then(|v| v.as_object()) {
        names.extend(resource_names(rp));
    }
    if let Some(rs) = doc.get("resources").and_then(|v| v.as_array()) {
        for x in rs {
            if let Some(arn) = x.get("ARN").and_then(|v| v.as_str()) {
                names.push(arn.to_string());
            }
        }
    }
    let mut seen = HashSet::new();
    let resource = names
        .into_iter()
        .filter(|s| !s.is_empty() && seen.insert(s.clone()))
        .collect::<Vec<_>>()
        .join(" ");
    Some(Record {
        time: pt.normalized(),
        kind: "cloud".into(),
        provider: "aws".into(),
        source: "cloudtrail".into(),
        operation: format!("{svc}:{}", leaf(doc, "eventName")),
        user: first_non_empty(&[
            &leaf(doc, "userIdentity.arn"),
            &leaf(doc, "userIdentity.principalId"),
            &leaf(doc, "userIdentity.userName"),
        ]),
        source_ip: leaf(doc, "sourceIPAddress"),
        failed: leaf(doc, "errorCode"),
        resource,
        ..Default::default()
    })
}

fn azure_sources(category: &str) -> &'static str {
    match category.to_lowercase().as_str() {
        "auditevent" => "azure-keyvault",
        "storageread" | "storagewrite" | "storagedelete" => "azure-storage-log",
        "applicationgatewayaccesslog" => "azure-appgw",
        "frontdooraccesslog" => "azure-frontdoor",
        _ => "azure-activity",
    }
}

fn azure_activity(doc: &serde_json::Value) -> Option<Record> {
    let pt = parse_time(&first_non_empty(&[
        &leaf(doc, "eventTimestamp"),
        &leaf(doc, "time"),
        &leaf(doc, "submissionTimestamp"),
    ]))?;
    let op = first_non_empty(&[
        &leaf(doc, "operationName.value"),
        &leaf(doc, "operationName"),
    ]);
    let status = first_non_empty(&[
        &leaf(doc, "status.value"),
        &leaf(doc, "resultType"),
        &leaf(doc, "status"),
    ]);
    let mut r = Record {
        time: pt.normalized(),
        kind: "cloud".into(),
        provider: "azure".into(),
        source: azure_sources(&leaf(doc, "category")).to_string(),
        operation: op.to_lowercase(),
        resource: first_non_empty(&[&leaf(doc, "resourceId"), &leaf(doc, "resourceUri")]),
        user: first_non_empty(&[
            &leaf(doc, "caller"),
            &leaf(doc, "identity.claims.name"),
            &leaf(doc, "identity.claims.appid"),
        ]),
        source_ip: first_non_empty(&[
            &leaf(doc, "httpRequest.clientIpAddress"),
            &leaf(doc, "callerIpAddress"),
        ]),
        ..Default::default()
    };
    if status.eq_ignore_ascii_case("Failed") {
        r.failed = first_non_empty(&[
            &leaf(doc, "subStatus.value"),
            &leaf(doc, "properties.statusCode"),
            "Failed",
        ]);
    }
    if r.source == "azure-keyvault"
        && !r
            .resource
            .to_uppercase()
            .contains("/MICROSOFT.KEYVAULT/VAULTS/")
    {
        r.source = "azure-activity".into();
    }
    if op.is_empty() {
        return None;
    }
    Some(r)
}

fn gcp_audit(doc: &serde_json::Value) -> Option<Record> {
    let pt = parse_time(&first_non_empty(&[
        &leaf(doc, "timestamp"),
        &leaf(doc, "receiveTimestamp"),
    ]))?;
    let method = leaf(doc, "protoPayload.methodName");
    if method.is_empty() {
        return None;
    }
    let mut r = Record {
        time: pt.normalized(),
        kind: "cloud".into(),
        provider: "gcp".into(),
        source: "gcp-audit".into(),
        operation: format!("{} {}", leaf(doc, "protoPayload.serviceName"), method)
            .trim()
            .to_string(),
        resource: leaf(doc, "protoPayload.resourceName"),
        user: leaf(doc, "protoPayload.authenticationInfo.principalEmail"),
        source_ip: leaf(doc, "protoPayload.requestMetadata.callerIp"),
        ..Default::default()
    };
    if let Some(code) = dig_value(doc, "protoPayload.status.code").and_then(|v| v.as_f64()) {
        if code != 0.0 {
            r.failed = format!("status {}", code as i64);
        }
    }
    Some(r)
}

fn cloud_raw(r: &mut Record, doc: &serde_json::Value) {
    if r.provider == "azure" {
        alias(r, "operationName", &leaf(doc, "operationName.value"));
        if leaf(doc, "category").to_lowercase().ends_with("signinlogs") {
            alias(r, "ResultType", &leaf(doc, "resultType"));
            alias(r, "userAgent", &leaf(doc, "properties.userAgent"));
            if doc.get("UserPrincipalName").is_none() {
                alias(
                    r,
                    "UserPrincipalName",
                    &leaf(doc, "properties.userPrincipalName"),
                );
            }
            if doc.get("IPAddress").is_none() {
                alias(
                    r,
                    "IPAddress",
                    &first_non_empty(&[
                        &leaf(doc, "properties.ipAddress"),
                        &leaf(doc, "callerIpAddress"),
                    ]),
                );
            }
        }
    }
    raw_json(r, "", doc);
}

fn load_cloud(path: &Path) -> Result<LoadResult, EndpointError> {
    let text = std::fs::read_to_string(path)?;
    let mut res = LoadResult::default();
    let base = base_name(&path.to_string_lossy());
    let mut n = 0usize;
    fn visit(v: &serde_json::Value, res: &mut LoadResult, base: &str, n: &mut usize) {
        match v {
            serde_json::Value::Array(arr) => {
                for e in arr {
                    visit(e, res, base, n);
                }
            }
            serde_json::Value::Object(_) => {
                for k in ["Records", "value", "records", "entries"] {
                    if let Some(inner) = v.get(k) {
                        if inner.is_array() {
                            visit(inner, res, base, n);
                            return;
                        }
                    }
                }
                *n += 1;
                if let Some(mut r) = cloud_record(v) {
                    r.ref_ = format!("{base} record {n}");
                    cloud_raw(&mut r, v);
                    res.records.push(r);
                } else {
                    res.skipped += 1;
                }
            }
            _ => {}
        }
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        res.problem("json: invalid document".into());
        return Ok(res);
    };
    visit(&value, &mut res, &base, &mut n);
    Ok(res)
}

// ---------------------------------------------------------------------------
// External alert v1 / OCSF
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Alert {
    pub engine: String,
    pub engine_version: String,
    pub rule_id: String,
    pub rule_name: String,
    pub rule_rev: String,
    pub severity: String,
    pub confidence: String,
}

pub fn alert_meta(r: &Record) -> Alert {
    let get = |k: &str| {
        r.raw
            .get(k)
            .and_then(|v| v.first().cloned())
            .unwrap_or_default()
    };
    if r.source == "wazuh-alert" {
        return Alert {
            engine: "wazuh".into(),
            engine_version: get("manager.version"),
            rule_id: get("rule.id"),
            rule_name: get("rule.description"),
            severity: get("rule.level"),
            ..Default::default()
        };
    }
    if r.source == "suricata" {
        return Alert {
            engine: "suricata".into(),
            rule_id: get("alert.signature_id"),
            rule_name: get("alert.signature"),
            rule_rev: get("alert.rev"),
            severity: get("alert.severity"),
            confidence: get("alert.metadata.confidence"),
            ..Default::default()
        };
    }
    if !get("class_uid").is_empty() {
        return Alert {
            engine: get("metadata.product.name"),
            engine_version: get("metadata.product.version"),
            rule_id: first_non_empty(&[
                &get("finding_info.analytic.uid"),
                &get("finding_info.uid"),
            ]),
            rule_name: first_non_empty(&[
                &get("finding_info.analytic.name"),
                &get("finding_info.title"),
            ]),
            severity: first_non_empty(&[&get("severity"), &get("severity_id")]).to_lowercase(),
            ..Default::default()
        };
    }
    Alert {
        engine: get("engine"),
        engine_version: get("engine_version"),
        rule_id: get("rule_id"),
        rule_name: get("rule_name"),
        severity: get("severity").to_lowercase(),
        ..Default::default()
    }
}

fn load_external_alert_v1(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut res = LoadResult {
        hash_docs: true,
        ..Default::default()
    };
    for_each_json_doc(path, &mut res, &[], |res, doc, ref_| {
        let ocsf = !leaf(doc, "class_uid").is_empty();
        if ocsf && leaf(doc, "class_uid") != OCSF_DETECTION_FINDING {
            res.problem(format!(
                "{ref_}: OCSF class_uid {} is not a Detection Finding (2004)",
                leaf(doc, "class_uid")
            ));
            return;
        }
        let mut r = Record {
            kind: KIND_EXTERNAL_ALERT.into(),
            source: "external-alert-v1".into(),
            ref_: ref_.to_string(),
            alert_sha256: res.doc_sha.clone(),
            ..Default::default()
        };
        raw_json(&mut r, "", doc);
        let m = alert_meta(&r);
        if m.engine.is_empty() || m.rule_id.is_empty() {
            res.problem(format!("{ref_}: alert without engine or rule_id"));
            return;
        }
        let pt = if ocsf {
            epoch_millis(&leaf(doc, "time"))
        } else {
            parse_time(&leaf(doc, "time"))
        };
        let Some(pt) = pt else {
            res.problem(format!("{ref_}: no recognizable time"));
            return;
        };
        r.time = pt.normalized();
        if ocsf {
            r.host = leaf(doc, "device.hostname");
            r.lineage = lineage_of(&leaf(doc, "raw_data"));
        } else {
            r.host = leaf(doc, "host");
            r.lineage = lineage_of(&first_non_empty(&[
                &leaf(doc, "raw.full_log"),
                &leaf(doc, "raw.message"),
                &leaf(doc, "raw.event.original"),
            ]));
        }
        r.operation = m.rule_id.clone();
        r.detection = format!(
            "{} rule {} severity {} {:?} (third-party detection)",
            trim_text(&m.engine, 80),
            trim_text(&m.rule_id, 120),
            trim_text(&m.severity, 20),
            trim_text(&m.rule_name, 240)
        );
        res.records.push(r);
    })?;
    Ok(res)
}

// ---------------------------------------------------------------------------
// Unified log
// ---------------------------------------------------------------------------

fn ul_sender(image: &str, subsystem: &str) -> Option<&'static str> {
    let entry = match image {
        "/usr/bin/sudo" => ("sudo", &["", "com.apple.sudo"][..]),
        "/usr/bin/su" => ("su", &["", "com.apple.su"][..]),
        "/usr/bin/login" => ("login", &["", "com.apple.login"][..]),
        "/usr/sbin/sshd" => ("sshd", &["", "com.openssh.sshd"][..]),
        "/usr/libexec/sshd-session" => ("sshd", &["", "com.openssh.sshd"][..]),
        "/usr/libexec/opendirectoryd" => ("opendirectoryd", &["com.apple.opendirectoryd"][..]),
        "/System/Library/Frameworks/Security.framework/Versions/A/MachServices/authd.xpc/Contents/MacOS/authd" => {
            ("authd", &["com.apple.Authorization"][..])
        }
        "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow" => {
            ("loginwindow", &["com.apple.loginwindow.logging"][..])
        }
        "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd" => ("tccd", &["com.apple.TCC"][..]),
        _ => return None,
    };
    if entry.1.contains(&subsystem) {
        Some(entry.0)
    } else {
        None
    }
}

fn ul_operation(subsystem: &str, category: &str, prog: &str) -> String {
    if !subsystem.is_empty() && !category.is_empty() {
        clip(&format!("{subsystem}/{category}"), 256)
    } else if !subsystem.is_empty() {
        clip(subsystem, 256)
    } else {
        clip(prog, 256)
    }
}

fn auth_record(
    prog: &str,
    msg: &str,
    pid: i64,
    pt: ParsedTime,
    ref_: &str,
    source: &str,
) -> Option<Record> {
    let msg = msg.trim();
    match prog {
        "sudo" => {
            // user : [note ; ] [TTY=.. ; ] PWD=.. ; USER=.. ; [.. ; ] COMMAND=..
            let (user, rest) = msg.split_once(" : ")?;
            let cmd_at = rest.rfind(" COMMAND=")?;
            let cmd = rest[cmd_at + " COMMAND=".len()..].trim();
            if cmd.is_empty() {
                return None;
            }
            let mut tty = String::new();
            let mut pwd = String::new();
            let mut to_user = String::new();
            let mut failed = String::new();
            for seg in rest[..cmd_at].split(" ; ") {
                if let Some(v) = seg.strip_prefix("TTY=") {
                    tty = v.to_string();
                } else if let Some(v) = seg.strip_prefix("PWD=") {
                    pwd = v.to_string();
                } else if let Some(v) = seg.strip_prefix("USER=") {
                    to_user = v.to_string();
                } else if !seg.is_empty() && !seg.contains('=') {
                    failed = seg.to_string();
                }
            }
            let mut r = Record {
                time: pt.normalized(),
                kind: "process".into(),
                pid,
                user: user.to_string(),
                cmdline: cmd.to_string(),
                resource: format!("USER={to_user}"),
                cwd: pwd,
                tty,
                priv_from: user.to_string(),
                priv_to: to_user,
                source: source.to_string(),
                ref_: ref_.to_string(),
                ..Default::default()
            };
            r.exe = first_field(cmd);
            if !failed.is_empty() {
                r.failed = failed;
            }
            Some(r)
        }
        "sshd" => {
            if let Some(rest) = msg.strip_prefix("Accepted ") {
                let mut it = rest.split_whitespace();
                let method = it.next()?.to_string();
                if it.next() != Some("for") {
                    return None;
                }
                let user = it.next()?;
                let from = it.next()?;
                let _port = it.next()?;
                return Some(Record {
                    time: pt.normalized(),
                    kind: "auth".into(),
                    pid,
                    operation: format!("ssh-accept {method}"),
                    user: user.to_string(),
                    source_ip: from.to_string(),
                    source: source.to_string(),
                    ref_: ref_.to_string(),
                    ..Default::default()
                });
            }
            if let Some(rest) = msg.strip_prefix("Failed ") {
                let mut it = rest.split_whitespace();
                let method = it.next()?.to_string();
                let _for = it.next()?;
                let user = it.next()?;
                let _from = it.next()?;
                let ip = it.next()?;
                return Some(Record {
                    time: pt.normalized(),
                    kind: "auth".into(),
                    pid,
                    operation: format!("ssh-fail {method}"),
                    user: user.to_string(),
                    source_ip: ip.to_string(),
                    failed: "authentication failed".into(),
                    source: source.to_string(),
                    ref_: ref_.to_string(),
                    ..Default::default()
                });
            }
            if let Some(rest) = msg.strip_prefix("Invalid user ") {
                let mut it = rest.split_whitespace();
                let user = it.next()?.to_string();
                let _from = it.next()?;
                let ip = it.next()?;
                return Some(Record {
                    time: pt.normalized(),
                    kind: "auth".into(),
                    pid,
                    operation: "ssh-invalid-user".into(),
                    user,
                    source_ip: ip.to_string(),
                    failed: "invalid user".into(),
                    source: source.to_string(),
                    ref_: ref_.to_string(),
                    ..Default::default()
                });
            }
            None
        }
        "su" => {
            if let Some(rest) = msg.strip_prefix("pam_unix(su") {
                if let Some(opened) = rest.split_once("): session opened for user ") {
                    let (to, by) = opened.1.split_once(" by ")?;
                    let to = to.split('(').next().unwrap_or(to).trim();
                    let by = by.split('(').next().unwrap_or(by).trim();
                    return Some(Record {
                        time: pt.normalized(),
                        kind: "auth".into(),
                        pid,
                        operation: "su".into(),
                        resource: to.to_string(),
                        user: by.to_string(),
                        priv_from: by.to_string(),
                        priv_to: to.to_string(),
                        source: source.to_string(),
                        ref_: ref_.to_string(),
                        ..Default::default()
                    });
                }
            }
            None
        }
        _ => None,
    }
}

fn load_unified_log(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut res = LoadResult::default();
    let base = base_name(&path.to_string_lossy());
    let first = read_head(path, 4096)?;
    let trimmed = trim_bom_ws(&first);
    if trimmed.starts_with(b"[") {
        let text = std::fs::read_to_string(path)?;
        let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&text) else {
            return Err(EndpointError::Message(
                "unified log json array: invalid JSON".into(),
            ));
        };
        for (i, doc) in arr.iter().enumerate() {
            unified_entry(&mut res, doc, &format!("{base}[{i}]"));
        }
        return Ok(res);
    }
    scan_lines(path, &mut res, |res, line, n, over| {
        if over {
            res.problem(format!(
                "{}:{}: line exceeds {MAX_LINE_BYTES} bytes, not read",
                base_name(&path.to_string_lossy()),
                n
            ));
            return;
        }

        let line = line.trim();
        if line.is_empty() {
            return;
        }
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(line) else {
            res.problem(format!("line {n}: invalid JSON"));
            return;
        };
        unified_entry(res, &doc, &format!("{base}:{n}"));
    })?;
    Ok(res)
}

fn unified_entry(res: &mut LoadResult, doc: &serde_json::Value, ref_: &str) {
    let event_message = doc.get("eventMessage").cloned();
    let finished = doc.get("finished").and_then(|v| v.as_i64());
    if event_message.is_none()
        && doc
            .get("timestamp")
            .and_then(|v| v.as_str())
            .is_none_or(str::is_empty)
        && finished.is_some()
    {
        return; // {"count":N,"finished":1} trailer
    }
    let Some(pt) = doc
        .get("timestamp")
        .and_then(|v| v.as_str())
        .and_then(parse_time)
    else {
        res.problem(format!("{ref_}: no recognizable timestamp"));
        return;
    };
    let msg = event_message
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    if doc.get("eventType").and_then(|v| v.as_str()) == Some("lossEvent") {
        res.notice("unified log lossEvent record(s): the log itself reports dropped messages in this range".into());
    }
    let image = leaf(doc, "processImagePath");
    let subsystem = leaf(doc, "subsystem");
    let category = leaf(doc, "category");
    let pid = num_value(doc.get("processID"));
    let mut r = Record {
        time: pt.normalized(),
        source: "unifiedlog".into(),
        ref_: ref_.to_string(),
        pid,
        exe: clip(&image, 1024),
        ..Default::default()
    };
    if let Some(uid) = doc.get("userID") {
        let s = match uid {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            _ => String::new(),
        };
        if !s.is_empty() && s != "null" {
            r.uid = clip(&s, 16);
        }
    }
    match ul_sender(&image, &subsystem) {
        Some("tccd") => {
            r.kind = KIND_TCC.into();
            r.operation = format!("tcc {}", category).trim().to_string();
            r.resource = msg
                .split_whitespace()
                .find(|w| {
                    w.starts_with("kTCCService")
                        && w.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
                .unwrap_or_default()
                .to_string();
            r.message = clip(&msg, 1024);
        }
        Some(prog) => {
            if let Some(mut ar) = auth_record(prog, &msg, pid, pt, ref_, "unifiedlog") {
                ar.exe = r.exe.clone();
                ar.uid = r.uid.clone();
                ar.message = clip(&msg, 1024);
                if ar.kind == "process" {
                    ar.kind = KIND_LOG.into();
                    ar.operation = "sudo-command".into();
                }
                res.records.push(ar);
                return;
            }
            r.kind = "auth".into();
            r.operation = ul_operation(&subsystem, &category, prog);
            r.message = clip(&msg, 1024);
        }
        None => {
            r.kind = KIND_LOG.into();
            r.operation = ul_operation(&subsystem, &category, &base_name(&image));
            r.message = clip(&msg, 1024);
        }
    }
    res.records.push(r);
}

// ---------------------------------------------------------------------------
// eslogger
// ---------------------------------------------------------------------------

fn es_uid_string(v: Option<&serde_json::Value>) -> String {
    match v {
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::Object(m)) => m.get("uid").map(any_str).unwrap_or_default(),
        _ => String::new(),
    }
}

fn set_actor(r: &mut Record, pr: &serde_json::Value) {
    let token = pr
        .get("audit_token")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    r.pid = num_value(token.get("pid"));
    r.ppid = num_value(pr.get("ppid"));
    r.orig_ppid = num_value(pr.get("original_ppid"));
    if let Some(resp) = pr.get("responsible_audit_token") {
        let resp_pid = num_value(resp.get("pid"));
        if resp_pid != 0 && resp_pid != r.pid {
            r.resp_pid = resp_pid;
        }
    }
    r.exe = clip(&leaf(pr, "executable.path"), 1024);
    let mut tok = String::new();
    if num_value(token.get("pid")) != 0 || num_value(token.get("pidversion")) != 0 {
        tok = format!(
            "pid={} pidversion={}",
            num_value(token.get("pid")),
            num_value(token.get("pidversion"))
        );
        for (k, name) in [
            ("euid", "euid"),
            ("ruid", "ruid"),
            ("auid", "auid"),
            ("asid", "asid"),
        ] {
            if let Some(v) = token.get(k) {
                if !v.is_null() {
                    tok.push_str(&format!(" {name}={}", any_str(v)));
                }
            }
        }
    }
    r.audit_token = tok;
    r.signing_id = clip(&leaf(pr, "signing_id"), 1024);
    r.team_id = clip(&leaf(pr, "team_id"), 64);
    r.cdhash = cdhash_of(pr.get("cdhash"));
    r.platform_binary = pr
        .get("is_platform_binary")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    r.uid = es_uid_string(token.get("ruid"));
    r.euid = es_uid_string(token.get("euid"));
    r.proc_session = num_value(pr.get("session_id"));
    r.tty = clip(&leaf(pr, "tty.path"), 1024);
}

fn cdhash_of(v: Option<&serde_json::Value>) -> String {
    let Some(v) = v else { return String::new() };
    if let Some(s) = v.as_str() {
        return clip(&s.to_uppercase(), 128);
    }
    if let Some(arr) = v.as_array() {
        if arr.len() <= 64 {
            let bytes: Vec<u8> = arr
                .iter()
                .filter_map(|x| x.as_u64().map(|n| n as u8))
                .collect();
            if bytes.len() == arr.len() {
                return bytes.iter().map(|b| format!("{b:02X}")).collect();
            }
        }
    }
    String::new()
}

fn join_args(args: &[String]) -> String {
    let mut out = String::new();
    for (i, a) in args.iter().enumerate() {
        if i == 256 {
            out.push_str(&format!(" …({} more args)", args.len() - i));
            break;
        }
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&clip(a, 4096));
        if out.len() > 32 << 10 {
            return clip(&out, 32 << 10);
        }
    }
    out
}

fn join_path(dir: &str, name: &str) -> String {
    if name.is_empty() {
        dir.to_string()
    } else {
        format!("{}/{}", dir.trim_end_matches('/'), name)
    }
}

fn file_url_path(u: &str) -> String {
    if let Some(rest) = u.strip_prefix("file://") {
        if let Some(path) = rest.split(['?', '#']).next() {
            if !path.is_empty() {
                return path.to_string();
            }
        }
    }
    u.to_string()
}

fn raw_text(v: Option<&serde_json::Value>) -> String {
    match v {
        Some(serde_json::Value::String(s)) => clip(s, 64),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

struct EsParser {
    res: LoadResult,
    exe_of: HashMap<i64, String>,
    types: BTreeMap<String, usize>,
    schemas: BTreeMap<i64, usize>,
    versions: BTreeMap<i64, usize>,
    ignored: usize,
}

impl EsParser {
    fn new() -> Self {
        Self {
            res: LoadResult::default(),
            exe_of: HashMap::new(),
            types: BTreeMap::new(),
            schemas: BTreeMap::new(),
            versions: BTreeMap::new(),
            ignored: 0,
        }
    }

    fn remember(&mut self, pid: i64, exe: &str) {
        if self.exe_of.len() < (1 << 16) || self.exe_of.contains_key(&pid) {
            self.exe_of.insert(pid, exe.to_string());
        }
    }

    fn line(&mut self, line: &str, ref_: &str) -> Option<Record> {
        let line = line.trim();
        if line.is_empty() {
            return None;
        }
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(line) else {
            self.res.problem(format!("{ref_}: invalid JSON"));
            return None;
        };
        let Some(event) = doc.get("event").and_then(|v| v.as_object()) else {
            self.res.problem(format!(
                "{ref_}: not an eslogger message (event object has 0 keys, want 1)"
            ));
            return None;
        };
        if event.len() != 1 {
            self.res.problem(format!(
                "{ref_}: not an eslogger message (event object has {} keys, want 1)",
                event.len()
            ));
            return None;
        }
        let (typ, body) = event.iter().next().unwrap();
        if let Some(sv) = doc.get("schema_version").and_then(|v| v.as_i64()) {
            *self.schemas.entry(sv).or_insert(0) += 1;
        }
        if let Some(v) = doc.get("version").and_then(|v| v.as_i64()) {
            *self.versions.entry(v).or_insert(0) += 1;
        }
        *self.types.entry(typ.clone()).or_insert(0) += 1;
        let Some(pt) = doc
            .get("time")
            .and_then(|v| v.as_str())
            .and_then(parse_time)
        else {
            self.res
                .problem(format!("{ref_}: no recognizable timestamp"));
            return None;
        };
        if let Some(seq) = doc.get("seq_num").and_then(|v| v.as_u64()) {
            self.res
                .seq_observe(&format!("eslogger/{typ}"), seq, &pt.normalized(), false);
        }
        if let Some(g) = doc.get("global_seq_num").and_then(|v| v.as_u64()) {
            self.res
                .seq_observe("eslogger/global", g, &pt.normalized(), false);
        }
        if let Some(proc) = doc.get("process") {
            let pid = num_value(proc.get("audit_token").and_then(|t| t.get("pid")));
            let exe = leaf(proc, "executable.path");
            if pid != 0 && !exe.is_empty() {
                self.remember(pid, &exe);
            }
        }
        let mut r = Record {
            time: pt.normalized(),
            source: "eslogger".into(),
            ref_: ref_.to_string(),
            operation: typ.clone(),
            ..Default::default()
        };
        if let Some(seq) = doc.get("seq_num").and_then(|v| v.as_u64()) {
            r.seq = seq;
            r.seq_domain = format!("eslogger/{typ}");
        }
        if let Some(g) = doc.get("global_seq_num").and_then(|v| v.as_u64()) {
            r.global_seq = g;
        }
        if let Some(proc) = doc.get("process") {
            set_actor(&mut r, proc);
        }
        let mapped = self.map_event(&mut r, typ, body, ref_);
        if !mapped {
            *self.res.unsupported.entry(typ.clone()).or_insert(0) += 1;
            self.res.skipped += 1;
            return None;
        }
        raw_json(&mut r, "", &doc);
        self.res.records.push(r.clone());
        self.res.seq_kind(&r.seq_domain.clone(), &r.kind.clone());
        Some(r)
    }

    fn file_rec(
        &mut self,
        r: &mut Record,
        path: Option<&str>,
        truncated: bool,
        op: &str,
        ref_: &str,
    ) -> bool {
        let Some(path) = path.filter(|p| !p.is_empty()) else {
            self.res
                .problem(format!("{ref_}: {} event without a file path", r.operation));
            return false;
        };
        r.kind = "file".into();
        r.file_op = op.to_string();
        r.file_path = clip(path, 1024);
        if truncated {
            r.file_path.push_str(" (truncated by Endpoint Security)");
        }
        alias(r, "TargetFilename", &r.file_path.clone());
        alias(r, "Image", &r.exe.clone());
        true
    }

    fn map_event(
        &mut self,
        r: &mut Record,
        typ: &str,
        body: &serde_json::Value,
        ref_: &str,
    ) -> bool {
        match typ {
            "exec" => {
                let Some(target) = body.get("target") else {
                    self.res
                        .problem(format!("{ref_}: exec event without target"));
                    return true;
                };
                set_actor(r, target);
                r.kind = "process".into();
                let args: Vec<String> = body
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                r.cmdline = join_args(&args);
                alias(r, "Image", &r.exe.clone());
                alias(r, "CommandLine", &r.cmdline.clone());
                if let Some(cwd) = body
                    .get("cwd")
                    .and_then(|v| v.get("path"))
                    .and_then(|v| v.as_str())
                {
                    alias(r, "CurrentDirectory", &clip(cwd, 1024));
                    r.cwd = clip(cwd, 1024);
                }
                if r.cmdline.is_empty() {
                    r.cmdline = r.exe.clone();
                }
                r.parent_exe = self.exe_of.get(&r.ppid).cloned().unwrap_or_default();
                if r.pid != 0 && !r.exe.is_empty() {
                    self.remember(r.pid, &r.exe.clone());
                }
                true
            }
            "fork" => {
                let Some(child) = body.get("child") else {
                    self.res
                        .problem(format!("{ref_}: fork event without child"));
                    return true;
                };
                let parent_exe = r.exe.clone();
                set_actor(r, child);
                r.kind = KIND_PROCESS_FORK.into();
                r.parent_exe = parent_exe;
                if r.pid != 0 && !r.exe.is_empty() {
                    self.remember(r.pid, &r.exe.clone());
                }
                true
            }
            "exit" => {
                r.kind = KIND_PROCESS_EXIT.into();
                if let Some(stat) = body.get("stat").and_then(|v| v.as_i64()) {
                    r.resource = format!("stat={stat}");
                }
                true
            }
            "open" | "write" | "truncate" => {
                let f = body.get("file").or_else(|| body.get("target"));
                let op = if typ == "open" { "open" } else { "modify" };
                self.file_rec(
                    r,
                    f.and_then(|v| v.get("path")).and_then(|v| v.as_str()),
                    f.and_then(|v| v.get("truncated"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    op,
                    ref_,
                )
            }
            "close" => {
                if body.get("modified").and_then(|v| v.as_bool()) != Some(true) {
                    self.ignored += 1;
                    return false;
                }
                let f = body.get("target");
                self.file_rec(
                    r,
                    f.and_then(|v| v.get("path")).and_then(|v| v.as_str()),
                    f.and_then(|v| v.get("truncated"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    "modify",
                    ref_,
                )
            }
            "create" => {
                let dest = body.get("destination");
                let f = dest.and_then(|d| d.get("existing_file"));
                let path = f
                    .and_then(|v| v.get("path"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let path = path.or_else(|| {
                    let np = dest.and_then(|d| d.get("new_path"))?;
                    let dir = np
                        .get("dir")
                        .and_then(|v| v.get("path"))
                        .and_then(|v| v.as_str())?;
                    Some(join_path(
                        dir,
                        np.get("filename")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default(),
                    ))
                });
                self.file_rec(r, path.as_deref(), false, "create", ref_)
            }
            "rename" => {
                if let Some(src) = body
                    .get("source")
                    .and_then(|v| v.get("path"))
                    .and_then(|v| v.as_str())
                {
                    r.resource = format!("from {}", clip(src, 1024));
                }
                let dest = body.get("destination");
                let f = dest.and_then(|d| d.get("existing_file"));
                let path = f
                    .and_then(|v| v.get("path"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let path = path.or_else(|| {
                    let np = dest.and_then(|d| d.get("new_path"))?;
                    let dir = np
                        .get("dir")
                        .and_then(|v| v.get("path"))
                        .and_then(|v| v.as_str())?;
                    Some(join_path(
                        dir,
                        np.get("filename")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default(),
                    ))
                });
                self.file_rec(r, path.as_deref(), false, "rename", ref_)
            }
            "unlink" => {
                let f = body.get("target");
                self.file_rec(
                    r,
                    f.and_then(|v| v.get("path")).and_then(|v| v.as_str()),
                    f.and_then(|v| v.get("truncated"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    "delete",
                    ref_,
                )
            }
            "clone" | "link" => {
                if let Some(src) = body
                    .get("source")
                    .and_then(|v| v.get("path"))
                    .and_then(|v| v.as_str())
                {
                    r.resource = format!("from {}", clip(src, 1024));
                }
                let path = body
                    .get("target_dir")
                    .and_then(|v| v.get("path"))
                    .and_then(|v| v.as_str())
                    .map(|dir| {
                        let name = first_non_empty(&[
                            &leaf(body, "target_name"),
                            &leaf(body, "target_filename"),
                        ]);
                        join_path(dir, &name)
                    });
                self.file_rec(r, path.as_deref(), false, "create", ref_)
            }
            "authentication" => {
                r.kind = "auth".into();
                if let Some(data) = body.get("data").and_then(|v| v.as_object()) {
                    for (k, v) in data {
                        r.operation = format!("authentication {k}");
                        if let Some(inst) = v.get("instigator") {
                            set_actor(r, inst);
                        }
                        r.user = clip(
                            &first_non_empty(&[&leaf(v, "record_name"), &leaf(v, "username")]),
                            256,
                        );
                    }
                }
                if body.get("success").and_then(|v| v.as_bool()) == Some(false) {
                    r.failed = "authentication failed".into();
                }
                true
            }
            "openssh_login"
            | "openssh_logout"
            | "login_login"
            | "login_logout"
            | "lw_session_login"
            | "lw_session_logout"
            | "lw_session_lock"
            | "lw_session_unlock"
            | "screensharing_attach"
            | "screensharing_detach" => {
                r.kind = "auth".into();
                r.user = clip(
                    &first_non_empty(&[
                        &leaf(body, "username"),
                        &leaf(body, "authentication_username"),
                    ]),
                    256,
                );
                r.source_ip = clip(&leaf(body, "source_address"), 128);
                let uid = es_uid_string(body.get("uid"));
                if !uid.is_empty() {
                    r.resource = format!("uid={uid}");
                }
                if body.get("success").and_then(|v| v.as_bool()) == Some(false) {
                    r.failed = first_non_empty(&[
                        &clip(&leaf(body, "failure_message"), 256),
                        "login failed",
                    ]);
                }
                true
            }
            "sudo" => {
                r.kind = "auth".into();
                r.user = clip(
                    &first_non_empty(&[
                        &leaf(body, "from_username"),
                        &es_uid_string(body.get("from_uid")),
                    ]),
                    256,
                );
                r.resource = format!(
                    "USER={}",
                    first_non_empty(&[
                        &leaf(body, "to_username"),
                        &es_uid_string(body.get("to_uid"))
                    ])
                );
                r.cmdline = clip(&leaf(body, "command"), 32 << 10);
                if body.get("success").and_then(|v| v.as_bool()) != Some(true) {
                    r.failed = "sudo refused".into();
                }
                true
            }
            "su" => {
                r.kind = "auth".into();
                r.user = clip(
                    &first_non_empty(&[
                        &leaf(body, "from_username"),
                        &es_uid_string(body.get("from_uid")),
                    ]),
                    256,
                );
                r.resource = format!(
                    "USER={}",
                    first_non_empty(&[
                        &leaf(body, "to_username"),
                        &es_uid_string(body.get("to_uid"))
                    ])
                );
                let args: Vec<String> = body
                    .get("argv")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                r.cmdline = join_args(&args);
                if body.get("success").and_then(|v| v.as_bool()) != Some(true) {
                    r.failed =
                        first_non_empty(&[&clip(&leaf(body, "failure_message"), 256), "su failed"]);
                }
                true
            }
            "btm_launch_item_add" | "btm_launch_item_remove" => {
                r.kind = KIND_PERSISTENCE.into();
                if let Some(inst) = body.get("instigator") {
                    set_actor(r, inst);
                }
                let Some(item) = body.get("item") else {
                    self.res.problem(format!("{ref_}: {typ} without item"));
                    return true;
                };
                r.file_path = clip(&file_url_path(&leaf(item, "item_url")), 1024);
                let mut parts = Vec::new();
                if let Some(t) = item.get("item_type").and_then(|v| v.as_str()) {
                    if !t.is_empty() && t != "null" {
                        parts.push(format!("item_type={}", clip(t, 32)));
                    }
                }
                if let Some(ep) = body.get("executable_path").and_then(|v| v.as_str()) {
                    if !ep.is_empty() {
                        parts.push(format!("executable={}", clip(ep, 1024)));
                    }
                }
                if let Some(app) = item.get("app_url").and_then(|v| v.as_str()) {
                    if !app.is_empty() {
                        parts.push(format!("app={}", clip(&file_url_path(app), 1024)));
                    }
                }
                if item.get("legacy").and_then(|v| v.as_bool()) == Some(true) {
                    parts.push("legacy".into());
                }
                if item.get("managed").and_then(|v| v.as_bool()) == Some(true) {
                    parts.push("managed".into());
                }
                r.resource = parts.join(" ");
                true
            }
            "tcc_modify" => {
                r.kind = KIND_TCC.into();
                if let Some(inst) = body.get("instigator") {
                    set_actor(r, inst);
                } else if let Some(resp) = body.get("responsible") {
                    set_actor(r, resp);
                }
                r.resource = clip(&leaf(body, "service"), 256);
                r.message = clip(
                    format!(
                        "identity={} right={} update_type={} reason={}",
                        leaf(body, "identity"),
                        raw_text(body.get("right")),
                        raw_text(body.get("update_type")),
                        raw_text(body.get("reason"))
                    )
                    .trim(),
                    1024,
                );
                true
            }
            "xp_malware_detected" | "xp_malware_remediated" => {
                r.kind = KIND_AV.into();
                r.file_path = clip(
                    &first_non_empty(&[
                        &leaf(body, "detected_path"),
                        &leaf(body, "remediated_path"),
                    ]),
                    1024,
                );
                r.resource = clip(&leaf(body, "malware_identifier"), 256);
                if body.get("success").and_then(|v| v.as_bool()) == Some(false) {
                    r.failed = "remediation failed".into();
                }
                true
            }
            "uipc_connect" | "uipc_bind" => {
                r.kind = KIND_IPC.into();
                if let Some(f) = body
                    .get("file")
                    .and_then(|v| v.get("path"))
                    .and_then(|v| v.as_str())
                {
                    r.file_path = clip(f, 1024);
                } else if let Some(dir) = body
                    .get("dir")
                    .and_then(|v| v.get("path"))
                    .and_then(|v| v.as_str())
                {
                    r.file_path = clip(&join_path(dir, &leaf(body, "filename")), 1024);
                }
                true
            }
            "signal" | "proc_suspend_resume" => {
                r.kind = KIND_SIGNAL.into();
                let mut parts = Vec::new();
                if let Some(sig) = body.get("sig").and_then(|v| v.as_i64()) {
                    parts.push(format!("sig={sig}"));
                }
                let t = raw_text(body.get("type"));
                if !t.is_empty() {
                    parts.push(format!("type={t}"));
                }
                if let Some(target) = body.get("target") {
                    parts.push(format!(
                        "target_pid={} target={}",
                        num_value(target.get("audit_token").and_then(|t| t.get("pid"))),
                        clip(&leaf(target, "executable.path"), 1024)
                    ));
                }
                r.resource = parts.join(" ");
                true
            }
            _ => false,
        }
    }

    fn finish(mut self) -> LoadResult {
        for (v, n) in &self.schemas {
            if *v != 1 {
                self.res.note(format!("UNSUPPORTED eslogger schema_version {v} on {n} message(s) (this build reads 1); fields read best-effort"));
            }
        }
        if !self.types.is_empty() {
            let counts: Vec<String> = self.types.iter().map(|(k, v)| format!("{k} {v}")).collect();
            let span = if self.versions.is_empty() {
                String::new()
            } else if self.versions.len() == 1 {
                format!(
                    " (message version {})",
                    self.versions.keys().next().unwrap()
                )
            } else {
                format!(
                    " (message versions {}-{})",
                    self.versions.keys().min().unwrap(),
                    self.versions.keys().max().unwrap()
                )
            };
            self.res
                .notice(format!("eslogger: {} {span}", counts.join(", ")));
        }
        if self.ignored > 0 {
            self.res.notice(format!(
                "eslogger: {} close event(s) without modification not imported",
                self.ignored
            ));
        }
        if !self.res.unsupported.is_empty() {
            let msg = format!(
                "UNSUPPORTED eslogger event type(s), counted and not mapped: {}",
                self.res
                    .unsupported
                    .iter()
                    .map(|(k, v)| format!("{k} {v}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            self.res.notice(msg.clone());
            self.res.note(msg);
        }
        self.res
    }
}

fn load_eslogger(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut parser = EsParser::new();
    let base = base_name(&path.to_string_lossy());
    let mut dummy = LoadResult::default();
    scan_lines(path, &mut dummy, |_res, line, n, _over| {
        parser.line(line, &format!("{base}:{n}"));
    })?;
    Ok(parser.finish())
}

// ---------------------------------------------------------------------------
// Container ids
// ---------------------------------------------------------------------------

pub fn container_id_from_cgroup(s: &str) -> String {
    let lower = s.to_lowercase();
    // Leftmost match wins, as in the Go regexp.
    let mut best: Option<(usize, String)> = None;
    for prefix in [
        "docker-",
        "cri-containerd-",
        "crio-",
        "libpod-",
        "containerd-",
        "cri-o-",
        "docker://",
        "containerd://",
        "cri-o://",
        "docker/",
        "containerd/",
        "cri-o/",
    ] {
        let mut from = 0;
        while let Some(i) = lower[from..].find(prefix) {
            let start = from + i + prefix.len();
            let rest = &lower[start..];
            let hex_len = rest.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
            if hex_len >= 64 {
                let cand = rest[..64].to_string();
                if best.as_ref().is_none_or(|(b, _)| start < *b) {
                    best = Some((start, cand));
                }
                break;
            }
            from = start;
        }
    }
    if let Some((_, id)) = best {
        return id;
    }
    if let Some(i) = lower.find("/kubepods") {
        let rest = &lower[i + "/kubepods".len()..];
        if let Some(j) = rest.rfind('/') {
            let cand = &rest[j + 1..];
            if cand.len() >= 64 && cand.bytes().take(64).all(|b| b.is_ascii_hexdigit()) {
                return cand[..64].to_string();
            }
        }
    }
    String::new()
}

pub fn norm_container_id(s: &str) -> String {
    let s = s.trim();
    let id = container_id_from_cgroup(s);
    if !id.is_empty() {
        return id;
    }
    let s = s.strip_prefix("://").unwrap_or(s);
    if let Some(i) = s.find("://") {
        let rest = &s[i + 3..];
        match rest.to_lowercase().as_str() {
            "" | "host" | "<na>" | "null" => return String::new(),
            _ => return rest.to_string(),
        }
    }
    match s.to_lowercase().as_str() {
        "" | "host" | "<na>" | "null" => String::new(),
        _ => s.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Native .evtx (Binary XML) reader
// ---------------------------------------------------------------------------

const EVTX_FILE_HEADER: usize = 4096;
const EVTX_CHUNK_SIZE: usize = 65536;
const EVTX_CHUNK_HEADER: usize = 512;
const EVTX_RECORD_MAGIC: u32 = 0x0000_2a2a;
const EVTX_MAX_DEPTH: usize = 32;
const EVTX_MAX_NODES_PER_CHUNK: i64 = 1 << 18;
const EVTX_MAX_RENDER_NODES: usize = 1 << 16;
const EVTX_MAX_RENDER_TEXT: usize = 4 << 20;
const EVTX_MAX_CHUNK_RENDER_NODES: usize = 1 << 20;
const EVTX_MAX_CHUNK_RENDER_TEXT: usize = 32 << 20;
const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000 / 10_000_000; // 11644473600

fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_update(0xffff_ffff, data) ^ 0xffff_ffff
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn decode_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{fffd}'))
        .collect()
}

fn decode_utf16_trimmed(bytes: &[u8]) -> String {
    let s = decode_utf16(bytes);
    s.trim_end_matches('\0').to_string()
}

fn filetime_to_parsed(ft: u64) -> Option<ParsedTime> {
    if ft == 0 {
        return None;
    }
    let secs = ft / 10_000_000;
    let epoch = secs as i64 - FILETIME_UNIX_EPOCH;
    Some(ParsedTime {
        epoch,
        nanos: ((ft % 10_000_000) * 100) as u32,
    })
}

fn system_time_to_parsed(d: &[u8]) -> Option<ParsedTime> {
    if d.len() < 16 {
        return None;
    }
    let u16le = |i: usize| u16::from_le_bytes([d[i], d[i + 1]]) as u32;
    let (y, mo, day) = (u16le(0) as i64, u16le(2), u16le(6));
    let tod = u16le(8) as i64 * 3600 + u16le(10) as i64 * 60 + u16le(12) as i64;
    make_time(y, mo, day, tod, u16le(14) * 1_000_000)
}

fn format_evtx_time(pt: Option<ParsedTime>) -> String {
    pt.map(|p| p.normalized()).unwrap_or_default()
}

// BinXml tokens.
const TOK_EOF: u8 = 0x00;
const TOK_OPEN_START: u8 = 0x01;
const TOK_CLOSE_START: u8 = 0x02;
const TOK_CLOSE_EMPTY: u8 = 0x03;
const TOK_END_ELEMENT: u8 = 0x04;
const TOK_VALUE: u8 = 0x05;
const TOK_ATTRIBUTE: u8 = 0x06;
const TOK_CDATA: u8 = 0x07;
const TOK_CHAR_REF: u8 = 0x08;
const TOK_ENTITY_REF: u8 = 0x09;
const TOK_PI_TARGET: u8 = 0x0a;
const TOK_PI_DATA: u8 = 0x0b;
const TOK_TEMPLATE: u8 = 0x0c;
const TOK_NORMAL_SUB: u8 = 0x0d;
const TOK_OPTIONAL_SUB: u8 = 0x0e;
const TOK_FRAGMENT_HDR: u8 = 0x0f;
const TOK_HAS_MORE: u8 = 0x40;

// BinXml value types.
const VT_NULL: u8 = 0x00;
const VT_STRING: u8 = 0x01;
const VT_ANSI: u8 = 0x02;
const VT_INT8: u8 = 0x03;
const VT_UINT8: u8 = 0x04;
const VT_INT16: u8 = 0x05;
const VT_UINT16: u8 = 0x06;
const VT_INT32: u8 = 0x07;
const VT_UINT32: u8 = 0x08;
const VT_INT64: u8 = 0x09;
const VT_UINT64: u8 = 0x0a;
const VT_REAL32: u8 = 0x0b;
const VT_REAL64: u8 = 0x0c;
const VT_BOOL: u8 = 0x0d;
const VT_GUID: u8 = 0x0f;
const VT_SIZE_T: u8 = 0x10;
const VT_FILETIME: u8 = 0x11;
const VT_SYS_TIME: u8 = 0x12;
const VT_SID: u8 = 0x13;
const VT_HEX_INT32: u8 = 0x14;
const VT_HEX_INT64: u8 = 0x15;
const VT_BINXML: u8 = 0x21;
const VT_EVT_XML: u8 = 0x23;
const VT_ARRAY_FLAG: u8 = 0x80;

#[derive(Debug, Clone)]
struct EvtxCursor<'a> {
    b: &'a [u8],
    pos: usize,
    end: usize,
    err: Option<String>,
}

impl<'a> EvtxCursor<'a> {
    fn need(&mut self, n: usize) -> bool {
        if self.err.is_some() {
            return false;
        }
        if n > self.end.saturating_sub(self.pos) || self.pos + n > self.b.len() {
            self.err = Some("binxml: truncated".into());
            return false;
        }
        true
    }
    fn u8(&mut self) -> u8 {
        if !self.need(1) {
            return 0;
        }
        let v = self.b[self.pos];
        self.pos += 1;
        v
    }
    fn u16(&mut self) -> u16 {
        if !self.need(2) {
            return 0;
        }
        let v = u16::from_le_bytes([self.b[self.pos], self.b[self.pos + 1]]);
        self.pos += 2;
        v
    }
    fn u32(&mut self) -> u32 {
        if !self.need(4) {
            return 0;
        }
        let v = u32::from_le_bytes([
            self.b[self.pos],
            self.b[self.pos + 1],
            self.b[self.pos + 2],
            self.b[self.pos + 3],
        ]);
        self.pos += 4;
        v
    }
    fn peek(&self) -> Option<u8> {
        if self.err.is_some() || self.pos >= self.end || self.pos >= self.b.len() {
            None
        } else {
            Some(self.b[self.pos])
        }
    }
    fn utf16(&mut self, chars: usize) -> String {
        if !self.need(chars * 2) {
            return String::new();
        }
        let s = decode_utf16(&self.b[self.pos..self.pos + chars * 2]);
        self.pos += chars * 2;
        s
    }
}

#[derive(Debug, Clone)]
enum EvtxNode {
    Element {
        name: String,
        attrs: Vec<(String, Vec<EvtxNode>)>,
        children: Vec<EvtxNode>,
    },
    Value(String),
    Cdata(String),
    CharRef(u16),
    EntityRef(String),
    Sub {
        index: u16,
        optional: bool,
    },
    Template {
        tmpl: std::rc::Rc<EvtxTemplate>,
        values: Vec<EvtxValue>,
    },
}

#[derive(Debug, Clone)]
struct EvtxTemplate {
    nodes: Vec<EvtxNode>,
}

#[derive(Debug, Clone, Copy)]
struct EvtxValue {
    typ: u8,
    off: usize,
    size: usize,
}

struct EvtxChunkParser<'a> {
    b: &'a [u8],
    names: std::collections::HashMap<usize, String>,
    templates: std::collections::HashMap<usize, std::rc::Rc<EvtxTemplate>>,
    building: std::collections::HashSet<usize>,
    budget: i64,
    rendered: usize,
    rendered_text: usize,
}

impl<'a> EvtxChunkParser<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self {
            b,
            names: HashMap::new(),
            templates: HashMap::new(),
            building: HashSet::new(),
            budget: EVTX_MAX_NODES_PER_CHUNK,
            rendered: 0,
            rendered_text: 0,
        }
    }

    fn new_node(&mut self) -> Result<(), String> {
        self.budget -= 1;
        if self.budget < 0 {
            return Err("binxml: node budget exhausted".into());
        }
        Ok(())
    }

    fn name_at(&mut self, off: usize) -> Result<(String, usize), String> {
        if off + 8 > self.b.len() {
            return Err(format!("binxml: name offset {off} out of range"));
        }
        let n = u16::from_le_bytes([self.b[off + 6], self.b[off + 7]]) as usize;
        let end_off = off + 8 + 2 * n + 2;
        if end_off > self.b.len() {
            return Err(format!("binxml: name at {off} overruns chunk"));
        }
        if let Some(s) = self.names.get(&off) {
            return Ok((s.clone(), end_off));
        }
        let s = decode_utf16(&self.b[off + 8..off + 8 + 2 * n]);
        self.names.insert(off, s.clone());
        Ok((s, end_off))
    }

    fn read_name(&mut self, c: &mut EvtxCursor<'a>) -> Result<String, String> {
        let off = c.u32() as usize;
        if let Some(e) = c.err.take() {
            return Err(e);
        }
        if off == c.pos {
            let (s, next) = self.name_at(off)?;
            if next > c.end {
                return Err("binxml: truncated".into());
            }
            c.pos = next;
            return Ok(s);
        }
        if off >= c.pos {
            return Err(format!("binxml: forward name reference {off}"));
        }
        let (s, _) = self.name_at(off)?;
        Ok(s)
    }

    fn valid_name_ref(&self, off: usize, at: usize) -> bool {
        if off == at + 4 {
            return off + 8 <= self.b.len();
        }
        if off < EVTX_CHUNK_HEADER || off + 10 > at {
            return false;
        }
        let n = u16::from_le_bytes([self.b[off + 6], self.b[off + 7]]) as usize;
        n < 0x4000 && off + 8 + 2 * n + 2 <= at
    }

    fn parse_fragment(
        &mut self,
        c: &mut EvtxCursor<'a>,
        depth: usize,
    ) -> Result<Vec<EvtxNode>, String> {
        if depth > EVTX_MAX_DEPTH {
            return Err("binxml: nesting too deep".into());
        }
        let mut out = Vec::new();
        loop {
            let Some(tok) = c.peek() else {
                return if let Some(e) = c.err.take() {
                    Err(e)
                } else {
                    Ok(out)
                };
            };
            match tok & !TOK_HAS_MORE {
                TOK_EOF => {
                    c.pos += 1;
                    return Ok(out);
                }
                TOK_FRAGMENT_HDR => {
                    c.pos += 1;
                    c.u8();
                    c.u8();
                    c.u8();
                }
                TOK_TEMPLATE => {
                    c.pos += 1;
                    out.push(self.parse_template_instance(c, depth + 1)?);
                }
                TOK_OPEN_START => {
                    out.push(self.parse_element(c, depth + 1)?);
                }
                _ => {
                    out.push(self.parse_content(c, depth + 1)?);
                }
            }
            if let Some(e) = c.err.take() {
                return Err(e);
            }
        }
    }

    fn parse_element(&mut self, c: &mut EvtxCursor<'a>, depth: usize) -> Result<EvtxNode, String> {
        if depth > EVTX_MAX_DEPTH {
            return Err("binxml: nesting too deep".into());
        }
        let tok = c.u8();
        if let Some(e) = c.err.take() {
            return Err(e);
        }
        let start = c.pos;
        let lim = c.end.min(c.b.len());
        let has_dep = start + 10 <= lim
            && self.valid_name_ref(
                u32::from_le_bytes([
                    c.b[start + 6],
                    c.b[start + 7],
                    c.b[start + 8],
                    c.b[start + 9],
                ]) as usize,
                start + 6,
            );
        let has_no_dep = start + 8 <= lim
            && self.valid_name_ref(
                u32::from_le_bytes([
                    c.b[start + 4],
                    c.b[start + 5],
                    c.b[start + 6],
                    c.b[start + 7],
                ]) as usize,
                start + 4,
            );
        if has_dep {
            c.pos = start + 2;
        } else if has_no_dep {
            // no dependency identifier
        } else {
            return Err(format!(
                "binxml: element at {} has no valid name reference",
                start.saturating_sub(1)
            ));
        }
        c.u32(); // data size
        self.new_node()?;
        let name = self.read_name(c)?;
        if tok & TOK_HAS_MORE != 0 {
            c.u32(); // attribute list size
        }
        let mut attrs: Vec<(String, Vec<EvtxNode>)> = Vec::new();
        loop {
            let Some(t) = c.peek() else {
                return Err("binxml: truncated".into());
            };
            if t & !TOK_HAS_MORE != TOK_ATTRIBUTE {
                break;
            }
            c.pos += 1;
            let aname = self.read_name(c)?;
            let mut parts = Vec::new();
            loop {
                let Some(t) = c.peek() else {
                    return Err("binxml: truncated".into());
                };
                if !is_evtx_content_token(t & !TOK_HAS_MORE) {
                    break;
                }
                parts.push(self.parse_content(c, depth + 1)?);
            }
            attrs.push((aname, parts));
        }
        match c.u8() {
            TOK_CLOSE_EMPTY => {
                return Ok(EvtxNode::Element {
                    name,
                    attrs,
                    children: Vec::new(),
                })
            }
            TOK_CLOSE_START => {}
            other => {
                if let Some(e) = c.err.take() {
                    return Err(e);
                }
                return Err(format!(
                    "binxml: unexpected token 0x{other:02x} closing start element {name:?}"
                ));
            }
        }
        let mut children = Vec::new();
        loop {
            let Some(t) = c.peek() else {
                return Err("binxml: truncated".into());
            };
            match t & !TOK_HAS_MORE {
                TOK_END_ELEMENT => {
                    c.pos += 1;
                    return Ok(EvtxNode::Element {
                        name,
                        attrs,
                        children,
                    });
                }
                TOK_OPEN_START => {
                    children.push(self.parse_element(c, depth + 1)?);
                }
                TOK_TEMPLATE => {
                    c.pos += 1;
                    children.push(self.parse_template_instance(c, depth + 1)?);
                }
                TOK_EOF => {
                    return Err(format!("binxml: end of fragment inside element {name:?}"));
                }
                _ => {
                    children.push(self.parse_content(c, depth + 1)?);
                }
            }
        }
    }

    fn parse_content(&mut self, c: &mut EvtxCursor<'a>, depth: usize) -> Result<EvtxNode, String> {
        if depth > EVTX_MAX_DEPTH {
            return Err("binxml: nesting too deep".into());
        }
        let t = c.u8() & !TOK_HAS_MORE;
        self.new_node()?;
        match t {
            TOK_VALUE => {
                let vt = c.u8();
                if vt != VT_STRING {
                    if let Some(e) = c.err.take() {
                        return Err(e);
                    }
                    return Err(format!("binxml: value text of type 0x{vt:02x}"));
                }
                let n = c.u16();
                Ok(EvtxNode::Value(c.utf16(n as usize)))
            }
            TOK_CDATA | TOK_PI_DATA => {
                let n = c.u16();
                Ok(EvtxNode::Cdata(c.utf16(n as usize)))
            }
            TOK_CHAR_REF => Ok(EvtxNode::CharRef(c.u16())),
            TOK_ENTITY_REF | TOK_PI_TARGET => Ok(EvtxNode::EntityRef(self.read_name(c)?)),
            TOK_NORMAL_SUB => {
                let idx = c.u16();
                c.u8();
                Ok(EvtxNode::Sub {
                    index: idx,
                    optional: false,
                })
            }
            TOK_OPTIONAL_SUB => {
                let idx = c.u16();
                c.u8();
                Ok(EvtxNode::Sub {
                    index: idx,
                    optional: true,
                })
            }
            _ => {
                if let Some(e) = c.err.take() {
                    return Err(e);
                }
                Err(format!(
                    "binxml: unexpected token 0x{t:02x} at {}",
                    c.pos.saturating_sub(1)
                ))
            }
        }
    }

    fn parse_template_instance(
        &mut self,
        c: &mut EvtxCursor<'a>,
        depth: usize,
    ) -> Result<EvtxNode, String> {
        if depth > EVTX_MAX_DEPTH {
            return Err("binxml: nesting too deep".into());
        }
        c.u8(); // unknown
        c.u32(); // template id
        let def_off = c.u32() as usize;
        if let Some(e) = c.err.take() {
            return Err(e);
        }
        let tmpl = if def_off == c.pos {
            let (t, next) = self.template_at(def_off, depth)?;
            if next > c.end {
                return Err("binxml: truncated".into());
            }
            c.pos = next;
            t
        } else if def_off < c.pos {
            let (t, _) = self.template_at(def_off, depth)?;
            t
        } else {
            return Err(format!("binxml: forward template reference {def_off}"));
        };
        let count = c.u32() as usize;
        if let Some(e) = c.err.take() {
            return Err(e);
        }
        if count > (c.end.saturating_sub(c.pos)) / 4 {
            return Err(format!("binxml: {count} substitution values do not fit"));
        }
        let mut vals = Vec::with_capacity(count);
        for _ in 0..count {
            let size = c.u16() as usize;
            let typ = c.u8();
            c.u8();
            vals.push(EvtxValue { typ, off: 0, size });
        }
        for v in &mut vals {
            if !c.need(v.size) {
                return Err(c.err.take().unwrap_or_else(|| "binxml: truncated".into()));
            }
            v.off = c.pos;
            c.pos += v.size;
        }
        self.new_node()?;
        Ok(EvtxNode::Template { tmpl, values: vals })
    }

    fn template_at(
        &mut self,
        off: usize,
        depth: usize,
    ) -> Result<(std::rc::Rc<EvtxTemplate>, usize), String> {
        if off + 24 > self.b.len() {
            return Err(format!("binxml: template offset {off} out of range"));
        }
        let size = u32::from_le_bytes([
            self.b[off + 20],
            self.b[off + 21],
            self.b[off + 22],
            self.b[off + 23],
        ]) as usize;
        let end = off + 24 + size;
        if end > self.b.len() {
            return Err(format!("binxml: template at {off} overruns chunk"));
        }
        if let Some(t) = self.templates.get(&off) {
            return Ok((t.clone(), end));
        }
        if self.building.contains(&off) {
            return Err(format!("binxml: template at {off} references itself"));
        }
        self.building.insert(off);
        let mut body = EvtxCursor {
            b: self.b,
            pos: off + 24,
            end,
            err: None,
        };
        let result = self.parse_fragment(&mut body, depth + 1);
        self.building.remove(&off);
        let nodes = result?;
        let t = std::rc::Rc::new(EvtxTemplate { nodes });
        self.templates.insert(off, t.clone());
        Ok((t, end))
    }

    fn format_value(&self, v: EvtxValue) -> String {
        if v.off + v.size > self.b.len() {
            return String::new();
        }
        format_evtx_value(v.typ, &self.b[v.off..v.off + v.size])
    }
}

fn is_evtx_content_token(t: u8) -> bool {
    matches!(
        t,
        TOK_VALUE
            | TOK_CDATA
            | TOK_CHAR_REF
            | TOK_ENTITY_REF
            | TOK_PI_TARGET
            | TOK_PI_DATA
            | TOK_NORMAL_SUB
            | TOK_OPTIONAL_SUB
    )
}

#[derive(Debug, Clone, Default)]
struct EvtxElem {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<EvtxElem>,
    text: String,
}

impl EvtxElem {
    fn attr(&self, name: &str) -> String {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }
    fn child(&self, name: &str) -> Option<&EvtxElem> {
        self.children.iter().find(|c| c.name == name)
    }
}

struct EvtxRenderer<'p, 'a> {
    parser: &'p mut EvtxChunkParser<'a>,
    nodes: usize,
    text_bytes: usize,
}

impl EvtxRenderer<'_, '_> {
    fn spend(&mut self, n: usize) -> Result<(), String> {
        self.nodes += 1;
        self.parser.rendered += 1;
        self.text_bytes += n;
        self.parser.rendered_text += n;
        if self.nodes > EVTX_MAX_RENDER_NODES
            || self.text_bytes > EVTX_MAX_RENDER_TEXT
            || self.parser.rendered > EVTX_MAX_CHUNK_RENDER_NODES
            || self.parser.rendered_text > EVTX_MAX_CHUNK_RENDER_TEXT
        {
            return Err("binxml: node budget exhausted".into());
        }
        Ok(())
    }

    fn render(
        &mut self,
        nodes: &[EvtxNode],
        vals: &[EvtxValue],
        depth: usize,
    ) -> Result<(Vec<EvtxElem>, String), String> {
        if depth > EVTX_MAX_DEPTH {
            return Err("binxml: nesting too deep".into());
        }
        let mut elems = Vec::new();
        let mut text = String::new();
        for n in nodes {
            self.spend(0)?;
            match n {
                EvtxNode::Element { .. } => {
                    if let Some(e) = self.element(n, vals, depth + 1)? {
                        elems.push(e);
                    }
                }
                EvtxNode::Template { tmpl, values } => {
                    let (es, t) = self.render(&tmpl.nodes, values, depth + 1)?;
                    elems.extend(es);
                    text.push_str(&t);
                }
                EvtxNode::Sub { index, .. } => {
                    if (*index as usize) >= vals.len() {
                        continue;
                    }
                    let v = vals[*index as usize];
                    if v.typ == VT_BINXML {
                        let (es, t) = self.nested(v, depth + 1)?;
                        elems.extend(es);
                        text.push_str(&t);
                    } else {
                        text.push_str(&self.parser.format_value(v));
                    }
                }
                _ => text.push_str(&evtx_literal(n)),
            }
        }
        Ok((elems, text))
    }

    fn element(
        &mut self,
        n: &EvtxNode,
        vals: &[EvtxValue],
        depth: usize,
    ) -> Result<Option<EvtxElem>, String> {
        let EvtxNode::Element {
            name,
            attrs,
            children,
        } = n
        else {
            return Ok(None);
        };
        self.spend(0)?;
        let mut out_attrs = Vec::new();
        for (aname, parts) in attrs {
            let mut sb = String::new();
            let mut omit = !parts.is_empty();
            for part in parts {
                let t = match part {
                    EvtxNode::Sub { index, optional } => {
                        if (*index as usize) >= vals.len() {
                            self.spend(0)?;
                            continue;
                        }
                        let v = vals[*index as usize];
                        if !optional || (v.typ != VT_NULL && v.size > 0) {
                            omit = false;
                        }
                        if v.typ == VT_BINXML {
                            let (_, nt) = self.nested(v, depth + 1)?;
                            nt
                        } else {
                            self.parser.format_value(v)
                        }
                    }
                    _ => {
                        omit = false;
                        evtx_literal(part)
                    }
                };
                self.spend(t.len())?;
                sb.push_str(&t);
            }
            if !omit {
                out_attrs.push((aname.clone(), sb));
            }
        }
        let (children, text) = self.render(children, vals, depth + 1)?;
        Ok(Some(EvtxElem {
            name: name.clone(),
            attrs: out_attrs,
            children,
            text,
        }))
    }

    fn nested(&mut self, v: EvtxValue, depth: usize) -> Result<(Vec<EvtxElem>, String), String> {
        let mut c = EvtxCursor {
            b: self.parser.b,
            pos: v.off,
            end: v.off + v.size,
            err: None,
        };
        let nodes = self.parser.parse_fragment(&mut c, depth + 1)?;
        self.render(&nodes, &[], depth + 1)
    }
}

fn evtx_literal(n: &EvtxNode) -> String {
    match n {
        EvtxNode::Value(s) | EvtxNode::Cdata(s) => s.clone(),
        EvtxNode::CharRef(ch) => char::from_u32(*ch as u32).unwrap_or('\u{fffd}').to_string(),
        EvtxNode::EntityRef(name) => match name.as_str() {
            "amp" => "&".into(),
            "lt" => "<".into(),
            "gt" => ">".into(),
            "quot" => "\"".into(),
            "apos" => "'".into(),
            _ => format!("&{name};"),
        },
        _ => String::new(),
    }
}

fn evtx_fixed_size(typ: u8, total: usize) -> usize {
    match typ {
        VT_INT8 | VT_UINT8 => 1,
        VT_INT16 | VT_UINT16 => 2,
        VT_INT32 | VT_UINT32 | VT_REAL32 | VT_BOOL | VT_HEX_INT32 => 4,
        VT_INT64 | VT_UINT64 | VT_REAL64 | VT_FILETIME | VT_HEX_INT64 => 8,
        VT_GUID | VT_SYS_TIME => 16,
        VT_SIZE_T => {
            if total % 8 == 0 {
                8
            } else {
                4
            }
        }
        _ => 0,
    }
}

fn format_evtx_value(typ: u8, d: &[u8]) -> String {
    if typ & VT_ARRAY_FLAG != 0 {
        let base = typ & !VT_ARRAY_FLAG;
        if base == VT_STRING {
            return d
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>()
                .split(|&u| u == 0)
                .map(|part| {
                    char::decode_utf16(part.iter().copied())
                        .map(|r| r.unwrap_or('\u{fffd}'))
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join(",");
        }
        if base == VT_ANSI {
            return String::from_utf8_lossy(d)
                .trim_end_matches('\0')
                .split('\0')
                .collect::<Vec<_>>()
                .join(",");
        }
        let size = evtx_fixed_size(base, d.len());
        if size == 0 {
            return d.iter().map(|b| format!("{b:02X}")).collect();
        }
        let mut parts = Vec::new();
        for chunk in d.chunks(size) {
            if chunk.len() < size || parts.len() >= 4096 {
                break;
            }
            parts.push(format_evtx_value(base, chunk));
        }
        return parts.join(",");
    }
    let le_u16 = |i: usize| u16::from_le_bytes([d[i], d[i + 1]]);
    let le_u32 = |i: usize| u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
    let le_u64 = |i: usize| u64::from_le_bytes(d[i..i + 8].try_into().unwrap());
    match typ {
        VT_NULL => String::new(),
        VT_STRING => decode_utf16_trimmed(d),
        VT_ANSI => String::from_utf8_lossy(d)
            .trim_end_matches('\0')
            .to_string(),
        VT_INT8 if !d.is_empty() => (d[0] as i8).to_string(),
        VT_UINT8 if !d.is_empty() => d[0].to_string(),
        VT_INT16 if d.len() >= 2 => i16::from_le_bytes([d[0], d[1]]).to_string(),
        VT_UINT16 if d.len() >= 2 => le_u16(0).to_string(),
        VT_INT32 if d.len() >= 4 => i32::from_le_bytes(d[0..4].try_into().unwrap()).to_string(),
        VT_UINT32 if d.len() >= 4 => le_u32(0).to_string(),
        VT_INT64 if d.len() >= 8 => (le_u64(0) as i64).to_string(),
        VT_UINT64 if d.len() >= 8 => le_u64(0).to_string(),
        VT_REAL32 if d.len() >= 4 => f32::from_bits(le_u32(0)).to_string(),
        VT_REAL64 if d.len() >= 8 => f64::from_bits(le_u64(0)).to_string(),
        VT_BOOL if !d.is_empty() => {
            if d.iter().any(|&b| b != 0) {
                "true".into()
            } else {
                "false".into()
            }
        }
        VT_GUID if d.len() >= 16 => format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            le_u32(0),
            le_u16(4),
            le_u16(6),
            d[8],
            d[9],
            d[10],
            d[11],
            d[12],
            d[13],
            d[14],
            d[15]
        ),
        VT_SIZE_T | VT_HEX_INT32 | VT_HEX_INT64 => {
            if d.len() >= 8 {
                format!("0x{:x}", le_u64(0))
            } else if d.len() >= 4 {
                format!("0x{:x}", le_u32(0))
            } else {
                String::new()
            }
        }
        VT_FILETIME if d.len() >= 8 => format_evtx_time(filetime_to_parsed(le_u64(0))),
        VT_SYS_TIME if d.len() >= 16 => format_evtx_time(system_time_to_parsed(d)),
        VT_SID if d.len() >= 8 => {
            let n = d[1] as usize;
            if d.len() >= 8 + 4 * n {
                let mut auth: u64 = 0;
                for &b in &d[2..8] {
                    auth = (auth << 8) | b as u64;
                }
                let mut s = format!("S-{}-{auth}", d[0]);
                for i in 0..n {
                    s.push_str(&format!("-{}", le_u32(8 + 4 * i)));
                }
                return s;
            }
            String::new()
        }
        VT_EVT_XML => decode_utf16_trimmed(d),
        _ => d.iter().map(|b| format!("{b:02X}")).collect(),
    }
}

struct EvtxEvent {
    record_id: u64,
    written: Option<ParsedTime>,
    offset: usize,
    unverified: bool,
    provider: String,
    event_id: String,
    time_created: String,
    record_id_str: String,
    channel: String,
    process_id: String,
    computer: String,
    data: BTreeMap<String, String>,
}

fn evtx_fill_event(ev: &mut EvtxEvent, root: &EvtxElem) {
    if let Some(sys) = root.child("System") {
        if let Some(pr) = sys.child("Provider") {
            ev.provider = pr.attr("Name");
        }
        if let Some(id) = sys.child("EventID") {
            ev.event_id = id.text.clone();
        }
        let text = |name: &str| sys.child(name).map(|e| e.text.clone()).unwrap_or_default();
        ev.time_created = sys
            .child("TimeCreated")
            .map(|e| e.attr("SystemTime"))
            .unwrap_or_default();
        ev.record_id_str = text("EventRecordID");
        ev.channel = text("Channel");
        ev.computer = text("Computer");
        ev.process_id = sys
            .child("Execution")
            .map(|e| e.attr("ProcessID"))
            .unwrap_or_default();
    }
    if let Some(ed) = root.child("EventData") {
        for (i, d) in ed.children.iter().enumerate() {
            let name = {
                let n = d.attr("Name");
                if n.is_empty() {
                    format!("Data[{i}]")
                } else {
                    n
                }
            };
            ev.data.insert(name, d.text.clone());
        }
    }
    if let Some(ud) = root.child("UserData") {
        for top in &ud.children {
            for leaf in &top.children {
                ev.data.insert(leaf.name.clone(), leaf.text.clone());
            }
        }
    }
}

fn parse_evtx_record<'a>(
    parser: &mut EvtxChunkParser<'a>,
    chunk: &'a [u8],
    off: usize,
    size: usize,
    _chunk_idx: usize,
    file_off: usize,
    unverified: bool,
) -> Option<EvtxEvent> {
    let record_id = u64::from_le_bytes(chunk[off + 8..off + 16].try_into().ok()?);
    let written = filetime_to_parsed(u64::from_le_bytes(
        chunk[off + 16..off + 24].try_into().ok()?,
    ));
    let mut c = EvtxCursor {
        b: chunk,
        pos: off + 24,
        end: off + size - 4,
        err: None,
    };
    let nodes = parser.parse_fragment(&mut c, 0).ok()?;
    let mut renderer = EvtxRenderer {
        parser,
        nodes: 0,
        text_bytes: 0,
    };
    let (elems, _) = renderer.render(&nodes, &[], 0).ok()?;
    let root = elems.into_iter().find(|e| e.name == "Event")?;
    let mut ev = EvtxEvent {
        record_id,
        written,
        offset: file_off,
        unverified,
        provider: String::new(),
        event_id: String::new(),
        time_created: String::new(),
        record_id_str: String::new(),
        channel: String::new(),
        process_id: String::new(),
        computer: String::new(),
        data: BTreeMap::new(),
    };
    evtx_fill_event(&mut ev, &root);
    Some(ev)
}

fn load_evtx(path: &Path) -> Result<LoadResult, EndpointError> {
    let data = std::fs::read(path)?;
    if data.len() < 8 || &data[..8] != b"ElfFile\0" {
        return Err(EndpointError::Message(
            "evtx: missing ElfFile signature".into(),
        ));
    }
    let mut res = LoadResult::default();
    let base = base_name(&path.to_string_lossy());
    let mut unmapped: BTreeMap<String, usize> = BTreeMap::new();
    let mut chunk_idx = 0usize;
    while EVTX_FILE_HEADER + chunk_idx * EVTX_CHUNK_SIZE < data.len() {
        let off = EVTX_FILE_HEADER + chunk_idx * EVTX_CHUNK_SIZE;
        let mut chunk = vec![0u8; EVTX_CHUNK_SIZE];
        let avail = (data.len() - off).min(EVTX_CHUNK_SIZE);
        chunk[..avail].copy_from_slice(&data[off..off + avail]);
        if avail < EVTX_CHUNK_SIZE {
            res.problem(format!(
                "evtx: chunk {chunk_idx} truncated ({avail} of {EVTX_CHUNK_SIZE} bytes)"
            ));
        }
        if chunk[..8] != *b"ElfChnk\0" {
            if chunk.iter().all(|&b| b == 0) {
                chunk_idx += 1;
                continue;
            }
            res.problem(format!("evtx: chunk {chunk_idx}: bad signature; skipped"));
            res.skipped += 1;
            chunk_idx += 1;
            continue;
        }
        let mut unverified = false;
        let stored_header_crc = u32::from_le_bytes(chunk[124..128].try_into().unwrap());
        let mut crc = crc32_update(0xffff_ffff, &chunk[..120]);
        crc = crc32_update(crc, &chunk[128..512]);
        if crc ^ 0xffff_ffff != stored_header_crc {
            unverified = true;
            res.problem(format!("evtx: chunk {chunk_idx}: header checksum mismatch"));
        }
        let free = u32::from_le_bytes(chunk[48..52].try_into().unwrap()) as usize;
        if !(EVTX_CHUNK_HEADER..=EVTX_CHUNK_SIZE).contains(&free) {
            unverified = true;
            res.problem(format!(
                "evtx: chunk {chunk_idx}: free-space offset {free} out of range"
            ));
        }
        let free = if (EVTX_CHUNK_HEADER..=EVTX_CHUNK_SIZE).contains(&free) {
            free
        } else {
            EVTX_CHUNK_SIZE
        };
        if crc32_ieee(&chunk[EVTX_CHUNK_HEADER..free])
            != u32::from_le_bytes(chunk[52..56].try_into().unwrap())
        {
            unverified = true;
            res.problem(format!(
                "evtx: chunk {chunk_idx}: event records checksum mismatch"
            ));
        }
        let mut parser = EvtxChunkParser::new(&chunk);
        let mut off = EVTX_CHUNK_HEADER;
        while off + 24 <= free {
            if u32::from_le_bytes(chunk[off..off + 4].try_into().unwrap()) != EVTX_RECORD_MAGIC {
                if chunk[off..free].iter().all(|&b| b == 0) {
                    break;
                }
                res.problem(format!(
                    "evtx: chunk {chunk_idx} offset {off}: bad record signature; rest of chunk skipped"
                ));
                res.skipped += 1;
                break;
            }
            let size = u32::from_le_bytes(chunk[off + 4..off + 8].try_into().unwrap()) as usize;
            if size < 28
                || off + size > EVTX_CHUNK_SIZE
                || u32::from_le_bytes(chunk[off + size - 4..off + size].try_into().unwrap())
                    != size as u32
            {
                res.problem(format!(
                    "evtx: chunk {chunk_idx} offset {off}: bad record size {size}; rest of chunk skipped"
                ));
                res.skipped += 1;
                break;
            }
            let Some(ev) = parse_evtx_record(
                &mut parser,
                &chunk,
                off,
                size,
                chunk_idx,
                EVTX_FILE_HEADER + chunk_idx * EVTX_CHUNK_SIZE + off,
                unverified,
            ) else {
                res.problem(format!(
                    "evtx: chunk {chunk_idx} record {}: parse failed",
                    u64::from_le_bytes(chunk[off + 8..off + 16].try_into().unwrap())
                ));
                res.skipped += 1;
                off += size;
                continue;
            };
            let n = res.records.len();
            let win = WinEvent {
                provider: ev.provider.clone(),
                event_id: ev.event_id.clone(),
                time_created: ev.time_created.clone(),
                record_id: ev.record_id_str.clone(),
                channel: ev.channel.clone(),
                process_id: ev.process_id.clone(),
                computer: ev.computer.clone(),
                data: ev.data.clone(),
            };
            let at = format!("file {base}, offset {}", ev.offset);
            let handled = add_win_context(&mut res, &win, &at)
                || add_evtx_event(&mut res, &ev, &at, &mut unmapped);
            if handled {
                // Stamp seq / host on records this event produced.
                let seq = if ev.record_id != 0 {
                    ev.record_id
                } else {
                    ev.record_id_str.parse::<u64>().unwrap_or(0)
                };
                let domain = format!(
                    "evtx/{}",
                    if ev.channel.is_empty() {
                        base.clone()
                    } else {
                        ev.channel.clone()
                    }
                );
                let kinds: Vec<String> = res.records[n..].iter().map(|r| r.kind.clone()).collect();
                for r in &mut res.records[n..] {
                    r.seq = seq;
                    r.seq_domain = domain.clone();
                    if r.host.is_empty() {
                        r.host = ev.computer.clone();
                    }
                }
                for k in kinds {
                    res.seq_kind(&domain, &k);
                }
                for r in &mut res.records[n..] {
                    alias(r, "EventID", &ev.event_id);
                    alias(r, "Channel", &ev.channel);
                    alias(r, "Provider_Name", &ev.provider);
                    alias(r, "Computer", &ev.computer);
                    raw_map(r, &ev.data);
                }
            }
            off += size;
        }
        chunk_idx += 1;
    }
    if !unmapped.is_empty() {
        let total: usize = unmapped.values().sum();
        let (top, top_n) = unmapped
            .iter()
            .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
            .map(|(k, v)| (k.clone(), *v))
            .unwrap_or_default();
        res.note(format!(
            "evtx: {total} event(s) of {} unused provider/event id(s) not mapped (most common: {top} ×{top_n})",
            unmapped.len()
        ));
    }
    Ok(res)
}

fn add_evtx_event(
    res: &mut LoadResult,
    ev: &EvtxEvent,
    _at: &str,
    unmapped: &mut BTreeMap<String, usize>,
) -> bool {
    let rec_id = if ev.record_id_str.is_empty() {
        ev.record_id.to_string()
    } else {
        ev.record_id_str.clone()
    };
    let ref_ = |prefix: &str, extra: &[&str]| -> String {
        let mut r = format!("{prefix}:{} (record {rec_id}", ev.event_id);
        for e in extra {
            if !e.is_empty() {
                r.push_str(", ");
                r.push_str(e);
            }
        }
        if ev.unverified {
            r.push_str(", chunk checksum mismatch");
        }
        r.push(')');
        r
    };
    let ts = parse_time(&ev.time_created).or(ev.written);
    let Some(pt) = ts else {
        res.problem(format!("{}: no timestamp", ref_("evtx", &[])));
        return true;
    };
    let prov = ev.provider.to_lowercase();
    let d = &ev.data;
    match prov.as_str() {
        "microsoft-windows-sysmon" => match ev.event_id.as_str() {
            "1" | "2" | "3" | "11" | "22" | "23" | "26" => {
                add_sysmon(res, &ev.event_id, &rec_id, &ev.time_created, d);
                return true;
            }
            _ => {}
        },
        "microsoft-windows-security-auditing" if ev.event_id == "4688" => {
            let mut r = Record {
                time: pt.normalized(),
                kind: "process".into(),
                exe: d.get("NewProcessName").cloned().unwrap_or_default(),
                cmdline: d.get("CommandLine").cloned().unwrap_or_default(),
                parent_exe: d.get("ParentProcessName").cloned().unwrap_or_default(),
                source: "security".into(),
                ref_: ref_("security", &[]),
                ..Default::default()
            };
            r.pid = win_pid(
                d.get("NewProcessId")
                    .map(String::as_str)
                    .unwrap_or_default(),
            );
            r.ppid = win_pid(d.get("ProcessId").map(String::as_str).unwrap_or_default());
            r.user = win_user(
                d.get("TargetDomainName")
                    .map(String::as_str)
                    .unwrap_or_default(),
                d.get("TargetUserName")
                    .map(String::as_str)
                    .unwrap_or_default(),
            );
            if r.user.is_empty() {
                r.user = win_user(
                    d.get("SubjectDomainName")
                        .map(String::as_str)
                        .unwrap_or_default(),
                    d.get("SubjectUserName")
                        .map(String::as_str)
                        .unwrap_or_default(),
                );
            }
            if r.cmdline.trim().is_empty() {
                r.kind = KIND_PROCESS_IMAGE.into();
                r.cmdline.clear();
            }
            res.records.push(r);
            return true;
        }
        "microsoft-windows-powershell" if ev.event_id == "4104" => {
            let Some(text) = d.get("ScriptBlockText").filter(|v| !v.is_empty()) else {
                res.problem(format!(
                    "{}: script block without text",
                    ref_("powershell", &[])
                ));
                return true;
            };
            let mut extra: Vec<String> = Vec::new();
            if let Some(total) = d.get("MessageTotal") {
                if !total.is_empty() && total != "1" {
                    extra.push(format!(
                        "part {}/{}",
                        d.get("MessageNumber").map(String::as_str).unwrap_or("?"),
                        total
                    ));
                }
            }
            if let Some(p) = d.get("Path") {
                extra.push(p.clone());
            }
            let extra_refs: Vec<&str> = extra.iter().map(String::as_str).collect();
            res.records.push(Record {
                time: pt.normalized(),
                kind: "script".into(),
                pid: win_pid(&ev.process_id),
                exe: "powershell.exe".into(),
                cmdline: text.clone(),
                source: "powershell".into(),
                ref_: ref_("powershell", &extra_refs),
                ..Default::default()
            });
            return true;
        }
        "service control manager" if ev.event_id == "7045" => {
            let image = d.get("ImagePath").cloned().unwrap_or_default();
            res.records.push(Record {
                time: pt.normalized(),
                kind: "service".into(),
                exe: image.clone(),
                cmdline: image,
                user: d.get("AccountName").cloned().unwrap_or_default(),
                source: "system".into(),
                ref_: ref_(
                    "system",
                    &[d.get("ServiceName").map(String::as_str).unwrap_or_default()],
                ),
                ..Default::default()
            });
            return true;
        }
        "microsoft-windows-eventlog" if matches!(ev.event_id.as_str(), "1102" | "104") => {
            let channel = first_non_empty(&[
                d.get("Channel").map(String::as_str).unwrap_or_default(),
                &ev.channel,
            ]);
            res.records.push(Record {
                time: pt.normalized(),
                kind: "log-clear".into(),
                user: win_user(
                    d.get("SubjectDomainName")
                        .map(String::as_str)
                        .unwrap_or_default(),
                    d.get("SubjectUserName")
                        .map(String::as_str)
                        .unwrap_or_default(),
                ),
                source: "eventlog".into(),
                ref_: ref_("eventlog", &[&format!("channel {channel}")]),
                ..Default::default()
            });
            return true;
        }
        _ => {}
    }
    *unmapped
        .entry(format!("{} {}", ev.provider, ev.event_id))
        .or_insert(0) += 1;
    false
}

// ---------------------------------------------------------------------------
// Native pcap / pcapng reader
// ---------------------------------------------------------------------------

const PCAP_MAX_PACKET: usize = 256 << 10;
const PCAP_MAX_RECORDS: usize = 30_000;

#[derive(Clone, Copy, PartialEq)]
enum PcapEndian {
    Little,
    Big,
}

impl PcapEndian {
    fn u16(self, b: &[u8]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes([b[0], b[1]]),
            Self::Big => u16::from_be_bytes([b[0], b[1]]),
        }
    }
    fn u32(self, b: &[u8]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            Self::Big => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        }
    }
}

struct PcapReader {
    reader: BufReader<File>,
    endian: PcapEndian,
    nano: bool,
    ng: bool,
    link: u16,
    ifaces: Vec<(u16, u8)>, // (linktype, if_tsresol)
}

impl PcapReader {
    fn read_exact_n(&mut self, n: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; n];
        match self.reader.read_exact(&mut buf) {
            Ok(()) => Some(buf),
            Err(_) => None,
        }
    }

    fn next_packet(&mut self) -> Option<(i64, u32, u16, Vec<u8>)> {
        if !self.ng {
            let h = self.read_exact_n(16)?;
            let sec = self.endian.u32(&h[0..4]) as i64;
            let frac = self.endian.u32(&h[4..8]);
            let incl = self.endian.u32(&h[8..12]) as usize;
            if incl > PCAP_MAX_PACKET {
                return None;
            }
            let data = self.read_exact_n(incl)?;
            let nanos = if self.nano {
                frac
            } else {
                frac.saturating_mul(1000)
            };
            return Some((sec, nanos, self.link, data));
        }
        loop {
            let h = self.read_exact_n(8)?;
            let typ = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
            let (typ, len) = if typ == 0x0a0d_0d0a {
                // Section Header Block: byte order follows in the body.
                let bom = self.read_exact_n(4)?;
                self.endian = if u32::from_be_bytes([bom[0], bom[1], bom[2], bom[3]]) == 0x1a2b_3c4d
                {
                    PcapEndian::Big
                } else {
                    PcapEndian::Little
                };
                self.ifaces.clear();
                let total = self.endian.u32(&h[4..8]) as usize;
                if total < 12 || total % 4 != 0 || total > PCAP_MAX_PACKET {
                    return None;
                }
                let body = self.read_exact_n(total - 8)?;
                let _ = body;
                continue;
            } else {
                (
                    self.endian.u32(&h[0..4]),
                    self.endian.u32(&h[4..8]) as usize,
                )
            };
            if len < 12 || len % 4 != 0 || len > PCAP_MAX_PACKET {
                return None;
            }
            let body = self.read_exact_n(len - 8)?;
            let body = &body[..body.len() - 4]; // trailing block length
            match typ {
                1 => {
                    // Interface Description Block
                    if body.len() < 8 {
                        return None;
                    }
                    let link = self.endian.u16(&body[0..2]);
                    let mut tsres: u8 = 6;
                    let mut o = 8usize;
                    while o + 4 <= body.len() {
                        let code = self.endian.u16(&body[o..o + 2]);
                        let l = self.endian.u16(&body[o + 2..o + 4]) as usize;
                        if code == 0 || o + 4 + l > body.len() {
                            break;
                        }
                        if code == 9 && l >= 1 {
                            tsres = body[o + 4];
                        }
                        o += 4 + ((l + 3) & !3usize);
                    }
                    if self.ifaces.len() < 1024 {
                        self.ifaces.push((link, tsres));
                    }
                }
                3 => {
                    // Simple Packet Block: interface 0, no timestamp.
                    if body.len() < 4 || self.ifaces.is_empty() {
                        return None;
                    }
                    let orig = self.endian.u32(&body[0..4]) as usize;
                    let mut data = body[4..].to_vec();
                    if orig < data.len() {
                        data.truncate(orig);
                    }
                    return Some((0, 0, self.ifaces[0].0, data));
                }
                6 => {
                    // Enhanced Packet Block
                    if body.len() < 20 {
                        return None;
                    }
                    let id = self.endian.u32(&body[0..4]) as usize;
                    let caplen = self.endian.u32(&body[12..16]) as usize;
                    if id >= self.ifaces.len() || caplen > body.len() - 20 {
                        return None;
                    }
                    let ts = (u64::from(self.endian.u32(&body[4..8])) << 32)
                        | u64::from(self.endian.u32(&body[8..12]));
                    let (epoch, nanos) = pcapng_time(ts, self.ifaces[id].1);
                    return Some((
                        epoch,
                        nanos,
                        self.ifaces[id].0,
                        body[20..20 + caplen].to_vec(),
                    ));
                }
                _ => {}
            }
        }
    }
}

fn pcapng_time(ts: u64, res: u8) -> (i64, u32) {
    let v = res & 0x7f;
    if res & 0x80 != 0 {
        if v >= 64 {
            return (0, 0);
        }
        let sec = ts >> v;
        let rem = ts & ((1u64 << v) - 1);
        let nanos = (rem as u128 * 1_000_000_000 / (1u128 << v)) as u32;
        (sec as i64, nanos)
    } else {
        if v > 19 {
            return (0, 0);
        }
        let divisor: u64 = 10u64.pow(v as u32);
        let sec = ts / divisor;
        let rem = ts % divisor;
        let nanos = (rem as u128 * 1_000_000_000 / divisor as u128) as u32;
        (sec as i64, nanos)
    }
}

fn ipv4_str(b: &[u8]) -> String {
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

fn ipv6_str(b: &[u8]) -> String {
    let mut groups: Vec<u16> = Vec::new();
    for chunk in b.as_chunks::<2>().0 {
        groups.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    // Compress longest run of zeros (RFC 5952 style, single pass).
    let mut best_start = usize::MAX;
    let mut best_len = 0usize;
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for (i, &g) in groups.iter().enumerate() {
        if g == 0 {
            if run_len == 0 {
                run_start = i;
            }
            run_len += 1;
            if run_len > best_len {
                best_len = run_len;
                best_start = run_start;
            }
        } else {
            run_len = 0;
        }
    }
    if best_len < 2 {
        best_start = usize::MAX;
    }
    let mut out = String::new();
    let mut i = 0;
    while i < groups.len() {
        if i == best_start {
            if out.is_empty() {
                out.push(':');
            }
            out.push(':');
            i += best_len;
            continue;
        }
        if !out.is_empty() {
            out.push(':');
        }
        out.push_str(&format!("{:x}", groups[i]));
        i += 1;
    }
    if out.is_empty() {
        out.push_str("::");
    }
    out
}

fn load_pcap(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut head = [0u8; 24];
    {
        let mut f = File::open(path)?;
        let n = f.read(&mut head)?;
        if n < 12 {
            return Err(EndpointError::Message(
                "pcap: too short for a pcap or pcapng header".into(),
            ));
        }
    }
    let mut res = LoadResult::default();
    let base = base_name(&path.to_string_lossy());
    let mut pr = PcapReader {
        reader: BufReader::with_capacity(64 << 10, File::open(path)?),
        endian: PcapEndian::Little,
        nano: false,
        ng: false,
        link: 1,
        ifaces: Vec::new(),
    };
    match u32::from_be_bytes([head[0], head[1], head[2], head[3]]) {
        0x0a0d_0d0a => {
            pr.ng = true; // block loop consumes the Section Header Block
        }
        0xa1b2_c3d4 | 0xa1b2_3c4d => {
            pr.endian = PcapEndian::Big;
            pr.nano = head[2] == 0x3c;
            pr.link = pr.endian.u16(&head[20..22]);
            let _ = pr.reader.get_mut().seek(std::io::SeekFrom::Start(24));
        }
        0xd4c3_b2a1 | 0x4d3c_b2a1 => {
            pr.endian = PcapEndian::Little;
            pr.nano = head[2] == 0x3c;
            pr.link = pr.endian.u16(&head[20..22]);
            let _ = pr.reader.get_mut().seek(std::io::SeekFrom::Start(24));
        }
        _ => {
            return Err(EndpointError::Message(
                "pcap: not a pcap or pcapng file (unknown magic)".into(),
            ));
        }
    }
    let mut pkt = 0usize;
    while let Some((epoch, nanos, link, frame)) = pr.next_packet() {
        pkt += 1;
        if res.records.len() >= PCAP_MAX_RECORDS {
            res.note(format!(
                "pcap: record cap {PCAP_MAX_RECORDS} reached; rest of file not read"
            ));
            break;
        }
        pcap_packet(&mut res, &base, pkt, epoch, nanos, link, &frame);
    }
    Ok(res)
}

fn pcap_packet(
    res: &mut LoadResult,
    base: &str,
    pkt: usize,
    epoch: i64,
    nanos: u32,
    link: u16,
    frame: &[u8],
) {
    let at = format!("{base} packet {pkt}");
    let time = ParsedTime { epoch, nanos }.normalized();
    let mut ip: &[u8] = frame;
    match link {
        1 => {
            // Ethernet, with 802.1Q / 802.1ad tags.
            if frame.len() < 14 {
                res.ignore();
                return;
            }
            let mut et = u16::from_be_bytes([frame[12], frame[13]]);
            let mut off = 14usize;
            while (et == 0x8100 || et == 0x88a8) && frame.len() >= off + 4 {
                et = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
                off += 4;
            }
            if et != 0x0800 && et != 0x86dd {
                res.ignore();
                return;
            }
            ip = &frame[off..];
        }
        113 => {
            // Linux cooked capture (SLL).
            if frame.len() < 16 {
                res.ignore();
                return;
            }
            let et = u16::from_be_bytes([frame[14], frame[15]]);
            if et != 0x0800 && et != 0x86dd {
                res.ignore();
                return;
            }
            ip = &frame[16..];
        }
        101 | 228 | 229 => {}
        _ => {
            res.ignore();
            return;
        }
    }
    // IPv4
    if ip.len() >= 20 && ip[0] >> 4 == 4 {
        let ihl = (ip[0] & 0x0f) as usize * 4;
        if ihl < 20 || ip.len() < ihl {
            res.ignore();
            return;
        }
        if u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 {
            res.ignore(); // fragment: not reassembled
            return;
        }
        let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        let seg = &ip[ihl..ip.len().min(total.max(ihl))];
        match ip[9] {
            6 => pcap_tcp(
                res,
                &at,
                time,
                &ipv4_str(&ip[12..16]),
                &ipv4_str(&ip[16..20]),
                seg,
            ),
            17 => pcap_udp(
                res,
                &at,
                time,
                &ipv4_str(&ip[12..16]),
                &ipv4_str(&ip[16..20]),
                seg,
            ),
            _ => {
                res.ignore();
            }
        }
        return;
    }
    // IPv6
    if ip.len() >= 40 && ip[0] >> 4 == 6 {
        let mut nh = ip[6];
        let mut off = 40usize;
        while nh == 0 || nh == 43 || nh == 60 {
            if ip.len() < off + 8 {
                res.ignore();
                return;
            }
            nh = ip[off];
            off += (ip[off + 1] as usize + 1) * 8;
        }
        if nh == 44 {
            res.ignore(); // fragment
            return;
        }
        let src = ipv6_str(&ip[8..24]);
        let dst = ipv6_str(&ip[24..40]);
        let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
        let seg = &ip[off..ip.len().min(off + payload_len)];
        match nh {
            6 => pcap_tcp(res, &at, time, &src, &dst, seg),
            17 => pcap_udp(res, &at, time, &src, &dst, seg),
            _ => {
                res.ignore();
            }
        }
        return;
    }
    res.ignore();
}

fn pcap_tcp(res: &mut LoadResult, at: &str, time: String, src: &str, dst: &str, seg: &[u8]) {
    if seg.len() < 20 {
        res.ignore();
        return;
    }
    let hdr_len = (seg[12] >> 4) as usize * 4;
    if hdr_len < 20 || seg.len() < hdr_len {
        res.ignore();
        return;
    }
    let sport = u16::from_be_bytes([seg[0], seg[1]]);
    let dport = u16::from_be_bytes([seg[2], seg[3]]);
    let flags = seg[13];
    let payload = &seg[hdr_len..];
    let mut r = Record {
        time: time.clone(),
        kind: "network".into(),
        source: "pcap".into(),
        ref_: at.to_string(),
        source_ip: src.to_string(),
        dest_ip: dst.to_string(),
        dest_port: dport as i64,
        operation: "TCP".into(),
        ..Default::default()
    };
    r.set_raw("src_ip", &[src]);
    r.set_raw("src_port", &[&sport.to_string()]);
    r.set_raw("dest_ip", &[dst]);
    r.set_raw("dest_port", &[&dport.to_string()]);
    r.set_raw("proto", &["TCP"]);
    if !payload.is_empty() {
        if let Some((method, target, host, ua, ct)) = parse_http_request(payload) {
            r.operation = format!("HTTP {method}");
            r.url = target.clone();
            r.dest_host = host.clone();
            r.set_raw("http.method", &[&method]);
            r.set_raw("http.url", &[&target]);
            if !host.is_empty() {
                r.set_raw("http.host", &[&host]);
            }
            if !ua.is_empty() {
                r.set_raw("http.user_agent", &[&ua]);
            }
            if !ct.is_empty() {
                r.set_raw("http.content_type", &[&ct]);
            }
            res.records.push(r);
            return;
        }
        if let Some((status, ct)) = parse_http_response(payload) {
            r.operation = format!("HTTP response {status}");
            r.set_raw("http.status", &[&status.to_string()]);
            if !ct.is_empty() {
                r.set_raw("http.content_type", &[&ct]);
            }
            res.records.push(r);
            return;
        }
        if let Some(sni) = parse_tls_client_hello_sni(payload) {
            r.operation = "TLS ClientHello".into();
            r.dest_host = sni.clone();
            r.set_raw("tls.sni", &[&sni]);
            res.records.push(r);
            return;
        }
        let payload_str = String::from_utf8_lossy(&payload[..payload.len().min(4096)]).into_owned();
        r.set_raw("tcp.payload", &[&payload_str]);
        res.records.push(r);
        return;
    }
    if flags & 0x02 != 0 && flags & 0x10 == 0 {
        r.operation = "TCP SYN".into();
        r.set_raw("tcp.flags", &[&format!("{flags:02x}")]);
        res.records.push(r);
    } else if flags & 0x04 != 0 {
        r.operation = "TCP RST".into();
        r.set_raw("tcp.flags", &[&format!("{flags:02x}")]);
        res.records.push(r);
    } else {
        res.ignore();
    }
}

fn pcap_udp(res: &mut LoadResult, at: &str, time: String, src: &str, dst: &str, seg: &[u8]) {
    if seg.len() < 8 {
        res.ignore();
        return;
    }
    let sport = u16::from_be_bytes([seg[0], seg[1]]);
    let dport = u16::from_be_bytes([seg[2], seg[3]]);
    let payload = &seg[8..];
    if dport == 53 || sport == 53 {
        if let Some((qname, qtype)) = parse_dns_query(payload) {
            let mut r = Record {
                time,
                kind: "dns".into(),
                source: "pcap".into(),
                ref_: at.to_string(),
                source_ip: src.to_string(),
                dest_ip: dst.to_string(),
                dest_port: dport as i64,
                dest_host: qname.clone(),
                operation: qtype,
                ..Default::default()
            };
            r.set_raw("dns.query", &[&qname]);
            res.records.push(r);
            return;
        }
    }
    res.ignore();
}

fn parse_dns_query(payload: &[u8]) -> Option<(String, String)> {
    if payload.len() < 12 || payload[2] & 0x80 != 0 {
        return None; // not a query
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        if pos >= payload.len() {
            return None;
        }
        let len = payload[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xc0 != 0 {
            return None; // compression pointer in question: unexpected
        }
        pos += 1;
        if pos + len > payload.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&payload[pos..pos + len]).into_owned());
        pos += len;
    }
    if pos + 4 > payload.len() {
        return None;
    }
    let qtype = match u16::from_be_bytes([payload[pos], payload[pos + 1]]) {
        1 => "A",
        28 => "AAAA",
        5 => "CNAME",
        15 => "MX",
        16 => "TXT",
        2 => "NS",
        12 => "PTR",
        33 => "SRV",
        65 => "HTTPS",
        64 => "SVCB",
        63 => "HINFO",
        255 => "ANY",
        other => return Some((labels.join("."), format!("TYPE{other}"))),
    };
    Some((labels.join("."), qtype.to_string()))
}

fn parse_http_request(payload: &[u8]) -> Option<(String, String, String, String, String)> {
    let text = std::str::from_utf8(payload).ok()?;
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    if !matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "PATCH" | "OPTIONS"
    ) || !target.starts_with('/')
        && !target.starts_with("http://")
        && !target.starts_with("https://")
    {
        return None;
    }
    let mut host = String::new();
    let mut ua = String::new();
    let mut ct = String::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let v = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "host" => host = v.to_string(),
                "user-agent" => ua = v.to_string(),
                "content-type" => ct = v.to_string(),
                _ => {}
            }
        }
    }
    Some((method.to_string(), target.to_string(), host, ua, ct))
}

fn parse_http_response(payload: &[u8]) -> Option<(u16, String)> {
    let text = std::str::from_utf8(payload).ok()?;
    let first = text.split("\r\n").next()?;
    let mut it = first.split_whitespace();
    let proto = it.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    let status: u16 = it.next()?.parse().ok()?;
    let mut ct = String::new();
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-type") {
                ct = v.trim().to_string();
            }
        }
    }
    Some((status, ct))
}

fn parse_tls_client_hello_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 5 || payload[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if payload.len() < 5 + rec_len || rec_len < 4 {
        return None;
    }
    let hs = &payload[5..5 + rec_len];
    if hs[0] != 0x01 {
        return None; // not ClientHello
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    if hs.len() < 4 + hs_len {
        return None;
    }
    let body = &hs[4..4 + hs_len];
    let mut pos = 2 + 32; // version + random
    if pos + 1 > body.len() {
        return None;
    }
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > body.len() {
        return None;
    }
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos + ext_total;
    if ext_end > body.len() {
        return None;
    }
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            return None;
        }
        if etype == 0 && elen >= 2 {
            // server_name extension: list_len, then entries.
            let mut p = pos + 2; // skip list length
            if p < pos + elen {
                let name_type = body[p];
                p += 1;
                if name_type == 0 && p + 2 <= pos + elen {
                    let nlen = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
                    p += 2;
                    if p + nlen <= pos + elen {
                        return Some(String::from_utf8_lossy(&body[p..p + nlen]).into_owned());
                    }
                }
            }
            return None;
        }
        pos += elen;
    }
    None
}

// ---------------------------------------------------------------------------
// Kubernetes audit (audit.k8s.io/v1)
// ---------------------------------------------------------------------------

fn load_k8s_audit(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut res = LoadResult::default();
    let mut staged = 0usize;
    for_each_json_doc(path, &mut res, &["items"], |res, doc, ref_| {
        if leaf(doc, "verb").is_empty() || leaf(doc, "auditID").is_empty() {
            res.problem(format!("{ref_}: not a Kubernetes audit event"));
            return;
        }
        match leaf(doc, "stage").as_str() {
            "" | "ResponseComplete" | "Panic" => {}
            _ => {
                staged += 1;
                res.ignore();
                return;
            }
        }
        let Some(pt) = parse_time(&first_non_empty(&[
            &leaf(doc, "requestReceivedTimestamp"),
            &leaf(doc, "stageTimestamp"),
            &leaf(doc, "metadata.creationTimestamp"),
        ])) else {
            res.problem(format!("{ref_}: no recognizable timestamp"));
            return;
        };
        let mut resource = leaf(doc, "objectRef.resource");
        let sub = leaf(doc, "objectRef.subresource");
        if !sub.is_empty() {
            resource = format!("{resource}/{sub}");
        }
        let mut op = leaf(doc, "verb");
        if !resource.is_empty() {
            op = format!("{op} {resource}");
        } else {
            let uri = leaf(doc, "requestURI");
            if !uri.is_empty() {
                op = format!("{op} {uri}");
            }
        }
        let mut name = leaf(doc, "objectRef.name");
        let ns = leaf(doc, "objectRef.namespace");
        if !ns.is_empty() {
            name = format!("{ns}/{name}");
        }
        let mut r = Record {
            time: pt.normalized(),
            kind: "cloud".into(),
            provider: "k8s".into(),
            source: "k8s-audit".into(),
            ref_: ref_.to_string(),
            operation: op,
            resource: name,
            user: leaf(doc, "user.username"),
            ..Default::default()
        };
        if let Some(ips) = doc.get("sourceIPs").and_then(|v| v.as_array()) {
            if let Some(first) = ips.first() {
                r.source_ip = any_str(first);
            }
        }
        let code = leaf(doc, "responseStatus.code");
        if let Ok(c) = code.parse::<i64>() {
            if c >= 400 {
                r.failed = format!("HTTP {c}");
                let reason = leaf(doc, "responseStatus.reason");
                if !reason.is_empty() {
                    let prev = r.failed.clone();
                    r.failed = format!("{prev} {reason}");
                }
            }
        }
        raw_json(&mut r, "", doc);
        res.records.push(r);
    })?;
    if staged > 0 {
        res.note(format!(
            "{staged} earlier-stage event(s) (RequestReceived/ResponseStarted) folded into their final stage"
        ));
    }
    Ok(res)
}

// ---------------------------------------------------------------------------
// Microsoft 365 unified audit log
// ---------------------------------------------------------------------------

fn load_m365(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut res = LoadResult::default();
    for_each_json_doc(path, &mut res, &[], |res, doc, ref_| {
        let op = leaf(doc, "Operation");
        if op.is_empty() || leaf(doc, "Workload").is_empty() {
            res.problem(format!("{ref_}: not a Microsoft 365 audit record"));
            return;
        }
        let Some(pt) = parse_time(&leaf(doc, "CreationTime")) else {
            res.problem(format!("{ref_}: no recognizable timestamp"));
            return;
        };
        let mut r = Record {
            time: pt.normalized(),
            kind: "cloud".into(),
            provider: "m365".into(),
            source: "m365".into(),
            ref_: ref_.to_string(),
            operation: op,
            user: leaf(doc, "UserId"),
            resource: leaf(doc, "ObjectId"),
            source_ip: leaf(doc, "ClientIP"),
            ..Default::default()
        };
        let st = leaf(doc, "ResultStatus");
        if st.eq_ignore_ascii_case("Failed") {
            r.failed = st;
        }
        raw_json(&mut r, "", doc);
        res.records.push(r);
    })?;
    Ok(res)
}

// ---------------------------------------------------------------------------
// Plaso psort timelines (json_line and l2tcsv)
// ---------------------------------------------------------------------------

const PLASO_L2TCSV_HEADER: &str =
    "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra";

fn plaso_file_op(desc: &str) -> &'static str {
    let l = desc.to_lowercase();
    if l.contains("creat") {
        "create"
    } else if l.contains("delet") {
        "delete"
    } else if l.contains("modif") || l.contains("change") {
        "modify"
    } else {
        "open"
    }
}

#[allow(clippy::too_many_arguments)]
fn plaso_add(
    res: &mut LoadResult,
    pt: Option<ParsedTime>,
    user: &str,
    url: &str,
    command: &str,
    filename: &str,
    data_type: &str,
    desc: &str,
    ref_: &str,
) {
    let Some(pt) = pt else {
        res.ignore();
        return;
    };
    if !url.is_empty() {
        let (host, _, _) = host_of_url(url);
        if host.is_empty() {
            res.ignore();
            return;
        }
        res.records.push(Record {
            time: pt.normalized(),
            kind: "network".into(),
            source: "plaso".into(),
            ref_: ref_.to_string(),
            url: url.to_string(),
            dest_host: host,
            user: user.to_string(),
            ..Default::default()
        });
        return;
    }
    if !command.is_empty() {
        let exe = command.split_whitespace().next().unwrap_or("").to_string();
        res.records.push(Record {
            time: pt.normalized(),
            kind: "process".into(),
            source: "plaso".into(),
            ref_: ref_.to_string(),
            cmdline: command.to_string(),
            exe,
            user: user.to_string(),
            ..Default::default()
        });
        return;
    }
    if !filename.is_empty() && data_type.starts_with("fs:") {
        res.records.push(Record {
            time: pt.normalized(),
            kind: "file".into(),
            source: "plaso".into(),
            ref_: ref_.to_string(),
            file_path: filename.to_string(),
            file_op: plaso_file_op(desc).to_string(),
            user: user.to_string(),
            ..Default::default()
        });
        return;
    }
    res.ignore();
}

fn load_plaso(path: &Path) -> Result<LoadResult, EndpointError> {
    let head = read_head(path, 64 << 10)?;
    let first_line = String::from_utf8_lossy(&head)
        .trim_start_matches('\u{feff}')
        .lines()
        .next()
        .unwrap_or("")
        .trim_end_matches('\r')
        .to_string();
    let mut res = LoadResult::default();
    let base = base_name(&path.to_string_lossy());
    if first_line.eq_ignore_ascii_case(PLASO_L2TCSV_HEADER) {
        // l2tcsv: 17 columns, header already consumed by sniff check.
        let text = std::fs::read_to_string(path)?;
        let mut rows = parse_csv_records(&text).into_iter();
        let _header = rows.next();
        for (idx, row) in rows.enumerate() {
            let n = idx + 2;
            if row.len() < 17 {
                res.problem(format!("{base}:{n}: {} columns, l2tcsv has 17", row.len()));
                continue;
            }
            let zone = row[2].trim().to_uppercase();
            let pt = if matches!(zone.as_str(), "UTC" | "GMT" | "ZULU" | "Z" | "ETC/UTC") {
                parse_time(&format!("{} {}", row[0].trim(), row[1].trim()))
            } else {
                None
            };
            let mut url = String::new();
            if row[4].eq_ignore_ascii_case("WEBHIST") {
                for cand in [&row[10], &row[9]] {
                    if let Some(i) = cand.find("http://").or_else(|| cand.find("https://")) {
                        let rest = &cand[i..];
                        let end = rest
                            .find(|c: char| c.is_whitespace() || c == '"' || c == '<' || c == '>')
                            .unwrap_or(rest.len());
                        url = rest[..end].to_string();
                        break;
                    }
                }
            }
            plaso_add(
                &mut res,
                pt,
                &row[7],
                &url,
                "",
                &row[12],
                "",
                &row[6],
                &format!("{base}:{n}"),
            );
        }
        return Ok(res);
    }
    // json_line: one JSON object per line.
    scan_lines(path, &mut res, |res, line, n, over| {
        if over {
            res.problem(format!(
                "{base}:{n}: line exceeds {MAX_LINE_BYTES} bytes, not read"
            ));
            return;
        }
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(line) else {
            res.problem(format!("{base}:{n}: not a JSON object"));
            return;
        };
        let data_type = leaf(&doc, "data_type");
        if data_type.is_empty() {
            res.problem(format!("{base}:{n}: no data_type"));
            return;
        }
        let pt = if let Some(ts) = doc.get("timestamp") {
            if let Some(us) = ts.as_i64() {
                if us > 0 && us <= 7_258_118_400_000_000 {
                    Some(ParsedTime {
                        epoch: us.div_euclid(1_000_000),
                        nanos: ((us.rem_euclid(1_000_000)) * 1000) as u32,
                    })
                } else {
                    None
                }
            } else if let Some(f) = ts.as_f64() {
                if f > 0.0 && f < 9e15 {
                    let us = f as i64;
                    Some(ParsedTime {
                        epoch: us.div_euclid(1_000_000),
                        nanos: ((us.rem_euclid(1_000_000)) * 1000) as u32,
                    })
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            parse_time(&leaf(&doc, "datetime"))
        };
        plaso_add(
            res,
            pt,
            &leaf(&doc, "username"),
            &leaf(&doc, "url"),
            &leaf(&doc, "command"),
            &leaf(&doc, "filename"),
            &data_type,
            &leaf(&doc, "timestamp_desc"),
            &format!("{base}:{n}"),
        );
    })?;
    Ok(res)
}

// ---------------------------------------------------------------------------
// Tetragon eBPF JSON events
// ---------------------------------------------------------------------------

fn tetragon_str_list(v: Option<&serde_json::Value>) -> String {
    let Some(arr) = v.and_then(|v| v.as_array()) else {
        return String::new();
    };
    let mut out = Vec::new();
    for item in arr.iter().take(64) {
        let s = any_str(item);
        if !s.is_empty() {
            out.push(s);
        }
    }
    out.join(" ")
}

fn tetragon_args_render(v: Option<&serde_json::Value>) -> String {
    let Some(arr) = v.and_then(|v| v.as_array()) else {
        return String::new();
    };
    let mut out: Vec<String> = Vec::new();
    for arg in arr.iter().take(16) {
        let Some(obj) = arg.as_object() else {
            continue;
        };
        for (k, val) in obj {
            match val {
                serde_json::Value::Object(inner) => {
                    if let Some(p) = inner.get("path").and_then(|x| x.as_str()) {
                        if !p.is_empty() {
                            out.push(p.to_string());
                        }
                    } else if let Some(d) = inner.get("daddr").and_then(|x| x.as_str()) {
                        if !d.is_empty() {
                            out.push(format!(
                                "{d}:{}",
                                inner.get("dport").map(any_str).unwrap_or_default()
                            ));
                        }
                    } else if k == "bpf_attr_arg" {
                        out.push(format!(
                            "bpf prog {} {} insns={}",
                            inner.get("ProgType").map(any_str).unwrap_or_default(),
                            inner.get("ProgName").map(any_str).unwrap_or_default(),
                            inner.get("InsnCnt").map(any_str).unwrap_or_default()
                        ));
                    } else {
                        out.push(k.clone());
                    }
                }
                _ => {
                    let s = any_str(val);
                    if !s.is_empty() {
                        out.push(s);
                    }
                }
            }
        }
    }
    trim_text(&out.join(" "), 512)
}

fn load_tetragon(path: &Path) -> Result<LoadResult, EndpointError> {
    let mut res = LoadResult::default();
    let mut exits = 0usize;
    let mut unsupported: BTreeMap<String, usize> = BTreeMap::new();
    for_each_json_doc(path, &mut res, &[], |res, doc, ref_| {
        let Some((typ, body)) = doc
            .as_object()
            .and_then(|obj| {
                let mut keys: Vec<&str> = obj
                    .keys()
                    .filter(|k| {
                        (k.starts_with("process_") || k.as_str() == "rate_limit_info")
                            && obj.get(*k).is_some_and(|v| v.is_object())
                    })
                    .map(String::as_str)
                    .collect();
                keys.sort_unstable();
                keys.first().map(|k| (*k, obj.get(*k).unwrap()))
            })
            .map(|(k, v)| (k.to_string(), v.clone()))
        else {
            res.problem(format!("{ref_}: not a Tetragon event (no process_* key)"));
            return;
        };
        match typ.as_str() {
            "process_exit" => {
                exits += 1;
                res.ignore();
                return;
            }
            "rate_limit_info" => {
                res.ignore();
                let pt = parse_time(&leaf(doc, "time"));
                res.drop_signal(DropSignal {
                    signal: "rate-limit".into(),
                    end: pt.map(|p| p.normalized()),
                    count: leaf(&body, "number_of_dropped_process_events")
                        .parse()
                        .unwrap_or(0),
                    ref_: ref_.to_string(),
                    detail: "Tetragon rate limiter dropped process events before this time".into(),
                    ..Default::default()
                });
                res.note(format!(
                    "{ref_}: Tetragon rate limiter dropped {} process event(s): coverage incomplete around {}",
                    first_non_empty(&[&leaf(&body, "number_of_dropped_process_events"), "an unknown number of"]),
                    leaf(doc, "time")
                ));
                return;
            }
            "process_throttle" => {
                res.ignore();
                let pt = parse_time(&leaf(doc, "time"));
                res.drop_signal(DropSignal {
                    signal: "throttle".into(),
                    start: pt.map(|p| p.normalized()),
                    ref_: ref_.to_string(),
                    detail: format!(
                        "Tetragon throttled events ({}) for cgroup {}",
                        leaf(&body, "type"),
                        leaf(&body, "cgroup")
                    ),
                    ..Default::default()
                });
                return;
            }
            "process_exec" | "process_kprobe" | "process_lsm" | "process_tracepoint" => {}
            _ => {
                *unsupported.entry(typ.clone()).or_insert(0) += 1;
                res.skipped += 1;
                return;
            }
        }
        let Some(proc) = body.get("process") else {
            res.problem(format!("{ref_}: {typ} without a process object"));
            return;
        };
        let Some(pt) = parse_time(&first_non_empty(&[
            &leaf(doc, "time"),
            &leaf(&body, "time"),
            &leaf(proc, "start_time"),
        ])) else {
            res.problem(format!("{ref_}: no recognizable time"));
            return;
        };
        let mut r = Record {
            time: pt.normalized(),
            source: "tetragon".into(),
            ref_: ref_.to_string(),
            host: leaf(doc, "node_name"),
            pid: num_value(proc.get("pid")),
            exe: leaf(proc, "binary"),
            exec_id: leaf(proc, "exec_id"),
            parent_exec_id: leaf(proc, "parent_exec_id"),
            cwd: leaf(proc, "cwd"),
            caps: tetragon_str_list(proc.get("cap").and_then(|c| c.get("effective"))),
            pid_ns: unum_value(
                proc.get("ns")
                    .and_then(|n| n.get("pid").and_then(|p| p.get("inum"))),
            ),
            mnt_ns: unum_value(
                proc.get("ns")
                    .and_then(|n| n.get("mnt").and_then(|p| p.get("inum"))),
            ),
            net_ns: unum_value(
                proc.get("ns")
                    .and_then(|n| n.get("net").and_then(|p| p.get("inum"))),
            ),
            user: leaf(proc, "uid"),
            pod: leaf(proc, "pod.name"),
            k8s_namespace: leaf(proc, "pod.namespace"),
            container_id: norm_container_id(&first_non_empty(&[
                &leaf(proc, "pod.container.id"),
                &leaf(proc, "docker"),
            ])),
            container_name: leaf(proc, "pod.container.name"),
            container_image: leaf(proc, "pod.container.image.name"),
            ..Default::default()
        };
        let args = leaf(proc, "arguments");
        r.cmdline = if args.is_empty() {
            r.exe.clone()
        } else {
            format!("{} {args}", r.exe)
        };
        if let Some(par) = body.get("parent") {
            r.ppid = num_value(par.get("pid"));
            r.parent_exe = leaf(par, "binary");
        }
        match typ.as_str() {
            "process_exec" => r.kind = "process".into(),
            "process_tracepoint" => {
                r.kind = "syscall".into();
                r.operation = first_non_empty(&[
                    &format!("{}/{}", leaf(&body, "subsys"), leaf(&body, "event")),
                    &leaf(&body, "event"),
                ]);
                r.resource = tetragon_args_render(body.get("args"));
            }
            _ => {
                let fn_name = leaf(&body, "function_name");
                r.kind = "syscall".into();
                r.operation = fn_name.clone();
                let stripped = fn_name
                    .strip_prefix("__x64_sys_")
                    .or_else(|| fn_name.strip_prefix("__arm64_sys_"))
                    .unwrap_or(&fn_name);
                let name = stripped.strip_prefix("security_").unwrap_or(stripped);
                if name.contains("connect") {
                    if let Some(args) = body.get("args").and_then(|a| a.as_array()) {
                        for arg in args {
                            if let Some(sock) = arg
                                .as_object()
                                .and_then(|o| o.get("sock_arg"))
                                .and_then(|s| s.as_object())
                            {
                                if let Some(d) = sock.get("daddr").and_then(|v| v.as_str()) {
                                    if !d.is_empty() {
                                        r.kind = "network".into();
                                        r.dest_ip = d.to_string();
                                        r.dest_port = num_value(sock.get("dport"));
                                        return push_tetragon(res, r, doc, &body);
                                    }
                                }
                            }
                        }
                    }
                }
                if name.contains("file")
                    || name.contains("open")
                    || name == "fd_install"
                    || name.contains("unlink")
                    || name.contains("truncate")
                    || name.contains("rename")
                {
                    let mut path = String::new();
                    let mut mask: i64 = 0;
                    if let Some(args) = body.get("args").and_then(|a| a.as_array()) {
                        for arg in args {
                            let Some(o) = arg.as_object() else { continue };
                            if let Some(p) = o
                                .get("file_arg")
                                .and_then(|f| f.get("path"))
                                .and_then(|v| v.as_str())
                            {
                                if !p.is_empty() {
                                    path = p.to_string();
                                }
                            } else if let Some(p) = o
                                .get("path_arg")
                                .and_then(|f| f.get("path"))
                                .and_then(|v| v.as_str())
                            {
                                if !p.is_empty() {
                                    path = p.to_string();
                                }
                            } else if path.is_empty() {
                                if let Some(s) = o.get("string_arg").and_then(|v| v.as_str()) {
                                    if s.starts_with('/') {
                                        path = s.to_string();
                                    }
                                }
                            }
                            if let Some(m) = o.get("int_arg") {
                                mask = num_value(Some(m));
                            }
                        }
                    }
                    if !path.is_empty() {
                        let op = if name.contains("unlink") {
                            "delete"
                        } else if name.contains("truncate")
                            || name.contains("rename")
                            || (name == "file_permission" && mask & 2 != 0)
                        {
                            "modify"
                        } else {
                            "open"
                        };
                        r.kind = "file".into();
                        r.file_path = path;
                        r.file_op = op.into();
                        return push_tetragon(res, r, doc, &body);
                    }
                }
                r.resource = tetragon_args_render(body.get("args"));
            }
        }
        if r.kind == "syscall" && r.operation.is_empty() {
            res.problem(format!("{ref_}: {typ} without a hook name"));
            return;
        }
        push_tetragon(res, r, doc, &body);
    })?;
    if exits > 0 {
        res.note(format!(
            "{exits} process_exit event(s) folded into their exec"
        ));
    }
    for (k, v) in &unsupported {
        res.note(format!(
            "UNSUPPORTED: {v} {k} record(s): no mapping for this Tetragon event type"
        ));
    }
    Ok(res)
}

fn push_tetragon(
    res: &mut LoadResult,
    mut r: Record,
    doc: &serde_json::Value,
    body: &serde_json::Value,
) {
    let exe = r.exe.clone();
    alias(&mut r, "Image", &exe);
    match r.kind.as_str() {
        "process" => {
            let cmdline = r.cmdline.clone();
            alias(&mut r, "CommandLine", &cmdline);
            let cwd = r.cwd.clone();
            alias(&mut r, "CurrentDirectory", &cwd);
            if let Some(par) = body.get("parent") {
                alias(&mut r, "ParentImage", &leaf(par, "binary"));
                let b = leaf(par, "binary");
                if !b.is_empty() {
                    alias(
                        &mut r,
                        "ParentCommandLine",
                        &first_non_empty(&[&b, &leaf(par, "arguments")]),
                    );
                }
            }
        }
        "file" => {
            let fp = r.file_path.clone();
            alias(&mut r, "TargetFilename", &fp);
        }
        _ => {}
    }
    raw_json(&mut r, "", doc);
    res.records.push(r);
}

// ---------------------------------------------------------------------------
// Legacy parse_line / parse_log (kept from the initial port)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointEvent {
    pub id: String,
    pub source: String,
    pub kind: String,
    pub command: String,
    pub file: String,
    pub destination: String,
    #[serde(default)]
    pub timestamp: Option<String>,
}

/// Parse one auditd / Sysmon / DNS / cloud log line into an endpoint event.
/// auditd lines carry `msg=audit(...)` with `exe=` and `argv=` fields;
/// JSON lines are parsed directly. Returns None for lines that carry no
/// usable signal.
pub fn parse_line(line: &str) -> Result<Option<EndpointEvent>, EndpointError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(trimmed)?;
        let command = value
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let file = value
            .get("file")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let destination = value
            .get("destination")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if command.is_empty() && file.is_empty() && destination.is_empty() {
            return Ok(None);
        }
        return Ok(Some(EndpointEvent {
            id: value
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            source: value
                .get("source")
                .and_then(|v| v.as_str())
                .unwrap_or("endpoint")
                .to_string(),
            kind: value
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("process")
                .to_string(),
            command,
            file,
            destination,
            timestamp: value
                .get("timestamp")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        }));
    }
    if trimmed.contains("msg=audit(") {
        let command = extract_field(trimmed, "exe=").unwrap_or_default();
        let file = extract_field(trimmed, "name=").unwrap_or_default();
        return Ok(Some(EndpointEvent {
            id: String::new(),
            source: "auditd".into(),
            kind: "process".into(),
            command,
            file,
            destination: String::new(),
            timestamp: None,
        }));
    }
    Ok(None)
}

fn extract_field(line: &str, key: &str) -> Option<String> {
    let start = line.find(key)? + key.len();
    let rest = &line[start..];
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '"')
        .unwrap_or(rest.len());
    let value = &rest[..end];
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

pub fn parse_log(text: &str) -> Result<Vec<EndpointEvent>, EndpointError> {
    let mut events = Vec::new();
    for line in text.lines() {
        if let Some(event) = parse_line(line)? {
            events.push(event);
        }
    }
    Ok(events)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_tmp_bytes(name: &str, content: &[u8]) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("dfir-ai-endpoint-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        p
    }

    fn write_tmp(name: &str, content: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dfir-ai-endpoint-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        let mut f = File::create(&p).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        p
    }

    #[test]
    fn parses_auditd_line() {
        let event =
            parse_line(r#"type=SYSCALL msg=audit(1.2:3): exe="/usr/bin/curl" name="/etc/passwd""#)
                .unwrap()
                .unwrap();
        assert_eq!(event.source, "auditd");
        assert_eq!(event.command, "/usr/bin/curl");
    }

    #[test]
    fn parses_json_line() {
        let event = parse_line(r#"{"source":"sysmon","command":"powershell","file":"x.ps1"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(event.source, "sysmon");
    }

    #[test]
    fn auditd_load() {
        let log = concat!(
            "type=SYSCALL msg=audit(1788084007.123:101): arch=c000003e syscall=59 success=yes exit=0 ppid=4400 pid=4411 auid=1000 uid=1000 comm=\"rm\" exe=\"/usr/bin/rm\" key=\"exec\"\n",
            "type=EXECVE msg=audit(1788084007.123:101): argc=3 a0=\"rm\" a1=\"-rf\" a2=6275696C64206F7574\n",
            "type=CWD msg=audit(1788084007.123:101): cwd=\"/home/dev/proj\"\n",
            "type=PATH msg=audit(1788084007.123:101): item=0 name=\"/usr/bin/rm\" nametype=NORMAL\n",
            "type=SYSCALL msg=audit(1788084010.500:102): arch=c000003e syscall=42 success=yes exit=0 ppid=4400 pid=4412 uid=1000 comm=\"curl\" exe=\"/usr/bin/curl\"\n",
            "type=SOCKADDR msg=audit(1788084010.500:102): saddr=02001F90C0A8010500000000\n",
            "type=SYSCALL msg=audit(1788084012.000:103): arch=c000003e syscall=257 success=yes exit=3 a2=241 ppid=4400 pid=4413 uid=1000 comm=\"python3\" exe=\"/usr/bin/python3\"\n",
            "type=CWD msg=audit(1788084012.000:103): cwd=\"/home/dev\"\n",
            "type=PATH msg=audit(1788084012.000:103): item=1 name=\".ssh/authorized_keys\" nametype=CREATE\n",
            "garbage line that is not audit\n",
        );
        let p = write_tmp("audit.log", log);
        assert_eq!(sniff(&p).unwrap(), Format::Auditd);
        let res = load(&p, Format::Auto).unwrap();
        assert_eq!(res.records.len(), 3, "problems: {:?}", res.problems);
        assert_eq!(res.skipped, 1);
        let r = &res.records[0];
        assert_eq!(r.kind, "process");
        assert_eq!(r.cmdline, "rm -rf build out");
        assert_eq!(r.pid, 4411);
        assert_eq!(r.ppid, 4400);
        assert_eq!(r.exe, "/usr/bin/rm");
        assert_eq!(r.user, "1000");
        assert_eq!(r.time, "2026-08-30T10:00:07.123Z");
        let n = &res.records[1];
        assert_eq!(n.kind, "network");
        assert_eq!(n.dest_ip, "192.168.1.5");
        assert_eq!(n.dest_port, 8080);
        let fl = &res.records[2];
        assert_eq!(fl.kind, "file");
        assert_eq!(fl.file_path, "/home/dev/.ssh/authorized_keys");
        assert_eq!(fl.file_op, "create");
        assert_eq!(
            decode_saddr("0A0001BB0000000020010DB800000000000000000000000100000000"),
            ("2001:db8:0:0:0:0:0:1".to_string(), 443)
        );
    }

    #[test]
    fn sysmon_xml_load() {
        let xml = concat!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n",
            "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><EventID>1</EventID><TimeCreated SystemTime=\"2026-08-30T10:00:07.1230000Z\"/><EventRecordID>77</EventRecordID></System>\n",
            "<EventData><Data Name=\"UtcTime\">2026-08-30 10:00:07.123</Data><Data Name=\"ProcessId\">4411</Data><Data Name=\"Image\">C:\\Windows\\System32\\cmd.exe</Data><Data Name=\"CommandLine\">cmd.exe /c rmdir /s /q build</Data><Data Name=\"ParentProcessId\">4400</Data><Data Name=\"ParentImage\">C:\\Users\\dev\\Cursor.exe</Data><Data Name=\"User\">DESK\\dev</Data></EventData></Event>\n",
            "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><EventID>3</EventID><TimeCreated SystemTime=\"2026-08-30T10:00:10.0000000Z\"/><EventRecordID>78</EventRecordID></System>\n",
            "<EventData><Data Name=\"UtcTime\">2026-08-30 10:00:10.000</Data><Data Name=\"ProcessId\">4412</Data><Data Name=\"Image\">C:\\Program Files\\nodejs\\node.exe</Data><Data Name=\"DestinationIp\">185.10.10.10</Data><Data Name=\"DestinationPort\">4444</Data><Data Name=\"DestinationHostname\">-</Data></EventData></Event>\n",
            "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><EventID>11</EventID><TimeCreated SystemTime=\"2026-08-30T10:00:12.0000000Z\"/><EventRecordID>79</EventRecordID></System>\n",
            "<EventData><Data Name=\"UtcTime\">2026-08-30 10:00:12.000</Data><Data Name=\"ProcessId\">4413</Data><Data Name=\"Image\">C:\\Program Files\\nodejs\\node.exe</Data><Data Name=\"TargetFilename\">C:\\Users\\dev\\.ssh\\authorized_keys</Data></EventData></Event>\n",
        );
        let p = write_tmp("sysmon.xml", xml);
        assert_eq!(sniff(&p).unwrap(), Format::Sysmon);
        let res = load(&p, Format::Auto).unwrap();
        assert_eq!(res.format, Format::Sysmon);
        assert_eq!(res.records.len(), 3, "problems: {:?}", res.problems);
        assert_eq!(res.records[0].kind, "process");
        assert_eq!(res.records[0].cmdline, "cmd.exe /c rmdir /s /q build");
        assert_eq!(res.records[0].ppid, 4400);
        assert_eq!(res.records[1].kind, "network");
        assert_eq!(res.records[1].dest_ip, "185.10.10.10");
        assert_eq!(res.records[1].dest_port, 4444);
        assert_eq!(res.records[2].kind, "file");
        assert_eq!(res.records[2].file_op, "create");
    }

    #[test]
    fn csv_load() {
        let csv = "time,ProcessId,Image,CommandLine,ParentProcessId\n2026-08-30T10:00:07Z,4411,C:\\x.exe,\"cmd.exe /c x\",4400\n";
        let p = write_tmp("export.csv", csv);
        let res = load(&p, Format::Csv).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        assert_eq!(res.records[0].kind, "process");
        assert_eq!(res.records[0].cmdline, "cmd.exe /c x");
        assert_eq!(res.records[0].pid, 4411);
    }

    #[test]
    fn zeek_tsv_and_json() {
        let tsv = concat!(
            "#separator \\x09\n",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tconn_state\thistory\torig_bytes\tresp_bytes\tlocal_orig\tlocal_resp\n",
            "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tstring\tstring\tcount\tcount\tbool\tbool\n",
            "#path\tconn\n",
            "1698228000.123\tC1\t192.168.4.76\t53514\t192.168.4.1\t53\tudp\tdns\tSF\tSh-\t62\t141\tT\tT\n",
        );
        let p = write_tmp("conn.log", tsv);
        assert_eq!(sniff(&p).unwrap(), Format::Zeek);
        let res = load(&p, Format::Auto).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        assert_eq!(res.records[0].source, "zeek-conn");
        assert_eq!(res.records[0].dest_ip, "192.168.4.1");
        assert_eq!(res.records[0].dest_port, 53);
        assert!(is_sighting(&res.records[0]));

        let json = "{\"ts\":1698228000.123,\"uid\":\"C1\",\"id.orig_h\":\"192.168.4.76\",\"id.orig_p\":53514,\"id.resp_h\":\"192.168.4.1\",\"id.resp_p\":53,\"proto\":\"udp\",\"conn_state\":\"SF\",\"history\":\"Sh-\"}\n";
        let p2 = write_tmp("conn.json", json);
        let res2 = load(&p2, Format::Zeek).unwrap();
        assert_eq!(res2.records.len(), 1);
        assert_eq!(res2.records[0].source, "zeek-conn");
    }

    #[test]
    fn sniff_formats() {
        let p = write_tmp("a.log", "type=SYSCALL msg=audit(1.0:1): pid=1\n");
        assert_eq!(sniff(&p).unwrap(), Format::Auditd);
        let p = write_tmp(
            "b.jsonl",
            "{\"time\":\"2026-08-30T10:00:07Z\",\"kind\":\"process\",\"cmdline\":\"ls\"}\n",
        );
        assert_eq!(sniff(&p).unwrap(), Format::Jsonl);
        let p = write_tmp("c.csv", "a,b,c\n1,2,3\n");
        assert_eq!(sniff(&p).unwrap(), Format::Csv);
        let p = write_tmp("d.json", "{\"Records\":[{\"eventTime\":\"2026-06-10T10:00:01Z\",\"eventSource\":\"s3.amazonaws.com\",\"eventName\":\"DeleteBucket\"}]}\n");
        assert_eq!(sniff(&p).unwrap(), Format::Cloud);
        let p = write_tmp("e.evtx", "ElfFile\x00\x00");
        assert_eq!(sniff(&p).unwrap(), Format::Evtx);
        let p = write_tmp_bytes("f.pcap", &[0xd4, 0xc3, 0xb2, 0xa1, 0, 0, 0, 0]);
        assert_eq!(sniff(&p).unwrap(), Format::Pcap);
        let p = write_tmp("g.jsonl", "{\"time\":\"2026-08-30T10:00:07Z\",\"rule\":\"r\",\"priority\":\"Warning\",\"source\":\"syscall\",\"output\":\"x\",\"output_fields\":{\"evt.type\":\"execve\",\"proc.cmdline\":\"ls\"}}\n");
        assert_eq!(sniff(&p).unwrap(), Format::Falco);
    }

    #[test]
    fn squid_load() {
        let log = "1698228000.123 180 10.0.0.5 TCP_MISS/200 411 GET http://example.com/x - HIER_DIRECT/93.184.216.34 text/html\n";
        let p = write_tmp("access.log", log);
        assert_eq!(sniff(&p).unwrap(), Format::Squid);
        let res = load(&p, Format::Auto).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        assert_eq!(res.records[0].kind, "network");
        assert_eq!(res.records[0].dest_host, "example.com");
        assert_eq!(res.records[0].dest_ip, "93.184.216.34");
    }

    #[test]
    fn falco_load() {
        let log = "{\"time\":\"2026-08-30T10:00:07Z\",\"rule\":\"Shell spawned in container\",\"priority\":\"Warning\",\"source\":\"syscall\",\"output\":\"x\",\"output_fields\":{\"evt.type\":\"execve\",\"proc.pid\":4101,\"proc.ppid\":4100,\"proc.exepath\":\"/usr/bin/curl\",\"proc.cmdline\":\"curl -s http://x\",\"proc.cwd\":\"/home/dev\"},\"hostname\":\"h1\"}\n";
        let p = write_tmp("falco.jsonl", log);
        let res = load(&p, Format::Falco).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        assert_eq!(res.records[0].kind, "process");
        assert_eq!(res.records[0].pid, 4101);
        assert_eq!(res.records[0].host, "h1");
    }

    #[test]
    fn unifiedlog_load() {
        let log = "{\"timestamp\":\"2026-08-30T10:00:07Z\",\"eventType\":\"message\",\"eventMessage\":\"Accepted publickey for dev from 10.0.0.5 port 50522 ssh2\",\"subsystem\":\"com.openssh.sshd\",\"category\":\"\",\"processImagePath\":\"/usr/sbin/sshd\",\"processID\":123,\"userID\":501}\n";
        let p = write_tmp("unified.ndjson", log);
        assert_eq!(sniff(&p).unwrap(), Format::UnifiedLog);
        let res = load(&p, Format::Auto).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        assert_eq!(res.records[0].kind, "auth");
        assert_eq!(res.records[0].user, "dev");
    }

    #[test]
    fn eslogger_load() {
        let log = "{\"schema_version\":1,\"version\":1,\"time\":\"2026-08-30T10:00:07Z\",\"seq_num\":5,\"global_seq_num\":9,\"process\":{\"audit_token\":{\"pid\":4111,\"pidversion\":1,\"euid\":501,\"ruid\":501},\"ppid\":4100,\"original_ppid\":4100,\"executable\":{\"path\":\"/bin/zsh\"},\"session_id\":4100},\"event\":{\"exec\":{\"target\":{\"audit_token\":{\"pid\":4112,\"pidversion\":1,\"euid\":501,\"ruid\":501},\"ppid\":4111,\"original_ppid\":4111,\"executable\":{\"path\":\"/usr/bin/git\"},\"signing_id\":\"com.apple.git\",\"is_platform_binary\":true,\"session_id\":4111},\"args\":[\"git\",\"status\"],\"cwd\":{\"path\":\"/Users/user/proj\"}}}}\n";
        let p = write_tmp("eslogger.jsonl", log);
        assert_eq!(sniff(&p).unwrap(), Format::Eslogger);
        let res = load(&p, Format::Auto).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        let r = &res.records[0];
        assert_eq!(r.kind, "process");
        assert_eq!(r.cmdline, "git status");
        assert_eq!(r.pid, 4112);
        assert_eq!(r.ppid, 4111);
        assert_eq!(r.seq, 5);
        assert_eq!(r.seq_domain, "eslogger/exec");
        assert_eq!(r.global_seq, 9);
        assert_eq!(r.signing_id, "com.apple.git");
        assert!(r.platform_binary);
    }

    #[test]
    fn cloud_load() {
        let body = "{\"Records\":[{\"eventTime\":\"2026-06-10T10:00:01Z\",\"eventSource\":\"s3.amazonaws.com\",\"eventName\":\"DeleteBucket\",\"userIdentity\":{\"arn\":\"arn:aws:iam::1:user/dev\"},\"sourceIPAddress\":\"198.51.100.7\",\"requestParameters\":{\"bucketName\":\"prod-logs\"}}]}";
        let p = write_tmp("cloudtrail.json", body);
        let res = load(&p, Format::Cloud).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        assert_eq!(res.records[0].provider, "aws");
        assert_eq!(res.records[0].operation, "s3:DeleteBucket");
        assert!(res.records[0].resource.contains("prod-logs"));
    }

    #[test]
    fn external_alert_load() {
        let log = "{\"engine\":\"example-edr\",\"engine_version\":\"2.3.1\",\"rule_id\":\"EDR-1001\",\"rule_name\":\"Agent CLI spawned curl\",\"severity\":\"high\",\"time\":\"2026-08-30T10:00:07Z\",\"host\":\"web-01\",\"raw\":{\"full_log\":\"Oct 25 10:00:05 web-01 sudo: COMMAND=/usr/bin/curl\"}}\n";
        let p = write_tmp("alerts.jsonl", log);
        assert_eq!(sniff(&p).unwrap(), Format::ExternalAlertV1);
        let res = load(&p, Format::Auto).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        assert_eq!(res.records[0].kind, KIND_EXTERNAL_ALERT);
        assert_eq!(res.records[0].operation, "EDR-1001");
        assert!(!res.records[0].alert_sha256.is_empty());
        assert_eq!(alert_meta(&res.records[0]).rule_id, "EDR-1001");
    }

    // --- Native endpoint readers (evtx / pcap / k8s / m365 / plaso / tetragon) ---

    #[derive(Clone)]
    enum TNode {
        El {
            name: String,
            attrs: Vec<(String, String)>,
            children: Vec<TNode>,
        },
        Val(String),
    }

    struct EvtxFixture {
        body: Vec<u8>,
        names: std::collections::HashMap<String, usize>,
    }

    impl EvtxFixture {
        fn new() -> Self {
            Self {
                body: Vec::new(),
                names: HashMap::new(),
            }
        }
        // Name offsets are absolute chunk offsets: the record header
        // (24 bytes) and fragment header (4 bytes) precede the element
        // tree, so a name written at body position p lives at chunk
        // offset 512 + 24 + 4 + p.
        fn name_offset(&mut self, name: &str) -> usize {
            if let Some(&off) = self.names.get(name) {
                return off;
            }
            let off = 540 + self.body.len();
            self.body.extend_from_slice(&0u32.to_le_bytes());
            self.body.extend_from_slice(&0u16.to_le_bytes());
            let units: Vec<u16> = name.encode_utf16().collect();
            self.body
                .extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in &units {
                self.body.extend_from_slice(&u.to_le_bytes());
            }
            self.body.extend_from_slice(&0u16.to_le_bytes());
            self.names.insert(name.to_string(), off);
            off
        }
        fn write_node(&mut self, node: &TNode) {
            match node {
                TNode::Val(v) => {
                    self.body.push(0x05);
                    self.body.push(0x01);
                    let units: Vec<u16> = v.encode_utf16().collect();
                    self.body
                        .extend_from_slice(&(units.len() as u16).to_le_bytes());
                    for u in &units {
                        self.body.extend_from_slice(&u.to_le_bytes());
                    }
                }
                TNode::El {
                    name,
                    attrs,
                    children,
                } => {
                    self.body.push(if attrs.is_empty() { 0x01 } else { 0x41 });
                    self.body.extend_from_slice(&0u32.to_le_bytes()); // data size
                    let off_pos = self.body.len();
                    self.body.extend_from_slice(&0u32.to_le_bytes()); // name offset placeholder
                    let name_off = self.name_offset(name);
                    self.body[off_pos..off_pos + 4]
                        .copy_from_slice(&(name_off as u32).to_le_bytes());
                    if !attrs.is_empty() {
                        self.body.extend_from_slice(&0u32.to_le_bytes()); // attr list size
                        for (an, av) in attrs {
                            self.body.push(0x06);
                            let a_pos = self.body.len();
                            self.body.extend_from_slice(&0u32.to_le_bytes());
                            let a_off = self.name_offset(an);
                            self.body[a_pos..a_pos + 4]
                                .copy_from_slice(&(a_off as u32).to_le_bytes());
                            self.body.push(0x05);
                            self.body.push(0x01);
                            let units: Vec<u16> = av.encode_utf16().collect();
                            self.body
                                .extend_from_slice(&(units.len() as u16).to_le_bytes());
                            for u in &units {
                                self.body.extend_from_slice(&u.to_le_bytes());
                            }
                        }
                    }
                    if children.is_empty() {
                        self.body.push(0x03); // CloseEmpty
                    } else {
                        self.body.push(0x02); // CloseStart
                        for c in children {
                            self.write_node(c);
                        }
                        self.body.push(0x04); // EndElement
                    }
                }
            }
        }
        fn finish(self, record_id: u64, filetime: u64) -> Vec<u8> {
            // Body: fragment header + element tree + EOF.
            let mut body = vec![0x0f, 0, 0, 0];
            body.extend_from_slice(&self.body);
            body.push(0x00);
            let mut rec = Vec::new();
            rec.extend_from_slice(&0x2a2a_u32.to_le_bytes());
            rec.extend_from_slice(&0u32.to_le_bytes()); // size placeholder
            rec.extend_from_slice(&record_id.to_le_bytes());
            rec.extend_from_slice(&filetime.to_le_bytes());
            rec.extend_from_slice(&body);
            let size = (rec.len() + 4) as u32;
            rec[4..8].copy_from_slice(&size.to_le_bytes());
            rec.extend_from_slice(&size.to_le_bytes());
            let mut chunk = vec![0u8; 512];
            chunk.extend_from_slice(&rec);
            // Chunk header: magic, free offset, checksums.
            chunk[..8].copy_from_slice(b"ElfChnk\0");
            let free = chunk.len() as u32;
            chunk[48..52].copy_from_slice(&free.to_le_bytes());
            let data_crc = crc32_ieee(&chunk[512..]);
            chunk[52..56].copy_from_slice(&data_crc.to_le_bytes());
            let mut crc = crc32_update(0xffff_ffff, &chunk[..120]);
            crc = crc32_update(crc, &chunk[128..512]);
            chunk[124..128].copy_from_slice(&(crc ^ 0xffff_ffff).to_le_bytes());
            let mut file = Vec::new();
            file.extend_from_slice(b"ElfFile\0");
            file.resize(4096, 0);
            file.extend_from_slice(&chunk);
            file.resize(4096 + 65536, 0);
            file
        }
    }

    fn evtx_el(name: &str, children: Vec<TNode>) -> TNode {
        TNode::El {
            name: name.into(),
            attrs: Vec::new(),
            children,
        }
    }
    fn evtx_el_attr(name: &str, attrs: Vec<(&str, &str)>, children: Vec<TNode>) -> TNode {
        TNode::El {
            name: name.into(),
            attrs: attrs
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
            children,
        }
    }
    fn evtx_data(name: &str, value: &str) -> TNode {
        TNode::El {
            name: "Data".into(),
            attrs: vec![("Name".into(), name.into())],
            children: vec![TNode::Val(value.into())],
        }
    }

    #[test]
    fn evtx_native_load() {
        let mut fx = EvtxFixture::new();
        let sysmon = evtx_el_attr(
            "Event",
            vec![],
            vec![
                evtx_el_attr(
                    "System",
                    vec![],
                    vec![
                        evtx_el_attr(
                            "Provider",
                            vec![("Name", "Microsoft-Windows-Sysmon")],
                            vec![],
                        ),
                        evtx_el("EventID", vec![TNode::Val("1".into())]),
                        evtx_el_attr(
                            "TimeCreated",
                            vec![("SystemTime", "2026-08-30T10:00:07.1230000Z")],
                            vec![],
                        ),
                        evtx_el("EventRecordID", vec![TNode::Val("77".into())]),
                        evtx_el(
                            "Channel",
                            vec![TNode::Val("Microsoft-Windows-Sysmon/Operational".into())],
                        ),
                        evtx_el_attr("Execution", vec![("ProcessID", "4411")], vec![]),
                        evtx_el("Computer", vec![TNode::Val("DESK".into())]),
                    ],
                ),
                evtx_el(
                    "EventData",
                    vec![
                        evtx_data("UtcTime", "2026-08-30 10:00:07.123"),
                        evtx_data("ProcessId", "4411"),
                        evtx_data("Image", r"C:\Windows\System32\cmd.exe"),
                        evtx_data("CommandLine", "cmd.exe /c rmdir /s /q build"),
                        evtx_data("ParentProcessId", "4400"),
                        evtx_data("ParentImage", r"C:\Users\dev\Cursor.exe"),
                        evtx_data("User", r"DESK\dev"),
                    ],
                ),
            ],
        );
        fx.write_node(&sysmon);
        let file = fx.finish(77, 134_000_000_000_000_000);
        let p = write_tmp_bytes("native.evtx", &file);
        let res = load(&p, Format::Evtx).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        let r = &res.records[0];
        assert_eq!(r.kind, "process");
        assert_eq!(r.cmdline, "cmd.exe /c rmdir /s /q build");
        assert_eq!(r.pid, 4411);
        assert_eq!(r.ppid, 4400);
        assert_eq!(r.exe, r"C:\Windows\System32\cmd.exe");
        assert_eq!(r.seq, 77);
        assert_eq!(r.seq_domain, "evtx/Microsoft-Windows-Sysmon/Operational");
        assert_eq!(r.host, "DESK");
    }

    fn pcap_packet(sec: u32, usec: u32, frame: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&sec.to_le_bytes());
        out.extend_from_slice(&usec.to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(frame);
        out
    }

    fn eth_ipv4_tcp(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        f.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        let total = 20 + 20 + payload.len();
        f.push(0x45);
        f.push(0);
        f.extend_from_slice(&(total as u16).to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&0x4000u16.to_be_bytes());
        f.push(64);
        f.push(6);
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&[10, 0, 0, 1]);
        f.extend_from_slice(&[93, 184, 216, 34]);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.extend_from_slice(&1u32.to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes());
        f.push(0x50);
        f.push(flags);
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn pcap_http_and_dns() {
        let mut cap = Vec::new();
        cap.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes()); // little-endian magic
        cap.extend_from_slice(&2u16.to_le_bytes());
        cap.extend_from_slice(&4u16.to_le_bytes());
        cap.extend_from_slice(&0i32.to_le_bytes());
        cap.extend_from_slice(&0u32.to_le_bytes());
        cap.extend_from_slice(&65535u32.to_le_bytes());
        cap.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
        let http = b"GET /x HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";
        cap.extend_from_slice(&pcap_packet(
            1788084007,
            123000,
            &eth_ipv4_tcp(53514, 80, 0x18, http),
        ));
        // DNS query over UDP
        let mut dns = Vec::new();
        dns.extend_from_slice(&0x1234u16.to_be_bytes());
        dns.extend_from_slice(&0x0100u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        for label in ["example", "com"] {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        let mut udp = Vec::new();
        udp.extend_from_slice(&53514u16.to_be_bytes());
        udp.extend_from_slice(&53u16.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(&dns);
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let total = 20 + 8 + dns.len();
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&(total as u16).to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&0x4000u16.to_be_bytes());
        frame.push(64);
        frame.push(17);
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&[10, 0, 0, 1]);
        frame.extend_from_slice(&[8, 8, 8, 8]);
        frame.extend_from_slice(&udp);
        cap.extend_from_slice(&pcap_packet(1788084010, 0, &frame));
        let p = write_tmp_bytes("cap.pcap", &cap);
        let res = load(&p, Format::Pcap).unwrap();
        assert_eq!(res.records.len(), 2, "problems: {:?}", res.problems);
        assert_eq!(res.records[0].kind, "network");
        assert_eq!(res.records[0].dest_ip, "93.184.216.34");
        assert_eq!(res.records[0].dest_port, 80);
        assert_eq!(res.records[0].dest_host, "example.com");
        assert_eq!(res.records[0].url, "/x");
        assert_eq!(res.records[1].kind, "dns");
        assert_eq!(res.records[1].dest_host, "example.com");
        assert_eq!(res.records[1].operation, "A");
    }

    #[test]
    fn k8s_audit_load() {
        let log = concat!(
            r#"{"auditID":"abc","verb":"delete","stage":"RequestReceived","requestReceivedTimestamp":"2026-08-30T10:00:07Z","objectRef":{"resource":"pods","namespace":"default","name":"web-1"},"user":{"username":"dev"},"sourceIPs":["10.0.0.5"]}"#,
            "\n",
            r#"{"auditID":"abc","verb":"delete","stage":"ResponseComplete","requestReceivedTimestamp":"2026-08-30T10:00:07Z","objectRef":{"resource":"pods","namespace":"default","name":"web-1"},"user":{"username":"dev"},"sourceIPs":["10.0.0.5"],"responseStatus":{"code":200}}"#,
            "\n",
        );
        let p = write_tmp("k8s.jsonl", log);
        assert_eq!(sniff(&p).unwrap(), Format::K8s);
        let res = load(&p, Format::Auto).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        let r = &res.records[0];
        assert_eq!(r.kind, "cloud");
        assert_eq!(r.provider, "k8s");
        assert_eq!(r.operation, "delete pods");
        assert_eq!(r.resource, "default/web-1");
        assert_eq!(r.user, "dev");
        assert_eq!(r.source_ip, "10.0.0.5");
    }

    #[test]
    fn m365_ual_load() {
        let log = r#"{"CreationTime":"2026-08-30T10:00:07Z","Workload":"Exchange","RecordType":"MailboxLogon","Operation":"UserLoggedIn","UserId":"dev@contoso.com","ObjectId":"dev@contoso.com","ClientIP":"10.0.0.5","ResultStatus":"Success"}"#;
        let p = write_tmp("m365.jsonl", log);
        assert_eq!(sniff(&p).unwrap(), Format::M365);
        let res = load(&p, Format::Auto).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        let r = &res.records[0];
        assert_eq!(r.kind, "cloud");
        assert_eq!(r.provider, "m365");
        assert_eq!(r.operation, "UserLoggedIn");
        assert_eq!(r.user, "dev@contoso.com");
        assert_eq!(r.source_ip, "10.0.0.5");
    }

    #[test]
    fn plaso_json_line_and_l2tcsv() {
        let json = r#"{"timestamp":1788084007123000,"data_type":"chrome:history:page_visited","timestamp_desc":"Last Visited Time","url":"https://example.com/x","username":"dev","parser":"sqlite/chrome_27_history"}"#;
        let p = write_tmp("plaso.jsonl", json);
        assert_eq!(sniff(&p).unwrap(), Format::Plaso);
        let res = load(&p, Format::Auto).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        assert_eq!(res.records[0].kind, "network");
        assert_eq!(res.records[0].dest_host, "example.com");
        assert_eq!(res.records[0].time, "2026-08-30T10:00:07.123Z");

        let csv = concat!(
            "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra\n",
            "08/30/2026,10:00:07,UTC,....,WEBHIST,WEBHIST,Last Visited Time,dev,host1,short,Visited https://example.com/x,1.0,,0,,chrome,extra\n",
        );
        let p2 = write_tmp("plaso.csv", csv);
        assert_eq!(sniff(&p2).unwrap(), Format::Plaso);
        let res2 = load(&p2, Format::Auto).unwrap();
        assert_eq!(res2.records.len(), 1, "problems: {:?}", res2.problems);
        assert_eq!(res2.records[0].kind, "network");
        assert_eq!(res2.records[0].dest_host, "example.com");
    }

    #[test]
    fn tetragon_load() {
        let log = r#"{"time":"2026-08-30T10:00:07Z","node_name":"node-1","process_exec":{"process":{"pid":4101,"binary":"/usr/bin/curl","arguments":"-s http://x","exec_id":"e1","parent_exec_id":"e0","cwd":"/home/dev","uid":"1000","ns":{"pid":{"inum":123},"mnt":{"inum":456},"net":{"inum":789}}},"parent":{"pid":4100,"binary":"/usr/bin/bash"}}}"#;
        let p = write_tmp("tetragon.jsonl", log);
        assert_eq!(sniff(&p).unwrap(), Format::Tetragon);
        let res = load(&p, Format::Auto).unwrap();
        assert_eq!(res.records.len(), 1, "problems: {:?}", res.problems);
        let r = &res.records[0];
        assert_eq!(r.kind, "process");
        assert_eq!(r.pid, 4101);
        assert_eq!(r.ppid, 4100);
        assert_eq!(r.exe, "/usr/bin/curl");
        assert_eq!(r.cmdline, "/usr/bin/curl -s http://x");
        assert_eq!(r.pid_ns, 123);
        assert_eq!(r.mnt_ns, 456);
        assert_eq!(r.net_ns, 789);
        assert_eq!(r.host, "node-1");
    }

    #[test]
    fn health_auditd_gap() {
        let log = concat!(
            "type=SYSCALL msg=audit(1790000000.000:100): pid=10 ppid=1 uid=1000 exe=\"/usr/bin/x\"\n",
            "type=EXECVE msg=audit(1790000000.000:100): argc=1 a0=\"a\"\n",
            "type=SYSCALL msg=audit(1790000010.000:101): pid=11 ppid=1 uid=1000 exe=\"/usr/bin/x\"\n",
            "type=EXECVE msg=audit(1790000010.000:101): argc=1 a0=\"b\"\n",
            "type=USER_LOGIN msg=audit(1790000015.000:102): pid=1 uid=0 res=success\n",
            "type=SYSCALL msg=audit(1790000020.000:106): pid=12 ppid=1 uid=1000 exe=\"/usr/bin/x\"\n",
            "type=EXECVE msg=audit(1790000020.000:106): argc=1 a0=\"c\"\n",
        );
        let p = write_tmp("audit2.log", log);
        let res = load(&p, Format::Auditd).unwrap();
        let h = res.health.as_ref().unwrap();
        assert_eq!(h.verdict, "PARTIAL");
        assert_eq!(h.gaps, 1);
        assert_eq!(h.domains[0].gap_ranges[0].after, 102);
        assert_eq!(h.domains[0].gap_ranges[0].before, 106);
        assert_eq!(h.domains[0].gap_ranges[0].missing, 3);
        assert!(!h.sha256.is_empty());
        assert_eq!(res.records[0].seq, 100);
        assert_eq!(res.records[0].seq_domain, "auditd/audit2.log");
    }

    #[test]
    fn helpers() {
        assert_eq!(container_id_from_cgroup("/sys/fs/cgroup/docker-551e161c47d8ff0eb665438a7bcd5b4e0e6d1f1a2b3c4d5e6f708192a3b4c5d6"), "551e161c47d8ff0eb665438a7bcd5b4e0e6d1f1a2b3c4d5e6f708192a3b4c5d6");
        assert_eq!(container_id_from_cgroup("nope"), "");
        assert_eq!(norm_container_id("docker://abc123"), "abc123");
        assert_eq!(norm_container_id("host"), "");
        assert_eq!(
            lineage_of("  hello  "),
            format!("sha256:{}", sha256_hex(b"hello"))
        );
        assert_eq!(
            parse_time("2026-08-30T10:00:07.123Z").unwrap().normalized(),
            "2026-08-30T10:00:07.123Z"
        );
        assert_eq!(
            parse_time("25/Oct/2026:10:00:00 +0000")
                .unwrap()
                .normalized(),
            "2026-10-25T10:00:00Z"
        );
        assert_eq!(
            parse_time("1698228000.123").unwrap().normalized(),
            "2023-10-25T10:00:00.123Z"
        );
        let r = Record {
            kind: "registry".into(),
            operation: "set-value".into(),
            resource: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            value_name: "x".into(),
            ..Default::default()
        };
        assert_eq!(persistence_key(&r), "run");
        assert!(rule_actionable(&r));
        let mut a = Record {
            kind: "auth".into(),
            operation: "explicit-credentials".into(),
            ..Default::default()
        };
        assert!(rule_actionable(&a));
        assert!(is_context(&a));
        a.source = "authlog".into();
        assert!(!is_context(&a));
        assert!(is_sighting(&a));
        let mut c = Record {
            kind: "cloud".into(),
            provider: "k8s".into(),
            ..Default::default()
        };
        assert!(is_witness_cloud(&c));
        c.provider = "aws".into();
        assert!(!is_witness_cloud(&c));
        let mut raw = Record::default();
        for i in 0..MAX_RAW_KEYS + 3 {
            raw.set_raw(&format!("k{i}"), &["v"]);
        }
        assert_eq!(raw.raw.len(), MAX_RAW_KEYS);
        assert_eq!(raw.raw_truncated, 3);
        assert_eq!(YaraLimits::default().max_entries, 500_000);
    }

    #[test]
    fn records_health_from_seq_fields() {
        let recs = vec![
            Record {
                time: "2026-08-30T10:00:00Z".into(),
                kind: "process".into(),
                seq: 1,
                seq_domain: "evtx/test".into(),
                ..Default::default()
            },
            Record {
                time: "2026-08-30T10:00:02Z".into(),
                kind: "process".into(),
                seq: 3,
                seq_domain: "evtx/test".into(),
                ..Default::default()
            },
        ];
        let h = records_health("test.evtx", &recs);
        assert_eq!(h.verdict, "PARTIAL");
        assert_eq!(h.domains[0].missing, 1);
    }
}
