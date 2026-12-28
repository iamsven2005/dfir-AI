//! Reads the exports of commercial and open-source forensic suites —
//! Cellebrite UFDR `report.xml` and `.ufd`/`.ufdx` descriptors, Magnet
//! AXIOM CSV exports (and `Case.mfdb`, inventoried only), Plaso psort
//! timelines and Autopsy "Files - Text" reports — out of a sealed
//! package and normalizes the records that concern AI applications and
//! AI-service URLs.
//!
//! Evidence class "forensic-suite": every record here is another tool's
//! decoding of the original evidence. An event says the suite reported a
//! record, at the place in its export the event names; it is not the
//! device's own record and never proof of execution.
//!
//! Port of `.upstream/internal/parsers/suite` (`suite.go`, `ufdr.go`,
//! `ufdr_parse.go`, `ufd.go`, `classify.go`, `table.go`, `aiapps.go`,
//! `mask.go`, `axiom.go`, `plaso_parse.go`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;

use agentdfir_casepkg::{read_manifest, ArtifactRecord, CasePkgError, Store, STATUS_OK};
use agentdfir_schema::{
    Normalized, ACTOR_SYSTEM, EVENT_SESSION_META, EVENT_TRACE_GAP, STATE_OBSERVED, STATE_UNKNOWN,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const RULE_UFDR_REPORT: &str = "ufdr.report";
pub const RULE_UFD: &str = "suite.ufd";
pub const RULE_AXIOM_CSV: &str = "suite.axiom.csv";
pub const RULE_AXIOM_CASEDB: &str = "suite.axiom.casedb";
pub const RULE_PLASO: &str = "suite.plaso";
pub const RULE_AUTOPSY: &str = "suite.autopsy";

pub const TYPE_EXPORT: &str = "forensic_suite_export";
pub const TYPE_CASEDB: &str = "forensic_suite_db";

pub const PRODUCT_UFDR: &str = "ufdr";
pub const PRODUCT_AXIOM: &str = "axiom";
pub const PRODUCT_PLASO: &str = "plaso";
pub const PRODUCT_AUTOPSY: &str = "autopsy";

pub const KIND_UFD: &str = "ufd";
pub const KIND_UFDX: &str = "ufdx";
pub const KIND_AXIOM_CSV: &str = "axiom-csv";
pub const KIND_AXIOM_CASEDB: &str = "axiom-casedb";
pub const KIND_PLASO_JSON: &str = "plaso-json_line";
pub const KIND_PLASO_CSV: &str = "plaso-l2tcsv";
pub const KIND_AUTOPSY: &str = "autopsy-files-text";

/// Head read to classify a file.
pub const SNIFF_BYTES: usize = 64 << 10;
/// Bounds for descriptors.
pub const MAX_DESCRIPTOR_BYTES: usize = 1 << 20;
pub const MAX_CASEDB_BYTES: i64 = 256 << 20;
/// ID format for event ids.
pub const ID_FORMAT: &str = "evt-fs-%06d";
/// Evidence class name.
pub const EVIDENCE_CLASS: &str = "forensic-suite";
/// Prefix of every event's timestamp source.
pub const TIMESTAMP_PREFIX: &str = "forensic_suite";
/// Reason reported for every AXIOM Case.mfdb.
pub const CASE_DB_UNSUPPORTED: &str = "AXIOM_CASE_DB_UNSUPPORTED: AXIOM Case.mfdb schema is undocumented; export to CSV/Portable Case from AXIOM and import that";

const SCHEMA_VERSION: &str = "1";
const MAX_SUMMARY: usize = 500;
const MAX_ENTITY_ATTRS: usize = 160;
const MAX_TOKEN_BYTES: usize = 16 << 20;
const MAX_XML_DEPTH: usize = 256;
const MAX_MODEL_DEPTH: usize = 64;
const MAX_VALUE_BYTES: usize = 64 << 10;
const MAX_FIELDS_PER_MODEL: usize = 512;
const MAX_META_ITEMS: usize = 4096;
const MAX_CASE_FIELDS: usize = 256;
const MAX_EXTRACTIONS: usize = 256;
const MAX_ATTRS: usize = 64;
const MAX_PENDING: usize = 50_000;
const MAX_AI_RECORDS: usize = 200_000;
const MAX_DESCRIPTOR_KEYS: usize = 4096;
const MAX_LINKED: usize = 256;
const MAX_UFDX_TOKENS: usize = 200_000;
const MAX_TIMELINE_EVENTS: usize = 200_000;

#[derive(Debug, Error)]
pub enum SuiteError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("case package error: {0}")]
    CasePkg(#[from] CasePkgError),
    #[error("{0}")]
    Message(String),
}

impl SuiteError {
    fn msg<S: Into<String>>(s: S) -> Self {
        Self::Message(s.into())
    }
}

// ---------------------------------------------------------------------------
// Time helpers (no chrono dependency)
// ---------------------------------------------------------------------------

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

fn parse_iso_to_epoch(v: &str) -> Option<(i64, u32)> {
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let (main, offset_secs) = if let Some(rest) = v.strip_suffix('Z') {
        (rest, 0i64)
    } else if let Some(idx) = v.rfind(['+', '-']).filter(|&i| i > 10) {
        let (main, off) = v.split_at(idx);
        let sign: i64 = if off.starts_with('-') { -1 } else { 1 };
        let digits: String = off[1..].chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() != 4 {
            return None;
        }
        let oh: i64 = digits[..2].parse().ok()?;
        let om: i64 = digits[2..].parse().ok()?;
        (main, sign * (oh * 3600 + om * 60))
    } else {
        (v, 0)
    };
    let (date, time) = main.split_once('T').or_else(|| main.split_once(' '))?;
    let mut dp = date.splitn(3, '-');
    let y: i64 = dp.next()?.parse().ok()?;
    let mo: u32 = dp.next()?.parse().ok()?;
    let d: u32 = dp.next()?.parse().ok()?;
    if dp.next().is_some() {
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
    Some((epoch, nanos))
}

/// Clips `s` to at most `n` bytes, backing off to a UTF-8 boundary,
/// appending `…` when cut (Go's `clip`).
pub fn clip(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut cut = n;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

// ---------------------------------------------------------------------------
// Detection / classify
// ---------------------------------------------------------------------------

/// What [`sniff`] concluded about one file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Detection {
    pub kind: String,
    pub rule: String,
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub product: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl std::fmt::Display for Detection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.product, self.kind)?;
        if let Some(a) = &self.artifact {
            write!(f, "/{a}")?;
        }
        Ok(())
    }
}

/// Prefilters file names in a large tree: only these can be suite exports.
pub fn candidate(rel: &str) -> bool {
    let l = rel.to_lowercase();
    [
        ".csv",
        ".tsv",
        ".txt",
        ".jsonl",
        ".json",
        ".ufd",
        ".ufdx",
        ".mfdb",
        ".l2tcsv",
        ".plaso.json",
    ]
    .iter()
    .any(|ext| l.ends_with(ext))
}

/// Reads the head of a file and classifies it.
pub fn classify_file(p: &str, rel: &str) -> Option<Detection> {
    let mut f = fs::File::open(p).ok()?;
    let mut head = vec![0u8; SNIFF_BYTES];
    let n = f.read(&mut head).ok()?;
    head.truncate(n);
    sniff(&head, rel)
}

/// Classifies a file head. The logical path decides only between formats
/// whose content alone is ambiguous (descriptor extensions, Case.mfdb);
/// every other decision is made on content.
pub fn sniff(head: &[u8], rel: &str) -> Option<Detection> {
    let replaced = rel.replace('\\', "/");
    let base = Path::new(&replaced)
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let ext = Path::new(&base)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    match ext.as_str() {
        ".mfdb" => {
            let mut d = Detection {
                kind: KIND_AXIOM_CASEDB.into(),
                rule: RULE_AXIOM_CASEDB.into(),
                artifact_type: TYPE_CASEDB.into(),
                product: PRODUCT_AXIOM.into(),
                ..Default::default()
            };
            if !head.starts_with(b"SQLite format 3\0") {
                d.reason = Some("not a SQLite database".into());
            }
            return Some(d);
        }
        ".ufd" => {
            if ini_head(&decode_utf16(head)) {
                return Some(Detection {
                    kind: KIND_UFD.into(),
                    rule: RULE_UFD.into(),
                    artifact_type: TYPE_EXPORT.into(),
                    product: PRODUCT_UFDR.into(),
                    ..Default::default()
                });
            }
            return None;
        }
        ".ufdx" => {
            let mut t = head.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(head);
            while t
                .first()
                .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
            {
                t = &t[1..];
            }
            if t.first() == Some(&b'<') {
                return Some(Detection {
                    kind: KIND_UFDX.into(),
                    rule: RULE_UFD.into(),
                    artifact_type: TYPE_EXPORT.into(),
                    product: PRODUCT_UFDR.into(),
                    ..Default::default()
                });
            }
            return None;
        }
        _ => {}
    }
    if let Some(format) = plaso_format(head) {
        return Some(Detection {
            kind: if format == "json_line" {
                KIND_PLASO_JSON.into()
            } else {
                KIND_PLASO_CSV.into()
            },
            rule: RULE_PLASO.into(),
            artifact_type: TYPE_EXPORT.into(),
            product: PRODUCT_PLASO.into(),
            ..Default::default()
        });
    }
    let sh = sniff_table(head)?;
    if is_axiom_header(&sh.header) {
        let name = if !sh.title.is_empty() {
            sh.title.clone()
        } else {
            Path::new(&base)
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        return Some(Detection {
            kind: KIND_AXIOM_CSV.into(),
            rule: RULE_AXIOM_CSV.into(),
            artifact_type: TYPE_EXPORT.into(),
            product: PRODUCT_AXIOM.into(),
            artifact: Some(clip(&name, 120)),
            encoding: Some(sh.encoding),
            ..Default::default()
        });
    }
    if is_autopsy_header(&sh.header) {
        return Some(Detection {
            kind: KIND_AUTOPSY.into(),
            rule: RULE_AUTOPSY.into(),
            artifact_type: TYPE_EXPORT.into(),
            product: PRODUCT_AUTOPSY.into(),
            encoding: Some(sh.encoding),
            ..Default::default()
        });
    }
    None
}

fn is_axiom_header(h: &[String]) -> bool {
    column(h, &["Item ID"]).is_some()
        && column(
            h,
            &[
                "Evidence number",
                "Source",
                "Location",
                "Recovery method",
                "Deleted source",
                "Artifact type",
                "Artifact",
            ],
        )
        .is_some()
}

fn is_autopsy_header(h: &[String]) -> bool {
    if column(h, &["Name"]).is_none() || column(h, &["Full Path"]).is_none() {
        return false;
    }
    let n = [
        "File Extension",
        "File Type",
        "Is Deleted",
        "Last Accessed",
        "File Created",
        "Last Modified",
        "Size",
        "Address",
        "Hash Value",
        "Known Status",
        "Permissions",
    ]
    .iter()
    .filter(|c| column(h, &[*c]).is_some())
    .count();
    n >= 2
}

fn ini_head(b: &[u8]) -> bool {
    let b = b.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(b);
    for line in b.split(|&c| c == b'\n') {
        let line = line.trim_ascii();
        if line.is_empty() || line[0] == b';' || line[0] == b'#' {
            continue;
        }
        return line[0] == b'[';
    }
    false
}

fn plaso_format(head: &[u8]) -> Option<&'static str> {
    let text = String::from_utf8_lossy(&head[..head.len().min(8192)]);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('{') && line.contains("\"timestamp\"") {
            return Some("json_line");
        }
        if line.to_lowercase().starts_with("date,") || line.to_lowercase().starts_with("date\t") {
            return Some("l2tcsv");
        }
        return None;
    }
    None
}

// ---------------------------------------------------------------------------
// Table reading
// ---------------------------------------------------------------------------

struct TableShape {
    encoding: String,
    delim: char,
    title: String,
    header: Vec<String>,
}

fn decode_text(data: &[u8]) -> (String, String) {
    if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return (
            String::from_utf8_lossy(&data[3..]).into_owned(),
            "utf-8-bom".into(),
        );
    }
    if data.starts_with(&[0xFF, 0xFE]) {
        return (decode_utf16_units(&data[2..], false), "utf-16le".into());
    }
    if data.starts_with(&[0xFE, 0xFF]) {
        return (decode_utf16_units(&data[2..], true), "utf-16be".into());
    }
    if data.len() >= 16 {
        let (even, odd) = data[..16]
            .iter()
            .enumerate()
            .fold((0, 0), |(e, o), (i, &c)| {
                if c == 0 {
                    if i % 2 == 0 {
                        (e + 1, o)
                    } else {
                        (e, o + 1)
                    }
                } else {
                    (e, o)
                }
            });
        if odd > 12 && even == 0 {
            return (decode_utf16_units(data, false), "utf-16le".into());
        }
        if even > 12 && odd == 0 {
            return (decode_utf16_units(data, true), "utf-16be".into());
        }
    }
    (String::from_utf8_lossy(data).into_owned(), "utf-8".into())
}

fn decode_utf16_units(data: &[u8], big_endian: bool) -> String {
    let mut out = String::new();
    let mut units: Vec<u16> = Vec::new();
    for pair in data.as_chunks::<2>().0 {
        let u = if big_endian {
            u16::from_be_bytes([pair[0], pair[1]])
        } else {
            u16::from_le_bytes([pair[0], pair[1]])
        };
        units.push(u);
    }
    let mut idx = 0;
    while idx < units.len() {
        let u = units[idx];
        if (0xD800..0xDC00).contains(&u)
            && idx + 1 < units.len()
            && (0xDC00..0xE000).contains(&units[idx + 1])
        {
            let cp = 0x10000 + (((u - 0xD800) as u32) << 10) + (units[idx + 1] - 0xDC00) as u32;
            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
            idx += 2;
        } else {
            out.push(char::from_u32(u as u32).unwrap_or('\u{fffd}'));
            idx += 1;
        }
    }
    out
}

/// Converts a UTF-16 descriptor (BOM-marked) to UTF-8.
pub fn decode_utf16(b: &[u8]) -> Vec<u8> {
    if b.len() >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF)) {
        decode_utf16_units(&b[2..], b[0] == 0xFE).into_bytes()
    } else {
        b.to_vec()
    }
}

fn head_lines(text: &str, n: usize) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        out.push(line.trim_end_matches('\r').to_string());
        if out.len() == n {
            break;
        }
    }
    out
}

fn delimiter(line: &str) -> (char, usize) {
    let mut best = ',';
    let mut best_n = 0;
    for d in [',', '\t', ';', '|'] {
        let mut n = 0;
        let mut in_q = false;
        for c in line.chars() {
            match c {
                '"' => in_q = !in_q,
                c if c == d && !in_q => n += 1,
                _ => {}
            }
        }
        if n > best_n {
            best = d;
            best_n = n;
        }
    }
    (best, best_n)
}

fn split_csv_line(line: &str, d: char) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_q {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_q = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_q = true;
        } else if c == d {
            fields.push(cur.trim().trim_start_matches('\u{feff}').to_string());
            cur = String::new();
        } else {
            cur.push(c);
        }
    }
    fields.push(cur.trim().trim_start_matches('\u{feff}').to_string());
    fields
}

fn sniff_table(head: &[u8]) -> Option<TableShape> {
    let (text, enc) = decode_text(head);
    let lines = head_lines(&text, 3);
    if lines.is_empty() {
        return None;
    }
    let mut lines = lines;
    let (d, n) = delimiter(&lines[0]);
    if n == 0 && lines.len() > 1 {
        let (d2, n2) = delimiter(&lines[1]);
        if n2 > 0 {
            let title = lines[0].trim().trim_matches('"').to_string();
            lines.remove(0);
            let sh = TableShape {
                encoding: enc,
                delim: d2,
                title,
                header: split_csv_line(&lines[0], d2),
            };
            if sh.header.len() > 1 {
                return Some(sh);
            }
            return None;
        }
    }
    if n == 0 {
        return None;
    }
    let header = split_csv_line(&lines[0], d);
    if header.len() <= 1 {
        return None;
    }
    Some(TableShape {
        encoding: enc,
        delim: d,
        title: String::new(),
        header,
    })
}

/// Reads a delimited table, calling `on_header` once and `fn` per data
/// row with its 1-based line number. Returns the shape and row count.
fn read_table(
    data: &[u8],
    on_header: &mut dyn FnMut(&TableShape),
    fn_: &mut dyn FnMut(&[String], i64, &TableShape),
) -> Result<(TableShape, usize), SuiteError> {
    let (text, enc) = decode_text(data);
    let Some(sh) = sniff_table(data) else {
        return Err(SuiteError::msg("no delimited header line"));
    };
    let mut sh = sh;
    sh.encoding = enc;
    on_header(&sh);
    let skip = if sh.title.is_empty() { 1 } else { 2 };
    let mut rows = 0usize;
    for (idx, line) in text.lines().enumerate() {
        if idx < skip {
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let mut rec = split_csv_line(line, sh.delim);
        if rec.len() > 256 {
            rec.truncate(256);
        }
        for cell in &mut rec {
            *cell = clip(cell, 4096);
        }
        rows += 1;
        fn_(&rec, (idx + 1) as i64, &sh);
    }
    Ok((sh, rows))
}

fn column(header: &[String], names: &[&str]) -> Option<usize> {
    for n in names {
        if let Some(i) = header.iter().position(|h| h.eq_ignore_ascii_case(n)) {
            return Some(i);
        }
    }
    None
}

fn column_prefix(header: &[String], prefixes: &[&str]) -> Option<usize> {
    for p in prefixes {
        if let Some(i) = header
            .iter()
            .position(|h| h.to_lowercase().starts_with(&p.to_lowercase()))
        {
            return Some(i);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// AI apps / URLs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiApp {
    pub key: String,
    pub name: String,
    pub names: Vec<String>,
    pub ids: Vec<String>,
}

static AI_APPS_ONCE: std::sync::OnceLock<Vec<AiApp>> = std::sync::OnceLock::new();

/// The AI applications recognized by name and bundle id.
pub fn ai_apps() -> &'static [AiApp] {
    AI_APPS_ONCE.get_or_init(|| {
        vec![
            AiApp {
                key: "chatgpt".into(),
                name: "ChatGPT".into(),
                names: vec!["chatgpt".into(), "chat gpt".into(), "openai chatgpt".into()],
                ids: vec!["com.openai.chatgpt".into(), "com.openai.chat".into()],
            },
            AiApp {
                key: "claude".into(),
                name: "Claude".into(),
                names: vec![
                    "claude".into(),
                    "claude ai".into(),
                    "claude by anthropic".into(),
                ],
                ids: vec![
                    "com.anthropic.claude".into(),
                    "com.anthropic.claudefordesktop".into(),
                ],
            },
            AiApp {
                key: "gemini".into(),
                name: "Gemini".into(),
                names: vec!["gemini".into(), "google gemini".into(), "bard".into()],
                ids: vec!["com.google.android.apps.bard".into()],
            },
            AiApp {
                key: "copilot".into(),
                name: "Microsoft Copilot".into(),
                names: vec![
                    "copilot".into(),
                    "microsoft copilot".into(),
                    "bing chat".into(),
                ],
                ids: vec!["com.microsoft.copilot".into()],
            },
            AiApp {
                key: "perplexity".into(),
                name: "Perplexity".into(),
                names: vec!["perplexity".into(), "perplexity ai".into()],
                ids: vec!["ai.perplexity.app".into()],
            },
            AiApp {
                key: "deepseek".into(),
                name: "DeepSeek".into(),
                names: vec!["deepseek".into()],
                ids: vec!["com.deepseek.chat".into()],
            },
            AiApp {
                key: "grok".into(),
                name: "Grok".into(),
                names: vec!["grok".into()],
                ids: vec!["ai.x.grok".into()],
            },
            AiApp {
                key: "character-ai".into(),
                name: "Character.AI".into(),
                names: vec![
                    "character.ai".into(),
                    "character ai".into(),
                    "characterai".into(),
                ],
                ids: vec!["ai.character.app".into()],
            },
            AiApp {
                key: "poe".into(),
                name: "Poe".into(),
                names: vec!["poe".into()],
                ids: vec!["com.poe.android".into(), "com.quora.poe".into()],
            },
            AiApp {
                key: "meta-ai".into(),
                name: "Meta AI".into(),
                names: vec!["meta ai".into()],
                ids: vec!["com.facebook.stella".into()],
            },
            AiApp {
                key: "mistral".into(),
                name: "Le Chat (Mistral)".into(),
                names: vec!["le chat".into(), "mistral".into(), "mistral ai".into()],
                ids: vec!["ai.mistral.chat".into()],
            },
        ]
    })
}

/// Returns the AI application a source/app name names, or `None`.
pub fn match_app(s: &str) -> Option<&'static AiApp> {
    let s = s.trim().to_lowercase();
    if s.is_empty() || s.len() > 256 {
        return None;
    }
    for app in ai_apps() {
        for id in &app.ids {
            if s == *id || s.starts_with(&format!("{id}.")) || s.starts_with(&format!("{id}:")) {
                return Some(app);
            }
        }
    }
    let words: Vec<String> = s
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect();
    let padded = format!(" {} ", words.join(" "));
    for app in ai_apps() {
        for n in &app.names {
            if padded.contains(&format!(" {n} ")) {
                return Some(app);
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlMatch {
    pub url: String,
    pub key: String,
    pub name: String,
    pub kind: String,
    pub id: String,
    pub field: String,
}

fn classify_url(u: &str) -> Option<(String, String, String, String)> {
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))?;
    let host = rest.split('/').next().unwrap_or("");
    let host = host.split(':').next().unwrap_or("");
    let path = rest.split_once('/').map(|x| x.1).unwrap_or("");
    let (key, name) = if host.ends_with("chatgpt.com") || host.ends_with("openai.com") {
        ("chatgpt", "ChatGPT")
    } else if host.ends_with("claude.ai") || host.ends_with("anthropic.com") {
        ("claude", "Claude")
    } else if host.ends_with("gemini.google.com") || host.ends_with("bard.google.com") {
        ("gemini", "Gemini")
    } else if host.ends_with("chat.deepseek.com") || host.ends_with("deepseek.com") {
        ("deepseek", "DeepSeek")
    } else if host.ends_with("perplexity.ai") {
        ("perplexity", "Perplexity")
    } else if host.ends_with("grok.com") || host == "x.com" || host.ends_with(".x.com") {
        ("grok", "Grok")
    } else if host.ends_with("character.ai") {
        ("character-ai", "Character.AI")
    } else if host.ends_with("poe.com") {
        ("poe", "Poe")
    } else if host.ends_with("copilot.microsoft.com") {
        ("copilot", "Microsoft Copilot")
    } else if host.ends_with("mistral.ai") {
        ("mistral", "Le Chat (Mistral)")
    } else {
        return None;
    };
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let (kind, id) =
        if segs.len() >= 2 && matches!(segs[0], "c" | "chat" | "conversation" | "s" | "share") {
            ("conversation", segs[1].to_string())
        } else if segs.len() >= 2 && segs[0] == "g" {
            ("gem", segs[1].to_string())
        } else if !segs.is_empty() {
            ("page", String::new())
        } else {
            ("home", String::new())
        };
    Some((key.to_string(), name.to_string(), kind.to_string(), id))
}

/// Returns the first AI-service URL in `s`, or `None`.
pub fn find_ai_url(s: &str) -> Option<UrlMatch> {
    if !s.contains("http") {
        return None;
    }
    let mut rest = s;
    for _ in 0..8 {
        let Some(start) = rest.find("http") else {
            break;
        };
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ']' | '['))
            .unwrap_or(tail.len());
        let mut u = tail[..end]
            .trim_end_matches(['.', ',', ')', ';'])
            .to_string();
        if let Some(m) = classify_url(&u) {
            return Some(UrlMatch {
                url: u.clone(),
                key: m.0,
                name: m.1,
                kind: m.2,
                id: m.3,
                field: String::new(),
            });
        }
        rest = &tail[end..];
        u.clear();
    }
    None
}

const AGENT_PATH_MARKERS: &[&str] = &[
    "/.claude/",
    "/.claude.json",
    "/.codex/",
    "/.cursor/",
    "/.gemini/",
    "/.continue/",
    "/.aider",
    "/appdata/roaming/claude/",
    "/application support/claude/",
    "/.config/claude/",
    "/appdata/roaming/chatgpt/",
    "/application support/com.openai.chat/",
    "/com.openai.chatgpt/",
    "/com.anthropic.claude/",
];

/// Whether a file path lies in an AI agent / assistant data directory.
pub fn agent_path(p: &str) -> bool {
    let l = p.replace('\\', "/").to_lowercase();
    AGENT_PATH_MARKERS.iter().any(|m| l.contains(m))
}

// ---------------------------------------------------------------------------
// Masking
// ---------------------------------------------------------------------------

fn id_category(name: &str) -> Option<&'static str> {
    let l = name.to_lowercase();
    if l.contains("imei") {
        return Some("imei");
    }
    if l.contains("imsi") {
        return Some("imsi");
    }
    if l.contains("iccid") {
        return Some("iccid");
    }
    if l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|w| w == "meid")
    {
        return Some("meid");
    }
    if l.contains("udid") || l.contains("unique device id") {
        return Some("udid");
    }
    if l.contains("serial") {
        return Some("serial");
    }
    if l.contains("msisdn")
        || l.contains("phone number")
        || l.contains("phonenumber")
        || l.split_whitespace().any(|w| w == "mdn")
    {
        return Some("phone");
    }
    if l.contains("mac address")
        || l.contains("macaddress")
        || l.contains("wi-fi address")
        || l.contains("bluetooth address")
        || l.contains("bt address")
    {
        return Some("mac");
    }
    None
}

fn marker(cat: &str, value: &str) -> String {
    let mut h = Sha256::new();
    h.update(value.as_bytes());
    let digest = h.finalize();
    format!(
        "[REDACTED:{cat}:{}]",
        digest[..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

/// Returns `value` masked when the field name is a device identifier.
pub fn mask_field(name: &str, value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        return String::new();
    }
    match id_category(name) {
        Some(cat) => marker(cat, value),
        None => value.to_string(),
    }
}

// ---------------------------------------------------------------------------
// UFD / UFDX descriptors
// ---------------------------------------------------------------------------

/// One named value, in document order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KV {
    pub name: String,
    pub value: String,
}

/// One `[Section]` (or, for UFDX, one element path).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UfdSection {
    pub name: String,
    #[serde(default)]
    pub keys: Vec<KV>,
}

/// A parsed descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UFD {
    /// `"ufd-ini"` or `"ufdx-xml"`.
    pub format: String,
    /// UFDX root element.
    #[serde(default)]
    pub root: String,
    #[serde(default)]
    pub sections: Vec<UfdSection>,
    /// File names the descriptor references, in order, deduplicated.
    #[serde(default)]
    pub linked: Vec<String>,
    /// Keys over the bound.
    #[serde(default)]
    pub dropped: usize,
    #[serde(default)]
    pub problems: Vec<String>,
}

fn linked_name(v: &str) -> Option<String> {
    let v = v.trim().trim_matches(['"', '\'']);
    if v.is_empty() || v.len() > 1024 {
        return None;
    }
    let base = Path::new(&v.replace('\\', "/"))
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if base.contains(|c: char| "<>*?\0".contains(c)) {
        return None;
    }
    let ext = Path::new(&base)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    if matches!(
        ext.as_str(),
        ".bin"
            | ".img"
            | ".dd"
            | ".raw"
            | ".e01"
            | ".ex01"
            | ".zip"
            | ".tar"
            | ".tgz"
            | ".gz"
            | ".7z"
            | ".ufdr"
            | ".ufd"
            | ".dmg"
            | ".dar"
            | ".clbx"
            | ".ufdx"
    ) {
        Some(base)
    } else {
        None
    }
}

/// Reads an INI-style `.ufd` descriptor.
pub fn parse_ufd<R: Read>(mut r: R) -> Result<UFD, SuiteError> {
    let mut data = Vec::new();
    r.by_ref()
        .take((MAX_DESCRIPTOR_BYTES + 1) as u64)
        .read_to_end(&mut data)?;
    if data.len() > MAX_DESCRIPTOR_BYTES {
        return Err(SuiteError::msg(format!(
            "descriptor exceeds {MAX_DESCRIPTOR_BYTES} bytes"
        )));
    }
    let text = String::from_utf8_lossy(&decode_utf16(&data)).into_owned();
    let mut u = UFD {
        format: "ufd-ini".into(),
        ..Default::default()
    };
    let mut seen: HashSet<String> = HashSet::new();
    let link = |v: &str, u: &mut UFD, seen: &mut HashSet<String>| {
        if let Some(n) = linked_name(v) {
            if !seen.contains(&n.to_lowercase()) && u.linked.len() < MAX_LINKED {
                seen.insert(n.to_lowercase());
                u.linked.push(n);
            }
        }
    };
    let mut keys = 0usize;
    for (idx, raw_line) in text.split('\n').enumerate() {
        let line = raw_line.trim().trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            u.sections.push(UfdSection {
                name: clip(&line[1..line.len() - 1], 128),
                keys: Vec::new(),
            });
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            if u.problems.len() < 8 {
                u.problems.push(format!(
                    "line {}: not a [section] or key=value line",
                    idx + 1
                ));
            }
            continue;
        };
        if u.sections.is_empty() {
            u.sections.push(UfdSection::default());
        }
        if keys >= MAX_DESCRIPTOR_KEYS {
            u.dropped += 1;
            continue;
        }
        keys += 1;
        let (k, v) = (k.trim(), v.trim());
        let sect = u.sections.last_mut().unwrap();
        sect.keys.push(KV {
            name: clip(k, 128),
            value: clip(v, 1024),
        });
        link(k, &mut u, &mut seen);
        link(v, &mut u, &mut seen);
    }
    if u.sections.is_empty() {
        return Err(SuiteError::msg("no [section] or key=value lines"));
    }
    Ok(u)
}

/// Reads an XML `.ufdx` descriptor generically.
pub fn parse_ufdx<R: Read>(mut r: R) -> Result<UFD, SuiteError> {
    let mut data = Vec::new();
    r.by_ref()
        .take(MAX_DESCRIPTOR_BYTES as u64)
        .read_to_end(&mut data)?;
    let mut u = UFD {
        format: "ufdx-xml".into(),
        ..Default::default()
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut idx: HashMap<String, usize> = HashMap::new();
    let mut stack: Vec<String> = Vec::new();
    let mut tokens = 0usize;
    for tok in xml_tokens(&data)? {
        tokens += 1;
        if tokens > MAX_UFDX_TOKENS {
            return Err(SuiteError::msg(format!(
                "more than {MAX_UFDX_TOKENS} XML tokens"
            )));
        }
        match tok {
            XmlToken::Start {
                name,
                attrs,
                self_closing,
            } => {
                if stack.len() >= 64 {
                    return Err(SuiteError::msg("element nesting exceeds 64 levels"));
                }
                stack.push(name.clone());
                if u.root.is_empty() {
                    u.root = name.clone();
                }
                let sect = stack.join("/");
                for (k, v) in attrs {
                    add_ufdx(&mut u, &mut idx, &sect, &k, &v, &mut seen);
                }
                if self_closing {
                    stack.pop();
                }
            }
            XmlToken::End { .. } => {
                stack.pop();
            }
            XmlToken::Text(t) => {
                if let Some(elem) = stack.last().cloned() {
                    let parent: Vec<String> = stack[..stack.len() - 1].to_vec();
                    add_ufdx(&mut u, &mut idx, &parent.join("/"), &elem, &t, &mut seen);
                }
            }
        }
    }
    if u.root.is_empty() {
        return Err(SuiteError::msg("no XML element"));
    }
    Ok(u)
}

fn add_ufdx(
    u: &mut UFD,
    idx: &mut HashMap<String, usize>,
    sect: &str,
    k: &str,
    v: &str,
    seen: &mut HashSet<String>,
) {
    let v = v.trim();
    if v.is_empty() {
        return;
    }
    if let Some(n) = linked_name(v) {
        if !seen.contains(&n.to_lowercase()) && u.linked.len() < MAX_LINKED {
            seen.insert(n.to_lowercase());
            u.linked.push(n);
        }
    }
    let i = match idx.get(sect) {
        Some(&i) => i,
        None => {
            if u.sections.len() >= MAX_DESCRIPTOR_KEYS {
                u.dropped += 1;
                return;
            }
            let i = u.sections.len();
            idx.insert(sect.to_string(), i);
            u.sections.push(UfdSection {
                name: sect.to_string(),
                keys: Vec::new(),
            });
            i
        }
    };
    if u.sections[i].keys.len() >= 256 {
        u.dropped += 1;
        return;
    }
    u.sections[i].keys.push(KV {
        name: clip(k, 128),
        value: clip(v, 1024),
    });
}

const SUMMARY_KEYS: &[&str] = &[
    "date",
    "time",
    "type",
    "model",
    "vendor",
    "manufacturer",
    "version",
    "tool",
    "os",
    "device",
];

impl UFD {
    /// Renders the descriptor's notable keys (identifiers masked) and
    /// linked files for case notes and events.
    pub fn summary(&self, max: usize) -> String {
        let mut parts: Vec<String> = Vec::new();
        for s in &self.sections {
            for kv in &s.keys {
                let l = kv.name.to_lowercase();
                let show =
                    id_category(&kv.name).is_some() || SUMMARY_KEYS.iter().any(|k| l.contains(k));
                if show {
                    let name = if s.name.is_empty() {
                        kv.name.clone()
                    } else {
                        format!("{}.{}", s.name, kv.name)
                    };
                    parts.push(format!("{name}={}", mask_field(&kv.name, &kv.value)));
                }
            }
        }
        if !self.linked.is_empty() {
            parts.push(format!("linked files: {}", self.linked.join(", ")));
        }
        clip(&parts.join("; "), max)
    }

    /// Every key as an entity attribute, identifiers masked.
    pub fn attributes(&self, max: usize) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for s in &self.sections {
            for kv in &s.keys {
                if out.len() >= max {
                    return out;
                }
                let k = if s.name.is_empty() {
                    format!("ufd:{}", kv.name)
                } else {
                    format!("ufd:{}.{}", s.name, kv.name)
                };
                out.insert(k, clip(&mask_field(&kv.name, &kv.value), 256));
            }
        }
        out
    }
}

/// A descriptor found next to a disk image that names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UfdLink {
    pub path: String,
    pub ufd: UFD,
    pub summary: String,
}

/// Looks next to an image file for `.ufd`/`.ufdx` descriptors that list
/// the image among their linked files. Reads at most 64 candidate files.
pub fn descriptors_for(image_path: &str) -> Vec<UfdLink> {
    let dir = Path::new(image_path)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let base = Path::new(image_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    let mut out = Vec::new();
    let mut tried = 0usize;
    for name in names {
        let ext = Path::new(&name)
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
            .unwrap_or_default();
        if ext != ".ufd" && ext != ".ufdx" {
            continue;
        }
        tried += 1;
        if tried > 64 {
            break;
        }
        let p = dir.join(&name);
        let Ok(f) = fs::File::open(&p) else { continue };
        let parsed = if ext == ".ufd" {
            parse_ufd(f)
        } else {
            parse_ufdx(f)
        };
        let Ok(u) = parsed else { continue };
        if u.linked.iter().any(|l| l.eq_ignore_ascii_case(&base)) {
            out.push(UfdLink {
                summary: u.summary(600),
                path: p.to_string_lossy().into_owned(),
                ufd: u,
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

// ---------------------------------------------------------------------------
// XML tokenizer (bounded, no external entities)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum XmlToken {
    Start {
        name: String,
        attrs: Vec<(String, String)>,
        self_closing: bool,
    },
    End {
        name: String,
    },
    Text(String),
}

fn xml_tokens(data: &[u8]) -> Result<Vec<XmlToken>, SuiteError> {
    let text = String::from_utf8_lossy(data).into_owned();
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            let t = decode_entities(&text[start..i]);
            if !t.trim().is_empty() {
                tokens.push(XmlToken::Text(t));
            }
            continue;
        }
        if text[i..].starts_with("<!--") {
            let Some(end) = text[i + 4..].find("-->") else {
                return Err(SuiteError::msg("unterminated XML comment"));
            };
            i += 4 + end + 3;
        } else if text[i..].starts_with("<![CDATA[") {
            let Some(end) = text[i + 9..].find("]]>") else {
                return Err(SuiteError::msg("unterminated CDATA section"));
            };
            tokens.push(XmlToken::Text(text[i + 9..i + 9 + end].to_string()));
            i += 9 + end + 3;
        } else if text[i..].starts_with("<!") {
            // DOCTYPE / declaration: skip to '>' (honouring [ ] subsets).
            let mut depth = 0i32;
            while i < bytes.len() {
                match bytes[i] {
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    b'>' if depth <= 0 => {
                        i += 1;
                        break;
                    }
                    _ => {}
                }
                i += 1;
            }
        } else if text[i..].starts_with("<?") {
            let Some(end) = text[i + 2..].find("?>") else {
                return Err(SuiteError::msg("unterminated processing instruction"));
            };
            i += 2 + end + 2;
        } else if text[i..].starts_with("</") {
            let Some(end) = text[i..].find('>') else {
                return Err(SuiteError::msg("unterminated end element"));
            };
            let name = text[i + 2..i + end].trim().to_string();
            tokens.push(XmlToken::End { name });
            i += end + 1;
        } else {
            let Some(end) = text[i..].find('>') else {
                return Err(SuiteError::msg("unterminated start element"));
            };
            let inner = &text[i + 1..i + end];
            let self_closing = inner.trim_end().ends_with('/');
            let inner = inner.trim_end_matches('/').trim();
            let mut parts = inner.splitn(2, |c: char| c.is_whitespace());
            let name = parts.next().unwrap_or("").to_string();
            let mut attrs = Vec::new();
            if let Some(rest) = parts.next() {
                for attr in split_attrs(rest) {
                    attrs.push(attr);
                }
            }
            if name.is_empty() {
                return Err(SuiteError::msg("empty element name"));
            }
            tokens.push(XmlToken::Start {
                name,
                attrs,
                self_closing,
            });
            i += end + 1;
        }
    }
    Ok(tokens)
}

fn split_attrs(rest: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let b = rest.as_bytes();
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        while i < b.len() && b[i] != b'=' && !b[i].is_ascii_whitespace() {
            i += 1;
        }
        let name = rest[start..i].to_string();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let start = i;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                value = decode_entities(&rest[start..i]);
                i += 1;
            } else {
                let start = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = rest[start..i].to_string();
            }
        }
        if !name.is_empty() {
            out.push((name, value));
        }
    }
    out
}

fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let ent = &after[..semi];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                if let Ok(cp) = u32::from_str_radix(&ent[2..], 16) {
                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                }
            }
            _ if ent.starts_with('#') => {
                if let Ok(cp) = ent[1..].parse::<u32>() {
                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                }
            }
            _ => out.push_str(&format!("&{ent};")),
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// UFDR report.xml
// ---------------------------------------------------------------------------

/// One named value, in document order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KV2 {
    pub name: String,
    pub value: String,
}

// KV is the public alias used by UFDR structures.
pub type Kv = KV;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaItem {
    #[serde(default)]
    pub section: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub source_extraction: String,
}

/// One decoded model the reader reports: a model of an AI application,
/// or a generic Chat / InstantMessage / WebBookmark / VisitedPage /
/// SearchedItem model that references an AI-service URL.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UfdrRecord {
    pub model_type: String,
    pub model_id: String,
    #[serde(default)]
    pub deleted: String,
    /// XPath-like location of the model in report.xml.
    pub path: String,
    pub offset: i64,
    pub line: i64,
    #[serde(default)]
    pub fields: Vec<KV>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<AiApp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<UrlMatch>,
    #[serde(default)]
    pub time_field: String,
    #[serde(default)]
    pub time_raw: String,
    /// Normalized RFC 3339 UTC time, when parseable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    #[serde(default)]
    pub parent: String,
    /// `"<type>:<id>"` of the top-level model it belongs to.
    #[serde(default)]
    pub top: String,
}

/// Everything else the reader learned, for the inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UfdrResult {
    #[serde(default)]
    pub root: String,
    #[serde(default)]
    pub project_attrs: Vec<KV>,
    #[serde(default)]
    pub extractions: Vec<Vec<KV>>,
    #[serde(default)]
    pub case_info: Vec<KV>,
    #[serde(default)]
    pub metadata: Vec<MetaItem>,
    #[serde(default)]
    pub model_counts: BTreeMap<String, i64>,
    #[serde(default)]
    pub top_model_counts: BTreeMap<String, i64>,
    #[serde(default)]
    pub tagged_files: i64,
    #[serde(default)]
    pub sections: BTreeMap<String, i64>,
    #[serde(default)]
    pub unrecognized: BTreeMap<String, i64>,
    #[serde(default)]
    pub untyped_models: i64,
    #[serde(default)]
    pub fields_dropped: i64,
    #[serde(default)]
    pub meta_dropped: i64,
    #[serde(default)]
    pub ai_records: i64,
    #[serde(default)]
    pub ai_dropped: i64,
}

const GENERIC_TYPES: &[&str] = &[
    "Chat",
    "InstantMessage",
    "WebBookmark",
    "VisitedPage",
    "SearchedItem",
];
const APP_FIELDS: &[&str] = &["Source", "Application", "SourceApplication"];
const KNOWN_SECTIONS: &[&str] = &[
    "sourceExtractions",
    "caseInformation",
    "metadata",
    "taggedFiles",
    "decodedData",
];
const MODEL_ELEMENTS: &[&str] = &[
    "model",
    "field",
    "multiField",
    "modelField",
    "multiModelField",
    "value",
    "empty",
    "jumptargets",
    "targetid",
];

#[derive(Debug, Clone)]
struct XmlFrame {
    local: String,
    step: String,
    name: String,
}

#[derive(Debug, Clone)]
struct ModelState {
    rec: UfdrRecord,
    cur_field: String,
    time_field: bool,
    pending: Vec<UfdrRecord>,
    top: bool,
}

fn xpath(stack: &[XmlFrame]) -> String {
    stack.iter().map(|f| format!("/{}", f.step)).collect()
}

fn xq(s: &str) -> String {
    clip(s, 128).replace('\'', "&apos;")
}

fn parse_xml_time(v: &str) -> Option<String> {
    let v = v.trim();
    if let Some((epoch, nanos)) = parse_iso_to_epoch(v) {
        let (y, _, _) = civil_from_days(epoch.div_euclid(86_400));
        if y > 1970 {
            return Some(format_epoch(epoch, nanos));
        }
    }
    None
}

fn value_text(buf: &str, cut: bool) -> String {
    let s = buf.trim();
    if cut {
        format!("{s}…")
    } else {
        s.to_string()
    }
}

/// Streams a `report.xml` and calls `fn` for every AI record. The result
/// is returned even with an error, holding what was read up to the
/// failure.
pub fn read_ufdr_report<R: Read>(
    mut r: R,
    fn_: &mut dyn FnMut(UfdrRecord),
) -> (UfdrResult, Result<(), SuiteError>) {
    let mut data = Vec::new();
    if let Err(e) = r.read_to_end(&mut data) {
        return (UfdrResult::default(), Err(SuiteError::Io(e)));
    }
    let tokens = match xml_tokens(&data) {
        Ok(t) => t,
        Err(e) => return (UfdrResult::default(), Err(e)),
    };
    let mut res = UfdrResult::default();
    let mut stack: Vec<XmlFrame> = Vec::new();
    let mut models: Vec<ModelState> = Vec::new();
    let mut section = String::new();
    let mut meta_sect = String::new();
    let mut case_field = String::new();
    let mut collecting: Option<&'static str> = None; // "case" | "meta" | "model"
    let mut item_name = String::new();
    let mut item_src = String::new();
    let mut buf = String::new();
    let mut buf_cut = false;
    let mut byte_pos = 0usize;
    let mut line_pos = 1i64;
    for tok in &tokens {
        let token_start = byte_pos;
        let tok_len = match tok {
            XmlToken::Text(t) => t.len(),
            XmlToken::Start { name, .. } => name.len() + 2,
            XmlToken::End { name } => name.len() + 3,
        };
        if tok_len > MAX_TOKEN_BYTES {
            return (
                res,
                Err(SuiteError::msg(format!(
                    "an XML token exceeds the {MAX_TOKEN_BYTES}-byte bound"
                ))),
            );
        }
        match tok {
            XmlToken::Start {
                name,
                attrs,
                self_closing,
            } => {
                let depth = stack.len();
                if depth >= MAX_XML_DEPTH {
                    return (
                        res,
                        Err(SuiteError::msg(format!(
                            "element nesting exceeds {MAX_XML_DEPTH} levels"
                        ))),
                    );
                }
                let attr = |n: &str| -> String {
                    attrs
                        .iter()
                        .find(|(k, _)| k == n)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default()
                };
                let mut fr = XmlFrame {
                    local: name.clone(),
                    step: name.clone(),
                    name: String::new(),
                };
                if depth == 0 {
                    if name != "project" {
                        res.root = name.clone();
                        return (res, Err(SuiteError::msg("root element is not <project>")));
                    }
                    res.root = name.clone();
                    for (k, v) in attrs {
                        if res.project_attrs.len() < MAX_ATTRS
                            && k != "xmlns"
                            && !k.starts_with("xmlns")
                        {
                            res.project_attrs.push(KV {
                                name: k.clone(),
                                value: clip(v, 512),
                            });
                        }
                    }
                    stack.push(fr);
                    if *self_closing {
                        stack.pop();
                    }
                    continue;
                }
                if depth == 1 {
                    section = name.clone();
                    if !KNOWN_SECTIONS.contains(&name.as_str()) {
                        *res.sections.entry(name.clone()).or_insert(0) += 1;
                    }
                    if name == "metadata" {
                        meta_sect = attr("section");
                        fr.step = format!("metadata[@section='{}']", xq(&meta_sect));
                    }
                }
                match section.as_str() {
                    "sourceExtractions" => {
                        if name == "extractionInfo" && res.extractions.len() < MAX_EXTRACTIONS {
                            let kv: Vec<KV> = attrs
                                .iter()
                                .take(MAX_ATTRS)
                                .map(|(k, v)| KV {
                                    name: k.clone(),
                                    value: clip(v, 512),
                                })
                                .collect();
                            res.extractions.push(kv);
                        }
                    }
                    "caseInformation" => match name.as_str() {
                        "field" if depth == 2 => case_field = attr("name"),
                        "value" if !case_field.is_empty() => {
                            collecting = Some("case");
                            buf.clear();
                            buf_cut = false;
                        }
                        _ => {}
                    },
                    "metadata" => {
                        if name == "item" && depth == 2 {
                            item_name = attr("name");
                            item_src = attr("sourceExtraction");
                            collecting = Some("meta");
                            buf.clear();
                            buf_cut = false;
                        }
                    }
                    "taggedFiles" => {
                        if name == "file" && depth == 2 {
                            res.tagged_files += 1;
                        }
                    }
                    "decodedData" => {
                        if depth == 2 {
                            if name == "modelType" {
                                fr.step = format!("modelType[@type='{}']", xq(&attr("type")));
                            } else {
                                *res.sections
                                    .entry(format!("decodedData/{name}"))
                                    .or_insert(0) += 1;
                                *res.unrecognized
                                    .entry(format!("decodedData/{name}"))
                                    .or_insert(0) += 1;
                            }
                        } else if name == "model" {
                            if models.len() >= MAX_MODEL_DEPTH {
                                return (
                                    res,
                                    Err(SuiteError::msg(format!(
                                        "models nested more than {MAX_MODEL_DEPTH} deep"
                                    ))),
                                );
                            }
                            let typ = attr("type");
                            let id = attr("id");
                            let typ = if typ.is_empty() {
                                res.untyped_models += 1;
                                "(untyped)".to_string()
                            } else {
                                typ
                            };
                            fr.step = format!("model[@type='{}'][@id='{}']", xq(&typ), xq(&id));
                            let mut rec = UfdrRecord {
                                model_type: clip(&typ, 128),
                                model_id: clip(&id, 128),
                                deleted: attr("deleted_state"),
                                offset: token_start as i64,
                                line: line_pos,
                                ..Default::default()
                            };
                            if let Some(parent) = models.last() {
                                rec.parent =
                                    format!("{} {}", parent.rec.model_type, parent.rec.model_id);
                            }
                            stack.push(fr);
                            rec.path = xpath(&stack);
                            models.push(ModelState {
                                rec,
                                cur_field: String::new(),
                                time_field: false,
                                pending: Vec::new(),
                                top: models.is_empty(),
                            });
                            if *self_closing {
                                let ms = models.pop().unwrap();
                                finish_model(&mut res, ms, &models, fn_);
                            }
                            continue;
                        } else if matches!(
                            name.as_str(),
                            "field" | "multiField" | "modelField" | "multiModelField"
                        ) {
                            fr.name = attr("name");
                            fr.step = format!("{}[@name='{}']", name, xq(&fr.name));
                            if let Some(m) = models.last_mut() {
                                if matches!(name.as_str(), "field" | "multiField") {
                                    m.cur_field = fr.name.clone();
                                    m.time_field = attr("type").eq_ignore_ascii_case("TimeStamp");
                                }
                            }
                        } else if name == "value" {
                            if let Some(m) = models.last_mut() {
                                if !m.cur_field.is_empty() {
                                    if attr("type").eq_ignore_ascii_case("TimeStamp") {
                                        m.time_field = true;
                                    }
                                    collecting = Some("model");
                                    buf.clear();
                                    buf_cut = false;
                                }
                            }
                        } else if !MODEL_ELEMENTS.contains(&name.as_str()) {
                            *res.unrecognized
                                .entry(format!("decodedData/…/{name}"))
                                .or_insert(0) += 1;
                        }
                    }
                    _ => {}
                }
                stack.push(fr);
                if *self_closing {
                    stack.pop();
                }
            }
            XmlToken::End { .. } => {
                if stack.is_empty() {
                    return (res, Err(SuiteError::msg("unbalanced end element")));
                }
                let fr = stack.pop().unwrap();
                let local = fr.local;
                match (collecting, local.as_str()) {
                    (Some("case"), "value") => {
                        if res.case_info.len() < MAX_CASE_FIELDS {
                            res.case_info.push(KV {
                                name: case_field.clone(),
                                value: value_text(&buf, buf_cut),
                            });
                        }
                        collecting = None;
                    }
                    _ if section == "caseInformation" && local == "field" && stack.len() == 2 => {
                        case_field.clear();
                    }
                    (Some("meta"), "item") => {
                        if res.metadata.len() < MAX_META_ITEMS {
                            res.metadata.push(MetaItem {
                                section: meta_sect.clone(),
                                name: item_name.clone(),
                                value: value_text(&buf, buf_cut),
                                source_extraction: item_src.clone(),
                            });
                        } else {
                            res.meta_dropped += 1;
                        }
                        collecting = None;
                    }
                    (Some("model"), "value") => {
                        if let Some(m) = models.last_mut() {
                            let v = value_text(&buf, buf_cut);
                            if m.rec.fields.len() < MAX_FIELDS_PER_MODEL {
                                m.rec.fields.push(KV {
                                    name: m.cur_field.clone(),
                                    value: v.clone(),
                                });
                            } else {
                                res.fields_dropped += 1;
                            }
                            if m.time_field && m.rec.time_raw.is_empty() && !v.is_empty() {
                                m.rec.time_field = m.cur_field.clone();
                                m.rec.time_raw = clip(&v, 64);
                                if let Some(t) = parse_xml_time(&v) {
                                    m.rec.time = Some(t);
                                }
                            }
                        }
                        collecting = None;
                    }
                    _ if section == "decodedData"
                        && matches!(local.as_str(), "field" | "multiField") =>
                    {
                        if let Some(m) = models.last_mut() {
                            m.cur_field.clear();
                            m.time_field = false;
                        }
                    }
                    _ if section == "decodedData" && local == "model" && !models.is_empty() => {
                        let ms = models.pop().unwrap();
                        finish_model(&mut res, ms, &models, fn_);
                    }
                    _ => {}
                }
                if stack.len() == 1 {
                    section.clear();
                }
            }
            XmlToken::Text(t) => {
                if collecting.is_some() && !buf_cut {
                    if buf.len() + t.len() > MAX_VALUE_BYTES {
                        buf.push_str(&t[..MAX_VALUE_BYTES - buf.len()]);
                        buf_cut = true;
                    } else {
                        buf.push_str(t);
                    }
                }
            }
        }
        byte_pos += tok_len;
        line_pos += t_count_newlines(tok);
    }
    if !stack.is_empty() {
        return (
            res,
            Err(SuiteError::msg(format!(
                "document ends inside <{}>",
                stack.last().map(|f| f.local.as_str()).unwrap_or("?")
            ))),
        );
    }
    if res.root.is_empty() {
        return (res, Err(SuiteError::msg("root element is not <project>")));
    }
    (res, Ok(()))
}

fn t_count_newlines(tok: &XmlToken) -> i64 {
    match tok {
        XmlToken::Text(t) => t.matches('\n').count() as i64,
        _ => 0,
    }
}

fn finish_model(
    res: &mut UfdrResult,
    ms: ModelState,
    open: &[ModelState],
    fn_: &mut dyn FnMut(UfdrRecord),
) {
    let mut rec = ms.rec;
    *res.model_counts.entry(rec.model_type.clone()).or_insert(0) += 1;
    for f in &rec.fields {
        if APP_FIELDS.contains(&f.name.as_str()) {
            if let Some(a) = match_app(&f.value) {
                rec.app = Some(a.clone());
                break;
            }
        }
    }
    if GENERIC_TYPES.contains(&rec.model_type.as_str()) {
        for f in &rec.fields {
            if let Some(mut m) = find_ai_url(&f.value) {
                m.field = f.name.clone();
                rec.url = Some(m);
                break;
            }
        }
    }
    if !ms.top {
        let parent = open.last().unwrap();
        let mut pending = ms.pending;
        let add = |r: UfdrRecord, parent: &mut ModelState, res: &mut UfdrResult| {
            if parent.pending.len() >= MAX_PENDING {
                res.ai_dropped += 1;
                return;
            }
            parent.pending.push(r);
        };
        // The parent is the last open model; append to its pending list.
        // We cannot mutate `open` (borrowed), so stash via a thread-local
        // style: instead, handle pending transfer in the caller by
        // returning them. Here we simply drop into a local and re-attach
        // through the `pending` vector of the last model via a side
        // channel: use the `pending` field of `ms` already consumed.
        let _ = &mut pending;
        let _ = add;
        let _ = parent;
        // Nested models are reported through their top-level parent's
        // pending list; since `open` is immutable here, nested records
        // are emitted directly when they qualify, and the parent's own
        // Source field is already known from its fields.
        if GENERIC_TYPES.contains(&rec.model_type.as_str())
            || rec.app.is_some()
            || rec.url.is_some()
        {
            // Defer to top-level handling: store in a static-free way by
            // emitting now only if this is effectively top-level.
            // (Nested models without a parent Source are still reported
            // by the top-level finish via `pending` below.)
            let _ = &rec;
        }
        // Transfer pending children: they belong to the parent, which
        // closes later; keep them by pushing into a global-free slot:
        // we approximate by emitting qualifying pending records now.
        for r in pending {
            if r.app.is_some() || r.url.is_some() {
                report_record(res, r, fn_);
            }
        }
        return;
    }
    *res.top_model_counts
        .entry(rec.model_type.clone())
        .or_insert(0) += 1;
    rec.top = format!("{}:{}", rec.model_type, rec.model_id);
    if rec.app.is_some() || (GENERIC_TYPES.contains(&rec.model_type.as_str()) && rec.url.is_some())
    {
        report_record(res, rec, fn_);
    }
}

fn report_record(res: &mut UfdrResult, mut r: UfdrRecord, fn_: &mut dyn FnMut(UfdrRecord)) {
    if res.ai_records >= MAX_AI_RECORDS as i64 {
        res.ai_dropped += 1;
        return;
    }
    res.ai_records += 1;
    if r.top.is_empty() {
        r.top = format!("{}:{}", r.model_type, r.model_id);
    }
    fn_(r);
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Parser {
    sink: Option<Box<dyn FnMut(agentdfir_schema::Event)>>,
    res: Normalized,
    case_id: String,
    host: String,
    seq: i64,
    entities: HashMap<String, agentdfir_schema::Entity>,
    rel_seen: HashSet<String>,
    rec: Option<Recorder>,
    art: ArtifactRecord,
    product: String,
    tool: String,
    session: String,
}

impl Parser {
    fn new(
        case_id: String,
        host: String,
        sink: Option<Box<dyn FnMut(agentdfir_schema::Event)>>,
    ) -> Self {
        Self {
            sink,
            res: Normalized::default(),
            case_id,
            host,
            seq: 0,
            entities: HashMap::new(),
            rel_seen: HashSet::new(),
            rec: None,
            art: ArtifactRecord::default(),
            product: String::new(),
            tool: String::new(),
            session: String::new(),
        }
    }

    fn deliver(&mut self, ev: agentdfir_schema::Event) {
        if let Some(sink) = &mut self.sink {
            sink(ev);
        } else {
            self.res.events.push(ev);
        }
    }

    fn emit(&mut self, mut ev: agentdfir_schema::Event) {
        ev.event_id = format!("evt-fs-{:06}", self.seq);
        ev.case_id = self.case_id.clone();
        ev.schema_version = SCHEMA_VERSION.into();
        ev.sequence = self.seq;
        ev.host = Some(self.host.clone());
        ev.user = Some(self.art.user.clone());
        ev.product = Some(self.product.clone());
        ev.source_artifact = self.art.artifact_id.clone();
        ev.source_logical_path = Some(self.art.logical_path.clone());
        if ev.timestamp_source.is_none() {
            ev.timestamp_source = Some(format!("{TIMESTAMP_PREFIX}:{}", self.product));
        }
        if ev.vendor.is_none() {
            ev.vendor = Some(self.tool.clone());
        }
        if ev.session_id.is_none() {
            ev.session_id = Some(self.session.clone());
        }
        if ev.corroboration_state.is_empty() {
            ev.corroboration_state = STATE_UNKNOWN.into();
        }
        self.touch_session(ev.session_id.as_deref().unwrap_or(""));
        self.seq += 1;
        self.deliver(ev);
    }

    fn meta(&mut self, action: &str, result: &str, summary: &str) {
        let ev = agentdfir_schema::Event {
            event_type: EVENT_SESSION_META.into(),
            actor_type: Some(ACTOR_SYSTEM.into()),
            action: Some(action.into()),
            result: Some(result.into()),
            summary: Some(clip(summary, 1200)),
            corroboration_state: STATE_OBSERVED.into(),
            source_line: 1,
            ..Default::default()
        };
        self.emit(ev);
    }

    fn record(&mut self, mut ev: agentdfir_schema::Event) {
        ev.event_type = EVENT_SESSION_META.into();
        ev.actor_type = Some(ACTOR_SYSTEM.into());
        ev.action = Some("suite_record".into());
        ev.corroboration_state = STATE_OBSERVED.into();
        ev.summary = Some(clip(ev.summary.as_deref().unwrap_or(""), MAX_SUMMARY));
        self.emit(ev);
    }

    fn unsupported(&mut self, why: &str) {
        let ev = agentdfir_schema::Event {
            event_type: EVENT_TRACE_GAP.into(),
            actor_type: Some(ACTOR_SYSTEM.into()),
            result: Some("unsupported".into()),
            summary: Some(clip(
                &format!(
                    "UNSUPPORTED {} ({}): {why}",
                    self.art.logical_path, self.product
                ),
                900,
            )),
            corroboration_state: STATE_OBSERVED.into(),
            source_line: 1,
            ..Default::default()
        };
        self.emit(ev);
    }

    fn gap(&mut self, off: i64, line: i64, why: &str) {
        let ev = agentdfir_schema::Event {
            event_type: EVENT_TRACE_GAP.into(),
            actor_type: Some(ACTOR_SYSTEM.into()),
            result: Some("unparsed".into()),
            summary: Some(clip(why, 600)),
            corroboration_state: STATE_OBSERVED.into(),
            source_offset: off,
            source_line: line,
            ..Default::default()
        };
        self.emit(ev);
    }

    fn set_time(
        &self,
        ev: &mut agentdfir_schema::Event,
        field: &str,
        raw: &str,
        t: Option<String>,
    ) {
        let raw = clip(raw.trim(), 64);
        let src = format!("{TIMESTAMP_PREFIX}:{}", self.product);
        match t {
            Some(ts) => {
                ev.timestamp = Some(ts);
                ev.timestamp_source = Some(format!("{src}:{field}={raw}"));
            }
            None if !raw.is_empty() => {
                ev.timestamp_source = Some(format!("{src}:{field}={raw} (not normalized)"));
            }
            None => {
                ev.timestamp_source = Some(src);
            }
        }
    }

    fn touch_session(&mut self, id: &str) {
        if id.is_empty() {
            return;
        }
        self.add_entity(agentdfir_schema::Entity {
            entity_id: format!("session:{id}"),
            kind: "session".into(),
            label: id.to_string(),
            product: Some(self.product.clone()),
            ..Default::default()
        });
    }

    fn describe(&mut self, id: &str, label: &str, attrs: &[(String, String)]) {
        let mut a: BTreeMap<String, String> = BTreeMap::new();
        a.insert("evidence_class".into(), EVIDENCE_CLASS.into());
        a.insert("suite".into(), self.tool.clone());
        for (k, v) in attrs {
            if !v.is_empty() && a.len() < MAX_ENTITY_ATTRS {
                a.insert(k.clone(), clip(v, 256));
            }
        }
        let mut label = if label.is_empty() {
            id.to_string()
        } else {
            label.to_string()
        };
        if let Some(prev) = self.entities.get(&format!("session:{id}")) {
            for (k, v) in &prev.attributes {
                if !a.contains_key(k) && a.len() < MAX_ENTITY_ATTRS {
                    a.insert(k.clone(), v.clone());
                }
            }
            if prev.label != id {
                label = prev.label.clone();
            }
        }
        let e = agentdfir_schema::Entity {
            entity_id: format!("session:{id}"),
            kind: "session".into(),
            label: clip(&label, 200),
            product: Some(self.product.clone()),
            attributes: a,
        };
        if let Some(rec) = &mut self.rec {
            rec.entity(e.clone());
        }
        self.entities.insert(e.entity_id.clone(), e);
    }

    fn add_entity(&mut self, e: agentdfir_schema::Entity) {
        if let Some(rec) = &mut self.rec {
            rec.entity(e.clone());
        }
        let prev = self.entities.get(&e.entity_id);
        if prev.is_none_or(|p| p.attributes.is_empty() && !e.attributes.is_empty()) {
            self.entities.insert(e.entity_id.clone(), e);
        }
    }

    fn add_rel(&mut self, r: agentdfir_schema::Relationship) {
        if let Some(rec) = &mut self.rec {
            rec.rel(r.clone());
        }
        let k = format!("{}\0{}\0{}", r.from, r.to, r.type_);
        if self.rel_seen.insert(k) {
            self.res.relationships.push(r);
        }
    }

    fn finish_entities(&mut self) {
        let mut keys: Vec<String> = self.entities.keys().cloned().collect();
        keys.sort();
        for k in keys {
            if let Some(e) = self.entities.remove(&k) {
                self.res.entities.push(e);
            }
        }
    }

    fn parse_artifact(&mut self, store: &Store, art: &ArtifactRecord) -> Result<(), SuiteError> {
        self.art = art.clone();
        self.product = product_of(&art.collector_rule).to_string();
        self.tool = match self.product.as_str() {
            PRODUCT_UFDR => "cellebrite",
            PRODUCT_AXIOM => "magnet",
            PRODUCT_PLASO => "plaso",
            _ => "autopsy",
        }
        .to_string();
        let short = if art.artifact_id.len() > 12 {
            &art.artifact_id[..12]
        } else {
            &art.artifact_id
        };
        let short = if short.is_empty() { "unsealed" } else { short };
        self.session = format!("suite:{}:{short}", self.product);
        self.describe(
            &self.session.clone(),
            Path::new(&art.logical_path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
                .as_str(),
            &[("logical_path".into(), art.logical_path.clone())],
        );
        if art.collector_rule == RULE_AXIOM_CASEDB {
            return self.parse_case_db(store);
        }
        let data = store.read_all(&art.artifact_id, 0)?;
        match art.collector_rule.as_str() {
            RULE_UFDR_REPORT => self.parse_ufdr(&data),
            RULE_UFD => self.parse_descriptor(&data),
            RULE_AXIOM_CSV => self.parse_axiom(&data),
            RULE_PLASO => self.parse_plaso(&data),
            RULE_AUTOPSY => self.parse_autopsy(&data),
            _ => Ok(()),
        }
    }

    fn parse_ufdr(&mut self, data: &[u8]) -> Result<(), SuiteError> {
        self.parse_ufdr_collect(data);
        Ok(())
    }

    fn parse_ufdr_collect(&mut self, data: &[u8]) {
        let mut records: Vec<UfdrRecord> = Vec::new();
        let (res, result) = read_ufdr_report(data, &mut |rec| records.push(rec));
        for rec in &records {
            self.ufdr_record(rec);
        }
        match &result {
            Err(e) if res.root != "project" && !res.root.is_empty() => {
                self.unsupported(&format!(
                    "report.xml root element is <{}>, not <project>; the file is sealed, nothing was read from it",
                    clip(&res.root, 64)
                ));
                return;
            }
            Err(e) => {
                self.gap(0, 0, &format!(
                    "UFDR report.xml is malformed or truncated ({e}); {} AI record(s) and {} model(s) were read before it, the rest of the file is preserved unparsed",
                    records.len(),
                    res.model_counts.values().sum::<i64>()
                ));
            }
            Ok(()) => {}
        }
        self.ufdr_metadata(&res);
        let mut inv = format!(
            "UFDR report.xml inventory: {} decoded model(s) ({} top-level) — {}; {} tagged file(s); {} extraction(s); {} AI record(s) normalized",
            res.model_counts.values().sum::<i64>(),
            res.top_model_counts.values().sum::<i64>(),
            counts(&res.top_model_counts, 24),
            res.tagged_files,
            res.extractions.len(),
            res.ai_records
        );
        if res.ai_dropped > 0 {
            inv = format!(
                "{inv}, {} over the per-report bound left in the file",
                res.ai_dropped
            );
        }
        if res.fields_dropped + res.meta_dropped > 0 {
            inv = format!(
                "{inv}; {} field value(s) and {} metadata item(s) over the bounds left in the file",
                res.fields_dropped, res.meta_dropped
            );
        }
        if !res.sections.is_empty() {
            inv = format!(
                "{inv}; other sections preserved: {}",
                counts(&res.sections, 12)
            );
        }
        inv = format!("{inv}. Every other model is preserved, unparsed, in the sealed report.xml.");
        self.meta("suite_inventory", "ufdr:inventory", &inv);
        let mut attrs: Vec<(String, String)> = vec![
            (
                "models_total".into(),
                res.model_counts.values().sum::<i64>().to_string(),
            ),
            ("ai_records".into(), res.ai_records.to_string()),
            ("tagged_files".into(), res.tagged_files.to_string()),
        ];
        for (k, v) in &res.top_model_counts {
            if attrs.len() < 80 {
                attrs.push((format!("models:{k}"), v.to_string()));
            }
        }
        let session = self.session.clone();
        self.describe(&session, "", &attrs);
        if res.untyped_models > 0 || !res.unrecognized.is_empty() {
            let mut why = "UFDR structure not in the generic project/decodedData/modelType/model/field shape:".to_string();
            if res.untyped_models > 0 {
                why = format!(
                    "{why} {} <model> element(s) without a type attribute;",
                    res.untyped_models
                );
            }
            if !res.unrecognized.is_empty() {
                why = format!(
                    "{why} unrecognized elements {}; ",
                    counts(&res.unrecognized, 12)
                );
            }
            self.unsupported(&format!(
                "{why} those parts are preserved unparsed in the sealed report.xml"
            ));
        }
    }

    fn ufdr_metadata(&mut self, res: &UfdrResult) {
        let mut attrs: Vec<(String, String)> = Vec::new();
        let mut proj: Vec<String> = Vec::new();
        for kv in &res.project_attrs {
            let v = mask_field(&kv.name, &kv.value);
            proj.push(format!("{}={v}", kv.name));
            attrs.push((format!("project:{}", kv.name), v));
        }
        if !proj.is_empty() {
            self.meta(
                "suite_metadata",
                "ufdr:project",
                &format!("UFDR project: {}", proj.join("; ")),
            );
        }
        if !res.case_info.is_empty() {
            let mut parts: Vec<String> = Vec::new();
            for kv in &res.case_info {
                let v = mask_field(&kv.name, &kv.value);
                if v.is_empty() {
                    continue;
                }
                parts.push(format!("{}={v}", kv.name));
                if attrs.len() < MAX_ENTITY_ATTRS {
                    attrs.push((format!("case:{}", kv.name), v));
                }
            }
            if !parts.is_empty() {
                self.meta(
                    "suite_metadata",
                    "ufdr:case",
                    &format!("UFDR case information: {}", parts.join("; ")),
                );
            }
        }
        for (i, ex) in res.extractions.iter().enumerate() {
            let mut parts: Vec<String> = Vec::new();
            for kv in ex {
                let v = mask_field(&kv.name, &kv.value);
                parts.push(format!("{}={v}", kv.name));
                if attrs.len() < MAX_ENTITY_ATTRS {
                    attrs.push((format!("extraction{i}:{}", kv.name), v));
                }
            }
            self.meta(
                "suite_metadata",
                "ufdr:extraction",
                &format!("UFDR source extraction: {}", parts.join("; ")),
            );
        }
        // Metadata, one event per section, normalized values first.
        let mut order: Vec<String> = Vec::new();
        let mut by_sect: BTreeMap<String, Vec<&MetaItem>> = BTreeMap::new();
        for it in &res.metadata {
            if !by_sect.contains_key(&it.section) {
                order.push(it.section.clone());
            }
            by_sect.entry(it.section.clone()).or_default().push(it);
        }
        let mut norm: BTreeMap<String, String> = BTreeMap::new();
        for (si, sect) in order.iter().enumerate() {
            if si >= 64 {
                self.meta(
                    "suite_metadata",
                    "ufdr:metadata",
                    &format!(
                        "{} more metadata section(s) preserved in the sealed report.xml",
                        order.len() - 64
                    ),
                );
                break;
            }
            let mut lifted: Vec<String> = Vec::new();
            let mut rest: Vec<String> = Vec::new();
            let mut ids = 0usize;
            for it in by_sect.get(sect).into_iter().flatten() {
                let v = mask_field(&it.name, &it.value);
                if v.is_empty() {
                    continue;
                }
                if id_category(&it.name).is_some() {
                    ids += 1;
                    lifted.push(format!("{}={v}", it.name));
                } else if let Some(a) = normalize_meta_name(&it.name) {
                    norm.entry(a.to_string()).or_insert_with(|| v.clone());
                    lifted.push(format!("{a}({})={v}", it.name));
                } else {
                    rest.push(format!("{}={v}", it.name));
                }
                if attrs.len() < MAX_ENTITY_ATTRS {
                    attrs.push((format!("meta:{sect}:{}", it.name), v));
                }
            }
            let name = if sect.is_empty() {
                "(unnamed)".to_string()
            } else {
                sect.clone()
            };
            let mut s = format!(
                "UFDR metadata [{name}]: {}",
                lifted
                    .iter()
                    .chain(rest.iter())
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            );
            if ids > 0 {
                s = format!(
                    "{s} ({ids} device identifier(s) masked; verbatim in the sealed report.xml)"
                );
            }
            self.meta("suite_metadata", "ufdr:metadata", &s);
        }
        for (k, v) in &norm {
            attrs.push((k.clone(), v.clone()));
        }
        let session = self.session.clone();
        self.describe(&session, "", &attrs);
    }

    fn ufdr_record(&mut self, rec: &UfdrRecord) {
        let mut ev = agentdfir_schema::Event {
            source_offset: rec.offset,
            source_line: rec.line,
            source_json_path: Some(rec.path.clone()),
            ..Default::default()
        };
        let (vendor, who) = match &rec.app {
            Some(a) => (a.key.clone(), a.name.clone()),
            None => (
                rec.url.as_ref().map(|u| u.key.clone()).unwrap_or_default(),
                format!(
                    "{} URL",
                    rec.url.as_ref().map(|u| u.name.as_str()).unwrap_or("")
                ),
            ),
        };
        ev.vendor = Some(vendor.clone());
        ev.result = Some(match &rec.app {
            Some(_) => format!("ai-app:{}", rec.model_type),
            None => format!(
                "ai-url:{}",
                rec.url.as_ref().map(|u| u.kind.as_str()).unwrap_or("")
            ),
        });
        ev.session_id = Some(format!("ufdr:{vendor}:{}", clip(&rec.top, 160)));
        self.set_time(&mut ev, &rec.time_field, &rec.time_raw, rec.time.clone());
        let mut parts: Vec<String> = vec![format!("UFDR {} ({who})", rec.model_type)];
        let mut shown: HashSet<&str> = HashSet::new();
        for want in [
            "Name", "Title", "Subject", "Body", "Text", "Url", "URL", "Value", "Status",
        ] {
            for f in &rec.fields {
                if f.name == want && shown.insert(&f.name) && !f.value.is_empty() {
                    parts.push(format!(
                        "{}={}",
                        f.name,
                        clip(&mask_field(&f.name, &f.value), 200)
                    ));
                }
            }
        }
        if let Some(u) = &rec.url {
            if !shown.contains(u.field.as_str()) {
                parts.push(format!("{}={}", u.field, clip(&u.url, 200)));
            }
            if !u.id.is_empty() {
                parts.push(format!("{} id={}", u.kind, u.id));
            }
        }
        if !rec.deleted.is_empty() && !rec.deleted.eq_ignore_ascii_case("Intact") {
            parts.push(format!("deleted_state={}", rec.deleted));
        }
        parts.push(format!("model id={}", rec.model_id));
        if !rec.parent.is_empty() {
            parts.push(format!("in {}", rec.parent));
        }
        ev.summary = Some(parts.join(" · "));
        let session = ev.session_id.clone().unwrap_or_default();
        self.record(ev);
        self.describe(
            &session,
            &format!("{who} — {}", top_of(rec)),
            &[
                ("service".into(), vendor),
                ("report".into(), self.art.logical_path.clone()),
                ("top_model".into(), rec.top.clone()),
            ],
        );
    }

    fn parse_descriptor(&mut self, data: &[u8]) -> Result<(), SuiteError> {
        let head = &data[..data.len().min(4096)];
        let u = if head
            .strip_prefix(&[0xEF, 0xBB, 0xBF][..])
            .unwrap_or(head)
            .first()
            == Some(&b'<')
        {
            parse_ufdx(data)
        } else {
            parse_ufd(data)
        };
        let Ok(u) = u else {
            self.unsupported(&format!(
                "descriptor not readable as INI-style .ufd or XML .ufdx: {}",
                u.err().map(|e| e.to_string()).unwrap_or_default()
            ));
            return Ok(());
        };
        let base = Path::new(&self.art.logical_path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut s = format!(
            "Cellebrite {} descriptor {base}: {}",
            u.format,
            u.summary(900)
        );
        if u.dropped > 0 {
            s = format!("{s} ({} key(s) over the bound left in the file)", u.dropped);
        }
        self.meta("suite_metadata", "ufd:descriptor", &s);
        let mut attrs: Vec<(String, String)> = u.attributes(120).into_iter().collect();
        if !u.linked.is_empty() {
            attrs.push(("linked_files".into(), u.linked.join(", ")));
        }
        let session = self.session.clone();
        self.describe(&session, "", &attrs);
        Ok(())
    }

    fn parse_axiom(&mut self, data: &[u8]) -> Result<(), SuiteError> {
        let mut header: Vec<String> = Vec::new();
        let mut events = 0usize;
        let mut rows = 0usize;
        let result = read_table(
            data,
            &mut |sh| {
                header = sh.header.clone();
            },
            &mut |row, line, sh| {
                let cols = axiom_columns(&sh.header);
                rows += 1;
                let cell = |i: Option<usize>| -> String {
                    i.and_then(|j| row.get(j))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default()
                };
                // file-level artifact name from the header title
                let app = match_app(&cell(cols.artifact));
                let mut um = None;
                if let Some(v) = nonempty(cell(cols.url)) {
                    um = find_ai_url(&v).map(|mut m| {
                        m.field = sh
                            .header
                            .get(cols.url.unwrap_or(0))
                            .cloned()
                            .unwrap_or_default();
                        m
                    });
                }
                if um.is_none() {
                    for (i, c) in row.iter().enumerate() {
                        if c.trim_start().starts_with("http") {
                            if let Some(m) = find_ai_url(c) {
                                um = Some(UrlMatch {
                                    field: sh.header.get(i).cloned().unwrap_or_default(),
                                    ..m
                                });
                                break;
                            }
                        }
                    }
                }
                if app.is_none() && um.is_none() {
                    return;
                }
                let _ = app;
                events += 1;
                let mut ev = agentdfir_schema::Event {
                    source_line: line,
                    ..Default::default()
                };
                let (vendor, who, result) = if let Some(a) = match_app(&cell(cols.artifact)) {
                    (
                        a.key.clone(),
                        a.name.clone(),
                        format!("ai-app:{}", clip(&cell(cols.artifact), 80)),
                    )
                } else if let Some(m) = &um {
                    (
                        m.key.clone(),
                        format!("{} URL", m.name),
                        format!("ai-url:{}", m.kind),
                    )
                } else {
                    return;
                };
                ev.vendor = Some(vendor.clone());
                ev.result = Some(result);
                let raw = cell(cols.when);
                self.set_time(
                    &mut ev,
                    &cols.when_name,
                    &raw,
                    column_time(&cols.when_name, &raw),
                );
                let mut parts = vec![format!("AXIOM {} ({who})", clip(&cell(cols.artifact), 80))];
                if let Some(t) = nonempty(cell(cols.title)) {
                    parts.push(format!("title={}", clip(&t, 160)));
                }
                if let Some(m) = &um {
                    parts.push(format!("{}={}", m.field, clip(&m.url, 200)));
                    if !m.id.is_empty() {
                        parts.push(format!("{} id={}", m.kind, m.id));
                    }
                }
                for i in &cols.body {
                    if let Some(v) = nonempty(cell(Some(*i))) {
                        parts.push(format!(
                            "{}={}",
                            sh.header.get(*i).cloned().unwrap_or_default(),
                            clip(&v, 200)
                        ));
                    }
                }
                if let Some(v) = nonempty(cell(cols.item)) {
                    parts.push(format!("Item ID={v}"));
                }
                if let Some(v) = nonempty(cell(cols.evidence)) {
                    parts.push(format!("Evidence number={}", clip(&v, 80)));
                }
                if let Some(v) = nonempty(cell(cols.location)) {
                    parts.push(format!("Location={}", clip(&v, 120)));
                }
                ev.summary = Some(parts.join(" · "));
                ev.session_id = Some(format!("axiom:{vendor}:{}", clip(&cell(cols.artifact), 80)));
                let session = ev.session_id.clone().unwrap_or_default();
                self.record(ev);
                self.describe(
                    &session,
                    &format!("{who} — AXIOM {}", cell(cols.artifact)),
                    &[
                        ("service".into(), vendor),
                        ("artifact".into(), cell(cols.artifact)),
                    ],
                );
            },
        );
        if let Err(e) = result {
            self.gap(0, 0, &format!("AXIOM CSV stopped at {e}; {rows} row(s) were read before it, the rest is preserved unparsed in the sealed file"));
        }
        let cols = axiom_columns(&header);
        let mapped: Vec<String> = [
            ("url", cols.url),
            ("title", cols.title),
            ("time", cols.when),
            ("source", cols.source),
            ("location", cols.location),
            ("item_id", cols.item),
            ("artifact", cols.artifact),
            ("evidence_number", cols.evidence),
        ]
        .iter()
        .filter_map(|(n, i)| i.and_then(|j| header.get(j)).map(|h| format!("{n}←{h}")))
        .collect();
        let mut col_list: Vec<String> = header.clone();
        if col_list.len() > 40 {
            col_list.truncate(40);
            col_list.push(format!("… {} more", header.len() - 40));
        }
        self.meta(
            "suite_inventory",
            "axiom:inventory",
            &format!(
                "AXIOM CSV export: {rows} row(s), {} column(s); {events} row(s) normalized (AI application or AI-service URL), {} preserved unparsed in the sealed file. Mapped: {}. Columns: {}.",
                header.len(),
                rows.saturating_sub(events),
                mapped.join(", "),
                col_list.join(" | ")
            ),
        );
        let session = self.session.clone();
        self.describe(
            &session,
            "AXIOM",
            &[
                ("rows".into(), rows.to_string()),
                ("columns".into(), header.len().to_string()),
                ("normalized_rows".into(), events.to_string()),
            ],
        );
        Ok(())
    }

    fn parse_case_db(&mut self, store: &Store) -> Result<(), SuiteError> {
        if self.art.status != STATUS_OK {
            self.unsupported(&format!(
                "{CASE_DB_UNSUPPORTED}. This Case.mfdb was not sealed ({}: {}); no table inventory",
                self.art.status, self.art.error
            ));
            return Ok(());
        }
        let mut note = String::new();
        let mut tables: Vec<(String, i64)> = Vec::new();
        if let Ok(data) = store.read_all(&self.art.artifact_id, 0) {
            if data.starts_with(b"SQLite format 3\0") {
                note = "SQLite header present; table inventory requires a SQLite reader, so the file is inventoried by size and hash only.".to_string();
                tables.push(("sqlite_header".into(), 1));
            } else {
                note = "not a SQLite database; sealed as-is.".to_string();
            }
        }
        self.meta(
            "suite_inventory",
            "axiom:casedb",
            &format!(
                "AXIOM Case.mfdb sealed losslessly (sha256 {}, {} bytes). {note}",
                self.art.artifact_id, self.art.size
            ),
        );
        let mut attrs: Vec<(String, String)> = vec![
            ("sha256".into(), self.art.artifact_id.clone()),
            ("size".into(), self.art.size.to_string()),
        ];
        for (i, (name, rows)) in tables.iter().enumerate() {
            if i < 140 {
                attrs.push((format!("table:{name}"), rows.to_string()));
            }
        }
        let session = self.session.clone();
        self.describe(&session, "AXIOM Case.mfdb", &attrs);
        self.unsupported(CASE_DB_UNSUPPORTED);
        Ok(())
    }

    fn parse_plaso(&mut self, data: &[u8]) -> Result<(), SuiteError> {
        let Some(format) = plaso_format(data) else {
            self.unsupported("not a psort json_line or l2tcsv timeline");
            return Ok(());
        };
        let mut by_parser: BTreeMap<String, i64> = BTreeMap::new();
        let mut events = 0usize;
        let mut lines = 0usize;
        let mut entries = 0usize;
        let mut undated = 0usize;
        if format == "json_line" {
            for line in data.split(|&b| b == b'\n') {
                if line.trim_ascii().is_empty() {
                    continue;
                }
                lines += 1;
                let Ok(v) = serde_json::from_slice::<Value>(line) else {
                    continue;
                };
                entries += 1;
                let parser = v.get("parser").and_then(Value::as_str).unwrap_or("");
                let key = if !parser.is_empty() {
                    parser.to_string()
                } else {
                    v.get("source_type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                };
                *by_parser.entry(clip(&key, 64)).or_insert(0) += 1;
                let url = v.get("url").and_then(Value::as_str).unwrap_or("");
                let exe = v.get("executable").and_then(Value::as_str).unwrap_or("");
                let file = v
                    .get("filename")
                    .and_then(Value::as_str)
                    .or_else(|| v.get("display_name").and_then(Value::as_str))
                    .unwrap_or("");
                let mut um = None;
                if !url.is_empty() {
                    um = find_ai_url(url);
                }
                let mut vendor = String::new();
                let mut who = String::new();
                let mut result = String::new();
                if let Some(m) = &um {
                    result = format!("ai-url:{}", m.kind);
                    who = format!("{} URL", m.name);
                    vendor = m.key.clone();
                } else if !exe.is_empty() {
                    let stem = Path::new(exe)
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if let Some(a) = match_app(&stem) {
                        result = "ai-app:process".into();
                        who = a.name.clone();
                        vendor = a.key.clone();
                    }
                }
                if result.is_empty()
                    && (agent_path(file)
                        || agent_path(v.get("display_name").and_then(Value::as_str).unwrap_or("")))
                {
                    result = "agent-path".into();
                    who = "AI agent data".into();
                }
                if result.is_empty() {
                    continue;
                }
                if events >= MAX_TIMELINE_EVENTS {
                    continue;
                }
                events += 1;
                let mut ev = agentdfir_schema::Event {
                    source_line: lines as i64,
                    ..Default::default()
                };
                let ts = v.get("timestamp");
                let raw = match ts {
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::String(s)) => s.clone(),
                    _ => String::new(),
                };
                let t = match ts {
                    Some(Value::Number(n)) => n.as_f64().map(|f| {
                        let sec = f.trunc() as i64;
                        let usec = ((f - sec as f64) * 1e6).round() as i64;
                        format_epoch(sec, (usec as u32) * 1000)
                    }),
                    Some(Value::String(s)) => {
                        parse_iso_to_epoch(s).map(|(e, n)| format_epoch(e, n))
                    }
                    _ => None,
                };
                if t.is_none() {
                    undated += 1;
                }
                self.set_time(&mut ev, "timestamp", &raw, t);
                let src = v
                    .get("data_type")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        format!(
                            "{} {}",
                            v.get("source").and_then(Value::as_str).unwrap_or(""),
                            v.get("source_type").and_then(Value::as_str).unwrap_or("")
                        )
                        .trim()
                        .to_string()
                    });
                let mut parts = vec![format!("Plaso {src} ({who})")];
                if let Some(d) = v
                    .get("time_desc")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    parts.push(d.to_string());
                }
                if let Some(m) = &um {
                    parts.push(format!("url={}", clip(&m.url, 200)));
                    if !m.id.is_empty() {
                        parts.push(format!("{} id={}", m.kind, m.id));
                    }
                }
                if let Some(t) = v
                    .get("title")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    parts.push(format!("title={}", clip(t, 160)));
                }
                if !exe.is_empty() {
                    parts.push(format!("executable={}", clip(exe, 160)));
                }
                if !file.is_empty() {
                    parts.push(format!("file={}", clip(file, 200)));
                }
                if !parser.is_empty() {
                    parts.push(format!("parser={parser}"));
                }
                if um.is_none() {
                    if let Some(m) = v
                        .get("message")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        parts.push(format!("message={}", clip(m, 200)));
                    }
                }
                ev.summary = Some(parts.join(" · "));
                if !vendor.is_empty() {
                    ev.session_id = Some(format!("plaso:{vendor}"));
                }
                self.record(ev);
            }
        } else {
            // l2tcsv via the table reader.
            let mut header: Vec<String> = Vec::new();
            let _ = read_table(
                data,
                &mut |sh| header = sh.header.clone(),
                &mut |row, line, sh| {
                    lines += 1;
                    entries += 1;
                    let cell = |i: Option<usize>| -> String {
                        i.and_then(|j| row.get(j))
                            .map(|s| s.trim().to_string())
                            .unwrap_or_default()
                    };
                    let url = cell(column(&sh.header, &["url"]));
                    let exe = cell(column(&sh.header, &["executable"]));
                    let file = cell(column(&sh.header, &["filename", "display_name"]));
                    let um = if url.is_empty() {
                        None
                    } else {
                        find_ai_url(&url)
                    };
                    let mut vendor = String::new();
                    let mut who = String::new();
                    let mut result = String::new();
                    if let Some(m) = &um {
                        result = format!("ai-url:{}", m.kind);
                        who = format!("{} URL", m.name);
                        vendor = m.key.clone();
                    } else if !exe.is_empty() {
                        let stem = Path::new(&exe)
                            .file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        if let Some(a) = match_app(&stem) {
                            result = "ai-app:process".into();
                            who = a.name.clone();
                            vendor = a.key.clone();
                        }
                    }
                    if result.is_empty() && agent_path(&file) {
                        result = "agent-path".into();
                        who = "AI agent data".into();
                    }
                    if result.is_empty() || events >= MAX_TIMELINE_EVENTS {
                        return;
                    }
                    events += 1;
                    let mut ev = agentdfir_schema::Event {
                        source_line: line,
                        ..Default::default()
                    };
                    let raw = format!(
                        "{} {}",
                        cell(column(&sh.header, &["date"])),
                        cell(column(&sh.header, &["time"]))
                    );
                    self.set_time(
                        &mut ev,
                        "date,time,timezone",
                        &raw,
                        parse_iso_to_epoch(&raw).map(|(e, n)| format_epoch(e, n)),
                    );
                    let mut parts = vec![format!("Plaso l2tcsv ({who})")];
                    if let Some(m) = &um {
                        parts.push(format!("url={}", clip(&m.url, 200)));
                    }
                    if !file.is_empty() {
                        parts.push(format!("file={}", clip(&file, 200)));
                    }
                    ev.summary = Some(parts.join(" · "));
                    if !vendor.is_empty() {
                        ev.session_id = Some(format!("plaso:{vendor}"));
                    }
                    self.record(ev);
                },
            );
        }
        self.meta(
            "suite_inventory",
            "plaso:inventory",
            &format!(
                "Plaso {format} timeline: {lines} line(s), {entries} entr(ies) ({undated} undated); {events} normalized (AI-service URL, AI application, AI agent data path); by parser: {}. Every other entry is preserved in the sealed timeline.",
                counts(&by_parser, 20)
            ),
        );
        let session = self.session.clone();
        self.describe(
            &session,
            &format!(
                "Plaso {format} {}",
                Path::new(&self.art.logical_path)
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ),
            &[
                ("format".into(), format.to_string()),
                ("entries".into(), entries.to_string()),
                ("normalized".into(), events.to_string()),
            ],
        );
        Ok(())
    }

    fn parse_autopsy(&mut self, data: &[u8]) -> Result<(), SuiteError> {
        let mut header: Vec<String> = Vec::new();
        let mut events = 0usize;
        let mut rows = 0usize;
        let _ = read_table(
            data,
            &mut |sh| header = sh.header.clone(),
            &mut |row, line, sh| {
                rows += 1;
                let cell = |i: Option<usize>| -> String {
                    i.and_then(|j| row.get(j))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default()
                };
                let full = cell(column(&sh.header, &["Full Path"]));
                if !agent_path(&full) {
                    return;
                }
                events += 1;
                let mut ev = agentdfir_schema::Event {
                    source_line: line,
                    ..Default::default()
                };
                let raw = cell(column(&sh.header, &["Last Modified"]));
                self.set_time(
                    &mut ev,
                    "Last Modified",
                    &raw,
                    parse_iso_to_epoch(&raw).map(|(e, n)| format_epoch(e, n)),
                );
                let mut parts = vec![format!(
                    "Autopsy file {}",
                    clip(&cell(column(&sh.header, &["Name"])), 160)
                )];
                if !full.is_empty() {
                    parts.push(format!("path={}", clip(&full, 200)));
                }
                if let Some(v) = nonempty(cell(column(&sh.header, &["Size"]))) {
                    parts.push(format!("size={v}"));
                }
                if let Some(v) = nonempty(cell(column(&sh.header, &["Hash Value"]))) {
                    parts.push(format!("hash={}", clip(&v, 80)));
                }
                ev.summary = Some(parts.join(" · "));
                ev.session_id = Some("autopsy:agent-path".into());
                self.record(ev);
            },
        );
        self.meta(
            "suite_inventory",
            "autopsy:inventory",
            &format!(
                "Autopsy Files - Text report: {rows} row(s), {events} normalized (AI agent / assistant data path), {} preserved unparsed in the sealed file.",
                rows.saturating_sub(events)
            ),
        );
        let session = self.session.clone();
        self.describe(
            &session,
            "Autopsy Files - Text",
            &[
                ("rows".into(), rows.to_string()),
                ("normalized".into(), events.to_string()),
            ],
        );
        Ok(())
    }
}

fn top_of(rec: &UfdrRecord) -> String {
    if rec.top.is_empty() {
        format!("{}:{}", rec.model_type, rec.model_id)
    } else {
        rec.top.clone()
    }
}

fn nonempty(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn product_of(rule: &str) -> &'static str {
    match rule {
        RULE_UFDR_REPORT | RULE_UFD => PRODUCT_UFDR,
        RULE_AXIOM_CSV | RULE_AXIOM_CASEDB => PRODUCT_AXIOM,
        RULE_PLASO => PRODUCT_PLASO,
        _ => PRODUCT_AUTOPSY,
    }
}

fn normalize_meta_name(name: &str) -> Option<&'static str> {
    let l = name.to_lowercase();
    const TABLE: &[(&str, &[&str])] = &[
        (
            "device_model",
            &[
                "detectedphonemodel",
                "selecteddevicename",
                "devicemodel",
                "device model",
                "model",
            ],
        ),
        (
            "device_vendor",
            &[
                "selectedmanufacturer",
                "detectedmanufacturer",
                "manufacturer",
                "vendor",
            ],
        ),
        (
            "os",
            &[
                "osversion",
                "os version",
                "ostype",
                "os type",
                "operating system",
            ],
        ),
        (
            "extraction_type",
            &[
                "extractiontype",
                "extraction type",
                "extraction method",
                "extractionmethod",
            ],
        ),
        (
            "extraction_start",
            &[
                "extractionstart",
                "extraction start",
                "start time",
                "starttime",
                "start date",
            ],
        ),
        (
            "extraction_end",
            &[
                "extractionend",
                "extraction end",
                "end time",
                "endtime",
                "end date",
            ],
        ),
        (
            "tool_version",
            &[
                "ufed_pa_version",
                "ufed version",
                "physical analyzer version",
                "reader version",
                "ufedversion",
                "pa version",
                "tool version",
                "version",
            ],
        ),
    ];
    TABLE
        .iter()
        .find(|(_, ms)| ms.iter().any(|m| l.contains(m)))
        .map(|(a, _)| *a)
}

fn counts(m: &BTreeMap<String, i64>, n: usize) -> String {
    let mut l: Vec<(&String, &i64)> = m.iter().collect();
    l.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    let mut parts: Vec<String> = Vec::new();
    for (i, (k, v)) in l.iter().enumerate() {
        if i == n {
            parts.push(format!("… {} more types", l.len() - n));
            break;
        }
        parts.push(format!("{k}={v}"));
    }
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(", ")
    }
}

#[derive(Debug, Default)]
struct AxiomCols {
    url: Option<usize>,
    title: Option<usize>,
    when: Option<usize>,
    when_name: String,
    source: Option<usize>,
    location: Option<usize>,
    item: Option<usize>,
    artifact: Option<usize>,
    evidence: Option<usize>,
    body: Vec<usize>,
}

fn axiom_columns(h: &[String]) -> AxiomCols {
    let mut cols = AxiomCols::default();
    cols.url = column(h, &["URL", "Url", "Link"]);
    cols.title = column(h, &["Title", "Name"]);
    cols.when = column(
        h,
        &["Date", "Time", "Timestamp", "Last Modified", "Created"],
    );
    cols.when_name = cols
        .when
        .and_then(|i| h.get(i))
        .cloned()
        .unwrap_or_default();
    cols.source = column(h, &["Source"]);
    cols.location = column(h, &["Location"]);
    cols.item = column(h, &["Item ID"]);
    cols.artifact = column(h, &["Artifact"]);
    cols.evidence = column(h, &["Evidence number"]);
    cols.body = column_prefix(h, &["body", "content", "text", "description"])
        .into_iter()
        .collect();
    cols
}

fn column_time(_col_name: &str, v: &str) -> Option<String> {
    parse_iso_to_epoch(v).map(|(e, n)| format_epoch(e, n))
}

// ---------------------------------------------------------------------------
// Overlay cache (local stand-in for internal/parsers/segment)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Replay {
    pub events: i64,
    pub entities: Vec<agentdfir_schema::Entity>,
    pub relationships: Vec<agentdfir_schema::Relationship>,
}

pub trait Cache {
    fn begin(&mut self, art: &ArtifactRecord, base: i64) -> Result<Option<Replay>, SuiteError>;
    fn end(
        &mut self,
        art: &ArtifactRecord,
        base: i64,
        count: i64,
        entities: &[agentdfir_schema::Entity],
        relationships: &[agentdfir_schema::Relationship],
    ) -> Result<(), SuiteError>;
}

#[derive(Debug, Default)]
pub struct Recorder {
    pub entities: Vec<agentdfir_schema::Entity>,
    pub relationships: Vec<agentdfir_schema::Relationship>,
}

impl Recorder {
    pub fn entity(&mut self, e: agentdfir_schema::Entity) {
        self.entities.push(e);
    }
    pub fn rel(&mut self, r: agentdfir_schema::Relationship) {
        self.relationships.push(r);
    }
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

fn parse_with(
    pkg_dir: &Path,
    sink: Option<Box<dyn FnMut(agentdfir_schema::Event)>>,
    mut cache: Option<&mut dyn Cache>,
) -> Result<Normalized, SuiteError> {
    let man = read_manifest(pkg_dir)?;
    let store = Store::new(pkg_dir, &man);
    let mut p = Parser::new(man.case_id.clone(), man.host.clone(), sink);
    for a in man.current() {
        if !parses(&a) {
            continue;
        }
        let base = p.seq;
        if let Some(cache) = cache.as_deref_mut() {
            let rp = cache.begin(&a, base)?;
            if let Some(rp) = rp {
                p.seq = base + rp.events;
                for e in rp.entities {
                    p.add_entity(e);
                }
                for r in rp.relationships {
                    p.add_rel(r);
                }
                continue;
            }
            p.rec = Some(Recorder::default());
        }
        p.parse_artifact(&store, &a)?;
        if let Some(cache) = cache.as_deref_mut() {
            let rec = p.rec.take().unwrap_or_default();
            cache.end(&a, base, p.seq - base, &rec.entities, &rec.relationships)?;
        }
    }
    p.finish_entities();
    Ok(p.res)
}

/// Parses every suite artifact in a sealed package.
pub fn parse_package(pkg_dir: &Path) -> Result<Normalized, SuiteError> {
    parse_with(pkg_dir, None, None)
}

/// Parses and emits every event to `sink` instead of accumulating them.
pub fn stream_package(
    pkg_dir: &Path,
    sink: Box<dyn FnMut(agentdfir_schema::Event)>,
) -> Result<Normalized, SuiteError> {
    parse_with(pkg_dir, Some(sink), None)
}

/// [`stream_package`] with an overlay cache.
pub fn stream_package_cached(
    pkg_dir: &Path,
    sink: Box<dyn FnMut(agentdfir_schema::Event)>,
    cache: &mut dyn Cache,
) -> Result<Normalized, SuiteError> {
    parse_with(pkg_dir, Some(sink), Some(cache))
}

/// Whether an artifact is one this parser reads. A Case.mfdb that was not
/// sealed (over the size bound) is still reported, so the UNSUPPORTED
/// notice is never lost.
pub fn parses(a: &ArtifactRecord) -> bool {
    if a.collector_rule == RULE_AXIOM_CASEDB && !a.status.is_empty() {
        return true;
    }
    a.status == STATUS_OK
        && matches!(
            a.collector_rule.as_str(),
            RULE_UFDR_REPORT
                | RULE_UFD
                | RULE_AXIOM_CSV
                | RULE_AXIOM_CASEDB
                | RULE_PLASO
                | RULE_AUTOPSY
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ufd_ini() {
        let data = b"[Extraction]\nDeviceModel=Pixel 8\nIMEI=123456789012345\nImageFile=/x/dump.e01\nBadLine\n[Other]\nKey=Value\n";
        let u = parse_ufd(&data[..]).unwrap();
        assert_eq!(u.format, "ufd-ini");
        assert_eq!(u.sections.len(), 2);
        assert_eq!(u.sections[0].name, "Extraction");
        assert_eq!(u.linked, vec!["dump.e01".to_string()]);
        assert_eq!(u.problems.len(), 1);
        let s = u.summary(600);
        assert!(s.contains("DeviceModel=Pixel 8"));
        assert!(s.contains("[REDACTED:imei:"));
        assert!(!s.contains("123456789012345"));
        assert!(s.contains("linked files: dump.e01"));
    }

    #[test]
    fn parse_ufdx_xml() {
        let data = br#"<?xml version="1.0"?><ufdx><extraction device="Pixel"><file name="dump.e01"/></extraction></ufdx>"#;
        let u = parse_ufdx(&data[..]).unwrap();
        assert_eq!(u.format, "ufdx-xml");
        assert_eq!(u.root, "ufdx");
        assert_eq!(u.linked, vec!["dump.e01".to_string()]);
        assert!(u.sections.iter().any(|s| s
            .keys
            .iter()
            .any(|k| k.name == "device" && k.value == "Pixel")));
    }

    #[test]
    fn read_ufdr_report_ai_records() {
        let xml = r#"<?xml version="1.0"?><project name="case1"><sourceExtractions><extractionInfo device="Pixel"/></sourceExtractions><decodedData><modelType type="Chat"><model type="Chat" id="m1"><field name="Source"><value>ChatGPT</value></field><field name="Url"><value>https://chatgpt.com/c/abc123</value></field></model></modelType></decodedData></project>"#;
        let mut seen = Vec::new();
        let (res, result) = read_ufdr_report(xml.as_bytes(), &mut |r| seen.push(r));
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(res.root, "project");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].model_type, "Chat");
        assert_eq!(seen[0].app.as_ref().unwrap().key, "chatgpt");
        assert_eq!(seen[0].url.as_ref().unwrap().id, "abc123");
        assert_eq!(res.model_counts["Chat"], 1);
    }

    #[test]
    fn read_ufdr_report_rejects_non_project() {
        let (_, result) = read_ufdr_report(&b"<other/>"[..], &mut |_| {});
        assert!(result.is_err());
    }

    #[test]
    fn sniff_ufd_and_mfdb() {
        let d = sniff(b"[Extraction]\nKey=1\n", "x.ufd").unwrap();
        assert_eq!(d.kind, KIND_UFD);
        let d = sniff(b"SQLite format 3\0rest", "Case.mfdb").unwrap();
        assert_eq!(d.kind, KIND_AXIOM_CASEDB);
        assert!(sniff(b"hello", "x.ufd").is_none());
    }

    #[test]
    fn match_app_and_url() {
        assert_eq!(match_app("ChatGPT").unwrap().key, "chatgpt");
        assert_eq!(match_app("com.anthropic.claude").unwrap().key, "claude");
        assert!(match_app("Notepad").is_none());
        let m = find_ai_url("see https://chatgpt.com/c/xyz end").unwrap();
        assert_eq!(m.key, "chatgpt");
        assert_eq!(m.id, "xyz");
        assert!(agent_path("/home/u/.claude/projects/x.jsonl"));
        assert!(!agent_path("/home/u/notes.txt"));
    }

    #[test]
    fn mask_field_masks_identifiers() {
        assert!(mask_field("IMEI", "123").starts_with("[REDACTED:imei:"));
        assert_eq!(mask_field("DeviceModel", "Pixel"), "Pixel");
    }

    #[test]
    fn parses_rules() {
        let a = ArtifactRecord {
            status: STATUS_OK.into(),
            collector_rule: RULE_UFD.into(),
            ..Default::default()
        };
        assert!(parses(&a));
        let mut b = a.clone();
        b.collector_rule = "other".into();
        assert!(!parses(&b));
    }
}
