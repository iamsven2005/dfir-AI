//! Normalizes AI-service account data exports — the archive a user
//! downloads from ChatGPT, Claude.ai, DeepSeek or Google Takeout
//! (Gemini Apps) — into the unified schema.
//!
//! Evidence class. An export is the provider's record, produced on the
//! provider's side, not endpoint telemetry:
//!
//! - user turns are `human_prompt` events in state REQUESTED;
//! - assistant text is `model_response` in state REPORTED;
//! - a tool call is a `tool_call` in state OBSERVED only when the export
//!   itself records the call. Such events never carry Command, File or
//!   NetworkDest: the tool ran in the provider's sandbox.
//!
//! Every file is classified by its structure (see [`sniff`]), never its
//! name. A file named like an export file whose structure is not a known
//! schema becomes one `trace_gap` event with result `"unsupported"`.
//!
//! Port of `.upstream/internal/parsers/aiexport` (`aiexport.go`,
//! `sniff.go`, `plan.go`, `mapping.go`, `claudeai.go`, `gemini.go`,
//! `jsonwalk.go`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use agentdfir_casepkg::{read_manifest, ArtifactRecord, CasePkgError, Store, STATUS_OK};
use agentdfir_schema::{
    Normalized, ACTOR_AGENT, ACTOR_HUMAN, ACTOR_MODEL, ACTOR_SYSTEM, EVENT_HUMAN_PROMPT,
    EVENT_MODEL_RESPONSE, EVENT_SESSION_META, EVENT_TOOL_CALL, EVENT_TOOL_RESULT, EVENT_TRACE_GAP,
    STATE_OBSERVED, STATE_REPORTED, STATE_REQUESTED, STATE_UNKNOWN,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const SERVICE_CHATGPT: &str = "chatgpt";
pub const SERVICE_CLAUDE_AI: &str = "claude-ai";
pub const SERVICE_DEEPSEEK: &str = "deepseek";
pub const SERVICE_GEMINI: &str = "gemini-apps";

pub const KIND_CONVERSATIONS: &str = "conversations";
pub const KIND_ACCOUNT: &str = "account";
pub const KIND_FEEDBACK: &str = "feedback";
pub const KIND_SHARED: &str = "shared";
pub const KIND_PROJECTS: &str = "projects";
pub const KIND_ACTIVITY: &str = "activity";
pub const KIND_ACTIVITY_HTML: &str = "activity-html";
pub const KIND_UNSUPPORTED: &str = "unsupported";

/// Head of a file read to classify it.
pub const SNIFF_BYTES: usize = 1 << 20;

pub const RULE_CONVERSATIONS: &str = "aiexport.conversations";
pub const RULE_METADATA: &str = "aiexport.metadata";
pub const RULE_FILE: &str = "aiexport.file";
pub const RULE_UFDR_REPORT: &str = "ufdr.report";
pub const RULE_UFDR_FILE: &str = "ufdr.file";

pub const TYPE_CONVERSATIONS: &str = "agent_session";
pub const TYPE_METADATA: &str = "ai_export_metadata";
pub const TYPE_FILE: &str = "ai_export_file";
pub const TYPE_UFDR_REPORT: &str = "ufdr_report";
pub const TYPE_UFDR_FILE: &str = "ufdr_file";

/// ID format for event ids.
pub const ID_FORMAT: &str = "evt-ax-%06d";

pub const MAX_ELEMENT_BYTES: i64 = 64 << 20;
const MAX_MESSAGES: usize = 200_000;
const MAX_BLOCKS: usize = 4096;
const MAX_ATTACHMENTS: usize = 256;
const MAX_SUMMARY: usize = 200;
const MAX_TOOL_SUMMARY: usize = 300;
const SCHEMA_VERSION: &str = "1";
const EVIDENCE_CLASS: &str = "provider_export";
const ACTION_PROVIDER: &str = "provider_tool";
const RESULT_ACTIVE: &str = "export";
const RESULT_ALTERNATE: &str = "export:alternate-branch";
const RESULT_UNRESOLVED: &str = "export:branch-unresolved";
const RESULT_ATTACHMENT: &str = "export:attachment";
const RESULT_UNSUPPORTED: &str = "unsupported";
const RESULT_UNPARSED: &str = "unparsed";
const UNKNOWN_SERVICE: &str = "unknown";
const GENERIC_PRODUCT: &str = "ai-export";
const UFDR_PRODUCT: &str = "ufdr";

#[derive(Debug, Error)]
pub enum AiExportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("case package error: {0}")]
    CasePkg(#[from] CasePkgError),
    #[error("{0}")]
    Message(String),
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

/// Trims whitespace and cuts `s` to at most `n` bytes, backing off to a
/// UTF-8 boundary, appending `…` when cut.
pub fn trim(s: &str, n: usize) -> String {
    let s = s.trim();
    if s.len() <= n {
        return s.to_string();
    }
    let mut cut = n;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

fn trim_float(v: f64) -> String {
    let s = format!("{v:.6}");
    let s = s.trim_end_matches('0');
    s.trim_end_matches('.').to_string()
}

// ---------------------------------------------------------------------------
// Detection / Sniff
// ---------------------------------------------------------------------------

/// What [`sniff`] concluded about one file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Detection {
    pub service: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Detection {
    /// The event/artifact product id for the detection.
    pub fn product(&self) -> &str {
        match self.service.as_str() {
            SERVICE_CHATGPT | SERVICE_CLAUDE_AI | SERVICE_DEEPSEEK | SERVICE_GEMINI => {
                self.service.as_str()
            }
            _ => GENERIC_PRODUCT,
        }
    }

    /// The provider behind the service.
    pub fn vendor(&self) -> &str {
        match self.service.as_str() {
            SERVICE_CHATGPT => "openai",
            SERVICE_CLAUDE_AI => "anthropic",
            SERVICE_DEEPSEEK => "deepseek",
            SERVICE_GEMINI => "google",
            _ => UNKNOWN_SERVICE,
        }
    }
}

impl std::fmt::Display for Detection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.service, self.kind)?;
        if let Some(v) = &self.variant {
            write!(f, "/{v}")?;
        }
        Ok(())
    }
}

const MAX_SNIFFED_VALUES: usize = 16;
const MAX_SHAPE_DEPTH: usize = 7;
const HTML_SNIFF_LIMIT: usize = 64 << 10;
const MAX_MISSING_KEYS: usize = 8;
const GEMINI_ACTIVITY_TAG: &str = "Gemini Apps";
const BARD_ACTIVITY_TAG: &str = "Bard";

struct Shape {
    root: Option<u8>,
    keys: HashMap<String, HashSet<String>>,
    vals: HashMap<String, Vec<String>>,
}

impl Shape {
    fn has(&self, p: &str, keys: &[&str]) -> bool {
        keys.iter()
            .all(|k| self.keys.get(p).is_some_and(|s| s.contains(*k)))
    }
    fn any(&self, p: &str, keys: &[&str]) -> bool {
        keys.iter()
            .any(|k| self.keys.get(p).is_some_and(|s| s.contains(*k)))
    }
    fn missing(&self, p: &str, keys: &[&str]) -> Vec<String> {
        keys.iter()
            .filter(|k| !self.keys.get(p).is_some_and(|s| s.contains(**k)))
            .map(|k| k.to_string())
            .collect()
    }
    fn value_contains(&self, key: &str, want: &str) -> bool {
        self.vals
            .get(key)
            .is_some_and(|vs| vs.iter().any(|v| v.contains(want)))
    }
}

fn is_captured_key(k: &str) -> bool {
    matches!(k, "header" | "products" | "type")
}

/// Walks the tokens of a (possibly cut) JSON head. A head that ends
/// mid-value is normal: whatever was seen before the cut is kept.
fn summarize(head: &[u8]) -> Shape {
    let mut shape = Shape {
        root: None,
        keys: HashMap::new(),
        vals: HashMap::new(),
    };
    #[derive(Clone)]
    struct Frame {
        array: bool,
        path: String,
        expect_key: bool,
        key: String,
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut i = 0usize;
    while i < head.len() {
        let c = head[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'"' {
            let (s, next) = parse_json_string(head, i);
            i = next;
            if let Some(top) = stack.last_mut() {
                if !top.array && top.expect_key {
                    shape
                        .keys
                        .entry(top.path.clone())
                        .or_default()
                        .insert(s.clone());
                    top.key = s;
                    top.expect_key = false;
                    continue;
                }
            }
            // A string value: capture when its key is one we record.
            if let Some(top) = stack.last_mut() {
                let cap_key = if top.array {
                    top.path.rsplit('.').next().unwrap_or("").to_string()
                } else {
                    top.key.clone()
                };
                if is_captured_key(&cap_key) {
                    let vals = shape.vals.entry(cap_key).or_default();
                    if vals.len() < MAX_SNIFFED_VALUES {
                        vals.push(s);
                    }
                }
                if !top.array {
                    top.expect_key = true;
                }
            }
            continue;
        }
        if c == b'{' || c == b'[' {
            let child_path = match stack.last() {
                None => String::new(),
                Some(top) if top.array => format!("{}[]", top.path),
                Some(top)
                    if top
                        .path
                        .rsplit('.')
                        .next()
                        .is_some_and(|seg| seg == "mapping") =>
                {
                    format!("{}.*", top.path)
                }
                Some(top) => format!("{}.{}", top.path, top.key),
            };
            if stack.is_empty() {
                shape.root = Some(c);
            }
            stack.push(Frame {
                array: c == b'[',
                path: child_path,
                expect_key: c == b'{',
                key: String::new(),
            });
            if stack.len() > MAX_SHAPE_DEPTH + 2 {
                return shape;
            }
            i += 1;
            continue;
        }
        if c == b'}' || c == b']' {
            stack.pop();
            if let Some(top) = stack.last_mut() {
                if !top.array {
                    top.expect_key = true;
                }
            }
            i += 1;
            continue;
        }
        // Number / literal: skip to the next delimiter.
        if matches!(
            head[i],
            b',' | b':' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r'
        ) {
            i += 1;
            continue;
        }
        while i < head.len()
            && !matches!(
                head[i],
                b',' | b':' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r'
            )
        {
            i += 1;
        }
        if let Some(top) = stack.last_mut() {
            if !top.array {
                top.expect_key = true;
            }
        }
    }
    shape
}

fn parse_json_string(head: &[u8], start: usize) -> (String, usize) {
    let mut i = start + 1;
    let mut out = String::new();
    while i < head.len() {
        match head[i] {
            b'"' => return (out, i + 1),
            b'\\' if i + 1 < head.len() => {
                match head[i + 1] {
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'u' if i + 5 < head.len() => {
                        if let Some(cp) = std::str::from_utf8(&head[i + 2..i + 6])
                            .ok()
                            .and_then(|h| u32::from_str_radix(h, 16).ok())
                        {
                            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                        }
                        i += 4;
                    }
                    other => out.push(other as char),
                }
                i += 2;
            }
            _ => {
                // Copy one UTF-8 char.
                let rest = &head[i..];
                let s = String::from_utf8_lossy(rest);
                let ch = s.chars().next().unwrap_or('\u{fffd}');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    (out, i)
}

fn known_export_name(logical_path: &str) -> bool {
    let replaced = logical_path.replace('\\', "/");
    let base = Path::new(&replaced)
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if base == "conversations.json" || base.starts_with("conversations-") && base.ends_with(".json")
    {
        return true;
    }
    matches!(
        base.as_str(),
        "users.json"
            | "user.json"
            | "projects.json"
            | "message_feedback.json"
            | "shared_conversations.json"
    ) || ((base == "myactivity.json" || base == "myactivity.html") && gemini_path(logical_path))
}

fn gemini_path(logical_path: &str) -> bool {
    let l = logical_path.to_lowercase();
    l.contains("gemini") || l.contains("bard")
}

/// Classifies a file from its head (at most [`SNIFF_BYTES`]) by
/// structure. The logical path is consulted only to decide whether an
/// unrecognized file should be reported as an unsupported export file;
/// `None` for files that are neither recognized nor named like an export
/// file.
pub fn sniff(head: &[u8], logical_path: &str) -> Option<Detection> {
    let mut trimmed = head.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(head);
    while trimmed
        .first()
        .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
    {
        trimmed = &trimmed[1..];
    }
    if trimmed.is_empty() {
        return known_export_name(logical_path).then(|| Detection {
            service: UNKNOWN_SERVICE.into(),
            kind: KIND_UNSUPPORTED.into(),
            reason: Some("empty file".into()),
            ..Default::default()
        });
    }
    if trimmed[0] == b'<' {
        let h = &trimmed[..trimmed.len().min(HTML_SNIFF_LIMIT)];
        let lowered = h.to_ascii_lowercase();
        let low = String::from_utf8_lossy(&lowered);
        if low.contains("<html")
            && (h
                .windows(GEMINI_ACTIVITY_TAG.len())
                .any(|w| w == GEMINI_ACTIVITY_TAG.as_bytes())
                || h.windows(BARD_ACTIVITY_TAG.len())
                    .any(|w| w == BARD_ACTIVITY_TAG.as_bytes()))
        {
            return Some(Detection {
                service: SERVICE_GEMINI.into(),
                kind: KIND_ACTIVITY_HTML.into(),
                variant: Some("takeout-html".into()),
                ..Default::default()
            });
        }
        return known_export_name(logical_path).then(|| Detection {
            service: UNKNOWN_SERVICE.into(),
            kind: KIND_UNSUPPORTED.into(),
            reason: Some("markup document where JSON was expected".into()),
            ..Default::default()
        });
    }
    if trimmed[0] != b'[' && trimmed[0] != b'{' {
        return known_export_name(logical_path).then(|| Detection {
            service: UNKNOWN_SERVICE.into(),
            kind: KIND_UNSUPPORTED.into(),
            reason: Some("not a JSON document".into()),
            ..Default::default()
        });
    }
    let s = summarize(trimmed);
    if let Some(d) = classify(&s) {
        return Some(d);
    }
    if !known_export_name(logical_path) {
        return None;
    }
    Some(unsupported(&s, logical_path))
}

fn classify(s: &Shape) -> Option<Detection> {
    const EL: &str = "[]";
    if s.root == Some(b'{') {
        if s.has("", &["id", "email"])
            && s.any("", &["chatgpt_plus_user", "phone_number", "birth_year"])
        {
            return Some(Detection {
                service: SERVICE_CHATGPT.into(),
                kind: KIND_ACCOUNT.into(),
                variant: Some("user-object".into()),
                ..Default::default()
            });
        }
        return None;
    }
    if s.root != Some(b'[') {
        return None;
    }
    if s.has(EL, &["mapping"]) {
        let node = format!("{EL}.mapping.*.message");
        let deep = s.any(&node, &["fragments"]) || s.any(EL, &["inserted_at"]);
        let gpt = s.any(&node, &["author"]) || s.any(EL, &["create_time", "current_node"]);
        if deep && !s.any(&node, &["author"]) {
            return Some(Detection {
                service: SERVICE_DEEPSEEK.into(),
                kind: KIND_CONVERSATIONS.into(),
                variant: Some("mapping-fragments".into()),
                ..Default::default()
            });
        }
        if gpt {
            return Some(Detection {
                service: SERVICE_CHATGPT.into(),
                kind: KIND_CONVERSATIONS.into(),
                variant: Some("mapping-tree".into()),
                ..Default::default()
            });
        }
    }
    if s.has(EL, &["uuid", "chat_messages"]) {
        let variant = if s.any(&format!("{EL}.chat_messages[]"), &["content"]) {
            "content-blocks"
        } else {
            "text-only"
        };
        return Some(Detection {
            service: SERVICE_CLAUDE_AI.into(),
            kind: KIND_CONVERSATIONS.into(),
            variant: Some(variant.into()),
            ..Default::default()
        });
    }
    if s.has(EL, &["uuid"]) && s.any(EL, &["email_address", "full_name"]) {
        return Some(Detection {
            service: SERVICE_CLAUDE_AI.into(),
            kind: KIND_ACCOUNT.into(),
            variant: Some("users-array".into()),
            ..Default::default()
        });
    }
    if s.has(EL, &["uuid"]) && s.any(EL, &["docs", "prompt_template"]) && s.any(EL, &["name"]) {
        return Some(Detection {
            service: SERVICE_CLAUDE_AI.into(),
            kind: KIND_PROJECTS.into(),
            variant: Some("projects-array".into()),
            ..Default::default()
        });
    }
    if s.has(EL, &["conversation_id", "rating"]) {
        return Some(Detection {
            service: SERVICE_CHATGPT.into(),
            kind: KIND_FEEDBACK.into(),
            variant: Some("feedback-array".into()),
            ..Default::default()
        });
    }
    if s.has(EL, &["conversation_id"]) && s.any(EL, &["is_anonymous"]) {
        return Some(Detection {
            service: SERVICE_CHATGPT.into(),
            kind: KIND_SHARED.into(),
            variant: Some("shared-array".into()),
            ..Default::default()
        });
    }
    if s.has(EL, &["header", "title", "time"])
        && (s.value_contains("header", GEMINI_ACTIVITY_TAG)
            || s.value_contains("products", GEMINI_ACTIVITY_TAG)
            || s.value_contains("header", BARD_ACTIVITY_TAG)
            || s.value_contains("products", BARD_ACTIVITY_TAG))
    {
        return Some(Detection {
            service: SERVICE_GEMINI.into(),
            kind: KIND_ACTIVITY.into(),
            variant: Some("takeout-json".into()),
            ..Default::default()
        });
    }
    None
}

fn unsupported(s: &Shape, logical_path: &str) -> Detection {
    const EL: &str = "[]";
    let replaced = logical_path.replace('\\', "/");
    let base = Path::new(&replaced)
        .file_name()
        .map(|x| x.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let mut d = Detection {
        service: UNKNOWN_SERVICE.into(),
        kind: KIND_UNSUPPORTED.into(),
        ..Default::default()
    };
    if base.starts_with("conversations") {
        if s.root != Some(b'[') {
            d.reason = Some("top-level value is not an array of conversations".into());
            d.missing = vec!["[]".into()];
        } else if !s.keys.contains_key(EL) {
            d.reason = Some("array holds no conversation objects".into());
            d.missing = vec!["[].mapping".into(), "[].chat_messages".into()];
        } else {
            let mut keys: Vec<&String> = s.keys[EL].iter().collect();
            keys.sort();
            let mut shown: Vec<&str> = keys.iter().take(12).map(|k| k.as_str()).collect();
            if keys.len() > 12 {
                shown.push("…");
            }
            d.reason = Some(format!(
                "conversation objects match no known export schema (keys present: {})",
                shown.join(", ")
            ));
            d.missing = vec![
                "mapping (ChatGPT/DeepSeek)".into(),
                "uuid+chat_messages (Claude.ai)".into(),
            ];
        }
    } else if base.starts_with("myactivity") {
        d.reason = Some("activity records match no known Takeout schema".into());
        d.missing = s.missing(EL, &["header", "title", "time"]);
        if d.missing.is_empty() {
            d.missing = vec!["products/header naming Gemini Apps".into()];
        }
    } else if base == "users.json" {
        d.reason = Some("account records match no known schema".into());
        d.missing = s.missing(EL, &["uuid", "email_address", "full_name"]);
    } else if base == "user.json" {
        d.reason = Some("account object matches no known schema".into());
        d.missing = s.missing("", &["id", "email"]);
    } else if base == "projects.json" {
        d.reason = Some("project records match no known schema".into());
        d.missing = s.missing(EL, &["uuid", "name", "docs"]);
    } else if base == "message_feedback.json" {
        d.reason = Some("feedback records match no known schema".into());
        d.missing = s.missing(EL, &["conversation_id", "rating"]);
    } else if base == "shared_conversations.json" {
        d.reason = Some("shared-conversation records match no known schema".into());
        d.missing = s.missing(EL, &["conversation_id", "is_anonymous"]);
    } else {
        d.reason = Some("structure not recognized".into());
    }
    if d.missing.len() > MAX_MISSING_KEYS {
        d.missing.truncate(MAX_MISSING_KEYS);
    }
    d
}

// ---------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------

/// Which files a plan keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlanMode {
    /// Keep every file of the tree.
    #[default]
    All,
    /// Keep only recognized export files.
    Recognized,
}

const MAX_PLAN_FILES: usize = 500_000;

/// One file of the tree and how it is sealed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlannedFile {
    /// Absolute path on disk.
    pub path: String,
    /// Path inside the export (slash separated); the artifact's logical path.
    pub rel: String,
    /// Collector rule.
    pub rule: String,
    /// Artifact type.
    pub artifact_type: String,
    /// Product id.
    pub product: String,
    /// `None` when the file is sealed but not an export file.
    pub detection: Option<Detection>,
    /// Set for a forensic-suite export file.
    pub suite: Option<agentdfir_suite::Detection>,
}

/// The result of planning a tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub root: String,
    pub files: Vec<PlannedFile>,
    /// A Cellebrite UFDR `report.xml` was found at the top of the tree.
    pub ufdr: bool,
    /// Its in-tree path.
    pub ufdr_report: String,
    /// Files with a detection (including UNSUPPORTED ones).
    pub recognized: usize,
    /// Forensic-suite export files.
    pub suite_count: usize,
    /// More than [`MAX_PLAN_FILES`] files; the rest were not inspected.
    pub truncated: bool,
}

impl Plan {
    /// Whether the tree holds anything this package handles.
    pub fn found(&self) -> bool {
        self.recognized > 0 || self.ufdr || self.suite_count > 0
    }

    /// `"<in-tree path>=<product/kind[/artifact]>"` for every
    /// forensic-suite export file, sorted.
    pub fn suite_detections(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .files
            .iter()
            .filter_map(|f| f.suite.as_ref().map(|s| format!("{}={s}", f.rel)))
            .collect();
        out.sort();
        out
    }

    /// `"<in-export path>=<service/kind/variant>"` for every recognized
    /// file, sorted.
    pub fn detections(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .files
            .iter()
            .filter_map(|f| f.detection.as_ref().map(|d| format!("{}={d}", f.rel)))
            .collect();
        out.sort();
        out
    }

    /// The distinct services detected, sorted.
    pub fn services(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out: Vec<String> = self
            .files
            .iter()
            .filter_map(|f| f.detection.as_ref())
            .filter(|d| d.kind != KIND_UNSUPPORTED && seen.insert(d.service.clone()))
            .map(|d| d.service.clone())
            .collect();
        out.sort();
        out
    }

    /// Drops planned files `keep` rejects and recounts what remains.
    pub fn filter(&mut self, keep: &dyn Fn(&str) -> bool) {
        self.files.retain(|f| keep(&f.path));
        self.recognized = self.files.iter().filter(|f| f.detection.is_some()).count();
        self.suite_count = self.files.iter().filter(|f| f.suite.is_some()).count();
    }
}

fn candidate_name(rel: &str) -> bool {
    let l = rel.to_lowercase();
    l.ends_with(".json") || l.ends_with(".html") || l.ends_with(".htm")
}

fn sniff_file(path: &str, rel: &str) -> Option<Detection> {
    let mut f = fs::File::open(path).ok()?;
    let mut head = vec![0u8; SNIFF_BYTES];
    let n = f.read(&mut head).ok()?;
    head.truncate(n);
    sniff(&head, rel)
}

fn find_ufdr_report(root: &str) -> String {
    let try_rel = |rel: &str| -> bool {
        let Ok(mut f) = fs::File::open(Path::new(root).join(rel)) else {
            return false;
        };
        let mut head = vec![0u8; 8192];
        let Ok(n) = f.read(&mut head) else {
            return false;
        };
        let low = head[..n].to_ascii_lowercase();
        low.windows(8).any(|w| w == b"<project") && low.windows(10).any(|w| w == b"cellebrite")
    };
    if try_rel("report.xml") {
        return "report.xml".into();
    }
    if let Ok(entries) = fs::read_dir(root) {
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        for name in names {
            let rel = format!("{name}/report.xml");
            if try_rel(&rel) {
                return rel;
            }
        }
    }
    String::new()
}

/// Walks `root` and classifies its files. `skip`, when set, prunes paths
/// the caller already collects some other way.
pub fn plan_tree(
    root: &str,
    mode: PlanMode,
    skip: Option<&dyn Fn(&str) -> bool>,
) -> Result<Plan, AiExportError> {
    let root_abs = fs::canonicalize(root)?;
    let root_str = root_abs.to_string_lossy().into_owned();
    let mut pl = Plan {
        root: root_str.clone(),
        ..Default::default()
    };
    pl.ufdr_report = find_ufdr_report(&root_str);
    pl.ufdr = !pl.ufdr_report.is_empty();
    let mut mode = mode;
    if pl.ufdr {
        mode = PlanMode::All;
    }
    let mut n = 0usize;
    let mut stack: Vec<PathBuf> = vec![root_abs.clone()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = match fs::read_dir(&dir) {
            Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
            Err(_) => continue,
        };
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                let p = path.to_string_lossy().into_owned();
                if p != root_str
                    && (agentdfir_casepkg::excluded_by_policy(&p) || skip.is_some_and(|s| s(&p)))
                {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let p = path.to_string_lossy().into_owned();
            if skip.is_some_and(|s| s(&p)) {
                continue;
            }
            if n >= MAX_PLAN_FILES {
                pl.truncated = true;
                return Ok(pl);
            }
            n += 1;
            let rel = path
                .strip_prefix(&root_abs)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let mut f = PlannedFile {
                path: p.clone(),
                rel: rel.clone(),
                ..Default::default()
            };
            if pl.ufdr && rel == pl.ufdr_report {
                f.rule = RULE_UFDR_REPORT.into();
                f.artifact_type = TYPE_UFDR_REPORT.into();
                f.product = UFDR_PRODUCT.into();
                pl.files.push(f);
                continue;
            }
            if mode == PlanMode::All || candidate_name(&rel) {
                if let Some(det) = sniff_file(&p, &rel) {
                    f.product = det.product().to_string();
                    f.detection = Some(det.clone());
                    if matches!(
                        det.kind.as_str(),
                        KIND_ACCOUNT | KIND_FEEDBACK | KIND_SHARED
                    ) {
                        f.rule = RULE_METADATA.into();
                        f.artifact_type = TYPE_METADATA.into();
                    } else {
                        f.rule = RULE_CONVERSATIONS.into();
                        f.artifact_type = TYPE_CONVERSATIONS.into();
                    }
                    pl.recognized += 1;
                    pl.files.push(f);
                    continue;
                }
            }
            if agentdfir_suite::candidate(&rel) {
                if let Some(sd) = agentdfir_suite::classify_file(&p, &rel) {
                    f.suite = Some(sd.clone());
                    f.rule = sd.rule.clone();
                    f.artifact_type = sd.artifact_type.clone();
                    f.product = sd.product.clone();
                    pl.suite_count += 1;
                    pl.files.push(f);
                    continue;
                }
            }
            if mode == PlanMode::All {
                f.rule = RULE_FILE.into();
                f.artifact_type = TYPE_FILE.into();
                f.product = GENERIC_PRODUCT.into();
                if pl.ufdr {
                    f.rule = RULE_UFDR_FILE.into();
                    f.artifact_type = TYPE_UFDR_FILE.into();
                    f.product = UFDR_PRODUCT.into();
                }
                pl.files.push(f);
            }
        }
    }
    Ok(pl)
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
    fn begin(&mut self, art: &ArtifactRecord, base: i64) -> Result<Option<Replay>, AiExportError>;
    fn end(
        &mut self,
        art: &ArtifactRecord,
        base: i64,
        count: i64,
        entities: &[agentdfir_schema::Entity],
        relationships: &[agentdfir_schema::Relationship],
    ) -> Result<(), AiExportError>;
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

#[derive(Default)]
struct Pairer {
    held: Vec<agentdfir_schema::Event>,
    open: BTreeMap<String, usize>,
    calls: BTreeMap<String, String>,
}

impl Pairer {
    fn key(ev: &agentdfir_schema::Event) -> String {
        match ev.tool_call_id.as_deref() {
            Some(id) if !id.is_empty() => {
                format!("{}\0{id}", ev.session_id.as_deref().unwrap_or(""))
            }
            _ => String::new(),
        }
    }
    fn push(
        &mut self,
        mut ev: agentdfir_schema::Event,
        deliver: &mut dyn FnMut(agentdfir_schema::Event),
    ) {
        let key = Self::key(&ev);
        if !key.is_empty() && ev.event_type == agentdfir_schema::EVENT_TOOL_CALL {
            if !self.calls.contains_key(&key) && self.calls.len() < 4096 {
                self.calls.insert(key.clone(), ev.event_id.clone());
                self.open.insert(key, self.held.len());
            }
        } else if !key.is_empty() && ev.event_type == agentdfir_schema::EVENT_TOOL_RESULT {
            if let Some(id) = self.calls.remove(&key) {
                if ev.result_ref.is_none() {
                    ev.result_ref = Some(id);
                }
                if let Some(i) = self.open.remove(&key) {
                    let c = &mut self.held[i];
                    if c.result_ref.is_none() {
                        c.result_ref = Some(ev.event_id.clone());
                    }
                    if c.result_status.is_none() {
                        c.result_status = ev.result_status.clone();
                    }
                }
            }
        }
        if self.open.is_empty() && self.held.is_empty() {
            deliver(ev);
            return;
        }
        self.held.push(ev);
        if self.open.is_empty() || self.held.len() >= 1024 {
            self.flush(deliver);
        }
    }
    fn flush(&mut self, deliver: &mut dyn FnMut(agentdfir_schema::Event)) {
        for ev in self.held.drain(..) {
            deliver(ev);
        }
        self.open.clear();
    }
    fn end(&mut self, deliver: &mut dyn FnMut(agentdfir_schema::Event)) {
        self.flush(deliver);
        self.calls.clear();
    }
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
    pair: Pairer,
    art: ArtifactRecord,
    det: Detection,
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
            pair: Pairer::default(),
            art: ArtifactRecord::default(),
            det: Detection::default(),
        }
    }

    fn deliver(&mut self, ev: agentdfir_schema::Event) {
        if let Some(sink) = &mut self.sink {
            sink(ev);
        } else {
            self.res.events.push(ev);
        }
    }

    fn end_pair(&mut self) {
        let mut pair = std::mem::take(&mut self.pair);
        pair.end(&mut |e| self.deliver(e));
        self.pair = pair;
    }

    fn base(&mut self, session_id: &str) -> agentdfir_schema::Event {
        let mut ev = agentdfir_schema::Event {
            timestamp_source: Some(EVIDENCE_CLASS.into()),
            vendor: Some(self.det.vendor().to_string()),
            product: Some(self.det.product().to_string()),
            ..Default::default()
        };
        if !session_id.is_empty() {
            ev.session_id = Some(session_id.to_string());
            ev.agent_id = Some(format!("main:{session_id}"));
        }
        ev
    }

    fn emit(&mut self, mut ev: agentdfir_schema::Event) {
        ev.event_id = format!("evt-ax-{:06}", self.seq);
        ev.case_id = self.case_id.clone();
        ev.schema_version = SCHEMA_VERSION.into();
        ev.sequence = self.seq;
        ev.host = Some(self.host.clone());
        ev.user = Some(self.art.user.clone());
        ev.source_artifact = self.art.artifact_id.clone();
        ev.source_logical_path = Some(self.art.logical_path.clone());
        if ev.corroboration_state.is_empty() {
            ev.corroboration_state = STATE_UNKNOWN.into();
        }
        if let Some(sid) = ev.session_id.clone() {
            self.touch_session(&sid);
        }
        self.seq += 1;
        let is_tool_call = ev.event_type == agentdfir_schema::EVENT_TOOL_CALL;
        let tool = ev
            .tool
            .as_deref()
            .filter(|t| !t.is_empty())
            .map(str::to_string);
        let agent_id = ev.agent_id.clone().unwrap_or_default();
        let event_id = ev.event_id.clone();
        let corr = ev.corroboration_state.clone();
        let mut pair = std::mem::take(&mut self.pair);
        pair.push(ev, &mut |e| self.deliver(e));
        self.pair = pair;
        if is_tool_call {
            if let Some(tool) = tool {
                self.add_entity(agentdfir_schema::Entity {
                    entity_id: format!("tool:{tool}"),
                    kind: "tool".into(),
                    label: tool.to_string(),
                    ..Default::default()
                });
                self.add_rel(agentdfir_schema::Relationship {
                    from: format!("agent:{agent_id}"),
                    to: format!("tool:{tool}"),
                    type_: "invoked".into(),
                    derived_from: vec![event_id],
                    corroboration_state: corr,
                });
            }
        }
    }

    fn prompt(&mut self, mut ev: agentdfir_schema::Event, text: &str) {
        ev.event_type = EVENT_HUMAN_PROMPT.into();
        ev.actor_type = Some(ACTOR_HUMAN.into());
        ev.corroboration_state = STATE_REQUESTED.into();
        ev.summary = Some(trim(text, MAX_SUMMARY));
        self.emit(ev);
    }

    fn reply(&mut self, mut ev: agentdfir_schema::Event, text: &str) {
        ev.event_type = EVENT_MODEL_RESPONSE.into();
        ev.actor_type = Some(ACTOR_MODEL.into());
        ev.corroboration_state = STATE_REPORTED.into();
        ev.summary = Some(trim(text, MAX_SUMMARY));
        self.emit(ev);
    }

    fn tool_call(
        &mut self,
        mut ev: agentdfir_schema::Event,
        tool: &str,
        call_id: &str,
        detail: &str,
    ) {
        ev.event_type = EVENT_TOOL_CALL.into();
        ev.actor_type = Some(ACTOR_AGENT.into());
        ev.corroboration_state = STATE_OBSERVED.into();
        ev.tool = Some(trim(tool, 80));
        ev.tool_call_id = Some(call_id.to_string());
        ev.action = Some(ACTION_PROVIDER.into());
        ev.summary = Some(trim(detail, MAX_TOOL_SUMMARY));
        self.emit(ev);
    }

    fn tool_result(
        &mut self,
        mut ev: agentdfir_schema::Event,
        tool: &str,
        call_id: &str,
        detail: &str,
    ) {
        ev.event_type = EVENT_TOOL_RESULT.into();
        ev.actor_type = Some(ACTOR_AGENT.into());
        ev.corroboration_state = STATE_OBSERVED.into();
        ev.tool = Some(trim(tool, 80));
        ev.tool_call_id = Some(call_id.to_string());
        ev.summary = Some(trim(detail, MAX_TOOL_SUMMARY));
        self.emit(ev);
    }

    fn meta(&mut self, mut ev: agentdfir_schema::Event, result: &str, summary: &str) {
        ev.event_type = EVENT_SESSION_META.into();
        ev.actor_type = Some(ACTOR_SYSTEM.into());
        ev.corroboration_state = STATE_OBSERVED.into();
        if !result.is_empty() {
            ev.result = Some(result.to_string());
        }
        ev.summary = Some(trim(summary, MAX_SUMMARY));
        self.emit(ev);
    }

    fn gap(&mut self, session_id: &str, off: i64, line: i64, ptr: &str, why: &str) {
        let mut ev = self.base(session_id);
        ev.event_type = EVENT_TRACE_GAP.into();
        ev.actor_type = Some(ACTOR_SYSTEM.into());
        ev.corroboration_state = STATE_OBSERVED.into();
        ev.result = Some(RESULT_UNPARSED.into());
        ev.summary = Some(trim(why, 400));
        ev.source_offset = off;
        ev.source_line = line;
        if !ptr.is_empty() {
            ev.source_json_path = Some(ptr.to_string());
        }
        self.emit(ev);
    }

    fn unsupported(&mut self, d: &Detection) {
        let mut ev = self.base("");
        ev.event_type = EVENT_TRACE_GAP.into();
        ev.actor_type = Some(ACTOR_SYSTEM.into());
        ev.corroboration_state = STATE_OBSERVED.into();
        ev.result = Some(RESULT_UNSUPPORTED.into());
        let mut why = format!(
            "UNSUPPORTED {} ({}): {}",
            self.art.logical_path,
            d.service,
            d.reason.as_deref().unwrap_or("")
        );
        if !d.missing.is_empty() {
            why = format!("{why}; expected keys missing: {}", d.missing.join(", "));
        }
        ev.summary = Some(trim(&why, 600));
        ev.source_offset = 0;
        ev.source_line = 1;
        self.emit(ev);
    }

    fn attachment(&mut self, mut ev: agentdfir_schema::Event, name: &str, id: &str, kind: &str) {
        let mut s = if name.is_empty() {
            "attachment".to_string()
        } else {
            format!("attachment: {name}")
        };
        if !id.is_empty() {
            s = format!("{s} (id {id})");
        }
        if !kind.is_empty() {
            s = format!("{s} [{kind}]");
        }
        ev.model = None;
        ev.input_modality = Some(attachment_modality(kind, name).to_string());
        self.meta(ev, RESULT_ATTACHMENT, &s);
    }

    fn touch_session(&mut self, session_id: &str) {
        self.add_entity(agentdfir_schema::Entity {
            entity_id: format!("session:{session_id}"),
            kind: "session".into(),
            label: session_id.to_string(),
            product: Some(self.det.product().to_string()),
            ..Default::default()
        });
        self.add_entity(agentdfir_schema::Entity {
            entity_id: format!("agent:main:{session_id}"),
            kind: "agent".into(),
            label: format!("main:{session_id}"),
            product: Some(self.det.product().to_string()),
            ..Default::default()
        });
        self.add_rel(agentdfir_schema::Relationship {
            from: format!("agent:main:{session_id}"),
            to: format!("session:{session_id}"),
            type_: "belongs_to".into(),
            corroboration_state: STATE_OBSERVED.into(),
            ..Default::default()
        });
    }

    fn describe_session(&mut self, session_id: &str, attrs: &[(String, String)]) {
        if session_id.is_empty() {
            return;
        }
        let mut a: BTreeMap<String, String> = BTreeMap::new();
        a.insert("evidence_class".into(), EVIDENCE_CLASS.into());
        a.insert("service".into(), self.det.service.clone());
        a.insert(
            "schema_variant".into(),
            self.det.variant.clone().unwrap_or_default(),
        );
        for (k, v) in attrs {
            if !v.is_empty() {
                a.insert(k.clone(), trim(v, 200));
            }
        }
        let label = a
            .get("title")
            .cloned()
            .unwrap_or_else(|| session_id.to_string());
        self.add_entity(agentdfir_schema::Entity {
            entity_id: format!("session:{session_id}"),
            kind: "session".into(),
            label,
            product: Some(self.det.product().to_string()),
            attributes: a,
        });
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

    fn parse_artifact(&mut self, store: &Store, art: &ArtifactRecord) -> Result<(), AiExportError> {
        self.art = art.clone();
        let data = store.read_all(&art.artifact_id, 0)?;
        let head: &[u8] = &data[..data.len().min(SNIFF_BYTES)];
        let det = sniff(head, &art.logical_path).unwrap_or(Detection {
            service: UNKNOWN_SERVICE.into(),
            kind: KIND_UNSUPPORTED.into(),
            reason: Some("structure not recognized as an AI-service export file".into()),
            ..Default::default()
        });
        self.det = det.clone();
        if det.kind == KIND_UNSUPPORTED {
            self.unsupported(&det);
            return Ok(());
        }
        match det.kind.as_str() {
            KIND_CONVERSATIONS => match det.service.as_str() {
                SERVICE_CHATGPT | SERVICE_DEEPSEEK => self.parse_mapping_conversations(&data),
                SERVICE_CLAUDE_AI => self.parse_claude_conversations(&data),
                _ => self.unsupported(&det),
            },
            KIND_PROJECTS => self.parse_claude_projects(&data),
            KIND_ACCOUNT => self.parse_account(&data),
            KIND_FEEDBACK => self.parse_feedback(&data),
            KIND_SHARED => self.parse_shared(&data),
            KIND_ACTIVITY => self.parse_gemini_activity(&data),
            KIND_ACTIVITY_HTML => {
                self.unsupported(&Detection {
                    service: SERVICE_GEMINI.into(),
                    kind: KIND_UNSUPPORTED.into(),
                    reason: Some(
                        "Takeout My Activity exported as HTML only; request the export again with the JSON format to have prompts and responses parsed"
                            .into(),
                    ),
                    ..Default::default()
                });
            }
            _ => self.unsupported(&det),
        }
        Ok(())
    }

    // ---- mapping-tree conversations (ChatGPT / DeepSeek) ----

    fn parse_mapping_conversations(&mut self, data: &[u8]) {
        let Ok(arr) = serde_json::from_slice::<Vec<Value>>(data) else {
            self.gap("", 0, 1, "", "conversations array: not a JSON array");
            return;
        };
        let spans = array_element_spans(data);
        for (idx, conv) in arr.iter().enumerate() {
            let (off, line) = spans.get(idx).copied().unwrap_or((0, 1));
            self.mapping_conversation(conv, idx, off, line);
        }
    }

    fn mapping_conversation(&mut self, conv: &Value, idx: usize, off: i64, line: i64) {
        let sid = conv
            .get("conversation_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                conv.get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}-conv-{idx}", short_id(&self.art.artifact_id)));
        let title = conv.get("title").and_then(Value::as_str).unwrap_or("");
        let default_model = conv
            .get("default_model_slug")
            .and_then(Value::as_str)
            .unwrap_or("");
        let current = conv
            .get("current_node")
            .and_then(Value::as_str)
            .unwrap_or("");
        let Some(mapping) = conv.get("mapping").and_then(Value::as_object) else {
            self.gap(
                &sid,
                off,
                line,
                &pointer(idx),
                "conversation has no mapping",
            );
            return;
        };
        // Preserve document order for roots; serde_json preserves order
        // only with preserve_order, so fall back to BTreeMap order.
        let mut nodes: BTreeMap<String, Value> = BTreeMap::new();
        for (id, node) in mapping {
            nodes.insert(id.clone(), node.clone());
        }
        let mut active: HashSet<String> = HashSet::new();
        let mut has_current = false;
        if !current.is_empty() {
            if let Some(mut cur) = nodes.get(current).cloned() {
                has_current = true;
                for _ in 0..=nodes.len() {
                    if !active.insert(
                        cur.get("id")
                            .and_then(Value::as_str)
                            .unwrap_or(current)
                            .to_string(),
                    ) {
                        break;
                    }
                    let Some(parent) = cur.get("parent").and_then(Value::as_str) else {
                        break;
                    };
                    if parent.is_empty() {
                        break;
                    }
                    match nodes.get(parent).cloned() {
                        Some(n) => cur = n,
                        None => break,
                    }
                }
            }
        }
        let mut attrs: Vec<(String, String)> = vec![
            ("title".into(), title.to_string()),
            ("conversation_id".into(), sid.clone()),
            ("default_model".into(), default_model.to_string()),
            ("current_node".into(), current.to_string()),
            ("nodes".into(), nodes.len().to_string()),
        ];
        if let Some(g) = conv
            .get("gizmo_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            attrs.push(("gizmo_id".into(), g.to_string()));
        }
        self.describe_session(&sid, &attrs);
        let mut head = self.base(&sid);
        head.result = Some("export:conversation".into());
        head.source_offset = off;
        head.source_line = line;
        head.source_json_path = Some(pointer(idx));
        if let Some(f) = conv.get("create_time").and_then(Value::as_f64) {
            epoch_time(&mut head, "create_time", f);
        } else if let Some(s) = conv
            .get("inserted_at")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            iso_time(&mut head, "inserted_at", s);
        }
        let branch_note = if has_current {
            "active branch from current_node"
        } else {
            "export does not name the current branch"
        };
        self.meta(
            head,
            "export:conversation",
            &format!(
                "conversation {title:?} ({} nodes; {branch_note})",
                nodes.len()
            ),
        );
        // Depth-first from every root, children in export order.
        let mut visited: HashSet<String> = HashSet::new();
        let mut stack: Vec<(String, bool)> = Vec::new();
        for (id, node) in nodes.iter().rev() {
            let is_root = node
                .get("parent")
                .and_then(Value::as_str)
                .is_none_or(|p| p.is_empty() || !nodes.contains_key(p));
            if is_root {
                stack.push((id.clone(), false));
            }
        }
        while let Some((id, past_fork)) = stack.pop() {
            let Some(node) = nodes.get(&id).cloned() else {
                continue;
            };
            if !visited.insert(id.clone()) {
                continue;
            }
            let result = if has_current && !active.contains(&id) {
                RESULT_ALTERNATE
            } else if !has_current && past_fork {
                RESULT_UNRESOLVED
            } else {
                RESULT_ACTIVE
            };
            let ptr = format!("{}/mapping/{id}", pointer(idx));
            self.tree_message(&sid, default_model, &node, result, &ptr, off, line);
            let fork = past_fork
                || node
                    .get("children")
                    .and_then(Value::as_array)
                    .is_some_and(|c| c.len() > 1);
            if let Some(children) = node.get("children").and_then(Value::as_array) {
                for child in children.iter().rev() {
                    if let Some(cid) = child.as_str() {
                        stack.push((cid.to_string(), fork));
                    }
                }
            }
        }
        let unreached = nodes.len() - visited.len();
        if unreached > 0 {
            self.gap(
                &sid,
                off,
                line,
                &format!("{}/mapping", pointer(idx)),
                &format!("{unreached} mapping node(s) unreachable from a root (parent cycle or dangling reference); preserved unparsed"),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn tree_message(
        &mut self,
        sid: &str,
        default_model: &str,
        node: &Value,
        result: &str,
        ptr: &str,
        off: i64,
        line: i64,
    ) {
        let Some(msg) = node.get("message") else {
            return;
        };
        if msg.is_null() {
            return; // structural root
        }
        let mut ev = self.base(sid);
        ev.result = Some(result.to_string());
        ev.source_offset = off;
        ev.source_line = line;
        ev.source_json_path = Some(format!("{ptr}/message"));
        if let Some(f) = msg.get("create_time").and_then(Value::as_f64) {
            epoch_time(&mut ev, "create_time", f);
        } else if let Some(s) = msg
            .get("inserted_at")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            iso_time(&mut ev, "inserted_at", s);
        } else if let Some(f) = msg.get("inserted_at").and_then(Value::as_f64) {
            epoch_time(&mut ev, "inserted_at", f);
        }
        if msg.get("fragments").is_some_and(|f| !f.is_null()) {
            self.deepseek_message(ev, msg, ptr, off, line);
            return;
        }
        let role = msg
            .get("author")
            .and_then(|a| a.get("role"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let name = msg
            .get("author")
            .and_then(|a| a.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let meta = msg.get("metadata");
        let model_slug = meta
            .and_then(|m| m.get("model_slug"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let hidden = meta
            .and_then(|m| m.get("is_visually_hidden_from_conversation"))
            .and_then(Value::as_bool)
            == Some(true);
        let recipient = msg.get("recipient").and_then(Value::as_str).unwrap_or("");
        let (text, kind) = gpt_content(msg.get("content"));
        match role {
            "user" => {
                if !text.is_empty() {
                    self.prompt(ev, &text);
                } else {
                    self.meta(ev, result, &format!("empty user message ({kind})"));
                }
            }
            "assistant" => {
                if !model_slug.is_empty() {
                    ev.model = Some(model_slug.to_string());
                } else if let Some(m) = msg.get("model").and_then(Value::as_str) {
                    ev.model = Some(m.to_string());
                }
                if !recipient.is_empty() && recipient != "all" {
                    let bytes = text.as_bytes().to_vec();
                    agentdfir_toolargs::apply(&mut ev, &bytes);
                    self.tool_call(
                        ev,
                        recipient,
                        msg.get("id").and_then(Value::as_str).unwrap_or(""),
                        &text,
                    );
                } else if !text.is_empty() {
                    let t = if kind == "thoughts" || kind == "reasoning_recap" {
                        format!("[reasoning] {text}")
                    } else {
                        text
                    };
                    self.reply(ev, &t);
                } else {
                    self.meta(ev, result, &format!("empty assistant message ({kind})"));
                }
            }
            "tool" => {
                ev.model = None;
                ev.result_digest = Some(agentdfir_toolargs::digest_string(&text));
                self.tool_result(ev, name, "", &text);
            }
            "system" => {
                let mut s = "system message".to_string();
                if kind == "user_editable_context" {
                    s = "custom instructions (user_editable_context)".into();
                }
                if hidden {
                    s = format!("{s}, hidden from the conversation view");
                }
                if !text.is_empty() {
                    s = format!("{s}: {text}");
                }
                self.meta(ev, result, &s);
            }
            _ => {
                self.meta(
                    ev,
                    result,
                    &format!("message from role {:?}: {text}", trim(role, 30)),
                );
            }
        }
        let _ = default_model;
        // Attachments from metadata.attachments.
        if let Some(atts) = meta
            .and_then(|m| m.get("attachments"))
            .and_then(Value::as_array)
        {
            for a in atts.iter().take(MAX_ATTACHMENTS) {
                let id = a.get("id").and_then(Value::as_str).unwrap_or("");
                let name = a.get("name").and_then(Value::as_str).unwrap_or("");
                let mime = a.get("mime_type").and_then(Value::as_str).unwrap_or("");
                let b = self.base(sid);
                self.attachment(b, name, id, mime);
            }
        }
    }

    fn deepseek_message(
        &mut self,
        mut ev: agentdfir_schema::Event,
        msg: &Value,
        ptr: &str,
        off: i64,
        line: i64,
    ) {
        if let Some(m) = msg.get("model").and_then(Value::as_str) {
            ev.model = Some(m.to_string());
        }
        let Some(frags) = msg.get("fragments").and_then(Value::as_array) else {
            self.gap(
                ev.session_id.as_deref().unwrap_or(""),
                off,
                line,
                &format!("{ptr}/message/fragments"),
                "fragments is not an array",
            );
            return;
        };
        for (i, f) in frags.iter().take(MAX_BLOCKS).enumerate() {
            let mut fe = ev.clone();
            fe.source_json_path = Some(format!("{ptr}/message/fragments/{i}"));
            let ty = f.get("type").and_then(Value::as_str).unwrap_or("");
            let content = f.get("content").and_then(Value::as_str).unwrap_or("");
            match ty.to_ascii_uppercase().as_str() {
                "REQUEST" => {
                    fe.model = None;
                    self.prompt(fe, content);
                }
                "RESPONSE" => self.reply(fe, content),
                "THINK" => self.reply(fe, &format!("[reasoning] {content}")),
                "SEARCH" => {
                    let mut detail = content.to_string();
                    if let Some(results) = f.get("results").and_then(Value::as_array) {
                        let hits: Vec<String> = results
                            .iter()
                            .take(20)
                            .map(|r| {
                                format!(
                                    "{} {}",
                                    r.get("title").and_then(Value::as_str).unwrap_or(""),
                                    r.get("url").and_then(Value::as_str).unwrap_or("")
                                )
                                .trim()
                                .to_string()
                            })
                            .collect();
                        if !hits.is_empty() {
                            detail = format!("{} results: {}", detail.trim(), hits.join("; "));
                        }
                    }
                    self.tool_call(fe, "search", "", &detail);
                }
                _ => self.meta(
                    fe,
                    ev.result.as_deref().unwrap_or(RESULT_ACTIVE),
                    &format!("fragment {}: {content}", trim(ty, 30)),
                ),
            }
        }
        if let Some(files) = msg.get("files").and_then(Value::as_array) {
            for f in files.iter().take(MAX_ATTACHMENTS) {
                let name = f
                    .get("file_name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .or_else(|| f.get("name").and_then(Value::as_str))
                    .unwrap_or("");
                let id = f.get("id").and_then(Value::as_str).unwrap_or("");
                let b = self.base(ev.session_id.as_deref().unwrap_or(""));
                self.attachment(b, name, id, "");
            }
        }
    }

    // ---- Claude.ai conversations ----

    fn parse_claude_conversations(&mut self, data: &[u8]) {
        let Ok(arr) = serde_json::from_slice::<Vec<Value>>(data) else {
            self.gap("", 0, 1, "", "conversations array: not a JSON array");
            return;
        };
        let spans = array_element_spans(data);
        for (idx, conv) in arr.iter().enumerate() {
            let (off, line) = spans.get(idx).copied().unwrap_or((0, 1));
            self.claude_conversation(conv, idx, off, line);
        }
    }

    fn claude_conversation(&mut self, conv: &Value, idx: usize, off: i64, line: i64) {
        let sid = conv
            .get("uuid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                conv.get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}-conv-{idx}", short_id(&self.art.artifact_id)));
        let title = conv.get("name").and_then(Value::as_str).unwrap_or("");
        let mut attrs: Vec<(String, String)> = vec![
            ("title".into(), title.to_string()),
            ("conversation_id".into(), sid.clone()),
            (
                "summary".into(),
                conv.get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
            (
                "project_uuid".into(),
                conv.get("project_uuid")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
        ];
        attrs.retain(|(_, v)| !v.is_empty());
        self.describe_session(&sid, &attrs);
        let mut head = self.base(&sid);
        head.source_offset = off;
        head.source_line = line;
        head.source_json_path = Some(pointer(idx));
        if let Some(s) = conv.get("created_at").and_then(Value::as_str) {
            iso_time(&mut head, "created_at", s);
        }
        let Some(msgs) = conv.get("chat_messages").and_then(Value::as_array) else {
            self.gap(
                &sid,
                off,
                line,
                &pointer(idx),
                "conversation has no chat_messages",
            );
            return;
        };
        self.meta(
            head,
            "export:conversation",
            &format!("conversation {title:?} ({} messages)", msgs.len()),
        );
        for (mi, m) in msgs.iter().take(MAX_MESSAGES).enumerate() {
            let ptr = format!("{}/chat_messages/{mi}", pointer(idx));
            let mut ev = self.base(&sid);
            ev.result = Some(RESULT_ACTIVE.into());
            ev.source_offset = off;
            ev.source_line = line;
            ev.source_json_path = Some(ptr.clone());
            if let Some(s) = m.get("created_at").and_then(Value::as_str) {
                iso_time(&mut ev, "created_at", s);
            }
            let human = matches!(
                m.get("sender").and_then(Value::as_str),
                Some("human") | Some("user")
            );
            let mut emitted = false;
            if let Some(content) = m.get("content").and_then(Value::as_array) {
                for (bi, b) in content.iter().take(MAX_BLOCKS).enumerate() {
                    let mut be = ev.clone();
                    be.source_json_path = Some(format!("{ptr}/content/{bi}"));
                    if let Some(s) = b.get("start_timestamp").and_then(Value::as_str) {
                        iso_time(&mut be, "start_timestamp", s);
                    }
                    match b.get("type").and_then(Value::as_str).unwrap_or("") {
                        "text" => {
                            if let Some(t) = b
                                .get("text")
                                .and_then(Value::as_str)
                                .filter(|t| !t.is_empty())
                            {
                                if human {
                                    self.prompt(be, t);
                                } else {
                                    self.reply(be, t);
                                }
                                emitted = true;
                            }
                        }
                        "thinking" => {
                            let t = b.get("thinking").and_then(Value::as_str).unwrap_or("");
                            self.reply(be, &format!("[reasoning] {t}"));
                            emitted = true;
                        }
                        "tool_use" => {
                            if let Some(input) = b.get("input") {
                                let bytes = serde_json::to_vec(input).unwrap_or_default();
                                agentdfir_toolargs::apply(&mut be, &bytes);
                                self.tool_call(
                                    be,
                                    b.get("name").and_then(Value::as_str).unwrap_or(""),
                                    b.get("id").and_then(Value::as_str).unwrap_or(""),
                                    &compact_json(input),
                                );
                            } else {
                                self.tool_call(
                                    be,
                                    b.get("name").and_then(Value::as_str).unwrap_or(""),
                                    b.get("id").and_then(Value::as_str).unwrap_or(""),
                                    "",
                                );
                            }
                            emitted = true;
                        }
                        "tool_result" => {
                            let mut be2 = be;
                            if let Some(c) = b.get("content") {
                                be2.result_digest = Some(agentdfir_toolargs::digest(
                                    &serde_json::to_vec(c).unwrap_or_default(),
                                ));
                            }
                            be2.result_status = Some(
                                if b.get("is_error").and_then(Value::as_bool) == Some(true) {
                                    "error".into()
                                } else {
                                    "ok".into()
                                },
                            );
                            self.tool_result(
                                be2,
                                b.get("name").and_then(Value::as_str).unwrap_or(""),
                                b.get("tool_use_id").and_then(Value::as_str).unwrap_or(""),
                                &block_text(b.get("content")),
                            );
                            emitted = true;
                        }
                        other => {
                            self.meta(
                                be,
                                RESULT_ACTIVE,
                                &format!("content block {}", trim(other, 40)),
                            );
                            emitted = true;
                        }
                    }
                }
            }
            if !emitted {
                let text = m.get("text").and_then(Value::as_str).unwrap_or("");
                if text.is_empty() {
                    self.meta(
                        ev,
                        RESULT_ACTIVE,
                        &format!(
                            "empty {} message",
                            trim(m.get("sender").and_then(Value::as_str).unwrap_or(""), 20)
                        ),
                    );
                } else if human {
                    self.prompt(ev, text);
                } else {
                    self.reply(ev, text);
                }
            }
            if let Some(atts) = m.get("attachments").and_then(Value::as_array) {
                for a in atts.iter().take(MAX_ATTACHMENTS) {
                    let b = self.base(&sid);
                    self.attachment(
                        b,
                        a.get("file_name").and_then(Value::as_str).unwrap_or(""),
                        "",
                        a.get("file_type").and_then(Value::as_str).unwrap_or(""),
                    );
                }
            }
            if let Some(files) = m.get("files").and_then(Value::as_array) {
                for f in files.iter().take(MAX_ATTACHMENTS) {
                    let id = f
                        .get("file_uuid")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .or_else(|| f.get("uuid").and_then(Value::as_str))
                        .unwrap_or("");
                    let b = self.base(&sid);
                    self.attachment(
                        b,
                        f.get("file_name").and_then(Value::as_str).unwrap_or(""),
                        id,
                        "file",
                    );
                }
            }
        }
    }

    fn parse_claude_projects(&mut self, data: &[u8]) {
        let Ok(arr) = serde_json::from_slice::<Vec<Value>>(data) else {
            self.gap("", 0, 1, "", "projects array: not a JSON array");
            return;
        };
        for (idx, pr) in arr.iter().enumerate() {
            let sid = pr
                .get("uuid")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{}-project-{idx}", short_id(&self.art.artifact_id)));
            let name = pr.get("name").and_then(Value::as_str).unwrap_or("");
            let mut ev = self.base(&sid);
            ev.result = Some("export:project".into());
            ev.source_offset = 0;
            ev.source_line = (idx + 1) as i64;
            ev.source_json_path = Some(pointer(idx));
            if let Some(s) = pr.get("created_at").and_then(Value::as_str) {
                iso_time(&mut ev, "created_at", s);
            }
            let docs = pr.get("docs").and_then(Value::as_array).map_or(0, Vec::len);
            self.meta(
                ev,
                "export:project",
                &format!(
                    "project {name:?} ({docs} knowledge document(s) preserved in the sealed file)"
                ),
            );
        }
    }

    fn parse_account(&mut self, data: &[u8]) {
        let Ok(v) = serde_json::from_slice::<Value>(data) else {
            self.gap("", 0, 1, "", "account is not a JSON document");
            return;
        };
        let sid = v
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                v.get("uuid")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}-account", short_id(&self.art.artifact_id)));
        let mut ev = self.base(&sid);
        ev.result = Some("export:account".into());
        let email = v.get("email").and_then(Value::as_str).unwrap_or("");
        let name = v.get("full_name").and_then(Value::as_str).unwrap_or("");
        let summary = if !email.is_empty() || !name.is_empty() {
            format!("account {name} <{email}>")
        } else {
            "account record".to_string()
        };
        self.meta(ev, "export:account", &summary);
    }

    fn parse_feedback(&mut self, data: &[u8]) {
        let Ok(arr) = serde_json::from_slice::<Vec<Value>>(data) else {
            self.gap("", 0, 1, "", "feedback array: not a JSON array");
            return;
        };
        for (idx, f) in arr.iter().enumerate() {
            let sid = f
                .get("conversation_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{}-feedback-{idx}", short_id(&self.art.artifact_id)));
            let mut ev = self.base(&sid);
            ev.result = Some("export:feedback".into());
            ev.source_offset = 0;
            ev.source_line = (idx + 1) as i64;
            ev.source_json_path = Some(pointer(idx));
            if let Some(t) = f.get("created_at").and_then(Value::as_str) {
                iso_time(&mut ev, "created_at", t);
            }
            let rating = f.get("rating").and_then(Value::as_i64).unwrap_or(0);
            self.meta(
                ev,
                "export:feedback",
                &format!("feedback rating={rating} for conversation {sid}"),
            );
        }
    }

    fn parse_shared(&mut self, data: &[u8]) {
        let Ok(arr) = serde_json::from_slice::<Vec<Value>>(data) else {
            self.gap("", 0, 1, "", "shared array: not a JSON array");
            return;
        };
        for (idx, s) in arr.iter().enumerate() {
            let sid = s
                .get("conversation_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{}-shared-{idx}", short_id(&self.art.artifact_id)));
            let mut ev = self.base(&sid);
            ev.result = Some("export:shared".into());
            ev.source_offset = 0;
            ev.source_line = (idx + 1) as i64;
            ev.source_json_path = Some(pointer(idx));
            let anon = s
                .get("is_anonymous")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            self.meta(
                ev,
                "export:shared",
                &format!("shared conversation {sid} (anonymous={anon})"),
            );
        }
    }

    fn parse_gemini_activity(&mut self, data: &[u8]) {
        let Ok(arr) = serde_json::from_slice::<Vec<Value>>(data) else {
            self.gap("", 0, 1, "", "activity array: not a JSON array");
            return;
        };
        let sid = format!("gemini-activity-{}", short_id(&self.art.artifact_id));
        self.describe_session(
            &sid,
            &[(
                "title".into(),
                format!("Gemini Apps activity ({})", self.art.logical_path),
            )],
        );
        let spans = array_element_spans(data);
        for (idx, a) in arr.iter().enumerate() {
            let (off, line) = spans.get(idx).copied().unwrap_or((0, 1));
            let mut ev = self.base(&sid);
            ev.result = Some(RESULT_ACTIVE.into());
            ev.source_offset = off;
            ev.source_line = line;
            ev.source_json_path = Some(pointer(idx));
            if let Some(t) = a.get("time").and_then(Value::as_str) {
                iso_time(&mut ev, "time", t);
            }
            let title = a.get("title").and_then(Value::as_str).unwrap_or("");
            if let Some(prompt) = title.strip_prefix("Prompted ") {
                self.prompt(ev, prompt);
                if let Some(items) = a.get("safeHtmlItem").and_then(Value::as_array) {
                    for (i, item) in items.iter().take(MAX_BLOCKS).enumerate() {
                        let mut re = self.base(&sid);
                        re.result = Some(RESULT_ACTIVE.into());
                        re.source_offset = off;
                        re.source_line = line;
                        re.source_json_path =
                            Some(format!("{}/safeHtmlItem/{i}/html", pointer(idx)));
                        if let Some(html) = item.get("html").and_then(Value::as_str) {
                            let t = html_text(html);
                            if !t.is_empty() {
                                self.reply(re, &t);
                            }
                        }
                    }
                }
            } else {
                self.meta(ev, RESULT_ACTIVE, &format!("activity: {title}"));
            }
            if let Some(files) = a.get("attachedFiles").and_then(Value::as_array) {
                for f in files.iter().take(MAX_ATTACHMENTS) {
                    let name = f
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| compact_json(f));
                    let b = self.base(&sid);
                    self.attachment(b, &name, "", "attached file");
                }
            }
            if let Some(img) = a
                .get("imageFile")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let b = self.base(&sid);
                self.attachment(b, img, "", "image");
            }
        }
    }
}

// ---- helpers ----

fn epoch_time(ev: &mut agentdfir_schema::Event, field: &str, v: f64) {
    if v <= 0.0 || v > 1e11 {
        return;
    }
    let sec = v.trunc() as i64;
    let usec = ((v - sec as f64) * 1e6).round() as i64;
    let (sec, usec) = if usec >= 1_000_000 {
        (sec + 1, usec - 1_000_000)
    } else {
        (sec, usec)
    };
    ev.timestamp = Some(format_epoch(sec, (usec as u32) * 1000));
    ev.timestamp_source = Some(format!("{EVIDENCE_CLASS}:{field}={}", trim_float(v)));
}

fn iso_time(ev: &mut agentdfir_schema::Event, field: &str, v: &str) {
    let v = v.trim();
    if v.is_empty() {
        return;
    }
    if let Some((epoch, nanos)) = parse_iso_to_epoch(v) {
        ev.timestamp = Some(format_epoch(epoch, nanos));
        ev.timestamp_source = Some(format!("{EVIDENCE_CLASS}:{field}={}", trim(v, 40)));
    } else {
        ev.timestamp_source = Some(format!(
            "{EVIDENCE_CLASS}:{field}={} (unparsed)",
            trim(v, 40)
        ));
    }
}

fn short_id(id: &str) -> String {
    id.chars().take(12).collect()
}

fn pointer(idx: usize) -> String {
    format!("/{idx}")
}

fn compact_json(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

fn block_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|i| i.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn gpt_content(content: Option<&Value>) -> (String, String) {
    let Some(content) = content else {
        return (String::new(), String::new());
    };
    if let Some(s) = content.as_str() {
        return (s.to_string(), "string".into());
    }
    let Some(obj) = content.as_object() else {
        return (String::new(), String::new());
    };
    let kind = obj
        .get("content_type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut b: Vec<String> = Vec::new();
    let mut add = |s: &str| {
        let t = s.trim();
        if !t.is_empty() {
            b.push(t.to_string());
        }
    };
    if let Some(parts) = obj.get("parts").and_then(Value::as_array) {
        for part in parts.iter().take(MAX_BLOCKS) {
            if let Some(s) = part.as_str() {
                add(s);
            } else if let Some(p) = part.as_object() {
                if let Some(t) = p.get("text").and_then(Value::as_str) {
                    add(t);
                }
            }
        }
    }
    if let Some(s) = obj.get("text").and_then(Value::as_str) {
        add(s);
    }
    if let Some(s) = obj.get("result").and_then(Value::as_str) {
        add(s);
    }
    if let Some(s) = obj.get("summary").and_then(Value::as_str) {
        add(s);
    }
    if let Some(s) = obj.get("content").and_then(Value::as_str) {
        add(s);
    }
    if let Some(s) = obj.get("user_profile").and_then(Value::as_str) {
        add(s);
    }
    if let Some(s) = obj.get("user_instructions").and_then(Value::as_str) {
        add(s);
    }
    if let Some(thoughts) = obj.get("thoughts").and_then(Value::as_array) {
        for t in thoughts {
            if let Some(s) = t.get("summary").and_then(Value::as_str) {
                add(s);
            }
            if let Some(s) = t.get("content").and_then(Value::as_str) {
                add(s);
            }
        }
    }
    (b.join("\n"), kind)
}

fn attachment_modality(kind: &str, name: &str) -> &'static str {
    let k = kind.to_lowercase();
    if k == "project document" {
        return "";
    }
    let mut k = k;
    if k.is_empty() || k == "file" || k == "attached file" {
        let ext = Path::new(name)
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
            .unwrap_or_default();
        k = match ext.as_str() {
            ".png" | ".jpg" | ".jpeg" | ".gif" | ".webp" | ".heic" | ".bmp" => "image".into(),
            ".mp3" | ".wav" | ".m4a" | ".ogg" | ".flac" | ".webm" => "audio".into(),
            _ => k,
        };
    }
    if k.starts_with("image") {
        "image"
    } else if k.starts_with("audio") {
        "audio"
    } else if k.starts_with("video") {
        ""
    } else {
        "document"
    }
}

fn html_text(s: &str) -> String {
    let mut t = s
        .replace("<br>", "\n")
        .replace("<br/>", "\n")
        .replace("</p>", "\n")
        .replace("</li>", "\n");
    // Strip tags.
    let mut out = String::new();
    let mut in_tag = false;
    for ch in t.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    t = out;
    // Unescape the common entities.
    t = t
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ");
    t.trim().to_string()
}

/// Returns `(offset, line)` of each element of a top-level JSON array,
/// falling back to `(0, 1)` when an element cannot be placed.
pub fn array_element_spans(data: &[u8]) -> Vec<(i64, i64)> {
    let mut spans = Vec::new();
    let Some(start) = data.iter().position(|&b| b == b'[') else {
        return spans;
    };
    let mut i = start + 1;
    loop {
        while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\r' | b'\n' | b',') {
            i += 1;
        }
        if i >= data.len() || data[i] == b']' {
            break;
        }
        let elem_start = i;
        let mut depth = 0i32;
        let mut in_str = false;
        let mut esc = false;
        while i < data.len() {
            let c = data[i];
            if in_str {
                match c {
                    b'\\' if !esc => esc = true,
                    b'"' if !esc => in_str = false,
                    _ => esc = false,
                }
            } else {
                match c {
                    b'"' => in_str = true,
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        let line = data[..elem_start].iter().filter(|&&b| b == b'\n').count() as i64 + 1;
        spans.push((elem_start as i64, line));
    }
    spans
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

fn parse_with(
    pkg_dir: &Path,
    sink: Option<Box<dyn FnMut(agentdfir_schema::Event)>>,
    mut cache: Option<&mut dyn Cache>,
) -> Result<Normalized, AiExportError> {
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
        p.end_pair();
        if let Some(cache) = cache.as_deref_mut() {
            let rec = p.rec.take().unwrap_or_default();
            cache.end(&a, base, p.seq - base, &rec.entities, &rec.relationships)?;
        }
    }
    p.finish_entities();
    Ok(p.res)
}

/// Parses every export artifact in a sealed package.
pub fn parse_package(pkg_dir: &Path) -> Result<Normalized, AiExportError> {
    parse_with(pkg_dir, None, None)
}

/// Parses and emits every event to `sink` instead of accumulating them,
/// returning only entities/relationships.
pub fn stream_package(
    pkg_dir: &Path,
    sink: Box<dyn FnMut(agentdfir_schema::Event)>,
) -> Result<Normalized, AiExportError> {
    parse_with(pkg_dir, Some(sink), None)
}

/// [`stream_package`] with an overlay cache.
pub fn stream_package_cached(
    pkg_dir: &Path,
    sink: Box<dyn FnMut(agentdfir_schema::Event)>,
    cache: &mut dyn Cache,
) -> Result<Normalized, AiExportError> {
    parse_with(pkg_dir, Some(sink), Some(cache))
}

/// Whether an artifact is one this parser reads.
pub fn parses(a: &ArtifactRecord) -> bool {
    a.status == STATUS_OK
        && (a.collector_rule == RULE_CONVERSATIONS || a.collector_rule == RULE_METADATA)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_chatgpt_mapping_tree() {
        let head = br#"[{"title":"t","create_time":1700000000,"current_node":"n1","mapping":{"n1":{"id":"n1","message":{"author":{"role":"user"},"create_time":1700000000,"content":{"parts":["hi"]}}}}}]"#;
        let d = sniff(head, "conversations.json").expect("detected");
        assert_eq!(d.service, SERVICE_CHATGPT);
        assert_eq!(d.kind, KIND_CONVERSATIONS);
        assert_eq!(d.variant.as_deref(), Some("mapping-tree"));
        assert_eq!(d.product(), "chatgpt");
        assert_eq!(d.vendor(), "openai");
        assert_eq!(d.to_string(), "chatgpt/conversations/mapping-tree");
    }

    #[test]
    fn sniff_claude_and_account() {
        let claude =
            br#"[{"uuid":"u1","name":"n","chat_messages":[{"sender":"human","text":"hi"}]}]"#;
        let d = sniff(claude, "conversations.json").unwrap();
        assert_eq!(d.service, SERVICE_CLAUDE_AI);
        assert_eq!(d.variant.as_deref(), Some("text-only"));
        let user = br#"{"id":"1","email":"a@b.c","chatgpt_plus_user":true}"#;
        let d = sniff(user, "user.json").unwrap();
        assert_eq!(d.kind, KIND_ACCOUNT);
        assert_eq!(d.variant.as_deref(), Some("user-object"));
    }

    #[test]
    fn sniff_unsupported_named_file() {
        let d = sniff(br#"[{"foo":1}]"#, "conversations.json").unwrap();
        assert_eq!(d.kind, KIND_UNSUPPORTED);
        assert!(d.reason.as_deref().unwrap_or("").contains("match no known"));
        assert!(sniff(br#"[{"foo":1}]"#, "random.json").is_none());
        assert!(sniff(b"", "conversations.json").is_some());
        assert!(sniff(b"", "random.json").is_none());
    }

    #[test]
    fn sniff_gemini_activity_and_html() {
        let head = br#"[{"header":"Gemini Apps","title":"Prompted hi","time":"2025-01-02T10:00:00Z","products":["Gemini Apps"]}]"#;
        let d = sniff(head, "myactivity.json").unwrap();
        assert_eq!(d.service, SERVICE_GEMINI);
        assert_eq!(d.kind, KIND_ACTIVITY);
        let html = b"<html><head></head><body>Gemini Apps</body></html>";
        let d = sniff(html, "myactivity.html").unwrap();
        assert_eq!(d.kind, KIND_ACTIVITY_HTML);
    }

    #[test]
    fn plan_tree_recognized_only() {
        let dir = std::env::temp_dir().join(format!("aiexport-plan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("conversations.json"),
            br#"[{"title":"t","create_time":1700000000,"current_node":"n1","mapping":{"n1":{"id":"n1","message":{"author":{"role":"user"},"create_time":1700000000,"content":{"parts":["hi"]}}}}}]"#,
        )
        .unwrap();
        fs::write(dir.join("notes.txt"), b"hello").unwrap();
        let plan = plan_tree(dir.to_str().unwrap(), PlanMode::Recognized, None).unwrap();
        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.recognized, 1);
        assert_eq!(plan.files[0].rule, RULE_CONVERSATIONS);
        assert_eq!(
            plan.detections()[0],
            "conversations.json=chatgpt/conversations/mapping-tree"
        );
        assert_eq!(plan.services(), vec!["chatgpt"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_tree_all_keeps_everything() {
        let dir = std::env::temp_dir().join(format!("aiexport-plan-all-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("notes.txt"), b"hello").unwrap();
        let plan = plan_tree(dir.to_str().unwrap(), PlanMode::All, None).unwrap();
        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.files[0].rule, RULE_FILE);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_only_export_rules() {
        let a = ArtifactRecord {
            status: STATUS_OK.into(),
            collector_rule: RULE_CONVERSATIONS.into(),
            ..Default::default()
        };
        assert!(parses(&a));
        let mut b = a.clone();
        b.collector_rule = "other".into();
        assert!(!parses(&b));
    }

    #[test]
    fn html_text_strips_tags() {
        assert_eq!(html_text("<p>hello<br>world</p>"), "hello\nworld");
    }
}
