//! Normalizes session evidence from the remaining supported AI agent
//! products — Gemini CLI, Cursor, Copilot CLI, Cline, Roo Code, OpenClaw,
//! Continue and Windsurf — into the unified schema. One tolerant engine
//! handles the message shapes these products persist:
//!
//! - Gemini API style: `{"role":"user|model","parts":[…]}`
//! - Anthropic style: `{"role":"user|assistant","content":[…]}`
//! - OpenAI chat style: `{"role","content":"…","tool_calls":[…]}`
//! - Plain messages: `{"role","content":"…"}` / `{"role","text":"…"}`
//! - Cursor `store.db`: binary SQLite — JSON message fragments are
//!   string-carved; such events carry `result="carved"`.
//!
//! Port of `.upstream/internal/parsers/genericchat` (`genericchat.go`,
//! `carve.go`, `fieldmap.go`, `formats_extra.go`,
//! `continue_windsurf.go`, `exports.go`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;

use agentdfir_casepkg::{read_manifest, ArtifactRecord, CasePkgError, Store, STATUS_OK};
use agentdfir_schema::{
    Normalized, ACTOR_AGENT, ACTOR_HUMAN, ACTOR_MODEL, ACTOR_SYSTEM, EVENT_HUMAN_PROMPT,
    EVENT_MODEL_RESPONSE, EVENT_SESSION_META, EVENT_TOOL_CALL, EVENT_TOOL_RESULT, EVENT_TRACE_GAP,
    STATE_OBSERVED, STATE_REPORTED, STATE_UNKNOWN,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

/// Maximum whole session file read (hostile evidence).
pub const MAX_FILE_BYTES: i64 = 32 << 20;
/// ID format for event ids; the incremental overlay renumbers cached
/// artifacts' events with it.
pub const ID_FORMAT: &str = "evt-g-%06d";
/// Maximum size of one carved JSON fragment.
pub const MAX_FRAGMENT: usize = 256 << 10;
/// How much of an opaque store is read to characterize it (entropy).
pub const OPAQUE_HEAD_BYTES: usize = 64 << 10;

const RULE_CONTINUE_SESSIONS: &str = "continue.sessions";
const RULE_WINDSURF_CASCADE: &str = "windsurf.cascade";
const RULE_WINDSURF_MEMORIES: &str = "windsurf.memories";
const RULE_ANTIGRAVITY: &str = "antigravity.";
const SCHEMA_VERSION: &str = "1";

#[derive(Debug, Error)]
pub enum GenericChatError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("case package error: {0}")]
    CasePkg(#[from] CasePkgError),
    #[error("{0}")]
    Message(String),
}

impl GenericChatError {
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

/// Formats an epoch-millisecond value as RFC 3339 UTC, or `""` when
/// `ms <= 0` (Go's `msToRFC3339`).
pub fn ms_to_rfc3339(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    format_epoch(
        ms.div_euclid(1000),
        ((ms.rem_euclid(1000)) as u32) * 1_000_000,
    )
}

/// Formats an epoch-second float (fractional) as RFC 3339 UTC.
pub fn epoch_secs_to_rfc3339(v: f64) -> String {
    if v <= 0.0 || v > 1e11 {
        return String::new();
    }
    let sec = v.trunc() as i64;
    let usec = ((v - sec as f64) * 1e6).round() as i64;
    let (sec, usec) = if usec >= 1_000_000 {
        (sec + 1, usec - 1_000_000)
    } else {
        (sec, usec)
    };
    format_epoch(sec, (usec as u32) * 1000)
}

/// Parses an RFC 3339 / `2006-01-02 15:04:05` timestamp to RFC 3339 UTC
/// (fractional seconds preserved, trailing zeros trimmed), or `None`.
pub fn parse_iso(v: &str) -> Option<String> {
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    // Split offset: Z, or ±HH:MM / ±HHMM after the time part.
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
    Some(format_epoch(epoch, nanos))
}

/// Trims whitespace and cuts `s` to at most `n` bytes, backing off to a
/// UTF-8 boundary, appending `…` when cut (Go's `trim`).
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

// ---------------------------------------------------------------------------
// FieldMap
// ---------------------------------------------------------------------------

/// Remaps a product-specific JSON message shape onto the canonical
/// message understood by the tolerant engine, using dot-paths
/// (`meta.author.role`, `calls[0].name`). Declarative product packs use
/// it so a new agent's transcript format needs no Rust change.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct FieldMap {
    /// Wrapper key holding the message array.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messages_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_args: Option<String>,
    /// Roles treated as model narrative (REPORTED).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model_roles: Vec<String>,
    /// Roles treated as human input (OBSERVED).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub human_roles: Vec<String>,
}

impl FieldMap {
    /// Rewrites one raw message into the canonical shape
    /// `{"role","text","timestamp","sessionID","tool_calls":[…]}`.
    /// Unmapped fields are dropped; returns `None` when nothing maps.
    pub fn canonicalize(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let doc: Value = serde_json::from_slice(raw).ok()?;
        let mut out = Map::new();
        let role_str = lookup_path(&doc, self.role.as_deref().unwrap_or(""))
            .map(as_string)
            .unwrap_or_default();
        let role = if contains_fold(&self.model_roles, &role_str) {
            "assistant".to_string()
        } else if contains_fold(&self.human_roles, &role_str) {
            "user".to_string()
        } else {
            role_str
        };
        if !role.is_empty() {
            out.insert("role".into(), Value::String(role));
        }
        if let Some(t) = lookup_path(&doc, self.text.as_deref().unwrap_or(""))
            .filter(|v| !as_string(v).is_empty())
        {
            out.insert("text".into(), Value::String(as_string(t)));
        }
        match lookup_path(&doc, self.timestamp.as_deref().unwrap_or("")) {
            Some(Value::String(ts)) if !ts.is_empty() => {
                out.insert("timestamp".into(), Value::String(ts.clone()));
            }
            Some(Value::Number(n)) => {
                if let Some(f) = n.as_f64() {
                    let mut ms = f.trunc() as i64;
                    if f < 1e11 {
                        ms = (f * 1000.0).trunc() as i64;
                    }
                    let s = ms_to_rfc3339(ms);
                    if !s.is_empty() {
                        out.insert("timestamp".into(), Value::String(s));
                    }
                }
            }
            _ => {}
        }
        if let Some(sid) = lookup_path(&doc, self.session_id.as_deref().unwrap_or(""))
            .filter(|v| !as_string(v).is_empty())
        {
            out.insert("sessionID".into(), Value::String(as_string(sid)));
        }
        if let Some(name) = lookup_path(&doc, self.tool_name.as_deref().unwrap_or(""))
            .filter(|v| !as_string(v).is_empty())
        {
            let args = match lookup_path(&doc, self.tool_args.as_deref().unwrap_or("")) {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Null) | None => "{}".to_string(),
                Some(other) => serde_json::to_string(other).unwrap_or_else(|_| "{}".to_string()),
            };
            if !out.contains_key("role") {
                out.insert("role".into(), Value::String("assistant".into()));
            }
            let mut func = Map::new();
            func.insert("name".into(), Value::String(as_string(name)));
            func.insert("arguments".into(), Value::String(args));
            let mut call = Map::new();
            call.insert("function".into(), Value::Object(func));
            out.insert("tool_calls".into(), Value::Array(vec![Value::Object(call)]));
        }
        if out.is_empty() {
            return None;
        }
        serde_json::to_vec(&Value::Object(out)).ok()
    }
}

/// Resolves a dot-path with optional `[n]` indexes against a decoded JSON
/// value. Empty path → `None`.
pub fn lookup_path<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return None;
    }
    let mut cur = doc;
    for seg in path.split('.') {
        if seg.is_empty() {
            return None;
        }
        let (key, idx) = if let Some(i) = seg.find('[') {
            if !seg.ends_with(']') {
                return None;
            }
            let n: usize = seg[i + 1..seg.len() - 1].parse().ok()?;
            (seg[..i].to_string(), Some(n))
        } else {
            (seg.to_string(), None)
        };
        if !key.is_empty() {
            cur = cur.get(&key)?;
        }
        if let Some(idx) = idx {
            cur = cur.get(idx)?;
        }
    }
    Some(cur)
}

fn as_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(f) = n.as_f64() {
                if f == f.trunc() {
                    format!("{}", f as i64)
                } else {
                    format!("{f}")
                }
            } else {
                String::new()
            }
        }
        Value::Bool(b) => b.to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn contains_fold(list: &[String], s: &str) -> bool {
    list.iter().any(|v| v.eq_ignore_ascii_case(s))
}

// ---------------------------------------------------------------------------
// Carving
// ---------------------------------------------------------------------------

/// One JSON message fragment recovered from a binary store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carved {
    /// The fragment, parsed.
    pub message: Value,
    /// Byte offset of the fragment in the source blob.
    pub offset: i64,
}

/// String-carves JSON message objects out of a binary blob (e.g. Cursor's
/// SQLite `store.db`). Only objects that parse as JSON and look like
/// chat messages (role/text/content present) are returned, deduplicated.
pub fn carve_messages(data: &[u8]) -> Vec<Carved> {
    let mut out = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut i = 0usize;
    while i + 2 < data.len() {
        if data[i] != b'{' || data[i + 1] != b'"' {
            i += 1;
            continue;
        }
        let Some(frag) = balanced_object(&data[i..]) else {
            i += 1;
            continue;
        };
        if !looks_like_message(frag) {
            i += 1;
            continue;
        }
        if seen.insert(frag.to_vec()) {
            let Ok(message) = serde_json::from_slice::<Value>(frag) else {
                i += 1;
                continue;
            };
            out.push(Carved {
                message,
                offset: i as i64,
            });
        }
        i += frag.len();
    }
    out
}

/// Returns the shortest balanced `{…}` starting at `b[0]`, respecting JSON
/// string quoting and escapes, bounded by [`MAX_FRAGMENT`].
pub fn balanced_object(b: &[u8]) -> Option<&[u8]> {
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let limit = b.len().min(MAX_FRAGMENT);
    for (i, &c) in b[..limit].iter().enumerate() {
        if in_str {
            match c {
                b'\\' if !esc => esc = true,
                b'"' if !esc => in_str = false,
                _ => esc = false,
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    let frag = &b[..=i];
                    return serde_json::from_slice::<Value>(frag).ok().map(|_| frag);
                }
            }
            _ => {}
        }
    }
    None
}

fn looks_like_message(frag: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(frag) else {
        return false;
    };
    let Some(role) = v.get("role").and_then(Value::as_str) else {
        return false;
    };
    if role.is_empty() {
        return false;
    }
    let has_text = v
        .get("text")
        .and_then(Value::as_str)
        .is_some_and(|t| !t.is_empty());
    has_text || v.get("content").is_some_and(|c| !c.is_null()) || v.get("parts").is_some()
}

// ---------------------------------------------------------------------------
// Product registry
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ProductCfg {
    rule_prefix: String,
    product: String,
    vendor: String,
    field_map: Option<FieldMap>,
}

static PRODUCT_TABLE: Mutex<Vec<ProductCfg>> = Mutex::new(Vec::new());

fn default_products() -> Vec<ProductCfg> {
    let rows = [
        ("gemini.", "gemini-cli", "google"),
        ("cursor.", "cursor-cli", "anysphere"),
        ("copilot.", "copilot-cli", "github"),
        ("cline.", "cline", "cline"),
        ("roo.", "roo-code", "roo"),
        ("openclaw.", "openclaw", "openclaw"),
        ("opencode.", "opencode", "sst"),
        ("copilotchat.", "copilot-chat-vscode", "github"),
        ("aider.", "aider", "aider"),
        ("warp.", "warp", "warp"),
        ("continue.", "continue", "continue"),
        ("windsurf.", "windsurf", "codeium"),
        (RULE_ANTIGRAVITY, "antigravity", "google"),
        ("archive.", "ci-archive", "unknown"),
    ];
    rows.iter()
        .map(|(p, pr, v)| ProductCfg {
            rule_prefix: p.to_string(),
            product: pr.to_string(),
            vendor: v.to_string(),
            field_map: None,
        })
        .collect()
}

fn product_table() -> std::sync::MutexGuard<'static, Vec<ProductCfg>> {
    let mut t = PRODUCT_TABLE.lock().unwrap_or_else(|e| e.into_inner());
    if t.is_empty() {
        *t = default_products();
    }
    t
}

/// Exported registration shape for product packs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductConfig {
    pub rule_prefix: String,
    pub product: String,
    #[serde(default)]
    pub vendor: String,
    #[serde(default)]
    pub field_map: Option<FieldMap>,
}

/// Binds a collector-rule prefix to a product so its session artifacts
/// are parsed by this engine. Called by product-pack activation.
pub fn register(c: ProductConfig) -> Result<(), GenericChatError> {
    if c.rule_prefix.is_empty() || c.product.is_empty() {
        return Err(GenericChatError::msg(
            "genericchat: rule prefix and product are required",
        ));
    }
    let mut table = product_table();
    for cfg in table.iter_mut() {
        if cfg.rule_prefix == c.rule_prefix {
            if cfg.product != c.product {
                return Err(GenericChatError::msg(format!(
                    "genericchat: rule prefix {:?} already bound to {}",
                    c.rule_prefix, cfg.product
                )));
            }
            cfg.field_map = c.field_map;
            return Ok(());
        }
    }
    table.push(ProductCfg {
        rule_prefix: c.rule_prefix,
        product: c.product,
        vendor: c.vendor,
        field_map: c.field_map,
    });
    Ok(())
}

fn product_for(rule: &str) -> Option<ProductCfg> {
    product_table()
        .iter()
        .find(|c| rule.starts_with(&c.rule_prefix))
        .cloned()
}

// ---------------------------------------------------------------------------
// Overlay cache (local stand-in for internal/parsers/segment)
// ---------------------------------------------------------------------------

/// One artifact's replayed graph, as recorded by a previous parse.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Replay {
    pub events: i64,
    pub entities: Vec<agentdfir_schema::Entity>,
    pub relationships: Vec<agentdfir_schema::Relationship>,
}

/// Cache consulted by [`stream_package_cached`]: artifacts the cache
/// already holds are replayed instead of re-read.
pub trait Cache {
    fn begin(
        &mut self,
        art: &ArtifactRecord,
        base: i64,
    ) -> Result<Option<Replay>, GenericChatError>;
    fn end(
        &mut self,
        art: &ArtifactRecord,
        base: i64,
        count: i64,
        entities: &[agentdfir_schema::Entity],
        relationships: &[agentdfir_schema::Relationship],
    ) -> Result<(), GenericChatError>;
}

/// Captures one artifact's entity/relationship calls for the overlay.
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
// Tool-call pairing (local stand-in for toolargs.Pairer)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Pairer {
    held: Vec<agentdfir_schema::Event>,
    open: BTreeMap<String, usize>,
    calls: BTreeMap<String, String>,
}

impl Pairer {
    fn new() -> Self {
        Self {
            held: Vec::new(),
            open: BTreeMap::new(),
            calls: BTreeMap::new(),
        }
    }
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
    rec: Option<Recorder>,
    pair: Pairer,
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
            rec: None,
            pair: Pairer::new(),
        }
    }

    fn deliver(&mut self, ev: agentdfir_schema::Event) {
        if let Some(sink) = &mut self.sink {
            sink(ev);
        } else {
            self.res.events.push(ev);
        }
    }

    fn base(
        &mut self,
        _art: &ArtifactRecord,
        cfg: &ProductCfg,
        session_id: &str,
    ) -> agentdfir_schema::Event {
        self.touch_session(cfg, session_id);
        agentdfir_schema::Event {
            timestamp_source: Some("transcript".into()),
            session_id: if session_id.is_empty() {
                None
            } else {
                Some(session_id.to_string())
            },
            agent_id: if session_id.is_empty() {
                None
            } else {
                Some(format!("main:{session_id}"))
            },
            vendor: Some(cfg.vendor.clone()),
            product: Some(cfg.product.clone()),
            ..Default::default()
        }
    }

    fn emit(&mut self, mut ev: agentdfir_schema::Event, art: &ArtifactRecord, off: i64, line: i64) {
        ev.event_id = format!("evt-g-{:06}", self.seq);
        ev.case_id = self.case_id.clone();
        ev.schema_version = SCHEMA_VERSION.into();
        ev.sequence = self.seq;
        ev.host = Some(self.host.clone());
        ev.user = Some(art.user.clone());
        ev.source_artifact = art.artifact_id.clone();
        ev.source_logical_path = Some(art.logical_path.clone());
        ev.source_offset = off;
        ev.source_line = line;
        if ev.corroboration_state.is_empty() {
            ev.corroboration_state = STATE_UNKNOWN.into();
        }
        self.seq += 1;
        let mut pair = std::mem::take(&mut self.pair);
        pair.push(ev, &mut |e| self.deliver(e));
        self.pair = pair;
    }

    fn end_pair(&mut self) {
        let mut pair = std::mem::take(&mut self.pair);
        pair.end(&mut |e| self.deliver(e));
        self.pair = pair;
    }

    fn gap(&mut self, art: &ArtifactRecord, cfg: &ProductCfg, off: i64, line: i64, why: &str) {
        let mut ev = self.base(art, cfg, &session_id_for(&art.logical_path));
        ev.event_type = EVENT_TRACE_GAP.into();
        ev.actor_type = Some(ACTOR_SYSTEM.into());
        ev.result = Some("unparsed".into());
        ev.summary = Some(why.to_string());
        ev.corroboration_state = STATE_OBSERVED.into();
        self.emit(ev, art, off, line);
    }

    fn touch_session(&mut self, cfg: &ProductCfg, session_id: &str) {
        if session_id.is_empty() {
            return;
        }
        self.add_entity(agentdfir_schema::Entity {
            entity_id: format!("session:{session_id}"),
            kind: "session".into(),
            label: session_id.to_string(),
            product: Some(cfg.product.clone()),
            ..Default::default()
        });
        self.add_entity(agentdfir_schema::Entity {
            entity_id: format!("agent:main:{session_id}"),
            kind: "agent".into(),
            label: format!("main:{session_id}"),
            product: Some(cfg.product.clone()),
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

    fn link_tool(&mut self, ev: &agentdfir_schema::Event) {
        let Some(tool) = ev.tool.as_deref().filter(|t| !t.is_empty()) else {
            return;
        };
        self.add_entity(agentdfir_schema::Entity {
            entity_id: format!("tool:{tool}"),
            kind: "tool".into(),
            label: tool.to_string(),
            ..Default::default()
        });
        self.add_rel(agentdfir_schema::Relationship {
            from: format!("agent:{}", ev.agent_id.as_deref().unwrap_or("")),
            to: format!("tool:{tool}"),
            type_: "invoked".into(),
            derived_from: vec![ev.event_id.clone()],
            corroboration_state: ev.corroboration_state.clone(),
        });
    }

    fn add_entity(&mut self, e: agentdfir_schema::Entity) {
        if let Some(rec) = &mut self.rec {
            rec.entity(e.clone());
        }
        self.entities.entry(e.entity_id.clone()).or_insert(e);
    }

    fn add_rel(&mut self, r: agentdfir_schema::Relationship) {
        if let Some(rec) = &mut self.rec {
            rec.rel(r.clone());
        }
        if self
            .res
            .relationships
            .iter()
            .any(|ex| ex.from == r.from && ex.to == r.to && ex.type_ == r.type_)
        {
            return;
        }
        self.res.relationships.push(r);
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

    fn parse_artifact(
        &mut self,
        store: &Store,
        art: &ArtifactRecord,
        cfg: &ProductCfg,
    ) -> Result<(), GenericChatError> {
        if art.collector_rule == RULE_WINDSURF_CASCADE
            || art.collector_rule == RULE_WINDSURF_MEMORIES
        {
            return self.parse_opaque_store(store, art, cfg);
        }
        if art.collector_rule.starts_with(RULE_ANTIGRAVITY) {
            if is_sqlite_store(&art.logical_path) {
                return self.parse_opaque_store(store, art, cfg);
            }
            // brain, annotations and history.jsonl stay sealed and unparsed.
            return Ok(());
        }
        if art.size > MAX_FILE_BYTES {
            self.gap(
                art,
                cfg,
                0,
                1,
                &format!("session file exceeds {MAX_FILE_BYTES}-byte bound; preserved unparsed"),
            );
            return Ok(());
        }
        let data = store.read_all(&art.artifact_id, MAX_FILE_BYTES)?;
        self.parse_data(&data, art, cfg)
    }

    fn parse_data(
        &mut self,
        data: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
    ) -> Result<(), GenericChatError> {
        let base = Path::new(&art.logical_path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let session_id = session_id_for(&art.logical_path);
        if art.collector_rule.starts_with("copilotchat.") {
            return self.parse_vscode_chat(data, art, cfg, &session_id);
        }
        if art.collector_rule == "aider.chat_history" {
            return self.parse_aider_markdown(data, art, cfg);
        }
        if art.collector_rule == "aider.input_history" {
            return self.parse_aider_input(data, art, cfg);
        }
        if art.collector_rule == RULE_CONTINUE_SESSIONS && base == "sessions.json" {
            return self.parse_continue_index(data, art, cfg);
        }
        if art.collector_rule == RULE_CONTINUE_SESSIONS && base.ends_with(".json") {
            return self.parse_continue_session(data, art, cfg, &session_id);
        }
        if base.ends_with(".db") || is_binary(data) {
            let msgs = carve_messages(data);
            if msgs.is_empty() {
                self.gap(
                    art,
                    cfg,
                    0,
                    1,
                    "binary store contained no carvable message fragments",
                );
                return Ok(());
            }
            for m in &msgs {
                let raw = serde_json::to_vec(&m.message).unwrap_or_default();
                self.emit_message(&raw, art, cfg, &session_id, m.offset, 0, "carved");
            }
            return Ok(());
        }
        if base.ends_with(".jsonl") {
            return self.parse_jsonl(data, art, cfg, &session_id);
        }
        if base == "logs.json" {
            return self.parse_gemini_logs(data, art, cfg);
        }
        if base == "conversations.json" {
            return self.parse_export_conversations(data, art, cfg);
        }
        if base == "ui_messages.json" {
            return self.parse_cline_ui(data, art, cfg, &session_id);
        }
        self.parse_json_doc(data, art, cfg, &session_id)
    }

    fn parse_json_doc(
        &mut self,
        data: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
        session_id: &str,
    ) -> Result<(), GenericChatError> {
        let mut extra_keys: Vec<String> = Vec::new();
        if let Some(fm) = &cfg.field_map {
            if let Some(k) = &fm.messages_key {
                extra_keys.push(k.clone());
            }
        }
        if let Some(msgs) = extract_message_array(data, &extra_keys) {
            for (i, raw) in msgs.iter().enumerate() {
                self.emit_message(raw, art, cfg, session_id, 0, (i + 1) as i64, "");
            }
            return Ok(());
        }
        // A single message object (OpenCode stores one message per file).
        if let Ok(v) = serde_json::from_slice::<Value>(data) {
            if v.get("role")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
                || v.get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            {
                self.emit_message(data, art, cfg, session_id, 0, 1, "");
                return Ok(());
            }
        }
        self.gap(
            art,
            cfg,
            0,
            1,
            "unrecognized session JSON shape; preserved unparsed",
        );
        Ok(())
    }

    fn parse_jsonl(
        &mut self,
        data: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
        session_id: &str,
    ) -> Result<(), GenericChatError> {
        let text = String::from_utf8_lossy(data);
        let mut offset: i64 = 0;
        for (idx, line) in text.split('\n').enumerate() {
            let start = offset;
            offset += line.len() as i64 + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if serde_json::from_str::<Value>(trimmed).is_err() {
                self.gap(
                    art,
                    cfg,
                    start,
                    (idx + 1) as i64,
                    "malformed transcript line",
                );
                continue;
            }
            self.emit_message(
                trimmed.as_bytes(),
                art,
                cfg,
                session_id,
                start,
                (idx + 1) as i64,
                "",
            );
        }
        Ok(())
    }

    fn parse_gemini_logs(
        &mut self,
        data: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
    ) -> Result<(), GenericChatError> {
        let Ok(entries) = serde_json::from_slice::<Vec<Value>>(data) else {
            self.gap(art, cfg, 0, 1, "unrecognized logs.json shape");
            return Ok(());
        };
        for (i, e) in entries.iter().enumerate() {
            let sid = e.get("sessionId").and_then(Value::as_str).unwrap_or("");
            let mut ev = self.base(art, cfg, sid);
            if let Some(ts) = e.get("timestamp").and_then(Value::as_str) {
                ev.timestamp = Some(ts.to_string());
            }
            ev.event_type = EVENT_HUMAN_PROMPT.into();
            ev.actor_type = Some(ACTOR_HUMAN.into());
            ev.corroboration_state = STATE_OBSERVED.into();
            let ty = e.get("type").and_then(Value::as_str).unwrap_or("");
            if !ty.is_empty() && ty != "user" {
                ev.event_type = EVENT_SESSION_META.into();
                ev.actor_type = Some(ACTOR_SYSTEM.into());
                ev.result = Some(format!("log:{}", trim(ty, 40)));
            }
            ev.summary = Some(trim(
                e.get("message").and_then(Value::as_str).unwrap_or(""),
                200,
            ));
            self.emit(ev, art, 0, (i + 1) as i64);
        }
        Ok(())
    }

    fn parse_cline_ui(
        &mut self,
        data: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
        session_id: &str,
    ) -> Result<(), GenericChatError> {
        let Ok(entries) = serde_json::from_slice::<Vec<Value>>(data) else {
            self.gap(art, cfg, 0, 1, "unrecognized ui_messages.json shape");
            return Ok(());
        };
        for (i, e) in entries.iter().enumerate() {
            let mut ev = self.base(art, cfg, session_id);
            if let Some(ts) = e.get("ts").and_then(Value::as_i64) {
                ev.timestamp = Some(ms_to_rfc3339(ts));
            }
            ev.event_type = EVENT_SESSION_META.into();
            ev.actor_type = Some(ACTOR_SYSTEM.into());
            let ty = e.get("type").and_then(Value::as_str).unwrap_or("");
            let say = e.get("say").and_then(Value::as_str).unwrap_or("");
            let ask = e.get("ask").and_then(Value::as_str).unwrap_or("");
            ev.result = Some(format!("ui:{ty}:{say}{ask}").trim().to_string());
            ev.summary = Some(trim(
                e.get("text").and_then(Value::as_str).unwrap_or(""),
                160,
            ));
            ev.corroboration_state = STATE_OBSERVED.into();
            self.emit(ev, art, 0, (i + 1) as i64);
        }
        Ok(())
    }

    fn parse_export_conversations(
        &mut self,
        data: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
    ) -> Result<(), GenericChatError> {
        let Ok(convs) = serde_json::from_slice::<Vec<Value>>(data) else {
            self.gap(
                art,
                cfg,
                0,
                1,
                "conversations.json is not an array of conversations",
            );
            return Ok(());
        };
        for (ci, c) in convs.iter().enumerate() {
            let id = c
                .get("uuid")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    c.get("id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                })
                .map(str::to_string)
                .unwrap_or_else(|| format!("conv-{}", ci + 1));
            if let Some(msgs) = c.get("chat_messages").and_then(Value::as_array) {
                for (mi, m) in msgs.iter().enumerate() {
                    let mut ev = self.base(art, cfg, &id);
                    if let Some(ts) = m.get("created_at").and_then(Value::as_str) {
                        ev.timestamp = Some(ts.to_string());
                    }
                    ev.summary = Some(trim(
                        m.get("text").and_then(Value::as_str).unwrap_or(""),
                        200,
                    ));
                    if m.get("sender").and_then(Value::as_str) == Some("assistant") {
                        ev.event_type = EVENT_MODEL_RESPONSE.into();
                        ev.actor_type = Some(ACTOR_MODEL.into());
                        ev.corroboration_state = STATE_REPORTED.into();
                    } else {
                        ev.event_type = EVENT_HUMAN_PROMPT.into();
                        ev.actor_type = Some(ACTOR_HUMAN.into());
                        ev.corroboration_state = STATE_OBSERVED.into();
                    }
                    ev.result = Some("export".into());
                    self.emit(ev, art, 0, (ci * 10_000 + mi + 1) as i64);
                }
                continue;
            }
            if let Some(mapping) = c.get("mapping").and_then(Value::as_object) {
                let mut nodes: Vec<(f64, String, String)> = Vec::new();
                for node in mapping.values() {
                    let Some(msg) = node.get("message") else {
                        continue;
                    };
                    let mut text = String::new();
                    if let Some(parts) = msg
                        .get("content")
                        .and_then(|c| c.get("parts"))
                        .and_then(Value::as_array)
                    {
                        for part in parts {
                            if let Some(s) = part.as_str() {
                                text.push_str(s);
                            }
                        }
                    }
                    if text.is_empty() {
                        continue;
                    }
                    let t = msg
                        .get("create_time")
                        .and_then(Value::as_f64)
                        .unwrap_or(0.0);
                    let role = msg
                        .get("author")
                        .and_then(|a| a.get("role"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    nodes.push((t, role, text));
                }
                nodes.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
                for (mi, (t, role, text)) in nodes.iter().enumerate() {
                    let mut ev = self.base(art, cfg, &id);
                    if *t > 0.0 {
                        ev.timestamp = Some(epoch_secs_to_rfc3339(*t));
                    }
                    ev.summary = Some(trim(text, 200));
                    match role.as_str() {
                        "assistant" => {
                            ev.event_type = EVENT_MODEL_RESPONSE.into();
                            ev.actor_type = Some(ACTOR_MODEL.into());
                            ev.corroboration_state = STATE_REPORTED.into();
                        }
                        "user" => {
                            ev.event_type = EVENT_HUMAN_PROMPT.into();
                            ev.actor_type = Some(ACTOR_HUMAN.into());
                            ev.corroboration_state = STATE_OBSERVED.into();
                        }
                        _ => {
                            ev.event_type = EVENT_SESSION_META.into();
                            ev.actor_type = Some(ACTOR_SYSTEM.into());
                            ev.corroboration_state = STATE_OBSERVED.into();
                            ev.result = Some(format!("export:{}", trim(role, 20)));
                        }
                    }
                    if ev.result.is_none() {
                        ev.result = Some("export".into());
                    }
                    self.emit(ev, art, 0, (ci * 10_000 + mi + 1) as i64);
                }
                continue;
            }
            self.gap(
                art,
                cfg,
                0,
                (ci + 1) as i64,
                "conversation shape not recognized",
            );
        }
        Ok(())
    }

    fn parse_vscode_chat(
        &mut self,
        data: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
        session_id: &str,
    ) -> Result<(), GenericChatError> {
        let Ok(doc) = serde_json::from_slice::<Value>(data) else {
            self.gap(
                art,
                cfg,
                0,
                1,
                "unrecognized chat session shape; preserved unparsed",
            );
            return Ok(());
        };
        let Some(requests) = doc.get("requests").and_then(Value::as_array) else {
            self.gap(
                art,
                cfg,
                0,
                1,
                "unrecognized chat session shape; preserved unparsed",
            );
            return Ok(());
        };
        let username = doc
            .get("requesterUsername")
            .and_then(Value::as_str)
            .unwrap_or("");
        for (i, req) in requests.iter().enumerate() {
            let ts = req
                .get("timestamp")
                .and_then(Value::as_i64)
                .map(ms_to_rfc3339)
                .unwrap_or_default();
            if let Some(txt) = req
                .get("message")
                .and_then(|m| m.get("text"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                let mut ev = self.base(art, cfg, session_id);
                if !ts.is_empty() {
                    ev.timestamp = Some(ts.clone());
                }
                ev.event_type = EVENT_HUMAN_PROMPT.into();
                ev.actor_type = Some(ACTOR_HUMAN.into());
                if !username.is_empty() {
                    ev.user = Some(username.to_string());
                }
                ev.summary = Some(trim(txt, 200));
                ev.corroboration_state = STATE_OBSERVED.into();
                self.emit(ev, art, 0, (i + 1) as i64);
            }
            if let Some(txt) = req
                .get("response")
                .and_then(response_text)
                .filter(|t| !t.is_empty())
            {
                let mut ev = self.base(art, cfg, session_id);
                if !ts.is_empty() {
                    ev.timestamp = Some(ts);
                }
                ev.event_type = EVENT_MODEL_RESPONSE.into();
                ev.actor_type = Some(ACTOR_MODEL.into());
                ev.summary = Some(trim(&txt, 200));
                ev.corroboration_state = STATE_REPORTED.into();
                self.emit(ev, art, 0, (i + 1) as i64);
            }
        }
        Ok(())
    }

    fn parse_aider_markdown(
        &mut self,
        data: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
    ) -> Result<(), GenericChatError> {
        let text = String::from_utf8_lossy(data);
        let mut session = "aider".to_string();
        let mut block: Vec<String> = Vec::new();
        let mut block_user = false;
        let mut block_off: i64 = 0;
        let mut block_line: i64 = 1;
        let mut offset: i64 = 0;
        macro_rules! flush_block {
            ($block:expr, $user:expr, $off:expr, $line:expr) => {{
                let joined = $block.join("\n");
                let joined = joined.trim();
                if !joined.is_empty() {
                    let mut ev = self.base(art, cfg, &session);
                    ev.summary = Some(trim(joined, 200));
                    if $user {
                        ev.event_type = EVENT_HUMAN_PROMPT.into();
                        ev.actor_type = Some(ACTOR_HUMAN.into());
                        ev.corroboration_state = STATE_OBSERVED.into();
                    } else {
                        ev.event_type = EVENT_MODEL_RESPONSE.into();
                        ev.actor_type = Some(ACTOR_MODEL.into());
                        ev.corroboration_state = STATE_REPORTED.into();
                    }
                    self.emit(ev, art, $off, $line);
                }
            }};
        }
        for (idx, line) in text.split('\n').enumerate() {
            let line_no = (idx + 1) as i64;
            let start = offset;
            offset += line.len() as i64 + 1;
            if let Some(rest) = line.strip_prefix("# aider chat started at") {
                flush_block!(block, block_user, block_off, block_line);
                block.clear();
                session = format!("aider-{}", sanitize_id(rest.trim()));
                let mut ev = self.base(art, cfg, &session);
                ev.event_type = EVENT_SESSION_META.into();
                ev.actor_type = Some(ACTOR_SYSTEM.into());
                ev.result = Some("chat_started".into());
                ev.summary = Some(trim(line, 120));
                ev.corroboration_state = STATE_OBSERVED.into();
                self.emit(ev, art, start, line_no);
            } else if let Some(rest) = line.strip_prefix("#### ") {
                if !block_user || block.is_empty() {
                    flush_block!(block, block_user, block_off, block_line);
                    block.clear();
                    block_user = true;
                    block_off = start;
                    block_line = line_no;
                }
                block.push(rest.to_string());
            } else if line.trim().is_empty() {
                flush_block!(block, block_user, block_off, block_line);
                block.clear();
            } else {
                if block_user || block.is_empty() {
                    flush_block!(block, block_user, block_off, block_line);
                    block.clear();
                    block_user = false;
                    block_off = start;
                    block_line = line_no;
                }
                block.push(line.to_string());
            }
        }
        flush_block!(block, block_user, block_off, block_line);
        Ok(())
    }

    fn parse_aider_input(
        &mut self,
        data: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
    ) -> Result<(), GenericChatError> {
        let text = String::from_utf8_lossy(data);
        let mut ts = String::new();
        let mut offset: i64 = 0;
        for (idx, line) in text.split('\n').enumerate() {
            let start = offset;
            offset += line.len() as i64 + 1;
            if let Some(rest) = line.strip_prefix("# ") {
                ts = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix('+') {
                let mut ev = self.base(art, cfg, "aider-input");
                if !ts.is_empty() {
                    ev.timestamp = Some(ts.clone());
                }
                ev.event_type = EVENT_HUMAN_PROMPT.into();
                ev.actor_type = Some(ACTOR_HUMAN.into());
                ev.summary = Some(trim(rest, 200));
                ev.corroboration_state = STATE_OBSERVED.into();
                self.emit(ev, art, start, (idx + 1) as i64);
            }
        }
        Ok(())
    }

    fn parse_continue_index(
        &mut self,
        data: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
    ) -> Result<(), GenericChatError> {
        let Ok(entries) = serde_json::from_slice::<Vec<Value>>(data) else {
            self.gap(art, cfg, 0, 1, "unrecognized Continue sessions.json shape");
            return Ok(());
        };
        let spans = array_element_spans(data);
        for (i, e) in entries.iter().enumerate() {
            let Some(sid) = e
                .get("sessionId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let (off, line) = spans.get(i).copied().unwrap_or((0, 1));
            let mut ev = self.base(art, cfg, sid);
            ev.event_type = EVENT_SESSION_META.into();
            ev.actor_type = Some(ACTOR_SYSTEM.into());
            ev.corroboration_state = STATE_OBSERVED.into();
            ev.result = Some("session_index".into());
            if let Some(ts) = flexible_time(e.get("dateCreated")) {
                ev.timestamp = Some(ts);
                ev.timestamp_source = Some("metadata".into());
            }
            ev.cwd = Some(file_uri_path(
                e.get("workspaceDirectory")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            ));
            ev.summary = Some(trim(
                &format!(
                    "title={}",
                    e.get("title").and_then(Value::as_str).unwrap_or("")
                ),
                200,
            ));
            self.emit(ev, art, off, line);
        }
        Ok(())
    }

    fn parse_continue_session(
        &mut self,
        data: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
        fallback_id: &str,
    ) -> Result<(), GenericChatError> {
        let Ok(doc) = serde_json::from_slice::<Value>(data) else {
            self.gap(art, cfg, 0, 1, "Continue session is not valid JSON");
            return Ok(());
        };
        let items: Vec<Value> = doc
            .get("history")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let sid = doc
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_id)
            .to_string();
        let cwd = file_uri_path(
            doc.get("workspaceDirectory")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let mut meta = self.base(art, cfg, &sid);
        meta.event_type = EVENT_SESSION_META.into();
        meta.actor_type = Some(ACTOR_SYSTEM.into());
        meta.result = Some("session_meta".into());
        meta.cwd = Some(cwd.clone());
        if let Some(m) = doc.get("chatModelTitle").and_then(Value::as_str) {
            meta.model = Some(m.to_string());
        }
        meta.corroboration_state = STATE_OBSERVED.into();
        let mut parts: Vec<String> = Vec::new();
        for (k, v) in [
            (
                "title",
                doc.get("title").and_then(Value::as_str).unwrap_or(""),
            ),
            ("workspace", cwd.as_str()),
            (
                "mode",
                doc.get("mode").and_then(Value::as_str).unwrap_or(""),
            ),
            (
                "model",
                doc.get("chatModelTitle")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            ),
        ] {
            if !v.is_empty() {
                parts.push(format!("{k}={}", trim(v, 80)));
            }
        }
        parts.push(format!("items={}", items.len()));
        meta.summary = Some(trim(&parts.join(" "), 300));
        self.emit(meta, art, 0, 0);
        let spans = array_element_spans(data);
        for (i, raw) in items.iter().enumerate() {
            let (off, line) = spans.get(i).copied().unwrap_or((0, 1));
            self.continue_item(raw, art, cfg, &sid, &cwd, off, line);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn continue_item(
        &mut self,
        raw: &Value,
        art: &ArtifactRecord,
        cfg: &ProductCfg,
        sid: &str,
        cwd: &str,
        off: i64,
        line: i64,
    ) {
        let Some(msg) = raw.get("message") else {
            self.gap(art, cfg, off, line, "unrecognized Continue history item");
            return;
        };
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
        let text = continue_text(msg.get("content"));
        let mk = |p: &mut Parser| {
            let mut ev = p.base(art, cfg, sid);
            ev.cwd = Some(cwd.to_string());
            ev
        };
        match role {
            "user" => {
                let mut ev = mk(self);
                ev.event_type = EVENT_HUMAN_PROMPT.into();
                ev.actor_type = Some(ACTOR_HUMAN.into());
                ev.corroboration_state = STATE_OBSERVED.into();
                ev.summary = Some(trim(&text, 200));
                self.emit(ev, art, off, line);
            }
            "assistant" | "thinking" => {
                if !text.is_empty() {
                    let mut ev = mk(self);
                    ev.event_type = EVENT_MODEL_RESPONSE.into();
                    ev.actor_type = Some(ACTOR_MODEL.into());
                    ev.corroboration_state = STATE_REPORTED.into();
                    if role == "thinking" {
                        ev.result = Some("thinking".into());
                    }
                    ev.summary = Some(trim(&text, 200));
                    self.emit(ev, art, off, line);
                }
            }
            "tool" => {
                let mut ev = mk(self);
                ev.event_type = EVENT_TOOL_RESULT.into();
                ev.actor_type = Some(ACTOR_AGENT.into());
                ev.corroboration_state = STATE_OBSERVED.into();
                ev.tool_call_id = msg
                    .get("toolCallId")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                ev.summary = Some(trim(&text, 200));
                self.emit(ev, art, off, line);
            }
            "system" => {
                let mut ev = mk(self);
                ev.event_type = EVENT_SESSION_META.into();
                ev.actor_type = Some(ACTOR_SYSTEM.into());
                ev.corroboration_state = STATE_OBSERVED.into();
                ev.result = Some("system_message".into());
                ev.summary = Some(trim(&text, 200));
                self.emit(ev, art, off, line);
            }
            _ => {
                let mut ev = mk(self);
                ev.event_type = EVENT_SESSION_META.into();
                ev.actor_type = Some(ACTOR_SYSTEM.into());
                ev.corroboration_state = STATE_OBSERVED.into();
                ev.result = Some(format!("role:{}", trim(role, 30)));
                self.emit(ev, art, off, line);
            }
        }
        if let Some(items) = raw.get("contextItems").and_then(Value::as_array) {
            for c in items {
                let mut ev = mk(self);
                ev.event_type = EVENT_SESSION_META.into();
                ev.actor_type = Some(ACTOR_SYSTEM.into());
                ev.corroboration_state = STATE_OBSERVED.into();
                ev.result = Some("context_item".into());
                let mut s = format!(
                    "{} {}",
                    c.get("id")
                        .and_then(|i| i.get("providerTitle"))
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    c.get("name").and_then(Value::as_str).unwrap_or("")
                )
                .trim()
                .to_string();
                if let Some(uri) = c
                    .get("uri")
                    .and_then(|u| u.get("value"))
                    .and_then(Value::as_str)
                {
                    if !uri.is_empty() {
                        s = format!("{s} {uri}");
                    }
                }
                ev.summary = Some(trim(&s, 200));
                self.emit(ev, art, off, line);
            }
        }
        // Tool calls: per-call states first, then the message's own calls.
        let mut states: Vec<Value> = Vec::new();
        if let Some(s) = raw.get("toolCallState") {
            states.push(s.clone());
        }
        if let Some(arr) = raw.get("toolCallStates").and_then(Value::as_array) {
            states.extend(arr.iter().cloned());
        }
        let mut seen: HashSet<String> = HashSet::new();
        for st in &states {
            let tc = st.get("toolCall");
            let id = tc
                .and_then(|t| t.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    st.get("toolCallId")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("")
                .to_string();
            if !id.is_empty() && !seen.insert(id.clone()) {
                continue;
            }
            let mut call = mk(self);
            if let Some(tc) = tc {
                continue_tool_call(&mut call, tc);
            }
            self.emit(call.clone(), art, off, line);
            self.link_tool(&call);
            if let Some(status) = st
                .get("status")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let mut res = mk(self);
                res.event_type = EVENT_TOOL_RESULT.into();
                res.actor_type = Some(ACTOR_AGENT.into());
                res.corroboration_state = STATE_OBSERVED.into();
                res.tool = call.tool.clone();
                res.tool_call_id = call.tool_call_id.clone();
                res.result = Some(status.to_string());
                match status {
                    "done" => res.result_status = Some("ok".into()),
                    "errored" => res.result_status = Some("error".into()),
                    _ => {}
                }
                if let Some(out) = st.get("output").and_then(Value::as_array) {
                    if let Some(first) = out.first() {
                        if let Some(name) = first.get("name").and_then(Value::as_str) {
                            res.summary =
                                Some(trim(&format!("{} output item(s): {name}", out.len()), 200));
                        }
                    }
                }
                self.emit(res, art, off, line);
            }
        }
        if let Some(calls) = msg.get("toolCalls").and_then(Value::as_array) {
            for tc in calls {
                let id = tc.get("id").and_then(Value::as_str).unwrap_or("");
                if !id.is_empty() && !seen.insert(id.to_string()) {
                    continue;
                }
                let mut call = mk(self);
                continue_tool_call(&mut call, tc);
                self.emit(call.clone(), art, off, line);
                self.link_tool(&call);
            }
        }
    }

    fn parse_opaque_store(
        &mut self,
        store: &Store,
        art: &ArtifactRecord,
        cfg: &ProductCfg,
    ) -> Result<(), GenericChatError> {
        let base = Path::new(&art.logical_path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut id = Path::new(&base)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| base.clone());
        let (mut kind, mut session_prefix) = ("Windsurf Cascade conversation store", "cascade:");
        if art.collector_rule == RULE_WINDSURF_MEMORIES {
            kind = "Windsurf Cascade memory store";
        }
        if art.collector_rule.starts_with(RULE_ANTIGRAVITY) {
            id = base.split(".db").next().unwrap_or("").to_string();
            kind = "Antigravity SQLite conversation store";
            session_prefix = "antigravity:";
        }
        let mut head: Vec<u8> = Vec::new();
        if let Ok(mut rc) = store.open(&art.artifact_id) {
            use std::io::Read;
            let _ = rc
                .by_ref()
                .take(OPAQUE_HEAD_BYTES as u64)
                .read_to_end(&mut head);
        }
        let (mut reason, mut result) = opaque_reason(&head);
        if !head.is_empty() && session_prefix == "antigravity:" {
            reason =
                "rows hold protobuf with no published schema and AgentDFIR has no decoder".into();
            result = "unsupported:undocumented_format".into();
        }
        let mut ev = self.base(art, cfg, &format!("{session_prefix}{id}"));
        ev.event_type = EVENT_SESSION_META.into();
        ev.actor_type = Some(ACTOR_SYSTEM.into());
        ev.corroboration_state = STATE_OBSERVED.into();
        ev.result = Some(result);
        if !art.mtime_utc.is_empty() {
            ev.timestamp = Some(art.mtime_utc.clone());
            ev.timestamp_source = Some("file_mtime".into());
        }
        ev.summary = Some(trim(
            &format!(
                "{kind} {base} ({} bytes, modified {}): content UNSUPPORTED ({reason}); preserved sealed",
                art.size,
                if art.mtime_utc.is_empty() { "unknown" } else { art.mtime_utc.as_str() }
            ),
            400,
        ));
        self.emit(ev, art, 0, 0);
        Ok(())
    }

    // ---- unified message normalization ----

    #[allow(clippy::too_many_arguments)]
    fn emit_message(
        &mut self,
        raw: &[u8],
        art: &ArtifactRecord,
        cfg: &ProductCfg,
        session_id: &str,
        offset: i64,
        line: i64,
        method: &str,
    ) {
        let mut raw_owned: Vec<u8> = raw.to_vec();
        if let Some(fm) = &cfg.field_map {
            match fm.canonicalize(raw) {
                Some(mapped) => raw_owned = mapped,
                None => {
                    self.gap(
                        art,
                        cfg,
                        offset,
                        line,
                        "message did not match the product pack field map",
                    );
                    return;
                }
            }
        }
        let Ok(m) = serde_json::from_slice::<Value>(&raw_owned) else {
            self.gap(art, cfg, offset, line, "unrecognized message shape");
            return;
        };
        let role = m.get("role").and_then(Value::as_str).unwrap_or("");
        let text = m.get("text").and_then(Value::as_str).unwrap_or("");
        let parts = m.get("parts").and_then(Value::as_array);
        let ty = m.get("type").and_then(Value::as_str).unwrap_or("");
        if role.is_empty() && text.is_empty() && parts.is_none() && ty.is_empty() {
            self.gap(art, cfg, offset, line, "unrecognized message shape");
            return;
        }
        let mut session_id = session_id.to_string();
        if let Some(sid) = m
            .get("sessionID")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            session_id = sid.to_string();
        }
        // Role-less part objects (OpenCode stores parts as separate files).
        if role.is_empty() && !ty.is_empty() {
            let mut ev = self.base(art, cfg, &session_id);
            if let Some(ts) = m.get("timestamp").and_then(Value::as_str) {
                ev.timestamp = Some(ts.to_string());
            }
            ev.result = Some(format!("{method} part:{}", trim(ty, 30)).trim().to_string());
            match ty {
                "tool" => {
                    ev.event_type = EVENT_TOOL_CALL.into();
                    ev.actor_type = Some(ACTOR_AGENT.into());
                    ev.tool = m.get("tool").and_then(Value::as_str).map(str::to_string);
                    ev.corroboration_state = STATE_OBSERVED.into();
                    if let Some(state) = m.get("state") {
                        if let Some(input) = state.get("input") {
                            if let Some(cmd) = command_arg(input) {
                                ev.command = Some(trim(&cmd, 300));
                                ev.keep_full(&cmd);
                                ev.action = Some("shell_execution".into());
                            }
                            let input_bytes = serde_json::to_vec(input).unwrap_or_default();
                            agentdfir_toolargs::apply(&mut ev, &input_bytes);
                        }
                    }
                    self.emit(ev.clone(), art, offset, line);
                    self.link_tool(&ev);
                }
                "text" => {
                    let mut ev = self.base(art, cfg, &session_id);
                    ev.event_type = EVENT_SESSION_META.into();
                    ev.actor_type = Some(ACTOR_SYSTEM.into());
                    ev.summary = Some(trim(text, 200));
                    ev.corroboration_state = STATE_OBSERVED.into();
                    self.emit(ev, art, offset, line);
                }
                _ => {
                    let mut ev = self.base(art, cfg, &session_id);
                    ev.event_type = EVENT_SESSION_META.into();
                    ev.actor_type = Some(ACTOR_SYSTEM.into());
                    ev.corroboration_state = STATE_OBSERVED.into();
                    self.emit(ev, art, offset, line);
                }
            }
            return;
        }
        let is_model = role == "model" || role == "assistant";
        let mut emitted = false;
        // Gemini parts.
        if let Some(parts) = parts {
            for pt in parts {
                if let Some(fc) = pt.get("functionCall") {
                    let mut ev = self.base(art, cfg, &session_id);
                    if let Some(ts) = m.get("timestamp").and_then(Value::as_str) {
                        ev.timestamp = Some(ts.to_string());
                    }
                    ev.result = Some(method.to_string());
                    ev.event_type = EVENT_TOOL_CALL.into();
                    ev.actor_type = Some(ACTOR_AGENT.into());
                    ev.tool = fc.get("name").and_then(Value::as_str).map(str::to_string);
                    ev.corroboration_state = STATE_OBSERVED.into();
                    if let Some(args) = fc.get("args") {
                        if let Some(cmd) = command_arg(args) {
                            ev.command = Some(trim(&cmd, 300));
                            ev.keep_full(&cmd);
                            ev.action = Some("shell_execution".into());
                        }
                        let args_bytes = serde_json::to_vec(args).unwrap_or_default();
                        agentdfir_toolargs::apply(&mut ev, &args_bytes);
                    }
                    self.emit(ev.clone(), art, offset, line);
                    self.link_tool(&ev);
                    emitted = true;
                } else if let Some(fr) = pt.get("functionResponse") {
                    let mut ev = self.base(art, cfg, &session_id);
                    if let Some(ts) = m.get("timestamp").and_then(Value::as_str) {
                        ev.timestamp = Some(ts.to_string());
                    }
                    ev.result = Some(method.to_string());
                    ev.event_type = EVENT_TOOL_RESULT.into();
                    ev.actor_type = Some(ACTOR_AGENT.into());
                    ev.tool = fr.get("name").and_then(Value::as_str).map(str::to_string);
                    ev.corroboration_state = STATE_OBSERVED.into();
                    self.emit(ev, art, offset, line);
                    emitted = true;
                } else if let Some(t) = pt
                    .get("text")
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty())
                {
                    self.emit_text(art, cfg, &session_id, t, is_model, offset, line, method);
                    emitted = true;
                }
            }
        }
        // Anthropic-style content array or plain string content.
        if let Some(content) = m.get("content") {
            if let Some(items) = content.as_array() {
                for it in items {
                    let itype = it.get("type").and_then(Value::as_str).unwrap_or("");
                    match itype {
                        "tool_use" => {
                            let mut ev = self.base(art, cfg, &session_id);
                            if let Some(ts) = m.get("timestamp").and_then(Value::as_str) {
                                ev.timestamp = Some(ts.to_string());
                            }
                            ev.result = Some(method.to_string());
                            ev.event_type = EVENT_TOOL_CALL.into();
                            ev.actor_type = Some(ACTOR_AGENT.into());
                            ev.tool = it.get("name").and_then(Value::as_str).map(str::to_string);
                            ev.tool_call_id =
                                it.get("id").and_then(Value::as_str).map(str::to_string);
                            ev.corroboration_state = STATE_OBSERVED.into();
                            if let Some(input) = it.get("input") {
                                if let Some(cmd) = command_arg(input) {
                                    ev.command = Some(trim(&cmd, 300));
                                    ev.keep_full(&cmd);
                                    ev.action = Some("shell_execution".into());
                                }
                                let input_bytes = serde_json::to_vec(input).unwrap_or_default();
                                agentdfir_toolargs::apply(&mut ev, &input_bytes);
                            }
                            self.emit(ev.clone(), art, offset, line);
                            self.link_tool(&ev);
                            emitted = true;
                        }
                        "tool_result" => {
                            let mut ev = self.base(art, cfg, &session_id);
                            if let Some(ts) = m.get("timestamp").and_then(Value::as_str) {
                                ev.timestamp = Some(ts.to_string());
                            }
                            ev.result = Some(method.to_string());
                            ev.event_type = EVENT_TOOL_RESULT.into();
                            ev.actor_type = Some(ACTOR_AGENT.into());
                            ev.tool_call_id = it
                                .get("tool_use_id")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                            ev.corroboration_state = STATE_OBSERVED.into();
                            if let Some(c) = it.get("content") {
                                let c_bytes = serde_json::to_vec(c).unwrap_or_default();
                                ev.result_digest = Some(agentdfir_toolargs::digest(&c_bytes));
                            }
                            ev.result_status = Some(
                                if it.get("is_error").and_then(Value::as_bool) == Some(true) {
                                    "error".into()
                                } else {
                                    "ok".into()
                                },
                            );
                            self.emit(ev, art, offset, line);
                            emitted = true;
                        }
                        _ => {
                            if let Some(t) = it
                                .get("text")
                                .and_then(Value::as_str)
                                .filter(|t| !t.is_empty())
                            {
                                self.emit_text(
                                    art,
                                    cfg,
                                    &session_id,
                                    t,
                                    is_model,
                                    offset,
                                    line,
                                    method,
                                );
                                emitted = true;
                            }
                        }
                    }
                }
            } else if let Some(s) = content.as_str().filter(|s| !s.is_empty()) {
                self.emit_text(art, cfg, &session_id, s, is_model, offset, line, method);
                emitted = true;
            }
        }
        // OpenAI-style tool calls.
        if let Some(calls) = m.get("tool_calls").and_then(Value::as_array) {
            for tc in calls {
                let mut ev = self.base(art, cfg, &session_id);
                if let Some(ts) = m.get("timestamp").and_then(Value::as_str) {
                    ev.timestamp = Some(ts.to_string());
                }
                ev.result = Some(method.to_string());
                ev.event_type = EVENT_TOOL_CALL.into();
                ev.actor_type = Some(ACTOR_AGENT.into());
                ev.tool = tc
                    .get("function")
                    .and_then(|f| f.get("name"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                ev.tool_call_id = tc.get("id").and_then(Value::as_str).map(str::to_string);
                ev.corroboration_state = STATE_OBSERVED.into();
                if let Some(args) = tc.get("function").and_then(|f| f.get("arguments")) {
                    if let Some(cmd) = command_arg(args) {
                        ev.command = Some(trim(&cmd, 300));
                        ev.keep_full(&cmd);
                        ev.action = Some("shell_execution".into());
                    }
                    let args_bytes = serde_json::to_vec(args).unwrap_or_default();
                    agentdfir_toolargs::apply(&mut ev, &args_bytes);
                }
                self.emit(ev.clone(), art, offset, line);
                self.link_tool(&ev);
                emitted = true;
            }
        }
        if !emitted && !text.is_empty() {
            self.emit_text(art, cfg, &session_id, text, is_model, offset, line, method);
            emitted = true;
        }
        if !emitted {
            let mut ev = self.base(art, cfg, &session_id);
            ev.event_type = EVENT_SESSION_META.into();
            ev.actor_type = Some(ACTOR_SYSTEM.into());
            ev.result = Some(
                format!("{method} empty:{}", trim(role, 20))
                    .trim()
                    .to_string(),
            );
            ev.corroboration_state = STATE_OBSERVED.into();
            self.emit(ev, art, offset, line);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_text(
        &mut self,
        art: &ArtifactRecord,
        cfg: &ProductCfg,
        session_id: &str,
        text: &str,
        is_model: bool,
        offset: i64,
        line: i64,
        method: &str,
    ) {
        let mut ev = self.base(art, cfg, session_id);
        ev.result = Some(method.to_string());
        ev.summary = Some(trim(text, 200));
        if is_model {
            ev.event_type = EVENT_MODEL_RESPONSE.into();
            ev.actor_type = Some(ACTOR_MODEL.into());
            ev.corroboration_state = STATE_REPORTED.into();
        } else {
            ev.event_type = EVENT_HUMAN_PROMPT.into();
            ev.actor_type = Some(ACTOR_HUMAN.into());
            ev.corroboration_state = STATE_OBSERVED.into();
        }
        self.emit(ev, art, offset, line);
        if is_model {
            if let Some(cmd) = xml_command(text) {
                let mut tc = self.base(art, cfg, session_id);
                tc.event_type = EVENT_TOOL_CALL.into();
                tc.actor_type = Some(ACTOR_AGENT.into());
                tc.tool = Some("execute_command".into());
                tc.action = Some("shell_execution".into());
                tc.command = Some(trim(&cmd, 300));
                tc.keep_full(&cmd);
                tc.corroboration_state = STATE_OBSERVED.into();
                self.emit(tc.clone(), art, offset, line);
                self.link_tool(&tc);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

fn parse_with(
    pkg_dir: &Path,
    sink: Option<Box<dyn FnMut(agentdfir_schema::Event)>>,
    mut cache: Option<&mut dyn Cache>,
) -> Result<Normalized, GenericChatError> {
    let man = read_manifest(pkg_dir)?;
    let store = Store::new(pkg_dir, &man);
    let mut p = Parser::new(man.case_id.clone(), man.host.clone(), sink);
    for a in man.current() {
        if a.status != STATUS_OK
            || !matches!(a.artifact_type.as_str(), "agent_session" | "prompt_history")
        {
            continue;
        }
        let Some(cfg) = product_for(&a.collector_rule) else {
            continue; // claude/codex have dedicated parsers
        };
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
        let result = p.parse_artifact(&store, &a, &cfg);
        p.end_pair();
        result.map_err(|e| GenericChatError::msg(format!("{}: {e}", a.logical_path)))?;
        if let Some(cache) = cache.as_deref_mut() {
            let rec = p.rec.take().unwrap_or_default();
            cache.end(&a, base, p.seq - base, &rec.entities, &rec.relationships)?;
        }
    }
    p.finish_entities();
    Ok(p.res)
}

/// Parses every matching session artifact in a sealed package.
pub fn parse_package(pkg_dir: &Path) -> Result<Normalized, GenericChatError> {
    parse_with(pkg_dir, None, None)
}

/// Parses and emits every event to `sink` instead of accumulating them,
/// returning only entities/relationships.
pub fn stream_package(
    pkg_dir: &Path,
    sink: Box<dyn FnMut(agentdfir_schema::Event)>,
) -> Result<Normalized, GenericChatError> {
    parse_with(pkg_dir, Some(sink), None)
}

/// [`stream_package`] with an overlay cache: artifacts the cache already
/// holds are replayed instead of re-read.
pub fn stream_package_cached(
    pkg_dir: &Path,
    sink: Box<dyn FnMut(agentdfir_schema::Event)>,
    cache: &mut dyn Cache,
) -> Result<Normalized, GenericChatError> {
    parse_with(pkg_dir, Some(sink), Some(cache))
}

/// Parses one session file already in memory, with the same code
/// [`parse_package`] runs on a collected artifact of that collector
/// rule. Returns `(normalized, ok)`; `ok` is false when no product is
/// bound to the rule.
pub fn parse_data(
    rule: &str,
    logical_path: &str,
    host: &str,
    data: &[u8],
    sink: Option<Box<dyn FnMut(agentdfir_schema::Event)>>,
) -> Result<(Normalized, bool), GenericChatError> {
    let Some(cfg) = product_for(rule) else {
        return Ok((Normalized::default(), false));
    };
    let mut p = Parser::new("live".into(), host.to_string(), sink);
    let art = ArtifactRecord {
        artifact_id: "live".into(),
        logical_path: logical_path.to_string(),
        collector_rule: rule.to_string(),
        artifact_type: "agent_session".into(),
        size: data.len() as i64,
        ..Default::default()
    };
    if art.size > MAX_FILE_BYTES {
        p.gap(
            &art,
            &cfg,
            0,
            1,
            &format!("session file exceeds {MAX_FILE_BYTES}-byte bound; preserved unparsed"),
        );
    } else {
        p.parse_data(data, &art, &cfg)?;
    }
    p.end_pair();
    p.finish_entities();
    Ok((p.res, true))
}

// ---------------------------------------------------------------------------
// Live line parser
// ---------------------------------------------------------------------------

/// Parses individual JSONL message lines as they are tailed (real-time)
/// for any product this engine handles, including pack products.
pub struct Live {
    p: Parser,
    cfg: ProductCfg,
}

impl Live {
    /// Creates a line parser bound to a product ID; unknown products are
    /// still parsed with a generic identity so nothing is dropped.
    pub fn new(
        product_id: &str,
        host: &str,
        sink: Box<dyn FnMut(agentdfir_schema::Event)>,
    ) -> Self {
        let cfg = product_table()
            .iter()
            .find(|c| c.product == product_id)
            .cloned()
            .unwrap_or(ProductCfg {
                rule_prefix: "live.".into(),
                product: product_id.to_string(),
                vendor: "unknown".into(),
                field_map: None,
            });
        Self {
            p: Parser::new("live".into(), host.to_string(), Some(sink)),
            cfg,
        }
    }

    /// Feeds one raw JSONL line.
    pub fn line(&mut self, path: &str, raw: &[u8], off: i64, line: i64) {
        let art = ArtifactRecord {
            artifact_id: "live".into(),
            logical_path: path.to_string(),
            collector_rule: format!("{}sessions", self.cfg.rule_prefix),
            artifact_type: "agent_session".into(),
            ..Default::default()
        };
        let trimmed = String::from_utf8_lossy(raw).trim().to_string();
        if trimmed.is_empty() {
            return;
        }
        if serde_json::from_str::<Value>(&trimmed).is_err() {
            self.p
                .gap(&art, &self.cfg, off, line, "malformed transcript line");
            return;
        }
        self.p.emit_message(
            trimmed.as_bytes(),
            &art,
            &self.cfg,
            &session_id_for(path),
            off,
            line,
            "",
        );
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn extract_message_array(data: &[u8], extra_keys: &[String]) -> Option<Vec<Vec<u8>>> {
    if let Ok(arr) = serde_json::from_slice::<Vec<Value>>(data) {
        return Some(
            arr.iter()
                .map(|v| serde_json::to_vec(v).unwrap_or_default())
                .collect(),
        );
    }
    let wrap: Map<String, Value> = serde_json::from_slice(data).ok()?;
    let mut keys: Vec<String> = extra_keys.to_vec();
    keys.extend(
        [
            "messages",
            "chatMessages",
            "history",
            "conversation",
            "events",
        ]
        .map(str::to_string),
    );
    for key in keys {
        if let Some(v) = wrap.get(&key).and_then(Value::as_array) {
            return Some(
                v.iter()
                    .map(|v| serde_json::to_vec(v).unwrap_or_default())
                    .collect(),
            );
        }
    }
    None
}

fn command_arg(raw: &Value) -> Option<String> {
    if let Some(s) = raw.as_str() {
        return serde_json::from_str::<Value>(s)
            .ok()
            .and_then(|v| command_arg(&v));
    }
    let m = raw.as_object()?;
    for key in ["command", "cmd", "script"] {
        match m.get(key) {
            Some(Value::String(s)) => return Some(s.clone()),
            Some(Value::Array(parts)) => {
                let joined: Vec<String> = parts
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
                return Some(joined.join(" "));
            }
            _ => {}
        }
    }
    None
}

fn xml_command(text: &str) -> Option<String> {
    let rest =
        text.strip_prefix(&text[..text.find("<execute_command>")? + "<execute_command>".len()])?;
    let a = rest.find("<command>")?;
    let b = rest.find("</command>")?;
    if b <= a {
        return None;
    }
    let cmd = rest[a + "<command>".len()..b].trim();
    if cmd.is_empty() {
        None
    } else {
        Some(cmd.to_string())
    }
}

/// Derives a stable session identity from the logical path: the filename
/// stem, or the parent directory for generically-named files.
pub fn session_id_for(logical_path: &str) -> String {
    let base = Path::new(logical_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = Path::new(&base)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    match base.as_str() {
        "logs.json" | "ui_messages.json" | "api_conversation_history.json" | "store.db" => {
            let parent = Path::new(logical_path)
                .parent()
                .and_then(|p| p.file_name())
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !parent.is_empty() && parent != "." && parent != "/" {
                return parent;
            }
        }
        _ => {}
    }
    stem
}

/// Whether data looks like a binary blob (NUL bytes in the head).
pub fn is_binary(data: &[u8]) -> bool {
    data[..data.len().min(512)].contains(&0)
}

fn is_sqlite_store(path: &str) -> bool {
    path.ends_with(".db") || path.ends_with(".db-wal") || path.ends_with(".db-shm")
}

fn response_text(raw: &Value) -> Option<String> {
    let items = raw.as_array()?;
    let texts: Vec<String> = items
        .iter()
        .filter_map(|it| it.get("value").and_then(Value::as_str))
        .filter(|t| !t.trim().is_empty())
        .map(str::to_string)
        .collect();
    if texts.is_empty() {
        None
    } else {
        Some(texts.join("\n"))
    }
}

fn sanitize_id(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

fn flexible_time(raw: Option<&Value>) -> Option<String> {
    let v = raw?;
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    let s = s.trim();
    if s.is_empty() || s == "null" {
        return None;
    }
    if let Ok(ms) = s.parse::<i64>() {
        if ms <= 0 || ms > 100_000_000_000_000 {
            return None;
        }
        let r = ms_to_rfc3339(ms);
        return if r.is_empty() { None } else { Some(r) };
    }
    parse_iso(s)
}

fn file_uri_path(s: &str) -> String {
    s.strip_prefix("file://").unwrap_or(s).to_string()
}

fn opaque_reason(head: &[u8]) -> (String, String) {
    if head.is_empty() {
        return ("empty or unreadable".into(), "unsupported:empty".into());
    }
    let h = entropy(head);
    if h >= 7.5 {
        (
            format!("appears encrypted ({h:.2} bits/byte over the first {} bytes); no published schema or key", head.len()),
            "unsupported:encrypted".into(),
        )
    } else {
        (
            format!("protobuf with no published schema ({h:.2} bits/byte); not decoded"),
            "unsupported:undocumented_format".into(),
        )
    }
}

fn entropy(b: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &c in b {
        counts[c as usize] += 1;
    }
    let n = b.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let q = c as f64 / n;
            -q * q.log2()
        })
        .sum()
}

fn continue_text(raw: Option<&Value>) -> String {
    let Some(raw) = raw else { return String::new() };
    if let Some(s) = raw.as_str() {
        return s.to_string();
    }
    let Some(parts) = raw.as_array() else {
        return String::new();
    };
    let mut out = Vec::new();
    for pt in parts {
        if let Some(t) = pt
            .get("text")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
        {
            out.push(t.to_string());
        } else if let Some(ty) = pt
            .get("type")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
        {
            out.push(format!("[{ty}]"));
        }
    }
    out.join("\n")
}

fn args_object(raw: Option<&Value>) -> Map<String, Value> {
    if let Some(m) = raw.and_then(Value::as_object) {
        return m.clone();
    }
    if let Some(s) = raw.and_then(Value::as_str) {
        if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(s) {
            return m;
        }
    }
    Map::new()
}

fn args_text(raw: Option<&Value>) -> String {
    if let Some(s) = raw.and_then(Value::as_str) {
        return s.to_string();
    }
    raw.map(|v| serde_json::to_string(v).unwrap_or_default())
        .unwrap_or_default()
}

fn continue_tool_call(ev: &mut agentdfir_schema::Event, tc: &Value) {
    ev.event_type = EVENT_TOOL_CALL.into();
    ev.actor_type = Some(ACTOR_AGENT.into());
    ev.corroboration_state = STATE_OBSERVED.into();
    let func = tc.get("function");
    ev.tool = func
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str)
        .map(str::to_string);
    ev.tool_call_id = tc.get("id").and_then(Value::as_str).map(str::to_string);
    if let Some(args) = func.and_then(|f| f.get("arguments")) {
        agentdfir_toolargs::apply(
            ev,
            &agentdfir_toolargs::unwrap(&serde_json::to_vec(args).unwrap_or_default()),
        );
    }
    let args = args_object(func.and_then(|f| f.get("arguments")));
    let str_of = |keys: &[&str]| -> String {
        keys.iter()
            .find_map(|k| {
                args.get(*k)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("")
            .to_string()
    };
    let name = ev
        .tool
        .as_deref()
        .unwrap_or("")
        .strip_prefix("builtin_")
        .unwrap_or("");
    match name {
        "run_terminal_command" => {
            let cmd = str_of(&["command", "cmd"]);
            ev.command = Some(trim(&cmd, 300));
            ev.keep_full(&cmd);
            ev.action = Some("shell_execution".into());
        }
        "read_file"
        | "read_file_range"
        | "read_currently_open_file"
        | "view_subdirectory"
        | "ls" => {
            ev.file = Some(str_of(&["filepath", "filePath", "path", "dirPath"]));
            ev.action = Some("read_file".into());
        }
        "create_new_file" => {
            ev.file = Some(str_of(&["filepath", "filePath", "path"]));
            ev.action = Some("write_file".into());
        }
        "edit_existing_file" | "single_find_and_replace" | "multi_edit" => {
            ev.file = Some(str_of(&["filepath", "filePath", "path"]));
            ev.action = Some("edit_file".into());
        }
        "fetch_url_content" => {
            let url = str_of(&["url"]);
            ev.network_destination = Some(url.clone());
            ev.summary = Some(trim(&url, 200));
        }
        "search_web" => {
            ev.action = Some("web_search".into());
            ev.summary = Some(trim(&str_of(&["query"]), 200));
        }
        "grep_search" | "file_glob_search" => {
            ev.summary = Some(trim(&str_of(&["query", "pattern"]), 200));
        }
        _ => {
            if func.and_then(|f| f.get("arguments")).is_some() {
                ev.summary = Some(trim(
                    &format!("args={}", args_text(func.and_then(|f| f.get("arguments")))),
                    300,
                ));
            }
        }
    }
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
        // Skip whitespace and commas between elements.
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

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_schema::{
        EVENT_HUMAN_PROMPT, EVENT_MODEL_RESPONSE, EVENT_TOOL_CALL, EVENT_TOOL_RESULT,
    };

    #[test]
    fn carve_finds_message_fragments() {
        let data = b"SQLite format 3\0{\"role\":\"user\",\"text\":\"hello\"}junk{\"role\":\"assistant\",\"content\":\"hi\"}{\"not\":\"a message\"}";
        let carved = carve_messages(data);
        assert_eq!(carved.len(), 2);
        assert_eq!(carved[0].message["role"], "user");
        assert_eq!(carved[0].offset, 16);
        assert_eq!(carved[1].message["role"], "assistant");
    }

    #[test]
    fn carve_dedupes_and_skips_non_messages() {
        let data =
            b"{\"role\":\"user\",\"text\":\"x\"}{\"role\":\"user\",\"text\":\"x\"}{\"foo\":1}";
        assert_eq!(carve_messages(data).len(), 1);
    }

    #[test]
    fn balanced_object_respects_strings() {
        let b = br#"{"a":"} not end","b":1} trailing"#;
        assert_eq!(
            balanced_object(b).map(|s| s.to_vec()),
            Some(br#"{"a":"} not end","b":1}"#.to_vec())
        );
        assert_eq!(balanced_object(b"{\"a\":1"), None);
    }

    #[test]
    fn fieldmap_canonicalize_maps_roles_and_tools() {
        let fm = FieldMap {
            role: Some("meta.author.role".into()),
            text: Some("meta.text".into()),
            timestamp: Some("ts".into()),
            session_id: Some("sid".into()),
            tool_name: Some("call.name".into()),
            tool_args: Some("call.args".into()),
            model_roles: vec!["assistant".into()],
            human_roles: vec!["human".into()],
            ..Default::default()
        };
        let raw = br#"{"meta":{"author":{"role":"assistant"},"text":"ran it"},"ts":1700000000,"sid":"s1","call":{"name":"Bash","args":"{\"command\":\"ls\"}"}}"#;
        let out = fm.canonicalize(raw).expect("canonical");
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["role"], "assistant");
        assert_eq!(v["text"], "ran it");
        assert_eq!(v["timestamp"], "2023-11-14T22:13:20Z");
        assert_eq!(v["sessionID"], "s1");
        assert_eq!(v["tool_calls"][0]["function"]["name"], "Bash");
    }

    #[test]
    fn lookup_path_indexes_arrays() {
        let doc: Value =
            serde_json::from_str(r#"{"calls":[{"name":"a"},{"name":"b"}],"meta":{"role":"user"}}"#)
                .unwrap();
        assert_eq!(lookup_path(&doc, "calls[1].name").unwrap(), "b");
        assert_eq!(lookup_path(&doc, "meta.role").unwrap(), "user");
        assert!(lookup_path(&doc, "calls[9]").is_none());
        assert!(lookup_path(&doc, "").is_none());
    }

    #[test]
    fn parse_data_openai_and_gemini_shapes() {
        let (res, ok) = parse_data(
            "copilot.sessions",
            "/x/session.json",
            "host1",
            br#"[{"role":"user","content":"hello"},{"role":"assistant","content":"hi there","tool_calls":[{"id":"c1","function":{"name":"Bash","arguments":"{\"command\":\"ls\"}"}}]}]"#,
            None,
        )
        .unwrap();
        assert!(ok);
        let types: Vec<&str> = res.events.iter().map(|e| e.event_type.as_str()).collect();
        assert!(types.contains(&EVENT_HUMAN_PROMPT));
        assert!(types.contains(&EVENT_MODEL_RESPONSE));
        assert!(types.contains(&EVENT_TOOL_CALL));
        assert!(res.events.iter().any(|e| e.tool.as_deref() == Some("Bash")));
        assert!(res
            .events
            .iter()
            .any(|e| e.command.as_deref() == Some("ls")));
    }

    #[test]
    fn parse_data_gemini_parts() {
        let (res, ok) = parse_data(
            "gemini.sessions",
            "/x/s.json",
            "h",
            br#"[{"role":"user","parts":[{"text":"do it"}]},{"role":"model","parts":[{"functionCall":{"name":"run","args":{"command":"pwd"}}},{"functionResponse":{"name":"run"}}]}]"#,
            None,
        )
        .unwrap();
        assert!(ok);
        assert!(res
            .events
            .iter()
            .any(|e| e.event_type == EVENT_TOOL_CALL && e.tool.as_deref() == Some("run")));
        assert!(res.events.iter().any(|e| e.event_type == EVENT_TOOL_RESULT));
    }

    #[test]
    fn parse_data_unknown_rule_is_not_ok() {
        let (_, ok) = parse_data("claude.sessions", "/x/s.json", "h", b"[]", None).unwrap();
        assert!(!ok);
    }

    #[test]
    fn parse_data_jsonl_and_gap() {
        let (res, ok) = parse_data(
            "openclaw.sessions",
            "/x/chat.jsonl",
            "h",
            b"{\"role\":\"user\",\"text\":\"hi\"}\nnot json\n",
            None,
        )
        .unwrap();
        assert!(ok);
        assert_eq!(res.events.len(), 2);
        assert_eq!(res.events[1].event_type, EVENT_TRACE_GAP);
    }

    #[test]
    fn parse_data_binary_carves() {
        let (res, ok) = parse_data(
            "cursor.sessions",
            "/x/store.db",
            "h",
            b"SQLite format 3\0{\"role\":\"user\",\"text\":\"carved prompt\"}",
            None,
        )
        .unwrap();
        assert!(ok);
        assert_eq!(res.events.len(), 1);
        assert_eq!(res.events[0].result.as_deref(), Some("carved"));
    }

    #[test]
    fn parse_data_aider_markdown() {
        let (res, ok) = parse_data(
            "aider.chat_history",
            "/x/.aider.chat.history.md",
            "h",
            b"# aider chat started at 2026-01-01\n#### fix the bug\n\nassistant reply here\n",
            None,
        )
        .unwrap();
        assert!(ok);
        assert!(res
            .events
            .iter()
            .any(|e| e.event_type == EVENT_HUMAN_PROMPT));
        assert!(res
            .events
            .iter()
            .any(|e| e.event_type == EVENT_MODEL_RESPONSE));
    }

    #[test]
    fn session_id_for_generic_names_uses_parent() {
        assert_eq!(
            session_id_for("/home/u/.gemini/tmp/abc123/logs.json"),
            "abc123"
        );
        assert_eq!(session_id_for("/x/y/session-9.json"), "session-9");
    }

    #[test]
    fn ms_to_rfc3339_and_trim() {
        assert_eq!(ms_to_rfc3339(1_700_000_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(ms_to_rfc3339(0), "");
        assert_eq!(trim("  hello world  ", 5), "hello…");
    }

    #[test]
    fn register_rejects_conflict_and_accepts_new() {
        assert!(register(ProductConfig {
            rule_prefix: String::new(),
            product: "x".into(),
            ..Default::default()
        })
        .is_err());
        assert!(register(ProductConfig {
            rule_prefix: "testprod.".into(),
            product: "testprod".into(),
            vendor: "acme".into(),
            ..Default::default()
        })
        .is_ok());
        assert!(register(ProductConfig {
            rule_prefix: "testprod.".into(),
            product: "other".into(),
            ..Default::default()
        })
        .is_err());
    }

    #[test]
    fn live_line_parses_jsonl() {
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let seen2 = seen.clone();
        let mut live = Live::new(
            "gemini-cli",
            "h",
            Box::new(move |ev| seen2.borrow_mut().push(ev)),
        );
        live.line("/x/s.jsonl", br#"{"role":"user","text":"hi"}"#, 0, 1);
        live.line("/x/s.jsonl", b"garbage", 30, 2);
        assert_eq!(seen.borrow().len(), 2);
        assert_eq!(seen.borrow()[0].event_type, EVENT_HUMAN_PROMPT);
        assert_eq!(seen.borrow()[1].event_type, EVENT_TRACE_GAP);
    }
}
