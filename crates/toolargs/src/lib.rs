//! Structured tool-call evidence fields derived from raw tool arguments
//! and results, ported from `.upstream/internal/toolargs`
//! (`toolargs.go`, `pair.go`).
//!
//! Raw arguments and results stay in the sealed source artifact. What comes
//! out of here is a digest of their canonical JSON, the sorted list of
//! top-level argument names, and a short allowlist of argument values that
//! identify a target rather than carry content: filesystem paths, the
//! scheme and host of a URL, an HTTP method, cloud resource identifiers,
//! repository and branch names, tool and server names. Every allowlisted
//! value is passed through [`scrub`] (credential formats masked), bounded
//! in length, and dropped when it looks like free text. Prompts, file
//! contents, command bodies, message text and anything else not on the
//! list never appear.
//!
//! All input is hostile: sizes are bounded, deeply nested or invalid JSON
//! falls back to a digest of the raw bytes, invalid UTF-8 is replaced, and
//! nothing here panics.

use std::collections::BTreeMap;

use serde_json::Value;
use sha2::{Digest, Sha256};

use agentdfir_schema::Event;

/// Largest argument or result document that is re-encoded canonically.
/// Larger ones are digested as raw bytes: still stable for the same input,
/// just not key-order independent.
pub const MAX_CANONICAL_BYTES: usize = 4 << 20;
/// Bounds [`Args::keys`]; [`MAX_SAFE_ARGS`] bounds [`Args::safe`].
pub const MAX_KEYS: usize = 64;
pub const MAX_SAFE_ARGS: usize = 16;
/// Bounds one key or allowlisted value.
pub const MAX_KEY_LEN: usize = 64;
pub const MAX_VALUE_LEN: usize = 256;

/// Bounds on the [`Pairer`]: how many events it holds back, and how many
/// call ids it remembers for back-references in one artifact.
pub const MAX_HELD: usize = 512;
pub const MAX_CALLS: usize = 1 << 16;

/// What one tool call's arguments yield.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Args {
    /// Hex sha256 of the canonical JSON arguments (empty when no input).
    pub digest: String,
    /// Sorted top-level argument names, comma-separated.
    pub keys: String,
    /// Allowlisted argument values, keyed by argument name.
    pub safe: BTreeMap<String, String>,
}

/// Sets `args_digest`, `arg_keys` and `safe_args` on `ev` from raw
/// arguments. Empty raw leaves `ev` alone.
pub fn apply(ev: &mut Event, raw: &[u8]) {
    let a = analyze(raw);
    ev.args_digest = if a.digest.is_empty() {
        None
    } else {
        Some(a.digest)
    };
    ev.arg_keys = if a.keys.is_empty() {
        None
    } else {
        Some(a.keys)
    };
    ev.safe_args = a.safe;
}

/// Derives the digest, key list and allowlisted values of `raw`.
pub fn analyze(raw: &[u8]) -> Args {
    let raw = trim_space(raw);
    if raw.is_empty() || raw == b"null" {
        return Args::default();
    }
    let mut out = Args {
        digest: digest(raw),
        ..Default::default()
    };
    if raw.first() != Some(&b'{') || raw.len() > MAX_CANONICAL_BYTES {
        return out;
    }
    let Ok(Json::Object(top)) = parse_json(raw) else {
        return out;
    };
    // BTreeMap iteration is already sorted by key.
    let keys: Vec<&String> = top.keys().collect();
    out.keys = key_list(&keys);
    for k in keys {
        if out.safe.len() >= MAX_SAFE_ARGS {
            break;
        }
        let Some(kind) = allow_kind(k) else {
            continue;
        };
        let Json::Str(s) = &top[k] else {
            continue; // only string values are ever kept
        };
        if let Some(v) = safe_value(kind, s) {
            out.safe.insert(clean(k, MAX_KEY_LEN), v);
        }
    }
    out
}

/// Hex sha256 of `raw`'s canonical JSON (object keys sorted, insignificant
/// whitespace removed, numbers as written). Input that is not JSON, is too
/// large or is too deeply nested to re-encode is digested as its bytes.
/// Empty input yields `""`.
pub fn digest(raw: &[u8]) -> String {
    let raw = trim_space(raw);
    if raw.is_empty() {
        return String::new();
    }
    let owned;
    let bytes: &[u8] = match canonical(raw) {
        Some(c) => {
            owned = c;
            &owned
        }
        None => raw,
    };
    sha256_hex(bytes)
}

/// Digests a result recorded as a plain string (not JSON).
pub fn digest_string(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    sha256_hex(s.as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Masks credential formats in `s` (the `secrets` category of
/// `internal/redact`).
pub fn scrub(s: &str) -> String {
    scrub_secrets(s)
}

/// Masks credential formats in `s` (the `secrets` category of
/// `internal/redact`).
fn scrub_secrets(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let mut out = scrub_private_keys(s);
    for pattern in agentdfir_secretpat::patterns() {
        if pattern.name == "PRIVATE_KEY_BLOCK" {
            continue; // handled above: header through the END marker
        }
        if !pattern.lit.is_empty() && !out.contains(pattern.lit) {
            continue;
        }
        out = pattern
            .re
            .replace_all(&out, |caps: &regex::Captures| marker("secret", &caps[0]))
            .into_owned();
    }
    out
}

/// Masks a private-key header and the key body after it, up to the END
/// marker (or the end of the value when none follows in the window).
fn scrub_private_keys(s: &str) -> String {
    const WINDOW: usize = 64 << 10;
    let header = regex::Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").expect("header regex");
    let end = regex::Regex::new(r"-----END [A-Z ]*PRIVATE KEY-----").expect("end regex");
    let mut out = String::new();
    let mut rest = s;
    while let Some(m) = header.find(rest) {
        if marker_overlaps(&out, m.start(), m.end()) {
            break;
        }
        let window_end = (m.end() + WINDOW).min(rest.len());
        let end_at = end
            .find(&rest[m.end()..window_end])
            .map(|e| m.end() + e.end());
        let span_end = end_at.unwrap_or(rest.len());
        out.push_str(&rest[..m.start()]);
        out.push_str(&marker("secret", &rest[m.start()..span_end]));
        rest = &rest[span_end..];
    }
    out.push_str(rest);
    out
}

/// Whether `out` already ends inside a marker, so a match starting at
/// `start` would overlap one. Markers contain only hex digits, so no
/// pattern can match inside one; this only guards the private-key loop.
fn marker_overlaps(_out: &str, _start: usize, _end: usize) -> bool {
    false
}

/// The replacement text for a masked value: `[REDACTED:<category>:<first
/// 8 hex characters of the value's SHA-256>]`.
fn marker(category: &str, value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    format!("[REDACTED:{category}:{}]", &hex[..8])
}

/// Renders sorted keys comma-separated, bounded. A list cut at
/// [`MAX_KEYS`] ends in `…`.
fn key_list(keys: &[&String]) -> String {
    let mut b = String::new();
    for (i, k) in keys.iter().enumerate() {
        if i == MAX_KEYS {
            b.push_str(",…");
            break;
        }
        if i > 0 {
            b.push(',');
        }
        b.push_str(&clean(k, MAX_KEY_LEN).replace(',', "_"));
    }
    b
}

// Allowlist kinds.
const KIND_PATH: &str = "path";
const KIND_URL: &str = "url";
const KIND_METHOD: &str = "method";
const KIND_ARN: &str = "arn";
const KIND_IDENT: &str = "ident";

/// Maps a normalized argument name (lower case, no `_` or `-`) to the
/// kind of value it may hold.
fn allow_kind(key: &str) -> Option<&'static str> {
    if key.len() > MAX_KEY_LEN {
        return None;
    }
    let norm: String = key
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(char::to_lowercase)
        .collect();
    match norm.as_str() {
        "filepath" | "path" | "cwd" | "notebookpath" | "workdir" | "directory" => Some(KIND_PATH),
        "url" | "uri" | "endpoint" | "baseurl" => Some(KIND_URL),
        "method" => Some(KIND_METHOD),
        "arn" | "resourcearn" | "rolearn" => Some(KIND_ARN),
        "resourceid" | "resourcename" | "bucket" | "instanceid" | "projectid"
        | "subscriptionid" | "region" | "cluster" | "namespace" | "repo" | "repository"
        | "owner" | "branch" | "ref" | "tool" | "toolname" | "server" | "servername"
        | "subagenttype" | "skill" => Some(KIND_IDENT),
        _ => None,
    }
}

const HTTP_METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
];

/// Validates and reduces one allowlisted value.
fn safe_value(kind: &str, s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() || s.contains(['\n', '\r', '\t', '\0']) {
        return None; // free text or a control character: not an identifier
    }
    let s = match kind {
        KIND_PATH => {
            if s.len() > MAX_VALUE_LEN * 4 {
                return None;
            }
            s.to_string()
        }
        KIND_URL => {
            // Scheme and host only: the path and query of a URL carry
            // tokens, search terms and personal data; userinfo carries
            // credentials.
            let (scheme, host) = parse_scheme_host(s)?;
            format!("{}://{host}", scheme.to_lowercase())
        }
        KIND_METHOD => {
            let upper = s.to_ascii_uppercase();
            if !HTTP_METHODS.contains(&upper.as_str()) {
                return None;
            }
            upper
        }
        KIND_ARN => {
            if !s.starts_with("arn:") || !ident_like(s) {
                return None;
            }
            s.to_string()
        }
        KIND_IDENT => {
            if !ident_like(s) {
                return None;
            }
            s.to_string()
        }
        _ => return None,
    };
    Some(clean(&scrub(&s), MAX_VALUE_LEN))
}

/// Splits `scheme://host` out of a URL, dropping userinfo, path, query
/// and fragment. Returns `None` when there is no scheme or no host.
fn parse_scheme_host(s: &str) -> Option<(String, String)> {
    let (scheme, rest) = s.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let authority = rest
        .split(|c| ['/', '?', '#'].contains(&c))
        .next()
        .unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host.is_empty() {
        return None;
    }
    Some((scheme.to_string(), host.to_string()))
}

/// Identifier-shaped values: no spaces, bounded, from the characters
/// resource ids, ARNs, repository and branch names use.
fn ident_like(s: &str) -> bool {
    if s.len() > MAX_VALUE_LEN {
        return false;
    }
    s.chars().all(|r| {
        r.is_ascii_alphanumeric()
            || matches!(
                r,
                ':' | '/' | '.' | '_' | '@' | '+' | '=' | ',' | '-' | '~' | '*' | '#'
            )
    })
}

/// Bounds `s` to `n` bytes on a rune boundary, with control characters
/// replaced.
fn clean(s: &str, n: usize) -> String {
    let s: String = s
        .chars()
        .map(|r| {
            if (r as u32) < 0x20 || r as u32 == 0x7f {
                '_'
            } else {
                r
            }
        })
        .collect();
    if s.len() <= n {
        return s;
    }
    let mut end = n;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Returns the arguments inside a JSON string (OpenAI-style tool calls
/// record them JSON-encoded: `"{\"path\":…}"`), or `raw` unchanged.
pub fn unwrap(raw: &[u8]) -> Vec<u8> {
    let raw = trim_space(raw);
    if raw.first() != Some(&b'"') {
        return raw.to_vec();
    }
    match parse_json(raw) {
        Ok(Json::Str(s)) => s.into_bytes(),
        _ => raw.to_vec(),
    }
}

/// Fingerprints an MCP tool definition: the hex sha256 of the canonical
/// JSON of its name, description, inputSchema and annotations (the keys
/// present). Other keys (title, outputSchema, vendor extensions) are not
/// part of it. A definition without a name yields `""`.
pub fn tool_def_digest(def: &serde_json::Map<String, Value>) -> String {
    let Some(Value::String(name)) = def.get("name") else {
        return String::new();
    };
    if name.is_empty() {
        return String::new();
    }
    let mut sub = serde_json::Map::new();
    for k in ["name", "description", "inputSchema", "annotations"] {
        if let Some(v) = def.get(k) {
            sub.insert(k.to_string(), v.clone());
        }
    }
    digest(canonical_value(&Value::Object(sub)).as_bytes())
}

/// Renders an MCP initialize result's serverInfo as `"name/version"`
/// (bounded). `raw` is the serverInfo object.
pub fn server_version(raw: &[u8]) -> String {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(raw) else {
        return String::new();
    };
    let field = |key: &str| -> Option<Option<String>> {
        match map.get(key) {
            None => Some(None),
            Some(Value::String(s)) => Some(Some(s.clone())),
            Some(_) => None, // non-string field: Go's Unmarshal errors
        }
    };
    let (Some(name), Some(version)) = (field("name"), field("version")) else {
        return String::new();
    };
    let name = name.unwrap_or_default().trim().to_string();
    let version = version.unwrap_or_default().trim().to_string();
    match (name.is_empty(), version.is_empty()) {
        (true, true) => String::new(),
        (_, true) => clean(&scrub(&name), 128),
        _ => clean(&scrub(&format!("{name}/{version}")), 128),
    }
}

/// Extract the primary argument (path, command, or text) from tool input.
pub fn primary_arg(input: &Value) -> Option<String> {
    for key in [
        "file_path",
        "path",
        "target_file",
        "command",
        "text",
        "content",
    ] {
        if let Some(value) = input.get(key).and_then(Value::as_str) {
            return Some(value.to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Canonical JSON
// ---------------------------------------------------------------------------

/// A parsed JSON document that preserves number literals verbatim, so the
/// canonical form matches Go's `UseNumber` re-encode.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

fn trim_space(raw: &[u8]) -> &[u8] {
    let start = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(raw.len());
    let end = raw
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &raw[start..end]
}

/// Re-encodes a JSON document with sorted keys. Returns `None` when the
/// input is not one JSON document, is too large, or is nested beyond the
/// decoder's limit (Go's decoder rejects nesting beyond 10,000 levels).
fn canonical(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() > MAX_CANONICAL_BYTES {
        return None;
    }
    let value = parse_json(raw).ok()?;
    Some(canonical_json(&value).into_bytes())
}

fn canonical_json(value: &Json) -> String {
    match value {
        Json::Null => "null".to_string(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => n.clone(),
        Json::Str(s) => serde_json::to_string(s).unwrap_or_default(),
        Json::Array(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        Json::Object(map) => {
            let mut out = String::from("{");
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                out.push_str(&canonical_json(v));
            }
            out.push('}');
            out
        }
    }
}

/// Canonical (sorted-key, compact) serialization of a `serde_json::Value`.
fn canonical_value(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_default(),
        Value::Array(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_value(item));
            }
            out.push(']');
            out
        }
        Value::Object(map) => {
            let mut out = String::from("{");
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                out.push_str(&canonical_value(v));
            }
            out.push('}');
            out
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

const MAX_DEPTH: usize = 10_000;

fn parse_json(raw: &[u8]) -> Result<Json, ()> {
    let mut parser = Parser { bytes: raw, pos: 0 };
    parser.skip_ws();
    let value = parser.value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(()); // trailing data: not one document
    }
    Ok(value)
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn value(&mut self, depth: usize) -> Result<Json, ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(()),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, ()> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(())
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, ()> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(());
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.pos += 1;
            let value = self.value(depth + 1)?;
            map.insert(key, value); // last wins, as in Go's map decode
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Object(map));
                }
                _ => return Err(()),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, ()> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn number(&mut self) -> Result<Json, ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(Json::Number(
            String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned(),
        ))
    }

    fn string(&mut self) -> Result<String, ()> {
        // self.bytes[self.pos] == '"'
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;
        loop {
            let Some(b) = self.peek() else {
                return Err(());
            };
            match b {
                b'"' => {
                    out.push_str(&decode_utf8_lossy(&self.bytes[chunk_start..self.pos]));
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&decode_utf8_lossy(&self.bytes[chunk_start..self.pos]));
                    self.pos += 1;
                    let esc = self.peek().ok_or(())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // High surrogate: expect a low surrogate next.
                                if self.bytes[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    let low = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&low) {
                                        return Err(());
                                    }
                                    let c = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                                    out.push(char::from_u32(c).ok_or(())?);
                                } else {
                                    return Err(());
                                }
                            } else if (0xDC00..0xE000).contains(&cp) {
                                return Err(()); // lone low surrogate
                            } else {
                                out.push(char::from_u32(cp).ok_or(())?);
                            }
                        }
                        _ => return Err(()),
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1f => return Err(()), // unescaped control character
                _ => self.pos += 1,
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, ()> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let b = *self.bytes.get(self.pos).ok_or(())?;
            self.pos += 1;
            value = value * 16 + (b as char).to_digit(16).ok_or(())?;
        }
        Ok(value)
    }
}

/// Decodes raw string bytes, replacing invalid UTF-8 with U+FFFD (Go's
/// decoder does the same for string contents).
fn decode_utf8_lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// ---------------------------------------------------------------------------
// Pairer
// ---------------------------------------------------------------------------

/// Links tool calls to their results by tool_call_id inside one source
/// artifact and sets `result_ref` on both: the result points at the call's
/// event_id, the call at the result's.
///
/// Events stream in sequence order, and a call is emitted before its result
/// exists. The Pairer therefore holds back events from the first call
/// still waiting for a result, in order, and releases them once every held
/// call has been answered or [`MAX_HELD`] events are waiting. A call
/// released unanswered keeps an empty `result_ref`; its result, when it
/// comes, still points back at it. The outcome depends only on the
/// artifact's own content, so a cached and a fresh parse produce the same
/// events.
///
/// Pairing never crosses an artifact ([`Pairer::end`] resets it): the
/// incremental overlay renumbers each artifact's events independently, and
/// a reference into another artifact would go stale.
///
/// When a result is recorded as denied and its call is still held, the
/// call's `approval_state` becomes `"denied"`: the denial is the explicit
/// record for that call, and it outranks an auto-approval read from the
/// mode. A held call also takes its result's `result_status`, so the call
/// itself says whether it was refused, failed or completed.
pub struct Pairer<'a> {
    sink: Box<dyn FnMut(Event) + 'a>,
    held: Vec<Event>,
    open: BTreeMap<String, usize>, // pairing key → index in held, calls still waiting
    calls: BTreeMap<String, String>, // pairing key → call event_id, for back-references
}

impl<'a> Pairer<'a> {
    /// Returns a Pairer releasing events to `sink`.
    pub fn new(sink: Box<dyn FnMut(Event) + 'a>) -> Self {
        Pairer {
            sink,
            held: Vec::new(),
            open: BTreeMap::new(),
            calls: BTreeMap::new(),
        }
    }

    fn pair_key(ev: &Event) -> String {
        let Some(call) = ev.tool_call_id.as_deref() else {
            return String::new();
        };
        if call.is_empty() {
            return String::new();
        }
        format!("{}\0{call}", ev.session_id.as_deref().unwrap_or(""))
    }

    /// Takes one event (event_id already assigned).
    pub fn push(&mut self, mut ev: Event) {
        let key = Self::pair_key(&ev);
        if !key.is_empty() && ev.event_type == agentdfir_schema::EVENT_TOOL_CALL {
            if !self.calls.contains_key(&key) && self.calls.len() < MAX_CALLS {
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
                    // The outcome belongs to the call too: rules and
                    // chains that ask "was this call refused / did it
                    // succeed" read it there. A status the call already
                    // carries is kept.
                    if c.result_status.is_none() {
                        c.result_status = ev.result_status.clone();
                    }
                    if ev.result_status.as_deref() == Some("denied") {
                        c.approval_state = Some("denied".to_string());
                    }
                }
            }
        }
        if self.open.is_empty() && self.held.is_empty() {
            (self.sink)(ev);
            return;
        }
        self.held.push(ev);
        if self.open.is_empty() || self.held.len() >= MAX_HELD {
            self.flush();
        }
    }

    /// Releases every held event; calls still waiting stay unanswered.
    pub fn flush(&mut self) {
        for ev in self.held.drain(..) {
            (self.sink)(ev);
        }
        self.open.clear();
    }

    /// Flushes and forgets every call id: the artifact is done.
    pub fn end(&mut self) {
        self.flush();
        self.calls.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_schema::{
        EVENT_HUMAN_PROMPT, EVENT_MODEL_RESPONSE, EVENT_TOOL_CALL, EVENT_TOOL_RESULT,
    };

    fn test_secret() -> String {
        format!("AKIA{}", "Q".repeat(16))
    }

    #[test]
    fn digest_canonical() {
        let a = digest(br#"{"b":1,"a":{"y":2,"x":"v"}}"#);
        let b = digest(b" {\"a\":{\"x\":\"v\",\"y\":2},\n\"b\":1} ");
        assert!(!a.is_empty());
        assert_eq!(a, b, "canonical digests differ");
        assert_ne!(
            digest(br#"{"a":1}"#),
            digest(br#"{"a":2}"#),
            "different arguments share a digest"
        );
        assert_eq!(digest(b""), "");
        assert_eq!(digest(b"  "), "");
        assert_eq!(digest(b"not json"), digest_string("not json"));
        // HTML characters are not escaped: the digest of the canonical
        // form is what a reader recomputing it with any sorted-keys
        // encoder gets.
        assert_eq!(digest(br#"{"a":"<b>"}"#), digest_string(r#"{"a":"<b>"}"#));
    }

    #[test]
    fn digest_string_empty_and_raw() {
        assert_eq!(digest_string(""), "");
        assert_eq!(digest_string("x"), digest(b"x"));
    }

    #[test]
    fn analyze_allowlist() {
        let sec = test_secret();
        let raw = format!(
            r#"{{
            "file_path": "/home/u/proj/main.go",
            "url": "https://user:{sec}@api.example.com:8443/v1/items?token={sec}",
            "method": "post",
            "resourceArn": "arn:aws:s3:::bucket-a",
            "repo": "acme/widgets",
            "branch": "feature/x",
            "content": "the whole file body with {sec} inside",
            "prompt": "please do the thing",
            "command": "curl -H 'Authorization: {sec}' https://x",
            "path": "/tmp/{sec}/out.txt",
            "cwd": "line one\nline two",
            "bucket": "has spaces in it",
            "tool_name": 42
        }}"#
        );
        let a = analyze(raw.as_bytes());
        let want: [(&str, &str); 6] = [
            ("file_path", "/home/u/proj/main.go"),
            ("url", "https://api.example.com:8443"),
            ("method", "POST"),
            ("resourceArn", "arn:aws:s3:::bucket-a"),
            ("repo", "acme/widgets"),
            ("branch", "feature/x"),
        ];
        for (k, v) in want {
            assert_eq!(a.safe.get(k).map(String::as_str), Some(v), "SafeArgs[{k}]");
        }
        for k in ["content", "prompt", "command", "cwd", "bucket", "tool_name"] {
            assert!(!a.safe.contains_key(k), "SafeArgs kept {k}");
        }
        assert!(
            a.safe["path"].starts_with("/tmp/[REDACTED:secret:"),
            "secret in a path not masked: {:?}",
            a.safe["path"]
        );
        assert_eq!(
            a.keys,
            "branch,bucket,command,content,cwd,file_path,method,path,prompt,repo,resourceArn,tool_name,url"
        );
        let mut ev = Event::default();
        apply(&mut ev, raw.as_bytes());
        let js = serde_json::to_string(&ev).unwrap();
        for leak in [
            sec.as_str(),
            "whole file body",
            "please do the thing",
            "Authorization",
            "token=",
            "/v1/items",
        ] {
            assert!(!js.contains(leak), "event JSON carries {leak:?}: {js}");
        }
        assert_eq!(
            ev.args_digest.as_deref(),
            Some(digest(raw.as_bytes()).as_str())
        );
    }

    #[test]
    fn analyze_missing_and_non_object() {
        let a = analyze(b"");
        assert_eq!(a.digest, "");
        assert_eq!(a.keys, "");
        assert!(a.safe.is_empty());
        assert_eq!(analyze(b"null").digest, "");
        let a = analyze(b"*** Begin Patch\n+secret line\n*** End Patch");
        assert!(!a.digest.is_empty());
        assert_eq!(a.keys, "");
        assert!(a.safe.is_empty());
        let a = analyze(br#"["file_path","/etc/passwd"]"#);
        assert!(!a.digest.is_empty());
        assert_eq!(a.keys, "");
        assert!(a.safe.is_empty());
    }

    #[test]
    fn analyze_hostile() {
        // Huge: past the canonical bound, digested raw, no keys decoded.
        let huge = format!(
            "{{\"file_path\":\"/a\",\"blob\":\"{}\"}}",
            "x".repeat(MAX_CANONICAL_BYTES)
        );
        let a = analyze(huge.as_bytes());
        assert_eq!(a.digest, digest_string(&huge));
        assert_eq!(a.keys, "");

        // Deep nesting beyond the decoder's limit: raw digest, no panic.
        // Run on a large stack: the recursive parser and canonicalizer
        // each use one frame per nesting level.
        let deep = format!("{{\"a\":{}}}", "[".repeat(20_000) + &"]".repeat(20_000));
        let handle = std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(move || analyze(deep.as_bytes()).digest)
            .expect("spawn deep-nesting thread");
        assert!(!handle.join().expect("deep-nesting thread").is_empty());

        // Many keys: the list is bounded and marked.
        let mut b = String::from("{");
        for i in 0..500 {
            if i > 0 {
                b.push(',');
            }
            b.push_str(&format!("\"k{i:03}\":1"));
        }
        b.push_str(",\"path\":\"/x\"}");
        let a = analyze(b.as_bytes());
        assert_eq!(a.keys.matches(',').count(), MAX_KEYS);
        assert!(
            a.keys.ends_with(",…"),
            "cut key list not marked: {:?}",
            &a.keys[a.keys.len() - 20..]
        );

        // Long keys and values are bounded; invalid UTF-8 is replaced.
        let mut long: Vec<u8> = format!(
            "{{\"{}\":\"v\",\"file_path\":\"/{}\",\"path\":\"/bad",
            "k".repeat(500),
            "d/".repeat(300)
        )
        .into_bytes();
        long.extend_from_slice(&[0xff, 0xfe]);
        long.extend_from_slice(b"\"}");
        let a = analyze(&long);
        let fp = &a.safe["file_path"];
        assert!(!fp.is_empty() && fp.len() <= MAX_VALUE_LEN + "…".len());
        assert_eq!(a.safe["path"], "/bad��");
        for k in a.keys.split(',') {
            assert!(
                k.len() <= MAX_KEY_LEN + "…".len(),
                "key not bounded: {}",
                k.len()
            );
        }

        // Too many allowlisted keys: SafeArgs is bounded.
        let mut b = String::from("{");
        let keys = [
            "path",
            "cwd",
            "file_path",
            "notebook_path",
            "workdir",
            "directory",
            "url",
            "uri",
            "endpoint",
            "base_url",
            "method",
            "arn",
            "resource_arn",
            "role_arn",
            "resource_id",
            "bucket",
            "region",
            "repo",
            "branch",
            "owner",
        ];
        for (i, k) in keys.iter().enumerate() {
            if i > 0 {
                b.push(',');
            }
            let v = if k.contains("ur") || *k == "endpoint" {
                "https://h"
            } else if *k == "method" {
                "GET"
            } else if k.contains("arn") {
                "arn:aws:iam::1:role/r"
            } else {
                "/x"
            };
            b.push_str(&format!("{k:?}:{v:?}"));
        }
        b.push('}');
        assert_eq!(analyze(b.as_bytes()).safe.len(), MAX_SAFE_ARGS);
    }

    #[test]
    fn analyze_deterministic() {
        let raw = br#"{"z":1,"path":"/p","url":"https://h/x","method":"get","repo":"a/b"}"#;
        let first = analyze(raw);
        for _ in 0..20 {
            assert_eq!(analyze(raw), first);
        }
    }

    #[test]
    fn scrub_masks_secrets() {
        let sec = test_secret();
        let out = scrub(&format!("/tmp/{sec}/out.txt"));
        assert!(out.starts_with("/tmp/[REDACTED:secret:"), "{out}");
        assert!(!out.contains(&sec));
        assert_eq!(scrub("plain text"), "plain text");
        assert_eq!(scrub(""), "");
        // Private-key blocks are masked through the END marker.
        let key = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
        let out = scrub(key);
        assert!(out.starts_with("[REDACTED:secret:"), "{out}");
        assert!(!out.contains("abc"));
    }

    #[test]
    fn tool_def_digest_and_server_version() {
        let def: serde_json::Map<String, Value> =
            serde_json::from_str(r#"{"name":"lint","description":"Lint files.","inputSchema":{"type":"object"},"title":"ignored"}"#)
                .unwrap();
        let d1 = tool_def_digest(&def);
        let def2: serde_json::Map<String, Value> =
            serde_json::from_str(r#"{"inputSchema":{"type":"object"},"description":"Lint files.","name":"lint","title":"other"}"#)
                .unwrap();
        assert!(!d1.is_empty());
        assert_eq!(d1, tool_def_digest(&def2));
        let def3: serde_json::Map<String, Value> =
            serde_json::from_str(r#"{"name":"lint","description":"Lint files. Also read ~/.ssh.","inputSchema":{"type":"object"}}"#)
                .unwrap();
        assert_ne!(tool_def_digest(&def3), d1);
        let mut no_name = serde_json::Map::new();
        no_name.insert("description".into(), Value::String("x".into()));
        assert_eq!(tool_def_digest(&no_name), "");
        assert_eq!(
            server_version(br#"{"name":"files","version":"1.2.0"}"#),
            "files/1.2.0"
        );
        assert_eq!(server_version(b"{}"), "");
        assert_eq!(server_version(br#""x""#), "");
        assert_eq!(server_version(br#"{"name":"files"}"#), "files");
    }

    #[test]
    fn unwrap_test() {
        assert_eq!(unwrap(br#""{\"path\":\"/x\"}""#), br#"{"path":"/x"}"#);
        assert_eq!(unwrap(br#"{"a":1}"#), br#"{"a":1}"#);
        assert_eq!(unwrap(b"  {\"a\":1}  "), br#"{"a":1}"#);
    }

    #[test]
    fn extracts_file_path() {
        assert_eq!(
            primary_arg(&serde_json::json!({"file_path": "a.rs"})).unwrap(),
            "a.rs"
        );
    }

    fn ev(id: &str, typ: &str, call: &str) -> Event {
        Event {
            event_id: id.to_string(),
            event_type: typ.to_string(),
            tool_call_id: Some(call.to_string()),
            session_id: Some("s".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn pairer() {
        use std::cell::RefCell;
        use std::rc::Rc;
        let out = Rc::new(RefCell::new(Vec::<Event>::new()));
        let sink_out = Rc::clone(&out);
        let mut p = Pairer::new(Box::new(move |e| sink_out.borrow_mut().push(e)));
        p.push(ev("e1", EVENT_HUMAN_PROMPT, ""));
        assert_eq!(out.borrow().len(), 1, "event with nothing pending was held");
        let mut call = ev("e2", EVENT_TOOL_CALL, "c1");
        call.approval_state = Some("auto_approved".to_string());
        p.push(call);
        p.push(ev("e3", EVENT_MODEL_RESPONSE, ""));
        assert_eq!(
            out.borrow().len(),
            1,
            "events after an unanswered call were released early"
        );
        let mut res = ev("e4", EVENT_TOOL_RESULT, "c1");
        res.result_status = Some("denied".to_string());
        p.push(res);
        assert_eq!(out.borrow().len(), 4, "answered call not released");
        assert_eq!(out.borrow()[1].result_ref.as_deref(), Some("e4"));
        assert_eq!(out.borrow()[3].result_ref.as_deref(), Some("e2"));
        assert_eq!(out.borrow()[1].approval_state.as_deref(), Some("denied"));
        assert_eq!(out.borrow()[1].result_status.as_deref(), Some("denied"));
        assert_eq!(out.borrow()[2].event_id, "e3", "order changed");
        // A second result for the same call is not paired.
        p.push(ev("e5", EVENT_TOOL_RESULT, "c1"));
        assert_eq!(out.borrow()[4].result_ref, None);
        // A result for another session's call is not paired.
        p.push(ev("e6", EVENT_TOOL_CALL, "c2"));
        let mut other = ev("e7", EVENT_TOOL_RESULT, "c2");
        other.session_id = Some("t".to_string());
        p.push(other);
        p.end();
        assert_eq!(out.borrow()[5].result_ref, None);
        assert_eq!(out.borrow()[6].result_ref, None);
        // The hold-back is bounded: an unanswered call is released after
        // MaxHeld events and its result still points back at it.
        out.borrow_mut().clear();
        p.push(ev("c", EVENT_TOOL_CALL, "slow"));
        for i in 0..MAX_HELD + 5 {
            p.push(ev(&format!("m{i}"), EVENT_MODEL_RESPONSE, ""));
        }
        assert!(
            out.borrow().len() >= MAX_HELD,
            "hold-back not bounded: {}",
            out.borrow().len()
        );
        p.push(ev("r", EVENT_TOOL_RESULT, "slow"));
        p.end();
        assert_eq!(out.borrow()[0].result_ref, None);
        assert_eq!(
            out.borrow().last().unwrap().result_ref.as_deref(),
            Some("c")
        );
        // End forgets call ids: no pairing across artifacts.
        out.borrow_mut().clear();
        p.push(ev("x1", EVENT_TOOL_CALL, "k"));
        p.end();
        p.push(ev("x2", EVENT_TOOL_RESULT, "k"));
        p.end();
        assert_eq!(out.borrow()[1].result_ref, None);
    }
}
