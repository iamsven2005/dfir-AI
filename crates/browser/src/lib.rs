#![allow(clippy::field_reassign_with_default)]
//! AI-service sessions recovered from browser history databases
//! collected with `--include-browser`: Chromium-family `History`,
//! Firefox `places.sqlite`, Safari `History.db`.
//!
//! Port of `.upstream/internal/parsers/browser`. Evidence class
//! `"browser-history"`: a row proves the browser recorded a visit to a
//! URL at a time, nothing more. Only rows whose URL belongs to a service
//! in [`SERVICES`] leave this crate; every other URL and title is dropped
//! as soon as it is classified. History never produces conversation
//! content, prompts or tool calls.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use agentdfir_casepkg::{read_manifest, ArtifactRecord, Store, STATUS_OK};
use agentdfir_schema::{
    Normalized, ACTOR_HUMAN, ACTOR_SYSTEM, EVENT_SESSION_META, EVENT_TRACE_GAP, STATE_OBSERVED,
    STATE_UNKNOWN,
};
use regex::Regex;
use rusqlite::types::Value;
use rusqlite::Connection;
use thiserror::Error;

/// Artifact type the browser collector writes.
pub const CATEGORY: &str = "browser_history";
/// Product id events carry.
pub const PRODUCT: &str = "browser";
/// Evidence class these events can prove.
pub const EVIDENCE_CLASS: &str = "browser-history";
/// Event-id format rendered from the sequence number.
pub const ID_FORMAT: &str = "evt-br-%06d";
/// Normalized-event schema version (Go `version.SchemaVersion`).
pub const SCHEMA_VERSION: &str = "0.1";
/// Bound on one database image held in memory while it is walked.
pub const MAX_DB_BYTES: i64 = 512 << 20;
/// AI-service visit rows emitted from one database.
pub const MAX_VISITS_PER_DB: usize = 200_000;

pub const KIND_CONVERSATION: &str = "conversation";
pub const KIND_SHARE: &str = "share";
pub const KIND_GPT: &str = "gpt";
pub const KIND_PROJECT: &str = "project";
pub const KIND_PAGE: &str = "page";
pub const KIND_PLAYGROUND: &str = "playground";
pub const KIND_CONSOLE: &str = "console";
pub const KIND_SETTINGS: &str = "settings";
pub const KIND_APP: &str = "app";

/// Chromium clock: microseconds since 1601-01-01.
pub const CLOCK_WEBKIT: &str = "WebKit µs since 1601-01-01";
/// Firefox clock: microseconds since 1970-01-01.
pub const CLOCK_PR_TIME: &str = "PRTime µs since 1970-01-01";
/// Safari clock: seconds since 2001-01-01.
pub const CLOCK_COCOA: &str = "Cocoa s since 2001-01-01";

const MAX_URL: usize = 8 << 10;
const MAX_TITLE: usize = 160;

#[derive(Debug, Error)]
pub enum BrowserError {
    #[error("read manifest: {0}")]
    Manifest(#[from] agentdfir_casepkg::CasePkgError),
    #[error("{0}")]
    Msg(String),
}

impl From<String> for BrowserError {
    fn from(s: String) -> Self {
        BrowserError::Msg(s)
    }
}

/// One route: a URL path pattern mapped to a page kind. `id` is the
/// capture group holding the conversation/share/object id (0 = none).
/// `query`, when set, takes the id from that query parameter instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub pattern: &'static str,
    pub kind: &'static str,
    pub id: usize,
    pub query: &'static str,
}

impl Route {
    pub const fn new(pattern: &'static str, kind: &'static str, id: usize) -> Self {
        Route {
            pattern,
            kind,
            id,
            query: "",
        }
    }
    pub const fn with_query(
        pattern: &'static str,
        kind: &'static str,
        query: &'static str,
    ) -> Self {
        Route {
            pattern,
            kind,
            id: 0,
            query,
        }
    }
}

/// One AI service recognized in browser history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub key: &'static str,
    pub name: &'static str,
    pub hosts: &'static [&'static str],
    /// When set, restricts the service to URLs under this path prefix.
    pub path_prefix: &'static str,
    pub routes: &'static [Route],
}

const fn r(pattern: &'static str, kind: &'static str, id: usize) -> Route {
    Route::new(pattern, kind, id)
}

/// The maintained table of AI-service URLs. Hosts match exactly or as a
/// dot-separated suffix (`www.perplexity.ai` matches `perplexity.ai`);
/// `chatgpt.com.evil.example` matches nothing. Routes are tried in
/// order; the first match wins and an unmatched path on a listed host is
/// [`KIND_APP`].
pub static SERVICES: &[Service] = &[
    Service {
        key: "chatgpt",
        name: "ChatGPT",
        hosts: &["chatgpt.com", "chat.openai.com"],
        path_prefix: "",
        routes: &[
            r(r"^/g/[^/]+/c/([A-Za-z0-9-]+)", KIND_CONVERSATION, 1),
            r(r"^/c/([A-Za-z0-9-]+)", KIND_CONVERSATION, 1),
            r(r"^/share/(?:e/)?([A-Za-z0-9-]+)", KIND_SHARE, 1),
            r(r"^/g/(g-p-[A-Za-z0-9-]+)/project", KIND_PROJECT, 1),
            r(r"^/g/([A-Za-z0-9-]+)", KIND_GPT, 1),
            r(r"^/settings", KIND_SETTINGS, 0),
        ],
    },
    Service {
        key: "claude",
        name: "Claude",
        hosts: &["claude.ai"],
        path_prefix: "",
        routes: &[
            r(r"^/chat/([0-9A-Fa-f-]{8,})", KIND_CONVERSATION, 1),
            r(r"^/share/([0-9A-Fa-f-]{8,})", KIND_SHARE, 1),
            r(r"^/project/([0-9A-Fa-f-]{8,})", KIND_PROJECT, 1),
            r(r"^/settings", KIND_SETTINGS, 0),
        ],
    },
    Service {
        key: "gemini",
        name: "Gemini",
        hosts: &["gemini.google.com"],
        path_prefix: "",
        routes: &[
            r(r"^/(?:u/\d+/)?app/([0-9A-Fa-f]{6,})", KIND_CONVERSATION, 1),
            r(
                r"^/(?:u/\d+/)?gem/([^/?#]+)(?:/([0-9A-Fa-f]{6,}))?",
                KIND_GPT,
                1,
            ),
            r(r"^/(?:u/\d+/)?share/([0-9A-Za-z]+)", KIND_SHARE, 1),
        ],
    },
    Service {
        key: "gemini",
        name: "Gemini",
        hosts: &["g.co"],
        path_prefix: "/gemini/share/",
        routes: &[r(r"^/gemini/share/([0-9A-Za-z]+)", KIND_SHARE, 1)],
    },
    Service {
        key: "copilot",
        name: "Microsoft Copilot",
        hosts: &["copilot.microsoft.com"],
        path_prefix: "",
        routes: &[
            r(r"^/chats/([A-Za-z0-9_-]+)", KIND_CONVERSATION, 1),
            r(r"^/shares/([A-Za-z0-9_-]+)", KIND_SHARE, 1),
        ],
    },
    Service {
        key: "m365-copilot",
        name: "Microsoft 365 Copilot",
        hosts: &["m365.cloud.microsoft"],
        path_prefix: "/chat",
        routes: &[],
    },
    Service {
        key: "m365-copilot",
        name: "Microsoft 365 Copilot",
        hosts: &["copilot.cloud.microsoft"],
        path_prefix: "",
        routes: &[],
    },
    Service {
        key: "perplexity",
        name: "Perplexity",
        hosts: &["perplexity.ai"],
        path_prefix: "",
        routes: &[
            r(r"^/search/([^/?#]+)", KIND_CONVERSATION, 1),
            r(r"^/page/([^/?#]+)", KIND_PAGE, 1),
            r(r"^/spaces/([^/?#]+)", KIND_PROJECT, 1),
            r(r"^/settings", KIND_SETTINGS, 0),
        ],
    },
    Service {
        key: "deepseek",
        name: "DeepSeek",
        hosts: &["chat.deepseek.com"],
        path_prefix: "",
        routes: &[
            r(r"^/a/chat/s/([A-Za-z0-9-]+)", KIND_CONVERSATION, 1),
            r(r"^/share/([A-Za-z0-9-]+)", KIND_SHARE, 1),
        ],
    },
    Service {
        key: "grok",
        name: "Grok",
        hosts: &["grok.com"],
        path_prefix: "",
        routes: &[
            r(r"^/chat/([A-Za-z0-9-]+)", KIND_CONVERSATION, 1),
            r(r"^/share/([^/?#]+)", KIND_SHARE, 1),
            r(r"^/project/([A-Za-z0-9-]+)", KIND_PROJECT, 1),
        ],
    },
    Service {
        key: "grok",
        name: "Grok",
        hosts: &["x.com", "twitter.com"],
        path_prefix: "/i/grok",
        routes: &[
            r(r"^/i/grok/share/([^/?#]+)", KIND_SHARE, 1),
            Route::with_query(r"^/i/grok", KIND_CONVERSATION, "conversation"),
        ],
    },
    Service {
        key: "mistral",
        name: "Le Chat (Mistral)",
        hosts: &["chat.mistral.ai"],
        path_prefix: "",
        routes: &[r(r"^/chat/([0-9A-Fa-f-]{8,})", KIND_CONVERSATION, 1)],
    },
    Service {
        key: "poe",
        name: "Poe",
        hosts: &["poe.com"],
        path_prefix: "",
        routes: &[
            r(r"^/chat/([A-Za-z0-9]+)", KIND_CONVERSATION, 1),
            r(r"^/s/([A-Za-z0-9]+)", KIND_SHARE, 1),
        ],
    },
    Service {
        key: "huggingchat",
        name: "HuggingChat",
        hosts: &["huggingface.co"],
        path_prefix: "/chat",
        routes: &[
            r(r"^/chat/conversation/([0-9A-Fa-f]+)", KIND_CONVERSATION, 1),
            r(r"^/chat/r/([A-Za-z0-9_-]+)", KIND_SHARE, 1),
            r(r"^/chat/assistant/([0-9A-Fa-f]+)", KIND_GPT, 1),
        ],
    },
    Service {
        key: "meta-ai",
        name: "Meta AI",
        hosts: &["meta.ai"],
        path_prefix: "",
        routes: &[r(r"^/(?:c|prompt)/([A-Za-z0-9_-]+)", KIND_CONVERSATION, 1)],
    },
    Service {
        key: "character-ai",
        name: "Character.AI",
        hosts: &["character.ai"],
        path_prefix: "",
        routes: &[r(r"^/chat/([A-Za-z0-9_-]+)", KIND_CONVERSATION, 1)],
    },
    Service {
        key: "notebooklm",
        name: "NotebookLM",
        hosts: &["notebooklm.google.com"],
        path_prefix: "",
        routes: &[r(r"^/notebook/([0-9A-Fa-f-]{8,})", KIND_PROJECT, 1)],
    },
    Service {
        key: "aistudio",
        name: "Google AI Studio",
        hosts: &["aistudio.google.com"],
        path_prefix: "",
        routes: &[
            r(
                r"^/(?:app/)?prompts/([A-Za-z0-9_-]{6,})",
                KIND_CONVERSATION,
                1,
            ),
            r(r"^/(?:app/)?apikey", KIND_CONSOLE, 0),
        ],
    },
    Service {
        key: "openai-platform",
        name: "OpenAI Platform",
        hosts: &["platform.openai.com"],
        path_prefix: "",
        routes: &[
            r(r"^/playground", KIND_PLAYGROUND, 0),
            r(
                r"^/(?:api-keys|settings|account|usage|organization)",
                KIND_CONSOLE,
                0,
            ),
        ],
    },
    Service {
        key: "anthropic-console",
        name: "Anthropic Console",
        hosts: &["console.anthropic.com", "platform.claude.com"],
        path_prefix: "",
        routes: &[
            r(r"^/workbench(?:/([0-9A-Fa-f-]{8,}))?", KIND_PLAYGROUND, 1),
            r(r"^/(?:settings|account|usage|cost)", KIND_CONSOLE, 0),
        ],
    },
];

struct CompiledRoute {
    re: Regex,
    kind: &'static str,
    id: usize,
    query: &'static str,
}

struct CompiledService {
    key: &'static str,
    name: &'static str,
    hosts: &'static [&'static str],
    path_prefix: &'static str,
    routes: Vec<CompiledRoute>,
}

fn compiled() -> &'static [CompiledService] {
    static COMPILED: OnceLock<Vec<CompiledService>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        SERVICES
            .iter()
            .map(|s| CompiledService {
                key: s.key,
                name: s.name,
                hosts: s.hosts,
                path_prefix: s.path_prefix,
                routes: s
                    .routes
                    .iter()
                    .map(|rt| CompiledRoute {
                        re: Regex::new(rt.pattern).expect("service route pattern compiles"),
                        kind: rt.kind,
                        id: rt.id,
                        query: rt.query,
                    })
                    .collect(),
            })
            .collect()
    })
}

/// Visit classification: the service, the kind of page and the id the URL
/// carries ("" when it carries none).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Match {
    pub service_key: String,
    pub service_name: String,
    pub kind: String,
    pub id: String,
}

/// Classify a URL against [`SERVICES`]. Only http(s) URLs are considered.
pub fn classify(raw: &str) -> Option<Match> {
    if raw.len() > MAX_URL {
        return None;
    }
    let parsed = parse_url(raw)?;
    if parsed.scheme != "http" && parsed.scheme != "https" {
        return None;
    }
    let host = parsed.host.clone();
    if host.is_empty() {
        return None;
    }
    let path = if parsed.path.is_empty() {
        "/"
    } else {
        parsed.path.as_str()
    };
    for s in compiled() {
        if !host_matches(&host, s.hosts) {
            continue;
        }
        if !s.path_prefix.is_empty() && !path.starts_with(s.path_prefix) {
            continue;
        }
        for rt in &s.routes {
            if let Some(caps) = rt.re.captures(path) {
                let mut id = String::new();
                if !rt.query.is_empty() {
                    if let Some(v) = parsed.query_param(rt.query) {
                        if safe_id(&v) {
                            id = v;
                        }
                    }
                } else if rt.id > 0 {
                    if let Some(g) = caps.get(rt.id) {
                        id = g.as_str().to_string();
                    }
                }
                let mut kind = rt.kind.to_string();
                if kind == KIND_CONVERSATION && id.is_empty() {
                    kind = KIND_APP.to_string();
                }
                return Some(Match {
                    service_key: s.key.to_string(),
                    service_name: s.name.to_string(),
                    kind,
                    id,
                });
            }
        }
        return Some(Match {
            service_key: s.key.to_string(),
            service_name: s.name.to_string(),
            kind: KIND_APP.to_string(),
            id: String::new(),
        });
    }
    None
}

fn host_matches(host: &str, hosts: &[&str]) -> bool {
    hosts
        .iter()
        .any(|h| host == *h || host.ends_with(&format!(".{h}")))
}

fn safe_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

struct ParsedUrl {
    scheme: String,
    host: String,
    path: String,
    query: String,
}

fn parse_url(raw: &str) -> Option<ParsedUrl> {
    let (scheme, rest) = raw.split_once(':')?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let rest = rest.strip_prefix("//")?;
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = match hostport.rfind(':') {
        Some(i) if hostport[i + 1..].chars().all(|c| c.is_ascii_digit()) => &hostport[..i],
        _ => hostport,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let (before_query, query) = match tail.split_once('?') {
        Some((p, q)) => (p, q.split('#').next().unwrap_or("")),
        None => (tail, ""),
    };
    let path = before_query.split('#').next().unwrap_or("").to_string();
    Some(ParsedUrl {
        scheme: scheme.to_ascii_lowercase(),
        host,
        path,
        query: query.to_string(),
    })
}

impl ParsedUrl {
    fn query_param(&self, key: &str) -> Option<String> {
        for pair in self.query.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            if percent_decode(k) == key {
                return Some(percent_decode(v));
            }
        }
        None
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// Browser history clocks. Each is converted to UTC and the raw value is
// kept beside it, because a conversion an examiner cannot re-check is an
// opinion, not evidence.
// ---------------------------------------------------------------------------

/// A UTC instant with microsecond precision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnixTime {
    pub secs: i64,
    pub nanos: u32,
}

impl UnixTime {
    pub fn is_zero(&self) -> bool {
        self.secs == 0 && self.nanos == 0
    }
    /// RFC 3339 with six fractional digits, or "" when zero.
    pub fn rfc3339(&self) -> String {
        if self.is_zero() {
            return String::new();
        }
        let days = self.secs.div_euclid(86_400);
        let rem = self.secs.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:06}Z",
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60,
            self.nanos / 1000
        )
    }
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

const WEBKIT_TO_UNIX_SEC: i64 = 11_644_473_600;
const COCOA_TO_UNIX_SEC: i64 = 978_307_200;
const MIN_PLAUSIBLE_SECS: i64 = 946_684_800; // 1995-01-01T00:00:00Z
const MAX_PLAUSIBLE_SECS: i64 = 7_257_542_400; // 2200-01-01T00:00:00Z

fn plausible(secs: i64, nanos: u32) -> Option<UnixTime> {
    if !(MIN_PLAUSIBLE_SECS..=MAX_PLAUSIBLE_SECS).contains(&secs) {
        return None;
    }
    Some(UnixTime { secs, nanos })
}

/// Convert a Chromium visit_time (µs since 1601-01-01).
pub fn webkit_time(us: i64) -> Option<UnixTime> {
    if us <= 0 {
        return None;
    }
    let unix_us = us.checked_sub(WEBKIT_TO_UNIX_SEC * 1_000_000)?;
    plausible(
        unix_us.div_euclid(1_000_000),
        (unix_us.rem_euclid(1_000_000) * 1000) as u32,
    )
}

/// Convert a Firefox visit_date (µs since 1970-01-01).
pub fn pr_time(us: i64) -> Option<UnixTime> {
    if us <= 0 {
        return None;
    }
    plausible(
        us.div_euclid(1_000_000),
        (us.rem_euclid(1_000_000) * 1000) as u32,
    )
}

/// Convert a Safari visit_time (REAL seconds since 2001-01-01).
pub fn cocoa_time(sec: f64) -> Option<UnixTime> {
    if sec <= 0.0 || !sec.is_finite() || sec > 1e10 {
        return None;
    }
    let whole = sec.floor() as i64;
    let frac = (sec - whole as f64) * 1e9;
    plausible(whole + COCOA_TO_UNIX_SEC, frac as u32)
}

/// Convert a Safari visit_time stored as a SQLite value.
pub fn cocoa_time_value(v: &Value) -> Option<UnixTime> {
    match v {
        Value::Real(f) => cocoa_time(*f),
        Value::Integer(i) => cocoa_time(*i as f64),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Package parsing.
// ---------------------------------------------------------------------------

/// Parse every browser history artifact in a sealed package.
pub fn parse_package(pkg_dir: &Path) -> std::result::Result<Normalized, BrowserError> {
    parse_with(pkg_dir, None)
}

/// Parse and emit every event to `sink` instead of accumulating them.
pub fn stream_package(
    pkg_dir: &Path,
    sink: &mut dyn FnMut(agentdfir_schema::Event),
) -> std::result::Result<Normalized, BrowserError> {
    parse_with(pkg_dir, Some(sink))
}

/// Streaming entry point with the overlay's signature. The cache is not
/// used: visits are grouped into sessions across databases (the same
/// conversation opened in two browsers is one session), so an artifact's
/// events depend on the other artifacts in the package.
pub fn stream_package_cached<C>(
    pkg_dir: &Path,
    sink: &mut dyn FnMut(agentdfir_schema::Event),
    _cache: &C,
) -> std::result::Result<Normalized, BrowserError> {
    parse_with(pkg_dir, Some(sink))
}

fn parse_with(
    pkg_dir: &Path,
    sink: Option<&mut dyn FnMut(agentdfir_schema::Event)>,
) -> std::result::Result<Normalized, BrowserError> {
    let man = read_manifest(pkg_dir)?;
    let store = Store::new(pkg_dir, &man);
    let mut p = Parser {
        res: Normalized::default(),
        sink,
        case_id: man.case_id.clone(),
        host: man.host.clone(),
        seq: 0,
        groups: HashMap::new(),
    };
    let current = man.current();
    let mut by_path: HashMap<String, ArtifactRecord> = HashMap::new();
    for a in &current {
        if a.status == STATUS_OK && a.artifact_type == CATEGORY {
            by_path.insert(a.logical_path.clone(), a.clone());
        }
    }
    for a in &current {
        if a.status != STATUS_OK || a.artifact_type != CATEGORY || is_sidecar(&a.logical_path) {
            continue;
        }
        let wal = by_path.get(&format!("{}-wal", a.logical_path)).cloned();
        let journal = by_path
            .get(&format!("{}-journal", a.logical_path))
            .filter(|j| j.size > 0)
            .cloned();
        p.parse_db(&store, a, wal.as_ref(), journal.as_ref());
    }
    p.flush();
    Ok(p.res)
}

struct DbSource {
    art: ArtifactRecord,
    browser: String,
    profile: String,
}

struct Visit {
    src: DbSource,
    match_: Match,
    url: String,
    title: String,
    at: UnixTime,
    raw: String,
    clock: &'static str,
    table: String,
    rowid: i64,
    url_table: String,
    url_row: i64,
    transition: String,
    typed: bool,
    url_visits: i64,
}

struct Group {
    key: String,
    match_: Match,
    title: String,
    title_at: UnixTime,
    visits: Vec<Visit>,
    browsers: HashSet<String>,
    url_counter: HashMap<String, i64>,
}

struct Parser<'a> {
    res: Normalized,
    sink: Option<&'a mut dyn FnMut(agentdfir_schema::Event)>,
    case_id: String,
    host: String,
    seq: i64,
    groups: HashMap<String, Group>,
}

impl Parser<'_> {
    fn read_all(
        &self,
        store: &Store,
        art: &ArtifactRecord,
    ) -> std::result::Result<Vec<u8>, String> {
        store
            .read_all(&art.artifact_id, MAX_DB_BYTES)
            .map_err(|e| e.to_string())
    }

    fn parse_db(
        &mut self,
        store: &Store,
        art: &ArtifactRecord,
        wal_art: Option<&ArtifactRecord>,
        journal: Option<&ArtifactRecord>,
    ) {
        let src = DbSource {
            art: art.clone(),
            browser: browser_name(art),
            profile: profile_of(&art.logical_path),
        };
        let data = match self.read_all(store, art) {
            Ok(d) => d,
            Err(e) => {
                self.gap(
                    &src,
                    "read_failed",
                    &format!("history database not readable: {e}"),
                );
                return;
            }
        };
        let mut wal: Vec<u8> = Vec::new();
        if let Some(w) = wal_art {
            match self.read_all(store, w) {
                Ok(wal_bytes) => wal = wal_bytes,
                Err(e) => {
                    self.note(
                        &src,
                        "wal_unreadable",
                        &format!(
                            "write-ahead log not readable; database read as last checkpointed: {e}"
                        ),
                    );
                }
            }
        }
        let Some(db) = open_db(&data, &wal) else {
            self.gap(&src, "malformed_database", "history database not parseable");
            return;
        };
        if let Some(j) = journal {
            self.note(
                &src,
                "journal_not_applied",
                &format!(
                    "rollback journal ({} bytes) preserved but not applied: the database was read as written, which may include pages of an unfinished transaction",
                    j.size
                ),
            );
        }
        let st = if has_table(&db, "urls") && has_table(&db, "visits") {
            self.chromium(&db, &src)
        } else if has_table(&db, "moz_places") {
            self.firefox(&db, &src)
        } else if has_table(&db, "history_items") {
            self.safari(&db, &src)
        } else {
            self.unsupported(
                &src,
                "no recognized history schema (expected Chromium urls/visits, Firefox moz_places or Safari history_items); preserved unparsed",
            );
            return;
        };
        let mut summary = format!(
            "{}/{} history read: {} URL row(s), {} AI-service URL(s) kept, {} other URL(s) not extracted; {} AI-service visit row(s)",
            src.browser,
            src.profile,
            st.urls,
            st.ai_urls,
            st.urls - st.ai_urls,
            st.ai_visits
        );
        if !wal.is_empty() {
            summary.push_str("; write-ahead log applied");
        }
        if st.truncated {
            summary.push_str(&format!(
                "; visit rows past {MAX_VISITS_PER_DB} not emitted (bound)"
            ));
        }
        if st.no_visits {
            summary.push_str(
                "; visit table missing or unreadable, last-visit time from the URL row used",
            );
        }
        let mut ev = agentdfir_schema::Event::default();
        ev.event_type = EVENT_SESSION_META.to_string();
        ev.actor_type = Some(ACTOR_SYSTEM.to_string());
        ev.session_id = Some(format!("web:db:{}/{}", src.browser, src.profile));
        ev.action = Some("browser_db".to_string());
        ev.result = Some("browser_db_read".to_string());
        ev.summary = Some(trim(&summary, 400));
        ev.corroboration_state = STATE_OBSERVED.to_string();
        self.emit_now(ev, &src.art, 0);
    }

    fn chromium(&mut self, db: &Db, src: &DbSource) -> ReadStats {
        let mut st = ReadStats::default();
        let Some(mut urls) = read_urls(db, "urls", &mut st, |t, row| UrlRow {
            title: col_str(t, row, "title"),
            count: col_int(t, row, "visit_count"),
            typed: col_int(t, row, "typed_count"),
            last: col_int(t, row, "last_visit_time"),
            ..Default::default()
        }) else {
            self.gap(src, "malformed_table", "urls table not readable");
            return st;
        };
        let mut terr = false;
        if let Some(visits) = fetch(db, "visits") {
            for (rowid, row) in &visits.rows {
                let Some(u) = urls.get(&col_int(&visits, row, "url")) else {
                    continue;
                };
                if st.ai_visits >= MAX_VISITS_PER_DB {
                    st.truncated = true;
                    break;
                }
                st.ai_visits += 1;
                let raw = col_int(&visits, row, "visit_time");
                let name = chrome_transition(col_int(&visits, row, "transition"));
                let mut v = Visit {
                    src: DbSource {
                        art: src.art.clone(),
                        browser: src.browser.clone(),
                        profile: src.profile.clone(),
                    },
                    match_: u.match_.clone(),
                    url: u.url.clone(),
                    title: u.title.clone(),
                    at: webkit_time(raw).unwrap_or_default(),
                    raw: raw.to_string(),
                    clock: CLOCK_WEBKIT,
                    table: "visits".to_string(),
                    rowid: *rowid,
                    url_table: "urls".to_string(),
                    url_row: u.rowid,
                    transition: name.clone(),
                    typed: name == "typed" || name == "keyword",
                    url_visits: u.count,
                };
                v.url_visits = u.count;
                self.add(v);
                if let Some(u2) = urls.get_mut(&col_int(&visits, row, "url")) {
                    u2.visits += 1;
                }
            }
        } else {
            terr = true;
        }
        if terr {
            st.no_visits = true;
        }
        self.url_only(src, urls, "urls", CLOCK_WEBKIT, terr, |u| {
            (webkit_time(u.last).unwrap_or_default(), u.last.to_string())
        });
        st
    }

    fn firefox(&mut self, db: &Db, src: &DbSource) -> ReadStats {
        let mut st = ReadStats::default();
        let Some(mut urls) = read_urls(db, "moz_places", &mut st, |t, row| UrlRow {
            title: col_str(t, row, "title"),
            count: col_int(t, row, "visit_count"),
            typed: col_int(t, row, "typed"),
            last: col_int(t, row, "last_visit_date"),
            ..Default::default()
        }) else {
            self.gap(src, "malformed_table", "moz_places table not readable");
            return st;
        };
        let mut terr = false;
        if let Some(visits) = fetch(db, "moz_historyvisits") {
            for (rowid, row) in &visits.rows {
                let Some(u) = urls.get(&col_int(&visits, row, "place_id")) else {
                    continue;
                };
                if st.ai_visits >= MAX_VISITS_PER_DB {
                    st.truncated = true;
                    break;
                }
                st.ai_visits += 1;
                let raw = col_int(&visits, row, "visit_date");
                let name = firefox_visit_type(col_int(&visits, row, "visit_type"));
                let v = Visit {
                    src: DbSource {
                        art: src.art.clone(),
                        browser: src.browser.clone(),
                        profile: src.profile.clone(),
                    },
                    match_: u.match_.clone(),
                    url: u.url.clone(),
                    title: u.title.clone(),
                    at: pr_time(raw).unwrap_or_default(),
                    raw: raw.to_string(),
                    clock: CLOCK_PR_TIME,
                    table: "moz_historyvisits".to_string(),
                    rowid: *rowid,
                    url_table: "moz_places".to_string(),
                    url_row: u.rowid,
                    transition: name.clone(),
                    typed: name == "typed",
                    url_visits: u.count,
                };
                self.add(v);
                if let Some(u2) = urls.get_mut(&col_int(&visits, row, "place_id")) {
                    u2.visits += 1;
                }
            }
        } else {
            terr = true;
        }
        if terr {
            st.no_visits = true;
        }
        self.url_only(src, urls, "moz_places", CLOCK_PR_TIME, terr, |u| {
            (pr_time(u.last).unwrap_or_default(), u.last.to_string())
        });
        st
    }

    fn safari(&mut self, db: &Db, src: &DbSource) -> ReadStats {
        let mut st = ReadStats::default();
        let Some(mut urls) = read_urls(db, "history_items", &mut st, |t, row| UrlRow {
            count: col_int(t, row, "visit_count"),
            ..Default::default()
        }) else {
            self.gap(src, "malformed_table", "history_items table not readable");
            return st;
        };
        let mut terr = false;
        if let Some(visits) = fetch(db, "history_visits") {
            for (rowid, row) in &visits.rows {
                let Some(u) = urls.get(&col_int(&visits, row, "history_item")) else {
                    continue;
                };
                if st.ai_visits >= MAX_VISITS_PER_DB {
                    st.truncated = true;
                    break;
                }
                st.ai_visits += 1;
                let raw_v = col_value(&visits, row, "visit_time");
                let mut v = Visit {
                    src: DbSource {
                        art: src.art.clone(),
                        browser: src.browser.clone(),
                        profile: src.profile.clone(),
                    },
                    match_: u.match_.clone(),
                    url: u.url.clone(),
                    title: col_str(&visits, row, "title"),
                    at: raw_v.and_then(cocoa_time_value).unwrap_or_default(),
                    raw: match raw_v {
                        Some(Value::Real(f)) => f.to_string(),
                        Some(Value::Integer(i)) => i.to_string(),
                        Some(Value::Text(s)) => s.clone(),
                        _ => String::new(),
                    },
                    clock: CLOCK_COCOA,
                    table: "history_visits".to_string(),
                    rowid: *rowid,
                    url_table: "history_items".to_string(),
                    url_row: u.rowid,
                    transition: String::new(),
                    typed: false,
                    url_visits: u.count,
                };
                if col_int(&visits, row, "synthesized") != 0 {
                    v.transition = "synthesized".to_string();
                }
                self.add(v);
                if let Some(u2) = urls.get_mut(&col_int(&visits, row, "history_item")) {
                    u2.visits += 1;
                }
            }
        } else {
            terr = true;
        }
        if terr {
            st.no_visits = true;
        }
        // Safari keeps no last-visit time on the URL row; without visit
        // rows there is no time to report, and the URL rows are
        // reported undated.
        self.url_only(src, urls, "history_items", CLOCK_COCOA, terr, |_| {
            (UnixTime::default(), String::new())
        });
        st
    }

    /// Report kept URL rows that have no visit row.
    fn url_only(
        &mut self,
        src: &DbSource,
        mut urls: HashMap<i64, UrlRow>,
        table: &str,
        clock: &'static str,
        visits_unreadable: bool,
        last: impl Fn(&UrlRow) -> (UnixTime, String),
    ) {
        let mut ids: Vec<i64> = urls
            .values()
            .filter(|u| u.visits == 0)
            .map(|u| u.rowid)
            .collect();
        ids.sort_unstable();
        for id in ids {
            let Some(u) = urls.remove(&id) else {
                continue;
            };
            let (at, raw) = last(&u);
            let transition = if visits_unreadable {
                "url-row (visit table unreadable)".to_string()
            } else {
                "url-row-only".to_string()
            };
            self.add(Visit {
                src: DbSource {
                    art: src.art.clone(),
                    browser: src.browser.clone(),
                    profile: src.profile.clone(),
                },
                match_: u.match_,
                url: u.url,
                title: u.title,
                at,
                raw,
                clock,
                table: table.to_string(),
                rowid: u.rowid,
                url_table: table.to_string(),
                url_row: u.rowid,
                transition,
                typed: u.typed > 0,
                url_visits: u.count,
            });
        }
    }

    fn add(&mut self, v: Visit) {
        let key = group_key(&v);
        let g = self.groups.entry(key.clone()).or_insert_with(|| Group {
            key: key.clone(),
            match_: v.match_.clone(),
            title: String::new(),
            title_at: UnixTime::default(),
            visits: Vec::new(),
            browsers: HashSet::new(),
            url_counter: HashMap::new(),
        });
        g.visits.push(Visit {
            src: DbSource {
                art: v.src.art.clone(),
                browser: v.src.browser.clone(),
                profile: v.src.profile.clone(),
            },
            match_: v.match_.clone(),
            url: v.url.clone(),
            title: v.title.clone(),
            at: v.at,
            raw: v.raw.clone(),
            clock: v.clock,
            table: v.table.clone(),
            rowid: v.rowid,
            url_table: v.url_table.clone(),
            url_row: v.url_row,
            transition: v.transition.clone(),
            typed: v.typed,
            url_visits: v.url_visits,
        });
        g.browsers
            .insert(format!("{}/{}", v.src.browser, v.src.profile));
        let ck = format!("{}/{}\0{}", v.src.browser, v.src.profile, v.url);
        let entry = g.url_counter.entry(ck).or_default();
        if v.url_visits > *entry {
            *entry = v.url_visits;
        }
        if let Some(t) = opt_str(v.title.trim().to_string()) {
            if g.title.is_empty() || !(v.at < g.title_at) {
                g.title = t;
                g.title_at = v.at;
            }
        }
    }

    fn flush(&mut self) {
        let mut groups: Vec<Group> = self.groups.drain().map(|(_, g)| g).collect();
        for g in &mut groups {
            g.visits.sort_by(|a, b| {
                a.at.cmp(&b.at)
                    .then_with(|| a.src.art.logical_path.cmp(&b.src.art.logical_path))
                    .then_with(|| a.rowid.cmp(&b.rowid))
            });
        }
        groups.sort_by(|a, b| {
            a.visits
                .first()
                .map(|v| v.at)
                .unwrap_or_default()
                .cmp(&b.visits.first().map(|v| v.at).unwrap_or_default())
                .then_with(|| a.key.cmp(&b.key))
        });
        for g in groups {
            self.emit_group(g);
        }
    }

    fn emit_group(&mut self, g: Group) {
        let first = g.visits.first().map(|v| v.at).unwrap_or_default();
        let mut last = UnixTime::default();
        let mut dated = 0usize;
        for v in &g.visits {
            if !v.at.is_zero() {
                dated += 1;
                if v.at > last {
                    last = v.at;
                }
            }
        }
        let mut browsers: Vec<String> = g.browsers.iter().cloned().collect();
        browsers.sort();
        let counter: i64 = g.url_counter.values().sum();
        let lbl = label(&g.match_, &g.title);
        let times = if dated > 0 {
            if first == last {
                format!("at {}", first.rfc3339())
            } else {
                format!("between {} and {}", first.rfc3339(), last.rfc3339())
            }
        } else {
            "undated".to_string()
        };
        let mut summary = format!(
            "{} visited {} time(s) {times} ({})",
            lbl,
            g.visits.len(),
            browsers.join(", ")
        );
        if !g.match_.id.is_empty() {
            summary.push_str(&format!(" id={}", g.match_.id));
        }
        summary.push_str(" — browser history proves visits, not conversation content");
        let mut attrs: BTreeMap<String, String> = BTreeMap::new();
        attrs.insert("evidence_class".into(), EVIDENCE_CLASS.into());
        attrs.insert("service".into(), g.match_.service_key.clone());
        attrs.insert("service_name".into(), g.match_.service_name.clone());
        attrs.insert("page_kind".into(), g.match_.kind.clone());
        attrs.insert("visit_rows".into(), g.visits.len().to_string());
        attrs.insert("browsers".into(), browsers.join(","));
        if !g.match_.id.is_empty() {
            attrs.insert("conversation_id".into(), g.match_.id.clone());
        }
        if !g.title.is_empty() {
            attrs.insert("title".into(), trim(&g.title, MAX_TITLE));
        }
        if counter > 0 {
            attrs.insert("browser_visit_count".into(), counter.to_string());
        }
        if dated > 0 {
            attrs.insert("first_visit".into(), first.rfc3339());
            attrs.insert("last_visit".into(), last.rfc3339());
        }
        self.res.entities.push(agentdfir_schema::Entity {
            entity_id: format!("session:{}", g.key),
            kind: "session".to_string(),
            label: trim(&lbl, 200),
            product: Some(PRODUCT.to_string()),
            attributes: attrs,
        });
        let v0 = g.visits.first().expect("group has visits");
        let mut ev = agentdfir_schema::Event::default();
        ev.timestamp = opt_str(first.rfc3339());
        ev.session_id = Some(g.key.clone());
        ev.event_type = EVENT_SESSION_META.to_string();
        ev.actor_type = Some(ACTOR_HUMAN.to_string());
        ev.vendor = Some(g.match_.service_key.clone());
        ev.action = Some("browser_session".to_string());
        ev.result = Some(g.match_.kind.clone());
        ev.summary = Some(trim(&summary, 400));
        ev.corroboration_state = STATE_OBSERVED.to_string();
        self.emit_now(ev, &v0.src.art, v0.rowid);
        for v in &g.visits {
            self.emit_visit(&g, v);
        }
    }

    fn emit_visit(&mut self, g: &Group, v: &Visit) {
        let mut parts: Vec<String> = vec![label(&v.match_, &v.title)];
        if !v.match_.id.is_empty() {
            parts.push(format!("id={}", v.match_.id));
        }
        parts.push(format!("{}/{}", v.src.browser, v.src.profile));
        if !v.transition.is_empty() {
            parts.push(format!("transition={}", v.transition));
        }
        if v.typed {
            parts.push("typed".to_string());
        }
        if v.url_visits > 0 {
            parts.push(format!("url_visit_count={}", v.url_visits));
        }
        if !v.raw.is_empty() {
            parts.push(format!("raw_time={} ({})", v.raw, v.clock));
        }
        if v.table == v.url_table {
            parts.push(format!("row {}:{}", v.table, v.rowid));
        } else {
            parts.push(format!(
                "row {}:{} → {}:{}",
                v.table, v.rowid, v.url_table, v.url_row
            ));
        }
        let mut ev = agentdfir_schema::Event::default();
        ev.timestamp = opt_str(v.at.rfc3339());
        ev.session_id = Some(g.key.clone());
        ev.event_type = EVENT_SESSION_META.to_string();
        ev.actor_type = Some(ACTOR_HUMAN.to_string());
        ev.vendor = Some(v.match_.service_key.clone());
        ev.action = Some("browser_visit".to_string());
        ev.result = Some(v.match_.kind.clone());
        ev.summary = Some(trim(&parts.join(" · "), 500));
        ev.corroboration_state = STATE_OBSERVED.to_string();
        self.emit_now(ev, &v.src.art, v.rowid);
    }

    fn gap(&mut self, src: &DbSource, result: &str, summary: &str) {
        let mut ev = agentdfir_schema::Event::default();
        ev.event_type = EVENT_TRACE_GAP.to_string();
        ev.actor_type = Some(ACTOR_SYSTEM.to_string());
        ev.session_id = Some(format!("web:db:{}/{}", src.browser, src.profile));
        ev.result = Some(result.to_string());
        ev.summary = Some(trim(summary, 300));
        ev.corroboration_state = STATE_OBSERVED.to_string();
        self.emit_now(ev, &src.art, 0);
    }

    fn note(&mut self, src: &DbSource, result: &str, summary: &str) {
        let mut ev = agentdfir_schema::Event::default();
        ev.event_type = EVENT_SESSION_META.to_string();
        ev.actor_type = Some(ACTOR_SYSTEM.to_string());
        ev.session_id = Some(format!("web:db:{}/{}", src.browser, src.profile));
        ev.action = Some("browser_db".to_string());
        ev.result = Some(result.to_string());
        ev.summary = Some(trim(summary, 300));
        ev.corroboration_state = STATE_OBSERVED.to_string();
        self.emit_now(ev, &src.art, 0);
    }

    fn unsupported(&mut self, src: &DbSource, why: &str) {
        self.note(src, "unsupported", &format!("UNSUPPORTED: {why}"));
    }

    fn emit_now(&mut self, mut ev: agentdfir_schema::Event, art: &ArtifactRecord, rowid: i64) {
        ev.event_id = format!("evt-br-{:06}", self.seq);
        ev.case_id = self.case_id.clone();
        ev.schema_version = SCHEMA_VERSION.to_string();
        ev.sequence = self.seq;
        ev.host = opt_str(self.host.clone());
        ev.user = opt_str(art.user.clone());
        ev.product = Some(PRODUCT.to_string());
        ev.source_artifact = art.artifact_id.clone();
        ev.source_logical_path = Some(art.logical_path.clone());
        ev.source_offset = rowid; // the row, not a byte offset
        if ev.timestamp.is_some() {
            ev.timestamp_source = Some("browser_history".to_string());
        }
        if ev.corroboration_state.is_empty() {
            ev.corroboration_state = STATE_UNKNOWN.to_string();
        }
        self.seq += 1;
        if let Some(sink) = self.sink.as_mut() {
            sink(ev);
        } else {
            self.res.events.push(ev);
        }
    }
}

#[derive(Default)]
struct ReadStats {
    urls: usize,
    ai_urls: usize,
    ai_visits: usize,
    truncated: bool,
    no_visits: bool,
}

#[derive(Default)]
struct UrlRow {
    url: String,
    title: String,
    count: i64,
    typed: i64,
    last: i64,
    rowid: i64,
    match_: Match,
    visits: usize,
}

/// Walk a URL table and keep only AI-service rows.
fn read_urls(
    db: &Db,
    table: &str,
    st: &mut ReadStats,
    fields: impl Fn(&Table, &[Value]) -> UrlRow,
) -> Option<HashMap<i64, UrlRow>> {
    let t = fetch(db, table)?;
    let mut kept: HashMap<i64, UrlRow> = HashMap::new();
    for (rowid, row) in &t.rows {
        st.urls += 1;
        let url = col_str(&t, row, "url");
        let Some(m) = classify(&url) else {
            continue; // not an AI service: never read further
        };
        let mut r = fields(&t, row);
        r.url = url;
        r.rowid = *rowid;
        r.match_ = m;
        st.ai_urls += 1;
        kept.insert(*rowid, r);
    }
    Some(kept)
}

fn group_key(v: &Visit) -> String {
    if !v.match_.id.is_empty() {
        format!(
            "web:{}:{}:{}",
            v.match_.service_key,
            v.match_.kind,
            sanitize_id(&v.match_.id)
        )
    } else {
        format!(
            "web:{}:{}:{}/{}",
            v.match_.service_key, v.match_.kind, v.src.browser, v.src.profile
        )
    }
}

fn sanitize_id(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(128));
    for c in s.bytes().take(128) {
        if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.' {
            out.push(c as char);
        } else {
            out.push('_');
        }
    }
    out
}

fn label(m: &Match, title: &str) -> String {
    let mut s = format!("{} {}", m.service_name, kind_label(&m.kind));
    if !title.is_empty() {
        s.push_str(&format!(" {:?}", trim(title, MAX_TITLE)));
    }
    s
}

fn kind_label(k: &str) -> &str {
    match k {
        KIND_GPT => "custom assistant",
        KIND_APP => "(no conversation id in URL)",
        _ => k,
    }
}

/// Read the browser from the collector rule (`browser.<name>_<platform>`),
/// falling back to the file name.
pub fn browser_name(a: &ArtifactRecord) -> String {
    if let Some(rule) = a.collector_rule.strip_prefix("browser.") {
        if let Some((name, _)) = rule.rsplit_once('_') {
            if !name.is_empty() {
                return name.to_string();
            }
        } else if !rule.is_empty() {
            return rule.to_string();
        }
    }
    match Path::new(&a.logical_path)
        .file_name()
        .and_then(|n| n.to_str())
    {
        Some("places.sqlite") => "firefox".to_string(),
        Some("History.db") => "safari".to_string(),
        _ => "chromium-family".to_string(),
    }
}

fn profile_of(logical_path: &str) -> String {
    Path::new(logical_path)
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_string()
}

fn is_sidecar(logical: &str) -> bool {
    ["-wal", "-journal", "-shm", "-lock"]
        .iter()
        .any(|s| logical.ends_with(s))
}

/// Name the core type of a Chromium page transition (the low byte; the
/// high bits are qualifiers).
pub fn chrome_transition(t: i64) -> String {
    const NAMES: [&str; 11] = [
        "link",
        "typed",
        "auto_bookmark",
        "auto_subframe",
        "manual_subframe",
        "generated",
        "auto_toplevel",
        "form_submit",
        "reload",
        "keyword",
        "keyword_generated",
    ];
    let core = (t & 0xff) as usize;
    match NAMES.get(core) {
        Some(name) => (*name).to_string(),
        None => format!("core_{core}"),
    }
}

/// Name a `moz_historyvisits.visit_type`.
pub fn firefox_visit_type(t: i64) -> String {
    match t {
        1 => "link",
        2 => "typed",
        3 => "bookmark",
        4 => "embed",
        5 => "redirect_permanent",
        6 => "redirect_temporary",
        7 => "download",
        8 => "framed_link",
        9 => "reload",
        _ => return format!("type_{t}"),
    }
    .to_string()
}

fn opt_str(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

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
// SQLite access (same temp-file approach as codexdb).
// ---------------------------------------------------------------------------

struct Db {
    _conn: Connection,
    _dir: PathBuf,
}

fn open_db(data: &[u8], wal: &[u8]) -> Option<Db> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("agentdfir-browser-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&dir).ok()?;
    let db_path = dir.join("db.sqlite");
    std::fs::write(&db_path, data).ok()?;
    if !wal.is_empty() {
        std::fs::write(dir.join("db.sqlite-wal"), wal).ok()?;
    }
    let conn = Connection::open(&db_path).ok()?;
    Some(Db {
        _conn: conn,
        _dir: dir,
    })
}

impl Drop for Db {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self._dir);
    }
}

struct Table {
    names: Vec<String>,
    rows: Vec<(i64, Vec<Value>)>,
}

fn fetch(db: &Db, table: &str) -> Option<Table> {
    let mut stmt = db
        ._conn
        .prepare(&format!("SELECT rowid, * FROM \"{table}\""))
        .ok()?;
    let names: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(str::to_string)
        .collect();
    let mut rows = Vec::new();
    let mut query = stmt.query([]).ok()?;
    while let Ok(Some(row)) = query.next() {
        let mut values = Vec::with_capacity(names.len());
        for i in 0..names.len() {
            values.push(row.get(i).unwrap_or(Value::Null));
        }
        let rowid = match values.first() {
            Some(Value::Integer(v)) => *v,
            _ => 0,
        };
        rows.push((rowid, values));
    }
    Some(Table { names, rows })
}

fn has_table(db: &Db, name: &str) -> bool {
    db._conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1 LIMIT 1",
            [name],
            |_| Ok(()),
        )
        .is_ok()
}

fn col_idx(table: &Table, name: &str) -> Option<usize> {
    table.names.iter().position(|n| n == name)
}

fn col_value<'a>(table: &'a Table, row: &'a [Value], name: &str) -> Option<&'a Value> {
    col_idx(table, name).and_then(|i| row.get(i))
}

fn col_str(table: &Table, row: &[Value], name: &str) -> String {
    match col_value(table, row, name) {
        Some(Value::Text(s)) => s.clone(),
        Some(Value::Integer(v)) => v.to_string(),
        Some(Value::Real(v)) => v.to_string(),
        _ => String::new(),
    }
}

fn col_int(table: &Table, row: &[Value], name: &str) -> i64 {
    match col_value(table, row, name) {
        Some(Value::Integer(v)) => *v,
        Some(Value::Real(v)) => *v as i64,
        Some(Value::Text(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection as Conn;

    fn make_db(sql: &str) -> Vec<u8> {
        let path = std::env::temp_dir().join(format!(
            "agentdfir-browser-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let conn = Conn::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        let bytes = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        bytes
    }

    fn chrome_db() -> Vec<u8> {
        make_db(
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);
             CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER, from_visit INTEGER);
             INSERT INTO urls VALUES (1, 'https://chatgpt.com/c/6710aa00-1111-2222-3333-444455556666', 'Quarterly numbers cleanup', 3, 1, 13436964000000000);
             INSERT INTO urls VALUES (2, 'https://example.com/private-page', 'bank statement', 5, 0, 13436964000000000);
             INSERT INTO urls VALUES (3, 'https://chatgpt.com.evil.example/c/lookalike', 'lookalike', 1, 0, 13436964000000000);
             INSERT INTO visits VALUES (1, 1, 13436964000000000, 1, 0);
             INSERT INTO visits VALUES (2, 2, 13436964000000000, 1, 0);
             INSERT INTO visits VALUES (3, 1, 13436964000000000, 0, 0);",
        )
    }

    fn firefox_db() -> Vec<u8> {
        make_db(
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed INTEGER, last_visit_date INTEGER);
             CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, visit_type INTEGER, from_visit INTEGER);
             INSERT INTO moz_places VALUES (1, 'https://claude.ai/project/0199aaaa-bbbb-7ccc-8ddd-eeeeffff0000', 'Project', 1, 0, 1792490400000000);
             INSERT INTO moz_places VALUES (2, 'https://mail.google.com/mail/u/0/#inbox', 'Inbox', 9, 0, 1792490400000000);
             INSERT INTO moz_historyvisits VALUES (1, 1, 1792490400000000, 2, 0);",
        )
    }

    fn safari_db() -> Vec<u8> {
        make_db(
            "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER);
             CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT, synthesized INTEGER);
             INSERT INTO history_items VALUES (1, 'https://copilot.microsoft.com/chats/AbCdEf123456', 2);
             INSERT INTO history_visits VALUES (1, 1, 800000000.5, 'Draft vendor email', 0);",
        )
    }

    fn parse_one(data: &[u8], browser: &str, profile: &str, logical: &str) -> Normalized {
        let mut p = Parser {
            res: Normalized::default(),
            sink: None,
            case_id: "BROWSER-T1".to_string(),
            host: "host1".to_string(),
            seq: 0,
            groups: HashMap::new(),
        };
        let art = ArtifactRecord {
            artifact_id: "art1".to_string(),
            logical_path: logical.to_string(),
            collector_rule: format!("browser.{browser}_macos"),
            artifact_type: CATEGORY.to_string(),
            ..Default::default()
        };
        let src = DbSource {
            art,
            browser: browser.to_string(),
            profile: profile.to_string(),
        };
        let db = open_db(data, &[]).unwrap();
        if has_table(&db, "urls") && has_table(&db, "visits") {
            let _ = p.chromium(&db, &src);
        } else if has_table(&db, "moz_places") {
            let _ = p.firefox(&db, &src);
        } else if has_table(&db, "history_items") {
            let _ = p.safari(&db, &src);
        }
        p.flush();
        p.res
    }

    #[test]
    fn chromium_only_ai_visits() {
        let res = parse_one(&chrome_db(), "chrome", "Default", "Default/History");
        let visits: Vec<_> = res
            .events
            .iter()
            .filter(|e| e.action.as_deref() == Some("browser_visit"))
            .collect();
        assert_eq!(visits.len(), 2, "events: {:?}", res.events);
        assert!(visits.iter().all(|e| e.session_id.as_deref()
            == Some("web:chatgpt:conversation:6710aa00-1111-2222-3333-444455556666")));
        assert!(visits[0]
            .summary
            .as_deref()
            .unwrap()
            .contains("transition=typed"));
        assert!(visits[0]
            .summary
            .as_deref()
            .unwrap()
            .contains("chrome/Default"));
        assert!(visits[0]
            .summary
            .as_deref()
            .unwrap()
            .contains("url_visit_count=3"));
        assert!(visits[0]
            .summary
            .as_deref()
            .unwrap()
            .contains("raw_time=13436964000000000"));
        assert!(visits[0]
            .summary
            .as_deref()
            .unwrap()
            .contains("row visits:1 → urls:1"));
        assert_eq!(
            visits[0].timestamp.as_deref(),
            Some("2026-10-20T10:00:00.000000Z")
        );
        assert_eq!(
            visits[0].timestamp_source.as_deref(),
            Some("browser_history")
        );
        for ev in &res.events {
            for banned in ["example.com", "bank statement", "lookalike"] {
                assert!(
                    !ev.summary.as_deref().unwrap_or("").contains(banned),
                    "{banned} leaked: {ev:?}"
                );
            }
        }
        let ent = res
            .entities
            .iter()
            .find(|e| e.entity_id.starts_with("session:web:chatgpt"))
            .unwrap();
        assert_eq!(
            ent.attributes.get("evidence_class").map(String::as_str),
            Some(EVIDENCE_CLASS)
        );
        assert_eq!(
            ent.attributes.get("visit_rows").map(String::as_str),
            Some("2")
        );
        assert_eq!(
            ent.attributes.get("conversation_id").map(String::as_str),
            Some("6710aa00-1111-2222-3333-444455556666")
        );
    }

    #[test]
    fn firefox_and_safari_clocks() {
        let res = parse_one(
            &firefox_db(),
            "firefox",
            "abcd.default-release",
            "places.sqlite",
        );
        let visits: Vec<_> = res
            .events
            .iter()
            .filter(|e| e.action.as_deref() == Some("browser_visit"))
            .collect();
        assert_eq!(visits.len(), 1);
        assert_eq!(
            visits[0].timestamp.as_deref(),
            Some("2026-10-20T10:00:00.000000Z")
        );
        assert!(visits[0]
            .summary
            .as_deref()
            .unwrap()
            .contains("transition=typed"));
        assert!(visits[0]
            .summary
            .as_deref()
            .unwrap()
            .contains(CLOCK_PR_TIME));

        let res = parse_one(&safari_db(), "safari", "Safari", "History.db");
        let visits: Vec<_> = res
            .events
            .iter()
            .filter(|e| e.action.as_deref() == Some("browser_visit"))
            .collect();
        assert_eq!(visits.len(), 1);
        assert_eq!(
            visits[0].timestamp.as_deref(),
            Some("2026-05-09T06:13:20.500000Z")
        );
        assert!(visits[0]
            .summary
            .as_deref()
            .unwrap()
            .contains("Draft vendor email"));
        assert!(visits[0].summary.as_deref().unwrap().contains(CLOCK_COCOA));
    }

    #[test]
    fn classify_table() {
        let cases: &[(&str, &str, &str, &str)] = &[
            (
                "https://chatgpt.com/c/6710aa00-1111-2222-3333-444455556666",
                "chatgpt",
                KIND_CONVERSATION,
                "6710aa00-1111-2222-3333-444455556666",
            ),
            (
                "https://chatgpt.com/g/g-abc123-helper",
                "chatgpt",
                KIND_GPT,
                "g-abc123-helper",
            ),
            (
                "https://chatgpt.com/share/e/eeee-1111",
                "chatgpt",
                KIND_SHARE,
                "eeee-1111",
            ),
            (
                "https://claude.ai/chat/0b6f2a3c-1d2e-4f50-8a9b-0c1d2e3f4a5b",
                "claude",
                KIND_CONVERSATION,
                "0b6f2a3c-1d2e-4f50-8a9b-0c1d2e3f4a5b",
            ),
            (
                "https://gemini.google.com/u/1/app/a1b2c3d4e5f6",
                "gemini",
                KIND_CONVERSATION,
                "a1b2c3d4e5f6",
            ),
            (
                "https://g.co/gemini/share/abc123xyz",
                "gemini",
                KIND_SHARE,
                "abc123xyz",
            ),
            (
                "https://x.com/i/grok?conversation=1850000000000000001",
                "grok",
                KIND_CONVERSATION,
                "1850000000000000001",
            ),
            (
                "https://x.com/i/grok?conversation=<script>",
                "grok",
                KIND_APP,
                "",
            ),
            (
                "https://m365.cloud.microsoft/chat/?auth=2",
                "m365-copilot",
                KIND_APP,
                "",
            ),
            (
                "https://console.anthropic.com/workbench/0b6f2a3c-1d2e",
                "anthropic-console",
                KIND_PLAYGROUND,
                "0b6f2a3c-1d2e",
            ),
            ("https://chatgpt.com/", "chatgpt", KIND_APP, ""),
        ];
        for (url, key, kind, id) in cases {
            let m = classify(url).unwrap_or_else(|| panic!("{url} not classified"));
            assert_eq!(
                (m.service_key.as_str(), m.kind.as_str(), m.id.as_str()),
                (*key, *kind, *id),
                "{url}"
            );
        }
        for url in [
            "https://www.example.com/private-page",
            "https://chatgpt.com.evil.example/c/lookalike",
            "https://huggingface.co/models",
            "https://x.com/someone/status/1",
            "file:///Users/x/chatgpt.com/c/1",
            "javascript:alert(1)",
            "",
        ] {
            assert!(classify(url).is_none(), "{url} classified");
        }
    }

    #[test]
    fn clocks() {
        assert_eq!(
            webkit_time((1792490400 + WEBKIT_TO_UNIX_SEC) * 1_000_000)
                .unwrap()
                .rfc3339(),
            "2026-10-20T10:00:00.000000Z"
        );
        assert!(webkit_time(0).is_none());
        assert!(webkit_time(1).is_none());
        assert!(pr_time(-5).is_none());
        assert_eq!(
            cocoa_time(800_000_000.25).unwrap().secs,
            800_000_000 + COCOA_TO_UNIX_SEC
        );
        assert!(cocoa_time(f64::NAN).is_none());
        assert!(cocoa_time(1e300).is_none());
        assert_eq!(chrome_transition(1), "typed");
        assert_eq!(chrome_transition(0x100 | 8), "reload");
        assert_eq!(firefox_visit_type(2), "typed");
        assert_eq!(firefox_visit_type(99), "type_99");
    }

    #[test]
    fn browser_name_from_rule() {
        let rec = |rule: &str, path: &str| ArtifactRecord {
            collector_rule: rule.into(),
            logical_path: path.into(),
            ..Default::default()
        };
        assert_eq!(browser_name(&rec("browser.chrome_macos", "")), "chrome");
        assert_eq!(browser_name(&rec("browser.firefox_linux", "")), "firefox");
        assert_eq!(browser_name(&rec("browser.safari_macos", "")), "safari");
        assert_eq!(browser_name(&rec("", "x/places.sqlite")), "firefox");
        assert_eq!(browser_name(&rec("", "x/History.db")), "safari");
    }

    #[test]
    fn parse_package_roundtrip() {
        let root =
            std::env::temp_dir().join(format!("agentdfir-browser-pkg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let src = root.join("History");
        std::fs::write(&src, chrome_db()).unwrap();
        let pkg = root.join("browser.adfir");
        let mut b = agentdfir_casepkg::Builder::new(
            &pkg,
            "BROWSER-T1",
            agentdfir_casepkg::CaseInfo::default(),
        )
        .unwrap();
        b.ingest_file(
            &src,
            ArtifactRecord {
                source_path: src.display().to_string(),
                logical_path: "Default/History".into(),
                collector_rule: "browser.chrome_macos".into(),
                artifact_type: CATEGORY.into(),
                ..Default::default()
            },
        )
        .unwrap();
        b.seal().unwrap();
        let res = parse_package(&pkg).unwrap();
        assert!(res
            .events
            .iter()
            .any(|e| e.action.as_deref() == Some("browser_visit")));
        assert!(res
            .events
            .iter()
            .any(|e| e.result.as_deref() == Some("browser_db_read")));
        let _ = std::fs::remove_dir_all(&root);
    }
}
