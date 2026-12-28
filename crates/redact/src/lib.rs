//! Mask sensitive values in derivative outputs — the RSMF export,
//! reports and production sets made from a case. It never touches
//! evidence: callers hand it copies of derived data, and the sealed zone
//! is read-only to every code path that uses it.
//!
//! A masked value becomes `[REDACTED:<category>:<sha256 prefix>]`. The
//! prefix (first 8 hex characters of the value's SHA-256) lets a
//! reviewer see that two masks hide the same value without seeing it.
//! The redaction log records category, location and count — never the
//! value.
//!
//! Categories: secrets (the credential formats the SECRET detection
//! rules recognize), emails, paths (absolute filesystem paths), ips
//! (IPv4/IPv6 literals) and custom (a file of regular expressions).
//!
//! Port of `.upstream/internal/redact`.

use std::collections::BTreeMap;
use std::io::Read as _;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const SECRET: &str = "secret";
pub const EMAIL: &str = "email";
pub const PATH_CAT: &str = "path";
pub const IP: &str = "ip";
pub const CUSTOM: &str = "custom";

pub const MAX_CUSTOM_BYTES: usize = 64 << 10;
pub const MAX_CUSTOM_PATTERNS: usize = 256;
pub const MAX_WALK_DEPTH: usize = 64;
/// How far past a private-key header the END marker is searched for;
/// without one the rest of the value is masked.
pub const PRIVATE_KEY_WINDOW: usize = 64 << 10;

/// One line of the redaction log: how many values of a category (and,
/// for secrets, which credential format) were masked at a location.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub category: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    pub location: String,
    pub count: usize,
}

/// What a [`Redactor`] masks, for the production manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    pub categories: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub custom_file: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub custom_file_sha256: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub custom_patterns: usize,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

fn email_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap())
}
fn unix_path_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:~|\$HOME)?/[A-Za-z0-9._@%+=~-]+(?:/[A-Za-z0-9._@%+=~-]*)+").unwrap()
    })
}
fn win_path_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:[A-Za-z]:[\\/]|\\\\[A-Za-z0-9._$-]+\\)[^\s\"'<>|*?]+"#).unwrap()
    })
}
fn ipv4_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap())
}
fn ipv6_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}").unwrap())
}
fn marker_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[REDACTED:[a-z]+:[0-9a-f]{8}\]").unwrap())
}
fn pk_end_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"-----END [A-Z ]*PRIVATE KEY-----").unwrap())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct LogKey {
    cat: String,
    kind: String,
    loc: String,
}

/// Masks values and keeps the log. Not safe for concurrent use.
pub struct Redactor {
    spec: Spec,
    custom: Vec<Regex>,
    on: std::collections::HashSet<String>,
    log: BTreeMap<LogKey, usize>,
}

impl Redactor {
    /// Build a [`Redactor`] from a `--redact` value: a comma-separated
    /// list of `secrets`, `emails`, `paths`, `ips` and `custom:<file>`
    /// (`custom=<file>` also accepted). `"all"` selects the four
    /// built-in categories. An empty spec returns `Ok(None)`: no
    /// redaction.
    pub fn parse(spec: &str) -> Result<Option<Self>, String> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Ok(None);
        }
        let mut r = Redactor {
            spec: Spec::default(),
            custom: Vec::new(),
            on: std::collections::HashSet::new(),
            log: BTreeMap::new(),
        };
        for raw in spec.split(',') {
            let tok = raw.trim();
            match tok {
                "" => {}
                "all" => {
                    for c in [SECRET, EMAIL, PATH_CAT, IP] {
                        r.on.insert(c.to_string());
                    }
                }
                "secrets" | "secret" => {
                    r.on.insert(SECRET.into());
                }
                "emails" | "email" => {
                    r.on.insert(EMAIL.into());
                }
                "paths" | "path" => {
                    r.on.insert(PATH_CAT.into());
                }
                "ips" | "ip" => {
                    r.on.insert(IP.into());
                }
                _ if tok.starts_with("custom:") || tok.starts_with("custom=") => {
                    if r.on.contains(CUSTOM) {
                        return Err("redact: only one custom pattern file is supported".into());
                    }
                    let file = tok
                        .strip_prefix("custom:")
                        .or_else(|| tok.strip_prefix("custom="))
                        .unwrap_or("");
                    r.load_custom(file)?;
                    r.on.insert(CUSTOM.into());
                }
                _ => {
                    return Err(format!(
                        "redact: unknown category {tok:?} (want secrets, emails, paths, ips, custom:<file>)"
                    ))
                }
            }
        }
        if r.on.is_empty() {
            return Err("redact: no category selected".into());
        }
        for c in [SECRET, EMAIL, PATH_CAT, IP, CUSTOM] {
            if r.on.contains(c) {
                r.spec.categories.push(c.to_string());
            }
        }
        Ok(Some(r))
    }

    fn load_custom(&mut self, path: &str) -> Result<(), String> {
        if path.is_empty() {
            return Err("redact: custom: needs a file path".into());
        }
        let mut data = Vec::new();
        let mut f = std::fs::File::open(path).map_err(|e| format!("redact: {e}"))?;
        f.by_ref()
            .take((MAX_CUSTOM_BYTES + 1) as u64)
            .read_to_end(&mut data)
            .map_err(|e| format!("redact: {e}"))?;
        if data.len() > MAX_CUSTOM_BYTES {
            return Err(format!(
                "redact: custom pattern file is larger than {MAX_CUSTOM_BYTES} bytes"
            ));
        }
        let sum = Sha256::digest(&data);
        let mut count = 0;
        for (i, line) in String::from_utf8_lossy(&data).lines().enumerate() {
            let p = line.trim_end_matches('\r');
            if p.trim().is_empty() || p.trim_start().starts_with('#') {
                continue;
            }
            let re = Regex::new(p).map_err(|e| format!("redact: {path} line {}: {e}", i + 1))?;
            if re.is_match("") {
                return Err(format!(
                    "redact: {path} line {}: pattern matches the empty string",
                    i + 1
                ));
            }
            if self.custom.len() >= MAX_CUSTOM_PATTERNS {
                return Err(format!(
                    "redact: more than {MAX_CUSTOM_PATTERNS} custom patterns"
                ));
            }
            self.custom.push(re);
            count += 1;
        }
        if count == 0 {
            return Err(format!("redact: {path} holds no patterns"));
        }
        self.spec.custom_file = path.to_string();
        self.spec.custom_file_sha256 = sum.iter().map(|b| format!("{b:02x}")).collect();
        self.spec.custom_patterns = count;
        Ok(())
    }

    /// What this redactor masks.
    pub fn spec(&self) -> Spec {
        self.spec.clone()
    }

    /// Mask `s` and record what was masked under `location`.
    pub fn string(&mut self, s: &str, location: &str) -> String {
        if s.is_empty() {
            return s.to_string();
        }
        let mut out = s.to_string();
        if self.on.contains(SECRET) {
            for p in agentdfir_secretpat::patterns() {
                if p.name == "PRIVATE_KEY_BLOCK" {
                    out = self.private_keys(&out, &p.re, location);
                    continue;
                }
                out = self.replace(&out, &p.re, SECRET, p.name, location, None);
            }
        }
        if self.on.contains(EMAIL) {
            out = self.replace(&out, email_re(), EMAIL, "", location, None);
        }
        if self.on.contains(IP) {
            out = self.replace(&out, ipv4_re(), IP, "", location, Some(ipv4_accept));
            out = self.replace(&out, ipv6_re(), IP, "", location, Some(ipv6_accept));
        }
        if self.on.contains(PATH_CAT) {
            out = self.replace(
                &out,
                unix_path_re(),
                PATH_CAT,
                "",
                location,
                Some(unix_path_accept),
            );
            out = self.replace(
                &out,
                win_path_re(),
                PATH_CAT,
                "",
                location,
                Some(win_path_accept),
            );
        }
        if self.on.contains(CUSTOM) {
            let custom: Vec<Regex> = self
                .custom
                .iter()
                .map(|r| Regex::new(r.as_str()).unwrap())
                .collect();
            for re in &custom {
                out = self.replace(&out, re, CUSTOM, "", location, None);
            }
        }
        out
    }

    fn replace(
        &mut self,
        s: &str,
        re: &Regex,
        cat: &str,
        kind: &str,
        loc: &str,
        accept: Option<fn(&str, usize, usize) -> bool>,
    ) -> String {
        let idx: Vec<(usize, usize)> = re.find_iter(s).map(|m| (m.start(), m.end())).collect();
        if idx.is_empty() {
            return s.to_string();
        }
        let marks: Vec<(usize, usize)> = marker_re()
            .find_iter(s)
            .map(|m| (m.start(), m.end()))
            .collect();
        let mut b = String::new();
        let mut last = 0;
        let mut n = 0;
        for (a, e) in idx {
            if a == e || overlaps(&marks, a, e) || accept.is_some_and(|f| !f(s, a, e)) {
                continue;
            }
            b.push_str(&s[last..a]);
            b.push_str(&marker(cat, &s[a..e]));
            last = e;
            n += 1;
        }
        if n == 0 {
            return s.to_string();
        }
        b.push_str(&s[last..]);
        *self
            .log
            .entry(LogKey {
                cat: cat.into(),
                kind: kind.into(),
                loc: loc.into(),
            })
            .or_insert(0) += n;
        b
    }

    fn private_keys(&mut self, s: &str, header: &Regex, loc: &str) -> String {
        let mut out = String::new();
        let mut rest = s;
        let mut n = 0;
        while let Some(m) = header.find(rest) {
            if overlaps(
                &marker_re()
                    .find_iter(rest)
                    .map(|x| (x.start(), x.end()))
                    .collect::<Vec<_>>(),
                m.start(),
                m.end(),
            ) {
                break;
            }
            let win_end = (m.end() + PRIVATE_KEY_WINDOW).min(rest.len());
            let end = pk_end_re()
                .find(&rest[m.end()..win_end])
                .map(|e| m.end() + e.end())
                .unwrap_or(rest.len());
            out.push_str(&rest[..m.start()]);
            out.push_str(&marker(SECRET, &rest[m.start()..end]));
            rest = &rest[end..];
            n += 1;
        }
        if n == 0 {
            return s.to_string();
        }
        out.push_str(rest);
        *self
            .log
            .entry(LogKey {
                cat: SECRET.into(),
                kind: "PRIVATE_KEY_BLOCK".into(),
                loc: loc.into(),
            })
            .or_insert(0) += n;
        out
    }

    /// Mask every exported string reachable from `value` (object
    /// values and keys, array elements), in place. Locations are
    /// `root` plus the JSON field path, e.g. `event evt-000003.summary`.
    pub fn walk(&mut self, value: &mut Value, root: &str) {
        self.walk_value(value, root, 0);
    }

    fn walk_value(&mut self, v: &mut Value, loc: &str, depth: usize) {
        if depth > MAX_WALK_DEPTH {
            return;
        }
        match v {
            Value::String(s) => {
                let out = self.string(s, loc);
                if out != *s {
                    *s = out;
                }
            }
            Value::Array(items) => {
                for (i, item) in items.iter_mut().enumerate() {
                    self.walk_value(item, &format!("{loc}[{i}]"), depth + 1);
                }
            }
            Value::Object(map) => {
                let keys: Vec<String> = map.keys().cloned().collect();
                for k in keys {
                    if let Some(val) = map.get_mut(&k) {
                        self.walk_value(val, &format!("{loc}[{k}]"), depth + 1);
                    }
                }
                // Redact keys themselves (Go walks map keys too).
                let old = std::mem::take(map);
                let mut new_map = serde_json::Map::new();
                for (k, val) in old {
                    let nk = self.string(&k, &format!("{loc}{{key}}"));
                    new_map.insert(nk, val);
                }
                *map = new_map;
            }
            _ => {}
        }
    }

    /// The redaction log in a fixed order (location, category, kind).
    pub fn log(&self) -> Vec<Entry> {
        let mut out: Vec<Entry> = self
            .log
            .iter()
            .map(|(k, n)| Entry {
                category: k.cat.clone(),
                kind: k.kind.clone(),
                location: k.loc.clone(),
                count: *n,
            })
            .collect();
        out.sort_by(|a, b| {
            a.location
                .cmp(&b.location)
                .then_with(|| a.category.cmp(&b.category))
                .then_with(|| a.kind.cmp(&b.kind))
        });
        out
    }

    /// Sum the log per category.
    pub fn totals(&self) -> BTreeMap<String, usize> {
        let mut out: BTreeMap<String, usize> = BTreeMap::new();
        for (k, n) in &self.log {
            *out.entry(k.cat.clone()).or_insert(0) += *n;
        }
        out
    }
}

fn overlaps(marks: &[(usize, usize)], a: usize, e: usize) -> bool {
    marks.iter().any(|m| a < m.1 && m.0 < e)
}

fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}
fn is_word(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphanumeric()
}

fn ipv4_accept(s: &str, a: usize, b: usize) -> bool {
    if a > 0 && s.as_bytes()[a - 1] == b'.' {
        return false;
    }
    if b < s.len() && s.as_bytes()[b] == b'.' && b + 1 < s.len() && is_digit(s.as_bytes()[b + 1]) {
        return false; // part of a longer dotted number (a version string)
    }
    s[a..b].parse::<std::net::Ipv4Addr>().is_ok()
}

fn ipv6_accept(s: &str, a: usize, b: usize) -> bool {
    let m = &s[a..b];
    if !m.contains("::") && m.matches(':').count() != 7 {
        return false; // 14:00:05 and the like are times, not addresses
    }
    if m.trim_matches(':').is_empty() {
        return false;
    }
    if a > 0 && (is_word(s.as_bytes()[a - 1]) || s.as_bytes()[a - 1] == b':') {
        return false;
    }
    if b < s.len() && (is_word(s.as_bytes()[b]) || s.as_bytes()[b] == b':') {
        return false;
    }
    m.parse::<std::net::Ipv6Addr>().is_ok()
}

fn unix_path_accept(s: &str, a: usize, _b: usize) -> bool {
    if a == 0 {
        return true;
    }
    let c = s.as_bytes()[a - 1];
    !(is_word(c) || c == b'/' || c == b':' || c == b'.')
}

fn win_path_accept(s: &str, a: usize, _b: usize) -> bool {
    a == 0 || !is_word(s.as_bytes()[a - 1])
}

/// The replacement text for a masked value.
pub fn marker(category: &str, value: &str) -> String {
    let sum = Sha256::digest(value.as_bytes());
    format!(
        "[REDACTED:{category}:{}]",
        sum.iter()
            .take(4)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

/// Redact secrets, emails, paths, and IPs from text.
pub fn redact(text: &str) -> String {
    let mut out = text.to_string();
    for pattern in [
        r"(?i)(password|token|secret|api[_-]?key)\s*[:=]\s*\S+",
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
        r"/Users/[^/\s]+",
        r"C:\\Users\\[^\\\s]+",
    ] {
        if let Ok(re) = Regex::new(pattern) {
            out = re.replace_all(&out, "[REDACTED]").into_owned();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn must_parse(spec: &str) -> Redactor {
        Redactor::parse(spec).unwrap().unwrap()
    }
    #[test]
    fn categories() {
        let mut r = must_parse("secrets,emails,paths,ips");
        let key = format!("AKIA{}", "Q3EGRZJ7LMN2PX4T");
        let in_ = format!(
            "export K={key} mail ops@example.org; cat /Users/alice/.aws/credentials; curl http://10.1.2.3/x; ping fe80::1; v1.2.3.4.5 at 14:00:05 std::string src/main.go https://host/a/b"
        );
        let out = r.string(&in_, "event e1.summary");
        for leak in [
            &key,
            "ops@example.org",
            "/Users/alice",
            "10.1.2.3",
            "fe80::1",
        ] {
            assert!(!out.contains(leak), "{leak} survived: {out}");
        }
        for keep in [
            "v1.2.3.4.5",
            "14:00:05",
            "std::string",
            "src/main.go",
            "https://host/a/b",
        ] {
            assert!(out.contains(keep), "{keep} masked: {out}");
        }
        assert!(out.contains(&marker(SECRET, &key)));
        let tot = r.totals();
        assert_eq!(tot[SECRET], 1);
        assert_eq!(tot[EMAIL], 1);
        assert_eq!(tot[PATH_CAT], 1);
        assert_eq!(tot[IP], 2);
        for e in r.log() {
            assert_eq!(e.location, "event e1.summary");
            assert!(e.count > 0);
            assert!(!format!("{}{}{}", e.kind, e.category, e.location).contains("alice"));
        }
    }
    #[test]
    fn idempotent_and_markers_safe() {
        let mut r = must_parse("all");
        let once = r.string(r"C:\Users\bob\secret.txt and /home/bob/x/y", "x");
        let twice = r.string(&once, "x");
        assert_eq!(once, twice);
        assert!(!once.contains("bob"));
    }
    #[test]
    fn private_key_body_masked() {
        let mut r = must_parse("secrets");
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxyz0123456789abcdefABCDEF\n-----END RSA PRIVATE KEY-----";
        let out = r.string(&format!("key: {pem} tail"), "f");
        assert!(!out.contains("MIIEow"), "{out}");
        assert!(out.ends_with(" tail"), "{out}");
        let out = r.string("-----BEGIN PRIVATE KEY-----\nMIIEow-truncated", "f");
        assert!(!out.contains("MIIEow"), "{out}");
    }
    #[test]
    fn custom_file() {
        let dir = std::env::temp_dir().join(format!("agentdfir-redact-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("re.txt");
        std::fs::write(&p, "# project codenames\nPROJECT-[A-Z]+\n\n").unwrap();
        let mut r = must_parse(&format!("custom:{}", p.display()));
        let out = r.string("about PROJECT-ORCA today", "n");
        assert!(!out.contains("ORCA"), "{out}");
        let sp = r.spec();
        assert_eq!(sp.custom_patterns, 1);
        assert_eq!(sp.custom_file_sha256.len(), 64);
        for (name, body) in [
            ("empty.txt", "a*\n"),
            ("bad.txt", "([\n"),
            ("none.txt", "# only\n"),
        ] {
            let q = dir.join(name);
            std::fs::write(&q, body).unwrap();
            assert!(
                Redactor::parse(&format!("custom:{}", q.display())).is_err(),
                "{name}"
            );
        }
        let big = dir.join("big.txt");
        std::fs::write(&big, "x".repeat(MAX_CUSTOM_BYTES + 10)).unwrap();
        assert!(Redactor::parse(&format!("custom:{}", big.display())).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn parse_errors() {
        assert!(Redactor::parse("").unwrap().is_none());
        for bad in ["secrets,bogus", ",", "custom:"] {
            assert!(Redactor::parse(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn walk_json() {
        let mut r = must_parse("emails");
        let mut v = serde_json::json!({
            "name": "a@x.io",
            "list": ["ok", "b@x.io"],
            "in": {"note": "d@x.io", "tags": {"e@x.io": "f@x.io"}, "any": {"k": ["g@x.io", 3]}}
        });
        r.walk(&mut v, "root");
        let s = serde_json::to_string(&v).unwrap();
        assert!(!s.contains("@x.io"), "{s}");
        assert_eq!(r.totals()[EMAIL], 6, "{:?}", r.totals());
    }
    #[test]
    fn redacts_email_and_ip() {
        let out = redact("mail a@b.com from 10.0.0.1");
        assert!(out.contains("[REDACTED]"));
        assert!(!out.contains("a@b.com"));
    }
}
