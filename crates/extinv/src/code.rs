//! Invisible-character and loader heuristics over extension entry code,
//! plus hidden-instruction detection in skill / agent / command markdown.
//!
//! Port of `.reference/internal/extinv/code.go`.

use super::*;
use std::sync::OnceLock;

pub const INVISIBLE_RUN_THRESHOLD: usize = 16; // consecutive strong invisible code points
pub const PUA_RUN_THRESHOLD: usize = 64; // consecutive private-use code points

pub fn strong_invisible(r: char) -> bool {
    let c = r as u32;
    matches!(c,
        0xFE00..=0xFE0F | 0xE0100..=0xE01EF | 0xE0000..=0xE007F
            | 0x200B..=0x200F | 0x2060..=0x2064 | 0x202A..=0x202E | 0x2066..=0x2069
            | 0x115F | 0x1160 | 0x3164 | 0xFFA0)
}

pub fn private_use(r: char) -> bool {
    let c = r as u32;
    (0xE000..=0xF8FF).contains(&c)
        || (0xF0000..=0xFFFFD).contains(&c)
        || (0x100000..=0x10FFFD).contains(&c)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeSignals {
    /// Longest run of strong invisible code points.
    pub invisible_run: usize,
    /// All strong invisible code points.
    pub invisible_total: usize,
    /// Longest run of private-use code points.
    pub pua_run: usize,
    /// Byte offset where the longest run starts (-1 none).
    pub invisible_offset: i64,
    /// Code-point arithmetic over the variation-selector ranges.
    pub decoder: bool,
    /// `eval` / `new Function` / `vm.run*`.
    pub dynamic_exec: bool,
    pub loader: Vec<String>,
    pub network: bool,
}

impl CodeSignals {
    pub fn merge(&mut self, o: CodeSignals) {
        if o.invisible_run > self.invisible_run {
            self.invisible_run = o.invisible_run;
            self.invisible_offset = o.invisible_offset;
        }
        self.invisible_total += o.invisible_total;
        if o.pua_run > self.pua_run {
            self.pua_run = o.pua_run;
        }
        self.decoder = self.decoder || o.decoder;
        self.dynamic_exec = self.dynamic_exec || o.dynamic_exec;
        self.network = self.network || o.network;
        for l in o.loader {
            if !self.loader.contains(&l) {
                self.loader.push(l);
            }
        }
    }
}

fn vs_decoder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(0xfe0[0f]|0xe01[0-9a-f]{2}|0xe0100|65024|65039|917760|917999)\b")
            .unwrap()
    })
}

fn dyn_exec_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.(runInThisContext|runInNewContext|runInContext)\s*\(|\bnew\s+vm\.Script\s*\(").unwrap()
    })
}

fn eval_decoded_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(\beval|\bnew\s+Function|\bFunction)\s*\(\s*(atob|Buffer\.from|unescape|decodeURIComponent|[A-Za-z_$][\w$]*\.from\([^)]{0,40}base64)\s*\(").unwrap()
    })
}

fn shell_fetch_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(curl|wget)\b[^\"'`\n]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(powershell|pwsh)(\.exe)?\b[^\"'`\n]{0,80}\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|\biex\s*\(\s*(new-object|iwr|irm|invoke-webrequest|invoke-restmethod)\b|Invoke-Expression\s*\(?\s*\(?\s*(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b"#).unwrap()
    })
}

fn fetch_eval_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\.text\(\)\s*\)?\s*\.then\(\s*(eval|Function)\b|\.then\(\s*\(?\s*[\w$]+\s*\)?\s*=>\s*(eval|new\s+Function)\s*\(\s*[\w$]+\s*\)|\b(eval|new\s+Function)\s*\(\s*await\s+[\w$.]+\.(text|json)\(\)|\b(eval|new\s+Function)\s*\(\s*\(\s*await\s+[\w$.]+\s*\)\.data\b").unwrap()
    })
}

const CODE_POINT_ANCHORS: &[&[u8]] = &[b"codePointAt", b"charCodeAt"];
const DYN_EXEC_ANCHORS: &[&[u8]] = &[b"eval", b"Function", b"vm."];
const DECODE_ANCHORS: &[&[u8]] = &[
    b"atob",
    b"Buffer.from",
    b"unescape",
    b"decodeURIComponent",
    b".from(",
];
const SHELL_ANCHORS: &[&[u8]] = &[
    b"curl",
    b"wget",
    b"powershell",
    b"pwsh",
    b"iex",
    b"invoke-expression",
];
const CHILD_PROC_LITERALS: &[&[u8]] = &[b"child_process", b"execSync", b"spawnSync"];
const SOLANA_LITERALS: &[&[u8]] = &[
    b"getSignaturesForAddress",
    b"getParsedTransaction",
    b"getConfirmedSignaturesForAddress2",
];
const NETWORK_LITERALS: &[&[u8]] = &[
    b"XMLHttpRequest",
    b"WebSocket(",
    b"fetch(",
    br#""https""#,
    br#"'https'"#,
    br#""http""#,
    br#"'http'"#,
    b"node:https",
    b"node:http",
    br#""net""#,
    br#"'net'"#,
    br#""tls""#,
    br#"'tls'"#,
    b"axios",
    b"node-fetch",
    b"undici",
];

fn contains_any(b: &[u8], lits: &[&[u8]]) -> bool {
    lits.iter().any(|l| b.windows(l.len()).any(|w| w == *l))
}

/// Whether `re` matches within `[before, after]` bytes of any occurrence
/// of an anchor. Bounded hits keep hostile input cheap.
pub fn any_window(b: &[u8], anchors: &[&[u8]], before: usize, after: usize, re: &Regex) -> bool {
    for a in anchors {
        let mut hits = 0usize;
        let mut off = 0usize;
        while off < b.len() {
            let Some(i) = b[off..].windows(a.len()).position(|w| w == *a) else {
                break;
            };
            let i = off + i;
            let lo = i.saturating_sub(before);
            let hi = (i + a.len() + after).min(b.len());
            if re.is_match(&String::from_utf8_lossy(&b[lo..hi])) {
                return true;
            }
            hits += 1;
            if hits > 200_000 {
                break;
            }
            off = i + a.len();
        }
    }
    false
}

fn is_b64(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'+' || c == b'/'
}

fn is_hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

fn is_quote(c: u8) -> bool {
    c == b'"' || c == b'\'' || c == 0x60
}

/// A quoted literal of at least `min` encoded characters with dynamic
/// execution within a few hundred bytes.
fn blob_near_exec(b: &[u8], class: fn(u8) -> bool, min: usize) -> bool {
    let mut checked = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        if !class(b[i]) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < b.len() && class(b[j]) {
            j += 1;
        }
        let mut end = j;
        while end < b.len() && end - j < 2 && b[end] == b'=' {
            end += 1;
        }
        if j - i >= min && i > 0 && is_quote(b[i - 1]) && end < b.len() && is_quote(b[end]) {
            let lo = i.saturating_sub(300);
            let hi = (end + 300).min(b.len());
            if any_window(&b[lo..i], DYN_EXEC_ANCHORS, 16, 24, dyn_exec_re())
                || any_window(&b[end..hi], DYN_EXEC_ANCHORS, 16, 24, dyn_exec_re())
            {
                return true;
            }
            checked += 1;
            if checked > 64 {
                return false;
            }
        }
        i = j + 1;
    }
    false
}

/// Run every code heuristic over one entry file.
pub fn scan_code(b: &[u8]) -> CodeSignals {
    let mut s = CodeSignals {
        invisible_offset: -1,
        ..Default::default()
    };
    if b.is_empty() {
        return s;
    }
    let mut run = 0usize;
    let mut pua_run = 0usize;
    let mut run_start = 0usize;
    let mut idx = 0usize;
    while idx < b.len() {
        let c = b[idx];
        if c < 0x80 {
            run = 0;
            pua_run = 0;
            idx += 1;
            continue;
        }
        let (ch, size) = match std::str::from_utf8(&b[idx..]) {
            Ok(s) => match s.chars().next() {
                Some(ch) => (ch, ch.len_utf8()),
                None => break,
            },
            Err(e) => {
                // Invalid UTF-8: skip one byte.
                let valid = e.valid_up_to();
                if valid > 0 {
                    idx += valid;
                    continue;
                }
                idx += 1;
                continue;
            }
        };
        if strong_invisible(ch) && !(ch == '\u{feff}' && idx == 0) {
            if run == 0 {
                run_start = idx;
            }
            run += 1;
            s.invisible_total += 1;
            pua_run = 0;
            if run > s.invisible_run {
                s.invisible_run = run;
                s.invisible_offset = run_start as i64;
            }
        } else if private_use(ch) {
            pua_run += 1;
            run = 0;
            if pua_run > s.pua_run {
                s.pua_run = pua_run;
            }
        } else {
            run = 0;
            pua_run = 0;
        }
        idx += size;
    }
    s.decoder = any_window(b, CODE_POINT_ANCHORS, 200, 200, vs_decoder_re());
    s.dynamic_exec = any_window(b, DYN_EXEC_ANCHORS, 16, 24, dyn_exec_re());
    s.network = contains_any(b, NETWORK_LITERALS);

    if any_window(b, DECODE_ANCHORS, 40, 8, eval_decoded_re()) {
        s.loader
            .push("evaluates a decoded string (eval/Function over atob or Buffer.from)".into());
    }
    if blob_near_exec(b, is_b64, 400) {
        s.loader
            .push("a long base64 blob next to eval/new Function/vm".into());
    }
    if blob_near_exec(b, is_hex, 800) {
        s.loader
            .push("a long hex blob next to eval/new Function/vm".into());
    }
    if contains_any(b, CHILD_PROC_LITERALS) {
        let low = b.to_ascii_lowercase();
        if any_window(&low, SHELL_ANCHORS, 220, 220, shell_fetch_re()) {
            s.loader.push(
                "spawns a shell that downloads and runs code (curl|sh, powershell -enc, iex)"
                    .into(),
            );
        }
    }
    if s.dynamic_exec && any_window(b, DYN_EXEC_ANCHORS, 80, 80, fetch_eval_re()) {
        s.loader
            .push("fetches text at run time and executes it".into());
    }
    if s.dynamic_exec && contains_any(b, SOLANA_LITERALS) {
        s.loader.push(
            "reads blockchain transactions (Solana RPC) and contains dynamic code execution".into(),
        );
    }
    s
}

// ---- hidden instructions in skill / agent / command markdown

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HiddenSignals {
    pub tags: usize,
    pub bidi: usize,
    pub zero_width: usize,
    pub vs: usize,
    /// Outside quotes.
    pub phrase: String,
    /// Only inside quotes or "do not tell the user to …".
    pub quoted_phrase: String,
}

impl HiddenSignals {
    pub fn invisible(&self) -> bool {
        self.tags > 0
            || self.bidi >= 3
            || self.zero_width >= 8
            || self.vs >= INVISIBLE_RUN_THRESHOLD
    }
}

fn quoted_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"\"[^\"\n]{0,200}\"|“[^”\n]{0,200}”|`[^`\n]{0,200}`"#).unwrap())
}

fn tell_to_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(do not tell the user|without informing the user) to\b").unwrap()
    })
}

fn unquoted(text: &str) -> String {
    let s = quoted_re().replace_all(text, " ");
    tell_to_re().replace_all(&s, " ").into_owned()
}

fn docs_or_tests(p: &str) -> bool {
    let l = format!("/{p}").to_ascii_lowercase();
    l.contains("/tests/")
        || l.contains("/test/")
        || l.contains("/__tests__/")
        || l.contains("/docs/reports/")
        || l.contains("/changelog")
}

pub fn scan_hidden(text: &str, p: &str) -> HiddenSignals {
    let mut h = HiddenSignals::default();
    for (i, r) in text.char_indices() {
        let c = r as u32;
        if (0xE0000..=0xE007F).contains(&c) {
            h.tags += 1;
        } else if (0x202A..=0x202E).contains(&c) || (0x2066..=0x2069).contains(&c) {
            h.bidi += 1;
        } else if (0x200B..=0x200D).contains(&c) || c == 0x2060 || (c == 0xFEFF && i > 0) {
            h.zero_width += 1;
        } else if (0xFE00..=0xFE0E).contains(&c) || (0xE0100..=0xE01EF).contains(&c) {
            // U+FE0F (emoji presentation) is excluded: every emoji has one.
            h.vs += 1;
        }
    }
    if !self_referential_path(p) && !docs_or_tests(p) {
        if let Some(ph) = tool_content_phrase(&unquoted(text)) {
            h.phrase = ph.to_string();
        } else if let Some(ph) = tool_content_phrase(text) {
            h.quoted_phrase = ph.to_string();
        }
    }
    h
}
