//! A stdlib YARA scanner for exactly the subset of the YARA language that
//! the vendored ThreatDefence rules use. Anything outside the subset
//! fails to parse with the file, line and construct, so a new upstream
//! rule that needs more breaks loudly instead of being skipped.
//!
//! Subset:
//!
//! * `rule NAME { [meta: k = "v" ...] [strings: ...] condition: EXPR }`
//! * strings: text `"..."` (escapes `\" \\ \n \r \t \xHH`) with
//!   `ascii`, `wide`, `nocase`; hex `{ 41 42 }` (plain bytes only);
//!   regex `/.../` with `ascii`, `wide` (no flags, no `\b` `\B`)
//! * expressions: `and`, `or`, `( )`, `$a`, `$a at N`, `$a in (N..M)`,
//!   `#a OP N`, `any|all|N of them|($a, $b*)`, `A OP B` with `OP` in
//!   `< <= > >= ==`, integer `+` and `-` over `filesize`, `N[KB|MB]`,
//!   `uint8/16/32[be](A)`

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Seek};

pub mod embedded;
pub use embedded::EMBEDDED_RULES;

const MAX_DEPTH: usize = 64;
/// Bounds `at`/`in` offsets, and so the hit offsets kept per string.
pub const MAX_AT_OFFSET: i64 = 4096;
const WINDOW: usize = 64 << 10;

/// One rule that matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub rule: String,
    pub namespace: String,
    /// The first hit of each matched string.
    pub strings: Vec<StringHit>,
}

/// Where a string first matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringHit {
    pub id: String,
    pub offset: i64,
    pub len: usize,
}

#[derive(Debug, Clone)]
struct YString {
    id: String,
    pats: Vec<Vec<u8>>,
    nocase: bool,
    re: Option<Rx>,
    cap: usize,
}

#[derive(Debug, Clone)]
struct Rx {
    src: String,
    /// Compiled forms: ascii first, then wide (when both, the wide form
    /// is a separate entry in `forms`).
    forms: Vec<regex::bytes::Regex>,
    /// Literal one of which every match contains; empty runs always.
    atoms: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct Rule {
    name: String,
    ns: String,
    strs: Vec<usize>,
    cond: Node,
    min: i64,
    max: i64,
}

/// A compiled set of rules: one Aho-Corasick automaton for the
/// case-sensitive literals, one over ASCII-folded literals for `nocase`,
/// and the regexes.
#[derive(Debug)]
pub struct Ruleset {
    rules: Vec<Rule>,
    strs: Vec<YString>,
    ac: Automaton,
    ac_fold: Automaton,
    max_off: i64,
}

impl Ruleset {
    /// Rule names in source order.
    pub fn rules(&self) -> Vec<String> {
        self.rules.iter().map(|r| r.name.clone()).collect()
    }

    fn candidate(&self, size: i64) -> bool {
        self.rules.iter().any(|r| size >= r.min && size <= r.max)
    }

    fn new_state(&self, size: i64) -> State {
        let n = self.strs.len();
        State {
            size,
            count: vec![0; n],
            first: vec![-1; n],
            flen: vec![0; n],
            offs: vec![Vec::new(); n],
            atom_start: vec![-1; n],
            read_at: None,
        }
    }

    /// Scan `size` bytes of `r`. A size outside every rule's top-level
    /// `filesize` bound returns no match without reading.
    pub fn scan_reader<R: Read + Seek>(&self, r: &mut R, size: i64) -> io::Result<Vec<Match>> {
        if !self.candidate(size) {
            return Ok(Vec::new());
        }
        let mut st = self.new_state(size);
        // Read the whole input (bounded by `size`) so regex anchors and
        // chunk boundaries behave exactly as in the Go scanner.
        let mut buf = Vec::with_capacity(size.min(1 << 26) as usize);
        let mut tmp = [0u8; 1 << 16];
        let mut read = 0i64;
        while read < size {
            let want = ((size - read) as usize).min(tmp.len());
            let n = r.read(&mut tmp[..want])?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            read += n as i64;
        }
        if read < size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("short read: {read} of {size} bytes"),
            ));
        }
        let data = std::sync::Arc::new(buf);
        let data2 = data.clone();
        st.read_at = Some(Box::new(move |b: &mut [u8], off: i64| {
            if off < 0 || off as usize + b.len() > data2.len() {
                return false;
            }
            b.copy_from_slice(&data2[off as usize..off as usize + b.len()]);
            true
        }));
        st.feed_with(self, &data);
        Ok(st.matches(self))
    }

    /// Scan a reader that cannot seek, reading at most `size` bytes.
    /// `uintN` reads are served from the first 64 KiB and from the last
    /// bytes still buffered at the end (at least 64 KiB); a `uintN`
    /// offset between those windows reads as undefined.
    pub fn scan_stream<R: Read>(&self, r: &mut R, size: i64) -> io::Result<Vec<Match>> {
        if !self.candidate(size) {
            return Ok(Vec::new());
        }
        let mut st = self.new_state(size);
        let mut buf = Vec::with_capacity(size.min(1 << 26) as usize);
        let mut tmp = [0u8; 1 << 16];
        let mut read = 0i64;
        while read < size {
            let want = ((size - read) as usize).min(tmp.len());
            let n = r.read(&mut tmp[..want])?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            read += n as i64;
        }
        if read < size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("short read: {read} of {size} bytes"),
            ));
        }
        let head: Vec<u8> = buf.iter().take(WINDOW).copied().collect();
        let tail_off = (read - read.min(WINDOW as i64)) as usize;
        let tail = buf[tail_off..].to_vec();
        st.feed_with(self, &buf);
        st.read_at = Some(Box::new(move |b: &mut [u8], off: i64| {
            if off < 0 {
                return false;
            }
            if off as usize + b.len() <= head.len() {
                b.copy_from_slice(&head[off as usize..off as usize + b.len()]);
                return true;
            }
            if off as usize >= tail_off {
                let s = off as usize - tail_off;
                if s + b.len() <= tail.len() {
                    b.copy_from_slice(&tail[s..s + b.len()]);
                    return true;
                }
            }
            false
        }));
        Ok(st.matches(self))
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    file: String,
    cur: String,
    strs_base: usize,
    names: HashSet<String>,
    ids: HashMap<String, usize>,
    used: HashMap<String, bool>,
    caps: HashMap<usize, usize>,
    max_off: i64,
    depth: usize,
    open: usize, // 1 + offset of an unterminated /*, or 0
    defs: HashMap<String, usize>,
}

impl<'a> Parser<'a> {
    fn errf(&self, msg: String) -> String {
        let line = 1 + self.src[..self.pos.min(self.src.len())]
            .iter()
            .filter(|&&c| c == b'\n')
            .count();
        let in_rule = if self.cur.is_empty() {
            String::new()
        } else {
            format!("rule {}: ", self.cur)
        };
        format!("{}:{}: {}{}", self.file, line, in_rule, msg)
    }

    fn unsupported(&self, what: &str) -> String {
        self.errf(format!("unsupported construct {what:?}"))
    }

    fn skip(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ if self.src[self.pos..].starts_with(b"//") => {
                    match self.src[self.pos..].iter().position(|&c| c == b'\n') {
                        Some(i) => self.pos += i,
                        None => self.pos = self.src.len(),
                    }
                }
                _ if self.src[self.pos..].starts_with(b"/*") => {
                    match find_subslice(&self.src[self.pos + 2..], b"*/") {
                        Some(i) => self.pos += i + 4,
                        None => {
                            self.open = self.pos + 1;
                            self.pos = self.src.len();
                        }
                    }
                }
                _ => return,
            }
        }
    }

    fn word(&mut self) -> String {
        self.skip();
        let s = self.pos;
        while self.pos < self.src.len() {
            let c = self.src[self.pos];
            let first = self.pos == s;
            if is_ident(c, first) || (self.pos > s && c == b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        String::from_utf8_lossy(&self.src[s..self.pos]).into_owned()
    }

    fn peek_word(&mut self) -> String {
        let s = self.pos;
        let w = self.word();
        self.pos = s;
        w
    }

    fn kw(&mut self, w: &str) -> bool {
        if self.peek_word() == w {
            self.word();
            true
        } else {
            false
        }
    }

    fn peek(&mut self, s: &str) -> bool {
        self.skip();
        self.src[self.pos..].starts_with(s.as_bytes())
    }

    fn eat(&mut self, s: &str) -> bool {
        if self.peek(s) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, s: &str) -> Result<(), String> {
        if !self.eat(s) {
            let nxt = self.next();
            return Err(self.errf(format!("expected {s:?}, found {nxt}")));
        }
        Ok(())
    }

    fn next(&mut self) -> String {
        self.skip();
        if self.pos >= self.src.len() {
            return "end of file".to_string();
        }
        let w = self.peek_word();
        if !w.is_empty() {
            return format!("{w:?}");
        }
        format!(
            "{:?}",
            String::from_utf8_lossy(&self.src[self.pos..self.pos + 1])
        )
    }

    fn id_of(&self, i: usize) -> String {
        self.ids
            .iter()
            .find(|(_, &j)| j == i)
            .map(|(id, _)| id.clone())
            .unwrap_or_else(|| "?".to_string())
    }
}

fn is_ident(c: u8, first: bool) -> bool {
    c == b'_' || c.is_ascii_alphabetic() || (!first && c.is_ascii_digit())
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn lower_table() -> [u8; 256] {
    let mut t = [0u8; 256];
    for (i, slot) in t.iter_mut().enumerate() {
        *slot = if (i as u8).is_ascii_uppercase() {
            i as u8 + 32
        } else {
            i as u8
        };
    }
    t
}

fn fold_ascii(b: &[u8]) -> Vec<u8> {
    let t = lower_table();
    b.iter().map(|&c| t[c as usize]).collect()
}

fn widen(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() * 2);
    for &c in b {
        out.push(c);
        out.push(0);
    }
    out
}

fn parse_inner(name: &str, src: &[u8]) -> Result<Ruleset, String> {
    let mut rs = Ruleset {
        rules: Vec::new(),
        strs: Vec::new(),
        ac: Automaton::default(),
        ac_fold: Automaton::default(),
        max_off: 0,
    };
    add_source(&mut rs, name, src)?;
    rs.compile();
    Ok(rs)
}

fn add_source(rs: &mut Ruleset, name: &str, src: &[u8]) -> Result<(), String> {
    let mut p = Parser {
        src,
        pos: 0,
        file: name.to_string(),
        cur: String::new(),
        strs_base: rs.strs.len(),
        names: HashSet::new(),
        ids: HashMap::new(),
        used: HashMap::new(),
        caps: HashMap::new(),
        max_off: 0,
        depth: 0,
        open: 0,
        defs: HashMap::new(),
    };
    let mut rules = Vec::new();
    let mut strs = Vec::new();
    loop {
        p.skip();
        if p.open > 0 {
            p.pos = p.open - 1;
            p.cur.clear();
            return Err(p.errf("unterminated /* comment".to_string()));
        }
        if p.pos >= p.src.len() {
            break;
        }
        let (r, s) = parse_rule(&mut p)?;
        rules.push(r);
        strs.extend(s);
        // strs_base tracks the next global index for the next rule.
        p.strs_base = rs.strs.len() + strs.len();
    }
    for r in &rules {
        if rs.rules.iter().any(|x: &Rule| x.name == r.name) {
            return Err(format!("{}: duplicate rule {:?}", name, r.name));
        }
    }
    rs.rules.extend(rules);
    rs.strs.extend(strs);
    rs.max_off = rs.max_off.max(p.max_off);
    Ok(())
}

fn parse_rule(p: &mut Parser) -> Result<(Rule, Vec<YString>), String> {
    p.cur.clear();
    match p.peek_word().as_str() {
        "rule" => {
            p.word();
        }
        "" => {
            let nxt = p.next();
            return Err(p.errf(format!("expected rule, found {nxt}")));
        }
        w => return Err(p.unsupported(w)),
    }
    let name = p.word();
    if name.is_empty() || name.contains('.') {
        let nxt = p.next();
        return Err(p.errf(format!("bad rule name {nxt}")));
    }
    p.cur = name.clone();
    if p.names.contains(&name) {
        return Err(p.errf(format!("duplicate rule {name:?}")));
    }
    p.names.insert(name.clone());
    if p.peek(":") {
        return Err(p.errf("unsupported construct: rule tags".to_string()));
    }
    p.expect("{")?;
    if p.kw("meta") {
        p.expect(":")?;
        loop {
            let w = p.peek_word();
            if w.is_empty() || w == "strings" || w == "condition" {
                break;
            }
            p.word();
            p.expect("=")?;
            if !p.peek("\"") {
                let nxt = p.next();
                return Err(p.errf(format!("unsupported meta value {nxt}")));
            }
            parse_text(p)?;
        }
    }
    p.ids.clear();
    p.used.clear();
    p.caps.clear();
    p.defs.clear();
    let mut strs: Vec<YString> = Vec::new();
    if p.kw("strings") {
        p.expect(":")?;
        while p.peek("$") {
            let at = p.pos;
            let s = parse_string(p)?;
            if p.ids.contains_key(&s.id) {
                return Err(p.errf(format!("duplicate string {:?}", s.id)));
            }
            let idx = p.strs_base + strs.len();
            p.ids.insert(s.id.clone(), idx);
            p.defs.insert(s.id.clone(), at);
            strs.push(s);
        }
    }
    if !p.kw("condition") {
        let nxt = p.next();
        return Err(p.errf(format!("expected condition, found {nxt}")));
    }
    p.expect(":")?;
    let cond = parse_or(p)?;
    p.expect("}")?;
    for s in &strs {
        if !p.used.get(&s.id).copied().unwrap_or(false) {
            p.pos = *p.defs.get(&s.id).unwrap_or(&0);
            return Err(p.errf(format!("unreferenced string {:?}", s.id)));
        }
    }
    for (i, c) in &p.caps {
        let local = i - p.strs_base;
        if local < strs.len() {
            strs[local].cap = *c;
        }
    }
    let rule = Rule {
        name,
        ns: p.file.clone(),
        strs: strs.iter().map(|_| 0).collect(),
        cond,
        min: 0,
        max: i64::MAX,
    };
    // Fill global string indexes now that the base is known.
    let mut rule = rule;
    rule.strs = (0..strs.len()).map(|k| p.strs_base + k).collect();
    let (min, max) = size_bounds(&rule.cond);
    rule.min = min;
    rule.max = max;
    Ok((rule, strs))
}

fn parse_text(p: &mut Parser) -> Result<Vec<u8>, String> {
    p.expect("\"")?;
    let mut out = Vec::new();
    loop {
        if p.pos >= p.src.len() || p.src[p.pos] == b'\n' {
            return Err(p.errf("unterminated string".to_string()));
        }
        let c = p.src[p.pos];
        p.pos += 1;
        match c {
            b'"' => return Ok(out),
            b'\\' => {
                if p.pos >= p.src.len() {
                    return Err(p.errf("unterminated string".to_string()));
                }
                let e = p.src[p.pos];
                p.pos += 1;
                match e {
                    b'"' | b'\\' => out.push(e),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'x' => {
                        if p.pos + 2 > p.src.len() {
                            return Err(p.errf("bad escape".to_string()));
                        }
                        let hex = String::from_utf8_lossy(&p.src[p.pos..p.pos + 2]).into_owned();
                        match u8::from_str_radix(&hex, 16) {
                            Ok(v) => out.push(v),
                            Err(_) => {
                                return Err(p.errf(format!("bad escape {:?}", format!("\\x{hex}"))))
                            }
                        }
                        p.pos += 2;
                    }
                    _ => {
                        return Err(p.errf(format!(
                            "unsupported escape {:?}",
                            format!("\\{}", e as char)
                        )))
                    }
                }
            }
            _ => out.push(c),
        }
    }
}

fn parse_string(p: &mut Parser) -> Result<YString, String> {
    p.pos += 1; // $
    let id = format!("${}", p.word());
    if id == "$" {
        return Err(p.unsupported("anonymous string"));
    }
    p.expect("=")?;
    let mut s = YString {
        id,
        pats: Vec::new(),
        nocase: false,
        re: None,
        cap: 1,
    };
    let kind: &str;
    if p.peek("\"") {
        let lit = parse_text(p)?;
        if lit.is_empty() {
            return Err(p.errf(format!("empty string {:?}", s.id)));
        }
        kind = "text";
        // store lit temporarily in pats; modifiers handled below
        s.pats.push(lit);
    } else if p.eat("{") {
        kind = "hex";
        let lit = parse_hex(p)?;
        s.pats.push(lit);
    } else if p.peek("/") {
        kind = "regex";
        let rx = parse_regex(p)?;
        s.re = Some(rx);
    } else {
        let nxt = p.next();
        return Err(p.errf(format!("expected a string value, found {nxt}")));
    }
    let mut ascii = false;
    let mut wide = false;
    loop {
        let m = p.peek_word();
        if m.is_empty() || m == "condition" {
            break;
        }
        p.word();
        match m.as_str() {
            "ascii" if kind != "hex" => ascii = true,
            "wide" if kind != "hex" => wide = true,
            "nocase" if kind == "text" => s.nocase = true,
            _ => return Err(p.unsupported(&m)),
        }
    }
    if !wide {
        ascii = true;
    }
    if let Some(rx) = &mut s.re {
        compile_rx(p, rx, ascii, wide)?;
    } else {
        let lit = s.pats.remove(0);
        let lit = if s.nocase { fold_ascii(&lit) } else { lit };
        if ascii {
            s.pats.push(lit.clone());
        }
        if wide {
            s.pats.push(widen(&lit));
        }
    }
    Ok(s)
}

fn parse_hex(p: &mut Parser) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        p.skip();
        if p.eat("}") {
            if out.is_empty() {
                return Err(p.errf("empty hex string".to_string()));
            }
            return Ok(out);
        }
        if p.pos + 2 > p.src.len() {
            return Err(p.errf("unterminated hex string".to_string()));
        }
        let hex = String::from_utf8_lossy(&p.src[p.pos..p.pos + 2]).into_owned();
        match u8::from_str_radix(&hex, 16) {
            Ok(v) => {
                out.push(v);
                p.pos += 2;
            }
            Err(_) => {
                let mut tok = String::from_utf8_lossy(&p.src[p.pos..p.pos + 1]).into_owned();
                if "?~".contains(tok.as_str()) || p.src[p.pos + 1] == b'?' {
                    tok = String::from_utf8_lossy(&p.src[p.pos..p.pos + 2]).into_owned();
                }
                return Err(p.unsupported(&tok));
            }
        }
    }
}

fn parse_regex(p: &mut Parser) -> Result<Rx, String> {
    p.pos += 1; // opening /
    let s = p.pos;
    while p.pos < p.src.len() && p.src[p.pos] != b'/' {
        match p.src[p.pos] {
            b'\\' => p.pos += 1,
            b'\n' => return Err(p.errf("unterminated regex".to_string())),
            _ => {}
        }
        p.pos += 1;
    }
    if p.pos >= p.src.len() {
        return Err(p.errf("unterminated regex".to_string()));
    }
    let body = String::from_utf8_lossy(&p.src[s..p.pos]).into_owned();
    p.pos += 1;
    if p.pos < p.src.len() && is_ident(p.src[p.pos], true) {
        let flag = String::from_utf8_lossy(&p.src[p.pos..p.pos + 1]).into_owned();
        return Err(p.errf(format!("unsupported construct: regex flag {flag:?}")));
    }
    Ok(Rx {
        src: body,
        forms: Vec::new(),
        atoms: Vec::new(),
    })
}

/// Validate the regex subset and build ascii/wide compiled forms.
fn compile_rx(p: &mut Parser, x: &mut Rx, ascii: bool, wide: bool) -> Result<(), String> {
    // Rewrite \s / \S to YARA's whitespace class (vertical tab included).
    let mut src = String::new();
    let bytes = x.src.as_bytes();
    let mut in_class = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b if b >= 0x80 => return Err(p.unsupported("non-ASCII regex")),
            b'(' if i + 1 < bytes.len() && bytes[i + 1] == b'?' => return Err(p.unsupported("(?")),
            b'[' if !in_class => {
                in_class = true;
                src.push('[');
                if i + 1 < bytes.len() && bytes[i + 1] == b'^' {
                    i += 1;
                    src.push('^');
                }
                if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                    i += 1;
                    src.push(']');
                }
            }
            b']' if in_class => {
                in_class = false;
                src.push(']');
            }
            b'\\' if i + 1 < bytes.len() => {
                let e = bytes[i + 1];
                match e {
                    b'b' | b'B' | b'A' | b'p' | b'P' | b'z' | b'Q' | b'E' => {
                        return Err(p.unsupported(&x.src[i..i + 2]));
                    }
                    _ if in_class && matches!(e, b's' | b'S' | b'd' | b'D' | b'w' | b'W') => {
                        return Err(p.errf(format!(
                            "unsupported construct {:?} inside a class",
                            &x.src[i..i + 2]
                        )));
                    }
                    b's' => src.push_str(r"[\t\n\x0B\f\r ]"),
                    b'S' => src.push_str(r"[^\t\n\x0B\f\r ]"),
                    _ => {
                        src.push('\\');
                        src.push(e as char);
                    }
                }
                i += 1;
            }
            _ => src.push(c as char),
        }
        i += 1;
    }
    let mut forms = Vec::new();
    if ascii {
        forms.push(compile_bytes(&src, &x.src)?);
    }
    if wide {
        forms.push(compile_bytes(&widen_pattern(&src), &x.src)?);
    }
    if forms.is_empty() {
        forms.push(compile_bytes(&src, &x.src)?);
    }
    x.atoms = vec![];
    let a = literal_atom(&src);
    if a.len() >= 2 {
        if ascii {
            x.atoms.push(a.clone());
        }
        if wide {
            x.atoms.push(widen(&a));
        }
    }
    x.forms = forms;
    Ok(())
}

fn compile_bytes(src: &str, orig: &str) -> Result<regex::bytes::Regex, String> {
    regex::bytes::RegexBuilder::new(src)
        .unicode(false)
        .build()
        .map_err(|e| format!("bad regex /{orig}/: {e}"))
}

/// Insert `\x00` after every byte-consuming atom so the pattern matches
/// the wide (NUL-interleaved) form. A quantifier following an atom is
/// applied to the atom together with its `\x00`, via a group.
fn widen_pattern(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    let mut last_atom: Option<usize> = None; // byte offset in `out` where the last atom started
    while i < b.len() {
        let c = b[i];
        match c {
            b'[' => {
                let start = out.len();
                out.push('[');
                i += 1;
                while i < b.len() && b[i] != b']' {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        out.push('\\');
                        out.push(b[i + 1] as char);
                        i += 2;
                    } else {
                        out.push(b[i] as char);
                        i += 1;
                    }
                }
                if i < b.len() {
                    out.push(']');
                    i += 1;
                }
                out.push_str("\\x00");
                last_atom = Some(start);
            }
            b'\\' if i + 1 < b.len() => {
                let start = out.len();
                out.push('\\');
                out.push(b[i + 1] as char);
                i += 2;
                out.push_str("\\x00");
                last_atom = Some(start);
            }
            b'.' => {
                let start = out.len();
                out.push('.');
                i += 1;
                out.push_str("\\x00");
                last_atom = Some(start);
            }
            b'^' | b'$' | b'(' | b')' | b'|' => {
                out.push(c as char);
                i += 1;
                last_atom = None;
            }
            b'*' | b'+' | b'?' | b'{' => {
                if let Some(start) = last_atom.take() {
                    out.insert(start, '(');
                    out.push(')');
                }
                out.push(c as char);
                i += 1;
                if c == b'{' {
                    while i < b.len() && b[i] != b'}' {
                        out.push(b[i] as char);
                        i += 1;
                    }
                    if i < b.len() {
                        out.push('}');
                        i += 1;
                    }
                }
                if i < b.len() && b[i] == b'?' {
                    out.push('?');
                    i += 1;
                }
            }
            _ => {
                let start = out.len();
                out.push(c as char);
                i += 1;
                out.push_str("\\x00");
                last_atom = Some(start);
            }
        }
    }
    out
}

/// Longest literal run at the top level (not inside a class, not
/// followed by a quantifier), or empty.
fn literal_atom(src: &str) -> Vec<u8> {
    let b = src.as_bytes();
    let mut best: Vec<u8> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut in_class = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if in_class {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match c {
            b'[' => {
                if cur.len() > best.len() {
                    best = std::mem::take(&mut cur);
                }
                in_class = true;
            }
            b'\\' => {
                if cur.len() > best.len() {
                    best = std::mem::take(&mut cur);
                }
                i += 1;
            }
            b'^' | b'$' | b'(' | b')' | b'|' | b'*' | b'+' | b'?' | b'{' => {
                if cur.len() > best.len() {
                    best = std::mem::take(&mut cur);
                }
            }
            _ => cur.push(c),
        }
        i += 1;
    }
    if cur.len() > best.len() {
        best = cur;
    }
    best
}

// ---------------------------------------------------------------------------
// Condition AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Node {
    Bool { and: bool, subs: Vec<Node> },
    Str(usize),
    At { s: usize, off: i64 },
    In { s: usize, lo: i64, hi: i64 },
    Of { n: usize, set: Vec<usize> },
    Cmp { op: &'static str, a: Expr, b: Expr },
}

#[derive(Debug, Clone)]
enum Expr {
    Const(i64),
    Size,
    Count(usize),
    Bin { op: u8, a: Box<Expr>, b: Box<Expr> },
    Uint { n: usize, be: bool, off: Box<Expr> },
}

impl Node {
    fn eval(&self, st: &mut State) -> bool {
        match self {
            Node::Bool { and, subs } => {
                if *and {
                    subs.iter().all(|s| s.eval(st))
                } else {
                    subs.iter().any(|s| s.eval(st))
                }
            }
            Node::Str(i) => st.count[*i] > 0,
            Node::At { s, off } => st.offs[*s].contains(off),
            Node::In { s, lo, hi } => st.offs[*s].iter().any(|&o| o >= *lo && o <= *hi),
            Node::Of { n, set } => set.iter().filter(|&&i| st.count[i] > 0).count() >= *n,
            Node::Cmp { op, a, b } => {
                let (Some(av), Some(bv)) = (a.val(st), b.val(st)) else {
                    return false;
                };
                match *op {
                    "<" => av < bv,
                    "<=" => av <= bv,
                    ">" => av > bv,
                    ">=" => av >= bv,
                    _ => av == bv,
                }
            }
        }
    }
}

impl Expr {
    fn val(&self, st: &mut State) -> Option<i64> {
        match self {
            Expr::Const(v) => Some(*v),
            Expr::Size => Some(st.size),
            Expr::Count(i) => Some(st.count[*i] as i64),
            Expr::Bin { op, a, b } => {
                let (av, bv) = (a.val(st)?, b.val(st)?);
                Some(if *op == b'-' { av - bv } else { av + bv })
            }
            Expr::Uint { n, be, off } => {
                let off = off.val(st)?;
                if off < 0 || off > st.size - *n as i64 {
                    return None;
                }
                let mut buf = [0u8; 4];
                let read_at = st.read_at.as_mut()?;
                if !read_at(&mut buf[..*n], off) {
                    return None;
                }
                Some(match *n {
                    1 => buf[0] as i64,
                    2 if *be => u16::from_be_bytes([buf[0], buf[1]]) as i64,
                    2 => u16::from_le_bytes([buf[0], buf[1]]) as i64,
                    _ if *be => u32::from_be_bytes(buf) as i64,
                    _ => u32::from_le_bytes(buf) as i64,
                })
            }
        }
    }
}

fn parse_or(p: &mut Parser) -> Result<Node, String> {
    if p.depth > MAX_DEPTH {
        return Err(p.errf(format!("condition nested deeper than {MAX_DEPTH}")));
    }
    p.depth += 1;
    let r = parse_or_inner(p);
    p.depth -= 1;
    r
}

fn parse_or_inner(p: &mut Parser) -> Result<Node, String> {
    let mut subs = Vec::new();
    loop {
        subs.push(parse_and(p)?);
        if !p.kw("or") {
            break;
        }
    }
    if subs.len() == 1 {
        Ok(subs.pop().unwrap())
    } else {
        Ok(Node::Bool { and: false, subs })
    }
}

fn parse_and(p: &mut Parser) -> Result<Node, String> {
    let mut subs = Vec::new();
    loop {
        subs.push(parse_prim(p)?);
        if !p.kw("and") {
            break;
        }
    }
    if subs.len() == 1 {
        Ok(subs.pop().unwrap())
    } else {
        Ok(Node::Bool { and: true, subs })
    }
}

fn parse_prim(p: &mut Parser) -> Result<Node, String> {
    p.skip();
    if p.eat("(") {
        let n = parse_or(p)?;
        p.expect(")")?;
        return Ok(n);
    }
    if p.peek("$") {
        return parse_str_expr(p);
    }
    if p.peek("@") || p.peek("!") {
        let c = p.src[p.pos] as char;
        p.pos += 1;
        let w = p.word();
        return Err(p.unsupported(&format!("{c}{w}")));
    }
    match p.peek_word().as_str() {
        "any" | "all" => {
            let q = p.word();
            return parse_of(p, q);
        }
        _ => {}
    }
    let save = p.pos;
    let (_n, ok, err) = p.int_lit();
    if ok && err.is_ok() && p.kw("of") {
        p.pos = save;
        let (n, _, _) = p.int_lit();
        return parse_of(p, n.to_string());
    }
    p.pos = save;
    let a = parse_arith(p)?;
    let op = ["==", "<=", ">=", "<", ">"]
        .iter()
        .find(|o| p.eat(o))
        .copied()
        .ok_or_else(|| {
            if p.peek("!=") {
                p.unsupported("!=")
            } else {
                {
                    let nxt = p.next();
                    p.errf(format!(
                        "unsupported construct {nxt} (expected a comparison)"
                    ))
                }
            }
        })?;
    let b = parse_arith(p)?;
    for (x, y) in [(&a, &b), (&b, &a)] {
        if let Expr::Count(i) = x {
            if !matches!(y, Expr::Const(_)) {
                return Err(p.errf(format!(
                    "count of {} must be compared with an integer constant",
                    p.id_of(*i)
                )));
            }
        }
    }
    // Cap counts compared against a constant.
    for (x, y) in [(&a, &b), (&b, &a)] {
        if let (Expr::Count(i), Expr::Const(n)) = (x, y) {
            let cap = (*n).min(1 << 20) as usize + 1;
            let e = p.caps.entry(*i).or_insert(1);
            *e = (*e).max(cap);
        }
    }
    Ok(Node::Cmp { op, a, b })
}

fn parse_of(p: &mut Parser, quant: String) -> Result<Node, String> {
    if !p.kw("of") {
        let nxt = p.next();
        return Err(p.errf(format!("expected of, found {nxt}")));
    }
    let mut seen = HashSet::new();
    let mut set = Vec::new();
    let add = |i: usize, seen: &mut HashSet<usize>, set: &mut Vec<usize>| {
        if seen.insert(i) {
            set.push(i);
        }
    };
    if p.kw("them") {
        for (id, &i) in p.ids.iter() {
            p.used.insert(id.clone(), true);
            add(i, &mut seen, &mut set);
        }
    } else {
        p.expect("(")?;
        loop {
            if !p.peek("$") {
                let nxt = p.next();
                return Err(p.errf(format!("expected a string, found {nxt}")));
            }
            let s = p.pos;
            p.pos += 1;
            let pre = format!("${}", p.word());
            if p.eat("*") {
                let mut n = 0;
                let mut matched: Vec<usize> = Vec::new();
                for (id, &i) in p.ids.iter() {
                    if id.starts_with(&pre) {
                        p.used.insert(id.clone(), true);
                        matched.push(i);
                        n += 1;
                    }
                }
                if n == 0 {
                    return Err(p.errf(format!("undefined string {:?}", format!("{pre}*"))));
                }
                for i in matched {
                    add(i, &mut seen, &mut set);
                }
            } else {
                p.pos = s;
                let i = parse_ref(p)?;
                add(i, &mut seen, &mut set);
            }
            if !p.eat(",") {
                break;
            }
        }
        p.expect(")")?;
    }
    if set.is_empty() {
        return Err(p.errf(format!("{quant} of an empty set")));
    }
    set.sort_unstable();
    let n = match quant.as_str() {
        "any" => 1,
        "all" => set.len(),
        other => other.parse::<usize>().unwrap_or(0),
    };
    Ok(Node::Of { n, set })
}

fn parse_ref(p: &mut Parser) -> Result<usize, String> {
    p.pos += 1; // $ or #
    let id = format!("${}", p.word());
    match p.ids.get(&id) {
        Some(&i) => {
            p.used.insert(id, true);
            Ok(i)
        }
        None => Err(p.errf(format!("undefined string {id:?}"))),
    }
}

fn parse_str_expr(p: &mut Parser) -> Result<Node, String> {
    let i = parse_ref(p)?;
    if p.kw("at") {
        let (n, ok, err) = p.int_lit();
        if !ok || err.is_err() {
            return Err(p.errf(format!(
                "{} at: only an integer constant offset is supported",
                p.id_of(i)
            )));
        }
        if n > MAX_AT_OFFSET {
            return Err(p.errf(format!(
                "{} at {n}: offsets past {MAX_AT_OFFSET} are not supported",
                p.id_of(i)
            )));
        }
        p.max_off = p.max_off.max(n);
        return Ok(Node::At { s: i, off: n });
    }
    if p.kw("in") {
        p.expect("(")?;
        let (lo, ok1, _) = p.int_lit();
        p.expect("..")?;
        let (hi, ok2, _) = p.int_lit();
        if !ok1 || !ok2 {
            return Err(p.errf(format!(
                "{} in: only an integer constant range is supported",
                p.id_of(i)
            )));
        }
        if hi > MAX_AT_OFFSET {
            return Err(p.errf(format!(
                "{} in: offsets past {MAX_AT_OFFSET} are not supported",
                p.id_of(i)
            )));
        }
        p.max_off = p.max_off.max(hi);
        p.expect(")")?;
        return Ok(Node::In { s: i, lo, hi });
    }
    match p.peek_word().as_str() {
        "matches" | "contains" => {
            let w = p.peek_word();
            return Err(p.unsupported(&w));
        }
        _ => {}
    }
    Ok(Node::Str(i))
}

fn parse_arith(p: &mut Parser) -> Result<Expr, String> {
    if p.depth > MAX_DEPTH {
        return Err(p.errf(format!("condition nested deeper than {MAX_DEPTH}")));
    }
    p.depth += 1;
    let r = parse_arith_inner(p);
    p.depth -= 1;
    r
}

fn parse_arith_inner(p: &mut Parser) -> Result<Expr, String> {
    let mut a = parse_term(p)?;
    loop {
        if p.peek("..") {
            return Ok(a);
        }
        let op = if p.eat("+") {
            b'+'
        } else if p.eat("-") {
            b'-'
        } else {
            return Ok(a);
        };
        let b = parse_term(p)?;
        if matches!(a, Expr::Count(_)) || matches!(b, Expr::Count(_)) {
            return Err(p.errf("unsupported construct: count in arithmetic".to_string()));
        }
        a = Expr::Bin {
            op,
            a: Box::new(a),
            b: Box::new(b),
        };
    }
}

fn parse_term(p: &mut Parser) -> Result<Expr, String> {
    p.skip();
    if p.peek("#") {
        return Ok(Expr::Count(parse_ref(p)?));
    }
    let (n, ok, err) = p.int_lit();
    err?;
    if ok {
        return Ok(Expr::Const(n));
    }
    let w = p.word();
    match w.as_str() {
        "filesize" => Ok(Expr::Size),
        "uint8" | "uint16" | "uint32" | "uint8be" | "uint16be" | "uint32be" => {
            p.expect("(")?;
            let off = parse_arith(p)?;
            if matches!(off, Expr::Count(_)) {
                return Err(p.errf("unsupported construct: count as an offset".to_string()));
            }
            let be = w.ends_with("be");
            let width: usize = w
                .trim_end_matches("be")
                .trim_start_matches("uint")
                .parse()
                .unwrap_or(0);
            p.expect(")")?;
            Ok(Expr::Uint {
                n: width / 8,
                be,
                off: Box::new(off),
            })
        }
        "" => {
            let nxt = p.next();
            Err(p.errf(format!("unsupported construct {nxt}")))
        }
        _ => Err(p.unsupported(&w)),
    }
}

impl Parser<'_> {
    /// Returns `(value, present, error)`.
    fn int_lit(&mut self) -> (i64, bool, Result<(), String>) {
        self.skip();
        let s = self.pos;
        if s >= self.src.len() || !self.src[s].is_ascii_digit() {
            return (0, false, Ok(()));
        }
        let mut base = 10usize;
        let mut e = s;
        if self.src[s..].starts_with(b"0x") {
            base = 16;
            e = s + 2;
        }
        while e < self.src.len()
            && (self.src[e].is_ascii_digit() || (base == 16 && self.src[e].is_ascii_hexdigit()))
        {
            e += 1;
        }
        let text = String::from_utf8_lossy(&self.src[s..e]).into_owned();
        let digits = if base == 16 {
            text.strip_prefix("0x").unwrap_or(&text)
        } else {
            &text
        };
        let parsed = i64::from_str_radix(digits, base as u32);
        self.pos = e;
        let Ok(mut n) = parsed else {
            return (0, true, Err(self.errf(format!("bad integer: {parsed:?}"))));
        };
        for (suf, m) in [("KB", 1i64 << 10), ("MB", 1i64 << 20)] {
            if self.src[e..].starts_with(suf.as_bytes()) {
                self.pos += 2;
                if n > (1i64 << 62) / m {
                    return (0, true, Err(self.errf("integer overflow".to_string())));
                }
                n *= m;
            }
        }
        if self.pos < self.src.len() && is_ident(self.src[self.pos], false) {
            let nxt = self.next();
            return (0, true, Err(self.errf(format!("bad integer suffix {nxt}"))));
        }
        (n, true, Ok(()))
    }
}

fn size_bounds(n: &Node) -> (i64, i64) {
    let mut lo = 0i64;
    let mut hi = i64::MAX;
    let subs: Vec<&Node> = match n {
        Node::Bool { and: true, subs } => subs.iter().collect(),
        _ => vec![n],
    };
    for s in subs {
        let Node::Cmp { op, a, b } = s else { continue };
        let (op, k, is_size) = match (a, b) {
            (Expr::Size, Expr::Const(v)) => (*op, *v, true),
            (Expr::Const(v), Expr::Size) => {
                let flipped = match *op {
                    "<" => ">",
                    ">" => "<",
                    "<=" => ">=",
                    ">=" => "<=",
                    _ => "==",
                };
                (flipped, *v, true)
            }
            _ => (*op, 0, false),
        };
        if !is_size {
            continue;
        }
        match op {
            "<" => hi = hi.min(k - 1),
            "<=" => hi = hi.min(k),
            ">" => lo = lo.max(k + 1),
            ">=" => lo = lo.max(k),
            _ => {
                lo = lo.max(k);
                hi = hi.min(k);
            }
        }
    }
    (lo, hi)
}

// ---------------------------------------------------------------------------
// Aho-Corasick automaton
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct Automaton {
    fold: bool,
    rows: Vec<[i32; 256]>,
    row: Vec<i32>,
    next: Vec<Vec<(u8, i32)>>,
    fail: Vec<i32>,
    dict: Vec<i32>,
    emits: Vec<bool>,
    out: Vec<Vec<i32>>,
    plen: Vec<usize>,
    tgt: Vec<Vec<i32>>,
}

struct PatSet {
    idx: HashMap<Vec<u8>, usize>,
    pats: Vec<Vec<u8>>,
    tgt: Vec<Vec<i32>>,
}

impl PatSet {
    fn new() -> Self {
        PatSet {
            idx: HashMap::new(),
            pats: Vec::new(),
            tgt: Vec::new(),
        }
    }
    fn add(&mut self, p: &[u8], t: i32) {
        let i = match self.idx.get(p) {
            Some(&i) => i,
            None => {
                let i = self.pats.len();
                self.idx.insert(p.to_vec(), i);
                self.pats.push(p.to_vec());
                self.tgt.push(Vec::new());
                i
            }
        };
        self.tgt[i].push(t);
    }
    fn build(self, fold: bool) -> Automaton {
        let mut a = Automaton {
            fold,
            rows: Vec::new(),
            row: vec![-1],
            next: vec![Vec::new()],
            fail: Vec::new(),
            dict: Vec::new(),
            emits: Vec::new(),
            out: vec![Vec::new()],
            plen: Vec::new(),
            tgt: self.tgt,
        };
        let mut depth = vec![0usize];
        for (id, p) in self.pats.iter().enumerate() {
            let mut s: i32 = 0;
            for &c in p {
                let i = a.next[s as usize]
                    .iter()
                    .position(|&(b, _)| b >= c)
                    .unwrap_or(a.next[s as usize].len());
                if i == a.next[s as usize].len() || a.next[s as usize][i].0 != c {
                    let new_id = a.next.len() as i32;
                    a.next[s as usize].insert(i, (c, new_id));
                    a.next.push(Vec::new());
                    a.out.push(Vec::new());
                    depth.push(depth[s as usize] + 1);
                }
                s = a.next[s as usize][i].1;
            }
            a.out[s as usize].push(id as i32);
            a.plen.push(p.len());
        }
        a.fail = vec![0; a.next.len()];
        a.dict = vec![0; a.next.len()];
        a.row = vec![-1; a.next.len()];
        let mut queue: Vec<i32> = vec![0];
        while let Some(u) = queue.first().copied() {
            queue.remove(0);
            if depth[u as usize] <= 3 {
                let mut r = [0i32; 256];
                for c in 0..256u32 {
                    let c = c as u8;
                    if let Some(&(_, t)) = a.next[u as usize].iter().find(|&&(b, _)| b == c) {
                        r[c as usize] = t;
                    } else if u != 0 {
                        r[c as usize] =
                            a.rows[a.row[a.fail[u as usize] as usize] as usize][c as usize];
                    }
                }
                a.row[u as usize] = a.rows.len() as i32;
                a.rows.push(r);
            }
            for &(b, to) in &a.next[u as usize] {
                if u == 0 {
                    queue.push(to);
                    continue;
                }
                let f = a.step(a.fail[u as usize], b);
                a.fail[to as usize] = f;
                if !a.out[f as usize].is_empty() {
                    a.dict[to as usize] = f;
                } else {
                    a.dict[to as usize] = a.dict[f as usize];
                }
                queue.push(to);
            }
        }
        a.emits = a
            .next
            .iter()
            .enumerate()
            .map(|(i, _)| !a.out[i].is_empty() || a.dict[i] != 0)
            .collect();
        a
    }
}

impl Automaton {
    fn step(&self, mut s: i32, c: u8) -> i32 {
        loop {
            if self.row[s as usize] >= 0 {
                return self.rows[self.row[s as usize] as usize][c as usize];
            }
            if let Some(&(_, t)) = self.next[s as usize].iter().find(|&&(b, _)| b == c) {
                return t;
            }
            s = self.fail[s as usize];
        }
    }
}

impl Ruleset {
    fn compile(&mut self) {
        let mut cs = PatSet::new();
        let mut fs = PatSet::new();
        for (i, s) in self.strs.iter().enumerate() {
            for p in &s.pats {
                if s.nocase {
                    fs.add(p, i as i32);
                } else {
                    cs.add(p, i as i32);
                }
            }
            if let Some(re) = &s.re {
                for a in &re.atoms {
                    cs.add(a, -(i as i32) - 1);
                }
            }
        }
        self.ac = cs.build(false);
        self.ac_fold = fs.build(true);
    }
}

// ---------------------------------------------------------------------------
// Scanning state
// ---------------------------------------------------------------------------

type ReadAtFn = Box<dyn FnMut(&mut [u8], i64) -> bool>;

struct State {
    size: i64,
    count: Vec<usize>,
    first: Vec<i64>,
    flen: Vec<usize>,
    offs: Vec<Vec<i64>>,
    atom_start: Vec<i64>,
    read_at: Option<ReadAtFn>,
}

impl State {
    fn hit(&mut self, i: usize, start: i64, n: usize, cap: usize, max_off: i64) {
        if self.count[i] < cap {
            self.count[i] += 1;
        }
        if self.first[i] < 0 {
            self.first[i] = start;
            self.flen[i] = n;
        }
        if start <= max_off {
            self.offs[i].push(start);
        }
    }

    fn done(&self, i: usize, next: i64, cap: usize, max_off: i64) -> bool {
        self.count[i] >= cap && next > max_off
    }

    fn matches(&mut self, rs: &Ruleset) -> Vec<Match> {
        let mut out = Vec::new();
        for r in &rs.rules {
            if self.size < r.min || self.size > r.max || !r.cond.eval(self) {
                continue;
            }
            let mut m = Match {
                rule: r.name.clone(),
                namespace: r.ns.clone(),
                strings: Vec::new(),
            };
            for &i in &r.strs {
                if self.count[i] > 0 {
                    m.strings.push(StringHit {
                        id: rs.strs[i].id.clone(),
                        offset: self.first[i],
                        len: self.flen[i],
                    });
                }
            }
            out.push(m);
        }
        out
    }
}

impl State {
    fn feed_with(&mut self, rs: &Ruleset, data: &[u8]) {
        let mut s1: i32 = 0;
        let mut s2: i32 = 0;
        let emit = |a: &Automaton, s: &mut i32, b: &[u8], off: i64, st: &mut State| {
            let mut emit_fn = |p: i32, start: i64| {
                for &t in &a.tgt[p as usize] {
                    if t >= 0 {
                        let i = t as usize;
                        let cap = rs.strs[i].cap;
                        st.hit(i, start, a.plen[p as usize], cap, rs.max_off);
                    } else {
                        st.atom_start[(-t - 1) as usize] = start;
                    }
                }
            };
            *s = a.scan_state(*s, b, off, &mut emit_fn);
        };
        emit(&rs.ac, &mut s1, data, 0, self);
        emit(&rs.ac_fold, &mut s2, data, 0, self);
        // Regexes over the whole buffer: ^ and $ are file anchors.
        for (i, s) in rs.strs.iter().enumerate() {
            let Some(re) = &s.re else { continue };
            for form in &re.forms {
                for m in form.find_iter(data) {
                    let start = m.start() as i64;
                    self.hit(i, start, m.end() - m.start(), s.cap, rs.max_off);
                    if self.done(i, start + 1, s.cap, rs.max_off) {
                        break;
                    }
                }
            }
        }
    }
}

impl Automaton {
    fn scan_state<F: FnMut(i32, i64)>(&self, mut s: i32, b: &[u8], off: i64, mut emit: F) -> i32 {
        let t = lower_table();
        for (i, &c) in b.iter().enumerate() {
            let c = if self.fold { t[c as usize] } else { c };
            s = self.step(s, c);
            if !self.emits[s as usize] {
                continue;
            }
            let mut v = s;
            while v != 0 {
                for &p in &self.out[v as usize] {
                    emit(p, off + i as i64 + 1 - self.plen[p as usize] as i64);
                }
                v = self.dict[v as usize];
            }
        }
        s
    }
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Compile one source file.
pub fn parse(name: &str, src: &[u8]) -> Result<Ruleset, String> {
    parse_inner(name, src)
}

/// Compile every file matching `pattern` in `fsys` into one ruleset, in
/// lexical order. Rule names are unique across the whole ruleset.
pub fn parse_fs(fsys: &dyn Fs, pattern: &str) -> Result<Ruleset, String> {
    let mut files = fsys.glob(pattern);
    files.sort();
    let mut rs = Ruleset {
        rules: Vec::new(),
        strs: Vec::new(),
        ac: Automaton::default(),
        ac_fold: Automaton::default(),
        max_off: 0,
    };
    for f in &files {
        let src = fsys.read(f)?;
        let base = f.rsplit('/').next().unwrap_or(f.as_str());
        add_source(&mut rs, base, &src)?;
    }
    rs.compile();
    Ok(rs)
}

/// A filesystem for [`parse_fs`].
pub trait Fs {
    fn glob(&self, pattern: &str) -> Vec<String>;
    fn read(&self, path: &str) -> Result<Vec<u8>, String>;
}

/// An [`Fs`] rooted at a directory on disk.
pub struct DirFs {
    root: std::path::PathBuf,
}

impl DirFs {
    pub fn new(root: impl Into<std::path::PathBuf>) -> Self {
        DirFs { root: root.into() }
    }
}

impl Fs for DirFs {
    fn glob(&self, pattern: &str) -> Vec<String> {
        let mut out = Vec::new();
        // Recursive walk matching segment by segment.
        fn walk(root: &std::path::Path, segs: &[&str], prefix: String, out: &mut Vec<String>) {
            if segs.is_empty() {
                out.push(prefix);
                return;
            }
            let dir = if prefix.is_empty() {
                root.to_path_buf()
            } else {
                root.join(&prefix)
            };
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(_) => return,
            };
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !seg_match(segs[0], &name) {
                    continue;
                }
                let is_dir = ent.file_type().map(|t| t.is_dir()).unwrap_or(false);
                let next = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}/{name}")
                };
                if segs.len() == 1 {
                    if !is_dir {
                        out.push(next);
                    }
                } else if is_dir {
                    walk(root, &segs[1..], next, out);
                }
            }
        }
        let segs: Vec<&str> = pattern.split('/').collect();
        walk(&self.root, &segs, String::new(), &mut out);
        out.sort();
        out
    }

    fn read(&self, path: &str) -> Result<Vec<u8>, String> {
        std::fs::read(self.root.join(path)).map_err(|e| e.to_string())
    }
}

/// An in-memory [`Fs`].
#[derive(Default)]
pub struct MemFs {
    files: HashMap<String, Vec<u8>>,
}

impl MemFs {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn insert(&mut self, path: impl Into<String>, data: impl Into<Vec<u8>>) {
        self.files.insert(path.into(), data.into());
    }
}

impl Fs for MemFs {
    fn glob(&self, pattern: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .files
            .keys()
            .filter(|k| glob_match(pattern, k))
            .cloned()
            .collect();
        out.sort();
        out
    }
    fn read(&self, path: &str) -> Result<Vec<u8>, String> {
        self.files
            .get(path)
            .cloned()
            .ok_or_else(|| format!("no such file: {path}"))
    }
}

fn seg_match(pat: &str, name: &str) -> bool {
    if !pat.contains('*') {
        return pat == name;
    }
    let parts: Vec<&str> = pat.split('*').collect();
    let mut rest = name;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        match rest.find(part) {
            Some(idx) => {
                if i == 0 && idx != 0 {
                    return false;
                }
                rest = &rest[idx + part.len()..];
            }
            None => return false,
        }
    }
    true
}

fn glob_match(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let s: Vec<&str> = path.split('/').collect();
    if p.len() != s.len() {
        return false;
    }
    p.iter().zip(s.iter()).all(|(a, b)| seg_match(a, b))
}

/// Compile the vendored ThreatDefence rules.
pub fn upstream() -> Result<Ruleset, String> {
    let mut rs = Ruleset {
        rules: Vec::new(),
        strs: Vec::new(),
        ac: Automaton::default(),
        ac_fold: Automaton::default(),
        max_off: 0,
    };
    for (name, src) in EMBEDDED_RULES {
        add_source(&mut rs, name, src.as_bytes())?;
    }
    rs.compile();
    Ok(rs)
}

/// Substitute YARA-style string literals in a rule body.
pub fn substitute(rule: &str, values: &[(&str, &str)]) -> String {
    let mut out = rule.to_string();
    for (key, value) in values {
        out = out.replace(&format!("${key}"), value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn must_parse(src: &str) -> Ruleset {
        parse("test.yar", src.as_bytes()).unwrap()
    }

    fn scan_bytes(rs: &Ruleset, b: &[u8]) -> Vec<String> {
        let mut cur = std::io::Cursor::new(b.to_vec());
        rs.scan_reader(&mut cur, b.len() as i64)
            .unwrap()
            .iter()
            .map(|m| m.rule.clone())
            .collect()
    }

    #[test]
    fn substitutes() {
        assert_eq!(substitute("$a = \"x\"", &[("a", "y")]), "y = \"x\"");
    }

    #[test]
    fn parse_all_upstream_rules() {
        let rs = upstream().unwrap();
        let names = rs.rules();
        assert_eq!(names.len(), 211, "upstream rule count");
        assert_eq!(names.iter().collect::<HashSet<_>>().len(), 211);
    }

    #[test]
    fn string_kinds() {
        let rs = must_parse(
            r#"
rule text { strings: $a = "plain\x41\"q\\" condition: $a }
rule wideonly { strings: $a = "wid" wide condition: $a }
rule both { strings: $a = "bth" ascii wide condition: $a }
rule nc { strings: $a = "NoCase" ascii nocase condition: $a }
rule hex { strings: $a = { 48 45 58 C2 B7 } condition: $a }
rule re { strings: $a = /re-[0-9]{3}x/ condition: $a }
rule rewide { strings: $a = /rw-[0-9]{2}/ ascii wide condition: $a }
"#,
        );
        let w = |s: &str| -> Vec<u8> {
            let mut b = Vec::new();
            for c in s.bytes() {
                b.push(c);
                b.push(0);
            }
            b
        };
        let cases: Vec<(Vec<u8>, Vec<&str>)> = vec![
            (b"..plainA\"q\\..".to_vec(), vec!["text"]),
            (b"plainA".to_vec(), vec![]),
            (w("wid"), vec!["wideonly"]),
            (b"wid".to_vec(), vec![]),
            (b"bth".to_vec(), vec!["both"]),
            (w("bth"), vec!["both"]),
            (b"nOcAsE".to_vec(), vec!["nc"]),
            (b"HEX\xc2\xb7".to_vec(), vec!["hex"]),
            (b"hex\xc2\xb7".to_vec(), vec![]),
            (b"re-123x".to_vec(), vec!["re"]),
            (b"re-12x".to_vec(), vec![]),
            (b"rw-42".to_vec(), vec!["rewide"]),
            (w("rw-42"), vec!["rewide"]),
        ];
        for (input, want) in cases {
            let got = scan_bytes(&rs, &input);
            assert_eq!(got, want, "input {input:?}");
        }
    }

    #[test]
    fn at_and_in() {
        let rs = must_parse(
            r#"rule r { strings: $start = "ST" $key = "KEY" condition: $start at 0 and $key in (0..400) }"#,
        );
        let put = |start: usize, key: usize| -> Vec<u8> {
            let mut b = vec![b'.'; 1000];
            b[start..start + 2].copy_from_slice(b"ST");
            b[key..key + 3].copy_from_slice(b"KEY");
            b
        };
        for (start, key, want) in [
            (0, 400, true),
            (0, 2, true),
            (0, 401, false),
            (1, 100, false),
        ] {
            let got = !scan_bytes(&rs, &put(start, key)).is_empty();
            assert_eq!(got, want, "start {start} key {key}");
        }
    }

    #[test]
    fn counts() {
        let rs = must_parse(
            r#"
rule lit { strings: $ps1 = "PS1" condition: #ps1 > 2 }
rule re { strings: $r = /\[DCPTN:\d{1,3}\] / condition: #r > 2 }
"#,
        );
        assert!(scan_bytes(&rs, b"PS1 PS1").is_empty());
        assert_eq!(scan_bytes(&rs, b"PS1 PS1 PS1"), vec!["lit"]);
        assert!(scan_bytes(&rs, b"[DCPTN:1] [DCPTN:22] ").is_empty());
        assert_eq!(
            scan_bytes(&rs, b"[DCPTN:1] [DCPTN:22] [DCPTN:333] "),
            vec!["re"]
        );
    }

    #[test]
    fn regex_whitespace_class() {
        let rs = must_parse(r#"rule r { strings: $a = /a\sb\Sc/ condition: $a }"#);
        assert_eq!(scan_bytes(&rs, b"a\x0bb.c"), vec!["r"]);
        assert!(scan_bytes(&rs, b"a\x0bb\x0bc").is_empty());
    }

    #[test]
    fn rejects_unsupported() {
        let cases: &[(&str, &str)] = &[
            (
                r#"rule a { strings: $a = "x" condition: for any i in (1..#a): (@a[i] < 10) }"#,
                "\"for\"",
            ),
            (r#"rule a { condition: pe.is_pe }"#, "\"pe.is_pe\""),
            (
                r#"import "pe"
rule a { condition: filesize < 1 }"#,
                "\"import\"",
            ),
            (
                r#"rule a { strings: $a = "x" condition: not $a }"#,
                "\"not\"",
            ),
            (
                r#"rule a { strings: $a = "x" condition: @a[1] == 0 }"#,
                "\"@a\"",
            ),
            (
                r#"rule a { strings: $a = "x" condition: !a == 1 }"#,
                "\"!a\"",
            ),
            (
                r#"rule a { strings: $a = "x" condition: $a and filesize != 3 }"#,
                "\"!=\"",
            ),
            (
                r#"rule a { strings: $a = "x" xor condition: $a }"#,
                "\"xor\"",
            ),
            (
                r#"rule a { strings: $a = "x" fullword condition: $a }"#,
                "\"fullword\"",
            ),
            (
                r#"rule a { strings: $a = "x" base64 condition: $a }"#,
                "\"base64\"",
            ),
            (
                r#"rule a { strings: $a = "x" private condition: $a }"#,
                "\"private\"",
            ),
            (
                r#"private rule a { condition: filesize < 1 }"#,
                "\"private\"",
            ),
            (r#"global rule a { condition: filesize < 1 }"#, "\"global\""),
            (r#"rule a : tag { condition: filesize < 1 }"#, "tags"),
            (
                r#"rule a { strings: $a = { 41 ?? 42 } condition: $a }"#,
                "\"??\"",
            ),
            (
                r#"rule a { strings: $a = { 41 [2] 42 } condition: $a }"#,
                "\"[\"",
            ),
            (
                r#"rule a { strings: $a = { 41 ( 42 | 43 ) } condition: $a }"#,
                "\"(\"",
            ),
            (
                r#"rule a { strings: $a = /ab/i condition: $a }"#,
                "regex flag \"i\"",
            ),
            (r#"rule a { strings: $a = /a\bb/ condition: $a }"#, r"\b"),
            (
                r#"rule a { strings: $a = /ab/ nocase condition: $a }"#,
                "\"nocase\"",
            ),
            (
                r#"rule a { strings: $a = "x" condition: $a matches /x/ }"#,
                "\"matches\"",
            ),
            (
                r#"rule a { strings: $a = "x" condition: $b }"#,
                "undefined string \"$b\"",
            ),
            (
                r#"rule a { strings: $a = "x" $b = "y" condition: $a }"#,
                "unreferenced string \"$b\"",
            ),
            (
                "rule a { condition: filesize < 1 }\nrule a { condition: filesize < 1 }",
                "duplicate rule \"a\"",
            ),
            (r#"include "x.yar""#, "\"include\""),
            (
                r#"rule a { strings: $a = "x\q" condition: $a }"#,
                "unsupported escape",
            ),
            (
                r#"rule a { strings: $a = "x" condition: #a > filesize }"#,
                "count",
            ),
            (
                r#"rule a { strings: $a = "x" condition: $a at filesize }"#,
                "constant",
            ),
            (r#"rule a { condition: int32(0) == 1 }"#, "\"int32\""),
            (
                "rule a { condition: filesize < 1 }\n/* open",
                "test.yar:2: unterminated /* comment",
            ),
            (
                &format!(
                    "rule a {{ condition: {}0{} == 0 }}",
                    "uint8(".repeat(100),
                    ")".repeat(100)
                ),
                "nested deeper",
            ),
            (
                r#"rule a { strings: $a = /[\s]/ condition: $a }"#,
                "inside a class",
            ),
            (
                "rule a {\n strings:\n  $a = \"x\"\n  $b = \"y\"\n condition: $a }",
                "test.yar:4: rule a: unreferenced string \"$b\"",
            ),
            (
                r#"rule a { strings: $a = "x" condition: $a in (0..5000) }"#,
                "past 4096",
            ),
            (r#"rule a { condition: uint32(0) * 2 == 1 }"#, "\"*\""),
        ];
        for (src, want) in cases {
            let err = parse("test.yar", src.as_bytes()).unwrap_err();
            assert!(
                err.contains(want),
                "{src:?}: error {err:?} does not name {want:?}"
            );
            assert!(err.starts_with("test.yar:"), "{src:?}: {err:?}");
        }
    }

    #[test]
    fn filesize_skip_no_read() {
        let rs = must_parse(
            r#"
rule a { strings: $a = "x" condition: filesize < 1MB and $a }
rule b { strings: $b = "y" condition: $b and filesize <= 64KB }
"#,
        );
        let mut cur = std::io::Cursor::new(Vec::<u8>::new());
        // size 64 GiB is outside every bound: no read attempted, no error.
        let got = rs.scan_reader(&mut cur, 64 << 30).unwrap();
        assert!(got.is_empty());
        // Unbounded rule forces a read and surfaces the short read.
        let rs2 = must_parse(r#"rule c { strings: $a = "x" condition: $a or filesize < 10 }"#);
        assert!(rs2.scan_reader(&mut cur, 64 << 30).is_err());
    }

    #[test]
    fn stream_equals_reader_at() {
        let rs = upstream().unwrap();
        let mut big = vec![b'f'; 3 << 20];
        big[(1 << 20) - 4..(1 << 20) - 4 + 16].copy_from_slice(b"Virga MCP Server");
        let samples: Vec<Vec<u8>> = vec![
            big.clone(),
            b"{\"type\": \"session\", \"x\": 1}".to_vec(),
            Vec::new(),
        ];
        for b in &samples {
            let mut cur = std::io::Cursor::new(b.clone());
            let ra = rs.scan_reader(&mut cur, b.len() as i64).unwrap();
            let mut cur2 = std::io::Cursor::new(b.clone());
            let st = rs.scan_stream(&mut cur2, b.len() as i64).unwrap();
            assert_eq!(ra, st, "sample len {}", b.len());
        }
        let mut cur = std::io::Cursor::new(big.clone());
        let got = rs.scan_reader(&mut cur, big.len() as i64).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].rule, "Virga_Server_CLI_Or_Source");
    }

    #[test]
    fn stream_reads_no_more_than_size() {
        let rs = must_parse(r#"rule a { strings: $a = "TAIL" condition: $a }"#);
        let mut b = vec![b'.'; 100];
        b.extend_from_slice(b"TAIL");
        let mut cur = std::io::Cursor::new(b.clone());
        let got = rs.scan_stream(&mut cur, 100).unwrap();
        assert!(got.is_empty());
        assert_eq!(cur.position(), 100);
        let mut cur2 = std::io::Cursor::new(b);
        assert!(rs.scan_stream(&mut cur2, 200).is_err());
    }

    #[test]
    fn uint_and_filesize_conditions() {
        let rs =
            must_parse(r#"rule elf { condition: uint32(0) == 0x464c457f and filesize < 16KB }"#);
        let mut b = vec![0u8; 16];
        b[..4].copy_from_slice(b"\x7fELF");
        assert_eq!(scan_bytes(&rs, &b), vec!["elf"]);
        assert!(scan_bytes(&rs, b"nope").is_empty());
    }

    #[test]
    fn parse_fs_memfs() {
        let mut fs = MemFs::new();
        fs.insert(
            "rules/b.yar",
            "rule B { strings: $a = \"bee\" condition: $a }",
        );
        fs.insert(
            "rules/a.yar",
            "rule A { strings: $a = \"aye\" condition: $a }",
        );
        let rs = parse_fs(&fs, "rules/*.yar").unwrap();
        assert_eq!(rs.rules(), vec!["A", "B"]);
    }
}
