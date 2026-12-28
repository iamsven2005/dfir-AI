//! Ordered JSON tree: key order, number text and unknown values survive a
//! round trip, so a one-line deny rule shows up as a one-line diff.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<Json>),
    Object(Obj),
}

impl From<String> for Json {
    fn from(v: String) -> Self {
        Json::Str(v)
    }
}
impl From<&str> for Json {
    fn from(v: &str) -> Self {
        Json::Str(v.to_string())
    }
}
impl From<bool> for Json {
    fn from(v: bool) -> Self {
        Json::Bool(v)
    }
}
impl From<i64> for Json {
    fn from(v: i64) -> Self {
        Json::Number(v.to_string())
    }
}
impl From<usize> for Json {
    fn from(v: usize) -> Self {
        Json::Number(v.to_string())
    }
}

/// A JSON object with its key order.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Obj {
    pub keys: Vec<String>,
    pub vals: HashMap<String, Json>,
}

impl Obj {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn get(&self, k: &str) -> Option<&Json> {
        self.vals.get(k)
    }
    pub fn get_mut(&mut self, k: &str) -> Option<&mut Json> {
        self.vals.get_mut(k)
    }
    pub fn set(&mut self, k: impl Into<String>, v: Json) {
        let k = k.into();
        if !self.vals.contains_key(&k) {
            self.keys.push(k.clone());
        }
        self.vals.insert(k, v);
    }
    pub fn delete(&mut self, k: &str) {
        if self.vals.remove(k).is_some() {
            self.keys.retain(|x| x != k);
        }
    }
    /// The object under `k`, creating it when absent.
    pub fn child(&mut self, k: &str) -> Result<ObjRef<'_>, String> {
        match self.vals.get(k) {
            None | Some(Json::Null) => {
                let c = Obj::new();
                self.set(k, Json::Object(c));
                Ok(ObjRef {
                    obj: self.vals.get_mut(k).unwrap(),
                })
            }
            Some(Json::Object(_)) => Ok(ObjRef {
                obj: self.vals.get_mut(k).unwrap(),
            }),
            Some(_) => Err(format!("{k:?} is not an object")),
        }
    }
    /// The array under `k`, or empty when absent.
    pub fn list(&self, k: &str) -> Result<Vec<Json>, String> {
        match self.vals.get(k) {
            None | Some(Json::Null) => Ok(Vec::new()),
            Some(Json::Array(a)) => Ok(a.clone()),
            Some(_) => Err(format!("{k:?} is not an array")),
        }
    }
}

/// Borrow of a child object stored in a parent `Obj`.
pub struct ObjRef<'a> {
    obj: &'a mut Json,
}

impl ObjRef<'_> {
    pub fn as_obj_mut(&mut self) -> &mut Obj {
        match self.obj {
            Json::Object(o) => o,
            _ => unreachable!("child() only yields objects"),
        }
    }
    pub fn get(&self, k: &str) -> Option<&Json> {
        match &*self.obj {
            Json::Object(o) => o.get(k),
            _ => None,
        }
    }
    pub fn set(&mut self, k: impl Into<String>, v: Json) {
        if let Json::Object(o) = &mut *self.obj {
            o.set(k, v);
        }
    }
    pub fn list(&self, k: &str) -> Result<Vec<Json>, String> {
        match &*self.obj {
            Json::Object(o) => o.list(k),
            _ => Ok(Vec::new()),
        }
    }
    pub fn child(&mut self, k: &str) -> Result<ObjRef<'_>, String> {
        match &mut *self.obj {
            Json::Object(o) => match o.vals.get(k) {
                None | Some(Json::Null) => {
                    o.set(k, Json::Object(Obj::new()));
                    Ok(ObjRef {
                        obj: o.vals.get_mut(k).unwrap(),
                    })
                }
                Some(Json::Object(_)) => Ok(ObjRef {
                    obj: o.vals.get_mut(k).unwrap(),
                }),
                Some(_) => Err(format!("{k:?} is not an object")),
            },
            _ => Err(format!("{k:?} is not an object")),
        }
    }
}

pub fn parse_json(b: &[u8]) -> Result<Json, String> {
    let mut p = Parser { src: b, pos: 0 };
    let v = p.value()?;
    p.skip_ws();
    if p.pos != p.src.len() {
        return Err("trailing data after the JSON document".to_string());
    }
    Ok(v)
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }
    fn value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.lit("true", Json::Bool(true)),
            Some(b'f') => self.lit("false", Json::Bool(false)),
            Some(b'n') => self.lit("null", Json::Null),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            Some(c) => Err(format!("unexpected character {c:?}")),
            None => Err("unexpected end of input".to_string()),
        }
    }
    fn lit(&mut self, word: &str, v: Json) -> Result<Json, String> {
        if self.src[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(v)
        } else {
            Err(format!("invalid literal, expected {word}"))
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        let s = self.pos;
        while self.pos < self.src.len()
            && matches!(
                self.src[self.pos],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        let text = String::from_utf8_lossy(&self.src[s..self.pos]).into_owned();
        if text.parse::<f64>().is_err() {
            return Err(format!("invalid number {text:?}"));
        }
        Ok(Json::Number(text))
    }
    fn string(&mut self) -> Result<String, String> {
        // self.src[self.pos] == '"'
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or("unterminated string")?;
            self.pos += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = self.peek().ok_or("unterminated string")?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self.src
                                [self.pos..self.pos + 4.min(self.src.len() - self.pos)]
                                .iter()
                                .map(|&c| c as char)
                                .collect::<String>();
                            let cp = u32::from_str_radix(&hex, 16)
                                .map_err(|_| "bad \\u escape".to_string())?;
                            self.pos += 4;
                            if (0xD800..0xDC00).contains(&cp) {
                                // surrogate pair
                                if self.src[self.pos..].starts_with(b"\\u") {
                                    let hex2 = self.src
                                        [self.pos + 2..self.pos + 6.min(self.src.len())]
                                        .iter()
                                        .map(|&c| c as char)
                                        .collect::<String>();
                                    if let Ok(lo) = u32::from_str_radix(&hex2, 16) {
                                        if (0xDC00..0xE000).contains(&lo) {
                                            let c = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                            out.push(char::from_u32(c).unwrap_or('\u{fffd}'));
                                            self.pos += 6;
                                            continue;
                                        }
                                    }
                                }
                                out.push('\u{fffd}');
                            } else {
                                out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                            }
                        }
                        _ => return Err(format!("invalid escape \\{}", e as char)),
                    }
                }
                _ => {
                    // UTF-8 continuation: copy raw bytes, re-decode below.
                    let mut buf = vec![c];
                    while buf.len() < 4 && self.peek().is_some_and(|x| x & 0xC0 == 0x80) {
                        buf.push(self.peek().unwrap());
                        self.pos += 1;
                    }
                    out.push_str(&String::from_utf8_lossy(&buf));
                }
            }
        }
    }
    fn object(&mut self) -> Result<Json, String> {
        self.pos += 1; // {
        let mut o = Obj::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Object(o));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("object key is not a string".to_string());
            }
            let k = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' in object".to_string());
            }
            self.pos += 1;
            let v = self.value()?;
            o.set(k, v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Object(o));
                }
                _ => return Err("expected ',' or '}' in object".to_string()),
            }
        }
    }
    fn array(&mut self) -> Result<Json, String> {
        self.pos += 1; // [
        let mut a = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Array(a));
        }
        loop {
            a.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Array(a));
                }
                _ => return Err("expected ',' or ']' in array".to_string()),
            }
        }
    }
}

/// Indentation a file already uses, so a rewrite matches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Style {
    pub indent: String,
    pub trail_nl: bool,
    pub had_input: bool,
}

impl Default for Style {
    fn default() -> Self {
        Style {
            indent: "  ".to_string(),
            trail_nl: true,
            had_input: false,
        }
    }
}

pub fn detect_style(b: &[u8]) -> Style {
    let mut st = Style::default();
    if b.iter().all(|&c| matches!(c, b' ' | b'\t' | b'\n' | b'\r')) {
        return st;
    }
    st.had_input = true;
    st.trail_nl = b.last() == Some(&b'\n');
    for line in String::from_utf8_lossy(b).split('\n').skip(1) {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.len() == line.len() {
            continue;
        }
        st.indent = line[..line.len() - trimmed.len()].to_string();
        break;
    }
    st
}

pub fn marshal_json(v: &Json, st: &Style) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    write_value(&mut out, v, &st.indent, 0)?;
    if st.trail_nl {
        out.push('\n');
    }
    Ok(out.into_bytes())
}

fn write_value(out: &mut String, v: &Json, ind: &str, depth: usize) -> Result<(), String> {
    match v {
        Json::Object(o) => {
            if o.keys.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            out.push_str("{\n");
            for (i, k) in o.keys.iter().enumerate() {
                out.push_str(&ind.repeat(depth + 1));
                write_string(out, k);
                out.push_str(": ");
                write_value(out, &o.vals[k], ind, depth + 1)?;
                if i + 1 < o.keys.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&ind.repeat(depth));
            out.push('}');
        }
        Json::Array(a) => {
            if a.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            out.push_str("[\n");
            for (i, e) in a.iter().enumerate() {
                out.push_str(&ind.repeat(depth + 1));
                write_value(out, e, ind, depth + 1)?;
                if i + 1 < a.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&ind.repeat(depth));
            out.push(']');
        }
        Json::Str(s) => write_string(out, s),
        Json::Number(n) => out.push_str(n),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Null => out.push_str("null"),
    }
    Ok(())
}

fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn strings_in(l: &[Json]) -> Vec<String> {
    l.iter()
        .filter_map(|v| match v {
            Json::Str(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_trip_keeps_order_numbers_and_unknown_keys() {
        let input = "{\n  \"zeta\": 1.50,\n  \"alpha\": {\"b\": [1, 2e3, null], \"a\": true},\n  \"html\": \"<a&b>\",\n  \"n\": 12345678901234567890\n}\n";
        let v = parse_json(input.as_bytes()).unwrap();
        let out = marshal_json(&v, &detect_style(input.as_bytes())).unwrap();
        let s = String::from_utf8(out).unwrap();
        for want in ["\"zeta\": 1.50", "2e3", "\"<a&b>\"", "12345678901234567890"] {
            assert!(s.contains(want), "round trip lost {want}:\n{s}");
        }
        assert!(
            s.find("zeta").unwrap() < s.find("alpha").unwrap(),
            "key order changed:\n{s}"
        );
    }
    #[test]
    fn trailing_data_rejected() {
        assert!(parse_json(b"{} {}").is_err());
    }
}
