//! Plaso (log2timeline) timeline reader.
//!
//! Port of `.upstream/internal/parsers/plaso/plaso.go`.
//!
//! Reads Plaso timelines produced by psort:
//!
//! - `psort.py -o json_line` — one JSON object per line ("timestamp" in µs
//!   since the epoch)
//! - `psort.py -o l2tcsv` — the 17-column log2timeline CSV
//!
//! It is a reader only: it turns each line into an [`Entry`] carrying the
//! fields Plaso documents for every event (timestamp, timestamp_desc,
//! source/sourcetype, parser, display_name/filename, message, host, user)
//! plus the few event-data attributes AgentDFIR maps (url, title,
//! command, executable). Everything else on the line is left in the
//! original file, which the callers keep sealed.
//!
//! Lines are bounded ([`MAX_LINE`]); an over-long line is counted and
//! skipped, and reading resumes at the next line. A line that does not
//! parse is counted, never guessed at.

use std::io::{self, Read};

use agentdfir_linereader::Reader;
use serde_json::Value;
use thiserror::Error;

/// Format names.
pub const FORMAT_JSON_LINE: &str = "json_line";
pub const FORMAT_L2TCSV: &str = "l2tcsv";

/// One timeline line may be at most this many bytes.
pub const MAX_LINE: usize = 1 << 20;
/// Maximum number of problem messages retained in [`Stats`].
pub const MAX_PROBLEMS: usize = 8;
/// Maximum length of one normalized string field.
pub const MAX_FIELD: usize = 8 << 10;

/// Header psort writes for `-o l2tcsv`.
pub const L2TCSV_HEADER: &str =
    "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra";

#[derive(Debug, Error)]
pub enum PlasoError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("plaso: unknown format {0:?}")]
    UnknownFormat(String),
}

/// One timeline event. `time_micros` is `None` when the line carries no
/// usable time (Go's zero `time.Time`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entry {
    /// µs since the epoch, UTC; `None` when undated.
    pub time_micros: Option<i64>,
    /// The time as written ("1600000000000000", "09/13/2020 12:26:40 UTC").
    pub time_raw: String,
    /// `timestamp_desc` / l2tcsv type ("Last Visited Time").
    pub time_desc: String,
    /// l2tcsv source (WEBHIST, FILE, LOG …); json_line: the data_type prefix.
    pub source: String,
    /// l2tcsv sourcetype; json_line: data_type.
    pub source_type: String,
    /// json_line data_type ("chrome:history:page_visited").
    pub data_type: String,
    /// json_line parser / l2tcsv format ("sqlite/chrome_27_history").
    pub parser: String,
    /// json_line display_name.
    pub display_name: String,
    /// Filename (path of the source file inside the image).
    pub filename: String,
    /// json_line message / l2tcsv desc.
    pub message: String,
    pub host: String,
    pub user: String,
    /// Event-data url (json_line) or the first URL in an l2tcsv WEBHIST desc.
    pub url: String,
    /// Event-data title.
    pub title: String,
    /// Shell-history command.
    pub command: String,
    /// Prefetch / process executable.
    pub executable: String,
    pub format: String,
    /// 1-based line number in the source.
    pub line: usize,
    /// Byte offset of the line start.
    pub offset: i64,
}

/// What a read saw.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    /// Non-empty lines.
    pub lines: usize,
    /// Lines that produced an entry.
    pub entries: usize,
    /// Lines that did not parse.
    pub malformed: usize,
    /// Lines over [`MAX_LINE`].
    pub overlong: usize,
    /// Entries without a usable time.
    pub undated: usize,
    /// First [`MAX_PROBLEMS`] problems, in order.
    pub problems: Vec<String>,
}

impl Stats {
    fn problem(&mut self, msg: String) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(msg);
        }
    }
}

/// Name the Plaso output format of a file head, or `""`.
pub fn sniff(head: &[u8]) -> &str {
    let head = trim_left_bom_ws(head);
    let first = match head.iter().position(|&b| b == b'\n') {
        Some(i) => &head[..i],
        None => head,
    };
    let first = trim_right_cr(first);
    if first.eq_ignore_ascii_case(L2TCSV_HEADER.as_bytes()) {
        return FORMAT_L2TCSV;
    }
    if first.is_empty() || first[0] != b'{' {
        return "";
    }
    let has = |k: &str| {
        first
            .windows(k.len() + 2)
            .any(|w| w == format!("\"{k}\"").as_bytes())
    };
    if has("data_type")
        && has("timestamp")
        && (has("timestamp_desc") || has("__container_type__") || has("parser"))
    {
        return FORMAT_JSON_LINE;
    }
    ""
}

fn trim_left_bom_ws(mut b: &[u8]) -> &[u8] {
    if b.starts_with(&[0xef, 0xbb, 0xbf]) {
        b = &b[3..];
    }
    while matches!(b.first(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        b = &b[1..];
    }
    b
}

fn trim_right_cr(mut b: &[u8]) -> &[u8] {
    while b.last() == Some(&b'\r') {
        b = &b[..b.len() - 1];
    }
    b
}

/// Stream a timeline of the given format, calling `f` per entry. An error
/// from `f` stops the read and is returned.
pub fn read<R, E, F>(r: R, format: &str, mut f: F) -> Result<Stats, E>
where
    R: Read,
    E: From<io::Error>,
    F: FnMut(Entry) -> Result<(), E>,
{
    let mut st = Stats::default();
    let mut lr = Reader::new(r, MAX_LINE);
    let mut header = false;
    loop {
        let Some(ln) = lr.next_line()? else {
            return Ok(st);
        };
        if ln.overflow {
            st.lines += 1;
            st.overlong += 1;
            st.problem(format!(
                "line {}: {} bytes exceeds the {}-byte line bound; skipped",
                ln.number, ln.over_bytes, MAX_LINE
            ));
            continue;
        }
        let mut b = ln.bytes.clone();
        if ln.number == 1 && b.starts_with(&[0xef, 0xbb, 0xbf]) {
            b = b[3..].to_vec();
        }
        let b = trim_right(&b, b"\r\n");
        if b.iter().all(|c| c.is_ascii_whitespace()) {
            continue;
        }
        if format == FORMAT_L2TCSV && !header {
            header = true;
            if String::from_utf8_lossy(b)
                .trim()
                .eq_ignore_ascii_case(L2TCSV_HEADER)
            {
                continue;
            }
        }
        st.lines += 1;
        let parsed = match format {
            FORMAT_JSON_LINE => json_line(b),
            FORMAT_L2TCSV => csv_line(b),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("plaso: unknown format {other:?}"),
                )
                .into())
            }
        };
        let Ok(e) = parsed else {
            st.malformed += 1;
            st.problem(format!("line {}: {}", ln.number, parsed.unwrap_err()));
            continue;
        };
        let mut e = e;
        e.format = format.to_string();
        e.line = ln.number;
        e.offset = ln.offset;
        st.entries += 1;
        if e.time_micros.is_none() {
            st.undated += 1;
        }
        f(e)?;
    }
}

/// Parse a whole timeline into a Vec of entries (convenience over [`read`]).
pub fn parse_data(data: &[u8], format: &str) -> Result<Vec<Entry>, PlasoError> {
    let mut out = Vec::new();
    read(io::Cursor::new(data.to_vec()), format, |e| {
        out.push(e);
        Ok::<(), PlasoError>(())
    })?;
    Ok(out)
}

fn trim_right<'a>(b: &'a [u8], cut: &[u8]) -> &'a [u8] {
    let mut b = b;
    while b.last().is_some_and(|c| cut.contains(c)) {
        b = &b[..b.len() - 1];
    }
    b
}

fn clip(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut cut = n;
    while cut > 0 && s.as_bytes()[cut] & 0xc0 == 0x80 {
        cut -= 1;
    }
    s[..cut].to_string()
}

fn json_str(doc: &serde_json::Map<String, Value>, k: &str) -> String {
    match doc.get(k) {
        Some(Value::String(s)) => clip(s, MAX_FIELD),
        Some(Value::Number(n)) => clip(&n.to_string(), MAX_FIELD),
        _ => String::new(),
    }
}

fn json_line(b: &[u8]) -> Result<Entry, String> {
    let doc: Value = serde_json::from_slice(b)
        .map_err(|e| format!("not a JSON object: {}", clip(&e.to_string(), 120)))?;
    let Value::Object(doc) = doc else {
        return Err("not a JSON object".to_string());
    };
    let mut e = Entry {
        time_desc: json_str(&doc, "timestamp_desc"),
        data_type: json_str(&doc, "data_type"),
        parser: json_str(&doc, "parser"),
        display_name: json_str(&doc, "display_name"),
        filename: json_str(&doc, "filename"),
        message: json_str(&doc, "message"),
        host: json_str(&doc, "hostname"),
        user: json_str(&doc, "username"),
        url: json_str(&doc, "url"),
        title: json_str(&doc, "title"),
        command: json_str(&doc, "command"),
        executable: json_str(&doc, "executable"),
        ..Default::default()
    };
    if e.data_type.is_empty() {
        return Err("no data_type".to_string());
    }
    e.source_type = e.data_type.clone();
    e.source = e.data_type.clone();
    if let Some(i) = e.source.find(':') {
        if i > 0 {
            e.source.truncate(i);
        }
    }
    match doc.get("timestamp") {
        Some(Value::Number(n)) => {
            e.time_raw = n.to_string();
            if let Some(us) = n.as_i64() {
                e.time_micros = micro_time(us);
            } else if let Some(f) = n.as_f64() {
                if f < 9e15 {
                    e.time_micros = micro_time(f as i64);
                }
            }
        }
        _ => {
            let s = json_str(&doc, "datetime");
            if !s.is_empty() {
                e.time_raw = s.clone();
                e.time_micros = parse_rfc3339(&s);
            }
        }
    }
    Ok(e)
}

/// Plaso's µs timestamp. Zero means "not a time" in Plaso; anything outside
/// 1970–2200 is treated as not a time too.
fn micro_time(us: i64) -> Option<i64> {
    if us <= 0 || us > 7_258_118_400_000_000 {
        return None;
    }
    Some(us)
}

fn csv_line(b: &[u8]) -> Result<Entry, String> {
    let rec = parse_csv_record(&String::from_utf8_lossy(b))?;
    if rec.len() < 17 {
        return Err(format!("{} columns, l2tcsv has 17", rec.len()));
    }
    let rec: Vec<String> = rec.iter().map(|f| clip(f, MAX_FIELD)).collect();
    let mut e = Entry {
        time_desc: rec[6].clone(),
        source: rec[4].clone(),
        source_type: rec[5].clone(),
        user: rec[7].clone(),
        host: rec[8].clone(),
        message: rec[10].clone(),
        filename: rec[12].clone(),
        parser: rec[15].clone(),
        ..Default::default()
    };
    if e.message.is_empty() {
        e.message = rec[9].clone();
    }
    e.time_raw = format!("{} {} {}", rec[0].trim(), rec[1].trim(), rec[2].trim())
        .trim()
        .to_string();
    e.time_micros = l2t_time(&rec[0], &rec[1], &rec[2]);
    if e.source.eq_ignore_ascii_case("WEBHIST") {
        if let Some(m) = find_url(&rec[10]) {
            e.url = m;
        } else if let Some(m) = find_url(&rec[9]) {
            e.url = m;
        }
    }
    Ok(e)
}

/// One CSV record, Go `encoding/csv` with `LazyQuotes` and
/// `FieldsPerRecord = -1`: a quote only opens a quoted field at the start
/// of a field; inside a quoted field `""` is an escaped quote.
fn parse_csv_record(s: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut chars = s.chars().peekable();
    let mut in_quotes = false;
    let mut field_start = true;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field_start => {
                in_quotes = true;
                field_start = false;
            }
            ',' => {
                fields.push(std::mem::take(&mut field));
                field_start = true;
            }
            _ => {
                field.push(c);
                field_start = false;
            }
        }
    }
    if in_quotes {
        return Err("csv: extraneous or missing \" in quoted-field".to_string());
    }
    fields.push(field);
    Ok(fields)
}

fn find_url(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        if s[i..].starts_with("http://") || s[i..].starts_with("https://") {
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'"' | b'\'' | b'<' | b'>')
            {
                i += 1;
            }
            return Some(s[start..i].to_string());
        }
        i += 1;
    }
    None
}

/// Read the MM/DD/YYYY + HH:MM:SS columns. Only a UTC/GMT zone is
/// normalized: psort writes the zone it was told to (-z), and resolving a
/// named zone would depend on the analysis host's tz database.
fn l2t_time(date: &str, clock: &str, zone: &str) -> Option<i64> {
    match zone.trim().to_ascii_uppercase().as_str() {
        "UTC" | "GMT" | "ZULU" | "Z" | "ETC/UTC" => {}
        _ => return None,
    }
    let (y, mo, d) = parse_date(date.trim())?;
    let (h, mi, sec) = parse_clock(clock.trim())?;
    if y < 1971 {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    Some((days * 86_400 + h as i64 * 3_600 + mi as i64 * 60 + sec as i64) * 1_000_000)
}

fn parse_date(s: &str) -> Option<(i32, u32, u32)> {
    let mut it = s.split('/');
    let mo: u32 = it.next()?.trim().parse().ok()?;
    let d: u32 = it.next()?.trim().parse().ok()?;
    let y: i32 = it.next()?.trim().parse().ok()?;
    if it.next().is_some() || !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    Some((y, mo, d))
}

fn parse_clock(s: &str) -> Option<(u32, u32, u32)> {
    let mut it = s.split(':');
    let h: u32 = it.next()?.trim().parse().ok()?;
    let mi: u32 = it.next()?.trim().parse().ok()?;
    let sec: u32 = it.next()?.trim().parse().ok()?;
    if it.next().is_some() || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    Some((h, mi, sec))
}

/// Days since 1970-01-01 (Howard Hinnant's civil-from-days inverse).
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as i64; // [0, 399]
    let mp = ((m + 9) % 12) as i64; // Mar=0 .. Feb=11
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era as i64 * 146_097 + doe - 719_468
}

/// Parse an RFC 3339 timestamp to µs since the epoch (UTC).
fn parse_iso_date(s: &str) -> Option<(i32, u32, u32)> {
    let mut it = s.split('-');
    let y: i32 = it.next()?.parse().ok()?;
    let mo: u32 = it.next()?.parse().ok()?;
    let d: u32 = it.next()?.parse().ok()?;
    if it.next().is_some() || !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    Some((y, mo, d))
}

fn parse_rfc3339(s: &str) -> Option<i64> {
    let (date, rest) = s.split_once(['T', ' '])?;
    let (y, mo, d) = parse_iso_date(date)?;
    // The clock is 8 bytes ("HH:MM:SS"); anything after it is a zone offset.
    if rest.len() < 8 {
        return None;
    }
    let (clock, tail) = rest.split_at(8);
    let (clock, frac) = match clock.split_once('.') {
        Some((c, f)) => (c, Some(f)),
        None => (clock, None),
    };
    let (h, mi, sec) = parse_clock(clock)?;
    let mut micros: i64 = 0;
    if let Some(f) = frac {
        if !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut digits = f.to_string();
        digits.truncate(6);
        while digits.len() < 6 {
            digits.push('0');
        }
        micros = digits.parse().ok()?;
    }
    let days = days_from_civil(y, mo, d);
    let mut us =
        (days * 86_400 + h as i64 * 3_600 + mi as i64 * 60 + sec as i64) * 1_000_000 + micros;
    if !tail.is_empty() && tail != "Z" && tail != "z" {
        // Numeric offset "+HH:MM" / "-HH:MM": local time = UTC + offset.
        let (sign, off) = match tail.as_bytes()[0] {
            b'+' => (1, &tail[1..]),
            b'-' => (-1, &tail[1..]),
            _ => return None,
        };
        let (oh, om) = match off.split_once(':') {
            Some((a, b)) => (a.parse::<u32>().ok()?, b.parse::<u32>().ok()?),
            None => (off.parse::<u32>().ok()?, 0),
        };
        if oh > 23 || om > 59 {
            return None;
        }
        us -= sign * (oh as i64 * 3_600 + om as i64 * 60) * 1_000_000;
    }
    Some(us)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_formats() {
        let jl = concat!(
            "{\"data_type\": \"chrome:history:page_visited\", \"timestamp\": 1740734100000000, ",
            "\"timestamp_desc\": \"Last Visited Time\", \"parser\": \"sqlite/chrome_27_history\", ",
            "\"url\": \"https://claude.ai/chat/x\", \"title\": \"T\"}\n",
            "{\"data_type\": \"fs:stat\", \"timestamp\": 0, \"parser\": \"filestat\"}\n",
            "[1,2]\n"
        );
        assert_eq!(sniff(jl.as_bytes()), FORMAT_JSON_LINE);
        let mut got = Vec::new();
        let st = read(
            io::Cursor::new(jl.as_bytes().to_vec()),
            FORMAT_JSON_LINE,
            |e| {
                got.push(e);
                Ok::<(), io::Error>(())
            },
        )
        .unwrap();
        assert_eq!((st.entries, st.malformed, st.undated), (2, 1, 1));
        assert_eq!(got[0].time_micros, Some(1_740_734_100_000_000));
        assert_eq!(got[0].url, "https://claude.ai/chat/x");
        assert_eq!(got[0].source, "chrome");
        assert_eq!(got[0].line, 1);
        assert_eq!(got[0].source_type, "chrome:history:page_visited");

        let csv = format!(
            "{L2TCSV_HEADER}\n02/28/2025,09:15:00,UTC,.A..,WEBHIST,Chrome History,Last Visited Time,u,h,s,https://chatgpt.com/c/abc (x),2,f,-,-,sqlite/chrome_27_history,-\n"
        );
        assert_eq!(sniff(csv.as_bytes()), FORMAT_L2TCSV);
        let mut got = Vec::new();
        read(io::Cursor::new(csv.into_bytes()), FORMAT_L2TCSV, |e| {
            got.push(e);
            Ok::<(), io::Error>(())
        })
        .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].url, "https://chatgpt.com/c/abc");
        assert!(got[0].time_micros.is_some());
        assert_eq!(got[0].parser, "sqlite/chrome_27_history");
        assert_eq!(got[0].time_micros, Some(1_740_734_100_000_000));

        assert_eq!(sniff(br#"{"a": 1}"#), "");
        assert_eq!(sniff(b"a,b,c\n"), "");
    }

    #[test]
    fn parse_data_collects_entries() {
        let jl = "{\"data_type\": \"fs:stat\", \"timestamp\": 1740734100000000, \"parser\": \"filestat\"}\n";
        let got = parse_data(jl.as_bytes(), FORMAT_JSON_LINE).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data_type, "fs:stat");
        assert_eq!(got[0].format, FORMAT_JSON_LINE);
    }

    #[test]
    fn overlong_line_is_counted_and_skipped() {
        let mut s = String::new();
        for _ in 0..(MAX_LINE + 10) {
            s.push('x');
        }
        s.push('\n');
        s.push_str("{\"data_type\": \"fs:stat\", \"timestamp\": 1740734100000000}\n");
        let st = read(io::Cursor::new(s.into_bytes()), FORMAT_JSON_LINE, |_e| {
            Ok::<(), io::Error>(())
        })
        .unwrap();
        assert_eq!((st.overlong, st.entries), (1, 1));
        assert_eq!(st.problems.len(), 1);
    }

    #[test]
    fn unknown_format_errors() {
        let err = read::<_, io::Error, _>(io::Cursor::new(b"{}".to_vec()), "nope", |_e| {
            Ok::<(), io::Error>(())
        })
        .unwrap_err();
        assert!(err.to_string().contains("unknown format"));
    }

    #[test]
    fn datetime_fallback_and_bad_zone() {
        let jl = "{\"data_type\": \"x:y\", \"datetime\": \"2025-02-28T09:15:00Z\"}\n";
        let got = parse_data(jl.as_bytes(), FORMAT_JSON_LINE).unwrap();
        assert_eq!(got[0].time_micros, Some(1_740_734_100_000_000));
        assert_eq!(got[0].time_raw, "2025-02-28T09:15:00Z");
        let csv = format!(
            "{L2TCSV_HEADER}\n02/28/2025,09:15:00,PST,.A..,WEBHIST,Chrome History,Last Visited Time,u,h,s,https://x.example/,2,f,-,-,p,-\n"
        );
        let got = parse_data(csv.as_bytes(), FORMAT_L2TCSV).unwrap();
        assert_eq!(got[0].time_micros, None); // named zones are not normalized
    }

    #[test]
    fn csv_quoted_fields() {
        let csv = format!(
            "{L2TCSV_HEADER}\n02/28/2025,09:15:00,UTC,.A..,WEBHIST,Chrome History,Last Visited Time,u,h,\"short, desc\",https://x.example/a,b,f,-,-,p,-\n"
        );
        let got = parse_data(csv.as_bytes(), FORMAT_L2TCSV).unwrap();
        assert_eq!(got[0].message, "https://x.example/a");
        assert_eq!(got[0].url, "https://x.example/a");
    }
}
