//! Live monitoring of agent session directories: tails growing transcript
//! files and emits normalized event lines in real time. Port of
//! `internal/watch`.
//!
//! Polling (stdlib-only) rather than OS file notification: forensically
//! predictable, cross-platform, and dependency-free. New files start at
//! offset 0; files existing at startup start at their current size so
//! only NEW activity is reported.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Bounds one tailed line.
pub const MAX_LINE_BYTES: usize = 8 << 20;

pub type OnLineFn = Box<dyn FnMut(&Path, &[u8], i64, usize) + Send>;
pub type OnPathFn = Box<dyn FnMut(&Path) + Send>;
pub type OnRangeFn = Box<dyn FnMut(&Path, i64, i64) + Send>;
pub type OnCycleFn = Box<dyn FnMut() + Send>;

/// Watcher polls transcript trees for growth.
pub struct Watcher {
    /// Directory roots to watch (recursive, `*.jsonl`).
    pub paths: Vec<PathBuf>,
    pub interval: Duration,
    pub out: Box<dyn Write + Send>,
    /// Receives every new transcript line with its absolute byte offset and
    /// 1-based line number (real-time detection).
    pub on_line: Option<OnLineFn>,
    /// Suppresses the per-line console rendering.
    pub quiet: bool,
    /// Journal hooks (monitor --journal): existing files at start, growth,
    /// shrinkage and disappearance, with byte ranges.
    pub on_baseline: Option<OnPathFn>,
    pub on_grow: Option<OnRangeFn>,
    pub on_shrink: Option<OnRangeFn>,
    pub on_gone: Option<OnPathFn>,
    /// Runs after the baseline pass and after every poll (live snapshots
    /// of whole-file JSON and SQLite stores).
    pub on_cycle: Option<OnCycleFn>,
    offsets: HashMap<PathBuf, i64>,
    lines: HashMap<PathBuf, usize>,
    initialized: bool,
}

impl Watcher {
    pub fn new(paths: Vec<PathBuf>, interval: Duration, out: Box<dyn Write + Send>) -> Self {
        Watcher {
            paths,
            interval,
            out,
            on_line: None,
            quiet: false,
            on_baseline: None,
            on_grow: None,
            on_shrink: None,
            on_gone: None,
            on_cycle: None,
            offsets: HashMap::new(),
            lines: HashMap::new(),
            initialized: false,
        }
    }

    /// Poll for the given number of cycles (`<= 0` = until error/forever).
    pub fn run(&mut self, cycles: i32) -> io::Result<()> {
        if self.interval.is_zero() {
            self.interval = Duration::from_secs(2);
        }
        if !self.initialized {
            self.initialized = true;
            // Baseline pass: existing content is history, not live activity.
            for (path, size) in self.scan_paths() {
                self.offsets.insert(path.clone(), size);
                self.lines.insert(path.clone(), count_lines(&path));
                if let Some(cb) = &mut self.on_baseline {
                    cb(&path);
                }
            }
            if let Some(cb) = &mut self.on_cycle {
                cb();
            }
        }
        let mut i: i32 = 0;
        loop {
            if cycles > 0 && i >= cycles {
                break;
            }
            if i > 0 || cycles <= 0 {
                std::thread::sleep(self.interval);
            }
            let mut present: HashSet<PathBuf> = HashSet::new();
            for (path, size) in self.scan_paths() {
                present.insert(path.clone());
                match self.offsets.get(&path).copied() {
                    None => {
                        if let Some(cb) = &mut self.on_grow {
                            cb(&path, 0, size);
                        }
                        self.emit_new(&path, 0, size);
                        self.offsets.insert(path.clone(), size);
                    }
                    Some(last) if size > last => {
                        if let Some(cb) = &mut self.on_grow {
                            cb(&path, last, size);
                        }
                        self.emit_new(&path, last, size);
                        self.offsets.insert(path.clone(), size);
                    }
                    Some(last) if size < last => {
                        if let Some(cb) = &mut self.on_shrink {
                            cb(&path, last, size);
                        }
                        // Truncation/rewrite is itself a signal.
                        let _ = writeln!(
                            self.out,
                            "{} TRUNCATED  {} (was {} bytes, now {})",
                            now_rfc3339(),
                            sanitize_terminal(&path.to_string_lossy()),
                            last,
                            size
                        );
                        self.offsets.insert(path.clone(), size);
                    }
                    _ => {}
                }
            }
            let gone: Vec<PathBuf> = self
                .offsets
                .keys()
                .filter(|p| !present.contains(*p))
                .cloned()
                .collect();
            for p in gone {
                if let Some(cb) = &mut self.on_gone {
                    cb(&p);
                }
                self.offsets.remove(&p);
                self.lines.remove(&p);
            }
            if let Some(cb) = &mut self.on_cycle {
                cb();
            }
            i += 1;
        }
        Ok(())
    }

    /// Collect every `*.jsonl` regular file under the watched roots,
    /// with its current size, in deterministic (sorted) order.
    fn scan_paths(&self) -> Vec<(PathBuf, i64)> {
        let mut found = Vec::new();
        for root in &self.paths {
            walk_jsonl(root, &mut |path, size| found.push((path, size)));
        }
        found
    }

    /// Read `[from, to)` of a transcript and print one line per event.
    fn emit_new(&mut self, path: &Path, from: i64, to: i64) {
        let Ok(mut f) = File::open(path) else {
            return;
        };
        if f.seek(SeekFrom::Start(from.max(0) as u64)).is_err() {
            return;
        }
        let mut data = Vec::new();
        let _ = Read::by_ref(&mut f)
            .take((to - from).max(0) as u64)
            .read_to_end(&mut data);
        let mut offset = from;
        let mut start = 0usize;
        for (i, &b) in data.iter().enumerate() {
            if b == b'\n' {
                self.emit_line(path, &data[start..i], offset);
                offset += (i - start + 1) as i64;
                start = i + 1;
            }
        }
        if start < data.len() {
            self.emit_line(path, &data[start..], offset);
        }
    }

    fn emit_line(&mut self, path: &Path, raw: &[u8], off: i64) {
        let line_no = {
            let entry = self.lines.entry(path.to_path_buf()).or_insert(0);
            *entry += 1;
            *entry
        };
        if raw.len() > MAX_LINE_BYTES {
            let _ = writeln!(
                self.out,
                "{} OVERSIZED  {}: line > bound",
                now_rfc3339(),
                sanitize_terminal(&path.to_string_lossy())
            );
            return;
        }
        if let Some(cb) = &mut self.on_line {
            cb(path, raw, off, line_no);
        }
        if !self.quiet {
            self.render_line(path, raw);
        }
    }

    /// Render one transcript line as a compact live event.
    fn render_line(&mut self, path: &Path, raw: &[u8]) {
        let mut label = "raw".to_string();
        let mut detail = String::new();
        let mut session = String::new();
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(raw) {
            if let Some(t) = v.get("type").and_then(serde_json::Value::as_str) {
                if !t.is_empty() {
                    label = t.to_string();
                }
            }
            if let Some(s) = v.get("sessionId").and_then(serde_json::Value::as_str) {
                session = s.to_string();
            }
            if let Some((tool, cmd)) = tool_call_of(&v) {
                label = format!("tool_call:{tool}");
                detail = cmd;
            }
        }
        let sess: String = session.chars().take(8).collect();
        let _ = writeln!(
            self.out,
            "{} {:<22} sess={:<8} {}  {}",
            now_rfc3339(),
            sanitize_terminal(&label),
            sanitize_terminal(&sess),
            sanitize_terminal(
                &path
                    .file_name()
                    .map(|n| n.to_string_lossy())
                    .unwrap_or_default()
            ),
            sanitize_terminal(&trim(&detail, 120))
        );
    }
}

fn walk_jsonl(root: &Path, visit: &mut dyn FnMut(PathBuf, i64)) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            walk_jsonl(&path, visit);
        } else if ft.is_file() && path.extension().is_some_and(|e| e == "jsonl") {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    visit(path, meta.len() as i64);
                }
            }
        }
    }
}

fn tool_call_of(v: &serde_json::Value) -> Option<(String, String)> {
    let content = v.get("message")?.get("content")?.as_array()?;
    for item in content {
        if item.get("type").and_then(serde_json::Value::as_str) == Some("tool_use") {
            let name = item
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let cmd = item
                .get("input")
                .and_then(|i| i.get("command"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            return Some((name.to_string(), cmd.to_string()));
        }
    }
    None
}

fn trim(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut cut = n;
    while cut > 0 && (s.as_bytes()[cut] & 0xC0) == 0x80 {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

/// Neutralize hostile content before it reaches a terminal or log:
/// C0/C1 controls (except space) become U+FFFD, invisible Unicode is dropped.
pub fn sanitize_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\t' | '\n' | '\r' => out.push(' '),
            c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) => out.push('�'),
            c if is_invisible(c) => {}
            c => out.push(c),
        }
    }
    out
}

fn is_invisible(c: char) -> bool {
    let n = c as u32;
    (0x200B..=0x200F).contains(&n)
        || (0x202A..=0x202E).contains(&n)
        || (0x2066..=0x2069).contains(&n)
        || n == 0xFEFF
        || (0xE0000..=0xE007F).contains(&n)
        || c.is_control() && (0x00AD..=0x00AD).contains(&n)
}

fn count_lines(path: &Path) -> usize {
    let Ok(mut f) = File::open(path) else {
        return 0;
    };
    let mut buf = [0u8; 256 << 10];
    let mut n = 0usize;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => n += buf[..k].iter().filter(|&&b| b == b'\n').count(),
            Err(_) => break,
        }
    }
    n
}

fn now_rfc3339() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Watch a directory for new transcript files (polling).
pub fn poll_new_files(dir: &Path, known: &mut HashSet<String>) -> Vec<PathBuf> {
    let mut new_files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let key = path.display().to_string();
                if known.insert(key) {
                    new_files.push(path);
                }
            }
        }
    }
    new_files
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentdfir-watch-{}-{unique}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn watcher_reports_only_new_activity() {
        let dir = temp_dir("activity");
        let sess = dir.join("projects").join("p");
        std::fs::create_dir_all(&sess).unwrap();
        let file = sess.join("s1.jsonl");
        let pre = "{\"type\":\"user\",\"sessionId\":\"sess-pre\",\"message\":{\"role\":\"user\",\"content\":\"old history\"}}\n";
        std::fs::write(&file, pre).unwrap();
        let buf = Arc::new(Mutex::new(Vec::new()));
        let mut w = Watcher::new(
            vec![dir.clone()],
            Duration::from_millis(10),
            Box::new(SharedBuf(buf.clone())),
        );
        // Cycle 1: baseline only — pre-existing content must NOT be emitted.
        w.run(1).unwrap();
        let out = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
        assert!(
            !out.contains("sess-pre"),
            "pre-existing history reported: {out}"
        );
        // Append live activity: a Bash tool call.
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .unwrap();
        f.write_all(br#"{"type":"assistant","sessionId":"sess-live","message":{"content":[{"type":"tool_use","name":"Bash","input":{"command":"curl example.com"}}]}}"#).unwrap();
        f.write_all(b"\n").unwrap();
        drop(f);
        w.run(1).unwrap();
        let out = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
        assert!(
            out.contains("tool_call:Bash"),
            "live tool call not reported: {out}"
        );
        assert!(out.contains("curl example.com"), "command missing: {out}");
        // Truncation must be flagged.
        std::fs::write(&file, b"{}").unwrap();
        w.run(1).unwrap();
        let out = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
        assert!(
            out.contains("TRUNCATED"),
            "file truncation not reported: {out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn on_cycle_runs_after_baseline_and_every_poll() {
        let dir = temp_dir("cycle");
        let n = Arc::new(Mutex::new(0usize));
        let mut w = Watcher::new(
            vec![dir.clone()],
            Duration::from_millis(1),
            Box::new(io::sink()),
        );
        let n2 = n.clone();
        w.on_cycle = Some(Box::new(move || *n2.lock().unwrap() += 1));
        w.run(2).unwrap();
        assert_eq!(*n.lock().unwrap(), 3, "OnCycle ran wrong number of times");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn callbacks_grow_shrink_gone() {
        let dir = temp_dir("callbacks");
        let file = dir.join("s.jsonl");
        std::fs::write(&file, b"{\"a\":1}\n").unwrap();
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut w = Watcher::new(
            vec![dir.clone()],
            Duration::from_millis(1),
            Box::new(io::sink()),
        );
        let ev = events.clone();
        w.on_baseline = Some(Box::new(move |p| {
            ev.lock().unwrap().push(format!("baseline:{}", p.display()))
        }));
        let ev = events.clone();
        w.on_grow = Some(Box::new(move |p, from, to| {
            ev.lock()
                .unwrap()
                .push(format!("grow:{}:{from}->{to}", p.display()))
        }));
        let ev = events.clone();
        w.on_shrink = Some(Box::new(move |p, was, now| {
            ev.lock()
                .unwrap()
                .push(format!("shrink:{}:{was}->{now}", p.display()))
        }));
        let ev = events.clone();
        w.on_gone = Some(Box::new(move |p| {
            ev.lock().unwrap().push(format!("gone:{}", p.display()))
        }));
        w.run(1).unwrap();
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.starts_with("baseline:")),
            "{:?}",
            events.lock().unwrap()
        );
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .unwrap();
        f.write_all(b"{\"b\":2}\n").unwrap();
        drop(f);
        w.run(1).unwrap();
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.starts_with("grow:")),
            "{:?}",
            events.lock().unwrap()
        );
        std::fs::write(&file, b"{}").unwrap();
        w.run(1).unwrap();
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.starts_with("shrink:")),
            "{:?}",
            events.lock().unwrap()
        );
        std::fs::remove_file(&file).unwrap();
        w.run(1).unwrap();
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.starts_with("gone:")),
            "{:?}",
            events.lock().unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn on_line_tracks_offsets_and_numbers() {
        let dir = temp_dir("oneline");
        let file = dir.join("s.jsonl");
        std::fs::write(&file, b"").unwrap();
        let seen = Arc::new(Mutex::new(Vec::<(i64, usize)>::new()));
        let mut w = Watcher::new(
            vec![dir.clone()],
            Duration::from_millis(1),
            Box::new(io::sink()),
        );
        let seen2 = seen.clone();
        w.on_line = Some(Box::new(move |_p, _raw, off, line| {
            seen2.lock().unwrap().push((off, line))
        }));
        w.run(1).unwrap();
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .unwrap();
        f.write_all(b"one\ntwo\n").unwrap();
        drop(f);
        w.run(1).unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![(0, 1), (4, 2)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn polls_new_files() {
        let dir = temp_dir("poll");
        std::fs::write(dir.join("a.jsonl"), b"{}").unwrap();
        let mut known = HashSet::new();
        assert_eq!(poll_new_files(&dir, &mut known).len(), 1);
        assert!(poll_new_files(&dir, &mut known).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_strips_ansi_and_invisible() {
        assert!(!sanitize_terminal("before\x1b[2Jafter").contains('\x1b'));
        assert_eq!(
            sanitize_terminal("user\u{202E}txt.exe\u{200B}\u{FEFF}"),
            "usertxt.exe"
        );
    }
}
