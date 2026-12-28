//! Rotating, journaled capture series, ported from `capture.go`.
//!
//! A capture is an append-only series `<dir>/<source>-<UTC>.<ext>`,
//! rolled over at a line boundary once large or old enough. Every
//! flushed byte range is journaled.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::source::Source;
use crate::timefmt::format_stamp;

/// Default roll-over: a new file at this size or age.
pub const DEFAULT_ROLL_BYTES: i64 = 64 << 20;
pub const DEFAULT_ROLL_AGE: Duration = Duration::from_secs(3600);

/// What the recorder needs from the journal.
pub trait Journal: Send {
    fn grow(&mut self, path: &Path, from: i64, to: i64);
    fn prune(
        &mut self,
        path: &Path,
        size: i64,
        sha256hex: &str,
        prefix_size: i64,
        prefix_sha: &str,
        reason: &str,
    );
    fn prune_failed(&mut self, path: &Path, reason: &str);
    fn journaled_size(&self, path: &Path) -> Option<i64>;
}

impl Journal for agentdfir_journal::Journal {
    fn grow(&mut self, path: &Path, from: i64, to: i64) {
        agentdfir_journal::Journal::grow(self, path, from, to)
    }
    fn prune(
        &mut self,
        path: &Path,
        size: i64,
        sha256hex: &str,
        prefix_size: i64,
        prefix_sha: &str,
        reason: &str,
    ) {
        agentdfir_journal::Journal::prune(
            self,
            path,
            size,
            sha256hex,
            prefix_size,
            prefix_sha,
            reason,
        )
    }
    fn prune_failed(&mut self, path: &Path, reason: &str) {
        agentdfir_journal::Journal::prune_failed(self, path, reason)
    }
    fn journaled_size(&self, path: &Path) -> Option<i64> {
        agentdfir_journal::Journal::journaled_size(self, path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRecord {
    pub source: String,
    pub line: String,
}

/// Append-only capture series: one file per source, journaled through
/// the hash chain on every flush.
pub fn capture(dir: &Path, source: &str, line: &str) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{source}.capture"));
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    writeln!(file, "{line}")?;
    let _ = agentdfir_hashchain::append_chain(
        dir.join("journal.jsonl"),
        &[CaptureRecord {
            source: source.to_string(),
            line: line.to_string(),
        }],
    );
    Ok(path)
}

struct Inner {
    dir: PathBuf,
    source: String,
    ext: String,
    jn: Option<Arc<Mutex<dyn Journal>>>,
    src: Option<Arc<Source>>,
    roll_bytes: i64,
    roll_age: Duration,
    file: Option<File>,
    path: String,
    written: i64,
    journaled: i64,
    opened: Option<SystemTime>,
    closed: bool,
    paths: Vec<String>,
    now: Box<dyn Fn() -> SystemTime + Send>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            dir: PathBuf::new(),
            source: String::new(),
            ext: String::new(),
            jn: None,
            src: None,
            roll_bytes: DEFAULT_ROLL_BYTES,
            roll_age: DEFAULT_ROLL_AGE,
            file: None,
            path: String::new(),
            written: 0,
            journaled: 0,
            opened: None,
            closed: false,
            paths: Vec::new(),
            now: Box::new(SystemTime::now),
        }
    }
}

/// An append-only capture file series for one source.
pub struct Capture {
    inner: Mutex<Inner>,
}

impl Capture {
    #[allow(clippy::field_reassign_with_default)]
    pub fn new(
        dir: &Path,
        source: &str,
        ext: &str,
        jn: Option<Arc<Mutex<dyn Journal>>>,
        src: Option<Arc<Source>>,
    ) -> Self {
        let mut inner = Inner::default();
        inner.dir = dir.to_path_buf();
        inner.source = source.to_string();
        inner.ext = ext.to_string();
        inner.jn = jn;
        inner.src = src;
        Self {
            inner: Mutex::new(inner),
        }
    }

    pub fn set_clock(&self, now: Box<dyn Fn() -> SystemTime + Send>) {
        self.inner.lock().unwrap().now = now;
    }

    pub fn set_ext(&self, ext: &str) {
        self.inner.lock().unwrap().ext = ext.to_string();
    }

    pub fn path(&self) -> String {
        self.inner.lock().unwrap().path.clone()
    }

    pub fn paths(&self) -> Vec<String> {
        self.inner.lock().unwrap().paths.clone()
    }

    /// The file still open for writing ("" when none).
    pub fn active(&self) -> String {
        let g = self.inner.lock().unwrap();
        if g.file.is_some() {
            g.path.clone()
        } else {
            String::new()
        }
    }

    pub fn roll_bytes(&self) -> i64 {
        self.inner.lock().unwrap().roll_bytes
    }
    pub fn set_roll_bytes(&self, n: i64) {
        self.inner.lock().unwrap().roll_bytes = n;
    }
    pub fn roll_age(&self) -> Duration {
        self.inner.lock().unwrap().roll_age
    }
    pub fn set_roll_age(&self, d: Duration) {
        self.inner.lock().unwrap().roll_age = d;
    }

    fn open_locked(g: &mut Inner) -> std::io::Result<()> {
        std::fs::create_dir_all(&g.dir)?;
        let stamp = format_stamp((g.now)());
        for i in 1..1000 {
            let name = if i == 1 {
                format!("{}-{}{}", g.source, stamp, g.ext)
            } else {
                format!("{}-{}-{}{}", g.source, stamp, i, g.ext)
            };
            let p = g.dir.join(&name);
            match std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&p)
            {
                Ok(f) => {
                    g.file = Some(f);
                    g.path = p.to_string_lossy().into_owned();
                    g.written = 0;
                    g.journaled = 0;
                    g.opened = Some((g.now)());
                    g.paths.push(g.path.clone());
                    if let Some(src) = &g.src {
                        src.set_capture(&g.path);
                    }
                    return Ok(());
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("{}: no free capture name", g.source),
        ))
    }

    fn due_locked(g: &Inner) -> bool {
        (g.roll_bytes > 0 && g.written >= g.roll_bytes)
            || (!g.roll_age.is_zero()
                && g.opened
                    .is_some_and(|o| (g.now)().duration_since(o).unwrap_or_default() >= g.roll_age))
    }

    fn write_locked(g: &mut Inner, p: &[u8]) -> std::io::Result<usize> {
        if p.is_empty() {
            return Ok(0);
        }
        if g.file.is_none() {
            if let Err(e) = Self::open_locked(g) {
                if let Some(src) = &g.src {
                    src.problem(&format!("capture: {e}"));
                }
                return Err(e);
            }
        }
        let n = g.file.as_mut().unwrap().write(p)?;
        g.written += n as i64;
        if let Some(src) = &g.src {
            src.observe(&p[..n]);
        }
        if n == p.len() && p.last() == Some(&b'\n') && Self::due_locked(g) {
            Self::flush_locked(g);
            if let Some(mut f) = g.file.take() {
                let _ = f.flush();
                drop(f);
            }
        }
        Ok(n)
    }

    fn flush_locked(g: &mut Inner) {
        if let Some(jn) = &g.jn {
            if !g.path.is_empty() && g.written > g.journaled {
                jn.lock()
                    .unwrap()
                    .grow(Path::new(&g.path), g.journaled, g.written);
            }
        }
        g.journaled = g.written;
    }

    /// Append raw bytes. The file only rolls over at a line boundary:
    /// after a write ending with a newline, or, once due, at the last
    /// newline inside a write.
    pub fn write(&self, p: &[u8]) -> std::io::Result<usize> {
        let mut g = self.inner.lock().unwrap();
        if g.closed {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "capture closed",
            ));
        }
        if g.file.is_some() && Self::due_locked(&g) {
            if let Some(i) = p.iter().rposition(|&b| b == b'\n') {
                if i + 1 < p.len() {
                    let n = Self::write_locked(&mut g, &p[..=i])?;
                    let m = Self::write_locked(&mut g, &p[i + 1..])?;
                    return Ok(n + m);
                }
            }
        }
        Self::write_locked(&mut g, p)
    }

    /// Flush journals the bytes written since the last flush.
    pub fn flush(&self) {
        let mut g = self.inner.lock().unwrap();
        Self::flush_locked(&mut g);
    }

    /// Close flushes and closes the current file.
    pub fn close(&self) -> std::io::Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.closed {
            return Ok(());
        }
        g.closed = true;
        Self::flush_locked(&mut g);
        if let Some(mut f) = g.file.take() {
            return f.flush();
        }
        Ok(())
    }
}

pub fn new_capture(
    dir: &Path,
    source: &str,
    ext: &str,
    jn: Option<Arc<Mutex<dyn Journal>>>,
    src: Option<Arc<Source>>,
) -> Capture {
    Capture::new(dir, source, ext, jn, src)
}

/// Adapter so a [`Capture`] can be used as a [`Tailer`] output.
pub struct CaptureWriter(pub Arc<Capture>);

impl Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::new_source;
    use std::sync::Arc;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("adfir-rec-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn captures_line() {
        let dir = tmp("basic");
        capture(&dir, "auditd", "type=SYSCALL").unwrap();
        assert!(dir.join("auditd.capture").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn capture_rolls_at_line_boundary() {
        let dir = tmp("roll");
        let src = Arc::new(new_source("auditd", "auditd", "x"));
        let c = Capture::new(&dir, "auditd", ".log", None, Some(src.clone()));
        c.set_roll_bytes(9);
        c.write(b"line-one\n").unwrap();
        c.write(b"line-two\n").unwrap();
        c.flush();
        c.close().unwrap();
        let paths = c.paths();
        assert_eq!(paths.len(), 2, "expected rollover, got {paths:?}");
        assert!(std::fs::read_to_string(&paths[0])
            .unwrap()
            .contains("line-one"));
        assert!(std::fs::read_to_string(&paths[1])
            .unwrap()
            .contains("line-two"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn capture_journals_ranges() {
        let dir = tmp("journal");
        let jn: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            agentdfir_journal::Journal::open(&dir.join("journal.jsonl")).unwrap(),
        ));
        let c = Capture::new(&dir, "auditd", ".log", Some(Arc::clone(&jn)), None);
        c.write(b"hello\n").unwrap();
        c.flush();
        assert!(jn
            .lock()
            .unwrap()
            .journaled_size(Path::new(&c.path()))
            .is_some());
        c.close().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_after_close_errors() {
        let dir = tmp("closed");
        let c = Capture::new(&dir, "x", ".log", None, None);
        c.write(b"a\n").unwrap();
        c.close().unwrap();
        assert!(c.write(b"b\n").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
