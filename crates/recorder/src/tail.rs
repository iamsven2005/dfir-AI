//! Tailer: follows one growing log file read-only and copies every new
//! byte to `out`. It follows rotation: when the path is renamed away or
//! replaced, the old file is read to its end first, then the new one from
//! the start; a file truncated in place (copytruncate) restarts at 0.
//!
//! Port of `.reference/internal/recorder/tail.go`.

use std::fs::{File, Metadata};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::source::Source;

/// Receives what a [`Tailer`] copies.
pub trait Tap: Send {
    /// `p`, copied from input offset `off`.
    fn data(&mut self, p: &[u8], off: i64);
    /// The input was rotated or truncated; offsets restart at 0.
    /// `lost` is true when bytes may have been missed (copytruncate).
    fn restart(&mut self, why: &str, lost: bool);
    /// Ends one poll: `fi` is the input last opened, `off` the next
    /// offset to read from it.
    fn polled(&mut self, fi: &Metadata, off: i64);
}

/// Open a tailed log read-only. On Windows the handle shares read, write
/// and delete so the writer can rename it away (log rotation); on Unix
/// a plain open suffices.
pub fn open_tailed(name: &Path) -> std::io::Result<File> {
    // On Windows a plain open still lets the writer rename/delete the file
    // for our purposes; the Go version uses CreateFile with
    // FILE_SHARE_READ|WRITE|DELETE for the same effect.
    File::open(name)
}

pub struct Tailer {
    pub path: PathBuf,
    pub src: Arc<Source>,
    pub out: Box<dyn Write + Send>,
    /// Also copy what the file already holds at the first open.
    pub from_start: bool,
    /// Bytes copied per poll (default 32 MiB).
    pub max_poll: i64,
    /// Runs after each successful open (format sniffing).
    pub on_open: Option<Box<dyn Fn(&Path) + Send>>,
    pub tap: Option<Box<dyn Tap>>,
    /// Picks the offset of the first open (a restart checkpoint);
    /// `ok=false` falls back to `from_start` / the end of the file.
    pub resume: Option<Box<dyn Fn(&File, &Metadata) -> (i64, bool) + Send>>,
    /// Injectable for tests.
    pub open_fn: Option<Box<dyn Fn(&Path) -> std::io::Result<File> + Send>>,
    pub stat_fn: Option<Box<dyn Fn(&Path) -> std::io::Result<Metadata> + Send>>,

    file: Option<File>,
    fi: Option<Metadata>,
    off: i64,
    opened: bool,
    missing: bool,
    last: u8,
}

impl Tailer {
    pub fn new(
        path: impl Into<PathBuf>,
        src: Arc<Source>,
        out: Box<dyn Write + Send>,
        from_start: bool,
    ) -> Self {
        Self {
            path: path.into(),
            src,
            out,
            from_start,
            max_poll: 0,
            on_open: None,
            tap: None,
            resume: None,
            open_fn: None,
            stat_fn: None,
            file: None,
            fi: None,
            off: 0,
            opened: false,
            missing: false,
            last: 0,
        }
    }

    fn open(&self, name: &Path) -> std::io::Result<File> {
        if let Some(f) = &self.open_fn {
            return f(name);
        }
        open_tailed(name)
    }

    fn stat(&self, name: &Path) -> std::io::Result<Metadata> {
        if let Some(f) = &self.stat_fn {
            return f(name);
        }
        std::fs::metadata(name)
    }

    /// Copy whatever is new since the last poll.
    pub fn poll(&mut self) {
        if self.file.is_none() && !self.open_file() {
            return;
        }
        let eof = self.drain();
        let cur = self.stat(&self.path);
        let same = match (&self.fi, &cur) {
            (Some(fi), Ok(cur)) => same_file(fi, cur),
            _ => false,
        };
        if !same {
            // Renamed away (and maybe recreated): finish the old file,
            // then start the new one from its first byte.
            let mut eof = eof;
            while !eof {
                eof = self.drain();
            }
            self.end_line();
            self.close_file();
            self.src.rotated();
            if let Some(tap) = &mut self.tap {
                tap.restart("input rotated", false);
            }
            if self.open_file() {
                self.drain();
            }
            return;
        }
        let cur = cur.unwrap();
        if (cur.len() as i64) < self.off {
            self.src.rotated();
            self.src.note(
                "input truncated in place (copytruncate rotation); bytes written between the last poll and the truncation are not captured",
            );
            self.end_line();
            if let Some(tap) = &mut self.tap {
                tap.restart("input truncated in place (copytruncate)", true);
            }
            self.off = 0;
            self.fi = Some(cur);
            self.drain();
        }
    }

    fn end_line(&mut self) {
        if self.last != 0 && self.last != b'\n' {
            let _ = self.out.write_all(b"\n");
            self.last = b'\n';
        }
    }

    fn open_file(&mut self) -> bool {
        let f = match self.open(&self.path) {
            Ok(f) => f,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    self.src.problem(&format!(
                        "permission denied reading {}: run the monitor as root (audit.log is root-only) or grant read access",
                        self.path.display()
                    ));
                    self.src.set_state("error");
                } else if e.kind() == std::io::ErrorKind::NotFound {
                    if !self.missing {
                        self.src
                            .note(&format!("waiting for {} to appear", self.path.display()));
                    }
                    self.missing = true;
                    if self.src.snapshot().state != "error" {
                        self.src.set_state("waiting");
                    }
                } else {
                    self.src
                        .problem(&format!("cannot open {}: {e}", self.path.display()));
                    self.src.set_state("error");
                }
                return false;
            }
        };
        let fi = match f.metadata() {
            Ok(fi) if fi.is_file() => fi,
            _ => {
                drop(f);
                self.src
                    .problem(&format!("{} is not a regular file", self.path.display()));
                self.src.set_state("error");
                return false;
            }
        };
        self.file = Some(f);
        self.fi = Some(fi.clone());
        self.missing = false;
        self.off = 0;
        if !self.opened && !self.from_start {
            self.off = fi.len() as i64; // existing content is history
        }
        if !self.opened {
            if let Some(resume) = &self.resume {
                if let Some(file) = &self.file {
                    let (off, ok) = resume(file, &fi);
                    if ok {
                        self.off = off;
                    }
                }
            }
        }
        self.opened = true;
        self.src.set_state("running");
        if let Some(cb) = &self.on_open {
            cb(&self.path);
        }
        true
    }

    fn close_file(&mut self) {
        self.file = None;
    }

    /// Copy `[off, EOF)` of the open file, bounded per poll. Reports
    /// whether it stopped at the end of the file (or on an error).
    fn drain(&mut self) -> bool {
        let max = if self.max_poll <= 0 {
            32 << 20
        } else {
            self.max_poll
        };
        let mut buf = vec![0u8; 256 << 10];
        let mut done: i64 = 0;
        loop {
            if done >= max {
                return false;
            }
            let Some(file) = self.file.as_mut() else {
                return true;
            };
            match read_at(file, &mut buf, self.off as u64) {
                Ok(0) => return true,
                Ok(n) => {
                    if let Err(e) = self.out.write_all(&buf[..n]) {
                        self.src.problem(&format!("capture write: {e}"));
                        return true;
                    }
                    if let Some(tap) = &mut self.tap {
                        tap.data(&buf[..n], self.off);
                    }
                    self.off += n as i64;
                    done += n as i64;
                    self.last = buf[n - 1];
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return true,
                Err(e) => {
                    self.src
                        .problem(&format!("read {}: {e}", self.path.display()));
                    return true;
                }
            }
        }
    }

    /// Notify the tap that one poll finished, so it can flush the
    /// complete lines it buffered. No-op when no tap is attached or the
    /// file has not been opened yet.
    pub fn polled(&mut self) {
        if let (Some(tap), Some(fi)) = (&mut self.tap, &self.fi) {
            let off = self.off;
            tap.polled(fi, off);
        }
    }

    /// Release the input file.
    pub fn close(&mut self) {
        self.close_file();
        self.src.set_state("stopped");
    }
}

#[cfg(unix)]
fn read_at(f: &mut File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    f.read_at(buf, off)
}
#[cfg(windows)]
fn read_at(f: &mut File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    use std::os::windows::fs::FileExt;
    f.seek_read(buf, off)
}

#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}
#[cfg(windows)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    // No stable (dev, ino) on Windows; size + mtime identify the file
    // well enough for rotation detection.
    a.len() == b.len() && a.modified().ok() == b.modified().ok()
}
#[cfg(not(any(unix, windows)))]
fn same_file(_a: &Metadata, _b: &Metadata) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct SharedVec(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for SharedVec {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn shared() -> (
        std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        Box<dyn Write + Send>,
    ) {
        let v = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        (v.clone(), Box::new(SharedVec(v)))
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("dfirai-tail-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn follows_rotation_and_truncation() {
        let dir = tmp("rot");
        let path = dir.join("audit.log");
        std::fs::write(&path, b"one\ntwo\n").unwrap();
        let src = Arc::new(crate::new_source(
            "auditd",
            "auditd",
            path.to_str().unwrap(),
        ));
        let (out, writer) = shared();
        let mut t = Tailer::new(path.clone(), src.clone(), writer, true);
        t.poll();
        assert_eq!(&out.lock().unwrap()[..], b"one\ntwo\n");
        // Rotate: rename away, create new file.
        std::fs::rename(&path, dir.join("audit.log.1")).unwrap();
        std::fs::write(&path, b"three\n").unwrap();
        t.poll();
        assert_eq!(&out.lock().unwrap()[..], b"one\ntwo\nthree\n");
        // Truncate in place.
        std::fs::write(&path, b"four\n").unwrap();
        t.poll();
        assert_eq!(&out.lock().unwrap()[..], b"one\ntwo\nthree\nfour\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_then_appears() {
        let dir = tmp("missing");
        let path = dir.join("later.log");
        let src = Arc::new(crate::new_source("tail", "tail", path.to_str().unwrap()));
        let (out, writer) = shared();
        let mut t = Tailer::new(path.clone(), src.clone(), writer, true);
        t.poll();
        assert_eq!(src.snapshot().state, "waiting");
        std::fs::write(&path, b"hi\n").unwrap();
        t.poll();
        assert_eq!(&out.lock().unwrap()[..], b"hi\n");
        assert_eq!(src.snapshot().state, "running");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
