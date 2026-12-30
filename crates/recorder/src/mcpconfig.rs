//! MCPConfigWatcher records MCP server-definition changes. Each poll it
//! looks at every known config location; a file that appears, changes
//! content or disappears produces one JSON line in the capture: its
//! path, size, mtime and SHA-256. The content itself is not copied
//! (MCP configs carry API keys in env blocks); the hash ties the
//! record to the file a later collection seals.
//!
//! Port of `.reference/internal/recorder/mcpconfig.go`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use serde::Serialize;

use crate::source::Source;
use crate::timefmt::format_rfc3339_nano;

/// Bytes hashed of one MCP config file.
pub const MAX_CONFIG_HASH: i64 = 4 << 20;

#[derive(Debug, Clone, Serialize)]
pub struct CfgRecord {
    pub time: String,
    pub source: String,
    pub event: String, // present (at start) | created | changed | removed
    pub path: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub size: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mtime: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone)]
struct CfgState {
    size: i64,
    mtime: SystemTime,
    sha: String,
}

pub struct MCPConfigWatcher {
    pub patterns: Vec<String>,
    pub out: Box<dyn Write + Send>,
    pub src: Arc<Source>,
    seen: HashMap<String, CfgState>,
    first: bool,
    now: Box<dyn Fn() -> SystemTime + Send>,
}

impl MCPConfigWatcher {
    pub fn new(patterns: Vec<String>, out: Box<dyn Write + Send>, src: Arc<Source>) -> Self {
        Self {
            patterns,
            out,
            src,
            seen: HashMap::new(),
            first: true,
            now: Box::new(SystemTime::now),
        }
    }

    pub fn set_clock(&mut self, now: Box<dyn Fn() -> SystemTime + Send>) {
        self.now = now;
    }

    /// Check every config location once.
    pub fn poll(&mut self) {
        let first = self.first;
        if first {
            self.first = false;
            self.src.set_state("running");
        }
        let mut paths: Vec<PathBuf> = Vec::new();
        for pat in &self.patterns {
            paths.extend(glob_paths(pat));
        }
        paths.sort();
        paths.dedup();
        let mut present: Vec<String> = Vec::new();
        for p in &paths {
            let Ok(fi) = std::fs::metadata(p) else {
                continue;
            };
            if !fi.is_file() {
                continue;
            }
            let key = p.to_string_lossy().into_owned();
            present.push(key.clone());
            let old = self.seen.get(&key).cloned();
            if let Some(old) = &old {
                if old.size == fi.len() as i64
                    && old.mtime == fi.modified().unwrap_or(std::time::UNIX_EPOCH)
                {
                    continue;
                }
            }
            let (sha, note) = hash_file(p, MAX_CONFIG_HASH);
            if !note.is_empty() {
                self.src.problem(&note);
            }
            let event = if first {
                "present"
            } else if old.is_none() {
                "created"
            } else if old.as_ref().is_some_and(|o| o.sha == sha) {
                continue; // touched, same content
            } else {
                "changed"
            };
            self.seen.insert(
                key.clone(),
                CfgState {
                    size: fi.len() as i64,
                    mtime: fi.modified().unwrap_or(std::time::UNIX_EPOCH),
                    sha: sha.clone(),
                },
            );
            self.emit(CfgRecord {
                time: String::new(),
                source: "mcp-config".into(),
                event: event.into(),
                path: key,
                size: fi.len() as i64,
                mtime: fi.modified().map(format_rfc3339_nano).unwrap_or_default(),
                sha256: sha,
                note,
            });
        }
        let mut gone: Vec<String> = self
            .seen
            .keys()
            .filter(|k| !present.contains(k))
            .cloned()
            .collect();
        gone.sort();
        for p in gone {
            self.seen.remove(&p);
            self.emit(CfgRecord {
                time: String::new(),
                source: "mcp-config".into(),
                event: "removed".into(),
                path: p,
                size: 0,
                mtime: String::new(),
                sha256: String::new(),
                note: String::new(),
            });
        }
    }

    fn emit(&mut self, mut r: CfgRecord) {
        r.time = format_rfc3339_nano((self.now)());
        r.source = "mcp-config".into();
        if let Ok(b) = serde_json::to_vec(&r) {
            let _ = self.out.write_all(&b);
            let _ = self.out.write_all(b"\n");
        }
    }
}

/// SHA-256 of a file, reading at most `max` bytes (a note says when
/// the file was larger); `max <= 0` reads it all.
pub fn hash_file(p: &Path, max: i64) -> (String, String) {
    use sha2::{Digest, Sha256};
    let mut f = match std::fs::File::open(p) {
        Ok(f) => f,
        Err(e) => return (String::new(), format!("cannot read {}: {e}", p.display())),
    };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut n: i64 = 0;
    loop {
        let want = if max > 0 {
            (max + 1 - n).min(buf.len() as i64) as usize
        } else {
            buf.len()
        };
        if want == 0 {
            break;
        }
        match f.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(k) => {
                h.update(&buf[..k]);
                n += k as i64;
            }
            Err(e) => return (String::new(), format!("cannot read {}: {e}", p.display())),
        }
    }
    if max > 0 && n > max {
        return (
            String::new(),
            format!("{} is larger than the hash bound; not hashed", p.display()),
        );
    }
    (format!("{:x}", h.finalize()), String::new())
}

/// Expand a glob pattern with `*`/`?` within one path component.
pub fn glob_paths(pattern: &str) -> Vec<PathBuf> {
    let parts: Vec<&str> = pattern.split(['/', '\\']).collect();
    let mut results: Vec<PathBuf> = vec![PathBuf::new()];
    let mut absolute = pattern.starts_with('/') || pattern.starts_with('\\');
    for part in parts {
        if part.is_empty() || part == "." {
            continue;
        }
        // A drive prefix like "C:" is a root, not a relative segment.
        if part.len() == 2 && part.as_bytes()[1] == b':' {
            results = vec![PathBuf::from(format!("{part}\\"))];
            absolute = true;
            continue;
        }
        let mut next = Vec::new();
        for base in &results {
            if part.contains('*') || part.contains('?') {
                let dir = if base.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    base.clone()
                };
                let Ok(rd) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if glob_match(part, &name) {
                        next.push(if base.as_os_str().is_empty() {
                            PathBuf::from(name)
                        } else {
                            base.join(name)
                        });
                    }
                }
            } else {
                next.push(if base.as_os_str().is_empty() {
                    PathBuf::from(part)
                } else {
                    base.join(part)
                });
            }
        }
        results = next;
    }
    if absolute {
        // Re-root results that were built from a leading separator.
        results = results
            .into_iter()
            .map(|p| {
                if p.is_relative() {
                    PathBuf::from("/").join(p)
                } else {
                    p
                }
            })
            .collect();
    }
    results
}

fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    glob_match_rec(&p, &n)
}

fn glob_match_rec(p: &[char], n: &[char]) -> bool {
    if p.is_empty() {
        return n.is_empty();
    }
    match p[0] {
        '*' => {
            for skip in 0..=n.len() {
                if glob_match_rec(&p[1..], &n[skip..]) {
                    return true;
                }
            }
            false
        }
        '?' => !n.is_empty() && glob_match_rec(&p[1..], &n[1..]),
        c => !n.is_empty() && n[0] == c && glob_match_rec(&p[1..], &n[1..]),
    }
}

#[allow(dead_code)]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_star_and_question() {
        assert!(glob_match("*.json", "a.json"));
        assert!(!glob_match("*.json", "a.txt"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
    }

    #[test]
    fn hash_file_bound() {
        let dir = std::env::temp_dir().join(format!("dfirai-mcp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("cfg.json");
        std::fs::write(&p, b"hello").unwrap();
        let (sha, note) = hash_file(&p, 4);
        assert!(note.contains("larger than the hash bound"));
        assert!(sha.is_empty());
        let (sha, note) = hash_file(&p, 0);
        assert!(note.is_empty());
        assert_eq!(sha.len(), 64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watcher_records_present_then_changed() {
        let dir = std::env::temp_dir().join(format!("dfirai-mcp2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("mcp.json");
        std::fs::write(&cfg, b"{}").unwrap();
        let src = Arc::new(crate::new_source("mcp-config", "mcp-config", ""));
        let out = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let mut w = MCPConfigWatcher::new(
            vec![cfg.to_string_lossy().into_owned()],
            Box::new(SharedVec(out.clone())),
            src,
        );
        w.poll();
        assert!(String::from_utf8_lossy(&out.lock().unwrap()).contains("\"event\":\"present\""));
        out.lock().unwrap().clear();
        std::fs::write(&cfg, b"{\"x\":1}").unwrap();
        w.poll();
        assert!(String::from_utf8_lossy(&out.lock().unwrap()).contains("\"event\":\"changed\""));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
