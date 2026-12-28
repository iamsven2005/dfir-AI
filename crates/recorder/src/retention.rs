//! Retention bounds what the recorder keeps on disk. Only capture
//! files are ever deleted, oldest first; journal records are never
//! pruned, and every deletion is journaled before it happens.
//!
//! Port of `.upstream/internal/recorder/retention.go`.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::capture::Journal;
use crate::freeze::Holds;
use crate::recorder::capture_files;
use crate::timefmt::{format_rfc3339, parse_stamp, unix_secs};

/// How far a capture's mtime may precede its creation stamp before it is
/// reported as backdated (clock granularity, not tampering).
pub const MTIME_SLACK: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default)]
pub struct Retention {
    /// As given (e.g. "7d,2GB").
    pub spec: String,
    /// 0 = no age bound.
    pub max_age: Duration,
    /// 0 = no size bound.
    pub max_bytes: i64,
    /// Held captures are never deleted and do not count toward MaxBytes.
    pub held: Option<std::sync::Arc<Holds>>,
}

/// Retention part of status.json.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionState {
    pub policy: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub max_age_sec: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub max_bytes: i64,
    pub files: usize,
    pub bytes: i64,
    pub pruned_files: usize,
    pub pruned_bytes: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_prune_utc: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

/// One deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pruned {
    pub path: String,
    pub size: i64,
    pub sha256: String,
    pub reason: String,
}

/// Parse "7d", "12h", "2GB", "500MB" or both comma-separated ("7d,2GB").
/// Sizes are binary (1 GB = 2^30 bytes); ages take s, m, h, d and w.
pub fn parse_retention(spec: &str) -> Result<Retention, String> {
    let mut r = Retention {
        spec: spec.to_string(),
        ..Default::default()
    };
    for part in spec.split(',') {
        let p = part.trim().to_ascii_uppercase();
        if p.is_empty() {
            continue;
        }
        if let Some(n) = parse_size(&p) {
            if n <= 0 {
                return Err(format!("retain: size {part:?} must be positive"));
            }
            r.max_bytes = n;
            continue;
        }
        let d = parse_age(&p).ok_or_else(|| {
            format!("retain: {part:?} is neither an age (7d, 12h) nor a size (2GB, 500MB)")
        })?;
        if d.is_zero() {
            return Err(format!("retain: age {part:?} must be positive"));
        }
        r.max_age = d;
    }
    if r.max_age.is_zero() && r.max_bytes == 0 {
        return Err(format!("retain: empty policy {spec:?}"));
    }
    Ok(r)
}

fn parse_size(p: &str) -> Option<i64> {
    const UNITS: &[(&str, i64)] = &[
        ("TIB", 1 << 40),
        ("GIB", 1 << 30),
        ("MIB", 1 << 20),
        ("KIB", 1 << 10),
        ("TB", 1 << 40),
        ("GB", 1 << 30),
        ("MB", 1 << 20),
        ("KB", 1 << 10),
        ("T", 1 << 40),
        ("G", 1 << 30),
        ("K", 1 << 10),
        ("B", 1),
    ];
    for (suf, mul) in UNITS {
        if let Some(num) = p.strip_suffix(suf) {
            let v: f64 = num.trim().parse().ok()?;
            if v > (1i64 << 62) as f64 / *mul as f64 {
                return None;
            }
            return Some((v * *mul as f64) as i64);
        }
    }
    None
}

fn parse_age(p: &str) -> Option<Duration> {
    let lower = p.to_ascii_lowercase();
    for (suf, mul) in [("d", 86_400u64), ("w", 7 * 86_400u64)] {
        if let Some(num) = lower.strip_suffix(suf) {
            let v: f64 = num.parse().ok()?;
            if v > 1e6 {
                return None;
            }
            return Some(Duration::from_secs_f64(v * mul as f64));
        }
    }
    parse_duration_multi(&lower)
}

fn parse_duration_multi(s: &str) -> Option<Duration> {
    let mut rest = s;
    let mut total = Duration::ZERO;
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let (num_s, unit_rest) = rest.split_at(end);
        let v: f64 = num_s.parse().ok()?;
        let (unit, mult) = if unit_rest.starts_with("ns") {
            ("ns", 1e-9f64)
        } else if unit_rest.starts_with("us") || unit_rest.starts_with('µ') {
            ("us", 1e-6)
        } else if unit_rest.starts_with("ms") {
            ("ms", 1e-3)
        } else if unit_rest.starts_with('s') {
            ("s", 1.0)
        } else if unit_rest.starts_with('m') {
            ("m", 60.0)
        } else if unit_rest.starts_with('h') {
            ("h", 3600.0)
        } else {
            return None;
        };
        total = total.checked_add(Duration::from_secs_f64(v * mult))?;
        rest = &unit_rest[unit.len()..];
    }
    Some(total)
}

/// The creation time encoded in a capture file name.
pub fn capture_stamp(base: &str) -> Option<SystemTime> {
    let (stem, ext) = base.rsplit_once('.')?;
    if !matches!(ext, "jsonl" | "log" | "xml") {
        return None;
    }
    let bytes = stem.as_bytes();
    for i in 0..bytes.len().saturating_sub(16) {
        if bytes[i] != b'-' {
            continue;
        }
        let ts = &stem[i + 1..i + 16];
        if ts.len() == 15
            && ts.as_bytes()[8] == b'T'
            && bytes[i + 16] == b'Z'
            && ts[..8].bytes().all(|b| b.is_ascii_digit())
            && ts[9..].bytes().all(|b| b.is_ascii_digit())
        {
            if stem[..i].starts_with("journal") {
                return None;
            }
            return parse_stamp(&stem[i + 1..i + 17]);
        }
    }
    None
}

fn hash_with_prefix(p: &Path, prefix: i64) -> std::io::Result<(String, String)> {
    use sha2::{Digest, Sha256};
    let mut f = std::fs::File::open(p)?;
    let mut whole = Sha256::new();
    let mut pre = Sha256::new();
    let mut pre_sum = String::new();
    if prefix > 0 {
        let mut buf = vec![0u8; 64 * 1024];
        let mut remaining = prefix as usize;
        while remaining > 0 {
            let want = remaining.min(buf.len());
            let n = f.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            whole.update(&buf[..n]);
            pre.update(&buf[..n]);
            remaining -= n;
        }
        if remaining == 0 {
            pre_sum = format!("{:x}", pre.finalize());
        }
    }
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        whole.update(&buf[..n]);
    }
    Ok((format!("{:x}", whole.finalize()), pre_sum))
}

impl Retention {
    /// Apply the policy to the capture files in `dir` that the journal
    /// recorded (`known`: path → first journal record). Look-alike files
    /// the journal never recorded are neither counted nor deleted, only
    /// reported. Age is taken from the creation stamp in the file name
    /// (or the first journal record, if earlier), never from the forgeable
    /// mtime. Files in `active` are never touched. Each deletion is
    /// hashed and journaled first; without a journal nothing is deleted.
    pub fn prune(
        &self,
        dir: &Path,
        known: &HashMap<PathBuf, agentdfir_journal::JournaledFile>,
        active: &HashSet<PathBuf>,
        jn: &mut dyn Journal,
        now: SystemTime,
    ) -> (Vec<Pruned>, Vec<String>) {
        let mut problems = Vec::new();
        if let Some(held) = &self.held {
            if let Err(e) = held.err() {
                return (Vec::new(), vec![format!("retention paused: {e}")]);
            }
        }
        struct Cand {
            path: PathBuf,
            size: i64,
            created: SystemTime,
            journaled: i64,
        }
        let mut all: Vec<Cand> = Vec::new();
        let mut total: i64 = 0;
        for p in capture_files(dir) {
            let Ok(fi) = std::fs::metadata(&p) else {
                continue;
            };
            let Some(jf) = known.get(&p) else {
                problems.push(format!(
                    "{}: capture-named file the journal never recorded; not counted or pruned",
                    p.file_name().unwrap_or_default().to_string_lossy()
                ));
                continue;
            };
            let mut created = capture_stamp(&p.file_name().unwrap_or_default().to_string_lossy())
                .unwrap_or(std::time::UNIX_EPOCH);
            if jf.first != std::time::UNIX_EPOCH
                && (created == std::time::UNIX_EPOCH || jf.first < created)
            {
                created = jf.first;
            }
            if created == std::time::UNIX_EPOCH {
                problems.push(format!(
                    "{}: no creation time; not pruned",
                    p.file_name().unwrap_or_default().to_string_lossy()
                ));
                continue;
            }
            if fi
                .modified()
                .map(|m| m < created + MTIME_SLACK)
                .unwrap_or(false)
            {
                problems.push(format!(
                    "{}: mtime {} is earlier than its creation {} (backdated)",
                    p.file_name().unwrap_or_default().to_string_lossy(),
                    fi.modified().map(format_rfc3339).unwrap_or_default(),
                    format_rfc3339(created)
                ));
            }
            let jsz = jn.journaled_size(&p).unwrap_or(jf.size);
            all.push(Cand {
                path: p.clone(),
                size: fi.len() as i64,
                created,
                journaled: jsz,
            });
            if self.held.as_ref().is_none_or(|h| !h.is_held(&p)) {
                total += fi.len() as i64;
            }
        }
        all.sort_by(|a, b| {
            unix_secs(a.created)
                .cmp(&unix_secs(b.created))
                .then_with(|| a.path.cmp(&b.path))
        });
        let mut out = Vec::new();
        for c in all {
            if active.contains(&c.path) {
                continue;
            }
            let reason = if self.max_age > Duration::ZERO
                && now.duration_since(c.created).unwrap_or_default() > self.max_age
            {
                format!(
                    "retention: created {:?} ago, older than {:?}",
                    now.duration_since(c.created).unwrap_or_default(),
                    self.max_age
                )
            } else if self.max_bytes > 0 && total > self.max_bytes {
                format!(
                    "retention: captures total {total} bytes, over the {}-byte bound",
                    self.max_bytes
                )
            } else {
                continue;
            };
            let (sha, prefix_sha) = match hash_with_prefix(&c.path, c.journaled) {
                Ok(v) => v,
                Err(e) => {
                    problems.push(format!("cannot hash {}: {e}; not pruned", c.path.display()));
                    continue;
                }
            };
            let mut rm_err: Option<std::io::Error> = None;
            let mut do_del = || {
                jn.prune(&c.path, c.size, &sha, c.journaled, &prefix_sha, &reason);
                rm_err = std::fs::remove_file(&c.path).err();
            };
            if let Some(held) = &self.held {
                let by = held.unless_held(&c.path, &mut do_del);
                if !by.is_empty() {
                    problems.push(format!(
                        "{}: held by {by}; kept past the retention policy",
                        c.path.file_name().unwrap_or_default().to_string_lossy()
                    ));
                    continue;
                }
            } else {
                do_del();
            }
            if let Some(e) = rm_err {
                problems.push(format!("prune {}: {e}", c.path.display()));
                continue;
            }
            total -= c.size;
            out.push(Pruned {
                path: c.path.to_string_lossy().into_owned(),
                size: c.size,
                sha256: sha,
                reason,
            });
        }
        (out, problems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_retention_forms() {
        let r = parse_retention("7d").unwrap();
        assert_eq!(r.max_age, Duration::from_secs(7 * 86_400));
        let r = parse_retention("12h").unwrap();
        assert_eq!(r.max_age, Duration::from_secs(12 * 3600));
        let r = parse_retention("2GB").unwrap();
        assert_eq!(r.max_bytes, 2 << 30);
        let r = parse_retention("500MB").unwrap();
        assert_eq!(r.max_bytes, 500 << 20);
        let r = parse_retention("7d,2GB").unwrap();
        assert_eq!(r.max_age, Duration::from_secs(7 * 86_400));
        assert_eq!(r.max_bytes, 2 << 30);
        assert!(parse_retention("").is_err());
        assert!(parse_retention("0d").is_err());
        assert!(parse_retention("bogus").is_err());
    }

    #[test]
    fn capture_stamp_parses() {
        assert!(capture_stamp("auditd-20260102T150405Z.log").is_some());
        assert!(capture_stamp("auditd-20260102T150405Z-2.log").is_some());
        assert!(capture_stamp("journal-20260102T150405Z.log").is_none());
        assert!(capture_stamp("random.txt").is_none());
    }

    #[test]
    fn prune_without_journal_deletes_nothing() {
        let dir = std::env::temp_dir().join(format!("adfir-ret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("auditd-20200101T000000Z.log"), b"data").unwrap();
        let r = parse_retention("1d").unwrap();
        let mut jn = agentdfir_journal::Journal::open(&dir.join("journal.jsonl")).unwrap();
        let (pruned, problems) = r.prune(
            &dir,
            &HashMap::new(),
            &HashSet::new(),
            &mut jn,
            SystemTime::now(),
        );
        assert!(pruned.is_empty());
        assert_eq!(problems.len(), 1);
        assert!(dir.join("auditd-20200101T000000Z.log").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
