//! Sealed-zone evidence package: content-addressed `raw/` blobs, an
//! append-only `manifest.jsonl`, hash-chained collection / custody logs,
//! and `SHA256SUMS` sealing. Ported from `.reference/internal/casepkg`.
//!
//! Layout (sealed zone):
//!
//! ```text
//! <pkg>/
//! ├── raw/<sha256>[.gz]        content-addressed evidence bytes
//! ├── manifest.jsonl           header + one record per line
//! ├── collection.jsonl         hash-chained collection log
//! ├── chain-of-custody.jsonl   hash-chained custody log
//! ├── case.json                case + operator metadata, per-round summaries
//! ├── seals/SHA256SUMS.<n>     the seal each earlier round was closed with
//! ├── SHA256SUMS               covers the sealed zone exactly, as of latest round
//! └── .lock                    held for a collect→seal cycle (not sealed)
//! ```
//!
//! A package grows in rounds. A second collection appends: records carry
//! their round, both hash chains continue unbroken, and the previous seal
//! is archived rather than discarded. Nothing already written is rewritten.
//!
//! Legacy packages (manifest.json array, uncompressed blobs) stay readable.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use dfir_ai_collector::{collect_file, CollectError};
use dfir_ai_core::{ArtifactMetadata, EvidenceState};
use dfir_ai_hashchain::{append_chain, verify_chain, HashChainError, GENESIS};
use dfir_ai_version::{DFIRAI_FORMAT, VERSION};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const STATUS_OK: &str = "OK";
pub const STATUS_ACCESS_DENIED: &str = "ACCESS_DENIED";
pub const STATUS_SKIPPED_BOUND: &str = "SKIPPED_BOUND_EXCEEDED";
pub const STATUS_SKIPPED_TYPE: &str = "SKIPPED_IRREGULAR_TYPE";
pub const STATUS_SKIPPED_POLICY: &str = "SKIPPED_BY_POLICY";
pub const STATUS_NOT_PRESENT: &str = "NOT_PRESENT";
pub const STATUS_SYMLINK: &str = "SYMLINK_NOT_FOLLOWED";
pub const STATUS_ERROR: &str = "ERROR";

pub const METHOD_FILE_COPY: &str = "file_copy";
pub const METHOD_METADATA_ONLY: &str = "metadata_only";
pub const METHOD_CARRIED_FORWARD: &str = "carried_forward";
pub const METHOD_APPENDED: &str = "file_copy_appended";

pub const TYPE_EXTERNAL_LOG: &str = "external_log";

pub const CODEC_NONE: &str = "none";
pub const CODEC_GZIP: &str = "gzip";

pub const MANIFEST_JSONL: &str = "manifest.jsonl";
pub const MANIFEST_JSON: &str = "manifest.json";
pub const SUMS_FILE: &str = "SHA256SUMS";
pub const SEALS_DIR: &str = "seals";
pub const LOCK_FILE: &str = ".lock";
pub const SIG_FILE_NAME: &str = "SEAL.sig";
pub const PENDING_FILE: &str = ".round-pending.json";
pub const ABORTED_FILE: &str = ".round-aborted.json";
pub const RETIRED_FILE: &str = "retired.json";

pub const COMPRESS_MIN: i64 = 4 << 10;
pub const COMPRESS_SNIFF: usize = 256 << 10;
pub const COMPRESS_RATIO: f64 = 1.15;

pub const SEEK_CACHE_MAX_ARTIFACT: i64 = 32 << 20;
pub const SEEK_CACHE_MAX_TOTAL: i64 = 64 << 20;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum CasePkgError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("collect error: {0}")]
    Collect(#[from] CollectError),
    #[error("hash chain error: {0}")]
    HashChain(#[from] HashChainError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("artifact missing from package: {0}")]
    MissingArtifact(String),
    #[error("artifact hash mismatch for {path}: expected {expected}, found {found}")]
    HashMismatch {
        path: String,
        expected: String,
        found: String,
    },
    #[error("{0}")]
    Message(String),
}

impl CasePkgError {
    fn msg<S: Into<String>>(s: S) -> Self {
        Self::Message(s.into())
    }
}

// ---------------------------------------------------------------------------
// Time helpers (no chrono dependency): RFC3339 from SystemTime.
// ---------------------------------------------------------------------------

fn format_rfc3339(secs: i64, nanos: u32) -> String {
    // Civil-from-days (Howard Hinnant's algorithm).
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let (hh, mm, ss) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    if nanos == 0 {
        format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
    } else {
        let frac = format!("{nanos:09}").trim_end_matches('0').to_string();
        format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{frac}Z")
    }
}

fn now_rfc3339() -> String {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_rfc3339(t.as_secs() as i64, 0)
}

fn now_rfc3339_nano() -> String {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_rfc3339(t.as_secs() as i64, t.subsec_nanos())
}

fn system_time_rfc3339(t: SystemTime) -> String {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => format_rfc3339(d.as_secs() as i64, d.subsec_nanos()),
        Err(_) => String::new(),
    }
}

fn system_time_rfc3339_secs(t: SystemTime) -> String {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => format_rfc3339(d.as_secs() as i64, 0),
        Err(_) => String::new(),
    }
}

fn hostname() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_string())
    }
    #[cfg(not(windows))]
    {
        // HOSTNAME is set by interactive shells, not by non-interactive
        // ssh / service environments. Fall back to the kernel /etc
        // hostname files before giving up on a real name.
        if let Ok(v) = std::env::var("HOSTNAME") {
            if !v.trim().is_empty() {
                return v;
            }
        }
        for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
            if let Ok(contents) = fs::read_to_string(path) {
                let name = contents.trim();
                if !name.is_empty() {
                    return name.to_string();
                }
            }
        }
        "unknown".to_string()
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_encode(&h.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hash_file(path: &Path) -> Result<(String, i64), CasePkgError> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut n: i64 = 0;
    loop {
        let read = f.read(&mut buf)?;
        if read == 0 {
            break;
        }
        h.update(&buf[..read]);
        n += read as i64;
    }
    Ok((hex_encode(&h.finalize()), n))
}

fn write_line<W: Write>(w: &mut W, v: &impl Serialize) -> Result<(), CasePkgError> {
    let mut data = serde_json::to_string(v)?;
    data.push('\n');
    w.write_all(data.as_bytes())?;
    Ok(())
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<(), CasePkgError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".tmp-{name}-{}", tmp_counter()));
    let mut f = File::create(&tmp)?;
    f.write_all(data)?;
    f.flush()?;
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn tmp_counter() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chunk {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub codec: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stored_sha256: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub stored_size: i64,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub round: i32,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    #[serde(default)]
    pub artifact_id: String,
    #[serde(default)]
    pub source_path: String,
    #[serde(default)]
    pub logical_path: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub collector_rule: String,
    #[serde(default)]
    pub artifact_type: String,
    #[serde(default)]
    pub sensitivity: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub mtime_utc: String,
    #[serde(default, rename = "collection_timestamp_utc")]
    pub collected_utc: String,
    #[serde(default, rename = "collection_method")]
    pub method: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub symlink_target: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub file_was_growing: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub codec: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stored_sha256: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub stored_size: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunks: Vec<Chunk>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub round: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub acquired_in_round: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ctime_utc: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub inode: u64,
    #[serde(
        default,
        skip_serializing_if = "is_false",
        rename = "mtime_before_ctime"
    )]
    pub time_skew: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(default)]
    pub dfirai_version: String,
    #[serde(default)]
    pub case_id: String,
    #[serde(default)]
    pub created_utc: String,
    #[serde(default)]
    pub collector_name: String,
    #[serde(default)]
    pub collector_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub collector_binary_sha256: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<ArtifactRecord>,
    #[serde(skip)]
    pub retired: HashMap<String, i32>,
}

impl Manifest {
    pub fn new() -> Self {
        Self::default()
    }

    /// Retire records the current policy would skip. Returns how many
    /// records newly left the scan set.
    pub fn retire_excluded(&mut self) -> usize {
        let mut n = 0;
        for a in &self.artifacts {
            if a.status != STATUS_OK || !excluded_by_policy(&a.source_path) {
                continue;
            }
            match self.retired.get(&a.source_path) {
                Some(&r) if a.round <= r => {}
                _ => {
                    self.retired.insert(a.source_path.clone(), a.round);
                    n += 1;
                }
            }
        }
        n
    }

    pub fn is_retired(&self, a: &ArtifactRecord) -> bool {
        self.retired
            .get(&a.source_path)
            .is_some_and(|&r| a.round <= r)
    }

    /// One record per collected source: the newest round's view, in the
    /// order each source first appeared.
    pub fn current(&self) -> Vec<ArtifactRecord> {
        let mut pos: HashMap<String, usize> = HashMap::new();
        let mut out: Vec<ArtifactRecord> = Vec::new();
        for a in &self.artifacts {
            if self.is_retired(a) {
                continue;
            }
            let key = if !a.source_path.is_empty() {
                a.source_path.clone()
            } else {
                format!("{}\0{}", a.product, a.logical_path)
            };
            if let Some(&i) = pos.get(&key) {
                out[i] = a.clone();
            } else {
                pos.insert(key, out.len());
                out.push(a.clone());
            }
        }
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Round {
    #[serde(default)]
    pub round: i32,
    #[serde(default)]
    pub started_utc: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub completed_utc: String,
    #[serde(default)]
    pub collector_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collection_args: Vec<String>,
    #[serde(default)]
    pub artifacts_ok: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub artifacts_carried_forward: i32,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub artifacts_not_acquired: i32,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub stored_bytes: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prev_seal_sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prior_integrity: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prior_integrity_problems: Vec<String>,
}

fn default_format_version() -> String {
    dfir_ai_version::DFIRAI_FORMAT.to_string()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseInfo {
    #[serde(default)]
    pub case_id: String,
    #[serde(default = "default_format_version")]
    pub format_version: String,
    #[serde(default)]
    pub created_utc: String,
    #[serde(default)]
    pub operator_os_user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operator_asserted: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub authorization_reference: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub local_time: String,
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub utc_offset_seconds: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collection_args: Vec<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub notes: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rounds: Vec<Round>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyResult {
    #[serde(default)]
    pub files_checked: i32,
    #[serde(default)]
    pub collection_recs: i32,
    #[serde(default)]
    pub custody_recs: i32,
    #[serde(default)]
    pub artifacts_ok: i32,
    #[serde(default)]
    pub artifacts_failed: i32,
    #[serde(default)]
    pub not_present: i32,
    #[serde(default)]
    pub carried: i32,
    #[serde(default)]
    pub rounds: i32,
    #[serde(default)]
    pub depth: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

impl VerifyResult {
    pub fn is_clean(&self) -> bool {
        self.problems.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoundStats {
    pub ok: i32,
    pub carried: i32,
    pub failed: i32,
    pub stored_bytes: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortedRound {
    #[serde(default)]
    pub round: i32,
    #[serde(default)]
    pub started_utc: String,
    #[serde(default)]
    pub discarded_blobs: i32,
    #[serde(default)]
    pub discarded_bytes: i64,
    #[serde(default)]
    pub how: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PendingRound {
    #[serde(default)]
    round: i32,
    #[serde(default)]
    started_utc: String,
    #[serde(default)]
    lengths: HashMap<String, i64>,
    #[serde(default)]
    case_json: Vec<u8>,
    #[serde(default)]
    sums_sha256: String,
}

// Legacy simple-API types (kept for create_package / add_artifact /
// verify_package compatibility with crates/cli and crates/verify).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestRecord {
    pub id: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub source: String,
    pub collected_at: String,
    pub prev_chain_hash: Option<String>,
    pub state: EvidenceState,
    pub dedup_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionRecord {
    pub artifact_id: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub source: String,
    pub collected_at: String,
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// Whether the default collection policy would skip `path`: third-party
/// dependency trees and git object storage, wherever they sit.
pub fn excluded_by_policy(path: &str) -> bool {
    let p = path.replace('\\', "/");
    if p.split('/').any(|seg| seg == "node_modules") {
        return true;
    }
    for suffix in ["/.git/objects", "/.git/lfs", "/.git/modules"] {
        if p.ends_with(suffix) || p.contains(&format!("{suffix}/")) {
            return true;
        }
    }
    false
}

pub fn write_retired(pkg_dir: &Path, m: &Manifest) -> Result<(), CasePkgError> {
    let dir = pkg_dir.join("normalized");
    fs::create_dir_all(&dir)?;
    let data = serde_json::to_string(&m.retired)?;
    fs::write(dir.join(RETIRED_FILE), data)?;
    Ok(())
}

fn read_retired(pkg_dir: &Path, m: &mut Manifest) {
    if let Ok(data) = fs::read(pkg_dir.join("normalized").join(RETIRED_FILE)) {
        if let Ok(r) = serde_json::from_slice::<HashMap<String, i32>>(&data) {
            m.retired = r;
        }
    }
}

// ---------------------------------------------------------------------------
// Platform identity (stat signature / carry-forward)
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
struct StatSig {
    inode: u64,
    dev: u64,
    ctime: SystemTime,
}

#[cfg(unix)]
fn stat_signature(md: &fs::Metadata) -> Option<StatSig> {
    use std::os::unix::fs::MetadataExt;
    let ctime =
        UNIX_EPOCH + std::time::Duration::new(md.ctime().max(0) as u64, md.ctime_nsec() as u32);
    Some(StatSig {
        inode: md.ino(),
        dev: md.dev(),
        ctime,
    })
}

#[cfg(unix)]
pub fn supports_carry_forward() -> bool {
    true
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(0o400_000) // O_NOFOLLOW
        .open(path)
}

#[cfg(unix)]
fn same_file(before: &fs::Metadata, opened: &fs::Metadata) -> bool {
    match (stat_signature(before), stat_signature(opened)) {
        (Some(a), Some(b)) => a.inode == b.inode && a.dev == b.dev,
        _ => before.len() == opened.len() && before.modified().ok() == opened.modified().ok(),
    }
}

#[cfg(windows)]
#[allow(dead_code)]
fn stat_signature(_md: &fs::Metadata) -> Option<()> {
    None
}

#[cfg(windows)]
pub fn supports_carry_forward() -> bool {
    false
}

#[cfg(windows)]
fn open_no_follow(path: &Path) -> io::Result<File> {
    File::open(path)
}

#[cfg(windows)]
fn same_file(before: &fs::Metadata, opened: &fs::Metadata) -> bool {
    before.len() == opened.len() && before.modified().ok() == opened.modified().ok()
}

#[cfg(not(any(unix, windows)))]
fn stat_signature(_md: &fs::Metadata) -> Option<()> {
    None
}

#[cfg(not(any(unix, windows)))]
pub fn supports_carry_forward() -> bool {
    false
}

#[cfg(not(any(unix, windows)))]
fn open_no_follow(path: &Path) -> io::Result<File> {
    File::open(path)
}

#[cfg(not(any(unix, windows)))]
fn same_file(before: &fs::Metadata, opened: &fs::Metadata) -> bool {
    before.len() == opened.len() && before.modified().ok() == opened.modified().ok()
}

fn process_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    #[cfg(unix)]
    {
        // /proc exists on Linux; on other unixes fall back to "alive"
        // (never steal a lock we cannot prove stale).
        let p = Path::new("/proc").join(pid.to_string());
        if p.exists() {
            return true;
        }
        Path::new("/proc").exists()
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

// ---------------------------------------------------------------------------
// Lock
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LockInfo {
    pid: i32,
    host: String,
    started_at: String,
}

struct LockHandle {
    path: PathBuf,
    released: bool,
}

impl LockHandle {
    fn release(&mut self) {
        if !self.released {
            self.released = true;
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn acquire_lock(dir: &Path) -> Result<LockHandle, CasePkgError> {
    let path = dir.join(LOCK_FILE);
    let info = LockInfo {
        pid: std::process::id() as i32,
        host: hostname(),
        started_at: now_rfc3339(),
    };
    let mut data = serde_json::to_string(&info)?;
    data.push('\n');
    for _ in 0..2 {
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(data.as_bytes()) {
                    let _ = fs::remove_file(&path);
                    return Err(e.into());
                }
                if let Err(e) = f.flush() {
                    let _ = fs::remove_file(&path);
                    return Err(e.into());
                }
                return Ok(LockHandle {
                    path,
                    released: false,
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(CasePkgError::msg(format!("lock package: {e}"))),
        }
        let held: LockInfo = serde_json::from_slice(&fs::read(&path)?)?;
        if held.host == hostname() && !process_alive(held.pid) {
            fs::remove_file(&path)?;
            continue;
        }
        return Err(CasePkgError::msg(format!(
            "package is in use by {} pid {} (since {}); finish or stop that run first",
            held.host, held.pid, held.started_at
        )));
    }
    Err(CasePkgError::msg(format!(
        "could not acquire package lock at {}",
        path.display()
    )))
}

// ---------------------------------------------------------------------------
// Hash-chain writer (collection.jsonl / chain-of-custody.jsonl)
// ---------------------------------------------------------------------------

struct ChainWriter {
    prev: String,
    file: File,
}

impl ChainWriter {
    fn new(path: PathBuf) -> Result<Self, CasePkgError> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        Ok(Self {
            prev: GENESIS.to_string(),
            file,
        })
    }

    fn appender(path: PathBuf) -> Result<Self, CasePkgError> {
        let state = verify_chain(&path)?;
        let file = OpenOptions::new().append(true).create(true).open(&path)?;
        Ok(Self {
            prev: state.last_hash,
            file,
        })
    }

    fn append(&mut self, mut value: Value) -> Result<(), CasePkgError> {
        let obj = value
            .as_object_mut()
            .ok_or_else(|| CasePkgError::msg("chain record is not a JSON object"))?;
        obj.insert("prev".to_string(), Value::String(self.prev.clone()));
        let line = serde_json::to_string(&value)?;
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.prev = sha256_hex(line.as_bytes());
        Ok(())
    }

    fn close(&mut self) {
        let _ = self.file.flush();
    }
}

// ---------------------------------------------------------------------------
// Blob helpers
// ---------------------------------------------------------------------------

pub fn blob_name(id: &str, codec: &str) -> String {
    if codec == CODEC_GZIP {
        format!("{id}.gz")
    } else {
        id.to_string()
    }
}

fn stored_units(rec: &ArtifactRecord) -> Vec<String> {
    if rec.status != STATUS_OK || rec.artifact_id.is_empty() {
        return Vec::new();
    }
    if rec.chunks.is_empty() {
        vec![blob_name(&rec.artifact_id, &rec.codec)]
    } else {
        rec.chunks
            .iter()
            .map(|c| blob_name(&c.id, &c.codec))
            .collect()
    }
}

fn chunks_of(rec: &ArtifactRecord) -> Vec<Chunk> {
    if !rec.chunks.is_empty() {
        return rec.chunks.clone();
    }
    vec![Chunk {
        id: rec.artifact_id.clone(),
        size: rec.size,
        codec: rec.codec.clone(),
        stored_sha256: rec.stored_sha256.clone(),
        stored_size: rec.stored_size,
        round: rec.round,
    }]
}

fn worth_compressing(sample: &[u8]) -> bool {
    if sample.len() < COMPRESS_MIN as usize {
        return false;
    }
    let mut out = Vec::new();
    {
        let mut e = GzEncoder::new(&mut out, Compression::default());
        if e.write_all(sample).is_err() || e.finish().is_err() {
            return false;
        }
    }
    !out.is_empty() && sample.len() as f64 / out.len() as f64 >= COMPRESS_RATIO
}

struct StoredWriter {
    file: File,
    hasher: Sha256,
    count: i64,
}

impl Write for StoredWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.count += n as i64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[derive(Debug, Clone)]
struct BlobResult {
    tmp: PathBuf,
    plain_sha: String,
    plain_size: i64,
    stored_sha: String,
    stored_size: i64,
    codec: String,
}

fn status_for_err(e: &io::Error) -> &'static str {
    if e.kind() == io::ErrorKind::PermissionDenied {
        STATUS_ACCESS_DENIED
    } else {
        STATUS_ERROR
    }
}

fn mode_string(md: &fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        format!("{:o}", md.mode())
    }
    #[cfg(not(unix))]
    {
        let _ = md;
        String::new()
    }
}

// ---------------------------------------------------------------------------
// Pending
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Pending {
    rec: ArtifactRecord,
    blob: Option<BlobResult>,
    commit_id: String,
    carried: bool,
}

impl Pending {
    pub fn record(&self) -> ArtifactRecord {
        self.rec.clone()
    }
    pub fn carried(&self) -> bool {
        self.carried
    }
    pub fn discard(&self) {
        if let Some(blob) = &self.blob {
            let _ = fs::remove_file(&blob.tmp);
        }
    }
}

// ---------------------------------------------------------------------------
// Sharer
// ---------------------------------------------------------------------------

pub trait Sharer {
    /// Place the already-written stored bytes at `dst`, reusing the shared
    /// copy when one exists. Returns true when the shared copy was used.
    fn link(&self, stored_sha: &str, dst: &Path) -> Result<bool, CasePkgError>;
    /// Offer a freshly written blob to the shared store.
    fn adopt(&self, stored_sha: &str, src: &Path) -> Result<(), CasePkgError>;
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

pub struct Builder {
    dir: PathBuf,
    shared: Option<Box<dyn Sharer>>,
    no_codec: bool,
    signer: String,
    prior_integrity: String,
    prior_problems: Vec<String>,
    manifest: Manifest,
    case_info: CaseInfo,
    coll: Option<ChainWriter>,
    custody: Option<ChainWriter>,
    mf: Option<File>,
    lock: Option<LockHandle>,
    sealed: bool,
    pending: bool,
    created: bool,
    round: i32,
    started: SystemTime,
    sums: HashMap<String, String>,
    prev: HashMap<String, ArtifactRecord>,
    stats: RoundStats,
}

impl Builder {
    pub fn new(dir: &Path, case_id: &str, mut info: CaseInfo) -> Result<Self, CasePkgError> {
        fs::create_dir(dir)?;
        fs::create_dir(dir.join("raw"))?;
        let host = hostname();
        let now = SystemTime::now();
        if info.format_version.is_empty() {
            info.format_version = default_format_version();
        }
        info.case_id = case_id.to_string();
        info.created_utc = now_rfc3339();
        info.host = host.clone();
        info.os = std::env::consts::OS.to_string();
        info.local_time = now_rfc3339();
        info.timezone = "UTC".to_string();
        info.utc_offset_seconds = 0;

        let mut b = Self {
            dir: dir.to_path_buf(),
            shared: None,
            no_codec: false,
            signer: String::new(),
            prior_integrity: String::new(),
            prior_problems: Vec::new(),
            manifest: Manifest {
                dfirai_version: DFIRAI_FORMAT.to_string(),
                case_id: case_id.to_string(),
                created_utc: info.created_utc.clone(),
                collector_name: "dfir-ai".to_string(),
                collector_version: VERSION.to_string(),
                collector_binary_sha256: self_hash(),
                host: host.clone(),
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                ..Default::default()
            },
            case_info: info,
            coll: None,
            custody: None,
            mf: None,
            lock: None,
            sealed: false,
            pending: false,
            created: true,
            round: 1,
            started: now,
            sums: HashMap::new(),
            prev: HashMap::new(),
            stats: RoundStats::default(),
        };
        b.lock = Some(acquire_lock(dir)?);
        let fail = |b: &mut Self, e: CasePkgError| -> Result<Self, CasePkgError> {
            b.close();
            Err(e)
        };
        b.coll = Some(match ChainWriter::new(dir.join("collection.jsonl")) {
            Ok(w) => w,
            Err(e) => return fail(&mut b, e),
        });
        b.custody = Some(match ChainWriter::new(dir.join("chain-of-custody.jsonl")) {
            Ok(w) => w,
            Err(e) => return fail(&mut b, e),
        });
        let mf = match OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(dir.join(MANIFEST_JSONL))
        {
            Ok(f) => f,
            Err(e) => return fail(&mut b, e.into()),
        };
        b.mf = Some(mf);
        let header = Manifest {
            artifacts: Vec::new(),
            ..b.manifest.clone()
        };
        if let Err(e) = b.write_manifest_line(&header) {
            return fail(&mut b, e);
        }
        if let Err(e) = b.start_round() {
            return fail(&mut b, e);
        }
        Ok(b)
    }

    pub fn reopen(dir: &Path, info: CaseInfo) -> Result<Self, CasePkgError> {
        Self::reopen_checked(dir, info, None)
    }

    pub fn reopen_checked(
        dir: &Path,
        info: CaseInfo,
        check: Option<&mut dyn FnMut()>,
    ) -> Result<Self, CasePkgError> {
        let mut lock = acquire_lock(dir)?;
        let aborted = match rollback_pending(dir, "crashed") {
            Ok(a) => a,
            Err(e) => {
                lock.release();
                return Err(e);
            }
        };
        note_aborted(dir, aborted.as_ref());
        if let Some(check) = check {
            check();
        }
        let man = match read_manifest(dir) {
            Ok(m) => m,
            Err(e) => {
                lock.release();
                return Err(CasePkgError::msg(format!("reopen {}: {e}", dir.display())));
            }
        };
        let prev_case = match read_case_info(dir) {
            Ok(c) => c,
            Err(e) => {
                lock.release();
                return Err(CasePkgError::msg(format!("reopen {}: {e}", dir.display())));
            }
        };
        let mut merged = prev_case;
        if !info.operator_asserted.is_empty() {
            merged.operator_asserted = info.operator_asserted;
        }
        if !info.authorization_reference.is_empty() {
            merged.authorization_reference = info.authorization_reference;
        }
        if !info.collection_args.is_empty() {
            merged.collection_args = info.collection_args;
        }
        for (k, v) in info.notes {
            merged.notes.insert(k, v);
        }

        let mut round: i32 = 1;
        for r in &merged.rounds {
            if r.round >= round {
                round = r.round + 1;
            }
        }
        if merged.rounds.is_empty() {
            merged.rounds = vec![Round {
                round: 1,
                started_utc: merged.created_utc.clone(),
                completed_utc: merged.created_utc.clone(),
                collector_version: man.collector_version.clone(),
                artifacts_ok: count_ok(&man),
                ..Default::default()
            }];
            round = 2;
        }

        let mut b = Self {
            dir: dir.to_path_buf(),
            shared: None,
            no_codec: false,
            signer: String::new(),
            prior_integrity: String::new(),
            prior_problems: Vec::new(),
            manifest: man.clone(),
            case_info: merged,
            coll: None,
            custody: None,
            mf: None,
            lock: Some(lock),
            sealed: false,
            pending: false,
            created: false,
            round,
            started: SystemTime::now(),
            sums: HashMap::new(),
            prev: HashMap::new(),
            stats: RoundStats::default(),
        };
        b.manifest.collector_version = VERSION.to_string();
        b.manifest.collector_binary_sha256 = self_hash();
        if let Ok(sums) = read_sums(&dir.join(SUMS_FILE)) {
            for (rel, h) in sums {
                if let Some(name) = rel.strip_prefix("raw/") {
                    b.sums.insert(name.to_string(), h);
                }
            }
        }
        for a in &man.artifacts {
            if !a.source_path.is_empty() && a.status == STATUS_OK {
                b.prev.insert(a.source_path.clone(), a.clone());
            }
        }
        let fail = |b: &mut Self, e: CasePkgError| -> Result<Self, CasePkgError> {
            b.close();
            Err(e)
        };
        if let Err(e) = begin_pending(dir, round) {
            return fail(
                &mut b,
                CasePkgError::msg(format!("record the sealed state: {e}")),
            );
        }
        b.pending = true;
        b.coll = Some(match ChainWriter::appender(dir.join("collection.jsonl")) {
            Ok(w) => w,
            Err(e) => return fail(&mut b, CasePkgError::msg(format!("collection log: {e}"))),
        });
        b.custody = Some(
            match ChainWriter::appender(dir.join("chain-of-custody.jsonl")) {
                Ok(w) => w,
                Err(e) => return fail(&mut b, CasePkgError::msg(format!("custody log: {e}"))),
            },
        );
        match open_manifest_for_append(dir, &man) {
            Ok(f) => b.mf = Some(f),
            Err(e) => return fail(&mut b, e),
        }
        if let Err(e) = b.start_round() {
            return fail(&mut b, e);
        }
        for a in take_aborted(dir) {
            let ev = json!({
                "event": "round_aborted",
                "case_id": b.manifest.case_id,
                "round": a.round,
                "started_utc": a.started_utc,
                "how": a.how,
                "discarded_blobs": a.discarded_blobs,
                "discarded_bytes": a.discarded_bytes,
            });
            if let Some(custody) = b.custody.as_mut() {
                if let Err(e) = custody.append(ev) {
                    return fail(&mut b, e);
                }
            }
        }
        Ok(b)
    }

    pub fn round(&self) -> i32 {
        self.round
    }
    pub fn case_id(&self) -> String {
        self.manifest.case_id.clone()
    }
    pub fn stats(&self) -> RoundStats {
        self.stats.clone()
    }

    fn write_manifest_line(&mut self, v: &impl Serialize) -> Result<(), CasePkgError> {
        let f = self
            .mf
            .as_mut()
            .ok_or_else(|| CasePkgError::msg("manifest not open"))?;
        write_line(f, v)
    }

    fn start_round(&mut self) -> Result<(), CasePkgError> {
        let ev = json!({
            "event": "acquisition_started",
            "case_id": self.manifest.case_id,
            "round": self.round,
            "operator_os_user": self.case_info.operator_os_user,
            "operator_asserted": self.case_info.operator_asserted,
            "authorization_reference": self.case_info.authorization_reference,
            "host": self.manifest.host,
            "collector_version": VERSION,
            "collector_binary_sha256": self.manifest.collector_binary_sha256,
        });
        self.custody
            .as_mut()
            .ok_or_else(|| CasePkgError::msg("custody log not open"))?
            .append(ev)
    }

    fn record(&mut self, rec: ArtifactRecord) -> Result<(), CasePkgError> {
        self.manifest.artifacts.push(rec.clone());
        self.write_manifest_line(&rec)?;
        let ev = json!({
            "event": "artifact",
            "status": rec.status,
            "artifact_id": rec.artifact_id,
            "source_path": rec.source_path,
            "size": rec.size,
            "rule": rec.collector_rule,
            "round": rec.round,
            "method": rec.method,
            "error": rec.error,
        });
        self.coll
            .as_mut()
            .ok_or_else(|| CasePkgError::msg("collection log not open"))?
            .append(ev)
    }

    pub fn log(&mut self, event: &str, fields: Map<String, Value>) -> Result<(), CasePkgError> {
        let mut m = Map::new();
        m.insert("event".into(), Value::String(event.to_string()));
        m.insert("round".into(), json!(self.round));
        for (k, v) in fields {
            m.insert(k, v);
        }
        self.coll
            .as_mut()
            .ok_or_else(|| CasePkgError::msg("collection log not open"))?
            .append(Value::Object(m))
    }

    pub fn prepare_record(&self, mut rec: ArtifactRecord) -> Pending {
        if rec.collected_utc.is_empty() {
            rec.collected_utc = now_rfc3339_nano();
        }
        if rec.method.is_empty() {
            rec.method = METHOD_METADATA_ONLY.to_string();
        }
        if rec.round == 0 {
            rec.round = self.round;
        }
        Pending {
            rec,
            blob: None,
            commit_id: String::new(),
            carried: false,
        }
    }

    pub fn prepare_carry_forward(&self, prev: ArtifactRecord, rec: ArtifactRecord) -> Pending {
        Pending {
            rec: self.carry_record(prev, rec),
            blob: None,
            commit_id: String::new(),
            carried: true,
        }
    }

    pub fn carry_forward(
        &mut self,
        prev: ArtifactRecord,
        rec: ArtifactRecord,
    ) -> Result<(), CasePkgError> {
        self.stats.carried += 1;
        self.record(self.carry_record(prev, rec))
    }

    fn carry_record(&self, prev: ArtifactRecord, mut rec: ArtifactRecord) -> ArtifactRecord {
        rec.artifact_id = prev.artifact_id.clone();
        rec.size = prev.size;
        rec.codec = prev.codec.clone();
        rec.stored_sha256 = prev.stored_sha256.clone();
        rec.stored_size = prev.stored_size;
        rec.chunks = prev.chunks.clone();
        rec.inode = prev.inode;
        rec.ctime_utc = prev.ctime_utc.clone();
        rec.status = STATUS_OK.to_string();
        rec.method = METHOD_CARRIED_FORWARD.to_string();
        rec.collected_utc = now_rfc3339_nano();
        rec.round = self.round;
        rec.acquired_in_round = prev.acquired_in_round;
        if rec.acquired_in_round == 0 {
            rec.acquired_in_round = prev.round;
        }
        if rec.acquired_in_round == 0 {
            rec.acquired_in_round = 1;
        }
        rec
    }

    pub fn unchanged(&self, src_path: &Path, info: &fs::Metadata) -> Option<ArtifactRecord> {
        let prev = self.prev.get(&src_path.display().to_string())?;
        if prev.status != STATUS_OK || prev.artifact_id.is_empty() {
            return None;
        }
        if prev.size != info.len() as i64 {
            return None;
        }
        #[cfg(unix)]
        {
            let sig = stat_signature(info)?;
            if prev.inode == 0 || prev.ctime_utc.is_empty() {
                return None;
            }
            if sig.inode != prev.inode || system_time_rfc3339_secs(sig.ctime) != prev.ctime_utc {
                return None;
            }
            for name in stored_units(prev) {
                let st = fs::metadata(self.dir.join("raw").join(&name)).ok()?;
                if let Some(want) = self.stored_size_of(prev, &name) {
                    if want > 0 && st.len() as i64 != want {
                        return None;
                    }
                }
            }
            Some(prev.clone())
        }
        #[cfg(not(unix))]
        {
            let _ = prev;
            None
        }
    }

    #[cfg(unix)]
    fn stored_size_of(&self, rec: &ArtifactRecord, name: &str) -> Option<i64> {
        if rec.chunks.is_empty() {
            if blob_name(&rec.artifact_id, &rec.codec) == name {
                return Some(rec.stored_size);
            }
            return None;
        }
        rec.chunks
            .iter()
            .find(|c| blob_name(&c.id, &c.codec) == name)
            .map(|c| c.stored_size)
    }

    pub fn ingest_file(
        &mut self,
        src_path: &Path,
        rec: ArtifactRecord,
    ) -> Result<(), CasePkgError> {
        let p = self.prepare_file(src_path, rec)?;
        self.commit_pending(p)
    }

    pub fn prepare_file(
        &self,
        src_path: &Path,
        mut rec: ArtifactRecord,
    ) -> Result<Pending, CasePkgError> {
        rec.collected_utc = now_rfc3339_nano();
        rec.method = METHOD_FILE_COPY.to_string();
        rec.round = self.round;
        rec.acquired_in_round = self.round;

        let before = match fs::symlink_metadata(src_path) {
            Ok(m) => m,
            Err(e) => {
                rec.status = status_for_err(&e).to_string();
                rec.error = e.to_string();
                return Ok(Pending {
                    rec,
                    blob: None,
                    commit_id: String::new(),
                    carried: false,
                });
            }
        };
        rec.size = before.len() as i64;
        rec.mode = mode_string(&before);
        if let Ok(t) = before.modified() {
            rec.mtime_utc = system_time_rfc3339(t);
        }

        let mut f = match open_no_follow(src_path) {
            Ok(f) => f,
            Err(e) => {
                rec.status = status_for_err(&e).to_string();
                rec.error = e.to_string();
                return Ok(Pending {
                    rec,
                    blob: None,
                    commit_id: String::new(),
                    carried: false,
                });
            }
        };
        let opened = match f.metadata() {
            Ok(m) => m,
            Err(e) => {
                rec.status = STATUS_ERROR.to_string();
                rec.error = e.to_string();
                return Ok(Pending {
                    rec,
                    blob: None,
                    commit_id: String::new(),
                    carried: false,
                });
            }
        };
        if !same_file(&before, &opened) {
            rec.status = STATUS_ERROR.to_string();
            rec.error =
                "source changed identity between lstat and open (symlink race): not ingested"
                    .to_string();
            return Ok(Pending {
                rec,
                blob: None,
                commit_id: String::new(),
                carried: false,
            });
        }
        #[cfg(unix)]
        if let Some(sig) = stat_signature(&opened) {
            use std::time::Duration;
            rec.inode = sig.inode;
            rec.ctime_utc = system_time_rfc3339_secs(sig.ctime);
            if let Ok(mt) = before.modified() {
                rec.time_skew = mt > sig.ctime + Duration::from_secs(1);
            }
        }

        // Append detection: file only grew since an earlier round.
        if let Some(prev) = self.prev.get(&src_path.display().to_string()) {
            if prev.status == STATUS_OK && prev.size > 0 && prev.size < before.len() as i64 {
                if let Some(p) = self.prepare_appended(&mut f, prev, rec.clone(), &before)? {
                    return Ok(p);
                }
                if let Err(e) = f.seek(SeekFrom::Start(0)) {
                    rec.status = STATUS_ERROR.to_string();
                    rec.error = e.to_string();
                    return Ok(Pending {
                        rec,
                        blob: None,
                        commit_id: String::new(),
                        carried: false,
                    });
                }
            }
        }

        let res = match self.write_blob(
            &mut std::io::Read::by_ref(&mut f).take(before.len()),
            before.len() as i64,
        ) {
            Ok(r) => r,
            Err(e) => {
                rec.status = STATUS_ERROR.to_string();
                rec.error = e.to_string();
                return Ok(Pending {
                    rec,
                    blob: None,
                    commit_id: String::new(),
                    carried: false,
                });
            }
        };
        rec.size = res.plain_size;
        rec.artifact_id = res.plain_sha.clone();
        rec.codec = res.codec.clone();
        rec.stored_sha256 = res.stored_sha.clone();
        rec.stored_size = res.stored_size;
        if let Ok(after) = fs::symlink_metadata(src_path) {
            if after.len() != before.len() || after.modified().ok() != before.modified().ok() {
                rec.file_was_growing = true;
            }
        }
        rec.status = STATUS_OK.to_string();
        let commit_id = rec.artifact_id.clone();
        Ok(Pending {
            rec,
            blob: Some(res.clone()),
            commit_id,
            carried: false,
        })
    }

    fn prepare_appended(
        &self,
        f: &mut File,
        prev: &ArtifactRecord,
        mut rec: ArtifactRecord,
        info: &fs::Metadata,
    ) -> Result<Option<Pending>, CasePkgError> {
        // Hash the prefix; if it does not match the previous artifact_id,
        // the file was rewritten, not appended.
        let mut h = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut remaining = prev.size;
        while remaining > 0 {
            let want = remaining.min(buf.len() as i64) as usize;
            let n = f.read(&mut buf[..want])?;
            if n == 0 {
                return Ok(None); // short read: fall back to whole-file copy
            }
            h.update(&buf[..n]);
            remaining -= n as i64;
        }
        if hex_encode(&h.finalize()) != prev.artifact_id {
            return Ok(None);
        }
        let tail_len = info.len() as i64 - prev.size;
        f.seek(SeekFrom::Start(prev.size as u64))?;
        let res = self.write_blob(
            &mut std::io::Read::by_ref(&mut *f).take(tail_len as u64),
            tail_len,
        )?;
        // Full hash = prefix hash + tail plaintext.
        let mut full = Sha256::new();
        let mut remaining = prev.size;
        f.seek(SeekFrom::Start(0))?;
        while remaining > 0 {
            let want = remaining.min(buf.len() as i64) as usize;
            let n = f.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            full.update(&buf[..n]);
            remaining -= n as i64;
        }
        let mut tf = match File::open(&res.tmp) {
            Ok(t) => t,
            Err(e) => {
                let _ = fs::remove_file(&res.tmp);
                return Err(e.into());
            }
        };
        if res.codec == CODEC_GZIP {
            let mut dec = GzDecoder::new(&mut tf);
            loop {
                let n = dec.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                full.update(&buf[..n]);
            }
        } else {
            loop {
                let n = tf.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                full.update(&buf[..n]);
            }
        }
        rec.artifact_id = hex_encode(&full.finalize());
        rec.size = info.len() as i64;
        rec.method = METHOD_APPENDED.to_string();
        rec.codec = String::new();
        rec.stored_sha256 = String::new();
        rec.stored_size = 0;
        let mut chunks = chunks_of(prev);
        chunks.push(Chunk {
            id: res.plain_sha.clone(),
            size: res.plain_size,
            codec: res.codec.clone(),
            stored_sha256: res.stored_sha.clone(),
            stored_size: res.stored_size,
            round: self.round,
        });
        rec.chunks = chunks;
        rec.status = STATUS_OK.to_string();
        Ok(Some(Pending {
            rec,
            blob: Some(res.clone()),
            commit_id: res.plain_sha.clone(),
            carried: false,
        }))
    }

    pub fn commit_pending(&mut self, p: Pending) -> Result<(), CasePkgError> {
        if let Some(blob) = &p.blob {
            self.commit_blob(blob, &p.commit_id)?;
        }
        if p.carried {
            self.stats.carried += 1;
        } else if p.rec.status == STATUS_OK {
            self.stats.ok += 1;
        } else if matches!(
            p.rec.status.as_str(),
            STATUS_NOT_PRESENT
                | STATUS_SKIPPED_POLICY
                | STATUS_SKIPPED_BOUND
                | STATUS_SKIPPED_TYPE
                | STATUS_SYMLINK
        ) {
            // Recorded outcomes, not acquisition failures.
        } else {
            self.stats.failed += 1;
        }
        self.record(p.rec)
    }

    fn write_blob(&self, src: &mut dyn Read, size: i64) -> Result<BlobResult, CasePkgError> {
        let tmp =
            self.dir
                .join("raw")
                .join(format!(".tmp-{}-{}", std::process::id(), tmp_counter()));
        let file = File::create(&tmp)?;
        let mut codec = CODEC_NONE.to_string();
        let mut head: Vec<u8> = Vec::new();
        if size > COMPRESS_MIN && !self.no_codec {
            let mut buf = vec![0u8; COMPRESS_SNIFF];
            let mut filled = 0usize;
            while filled < buf.len() {
                match src.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        drop(file);
                        let _ = fs::remove_file(&tmp);
                        return Err(e.into());
                    }
                }
            }
            head = buf[..filled].to_vec();
            if worth_compressing(&head) {
                codec = CODEC_GZIP.to_string();
            }
        }
        let mut plain = Sha256::new();
        let mut stored = StoredWriter {
            file,
            hasher: Sha256::new(),
            count: 0,
        };
        let mut chain: Box<dyn Read> = Box::new(io::Cursor::new(head).chain(src));
        let mut buf = [0u8; 64 * 1024];
        let mut plain_size: i64 = 0;
        if codec == CODEC_GZIP {
            let mut enc = GzEncoder::new(&mut stored, Compression::default());
            loop {
                let n = chain.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                plain.update(&buf[..n]);
                plain_size += n as i64;
                enc.write_all(&buf[..n])?;
            }
            enc.finish()?;
        } else {
            loop {
                let n = chain.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                plain.update(&buf[..n]);
                plain_size += n as i64;
                stored.write_all(&buf[..n])?;
            }
        }
        stored.flush()?;
        let stored_sha = hex_encode(&stored.hasher.finalize());
        let stored_size = stored.count;
        Ok(BlobResult {
            tmp,
            plain_sha: hex_encode(&plain.finalize()),
            plain_size,
            stored_sha,
            stored_size,
            codec,
        })
    }

    fn commit_blob(&mut self, res: &BlobResult, id: &str) -> Result<(), CasePkgError> {
        let name = blob_name(id, &res.codec);
        let dst = self.dir.join("raw").join(&name);
        if fs::symlink_metadata(&dst).is_ok() {
            if self.sums.get(&name).is_some_and(|h| h == &res.stored_sha) {
                let _ = fs::remove_file(&res.tmp);
                return Ok(());
            }
            if let Ok((h, _)) = hash_file(&dst) {
                if h == res.stored_sha {
                    self.sums.insert(name, h);
                    self.stats.stored_bytes += res.stored_size;
                    let _ = fs::remove_file(&res.tmp);
                    return Ok(());
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
            }
            let _ = fs::remove_file(&dst);
        }
        if let Some(shared) = &self.shared {
            if let Ok(true) = shared.link(&res.stored_sha, &dst) {
                let _ = fs::remove_file(&res.tmp);
                self.sums.insert(name, res.stored_sha.clone());
                self.stats.stored_bytes += res.stored_size;
                return Ok(());
            }
        }
        fs::rename(&res.tmp, &dst)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o400));
        }
        if let Some(shared) = &self.shared {
            let _ = shared.adopt(&res.stored_sha, &dst);
        }
        self.sums.insert(name, res.stored_sha.clone());
        self.stats.stored_bytes += res.stored_size;
        Ok(())
    }

    pub fn record_non_file(&mut self, mut rec: ArtifactRecord) -> Result<(), CasePkgError> {
        if rec.collected_utc.is_empty() {
            rec.collected_utc = now_rfc3339_nano();
        }
        if rec.method.is_empty() {
            rec.method = METHOD_METADATA_ONLY.to_string();
        }
        if rec.round == 0 {
            rec.round = self.round;
        }
        if rec.status != STATUS_OK && rec.status != STATUS_NOT_PRESENT {
            self.stats.failed += 1;
        }
        self.record(rec)
    }

    pub fn seal(&mut self) -> Result<(), CasePkgError> {
        if self.sealed {
            return Err(CasePkgError::msg("package already sealed"));
        }
        let ok = self
            .manifest
            .artifacts
            .iter()
            .filter(|a| a.status == STATUS_OK)
            .count() as i32;
        let failed = self.manifest.artifacts.len() as i32 - ok;
        let ev1 = json!({
            "event": "acquisition_completed",
            "case_id": self.manifest.case_id,
            "round": self.round,
            "artifacts_ok": ok,
            "artifacts_not_acquired": failed,
            "round_ok": self.stats.ok,
            "round_carried_forward": self.stats.carried,
            "round_not_acquired": self.stats.failed,
            "round_stored_bytes": self.stats.stored_bytes,
        });
        self.custody
            .as_mut()
            .ok_or_else(|| CasePkgError::msg("custody log not open"))?
            .append(ev1)?;
        let ev2 = json!({
            "event": "package_sealed",
            "case_id": self.manifest.case_id,
            "round": self.round,
        });
        self.custody
            .as_mut()
            .ok_or_else(|| CasePkgError::msg("custody log not open"))?
            .append(ev2)?;
        if let Some(c) = self.coll.as_mut() {
            c.close();
        }
        if let Some(c) = self.custody.as_mut() {
            c.close();
        }
        self.coll = None;
        self.custody = None;
        self.mf = None;

        let prev_seal = fs::read(self.dir.join(SUMS_FILE))
            .ok()
            .map(|d| sha256_hex(&d))
            .unwrap_or_default();
        self.case_info.rounds.push(Round {
            round: self.round,
            started_utc: system_time_rfc3339_secs(self.started),
            completed_utc: now_rfc3339(),
            collector_version: VERSION.to_string(),
            collection_args: self.case_info.collection_args.clone(),
            artifacts_ok: self.stats.ok,
            artifacts_carried_forward: self.stats.carried,
            artifacts_not_acquired: self.stats.failed,
            stored_bytes: self.stats.stored_bytes,
            prev_seal_sha256: prev_seal,
            signer: self.signer.clone(),
            prior_integrity: self.prior_integrity.clone(),
            prior_integrity_problems: self.prior_problems.clone(),
        });
        let data = serde_json::to_string_pretty(&self.case_info)?;
        write_atomic(&self.dir.join("case.json"), format!("{data}\n").as_bytes())?;
        self.archive_previous_seal()?;
        self.write_sums()?;
        end_pending(&self.dir);
        self.sealed = true;
        if let Some(mut lk) = self.lock.take() {
            lk.release();
        }
        Ok(())
    }

    fn archive_previous_seal(&self) -> Result<(), CasePkgError> {
        let src = self.dir.join(SUMS_FILE);
        let data = match fs::read(&src) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        fs::create_dir_all(self.dir.join(SEALS_DIR))?;
        let sig_src = self.dir.join(SIG_FILE_NAME);
        if let Ok(sig) = fs::read(&sig_src) {
            let sdst = self
                .dir
                .join(SEALS_DIR)
                .join(format!("{SIG_FILE_NAME}.{}", self.round - 1));
            if !sdst.exists() {
                fs::write(&sdst, sig)?;
            }
        }
        let dst = self
            .dir
            .join(SEALS_DIR)
            .join(format!("{SUMS_FILE}.{}", self.round - 1));
        if dst.exists() {
            return Ok(());
        }
        fs::write(&dst, data)?;
        Ok(())
    }

    fn write_sums(&mut self) -> Result<(), CasePkgError> {
        let mut lines: Vec<String> = Vec::new();
        for f in [
            "case.json",
            MANIFEST_JSONL,
            MANIFEST_JSON,
            "collection.jsonl",
            "chain-of-custody.jsonl",
        ] {
            match hash_file(&self.dir.join(f)) {
                Ok((h, _)) => lines.push(format!("{h}  {f}")),
                Err(CasePkgError::Io(e))
                    if e.kind() == io::ErrorKind::NotFound
                        && (f == MANIFEST_JSON || f == MANIFEST_JSONL) => {}
                Err(e) => return Err(e),
            }
        }
        if let Ok(entries) = fs::read_dir(self.dir.join(SEALS_DIR)) {
            for entry in entries.flatten() {
                let rel = format!("{SEALS_DIR}/{}", entry.file_name().to_string_lossy());
                let (h, _) = hash_file(&self.dir.join(&rel))?;
                lines.push(format!("{h}  {rel}"));
            }
        }
        let entries = fs::read_dir(self.dir.join("raw"))?;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".tmp-") {
                continue;
            }
            let h = if let Some(h) = self.sums.get(&name).cloned() {
                h
            } else {
                let (h, _) = hash_file(&self.dir.join("raw").join(&name))?;
                self.sums.insert(name.clone(), h.clone());
                h
            };
            lines.push(format!("{h}  raw/{name}"));
        }
        lines.sort();
        let mut out = lines.join("\n");
        out.push('\n');
        write_atomic(&self.dir.join(SUMS_FILE), out.as_bytes())
    }

    pub fn close(&mut self) {
        if self.sealed {
            if let Some(mut lk) = self.lock.take() {
                lk.release();
            }
            return;
        }
        if let Some(c) = self.coll.as_mut() {
            c.close();
        }
        self.coll = None;
        if let Some(c) = self.custody.as_mut() {
            c.close();
        }
        self.custody = None;
        self.mf = None;
        if self.pending {
            self.pending = false;
            if let Ok(Some(ab)) = rollback_pending(&self.dir, "abandoned") {
                note_aborted(&self.dir, Some(&ab));
            }
        } else if self.created {
            self.created = false;
            #[cfg(unix)]
            {
                let _ = walk_chmod(&self.dir, 0o700);
            }
            if let Some(mut lk) = self.lock.take() {
                lk.release();
            }
            let _ = fs::remove_dir_all(&self.dir);
            return;
        }
        if let Some(mut lk) = self.lock.take() {
            lk.release();
        }
    }
}

impl Drop for Builder {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(unix)]
fn walk_chmod(dir: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for entry in fs::read_dir(dir)?.flatten() {
        let p = entry.path();
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(mode));
        if p.is_dir() {
            walk_chmod(&p, mode)?;
        }
    }
    Ok(())
}

fn self_hash() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return String::new();
    };
    hash_file(&exe).map(|(h, _)| h).unwrap_or_default()
}

fn open_manifest_for_append(dir: &Path, man: &Manifest) -> Result<File, CasePkgError> {
    let path = dir.join(MANIFEST_JSONL);
    if !path.exists() {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        let header = Manifest {
            artifacts: Vec::new(),
            ..man.clone()
        };
        write_line(&mut f, &header)?;
        for a in &man.artifacts {
            write_line(&mut f, a)?;
        }
        return Ok(f);
    }
    OpenOptions::new()
        .append(true)
        .open(&path)
        .map_err(Into::into)
}

fn count_ok(m: &Manifest) -> i32 {
    m.artifacts.iter().filter(|a| a.status == STATUS_OK).count() as i32
}

// ---------------------------------------------------------------------------
// Pending rounds (transactional)
// ---------------------------------------------------------------------------

fn sums_digest(dir: &Path) -> String {
    fs::read(dir.join(SUMS_FILE))
        .map(|d| sha256_hex(&d))
        .unwrap_or_default()
}

fn begin_pending(dir: &Path, round: i32) -> Result<(), CasePkgError> {
    let mut lengths = HashMap::new();
    for f in [MANIFEST_JSONL, "collection.jsonl", "chain-of-custody.jsonl"] {
        match fs::metadata(dir.join(f)) {
            Ok(md) => {
                lengths.insert(f.to_string(), md.len() as i64);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                lengths.insert(f.to_string(), -1);
            }
            Err(e) => return Err(e.into()),
        }
    }
    let case_json = fs::read(dir.join("case.json"))?;
    let p = PendingRound {
        round,
        started_utc: now_rfc3339(),
        lengths,
        case_json,
        sums_sha256: sums_digest(dir),
    };
    write_atomic(
        &dir.join(PENDING_FILE),
        serde_json::to_string(&p)?.as_bytes(),
    )
}

fn end_pending(dir: &Path) {
    let _ = fs::remove_file(dir.join(PENDING_FILE));
}

fn rollback_pending(dir: &Path, how: &str) -> Result<Option<AbortedRound>, CasePkgError> {
    let data = match fs::read(dir.join(PENDING_FILE)) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let p: PendingRound = serde_json::from_slice(&data)
        .map_err(|e| CasePkgError::msg(format!("{PENDING_FILE}: {e}")))?;
    if sums_digest(dir) != p.sums_sha256 {
        end_pending(dir);
        return Ok(None);
    }
    let sealed = read_sums(&dir.join(SUMS_FILE))?;
    for rel in sealed.keys() {
        if let Some(rest) = rel.strip_prefix("raw/") {
            if fs::symlink_metadata(dir.join("raw").join(rest)).is_err() {
                return Err(CasePkgError::msg(format!(
                    "roll back round {}: sealed {rel} is missing; leaving the package for verify to examine",
                    p.round
                )));
            }
        }
    }
    let mut ab = AbortedRound {
        round: p.round,
        started_utc: p.started_utc.clone(),
        how: how.to_string(),
        ..Default::default()
    };
    for f in [MANIFEST_JSONL, "collection.jsonl", "chain-of-custody.jsonl"] {
        let Some(&want) = p.lengths.get(f) else {
            continue;
        };
        let path = dir.join(f);
        if want < 0 {
            if let Err(e) = fs::remove_file(&path) {
                if e.kind() != io::ErrorKind::NotFound {
                    return Err(e.into());
                }
            }
            continue;
        }
        let fi = fs::metadata(&path)?;
        if (fi.len() as i64) < want {
            return Err(CasePkgError::msg(format!(
                "roll back round {}: {f} is shorter than when the round began; leaving the package for verify to examine",
                p.round
            )));
        }
        OpenOptions::new()
            .write(true)
            .open(&path)?
            .set_len(want as u64)?;
    }
    write_atomic(&dir.join("case.json"), &p.case_json)?;
    for sub in ["raw", SEALS_DIR] {
        let Ok(entries) = fs::read_dir(dir.join(sub)) else {
            continue;
        };
        for entry in entries.flatten() {
            let rel = format!("{sub}/{}", entry.file_name().to_string_lossy());
            if sealed.contains_key(&rel) {
                continue;
            }
            let path = entry.path();
            if sub == "raw" {
                if let Ok(fi) = fs::symlink_metadata(&path) {
                    ab.discarded_blobs += 1;
                    ab.discarded_bytes += fi.len() as i64;
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            }
            fs::remove_file(&path)?;
        }
    }
    end_pending(dir);
    Ok(Some(ab))
}

fn note_aborted(dir: &Path, ab: Option<&AbortedRound>) {
    let Some(ab) = ab else {
        return;
    };
    let mut list: Vec<AbortedRound> = fs::read(dir.join(ABORTED_FILE))
        .ok()
        .and_then(|d| serde_json::from_slice(&d).ok())
        .unwrap_or_default();
    list.push(ab.clone());
    if let Ok(data) = serde_json::to_string(&list) {
        let _ = write_atomic(&dir.join(ABORTED_FILE), data.as_bytes());
    }
}

fn take_aborted(dir: &Path) -> Vec<AbortedRound> {
    let Ok(data) = fs::read(dir.join(ABORTED_FILE)) else {
        return Vec::new();
    };
    let list: Vec<AbortedRound> = serde_json::from_slice(&data).unwrap_or_default();
    let _ = fs::remove_file(dir.join(ABORTED_FILE));
    list
}

fn read_sums(path: &Path) -> Result<HashMap<String, String>, CasePkgError> {
    let data = fs::read_to_string(path)?;
    let mut out = HashMap::new();
    for line in data.trim().split('\n') {
        if let Some((h, rel)) = line.split_once("  ") {
            out.insert(rel.to_string(), h.to_string());
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

pub struct Store {
    dir: PathBuf,
    by_id: HashMap<String, ArtifactRecord>,
    cache: std::cell::RefCell<HashMap<String, Vec<u8>>>,
    cache_order: std::cell::RefCell<Vec<String>>,
    cache_bytes: std::cell::Cell<usize>,
}

impl Store {
    pub fn new(pkg_dir: &Path, man: &Manifest) -> Self {
        let mut by_id = HashMap::new();
        for a in &man.artifacts {
            if a.artifact_id.is_empty() {
                continue;
            }
            by_id.insert(a.artifact_id.clone(), a.clone());
        }
        Self {
            dir: pkg_dir.to_path_buf(),
            by_id,
            cache: std::cell::RefCell::new(HashMap::new()),
            cache_order: std::cell::RefCell::new(Vec::new()),
            cache_bytes: std::cell::Cell::new(0),
        }
    }

    pub fn record(&self, id: &str) -> Option<ArtifactRecord> {
        self.by_id.get(id).cloned()
    }

    pub fn size(&self, id: &str) -> Option<i64> {
        self.by_id.get(id).map(|r| r.size)
    }

    fn blob_path(&self, id: &str, codec: &str) -> PathBuf {
        self.dir.join("raw").join(blob_name(id, codec))
    }

    fn open_unit(
        &self,
        id: &str,
        codec: &str,
        size: i64,
    ) -> Result<Box<dyn Read + '_>, CasePkgError> {
        let mut path = self.blob_path(id, codec);
        let mut effective_codec = codec;
        let f = match File::open(&path) {
            Ok(f) => f,
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && !codec.is_empty()
                    && codec != CODEC_NONE =>
            {
                path = self.blob_path(id, CODEC_NONE);
                effective_codec = CODEC_NONE;
                File::open(&path)?
            }
            Err(e) => return Err(e.into()),
        };
        if effective_codec == CODEC_GZIP {
            let dec = GzDecoder::new(f);
            Ok(Box::new(BoundedGzip {
                dec,
                rem: size + 1,
                id: id.to_string(),
            }))
        } else {
            Ok(Box::new(f))
        }
    }

    pub fn open(&self, id: &str) -> Result<Box<dyn Read + '_>, CasePkgError> {
        let Some(rec) = self.by_id.get(id).cloned() else {
            return Ok(Box::new(File::open(self.blob_path(id, CODEC_NONE))?));
        };
        if rec.chunks.is_empty() {
            return self.open_unit(&rec.artifact_id, &rec.codec, rec.size);
        }
        Ok(Box::new(ChunkReader {
            store: self,
            chunks: rec.chunks,
            i: 0,
            cur: None,
        }))
    }

    pub fn open_at(&self, id: &str, off: i64) -> Result<Box<dyn Read + '_>, CasePkgError> {
        if off <= 0 {
            return self.open(id);
        }
        if let Some(rec) = self.by_id.get(id).cloned() {
            if needs_decode(&rec) {
                if let Some(data) = self.seekable(id, &rec) {
                    let off = (off as usize).min(data.len());
                    return Ok(Box::new(io::Cursor::new(data[off..].to_vec())));
                }
            }
            if !needs_decode(&rec) {
                // Plaintext blob: seek directly.
                let mut f = File::open(self.blob_path(&rec.artifact_id, &rec.codec))?;
                f.seek(SeekFrom::Start(off as u64))?;
                return Ok(Box::new(f));
            }
        }
        let mut rc = self.open(id)?;
        let mut sink = io::sink();
        let mut remaining = off;
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as i64) as usize;
            let n = rc.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            let _ = sink.write_all(&buf[..n]);
            remaining -= n as i64;
        }
        Ok(rc)
    }

    fn seekable(&self, id: &str, rec: &ArtifactRecord) -> Option<Vec<u8>> {
        if rec.size <= 0 || rec.size > SEEK_CACHE_MAX_ARTIFACT {
            return None;
        }
        if let Some(data) = self.cache.borrow().get(id) {
            return Some(data.clone());
        }
        let data = self.read_all(id, SEEK_CACHE_MAX_ARTIFACT).ok()?;
        {
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(id) {
                cache.insert(id.to_string(), data.clone());
                self.cache_order.borrow_mut().push(id.to_string());
                self.cache_bytes.set(self.cache_bytes.get() + data.len());
                while self.cache_bytes.get() > SEEK_CACHE_MAX_TOTAL as usize
                    && self.cache_order.borrow().len() > 1
                {
                    let oldest = self.cache_order.borrow()[0].clone();
                    self.cache_order.borrow_mut().remove(0);
                    if let Some(old) = cache.remove(&oldest) {
                        self.cache_bytes.set(self.cache_bytes.get() - old.len());
                    }
                }
            }
        }
        Some(data)
    }

    pub fn read_all(&self, id: &str, max: i64) -> Result<Vec<u8>, CasePkgError> {
        if let Some(size) = self.size(id) {
            if max > 0 && size > max {
                return Err(CasePkgError::msg(format!(
                    "artifact {id:.12}: {size} bytes exceeds limit {max}"
                )));
            }
        }
        let mut rc = self.open(id)?;
        if max <= 0 {
            let mut out = Vec::new();
            rc.read_to_end(&mut out)?;
            return Ok(out);
        }
        let mut out = Vec::new();
        let mut limited = rc.by_ref().take((max + 1) as u64);
        limited.read_to_end(&mut out)?;
        if out.len() as i64 > max {
            return Err(CasePkgError::msg(format!(
                "artifact {id:.12} exceeds limit {max}"
            )));
        }
        Ok(out)
    }

    pub fn is_text(&self, a: &ArtifactRecord) -> bool {
        let ext = |p: &str| -> String {
            Path::new(p)
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
                .unwrap_or_default()
        };
        if BINARY_EXT.contains(&ext(&a.logical_path).as_str())
            || BINARY_EXT.contains(&ext(&a.source_path).as_str())
        {
            return false;
        }
        let Ok(mut rc) = self.open(&a.artifact_id) else {
            return false;
        };
        let mut buf = vec![0u8; 8 << 10];
        let mut n = 0usize;
        while n < buf.len() {
            match rc.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(_) => break,
            }
        }
        let buf = &buf[..n];
        if buf.contains(&0) {
            return false;
        }
        if std::str::from_utf8(buf).is_ok() {
            return true;
        }
        // Window may have cut the last rune in half.
        if n == 8 << 10 {
            for k in 1..4.min(buf.len()) {
                if std::str::from_utf8(&buf[..buf.len() - k]).is_ok() {
                    return true;
                }
            }
        }
        false
    }
}

fn needs_decode(rec: &ArtifactRecord) -> bool {
    rec.codec == CODEC_GZIP || !rec.chunks.is_empty()
}

struct BoundedGzip {
    dec: GzDecoder<File>,
    rem: i64,
    id: String,
}

impl Read for BoundedGzip {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.rem <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "blob {:.12}: decompressed size exceeds recorded size",
                    self.id
                ),
            ));
        }
        let limit = (buf.len() as i64).min(self.rem) as usize;
        let n = self.dec.read(&mut buf[..limit])?;
        self.rem -= n as i64;
        Ok(n)
    }
}

struct ChunkReader<'a> {
    store: &'a Store,
    chunks: Vec<Chunk>,
    i: usize,
    cur: Option<Box<dyn Read + 'a>>,
}

impl Read for ChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.cur.is_none() {
                if self.i >= self.chunks.len() {
                    return Ok(0);
                }
                let ch = self.chunks[self.i].clone();
                self.i += 1;
                self.cur = Some(
                    self.store
                        .open_unit(&ch.id, &ch.codec, ch.size)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
                );
            }
            let n = self.cur.as_mut().unwrap().read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            self.cur = None;
        }
    }
}

const BINARY_EXT: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".icns", ".pptx", ".docx", ".xlsx", ".pdf",
    ".zip", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".7z", ".jar", ".pack", ".idx", ".pyc", ".pyo",
    ".class", ".node", ".so", ".dylib", ".dll", ".exe", ".wasm", ".bin", ".o", ".a", ".woff",
    ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".wav", ".ogg", ".webm", ".sqlite",
    ".db", ".vscdb",
];

// ---------------------------------------------------------------------------
// Manifest / case.json reading
// ---------------------------------------------------------------------------

pub fn read_case_info(dir: &Path) -> Result<CaseInfo, CasePkgError> {
    let data = fs::read(dir.join("case.json"))?;
    Ok(serde_json::from_slice(&data)?)
}

pub fn read_manifest(dir: &Path) -> Result<Manifest, CasePkgError> {
    match read_manifest_jsonl(&dir.join(MANIFEST_JSONL)) {
        Ok(mut m) => {
            read_retired(dir, &mut m);
            return Ok(m);
        }
        Err(CasePkgError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let data = fs::read(dir.join(MANIFEST_JSON))?;
    let mut m: Manifest = serde_json::from_slice(&data)?;
    read_retired(dir, &mut m);
    Ok(m)
}

fn read_manifest_jsonl(path: &Path) -> Result<Manifest, CasePkgError> {
    let data = fs::read_to_string(path)?;
    let mut lines = data.lines().filter(|l| !l.trim().is_empty());
    let Some(first) = lines.next() else {
        return Err(CasePkgError::msg(format!(
            "{MANIFEST_JSONL}: empty manifest"
        )));
    };
    let first_val: Value = serde_json::from_str(first)?;
    let mut m = Manifest::default();
    let mut records: Vec<ArtifactRecord> = Vec::new();
    if first_val.get("dfirai_version").is_some() {
        m = serde_json::from_str(first)?;
    } else {
        // Headerless: every line is a record.
        records.push(serde_json::from_str(first)?);
    }
    for line in lines {
        records.push(serde_json::from_str(line)?);
    }
    m.artifacts = records;
    Ok(m)
}

// ---------------------------------------------------------------------------
// Verify
// ---------------------------------------------------------------------------

pub fn verify(dir: &Path, full: bool) -> Result<VerifyResult, CasePkgError> {
    let mut res = VerifyResult {
        depth: if full { "full" } else { "quick" }.to_string(),
        ..Default::default()
    };
    let sums_data = fs::read_to_string(dir.join(SUMS_FILE))
        .map_err(|e| CasePkgError::msg(format!("read SHA256SUMS: {e}")))?;
    let mut listed: HashMap<String, String> = HashMap::new();
    for line in sums_data.trim().split('\n') {
        let Some((h, rel)) = line.split_once("  ") else {
            res.problems
                .push(format!("SHA256SUMS: malformed line: {line}"));
            continue;
        };
        if listed.contains_key(rel) {
            res.problems
                .push(format!("SHA256SUMS: listed twice: {rel}"));
        }
        listed.insert(rel.to_string(), h.to_string());
    }
    let mut have_manifest = false;
    for f in [
        "case.json",
        MANIFEST_JSONL,
        MANIFEST_JSON,
        "collection.jsonl",
        "chain-of-custody.jsonl",
    ] {
        if listed.contains_key(f) {
            if f == MANIFEST_JSON || f == MANIFEST_JSONL {
                have_manifest = true;
            }
            continue;
        }
        if f == MANIFEST_JSON || f == MANIFEST_JSONL {
            continue;
        }
        res.problems
            .push(format!("SHA256SUMS: required file not covered: {f}"));
    }
    if !have_manifest {
        res.problems
            .push("SHA256SUMS: no manifest covered".to_string());
    }

    for (rel, want) in &listed {
        if rel.starts_with('/') || rel.split('/').any(|s| s == "..") {
            res.problems
                .push(format!("SHA256SUMS: path outside the package: {rel}"));
            continue;
        }
        let is_blob = rel.starts_with("raw/");
        let path = dir.join(rel);
        if is_blob && !full {
            if fs::metadata(&path).is_err() {
                res.problems.push(format!("{rel}: missing"));
            } else {
                res.files_checked += 1;
            }
            continue;
        }
        match hash_file(&path) {
            Ok((got, _)) => {
                if got != *want {
                    res.problems
                        .push(format!("{rel}: hash mismatch (evidence modified)"));
                }
                res.files_checked += 1;
            }
            Err(e) => res.problems.push(format!("{rel}: unreadable: {e}")),
        }
    }
    if let Ok(entries) = fs::read_dir(dir.join("raw")) {
        for entry in entries.flatten() {
            let rel = format!("raw/{}", entry.file_name().to_string_lossy());
            if !listed.contains_key(&rel) {
                res.problems
                    .push(format!("{rel}: present but not covered by SHA256SUMS"));
            }
        }
    }
    for f in [MANIFEST_JSON, MANIFEST_JSONL] {
        if !listed.contains_key(f) && fs::symlink_metadata(dir.join(f)).is_ok() {
            res.problems
                .push(format!("{f}: present but not covered by SHA256SUMS"));
        }
    }
    if let Ok(entries) = fs::read_dir(dir.join(SEALS_DIR)) {
        for entry in entries.flatten() {
            let rel = format!("{SEALS_DIR}/{}", entry.file_name().to_string_lossy());
            if !listed.contains_key(&rel) {
                res.problems
                    .push(format!("{rel}: present but not covered by SHA256SUMS"));
            }
        }
    }

    match read_manifest(dir) {
        Ok(man) => {
            let store = Store::new(dir, &man);
            let mut seen: HashSet<String> = HashSet::new();
            for a in &man.artifacts {
                match a.status.as_str() {
                    STATUS_OK => {
                        res.artifacts_ok += 1;
                        if a.method == METHOD_CARRIED_FORWARD {
                            res.carried += 1;
                        }
                        for name in stored_units(a) {
                            if fs::metadata(dir.join("raw").join(&name)).is_err() {
                                res.problems
                                    .push(format!("{}: blob missing: {name}", a.logical_path));
                            }
                        }
                        if full && !seen.contains(&a.artifact_id) {
                            seen.insert(a.artifact_id.clone());
                            if let Err(e) = verify_content_address(&store, a) {
                                res.problems.push(format!("{}: {e}", a.logical_path));
                            }
                        }
                    }
                    STATUS_NOT_PRESENT => res.not_present += 1,
                    _ => res.artifacts_failed += 1,
                }
            }
        }
        Err(e) => res.problems.push(format!("manifest: {e}")),
    }

    match verify_chain(dir.join("collection.jsonl")) {
        Ok(s) => res.collection_recs = s.count as i32,
        Err(e) => res.problems.push(format!("collection.jsonl: {e}")),
    }
    match verify_chain(dir.join("chain-of-custody.jsonl")) {
        Ok(s) => res.custody_recs = s.count as i32,
        Err(e) => res.problems.push(format!("chain-of-custody.jsonl: {e}")),
    }
    if let Ok(info) = read_case_info(dir) {
        res.rounds = info.rounds.len() as i32;
        if res.rounds == 0 {
            res.rounds = 1;
        }
    }
    Ok(res)
}

pub fn verify_package_full(dir: &Path) -> Result<VerifyResult, CasePkgError> {
    verify(dir, true)
}

pub fn verify_package_quick(dir: &Path) -> Result<VerifyResult, CasePkgError> {
    verify(dir, false)
}

fn verify_content_address(store: &Store, a: &ArtifactRecord) -> Result<(), CasePkgError> {
    let mut rc = store.open(&a.artifact_id)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut n: i64 = 0;
    loop {
        let read = rc.read(&mut buf)?;
        if read == 0 {
            break;
        }
        h.update(&buf[..read]);
        n += read as i64;
    }
    if hex_encode(&h.finalize()) != a.artifact_id {
        return Err(CasePkgError::msg("content-address mismatch"));
    }
    if a.size > 0 && n != a.size {
        return Err(CasePkgError::msg(format!(
            "size mismatch: recorded {}, stored {n}",
            a.size
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Legacy simple API (kept for crates/cli and crates/verify)
// ---------------------------------------------------------------------------

pub fn create_package(dir: &Path, case_id: &str, created_at: &str) -> Result<(), CasePkgError> {
    fs::create_dir_all(dir.join("raw"))?;
    fs::create_dir_all(dir.join("seals"))?;
    let info = CaseInfo {
        case_id: case_id.to_string(),
        format_version: default_format_version(),
        created_utc: created_at.to_string(),
        ..Default::default()
    };
    let mut file = File::create(dir.join("case.json"))?;
    file.write_all(serde_json::to_string_pretty(&info)?.as_bytes())?;
    Ok(())
}

pub fn add_artifact(
    pkg: &Path,
    path: &Path,
    prev_chain_hash: Option<String>,
    collected_at: &str,
) -> Result<ArtifactMetadata, CasePkgError> {
    let collected = collect_file(path, prev_chain_hash, collected_at)?;
    let metadata = collected.metadata.clone();
    let raw_path = pkg.join("raw").join(&metadata.sha256);
    let mut raw_file = File::create(&raw_path)?;
    raw_file.write_all(&fs::read(path)?)?;
    let record = ManifestRecord {
        id: metadata.id.clone(),
        sha256: metadata.sha256.clone(),
        size_bytes: metadata.size_bytes,
        source: metadata.source.clone(),
        collected_at: metadata.collected_at.clone(),
        prev_chain_hash: metadata.prev_chain_hash.clone(),
        state: metadata.state,
        dedup_key: metadata.dedup_key.clone(),
    };
    let mut manifest = OpenOptions::new()
        .create(true)
        .append(true)
        .open(pkg.join("manifest.jsonl"))?;
    manifest.write_all(serde_json::to_string(&record)?.as_bytes())?;
    manifest.write_all(b"\n")?;
    let collection_record = CollectionRecord {
        artifact_id: metadata.id.clone(),
        sha256: metadata.sha256.clone(),
        size_bytes: metadata.size_bytes,
        source: metadata.source.clone(),
        collected_at: metadata.collected_at.clone(),
    };
    append_chain(pkg.join("collection.jsonl"), &[collection_record])?;
    Ok(metadata)
}

pub fn verify_package(pkg: &Path) -> Result<Vec<ManifestRecord>, CasePkgError> {
    let manifest_path = pkg.join("manifest.jsonl");
    let mut records: Vec<ManifestRecord> = Vec::new();
    if manifest_path.exists() {
        for line in fs::read_to_string(&manifest_path)?.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(line)?;
            if value.get("dfirai_version").is_some() {
                continue; // Builder header line
            }
            if value.get("artifact_id").is_some() {
                let a: ArtifactRecord = serde_json::from_str(line)?;
                records.push(ManifestRecord {
                    id: a.artifact_id.clone(),
                    sha256: a.artifact_id.clone(),
                    size_bytes: a.size.max(0) as u64,
                    source: a.source_path.clone(),
                    collected_at: a.collected_utc.clone(),
                    prev_chain_hash: None,
                    state: EvidenceState::Hashed,
                    dedup_key: a.artifact_id.clone(),
                });
                for name in stored_units(&a) {
                    let raw_path = pkg.join("raw").join(&name);
                    if !raw_path.exists() {
                        return Err(CasePkgError::MissingArtifact(name));
                    }
                    let (found, _) = hash_file(&raw_path)?;
                    if let Some(chunk) =
                        a.chunks.iter().find(|c| blob_name(&c.id, &c.codec) == name)
                    {
                        if !chunk.stored_sha256.is_empty() && chunk.stored_sha256 != found {
                            return Err(CasePkgError::HashMismatch {
                                path: raw_path.display().to_string(),
                                expected: chunk.stored_sha256.clone(),
                                found,
                            });
                        }
                    } else if a.chunks.is_empty() && !a.stored_sha256.is_empty() {
                        // Go-style record: single stored blob, hash is the
                        // top-level stored_sha256 (codec may be gzip).
                        if found != a.stored_sha256 {
                            return Err(CasePkgError::HashMismatch {
                                path: raw_path.display().to_string(),
                                expected: a.stored_sha256.clone(),
                                found,
                            });
                        }
                    } else if a.chunks.is_empty()
                        && a.stored_sha256.is_empty()
                        && found != a.artifact_id
                    {
                        return Err(CasePkgError::HashMismatch {
                            path: raw_path.display().to_string(),
                            expected: a.artifact_id.clone(),
                            found,
                        });
                    }
                }
                continue;
            }
            records.push(serde_json::from_str(line)?);
        }
    }
    for record in &records {
        // Legacy records already checked above via stored_units path only
        // when they came from ArtifactRecord; re-check plain sha256 blobs
        // that have no manifest entry of their own.
        let _ = record;
    }
    // Legacy (ManifestRecord) entries: verify raw/<sha256> directly.
    // ArtifactRecord entries were verified in the loop above; this pass is
    // idempotent for them only if their stored hash matches, so restrict
    // it to records whose id was not already covered by a chunk check by
    // simply re-hashing every raw/<sha256> present in the manifest.
    for record in &records {
        let raw_path = pkg.join("raw").join(&record.sha256);
        if raw_path.exists() && record.sha256.len() == 64 {
            // Only enforce when the blob is a plaintext blob (no .gz sibling
            // recorded); Builder records with a codec use stored_sha256.
            if !pkg.join(format!("raw/{}.gz", record.sha256)).exists() {
                let (found, _) = hash_file(&raw_path)?;
                if found != record.sha256 {
                    return Err(CasePkgError::HashMismatch {
                        path: raw_path.display().to_string(),
                        expected: record.sha256.clone(),
                        found,
                    });
                }
            }
        }
    }
    verify_chain(pkg.join("collection.jsonl"))?;
    Ok(records)
}

pub fn package_raw_path(pkg: &Path, sha256: &str) -> PathBuf {
    pkg.join("raw").join(sha256)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    fn temp_dir() -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "dfir-ai-casepkg-{}-{unique}-{nanos}",
            std::process::id()
        ))
    }

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn ingest(b: &mut Builder, src: &Path, logical: &str) {
        b.ingest_file(
            src,
            ArtifactRecord {
                source_path: src.display().to_string(),
                logical_path: logical.to_string(),
                product: "claude-code".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
    }

    fn record_for(pkg: &Path, logical: &str) -> ArtifactRecord {
        let man = read_manifest(pkg).unwrap();
        man.artifacts
            .into_iter()
            .rev()
            .find(|a| a.logical_path == logical)
            .unwrap_or_else(|| panic!("no record for {logical}"))
    }

    #[test]
    fn builder_defaults_format_version_like_create_package() {
        let root = temp_dir();
        fs::create_dir_all(&root).unwrap();
        let pkg = root.join("case.dfirai");
        let mut b = Builder::new(&pkg, "TEST-FMT", CaseInfo::default()).unwrap();
        b.seal().unwrap();
        let info = read_case_info(&pkg).unwrap();
        assert_eq!(info.format_version, default_format_version());
        assert!(!info.format_version.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(not(windows))]
    #[test]
    fn hostname_falls_back_to_kernel_hostname_file() {
        let saved = std::env::var("HOSTNAME").ok();
        std::env::remove_var("HOSTNAME");
        let name = hostname();
        match saved {
            Some(v) => std::env::set_var("HOSTNAME", v),
            None => std::env::remove_var("HOSTNAME"),
        }
        // On a real unix host the kernel file names the machine; only
        // accept "unknown" if neither file exists.
        let file_name = ["/proc/sys/kernel/hostname", "/etc/hostname"]
            .iter()
            .find_map(|p| fs::read_to_string(p).ok())
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        match file_name {
            Some(expected) => assert_eq!(name, expected),
            None => assert_eq!(name, "unknown"),
        }
    }

    #[test]
    fn create_add_and_verify_package() {
        let root = temp_dir();
        let pkg = root.join("case.dfirai");
        let source = root.join("evidence.txt");
        fs::create_dir_all(&root).unwrap();
        fs::write(&source, b"sealed evidence").unwrap();
        create_package(&pkg, "case-1", "unix:0").unwrap();
        let metadata = add_artifact(&pkg, &source, None, "unix:0").unwrap();
        assert_eq!(metadata.size_bytes, 15);
        let records = verify_package(&pkg).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].sha256, metadata.sha256);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn seal_and_verify_round_trip_with_dedupe() {
        let root = temp_dir();
        let src = root.join("src");
        write_file(&src.join("a.jsonl"), r#"{"x":1}"#);
        write_file(&src.join("sub/b.json"), r#"{"y":2}"#);
        write_file(&src.join("dupe1.txt"), "same-content");
        write_file(&src.join("sub/dupe.txt"), "same-content");
        let pkg = root.join("case.dfirai");
        let mut b = Builder::new(&pkg, "TEST-001", CaseInfo::default()).unwrap();
        ingest(&mut b, &src.join("a.jsonl"), "a.jsonl");
        ingest(&mut b, &src.join("sub/b.json"), "sub/b.json");
        ingest(&mut b, &src.join("dupe1.txt"), "dupe1.txt");
        ingest(&mut b, &src.join("sub/dupe.txt"), "sub/dupe.txt");
        b.seal().unwrap();
        let res = verify_package_full(&pkg).unwrap();
        assert!(res.problems.is_empty(), "{:?}", res.problems);
        assert_eq!(res.artifacts_ok, 4);
        let blobs = fs::read_dir(pkg.join("raw")).unwrap().count();
        assert_eq!(blobs, 3, "dedupe: 4 artifacts, 3 unique blobs");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_detects_tampering_and_planted_blob() {
        let root = temp_dir();
        let src = root.join("a.jsonl");
        write_file(&src, r#"{"x":1}"#);
        let pkg = root.join("case.dfirai");
        let mut b = Builder::new(&pkg, "T", CaseInfo::default()).unwrap();
        ingest(&mut b, &src, "a.jsonl");
        b.seal().unwrap();
        let entry = fs::read_dir(pkg.join("raw"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o600));
        }
        fs::write(entry.path(), b"planted").unwrap();
        let res = verify_package_full(&pkg).unwrap();
        assert!(!res.problems.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn second_round_appends_and_archives_seal() {
        let root = temp_dir();
        let src = root.join("src");
        write_file(&src.join("a.jsonl"), r#"{"x":1}"#);
        let pkg = root.join("case.dfirai");
        let mut b = Builder::new(&pkg, "TEST-ROUNDS", CaseInfo::default()).unwrap();
        ingest(&mut b, &src.join("a.jsonl"), "a.jsonl");
        b.seal().unwrap();
        let first_seal = fs::read(pkg.join(SUMS_FILE)).unwrap();
        write_file(&src.join("b.jsonl"), r#"{"y":2}"#);
        let mut b2 = Builder::reopen(&pkg, CaseInfo::default()).unwrap();
        assert_eq!(b2.round(), 2);
        ingest(&mut b2, &src.join("b.jsonl"), "b.jsonl");
        b2.seal().unwrap();
        let res = verify_package_full(&pkg).unwrap();
        assert!(res.problems.is_empty(), "{:?}", res.problems);
        assert_eq!(res.rounds, 2);
        let archived = fs::read(pkg.join(SEALS_DIR).join("SHA256SUMS.1")).unwrap();
        assert_eq!(archived, first_seal);
        let man = read_manifest(&pkg).unwrap();
        assert_eq!(man.artifacts.len(), 2);
        assert_eq!(man.artifacts[0].round, 1);
        assert_eq!(man.artifacts[1].round, 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn abandoned_round_rolls_back() {
        let root = temp_dir();
        let src = root.join("a.jsonl");
        write_file(&src, "round one\n");
        let pkg = root.join("case.dfirai");
        let mut b = Builder::new(&pkg, "PEND", CaseInfo::default()).unwrap();
        ingest(&mut b, &src, "a.jsonl");
        b.seal().unwrap();
        write_file(&src, "round one\nround two\n");
        let mut b2 = Builder::reopen(&pkg, CaseInfo::default()).unwrap();
        ingest(&mut b2, &src, "a.jsonl");
        b2.close();
        assert!(verify_package_full(&pkg).unwrap().problems.is_empty());
        assert!(!pkg.join(PENDING_FILE).exists());
        let mut b3 = Builder::reopen(&pkg, CaseInfo::default()).unwrap();
        b3.seal().unwrap();
        let custody = fs::read_to_string(pkg.join("chain-of-custody.jsonl")).unwrap();
        assert!(custody.contains(r#""event":"round_aborted""#));
        assert!(custody.contains(r#""how":"abandoned""#));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unsealed_first_round_is_removed() {
        let root = temp_dir();
        let src = root.join("a.jsonl");
        write_file(&src, "x\n");
        let pkg = root.join("new.dfirai");
        let mut b = Builder::new(&pkg, "NEW", CaseInfo::default()).unwrap();
        ingest(&mut b, &src, "a.jsonl");
        b.close();
        assert!(!pkg.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compression_preserves_content_address() {
        let root = temp_dir();
        let content = "{\"event\":\"tool_call\",\"command\":\"ls -la\"}\n".repeat(2000);
        let src = root.join("big.jsonl");
        write_file(&src, &content);
        let pkg = root.join("case.dfirai");
        let mut b = Builder::new(&pkg, "TEST-GZ", CaseInfo::default()).unwrap();
        ingest(&mut b, &src, "big.jsonl");
        b.seal().unwrap();
        let rec = record_for(&pkg, "big.jsonl");
        assert_eq!(rec.codec, CODEC_GZIP);
        assert!(rec.stored_size < rec.size);
        assert_eq!(rec.artifact_id, sha256_hex(content.as_bytes()));
        let man = read_manifest(&pkg).unwrap();
        let store = Store::new(&pkg, &man);
        assert_eq!(
            store.read_all(&rec.artifact_id, 0).unwrap(),
            content.as_bytes()
        );
        assert!(verify_package_full(&pkg).unwrap().problems.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn appended_file_stores_only_tail() {
        let root = temp_dir();
        let head = "{\"turn\":\"first\"}\n".repeat(400);
        let src = root.join("session.jsonl");
        write_file(&src, &head);
        let pkg = root.join("case.dfirai");
        let mut b = Builder::new(&pkg, "TEST-APPEND", CaseInfo::default()).unwrap();
        ingest(&mut b, &src, "session.jsonl");
        b.seal().unwrap();
        let before = fs::read_dir(pkg.join("raw")).unwrap().count();
        let tail = "{\"turn\":\"second\"}\n".repeat(400);
        write_file(&src, &format!("{head}{tail}"));
        let mut b2 = Builder::reopen(&pkg, CaseInfo::default()).unwrap();
        ingest(&mut b2, &src, "session.jsonl");
        b2.seal().unwrap();
        let rec = record_for(&pkg, "session.jsonl");
        assert_eq!(rec.method, METHOD_APPENDED);
        assert_eq!(rec.chunks.len(), 2);
        assert_eq!(
            rec.artifact_id,
            sha256_hex(format!("{head}{tail}").as_bytes())
        );
        assert_eq!(fs::read_dir(pkg.join("raw")).unwrap().count(), before + 1);
        let man = read_manifest(&pkg).unwrap();
        let store = Store::new(&pkg, &man);
        assert_eq!(
            store.read_all(&rec.artifact_id, 0).unwrap(),
            format!("{head}{tail}").into_bytes()
        );
        assert!(verify_package_full(&pkg).unwrap().problems.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn carry_forward_labelled_and_not_reread() {
        if !supports_carry_forward() {
            return;
        }
        let root = temp_dir();
        let src = root.join("a.jsonl");
        write_file(&src, r#"{"x":1}"#);
        let pkg = root.join("case.dfirai");
        let mut b = Builder::new(&pkg, "TEST-CARRY", CaseInfo::default()).unwrap();
        ingest(&mut b, &src, "a.jsonl");
        b.seal().unwrap();
        let first = record_for(&pkg, "a.jsonl");
        let mut b2 = Builder::reopen(&pkg, CaseInfo::default()).unwrap();
        let md = fs::symlink_metadata(&src).unwrap();
        let prev = b2.unchanged(&src, &md).expect("unchanged file recognized");
        b2.carry_forward(
            prev,
            ArtifactRecord {
                source_path: src.display().to_string(),
                logical_path: "a.jsonl".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        b2.seal().unwrap();
        let carried = record_for(&pkg, "a.jsonl");
        assert_eq!(carried.method, METHOD_CARRIED_FORWARD);
        assert_eq!(carried.acquired_in_round, 1);
        assert_eq!(carried.artifact_id, first.artifact_id);
        let res = verify_package_full(&pkg).unwrap();
        assert!(res.problems.is_empty(), "{:?}", res.problems);
        assert_eq!(res.carried, 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn retire_excluded_and_current() {
        let mut man = Manifest {
            artifacts: vec![
                ArtifactRecord {
                    source_path: "/h/.claude/plugins/cache/x/node_modules/tree-sitter/parser.c"
                        .into(),
                    round: 1,
                    status: STATUS_OK.into(),
                    ..Default::default()
                },
                ArtifactRecord {
                    source_path: "/h/.claude/plugins/cache/x/SKILL.md".into(),
                    round: 1,
                    status: STATUS_OK.into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert_eq!(man.retire_excluded(), 1);
        assert_eq!(man.current().len(), 1);
        assert_eq!(man.retire_excluded(), 0);
        man.artifacts.push(ArtifactRecord {
            source_path: "/h/.claude/plugins/cache/x/node_modules/tree-sitter/parser.c".into(),
            round: 2,
            status: STATUS_OK.into(),
            ..Default::default()
        });
        assert_eq!(man.current().len(), 2);
    }

    #[test]
    fn excluded_by_policy_and_is_text() {
        assert!(excluded_by_policy("/a/node_modules/x.js"));
        assert!(excluded_by_policy("/a/.git/objects/ab/cd"));
        assert!(excluded_by_policy("/a/.git/lfs"));
        assert!(!excluded_by_policy("/a/SKILL.md"));
        let root = temp_dir();
        let src = root.join("a.txt");
        write_file(&src, "hello\n");
        let pkg = root.join("case.dfirai");
        let mut b = Builder::new(&pkg, "T", CaseInfo::default()).unwrap();
        ingest(&mut b, &src, "a.txt");
        b.seal().unwrap();
        let man = read_manifest(&pkg).unwrap();
        let store = Store::new(&pkg, &man);
        assert!(store.is_text(&man.artifacts[0]));
        assert_eq!(
            store.size(&man.artifacts[0].artifact_id),
            Some(man.artifacts[0].size)
        );
        assert!(store.record(&man.artifacts[0].artifact_id).is_some());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn second_writer_refused() {
        let root = temp_dir();
        fs::create_dir_all(&root).unwrap();
        let pkg = root.join("case.dfirai");
        let mut b = Builder::new(&pkg, "TEST-LOCK", CaseInfo::default()).unwrap();
        assert!(Builder::reopen(&pkg, CaseInfo::default()).is_err());
        b.seal().unwrap();
        let mut b2 = Builder::reopen(&pkg, CaseInfo::default()).unwrap();
        b2.close();
        let mut b3 = Builder::reopen(&pkg, CaseInfo::default()).unwrap();
        b3.close();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_manifest_json_readable() {
        let root = temp_dir();
        let pkg = root.join("legacy.dfirai");
        fs::create_dir_all(pkg.join("raw")).unwrap();
        let content = br#"{"legacy":true}"#;
        let id = sha256_hex(content);
        fs::write(pkg.join("raw").join(&id), content).unwrap();
        let man = Manifest {
            dfirai_version: "0.1".into(),
            case_id: "LEGACY-1".into(),
            collector_name: "dfir-ai".into(),
            artifacts: vec![ArtifactRecord {
                artifact_id: id.clone(),
                logical_path: "a.jsonl".into(),
                size: content.len() as i64,
                status: STATUS_OK.into(),
                method: METHOD_FILE_COPY.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        fs::write(
            pkg.join(MANIFEST_JSON),
            format!("{}\n", serde_json::to_string_pretty(&man).unwrap()),
        )
        .unwrap();
        let got = read_manifest(&pkg).unwrap();
        assert_eq!(got.artifacts.len(), 1);
        let store = Store::new(&pkg, &got);
        assert_eq!(store.read_all(&id, 0).unwrap(), content);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn record_non_file_and_log() {
        let root = temp_dir();
        fs::create_dir_all(&root).unwrap();
        let pkg = root.join("case.dfirai");
        let mut b = Builder::new(&pkg, "T", CaseInfo::default()).unwrap();
        b.record_non_file(ArtifactRecord {
            source_path: "/missing".into(),
            logical_path: "missing".into(),
            status: STATUS_NOT_PRESENT.into(),
            ..Default::default()
        })
        .unwrap();
        b.log("note", Map::new()).unwrap();
        b.seal().unwrap();
        let res = verify_package_full(&pkg).unwrap();
        assert!(res.problems.is_empty(), "{:?}", res.problems);
        assert_eq!(res.not_present, 1);
        let _ = fs::remove_dir_all(&root);
    }
}
