//! Per-machine AgentDFIR home and the blob store shared between cases.
//!
//! Port of `.upstream/internal/store` (`store.go`, `keys.go`,
//! `sys_unix.go`, `sys_windows.go`).
//!
//! Why a home at all: `agentdfir run` used to write `<case-id>.adfir` into
//! the current working directory, so running it from three directories
//! produced three complete, independent copies of the same multi-gigabyte
//! evidence. Cases now live at a predictable path and are reused, so a
//! second run against the same machine appends a round instead of copying
//! everything again.
//!
//! Why a shared store: identical bytes across cases (and across the
//! duplicated plugin caches a single machine carries) are stored once and
//! hardlinked into each case. A hardlink is a real directory entry, so a
//! case directory stays self-contained: `cp -a`, tar, zip and the export
//! path all still produce a package that stands on its own.
//!
//! Security posture:
//! - The home and the store are 0700 and must be owned by the current
//!   user; a path that is a symlink, is group/world-writable, or is not a
//!   directory is refused rather than used.
//! - Stored blobs are 0400.
//! - A blob already present in the shared store is verified against the
//!   expected hash before it is reused. A file name is not a content
//!   assertion: without this check, anything able to write into the store
//!   could pre-place a file under the hash of evidence it expects to be
//!   collected and have that substituted for the real bytes.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Environment variable overriding the default home location.
pub const ENV_HOME: &str = "AGENTDFIR_HOME";

const KEYS_DIR: &str = "keys";
const SEAL_KEY: &str = "seal.ed25519";
const SEAL_PUB: &str = "seal.ed25519.pub";
const ANCHOR_FILE: &str = "anchors.jsonl";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("seal error: {0}")]
    Seal(#[from] agentdfir_seal::SealError),
    #[error("{0}")]
    Message(String),
}

impl StoreError {
    fn msg<S: Into<String>>(s: S) -> Self {
        Self::Message(s.into())
    }
}

/// Whether `os.FileInfo` mode bits describe the actual access control on
/// this platform, and are therefore worth enforcing on the evidence home.
#[cfg(unix)]
pub const PERMISSIONS_ARE_REAL: bool = true;
#[cfg(not(unix))]
pub const PERMISSIONS_ARE_REAL: bool = false;

/// Whether this platform can say how many directory entries point at a
/// file, which is how the shared store knows a blob is no longer
/// referenced by any case.
#[cfg(unix)]
pub const LINK_COUNTS_AVAILABLE: bool = true;
#[cfg(not(unix))]
pub const LINK_COUNTS_AVAILABLE: bool = false;

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

fn hash_file(path: &Path) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex_encode(&h.finalize()))
}

fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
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
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn default_base() -> Result<PathBuf, StoreError> {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.is_empty() {
                return Ok(PathBuf::from(local).join("AgentDFIR"));
            }
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| StoreError::msg("no home directory"))?;
    Ok(PathBuf::from(home).join(".agentdfir"))
}

fn home_dir() -> PathBuf {
    if let Ok(v) = std::env::var(ENV_HOME) {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    default_base().unwrap_or_else(|_| PathBuf::from(".agentdfir"))
}

/// Home returns the AgentDFIR home directory, creating it if needed.
pub fn home() -> Result<PathBuf, StoreError> {
    let dir = if let Ok(v) = std::env::var(ENV_HOME) {
        if v.is_empty() {
            default_base()?
        } else {
            PathBuf::from(v)
        }
    } else {
        default_base()?
    };
    ensure_secure_dir(&dir)?;
    Ok(dir)
}

/// CaseDir returns the default package path for one host/user, and the
/// directory it lives in.
pub fn case_dir(host: &str, user: &str) -> Result<PathBuf, StoreError> {
    let home = home()?;
    let cases = home.join("cases");
    ensure_secure_dir(&cases)?;
    Ok(cases.join(format!("{}-{}.adfir", safe_name(host), safe_name(user))))
}

/// safeName reduces a host or user name to something safe in a path.
pub fn safe_name(s: &str) -> String {
    if s.is_empty() {
        return "unknown".to_string();
    }
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while out.starts_with('-') || out.starts_with('.') {
        out.remove(0);
    }
    while out.ends_with('-') || out.ends_with('.') {
        out.pop();
    }
    if out.is_empty() {
        return "unknown".to_string();
    }
    if out.len() > 64 {
        out.truncate(64);
    }
    out
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

fn set_mode_700(path: &Path) {
    set_mode(path, 0o700);
}

fn ensure_secure_dir(dir: &Path) -> Result<(), StoreError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            set_mode_700(dir);
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.file_type().is_symlink() {
            return Err(StoreError::msg(format!(
                "{} is a symlink; refusing to use it for evidence storage",
                dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(StoreError::msg(format!(
                "{} exists and is not a directory",
                dir.display()
            )));
        }
        if let Some(uid) = current_uid() {
            if meta.uid() != uid {
                return Err(StoreError::msg(format!(
                    "{} is owned by uid {}, not the current user (uid {})",
                    dir.display(),
                    meta.uid(),
                    uid
                )));
            }
        }
        if PERMISSIONS_ARE_REAL && meta.mode() & 0o022 != 0 {
            return Err(StoreError::msg(format!(
                "{} is group/world-writable ({:o}); refusing to store evidence there",
                dir.display(),
                meta.mode() & 0o777
            )));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if !meta.is_dir() {
            return Err(StoreError::msg(format!(
                "{} exists and is not a directory",
                dir.display()
            )));
        }
        Ok(())
    }
}

#[cfg(unix)]
#[allow(dead_code)]
fn current_uid() -> Option<u32> {
    // Read from /proc/self/status on Linux; fall back to $UID.
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(first) = rest.split_whitespace().next() {
                    return first.parse().ok();
                }
            }
        }
    }
    std::env::var("UID").ok().and_then(|v| v.parse().ok())
}

#[cfg(not(unix))]
#[allow(dead_code)]
fn current_uid() -> Option<u32> {
    None
}

#[cfg(unix)]
fn link_count(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.nlink()
}

#[cfg(not(unix))]
fn link_count(_meta: &fs::Metadata) -> u64 {
    2 // unknown: treat as referenced, never delete on a guess
}

/// Content-addressed blob store shared by every case on this machine.
#[derive(Debug, Clone)]
pub struct Shared {
    dir: PathBuf,
    /// Bytes served from the shared store instead of written.
    pub reused: i64,
}

impl Shared {
    /// Open prepares the shared store under the AgentDFIR home.
    pub fn open() -> Result<Shared, StoreError> {
        let home = home()?;
        let store_dir = home.join("store");
        ensure_secure_dir(&store_dir)?;
        let dir = store_dir.join("cas");
        ensure_secure_dir(&dir)?;
        Ok(Shared { dir, reused: 0 })
    }

    /// Dir is the shared store's blob directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn blob(&self, stored_sha: &str) -> PathBuf {
        // Two-level fan-out: a flat directory with a million entries is slow
        // to read on every filesystem that matters.
        if stored_sha.len() >= 2 {
            self.dir.join(&stored_sha[..2]).join(stored_sha)
        } else {
            self.dir.join(stored_sha)
        }
    }

    /// Link places the shared copy of these bytes at `dst`, if one exists
    /// and is genuinely those bytes. Returns false when the caller must
    /// write its own.
    pub fn link(&mut self, stored_sha: &str, dst: &Path) -> Result<bool, StoreError> {
        if stored_sha.len() < 4 {
            return Ok(false);
        }
        let src = self.blob(stored_sha);
        let Ok(meta) = fs::symlink_metadata(&src) else {
            return Ok(false);
        };
        if !meta.is_file() {
            return Ok(false);
        }
        // Verify before trusting. The store is a reuse cache, not an
        // authority: a file sitting at the right name proves nothing about
        // its contents.
        if hash_file(&src).map_or(true, |h| h != stored_sha) {
            return Ok(false);
        }
        // Blobs are stored read-only; on Windows that bit blocks unlinking.
        set_mode(dst, 0o600);
        match fs::remove_file(dst) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Ok(false),
        }
        if fs::hard_link(&src, dst).is_err() {
            // Different filesystem, or hardlinks unavailable: the caller
            // writes its own copy. Sharing is an optimization, never a
            // requirement.
            return Ok(false);
        }
        self.reused += meta.len() as i64;
        Ok(true)
    }

    /// Adopt offers a freshly written blob to the shared store, so the next
    /// case that needs these bytes links instead of copying.
    pub fn adopt(&self, stored_sha: &str, src: &Path) -> Result<(), StoreError> {
        if stored_sha.len() < 4 {
            return Ok(());
        }
        let dst = self.blob(stored_sha);
        if fs::symlink_metadata(&dst).is_ok() {
            return Ok(());
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
            set_mode_700(parent);
        }
        match fs::hard_link(src, &dst) {
            Ok(()) => {
                set_mode(&dst, 0o400);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => {} // cross-device or unsupported: not fatal
        }
        Ok(())
    }
}

/// Stats describes the shared store's occupancy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub dir: String,
    pub blobs: usize,
    pub bytes: i64,
    pub unreferenced: usize,
    pub unreferenced_bytes: i64,
}

/// Status walks the shared store. A blob with a link count of 1 exists
/// only in the store: no case references it any more.
pub fn status() -> Result<Stats, StoreError> {
    let shared = Shared::open()?;
    let mut st = Stats {
        dir: shared.dir.display().to_string(),
        ..Default::default()
    };
    walk_store(&shared.dir, &mut |_path, meta| {
        if meta.is_file() {
            st.blobs += 1;
            st.bytes += meta.len() as i64;
            if link_count(meta) <= 1 {
                st.unreferenced += 1;
                st.unreferenced_bytes += meta.len() as i64;
            }
        }
        Ok(())
    })?;
    Ok(st)
}

/// GCResult reports what collection would remove, or did remove.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GCResult {
    pub dry_run: bool,
    pub removed: usize,
    pub bytes: i64,
    /// False where link counts are unavailable.
    pub supported: bool,
}

/// GC drops shared blobs no case references. A blob whose link count is
/// still above one is live in at least one package and is never touched.
pub fn gc(dry_run: bool) -> Result<GCResult, StoreError> {
    let shared = Shared::open()?;
    let mut res = GCResult {
        dry_run,
        supported: LINK_COUNTS_AVAILABLE,
        ..Default::default()
    };
    if !LINK_COUNTS_AVAILABLE {
        return Ok(res);
    }
    walk_store(&shared.dir, &mut |path, meta| {
        if meta.is_file() && link_count(meta) <= 1 {
            res.removed += 1;
            res.bytes += meta.len() as i64;
            if !dry_run {
                set_mode(path, 0o600);
                let _ = fs::remove_file(path);
            }
        }
        Ok(())
    })?;
    Ok(res)
}

fn walk_store<F: FnMut(&Path, &fs::Metadata) -> std::io::Result<()>>(
    dir: &Path,
    f: &mut F,
) -> std::io::Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match fs::read_dir(&d) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
            } else {
                f(&path, &meta)?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Machine sealing key
// ---------------------------------------------------------------------------

/// MachineKey returns this machine's sealing key, creating it on first use.
pub fn machine_key() -> Result<PathBuf, StoreError> {
    let home = home()?;
    let dir = home.join(KEYS_DIR);
    ensure_secure_dir(&dir)?;
    let priv_path = dir.join(SEAL_KEY);
    if fs::symlink_metadata(&priv_path).is_err() {
        generate_key_pem(&priv_path, &dir.join(SEAL_PUB))?;
    }
    check_key_file(&priv_path)?;
    Ok(priv_path)
}

/// MachinePublicKey returns the machine key's public half (hex), or ""
/// when this machine has none yet. It never creates anything.
pub fn machine_public_key() -> String {
    let Some(priv_path) = existing_key() else {
        return String::new();
    };
    agentdfir_seal::public_key_hex(&priv_path).unwrap_or_default()
}

/// CacheKey is the key that authenticates derived caches (the normalized
/// overlay's state), derived from the machine key. It is `None` when the
/// machine has no key; it never creates one.
pub fn cache_key() -> Option<Vec<u8>> {
    let priv_path = existing_key()?;
    let text = fs::read_to_string(&priv_path).ok()?;
    let begin = "-----BEGIN AGENTDFIR ED25519 PRIVATE KEY-----";
    let end = "-----END AGENTDFIR ED25519 PRIVATE KEY-----";
    let start = text.find(begin)? + begin.len();
    let end_idx = text[start..].find(end)? + start;
    let b64: String = text[start..end_idx]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let bytes = base64_decode(&b64)?;
    if bytes.len() < 32 {
        return None;
    }
    Some(hmac_sha256(
        &bytes[..32],
        b"agentdfir derived-cache authentication v1",
    ))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(inner_hash);
    outer.finalize().to_vec()
}

fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut buf = [0u8; 3];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = (buf[0] as u32) << 16 | (buf[1] as u32) << 8 | buf[2] as u32;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn write_pem(path: &Path, block_type: &str, key: &[u8]) -> Result<(), StoreError> {
    let b64 = base64_encode(key);
    let mut out = format!("-----BEGIN {block_type}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {block_type}-----\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut f = opts.open(path)?;
        use std::io::Write;
        f.write_all(out.as_bytes())?;
        drop(f);
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    fs::write(path, out)?;
    Ok(())
}

/// Generate a keypair in the PEM format `agentdfir_seal` reads: a 64-byte
/// private key (seed || public key) and a 32-byte public key.
fn generate_key_pem(priv_path: &Path, pub_path: &Path) -> Result<(), StoreError> {
    use ed25519_dalek::SigningKey;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| StoreError::msg("random source failed"))?;
    let signing_key = SigningKey::from_bytes(&seed);
    let mut priv_bytes = Vec::with_capacity(64);
    priv_bytes.extend_from_slice(&seed);
    priv_bytes.extend_from_slice(signing_key.verifying_key().as_bytes());
    write_pem(priv_path, "AGENTDFIR ED25519 PRIVATE KEY", &priv_bytes)?;
    write_pem(
        pub_path,
        "AGENTDFIR ED25519 PUBLIC KEY",
        signing_key.verifying_key().as_bytes(),
    )?;
    Ok(())
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::new();
    for c in text.chars() {
        match c {
            'A'..='Z' => vals.push(c as u8 - b'A'),
            'a'..='z' => vals.push(c as u8 - b'a' + 26),
            '0'..='9' => vals.push(c as u8 - b'0' + 52),
            '+' => vals.push(62),
            '/' => vals.push(63),
            '=' => vals.push(64),
            _ => return None,
        }
    }
    if vals.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let pad = chunk.iter().filter(|&&v| v == 64).count();
        let n = (chunk[0] as u32) << 18
            | (chunk[1] as u32) << 12
            | (chunk[2] as u32) << 6
            | chunk[3] as u32;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

fn existing_key() -> Option<PathBuf> {
    let home = home_dir();
    let priv_path = home.join(KEYS_DIR).join(SEAL_KEY);
    if check_key_file(&priv_path).is_ok() {
        Some(priv_path)
    } else {
        None
    }
}

fn check_key_file(path: &Path) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(StoreError::msg(format!(
            "{} is not a regular file; refusing to use it as a signing key",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(uid) = current_uid() {
            if meta.uid() != uid {
                return Err(StoreError::msg(format!(
                    "{} is owned by uid {}, not the current user (uid {})",
                    path.display(),
                    meta.uid(),
                    uid
                )));
            }
        }
        if PERMISSIONS_ARE_REAL && meta.mode() & 0o077 != 0 {
            return Err(StoreError::msg(format!(
                "{} is accessible to other users ({:o}); refusing to sign with it",
                path.display(),
                meta.mode() & 0o777
            )));
        }
    }
    Ok(())
}

/// PublicKeyPEM returns this machine's sealing public key file bytes, or
/// empty when the machine has none. It reads only; it never creates a key.
pub fn public_key_pem() -> Vec<u8> {
    let home = home_dir();
    fs::read(home.join(KEYS_DIR).join(SEAL_PUB)).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Anchor log
// ---------------------------------------------------------------------------

/// Anchor is one sealed round, recorded outside the case.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    #[serde(rename = "case_id")]
    pub case_id: String,
    #[serde(rename = "round")]
    pub round: i64,
    #[serde(rename = "seals_digest")]
    pub seals_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package: String,
    #[serde(rename = "ts_utc")]
    pub ts_utc: String,
}

#[derive(Serialize)]
struct AnchorRecord {
    event: &'static str,
    case_id: String,
    round: i64,
    seals_digest: String,
    signer: String,
    package: String,
    ts_utc: String,
    seq: usize,
    prev: String,
}

fn anchor_path() -> PathBuf {
    home_dir().join(ANCHOR_FILE)
}

/// RecordAnchor appends a sealed round to the anchor log, a hash chain of
/// its own in the AgentDFIR home.
pub fn record_anchor(mut a: Anchor) -> Result<(), StoreError> {
    let home = home()?;
    let path = home.join(ANCHOR_FILE);
    if a.ts_utc.is_empty() {
        a.ts_utc = now_rfc3339();
    }
    let (seq, prev) = if path.exists() {
        tail_state(&path)?
    } else {
        (0usize, GENESIS.to_string())
    };
    let rec = AnchorRecord {
        event: "round_sealed",
        case_id: a.case_id,
        round: a.round,
        seals_digest: a.seals_digest,
        signer: a.signer,
        package: a.package,
        ts_utc: a.ts_utc,
        seq,
        prev: prev.clone(),
    };
    let line = serde_json::to_string(&rec)?;
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    f.write_all(line.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    Ok(())
}

fn tail_state(path: &Path) -> Result<(usize, String), StoreError> {
    let data = fs::read_to_string(path)?;
    let mut expect = GENESIS.to_string();
    let mut n = 0usize;
    for line in data.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(line)?;
        let prev = v.get("prev").and_then(|x| x.as_str()).unwrap_or("");
        let seq = v
            .get("seq")
            .and_then(|x| x.as_u64())
            .unwrap_or(usize::MAX as u64);
        if prev != expect || seq as usize != n {
            return Err(StoreError::msg(format!(
                "{}: chain broken at record {n} — refusing to append to a broken chain",
                path.display()
            )));
        }
        expect = sha256_hex(line.as_bytes());
        n += 1;
    }
    Ok((n, expect))
}

fn verify_anchor_chain(path: &Path) -> Result<(), StoreError> {
    let data = fs::read_to_string(path)?;
    let mut expect = GENESIS.to_string();
    let mut n = 0usize;
    for line in data.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(line)?;
        let prev = v.get("prev").and_then(|x| x.as_str()).unwrap_or("");
        let seq = v
            .get("seq")
            .and_then(|x| x.as_u64())
            .unwrap_or(usize::MAX as u64);
        if prev != expect || seq as usize != n {
            return Err(StoreError::msg(format!(
                "{}: chain broken at record {n}",
                path.display()
            )));
        }
        expect = sha256_hex(line.as_bytes());
        n += 1;
    }
    Ok(())
}

fn read_anchors(path: &Path) -> Result<Vec<Anchor>, StoreError> {
    let data = fs::read_to_string(path)?;
    let mut out = Vec::new();
    for line in data.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            if let Some(a) = parse_anchor(&v) {
                out.push(a);
            }
        }
    }
    Ok(out)
}

fn parse_anchor(v: &serde_json::Value) -> Option<Anchor> {
    let get = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    if v.get("event").and_then(|x| x.as_str()) != Some("round_sealed") {
        return None;
    }
    Some(Anchor {
        case_id: get("case_id"),
        round: v.get("round").and_then(|x| x.as_i64()).unwrap_or(0),
        seals_digest: get("seals_digest"),
        signer: get("signer"),
        package: get("package"),
        ts_utc: get("ts_utc"),
    })
}

/// LatestAnchor returns the newest anchor recorded for a case at a given
/// package path, or `None` when there is none (or no anchor log). The path
/// is part of the key because a copied case legitimately diverges from
/// the original. An anchor log whose own chain is broken is an error.
pub fn latest_anchor(case_id: &str, pkg_path: &str) -> Result<Option<Anchor>, StoreError> {
    let path = anchor_path();
    if !path.exists() {
        return Ok(None);
    }
    verify_anchor_chain(&path)?;
    let mut latest = None;
    for a in read_anchors(&path)? {
        if a.case_id == case_id && a.package == pkg_path {
            latest = Some(a);
        }
    }
    Ok(latest)
}

/// AnchorsForCase returns every anchor recorded for a case at a package
/// path, oldest first, and whether the anchor log's own chain is intact.
/// A case with no anchor log returns no anchors and `intact=true`.
pub fn anchors_for_case(case_id: &str, pkg_path: &str) -> Result<(Vec<Anchor>, bool), StoreError> {
    let path = anchor_path();
    if !path.exists() {
        return Ok((Vec::new(), true));
    }
    let intact = verify_anchor_chain(&path).is_ok();
    let mut out = Vec::new();
    for a in read_anchors(&path)? {
        if a.case_id == case_id && a.package == pkg_path {
            out.push(a);
        }
    }
    Ok((out, intact))
}

// ---------------------------------------------------------------------------
// Legacy flat blob store (kept for existing callers)
// ---------------------------------------------------------------------------

/// Content-addressed blob store: identical bytes are stored once.
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn new(root: &Path) -> Self {
        let _ = fs::create_dir_all(root.join("blobs"));
        Self {
            root: root.to_path_buf(),
        }
    }

    pub fn put(&self, bytes: &[u8]) -> String {
        let hash = sha256_hex(bytes);
        let path = self.root.join("blobs").join(&hash);
        if !path.exists() {
            let _ = fs::write(&path, bytes);
        }
        hash
    }

    pub fn get(&self, hash: &str) -> std::io::Result<Vec<u8>> {
        fs::read(self.root.join("blobs").join(hash))
    }

    pub fn count(&self) -> usize {
        fs::read_dir(self.root.join("blobs"))
            .map(|entries| entries.flatten().count())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static HOME_LOCK: Mutex<()> = Mutex::new(());

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "agentdfir-store-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn set_home(dir: &Path) {
        std::env::set_var(ENV_HOME, dir);
    }

    #[test]
    fn deduplicates_blobs() {
        let dir = temp_dir("flat");
        let store = Store::new(&dir);
        let first = store.put(b"same");
        let second = store.put(b"same");
        assert_eq!(first, second);
        assert_eq!(store.count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_name_sanitizes() {
        assert_eq!(safe_name(""), "unknown");
        assert_eq!(safe_name("my host/name"), "my-host-name");
        assert_eq!(safe_name(".."), "unknown");
        assert_eq!(safe_name("a".repeat(100).as_str()).len(), 64);
    }

    #[test]
    fn home_and_case_dir() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = temp_dir("home");
        set_home(&dir);
        let h = home().unwrap();
        assert_eq!(h, dir);
        let cd = case_dir("my host", "dev").unwrap();
        assert!(cd.to_string_lossy().ends_with("my-host-dev.adfir"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_store_verifies_before_linking() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = temp_dir("verify");
        set_home(&dir);
        let mut s = Shared::open().unwrap();
        let real = b"the real evidence";
        let id = sha256_hex(real);
        // Plant a file under the right name with the wrong content.
        let planted = s.dir.join(&id[..2]).join(&id);
        fs::create_dir_all(planted.parent().unwrap()).unwrap();
        fs::write(&planted, b"attacker-supplied").unwrap();
        let dst = temp_dir("dst").join("blob");
        assert!(!s.link(&id, &dst).unwrap());
        assert!(!dst.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adopt_then_link_reuses_genuine_bytes() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = temp_dir("adopt");
        set_home(&dir);
        let mut s = Shared::open().unwrap();
        let content = b"shared evidence bytes";
        let id = sha256_hex(content);
        let src = temp_dir("src").join("first");
        fs::write(&src, content).unwrap();
        s.adopt(&id, &src).unwrap();
        let dst = temp_dir("dst2").join("second");
        if !s.link(&id, &dst).unwrap() {
            // hardlinks unavailable on this filesystem
            return;
        }
        assert_eq!(fs::read(&dst).unwrap(), content);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn machine_key_roundtrip() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = temp_dir("key");
        set_home(&dir);
        let priv_path = machine_key().unwrap();
        assert!(priv_path.exists());
        let pub_hex = machine_public_key();
        assert_eq!(pub_hex.len(), 64);
        assert!(!public_key_pem().is_empty());
        assert!(cache_key().is_some());
        // Second call reuses the same key.
        assert_eq!(machine_key().unwrap(), priv_path);
        assert_eq!(machine_public_key(), pub_hex);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn anchors_roundtrip_and_chain() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = temp_dir("anchors");
        set_home(&dir);
        record_anchor(Anchor {
            case_id: "C1".into(),
            round: 1,
            seals_digest: "abc".into(),
            signer: "key1".into(),
            package: "/cases/C1.adfir".into(),
            ts_utc: String::new(),
        })
        .unwrap();
        record_anchor(Anchor {
            case_id: "C1".into(),
            round: 2,
            seals_digest: "def".into(),
            package: "/cases/C1.adfir".into(),
            ..Default::default()
        })
        .unwrap();
        let latest = latest_anchor("C1", "/cases/C1.adfir").unwrap().unwrap();
        assert_eq!(latest.round, 2);
        assert_eq!(latest.seals_digest, "def");
        let (all, intact) = anchors_for_case("C1", "/cases/C1.adfir").unwrap();
        assert!(intact);
        assert_eq!(all.len(), 2);
        assert!(latest_anchor("C1", "/other").unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn gc_only_removes_unreferenced_blobs() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = temp_dir("gc");
        set_home(&dir);
        let mut s = Shared::open().unwrap();
        let case_dir = temp_dir("gc-case");
        let adopt = |name: &str, content: &str| -> String {
            let external = case_dir.join(name);
            fs::write(&external, content).unwrap();
            let id = sha256_hex(content.as_bytes());
            s.adopt(&id, &external).unwrap();
            id
        };
        let referenced = adopt("live", "still in a case");
        let orphan = adopt("dead", "no case wants this");
        // Link the referenced blob into the case dir so its link count > 1.
        let linked = case_dir.join("linked");
        assert!(s.link(&referenced, &linked).unwrap());
        // Remove the orphan's external copy: store holds the only link.
        fs::remove_file(case_dir.join("dead")).unwrap();
        let st = status().unwrap();
        assert_eq!(st.unreferenced, 1, "status: {st:?}");
        let dry = gc(true).unwrap();
        assert_eq!(dry.removed, 1);
        assert!(s.dir.join(&orphan[..2]).join(&orphan).exists());
        let got = gc(false).unwrap();
        assert_eq!(got.removed, 1);
        assert!(!s.dir.join(&orphan[..2]).join(&orphan).exists());
        assert!(s.dir.join(&referenced[..2]).join(&referenced).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hmac_sha256_known_vector() {
        // RFC 4231 test case 1.
        let got = hmac_sha256(&[0x0b; 20], b"Hi There");
        assert_eq!(
            hex_encode(&got),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}
