use std::path::Path;

use dfir_ai_core::{ArtifactMetadata, EvidenceState};
#[cfg(unix)]
use rustix::fd::AsFd;
#[cfg(unix)]
use rustix::fs::{fstat, open, openat, FileType, Mode, OFlags};
use sha2::{Digest, Sha256};
#[cfg(windows)]
use std::fs::File;
#[cfg(windows)]
use std::io::Read;
use thiserror::Error;

pub const MAX_COLLECT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CollectError {
    #[cfg(unix)]
    #[error("io error: {0}")]
    Io(#[from] rustix::io::Errno),

    #[cfg(windows)]
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("path is not a regular file: {0}")]
    NotRegularFile(String),

    #[error("file exceeds maximum size {limit} bytes: {path}")]
    TooLarge { path: String, limit: u64 },

    #[error("invalid file stat size")]
    InvalidStat,

    #[error("path has no parent directory: {0}")]
    MissingParent(String),

    #[error("path has no file name: {0}")]
    MissingFileName(String),

    #[error("{0}")]
    Msg(String),
}

impl CollectError {
    pub fn msg<S: Into<String>>(s: S) -> Self {
        Self::Msg(s.into())
    }
}

/// Build a `CollectError::Io` from any `std::io::Error` (unix stores the
/// raw `Errno`, windows stores the error itself).
pub fn io_error(e: std::io::Error) -> CollectError {
    #[cfg(unix)]
    {
        let errno = e
            .raw_os_error()
            .map(rustix::io::Errno::from_raw_os_error)
            .unwrap_or_else(|| rustix::io::Errno::from_raw_os_error(0));
        CollectError::Io(errno)
    }
    #[cfg(windows)]
    {
        CollectError::Io(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedArtifact {
    pub metadata: ArtifactMetadata,
    pub bytes_read: u64,
}

enum FileHandle {
    #[cfg(unix)]
    Unix(rustix::fd::OwnedFd),
    #[cfg(windows)]
    Windows(File),
}

impl FileHandle {
    fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, CollectError> {
        match self {
            #[cfg(unix)]
            Self::Unix(fd) => Ok(rustix::io::read(fd.as_fd(), buf)?),
            #[cfg(windows)]
            Self::Windows(file) => file.read(buf).map_err(CollectError::Io),
        }
    }
}

#[cfg(unix)]
fn open_regular_file(path: &Path) -> Result<(FileHandle, u64), CollectError> {
    let parent = path
        .parent()
        .ok_or_else(|| CollectError::MissingParent(path.display().to_string()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| CollectError::MissingFileName(path.display().to_string()))?;
    let parent_fd = open(
        parent,
        OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let fd = openat(
        &parent_fd,
        file_name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let stat = fstat(&fd)?;
    if !matches!(FileType::from_raw_mode(stat.st_mode), FileType::RegularFile) {
        return Err(CollectError::NotRegularFile(path.display().to_string()));
    }
    let size = u64::try_from(stat.st_size).map_err(|_| CollectError::InvalidStat)?;
    Ok((FileHandle::Unix(fd), size))
}

#[cfg(windows)]
fn open_regular_file(path: &Path) -> Result<(FileHandle, u64), CollectError> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(CollectError::NotRegularFile(path.display().to_string()));
    }
    Ok((FileHandle::Windows(file), metadata.len()))
}

pub fn collect_file(
    path: &Path,
    prev_chain_hash: Option<String>,
    collected_at: &str,
) -> Result<CollectedArtifact, CollectError> {
    let (mut handle, size) = open_regular_file(path)?;
    if size > MAX_COLLECT_BYTES {
        return Err(CollectError::TooLarge {
            path: path.display().to_string(),
            limit: MAX_COLLECT_BYTES,
        });
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut bytes_read: u64 = 0;
    loop {
        let n = handle.read_chunk(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        bytes_read += n as u64;
        if bytes_read > MAX_COLLECT_BYTES {
            return Err(CollectError::TooLarge {
                path: path.display().to_string(),
                limit: MAX_COLLECT_BYTES,
            });
        }
    }
    let sha256 = hex_encode(&hasher.finalize());
    Ok(CollectedArtifact {
        metadata: ArtifactMetadata {
            id: sha256.clone(),
            sha256: sha256.clone(),
            size_bytes: bytes_read,
            source: path.display().to_string(),
            collected_at: collected_at.to_string(),
            prev_chain_hash,
            state: EvidenceState::Hashed,
            dedup_key: sha256,
        },
        bytes_read,
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// ---------------------------------------------------------------------------
// Manifest-driven collection (port of .reference/internal/collector).
//
// The Rust `dfir-ai-casepkg` crate has no `Builder` yet (only
// `create_package`/`add_artifact`) and it depends on this crate, so a
// casepkg dependency here would be a cycle. Collection therefore takes a
// generic `Ingest` sink: a callback/closure-style builder. `InMemoryBuilder`
// is the reference sink; a future casepkg `Builder` can implement `Ingest`
// without changing `run`/`ingest_files`/`ingest_loose_sessions`.
// Discovery is serial and in manifest order, so results are deterministic
// regardless of `jobs` (retained for API compatibility).
// ---------------------------------------------------------------------------

use std::collections::{HashMap, HashSet};
use std::path::{Component, PathBuf};
use std::sync::{Arc, Mutex};

use dfir_ai_products::{ManifestEntry, Product, ProductManifest};

pub const DEFAULT_MAX_FILE_BYTES: u64 = 512 << 20;
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 8 << 30;
pub const MAX_JOBS: usize = 8;

pub const STATUS_OK: &str = "OK";
pub const STATUS_ACCESS_DENIED: &str = "ACCESS_DENIED";
pub const STATUS_SKIPPED_BOUND: &str = "SKIPPED_BOUND_EXCEEDED";
pub const STATUS_SKIPPED_TYPE: &str = "SKIPPED_IRREGULAR_TYPE";
pub const STATUS_SKIPPED_POLICY: &str = "SKIPPED_BY_POLICY";
pub const STATUS_NOT_PRESENT: &str = "NOT_PRESENT";
pub const STATUS_SYMLINK: &str = "SYMLINK_NOT_FOLLOWED";
pub const STATUS_ERROR: &str = "ERROR";
pub const METHOD_METADATA_ONLY: &str = "metadata_only";
pub const METHOD_CARRIED_FORWARD: &str = "carried_forward";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRecord {
    pub artifact_id: String,
    pub source_path: String,
    pub logical_path: String,
    pub host: String,
    pub user: String,
    pub product: String,
    pub collector_rule: String,
    pub artifact_type: String,
    pub sensitivity: String,
    pub size: u64,
    pub mode: String,
    pub status: String,
    pub method: String,
    pub error: String,
    pub symlink_target: String,
}

impl Default for ArtifactRecord {
    fn default() -> Self {
        Self {
            artifact_id: String::new(),
            source_path: String::new(),
            logical_path: String::new(),
            host: String::new(),
            user: String::new(),
            product: String::new(),
            collector_rule: String::new(),
            artifact_type: String::new(),
            sensitivity: String::new(),
            size: 0,
            mode: String::new(),
            status: STATUS_OK.into(),
            method: String::new(),
            error: String::new(),
            symlink_target: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub acquired: u64,
    pub carried: u64,
    pub symlinks: u64,
    pub skipped: u64,
    pub failed: u64,
    pub not_present: u64,
    pub total_bytes: u64,
    pub read_bytes: u64,
    pub processed: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Survey {
    pub files: u64,
    pub bytes: u64,
    pub skipped: u64,
    pub carried: u64,
    pub read_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub path: PathBuf,
    pub user: String,
    pub products: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSpec {
    pub path: PathBuf,
    pub entry: ManifestEntry,
    pub product: String,
}

pub type ProgressCallback = Arc<Mutex<dyn FnMut(&Stats) + Send>>;
pub type PaceCallback = Arc<dyn Fn(u64) -> Result<(), String> + Send + Sync>;
pub type UnchangedCallback = Arc<dyn Fn(&Path, &std::fs::Metadata) -> bool + Send + Sync>;

#[derive(Default)]
pub struct Options {
    pub profile_root: PathBuf,
    pub config_root: PathBuf,
    pub system_root: PathBuf,
    pub host: String,
    pub user: String,
    pub product: String,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub jobs: usize,
    pub recollect: bool,
    pub full_content: bool,
    pub skip_paths: HashSet<PathBuf>,
    pub progress: Option<ProgressCallback>,
    pub pace: Option<PaceCallback>,
    pub unchanged: Option<UnchangedCallback>,
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("profile_root", &self.profile_root)
            .field("config_root", &self.config_root)
            .field("system_root", &self.system_root)
            .field("host", &self.host)
            .field("user", &self.user)
            .field("product", &self.product)
            .field("max_file_bytes", &self.max_file_bytes)
            .field("max_total_bytes", &self.max_total_bytes)
            .field("jobs", &self.jobs)
            .field("recollect", &self.recollect)
            .field("full_content", &self.full_content)
            .field("skip_paths", &self.skip_paths)
            .field("progress", &self.progress.is_some())
            .field("pace", &self.pace.is_some())
            .field("unchanged", &self.unchanged.is_some())
            .finish()
    }
}
impl Clone for Options {
    fn clone(&self) -> Self {
        Self {
            profile_root: self.profile_root.clone(),
            config_root: self.config_root.clone(),
            system_root: self.system_root.clone(),
            host: self.host.clone(),
            user: self.user.clone(),
            product: self.product.clone(),
            max_file_bytes: self.max_file_bytes,
            max_total_bytes: self.max_total_bytes,
            jobs: self.jobs,
            recollect: self.recollect,
            full_content: self.full_content,
            skip_paths: self.skip_paths.clone(),
            progress: self.progress.clone(),
            pace: self.pace.clone(),
            unchanged: self.unchanged.clone(),
        }
    }
}
impl Options {
    pub fn normalized(mut self) -> Self {
        if self.max_file_bytes == 0 {
            self.max_file_bytes = DEFAULT_MAX_FILE_BYTES;
        }
        if self.max_total_bytes == 0 {
            self.max_total_bytes = DEFAULT_MAX_TOTAL_BYTES;
        }
        if self.jobs == 0 || self.jobs > MAX_JOBS {
            self.jobs = MAX_JOBS.min(
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1),
            );
        }
        self
    }
}

pub trait Ingest {
    fn ingest(
        &mut self,
        artifact: CollectedArtifact,
        record: ArtifactRecord,
    ) -> Result<(), CollectError>;
    fn record(&mut self, record: ArtifactRecord) -> Result<(), CollectError>;
    fn carried(&mut self, record: ArtifactRecord) -> Result<(), CollectError> {
        self.record(record)
    }
}

#[derive(Debug, Default)]
pub struct InMemoryBuilder {
    pub artifacts: Vec<CollectedArtifact>,
    pub records: Vec<ArtifactRecord>,
}

impl Ingest for InMemoryBuilder {
    fn ingest(
        &mut self,
        artifact: CollectedArtifact,
        record: ArtifactRecord,
    ) -> Result<(), CollectError> {
        self.artifacts.push(artifact);
        self.records.push(record);
        Ok(())
    }
    fn record(&mut self, record: ArtifactRecord) -> Result<(), CollectError> {
        self.records.push(record);
        Ok(())
    }
    fn carried(&mut self, record: ArtifactRecord) -> Result<(), CollectError> {
        self.records.push(record);
        Ok(())
    }
}

fn collected_at_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

fn mode_string(md: &std::fs::Metadata) -> String {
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

fn is_permission(err: &std::io::Error) -> bool {
    matches!(err.kind(), std::io::ErrorKind::PermissionDenied)
}

pub fn expand(pattern: &str, opts: &Options) -> Option<String> {
    let mut out = pattern.to_string();
    out = out.replace("${PROFILE_ROOT}", &opts.profile_root.display().to_string());
    out = out.replace("${CONFIG_ROOT}", &opts.config_root.display().to_string());
    let system_root = opts.system_root.display().to_string();
    let system_root = system_root.trim_end_matches(['/', '\\']);
    out = out.replace("${SYSTEM_ROOT}", system_root);
    if out.contains("${") {
        return None;
    }
    Some(out)
}

pub fn logical_path(path: &Path, opts: &Options) -> String {
    for root in [&opts.profile_root, &opts.system_root] {
        if root.as_os_str().is_empty() {
            continue;
        }
        if let Ok(rel) = path.strip_prefix(root) {
            if !rel.as_os_str().is_empty() {
                return rel.to_string_lossy().replace('\\', "/");
            }
        }
    }
    path.to_string_lossy().replace('\\', "/")
}

pub fn excluded_by_policy(path: &Path) -> bool {
    let p = path.to_string_lossy().replace('\\', "/");
    for seg in p.split('/') {
        if seg == "node_modules" {
            return true;
        }
    }
    for suffix in ["/.git/objects", "/.git/lfs", "/.git/modules"] {
        if p.ends_with(suffix) || p.contains(&format!("{suffix}/")) {
            return true;
        }
    }
    false
}

struct Runner<'a, B: Ingest> {
    builder: &'a mut B,
    opts: Options,
    stats: Stats,
    planned: u64,
    linked: HashSet<String>,
}

impl<B: Ingest> Runner<'_, B> {
    fn base_record(&self, entry: &ManifestEntry, path: &Path) -> ArtifactRecord {
        ArtifactRecord {
            source_path: path.display().to_string(),
            logical_path: logical_path(path, &self.opts),
            host: self.opts.host.clone(),
            user: self.opts.user.clone(),
            product: self.opts.product.clone(),
            collector_rule: entry.id.clone(),
            artifact_type: entry.category.clone().unwrap_or_default(),
            sensitivity: entry.sensitivity.clone().unwrap_or_default(),
            ..Default::default()
        }
    }

    fn fire_progress(&self) {
        if let Some(progress) = &self.opts.progress {
            if let Ok(mut cb) = progress.lock() {
                cb(&self.stats);
            }
        }
    }

    fn emit_record(&mut self, rec: ArtifactRecord) -> Result<(), CollectError> {
        self.stats.processed += 1;
        match rec.status.as_str() {
            STATUS_SYMLINK => self.stats.symlinks += 1,
            STATUS_NOT_PRESENT => self.stats.not_present += 1,
            STATUS_SKIPPED_BOUND | STATUS_SKIPPED_TYPE | STATUS_SKIPPED_POLICY => {
                self.stats.skipped += 1
            }
            STATUS_ERROR | STATUS_ACCESS_DENIED => self.stats.failed += 1,
            _ => {}
        }
        let _ = self.builder.record(rec);
        self.fire_progress();
        Ok(())
    }

    fn emit_carried(&mut self, rec: ArtifactRecord) -> Result<(), CollectError> {
        self.stats.processed += 1;
        self.stats.carried += 1;
        self.stats.total_bytes += rec.size;
        let _ = self.builder.carried(rec);
        self.fire_progress();
        Ok(())
    }

    fn record_absent(&mut self, entry: &ManifestEntry, path: &Path) {
        let mut rec = self.base_record(entry, path);
        rec.status = STATUS_NOT_PRESENT.into();
        rec.method = METHOD_METADATA_ONLY.into();
        let _ = self.emit_record(rec);
    }

    fn record_failure(&mut self, entry: &ManifestEntry, path: &Path, err: &std::io::Error) {
        let mut rec = self.base_record(entry, path);
        rec.status = if is_permission(err) {
            STATUS_ACCESS_DENIED.into()
        } else {
            STATUS_ERROR.into()
        };
        rec.error = err.to_string();
        let _ = self.emit_record(rec);
    }

    fn record_excluded_tree(&mut self, entry: &ManifestEntry, dir: &Path) {
        let mut files: u64 = 0;
        let mut bytes: u64 = 0;
        count_tree(dir, &mut files, &mut bytes);
        let mut rec = self.base_record(entry, dir);
        rec.status = STATUS_SKIPPED_POLICY.into();
        rec.size = bytes;
        rec.error = format!(
            "subtree excluded by default policy ({}): {files} file(s), {bytes} bytes not collected; use --full-plugins to include it",
            dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
        );
        let _ = self.emit_record(rec);
    }

    fn collect_pattern(
        &mut self,
        entry: &ManifestEntry,
        pattern: &str,
    ) -> Result<(), CollectError> {
        if pattern.ends_with("/**") || pattern.ends_with("\\**") {
            let base = pattern
                .trim_end_matches("/**")
                .trim_end_matches("\\**")
                .trim_end_matches(['/', '\\']);
            if has_glob(base) {
                for m in expand_glob(base) {
                    if self.through_symlink(entry, base, &m) {
                        continue;
                    }
                    self.walk_tree(entry, &m)?;
                }
                return Ok(());
            }
            return self.walk_tree(entry, Path::new(base));
        }
        if has_glob(pattern) {
            for m in expand_glob(pattern) {
                if !self.through_symlink(entry, pattern, &m) {
                    self.ingest_path(entry, &m);
                }
            }
            return Ok(());
        }
        match std::fs::symlink_metadata(pattern) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.record_absent(entry, Path::new(pattern));
            }
            Err(e) => self.record_failure(entry, Path::new(pattern), &e),
            Ok(_) => self.ingest_path(entry, Path::new(pattern)),
        }
        Ok(())
    }

    fn through_symlink(&mut self, entry: &ManifestEntry, pattern: &str, matched: &Path) -> bool {
        let Some(dir) = symlinked_dir(pattern, matched) else {
            return false;
        };
        let key = dir.display().to_string();
        if self.linked.insert(key) {
            self.ingest_path(entry, &dir);
        }
        true
    }

    fn walk_tree(&mut self, entry: &ManifestEntry, base: &Path) -> Result<(), CollectError> {
        match std::fs::symlink_metadata(base) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.record_absent(entry, base);
                return Ok(());
            }
            Err(e) => {
                self.record_failure(entry, base, &e);
                return Ok(());
            }
            Ok(md) if !md.is_dir() => {
                self.ingest_path(entry, base);
                return Ok(());
            }
            Ok(_) => {}
        }
        self.walk_dir(entry, base, base)?;
        Ok(())
    }

    fn walk_dir(
        &mut self,
        entry: &ManifestEntry,
        base: &Path,
        dir: &Path,
    ) -> Result<(), CollectError> {
        let mut children: Vec<PathBuf> = Vec::new();
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) => {
                self.record_failure(entry, dir, &e);
                return Ok(());
            }
        };
        for item in rd.flatten() {
            children.push(item.path());
        }
        children.sort();
        for child in children {
            let md = match std::fs::symlink_metadata(&child) {
                Ok(md) => md,
                Err(e) => {
                    self.record_failure(entry, &child, &e);
                    continue;
                }
            };
            if md.is_dir() {
                if !self.opts.full_content
                    && child != base
                    && (child.file_name().is_some_and(|n| n == "node_modules")
                        || excluded_by_policy(&child))
                {
                    self.record_excluded_tree(entry, &child);
                    continue;
                }
                self.walk_dir(entry, base, &child)?;
            } else {
                self.ingest_path(entry, &child);
            }
        }
        Ok(())
    }

    fn ingest_path(&mut self, entry: &ManifestEntry, path: &Path) {
        let md = match std::fs::symlink_metadata(path) {
            Ok(md) => md,
            Err(e) => {
                self.record_failure(entry, path, &e);
                return;
            }
        };
        let mut rec = self.base_record(entry, path);
        rec.size = md.len();
        rec.mode = mode_string(&md);
        let ft = md.file_type();
        if ft.is_symlink() {
            if let Ok(target) = std::fs::read_link(path) {
                rec.symlink_target = target.display().to_string();
            }
            rec.status = STATUS_SYMLINK.into();
            let _ = self.emit_record(rec);
            return;
        }
        if md.is_dir() {
            return;
        }
        if !ft.is_file() {
            rec.status = STATUS_SKIPPED_TYPE.into();
            let _ = self.emit_record(rec);
            return;
        }
        if rec.size > self.opts.max_file_bytes {
            rec.status = STATUS_SKIPPED_BOUND.into();
            rec.error = format!(
                "size {} exceeds per-artifact bound {}",
                rec.size, self.opts.max_file_bytes
            );
            let _ = self.emit_record(rec);
            return;
        }
        if self.planned.saturating_add(rec.size) > self.opts.max_total_bytes {
            rec.status = STATUS_SKIPPED_BOUND.into();
            rec.error = format!(
                "package bound {} would be exceeded",
                self.opts.max_total_bytes
            );
            let _ = self.emit_record(rec);
            return;
        }
        self.planned += rec.size;
        if !self.opts.recollect {
            if let Some(unchanged) = &self.opts.unchanged {
                if unchanged(path, &md) {
                    rec.status = STATUS_OK.into();
                    rec.method = METHOD_CARRIED_FORWARD.into();
                    let _ = self.emit_carried(rec);
                    return;
                }
            }
        }
        if let Some(pace) = &self.opts.pace {
            if let Err(reason) = pace(rec.size) {
                rec.status = STATUS_ERROR.into();
                rec.error = reason;
                let _ = self.emit_record(rec);
                return;
            }
        }
        match collect_file(path, None, &collected_at_now()) {
            Ok(artifact) => {
                rec.artifact_id = artifact.metadata.sha256.clone();
                rec.status = STATUS_OK.into();
                self.stats.processed += 1;
                self.stats.acquired += 1;
                self.stats.total_bytes += artifact.bytes_read;
                self.stats.read_bytes += artifact.bytes_read;
                let _ = self.builder.ingest(artifact, rec);
                self.fire_progress();
            }
            Err(e) => self.record_failure(entry, path, &std::io::Error::other(e.to_string())),
        }
    }
}

fn count_tree(dir: &Path, files: &mut u64, bytes: &mut u64) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let Ok(md) = std::fs::symlink_metadata(&child) else {
            continue;
        };
        if md.is_dir() {
            count_tree(&child, files, bytes);
        } else {
            *files += 1;
            *bytes += md.len();
        }
    }
}

fn has_glob(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

fn symlinked_dir(pattern: &str, matched: &Path) -> Option<PathBuf> {
    let mut root = PathBuf::from(pattern);
    while root.to_string_lossy().contains(['*', '?', '[']) {
        root = root.parent()?.to_path_buf();
    }
    let rel = matched.strip_prefix(&root).ok()?;
    let mut cur = root.clone();
    let mut comps: Vec<_> = rel.components().collect();
    if comps.is_empty() {
        return None;
    }
    comps.pop();
    for comp in comps {
        if let Component::Normal(name) = comp {
            cur.push(name);
            if let Ok(md) = std::fs::symlink_metadata(&cur) {
                if !md.is_dir() {
                    return Some(cur);
                }
            }
        }
    }
    None
}

fn expand_glob(pattern: &str) -> Vec<PathBuf> {
    let mut results: Vec<PathBuf> = vec![PathBuf::new()];
    for comp in Path::new(pattern).components() {
        match comp {
            Component::RootDir => {
                // On Windows the Prefix ("C:") and RootDir arrive as two
                // components; a bare "C:" is relative, so append the
                // separator to make it a rooted path.
                results = results
                    .into_iter()
                    .map(|r| {
                        let mut s = r.to_string_lossy().into_owned();
                        if s.is_empty() {
                            s = "/".to_string();
                        } else if s.ends_with(':') {
                            s.push('\\');
                        }
                        PathBuf::from(s)
                    })
                    .collect();
            }
            Component::Prefix(p) => results = vec![PathBuf::from(p.as_os_str())],
            Component::CurDir => {}
            Component::ParentDir => {
                results = results.into_iter().map(|p| p.join("..")).collect();
            }
            Component::Normal(name) => {
                let name_str = name.to_string_lossy();
                if has_glob(&name_str) {
                    let mut next = Vec::new();
                    for base in &results {
                        if let Ok(rd) = std::fs::read_dir(base) {
                            let mut names: Vec<_> = rd.flatten().map(|e| e.path()).collect();
                            names.sort();
                            for p in names {
                                if let Some(fname) = p.file_name() {
                                    if segment_matches(&name_str, &fname.to_string_lossy()) {
                                        next.push(p);
                                    }
                                }
                            }
                        }
                    }
                    results = next;
                } else {
                    results = results.into_iter().map(|p| p.join(name)).collect();
                }
            }
        }
    }
    results
}

fn segment_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    segment_matches_rec(&p, &t)
}

fn segment_matches_rec(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    match p[0] {
        '*' => {
            for skip in 0..=t.len() {
                if segment_matches_rec(&p[1..], &t[skip..]) {
                    return true;
                }
            }
            false
        }
        '?' => !t.is_empty() && segment_matches_rec(&p[1..], &t[1..]),
        '[' => {
            if t.is_empty() {
                return false;
            }
            let mut i = 1;
            let negated = i < p.len() && (p[i] == '!' || p[i] == '^');
            if negated {
                i += 1;
            }
            let mut matched = false;
            while i < p.len() && p[i] != ']' {
                if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
                    if p[i] <= t[0] && t[0] <= p[i + 2] {
                        matched = true;
                    }
                    i += 3;
                } else {
                    if p[i] == t[0] {
                        matched = true;
                    }
                    i += 1;
                }
            }
            if i >= p.len() {
                return t[0] == '[' && segment_matches_rec(&p[1..], &t[1..]);
            }
            if matched != negated {
                segment_matches_rec(&p[i + 1..], &t[1..])
            } else {
                false
            }
        }
        c => !t.is_empty() && t[0] == c && segment_matches_rec(&p[1..], &t[1..]),
    }
}

pub fn run<B: Ingest>(
    builder: &mut B,
    manifest: &ProductManifest,
    opts: Options,
) -> Result<Stats, CollectError> {
    let opts = opts.normalized();
    let mut runner = Runner {
        builder,
        opts,
        stats: Stats::default(),
        planned: 0,
        linked: HashSet::new(),
    };
    for entry in &manifest.entries {
        for pattern in &entry.paths {
            let Some(resolved) = expand(pattern, &runner.opts) else {
                continue;
            };
            runner.collect_pattern(entry, &resolved)?;
        }
    }
    Ok(std::mem::take(&mut runner.stats))
}

pub fn ingest_files<B: Ingest>(
    builder: &mut B,
    files: &[FileSpec],
    opts: Options,
) -> Result<Stats, CollectError> {
    let opts = opts.normalized();
    let mut order: Vec<String> = Vec::new();
    let mut by_product: HashMap<String, Vec<&FileSpec>> = HashMap::new();
    for f in files {
        let pid = if f.product.is_empty() {
            opts.product.clone()
        } else {
            f.product.clone()
        };
        if !by_product.contains_key(&pid) {
            order.push(pid.clone());
        }
        by_product.entry(pid).or_default().push(f);
    }
    let mut total = Stats::default();
    for pid in &order {
        let mut o = opts.clone();
        o.product = pid.clone();
        let mut runner = Runner {
            builder,
            opts: o,
            stats: Stats::default(),
            planned: 0,
            linked: HashSet::new(),
        };
        for f in &by_product[pid] {
            runner.ingest_path(&f.entry, &f.path);
        }
        total.acquired += runner.stats.acquired;
        total.carried += runner.stats.carried;
        total.symlinks += runner.stats.symlinks;
        total.skipped += runner.stats.skipped;
        total.failed += runner.stats.failed;
        total.not_present += runner.stats.not_present;
        total.total_bytes += runner.stats.total_bytes;
        total.read_bytes += runner.stats.read_bytes;
        total.processed += runner.stats.processed;
    }
    Ok(total)
}

pub fn ingest_loose_sessions<B: Ingest>(
    builder: &mut B,
    root: &Path,
    opts: Options,
) -> Result<Stats, CollectError> {
    let opts = opts.normalized();
    let entry = ManifestEntry {
        id: "archive.sessions".into(),
        paths: Vec::new(),
        category: Some("agent_session".into()),
        sensitivity: Some("high".into()),
        platforms: Vec::new(),
    };
    let mut runner = Runner {
        builder,
        opts,
        stats: Stats::default(),
        planned: 0,
        linked: HashSet::new(),
    };
    let mut children: Vec<PathBuf> = Vec::new();
    collect_tree_files(root, &mut children);
    children.sort();
    for path in children {
        let lower = path.to_string_lossy().to_lowercase();
        if !lower.ends_with(".json") && !lower.ends_with(".jsonl") {
            continue;
        }
        if runner.opts.skip_paths.contains(&path) {
            continue;
        }
        runner.ingest_path(&entry, &path);
    }
    Ok(std::mem::take(&mut runner.stats))
}

fn collect_tree_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let Ok(md) = std::fs::symlink_metadata(&child) else {
            continue;
        };
        if md.is_dir() {
            collect_tree_files(&child, out);
        } else {
            out.push(child);
        }
    }
}

pub fn discover_profiles(root: &Path, prods: &[Product], max_depth: usize) -> Vec<Profile> {
    let mut out = Vec::new();
    discover_walk(root, prods, max_depth, 0, &mut out);
    out
}

fn discover_walk(
    dir: &Path,
    prods: &[Product],
    max_depth: usize,
    depth: usize,
    out: &mut Vec<Profile>,
) {
    let Ok(md) = std::fs::symlink_metadata(dir) else {
        return;
    };
    if !md.is_dir() || depth > max_depth {
        return;
    }
    let mut found: Vec<String> = Vec::new();
    for p in prods {
        if has_product(dir, p) {
            found.push(p.id.clone());
        }
    }
    if !found.is_empty() {
        found.sort();
        out.push(Profile {
            path: dir.to_path_buf(),
            user: dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            products: found,
        });
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let Ok(md) = std::fs::symlink_metadata(&child) else {
            continue;
        };
        if md.is_dir() {
            discover_walk(&child, prods, max_depth, depth + 1, out);
        }
    }
}

fn has_product(profile: &Path, p: &Product) -> bool {
    for d in &p.config_dirs {
        if let Ok(md) = std::fs::symlink_metadata(profile.join(d)) {
            if md.is_dir() {
                return true;
            }
        }
    }
    for f in &p.config_files {
        if let Ok(md) = std::fs::symlink_metadata(profile.join(f)) {
            if md.is_file() {
                return true;
            }
        }
    }
    false
}

pub fn survey_run(manifest: &ProductManifest, opts: Options) -> Survey {
    let opts = opts.normalized();
    let mut s = Surveyor {
        opts,
        out: Survey::default(),
    };
    for entry in &manifest.entries {
        for pattern in &entry.paths {
            let Some(resolved) = expand(pattern, &s.opts) else {
                continue;
            };
            s.walk(&resolved);
        }
    }
    s.out
}

struct Surveyor {
    opts: Options,
    out: Survey,
}

impl Surveyor {
    fn walk(&mut self, pattern: &str) {
        if pattern.ends_with("/**") || pattern.ends_with("\\**") {
            let base = pattern
                .trim_end_matches("/**")
                .trim_end_matches("\\**")
                .trim_end_matches(['/', '\\']);
            if has_glob(base) {
                for m in expand_glob(base) {
                    if symlinked_dir(base, &m).is_none() {
                        self.tree(&m);
                    }
                }
                return;
            }
            self.tree(Path::new(base));
            return;
        }
        if has_glob(pattern) {
            for m in expand_glob(pattern) {
                if symlinked_dir(pattern, &m).is_none() {
                    self.file(&m);
                }
            }
            return;
        }
        self.file(Path::new(pattern));
    }

    fn tree(&mut self, base: &Path) {
        let Ok(md) = std::fs::symlink_metadata(base) else {
            return;
        };
        if !md.is_dir() {
            self.file(base);
            return;
        }
        self.walk_dir(base, base);
    }

    fn walk_dir(&mut self, base: &Path, dir: &Path) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let Ok(md) = std::fs::symlink_metadata(&child) else {
                continue;
            };
            if md.is_dir() {
                if !self.opts.full_content
                    && child != base
                    && (child.file_name().is_some_and(|n| n == "node_modules")
                        || excluded_by_policy(&child))
                {
                    continue;
                }
                self.walk_dir(base, &child);
            } else {
                self.file(&child);
            }
        }
    }

    fn file(&mut self, path: &Path) {
        let Ok(md) = std::fs::symlink_metadata(path) else {
            return;
        };
        if md.file_type().is_symlink()
            || md.is_dir()
            || !md.file_type().is_file()
            || md.len() > self.opts.max_file_bytes
            || self.out.bytes.saturating_add(md.len()) > self.opts.max_total_bytes
        {
            if !md.is_dir() {
                self.out.skipped += 1;
            }
            return;
        }
        self.out.files += 1;
        self.out.bytes += md.len();
        if !self.opts.recollect {
            if let Some(unchanged) = &self.opts.unchanged {
                if unchanged(path, &md) {
                    self.out.carried += 1;
                    return;
                }
            }
        }
        self.out.read_bytes += md.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "dfir-ai-collector-{tag}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(root: &Path, rel: &str, content: &str) -> PathBuf {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, content).unwrap();
        p
    }

    fn entry(id: &str, paths: Vec<&str>) -> ManifestEntry {
        ManifestEntry {
            id: id.into(),
            paths: paths.into_iter().map(|s| s.to_string()).collect(),
            category: Some("agent_session".into()),
            sensitivity: Some("high".into()),
            platforms: Vec::new(),
        }
    }

    fn manifest(entries: Vec<ManifestEntry>) -> ProductManifest {
        ProductManifest {
            product: "test".into(),
            entries,
        }
    }

    fn opts(root: &Path) -> Options {
        Options {
            profile_root: root.to_path_buf(),
            config_root: root.join(".claude"),
            system_root: root.to_path_buf(),
            product: "test".into(),
            ..Default::default()
        }
    }

    #[test]
    fn collects_regular_file_and_hashes_it() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("dfir-ai-test-{}-{unique}.txt", std::process::id()));
        std::fs::write(&path, b"dfir-ai evidence").unwrap();
        let artifact = collect_file(&path, None, "unix:0").unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(artifact.bytes_read, 16);
        assert_eq!(artifact.metadata.size_bytes, 16);
        assert_eq!(artifact.metadata.sha256.len(), 64);
        assert_eq!(artifact.metadata.dedup_key, artifact.metadata.sha256);
        assert_eq!(artifact.metadata.state, EvidenceState::Hashed);
    }

    #[test]
    fn run_collects_literal_and_records_absent() {
        let root = temp_root("run");
        write(&root, ".claude/settings.json", "{}");
        let man = manifest(vec![entry(
            "test.settings",
            vec![
                "${PROFILE_ROOT}/.claude/settings.json",
                "${PROFILE_ROOT}/.claude/missing.json",
            ],
        )]);
        let mut builder = InMemoryBuilder::default();
        let stats = run(&mut builder, &man, opts(&root)).unwrap();
        assert_eq!(stats.acquired, 1);
        assert_eq!(stats.not_present, 1);
        assert_eq!(builder.artifacts.len(), 1);
        assert_eq!(builder.records.len(), 2);
        assert_eq!(builder.records[0].status, STATUS_OK);
        assert_eq!(builder.records[1].status, STATUS_NOT_PRESENT);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn run_enforces_per_file_bound_and_records_it() {
        let root = temp_root("bound");
        write(&root, "big.jsonl", &"A".repeat(4096));
        write(&root, "small.jsonl", "hi");
        let man = manifest(vec![entry("test.all", vec!["${PROFILE_ROOT}/*.jsonl"])]);
        let mut o = opts(&root);
        o.max_file_bytes = 1024;
        let mut builder = InMemoryBuilder::default();
        let stats = run(&mut builder, &man, o).unwrap();
        assert_eq!(stats.acquired, 1);
        assert_eq!(stats.skipped, 1);
        assert!(builder
            .records
            .iter()
            .any(|r| r.status == STATUS_SKIPPED_BOUND));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn run_tree_excludes_node_modules_but_records_it() {
        let root = temp_root("tree");
        write(&root, ".claude/plugins/p/plugin.json", "{}");
        write(&root, ".claude/plugins/p/node_modules/dep/index.js", "x");
        let man = manifest(vec![entry(
            "test.tree",
            vec!["${PROFILE_ROOT}/.claude/plugins/**"],
        )]);
        let mut builder = InMemoryBuilder::default();
        let stats = run(&mut builder, &man, opts(&root)).unwrap();
        assert_eq!(stats.acquired, 1);
        assert_eq!(stats.skipped, 1);
        assert!(builder
            .records
            .iter()
            .any(|r| r.status == STATUS_SKIPPED_POLICY && r.error.contains("1 file(s)")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn run_does_not_follow_symlink() {
        let root = temp_root("link");
        let outside = temp_root("outside");
        write(&outside, "secret.txt", "PRIVATE");
        write(&root, ".claude/real.jsonl", "real");
        let link = root.join(".claude/link.jsonl");
        #[cfg(unix)]
        let link_ok = std::os::unix::fs::symlink(outside.join("secret.txt"), &link).is_ok();
        #[cfg(windows)]
        let link_ok = std::os::windows::fs::symlink_file(outside.join("secret.txt"), &link).is_ok();
        if !link_ok {
            let _ = std::fs::remove_dir_all(&root);
            let _ = std::fs::remove_dir_all(&outside);
            return;
        }
        let man = manifest(vec![entry(
            "test.glob",
            vec!["${PROFILE_ROOT}/.claude/*.jsonl"],
        )]);
        let mut builder = InMemoryBuilder::default();
        let stats = run(&mut builder, &man, opts(&root)).unwrap();
        assert_eq!(stats.symlinks, 1);
        assert_eq!(stats.acquired, 1);
        assert!(!builder
            .artifacts
            .iter()
            .any(|a| a.metadata.source.contains("secret")));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn ingest_files_groups_by_product_in_first_seen_order() {
        let root = temp_root("files");
        let a = write(&root, "a.json", "a");
        let b = write(&root, "b.json", "b");
        let specs = vec![
            FileSpec {
                path: a.clone(),
                entry: entry("x.a", vec![]),
                product: "p1".into(),
            },
            FileSpec {
                path: b.clone(),
                entry: entry("x.b", vec![]),
                product: "p2".into(),
            },
            FileSpec {
                path: a.clone(),
                entry: entry("x.a2", vec![]),
                product: "p1".into(),
            },
        ];
        let mut builder = InMemoryBuilder::default();
        let stats = ingest_files(&mut builder, &specs, opts(&root)).unwrap();
        assert_eq!(stats.acquired, 3);
        assert_eq!(builder.records[0].product, "p1");
        assert_eq!(builder.records[1].product, "p1");
        assert_eq!(builder.records[2].product, "p2");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ingest_loose_sessions_only_json() {
        let root = temp_root("loose");
        write(&root, "sub/a.json", "{}");
        write(&root, "sub/b.jsonl", "{}\n");
        write(&root, "sub/c.txt", "no");
        let mut builder = InMemoryBuilder::default();
        let stats = ingest_loose_sessions(&mut builder, &root, opts(&root)).unwrap();
        assert_eq!(stats.acquired, 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn discover_profiles_finds_config_dirs() {
        let root = temp_root("disc");
        write(&root, "alice/.claude/settings.json", "{}");
        write(&root, "bob/.codex/config.toml", "x");
        write(&root, "carol/notes.txt", "no");
        let prods = vec![
            Product {
                id: "claude-code".into(),
                name: "Claude".into(),
                config_dirs: vec![".claude".into()],
                config_files: vec![],
                config_env: None,
                binaries: vec![],
            },
            Product {
                id: "codex-cli".into(),
                name: "Codex".into(),
                config_dirs: vec![],
                config_files: vec![".codex/config.toml".into()],
                config_env: None,
                binaries: vec![],
            },
        ];
        let found = discover_profiles(&root, &prods, 4);
        assert_eq!(found.len(), 2);
        assert!(found
            .iter()
            .any(|p| p.user == "alice" && p.products == vec!["claude-code".to_string()]));
        assert!(found
            .iter()
            .any(|p| p.user == "bob" && p.products == vec!["codex-cli".to_string()]));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn survey_counts_without_reading() {
        let root = temp_root("survey");
        write(&root, ".claude/a.jsonl", "hello");
        write(&root, ".claude/b.jsonl", "world!");
        let man = manifest(vec![entry("test.tree", vec!["${PROFILE_ROOT}/.claude/**"])]);
        let s = survey_run(&man, opts(&root));
        assert_eq!(s.files, 2);
        assert_eq!(s.bytes, 11);
        assert_eq!(s.read_bytes, 11);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn expand_unresolved_returns_none() {
        let o = opts(Path::new("/tmp/x"));
        assert!(expand("${UNKNOWN}/x", &o).is_none());
        assert_eq!(expand("${PROFILE_ROOT}/a", &o).unwrap(), "/tmp/x/a");
    }

    #[test]
    fn glob_segment_matching() {
        assert!(segment_matches("*.jsonl", "a.jsonl"));
        assert!(!segment_matches("*.jsonl", "a.json"));
        assert!(segment_matches("s??.jsonl", "s01.jsonl"));
        assert!(segment_matches("[a-c]*", "b.txt"));
        assert!(!segment_matches("[a-c]*", "d.txt"));
    }

    #[test]
    fn pace_refusal_records_error() {
        let root = temp_root("pace");
        write(&root, "a.jsonl", "data");
        let man = manifest(vec![entry("test.one", vec!["${PROFILE_ROOT}/a.jsonl"])]);
        let mut o = opts(&root);
        o.pace = Some(Arc::new(|_size: u64| Err("disk full".to_string())));
        let mut builder = InMemoryBuilder::default();
        let stats = run(&mut builder, &man, o).unwrap();
        assert_eq!(stats.failed, 1);
        assert_eq!(builder.records[0].error, "disk full");
        let _ = std::fs::remove_dir_all(&root);
    }
}
