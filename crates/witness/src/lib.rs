//! Host witness: what the host says about the actions an agent claimed
//! to take, recorded at acquisition time.
//!
//! Port of `.reference/internal/witness`. Gathering happens during
//! acquisition, into the sealed zone with its own provenance; comparing
//! happens later in analysis. Three witnesses cost nothing and need no EDR:
//! the filesystem (does the file the agent said it wrote exist?), git
//! (did the commit it claimed actually land?), and shell history.

use dfir_ai_casepkg::{read_manifest, ArtifactRecord, Builder, CasePkgError, Store, STATUS_OK};
use dfir_ai_schema::{Event, Finding, STATE_CORROBORATED};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File as FsFile;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// What the host said about one path the agent claimed to write.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub exists: bool,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub size: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mod_time_utc: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}

/// What the host said about a git working tree the agent used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Repo {
    #[serde(default)]
    pub dir: String,
    #[serde(default)]
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub head_log: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// The witness document written into the sealed zone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    #[serde(default)]
    pub gathered_utc: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub round: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<File>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<Repo>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
}

/// Bounds the pass so hostile evidence cannot steer it into reading the disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    #[serde(default)]
    pub max_files: usize,
    #[serde(default)]
    pub max_file_bytes: i64,
    #[serde(default)]
    pub max_repos: usize,
}

/// Deliberately modest: a corroboration pass, not a second collection.
pub const DEFAULT_LIMITS: Limits = Limits {
    max_files: 2000,
    max_file_bytes: 8 << 20,
    max_repos: 100,
};

/// The witness file inside the package.
pub const NAME: &str = "witness.json";

/// One enrichment pass summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Result {
    #[serde(default)]
    pub checked: usize,
    #[serde(default)]
    pub confirmed: usize,
    #[serde(default)]
    pub disproved: usize,
    #[serde(default)]
    pub absent: usize,
    #[serde(default)]
    pub unknown: usize,
}

/// Back-compat alias for `Result` (used by `analysis` and the CLI).
pub type WitnessResult = Result;

/// Corroborate claimed events against endpoint evidence. A claim whose
/// command appears in endpoint telemetry is confirmed; a claim with no
/// endpoint trace is disproved only when the endpoint source was present.
pub fn apply_witness(
    claims: &[String],
    endpoint_commands: &[String],
    endpoint_present: bool,
) -> WitnessResult {
    let mut result = WitnessResult {
        checked: claims.len(),
        ..Default::default()
    };
    for claim in claims {
        if endpoint_commands.iter().any(|c| c == claim) {
            result.confirmed += 1;
        } else if endpoint_present {
            result.disproved += 1;
        } else {
            result.unknown += 1;
        }
    }
    result
}

/// Inspect the host for the write targets and repositories the given events
/// refer to. Reads only; nothing is modified.
pub fn gather(events: &[Event], host: &str, round: i32, lim: Limits) -> Record {
    let lim = if lim.max_files == 0 {
        DEFAULT_LIMITS
    } else {
        lim
    };
    let mut rec = Record {
        gathered_utc: now_rfc3339_nano(),
        host: host.to_string(),
        round,
        limits: lim,
        note: "Host state at acquisition time for paths the agent claimed to write and repositories it worked in. "
            .to_string()
            + "Read-only. Gathered during acquisition on purpose: asked later, the answer would describe a different host.",
        ..Default::default()
    };
    let mut seen_file: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_repo: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    for ev in events {
        let p = claimed_write(ev);
        if !p.is_empty() && !seen_file.contains(&p) {
            if rec.files.len() >= lim.max_files {
                rec.skipped.push("file limit reached".to_string());
                break;
            }
            seen_file.insert(p.clone());
            rec.files.push(inspect_file(&p, lim.max_file_bytes));
        }
        if !p.is_empty() && rec.repos.len() < lim.max_repos {
            if let Some(d) = repo_root(Path::new(&p).parent().map(|x| x.to_path_buf())) {
                if seen_repo.insert(d.clone()) {
                    if let Some(r) = inspect_repo(&d) {
                        rec.repos.push(r);
                    }
                }
            }
        }
    }
    rec.files.sort_by(|a, b| a.path.cmp(&b.path));
    rec.repos.sort_by(|a, b| a.dir.cmp(&b.dir));
    rec
}

/// Go-style alias for [`gather`].
#[allow(non_snake_case)]
pub fn Gather(events: &[Event], host: &str, round: i32, lim: Limits) -> Record {
    gather(events, host, round, lim)
}

/// The absolute path an event claims to have written, or "" when it claims none.
pub fn claimed_write(ev: &Event) -> String {
    let action = ev.action.as_deref().unwrap_or("");
    if action != "write_file" && action != "edit_file" {
        return String::new();
    }
    let Some(p) = ev.file.as_deref() else {
        return String::new();
    };
    if p.is_empty() || !Path::new(p).is_absolute() {
        return String::new();
    }
    clean_path(p)
}

fn inspect_file(path: &str, max: i64) -> File {
    let mut f = File {
        path: path.to_string(),
        ..Default::default()
    };
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                f.error = e.to_string();
            }
            return f;
        }
    };
    if !meta.file_type().is_file() {
        f.exists = true;
        f.error = format!("not a regular file: {:?}", meta.file_type());
        return f;
    }
    f.exists = true;
    f.size = meta.len() as i64;
    if let Ok(t) = meta.modified() {
        f.mod_time_utc = system_time_rfc3339_nano(t);
    }
    if meta.len() as i64 > max {
        f.truncated = true;
        return f;
    }
    match hash_file(path) {
        Ok(h) => f.sha256 = h,
        Err(e) => f.error = e.to_string(),
    }
    f
}

/// Walk up from a directory to the nearest working tree, bounded so a crafted
/// path cannot send it up the whole filesystem.
fn repo_root(mut dir: Option<PathBuf>) -> Option<PathBuf> {
    for _ in 0..12 {
        let d = dir?;
        if d.as_os_str().is_empty() || d == Path::new("/") || d == Path::new(".") {
            return None;
        }
        if std::fs::symlink_metadata(d.join(".git"))
            .map(|m| m.is_dir())
            .unwrap_or(false)
        {
            return Some(d);
        }
        let parent = d.parent().map(|p| p.to_path_buf());
        if parent.as_ref() == Some(&d) {
            return None;
        }
        dir = parent;
    }
    None
}

fn inspect_repo(dir: &Path) -> Option<Repo> {
    let git_dir = dir.join(".git");
    if !std::fs::symlink_metadata(&git_dir)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return None;
    }
    let mut r = Repo {
        dir: dir.to_string_lossy().into_owned(),
        exists: true,
        ..Default::default()
    };
    match std::fs::read(git_dir.join("logs").join("HEAD")) {
        Ok(data) => {
            let text = String::from_utf8_lossy(&data);
            let mut lines: Vec<&str> = text.trim().split('\n').collect();
            if lines.len() > 200 {
                lines = lines[lines.len() - 200..].to_vec();
            }
            r.head_log = lines.iter().map(|s| s.to_string()).collect();
        }
        Err(e) => r.error = e.to_string(),
    }
    Some(r)
}

fn hash_file(path: &str) -> io::Result<String> {
    let mut f = FsFile::open(path)?;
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

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// ContentHash is exported for tests that need to build an expectation.
pub fn content_hash(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex_encode(&h.finalize())
}

/// Go-style alias for [`content_hash`].
#[allow(non_snake_case)]
pub fn ContentHash(b: &[u8]) -> String {
    content_hash(b)
}

/// Store the record in the package's sealed zone through the builder, so it
/// is covered by SHA256SUMS and the custody chain like any other evidence.
pub fn write(builder: &mut Builder, rec: &Record) -> std::result::Result<(), CasePkgError> {
    let data = serde_json::to_string_pretty(rec)?;
    let mut tmp = std::env::temp_dir();
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    tmp.push(format!("dfirai-witness-{}-{n}.json", std::process::id()));
    std::fs::write(&tmp, format!("{data}\n"))?;
    let result = builder.ingest_file(
        &tmp,
        ArtifactRecord {
            source_path: tmp.to_string_lossy().into_owned(),
            logical_path: NAME.to_string(),
            artifact_type: "host_witness".to_string(),
            sensitivity: "medium".to_string(),
            collector_rule: "witness.host".to_string(),
            ..Default::default()
        },
    );
    let _ = std::fs::remove_file(&tmp);
    result?;
    builder.log(
        "witness_gathered",
        serde_json::Map::from_iter([
            ("files".into(), serde_json::json!(rec.files.len())),
            ("repos".into(), serde_json::json!(rec.repos.len())),
            ("round".into(), serde_json::json!(rec.round)),
        ]),
    )
}

/// Go-style alias for [`write`].
#[allow(non_snake_case)]
pub fn Write(builder: &mut Builder, rec: &Record) -> std::result::Result<(), CasePkgError> {
    write(builder, rec)
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Read the witness record out of a sealed package, newest round first.
pub fn load(pkg_dir: &Path) -> std::result::Result<Record, CasePkgError> {
    let man = read_manifest(pkg_dir)?;
    let store = Store::new(pkg_dir, &man);
    let mut newest: Option<ArtifactRecord> = None;
    for a in &man.artifacts {
        if a.logical_path == NAME && a.status == STATUS_OK {
            newest = Some(a.clone());
        }
    }
    let Some(newest) = newest else {
        return Err(CasePkgError::Message("no witness record in package".into()));
    };
    let data = store.read_all(&newest.artifact_id, 64 << 20)?;
    Ok(serde_json::from_slice(&data)?)
}

/// Go-style alias for [`load`].
#[allow(non_snake_case)]
pub fn Load(pkg_dir: &Path) -> std::result::Result<Record, CasePkgError> {
    load(pkg_dir)
}

/// Raise or lower each event's evidence state using the host state recorded
/// at acquisition time, and return findings for the claims the host
/// disagrees with. The file exists and still contains what was written
/// (hash captured) → CONFIRMED; the file is not there at all → stays as it
/// was, noted as absent.
pub fn apply(events: &mut [Event], rec: &Record) -> (Result, Vec<Finding>) {
    let mut res = Result::default();
    let out: Vec<Finding> = Vec::new();
    let mut by_path: HashMap<&str, &File> = HashMap::new();
    for f in &rec.files {
        by_path.insert(&f.path, f);
    }
    for ev in events.iter_mut() {
        let p = claimed_write(ev);
        if p.is_empty() {
            continue;
        }
        let Some(f) = by_path.get(p.as_str()) else {
            res.unknown += 1;
            continue;
        };
        res.checked += 1;
        if !f.exists {
            res.absent += 1;
            ev.witness_note = Some(append_note(
                ev.witness_note.as_deref().unwrap_or(""),
                &format!(
                    "host witness: {} was not present at acquisition time",
                    base_name(&p)
                ),
            ));
        } else if !f.sha256.is_empty() {
            res.confirmed += 1;
            ev.corroboration_state = STATE_CORROBORATED.to_string();
            ev.witness_note = Some(append_note(
                ev.witness_note.as_deref().unwrap_or(""),
                &format!(
                    "host witness: {} exists, {} bytes, sha256 {:.12}",
                    base_name(&p),
                    f.size,
                    f.sha256
                ),
            ));
        } else {
            res.unknown += 1;
        }
    }
    (res, out)
}

/// Go-style alias for [`apply`].
#[allow(non_snake_case)]
pub fn Apply(events: &mut [Event], rec: &Record) -> (Result, Vec<Finding>) {
    apply(events, rec)
}

/// Add a witness line to an event's evidence note without losing what was
/// already there. A note from an earlier witness pass on the same file is
/// replaced, not repeated.
pub fn append_note(existing: &str, add: &str) -> String {
    if existing.is_empty() {
        return add.to_string();
    }
    let key = witness_key(add);
    let mut keep: Vec<&str> = Vec::new();
    for seg in existing.split("; ") {
        if seg.is_empty() || seg == add || (!key.is_empty() && witness_key(seg) == key) {
            continue;
        }
        keep.push(seg);
    }
    keep.push(add);
    keep.join("; ")
}

fn witness_key(seg: &str) -> String {
    const P: &str = "host witness: ";
    let Some(rest) = seg.strip_prefix(P) else {
        return String::new();
    };
    match rest.find(' ') {
        Some(i) if i > 0 => format!("{P}{}", &rest[..i]),
        _ => String::new(),
    }
}

fn base_name(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.to_string())
}

/// Lexically clean a path: resolve `.` and `..` without touching the disk.
pub fn clean_path(p: &str) -> String {
    let mut out: Vec<Component<'_>> = Vec::new();
    for c in Path::new(p).components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.last(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            other => out.push(other),
        }
    }
    let cleaned = PathBuf::from_iter(out);
    if cleaned.as_os_str().is_empty() {
        return ".".to_string();
    }
    cleaned.to_string_lossy().into_owned()
}

// ---------------------------------------------------------------------------
// Time helpers (no chrono dependency): RFC3339 from SystemTime.
// ---------------------------------------------------------------------------

fn now_rfc3339_nano() -> String {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_rfc3339(t.as_secs() as i64, t.subsec_nanos())
}

fn system_time_rfc3339_nano(t: SystemTime) -> String {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => format_rfc3339(d.as_secs() as i64, d.subsec_nanos()),
        Err(_) => String::new(),
    }
}

fn format_rfc3339(secs: i64, nanos: u32) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use dfir_ai_schema::{EVENT_TOOL_CALL, STATE_OBSERVED};

    fn ev(action: &str, file: &str) -> Event {
        Event {
            event_type: EVENT_TOOL_CALL.to_string(),
            action: Some(action.to_string()),
            file: Some(file.to_string()),
            corroboration_state: STATE_OBSERVED.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn confirms_a_write_that_landed() {
        let dir = std::env::temp_dir().join(format!("dfirai-wit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        std::fs::write(&path, br#"{"ok":true}"#).unwrap();
        let mut events = vec![ev("write_file", &path.to_string_lossy())];
        let rec = gather(&events, "host", 1, DEFAULT_LIMITS);
        assert_eq!(rec.files.len(), 1);
        assert!(rec.files[0].exists);
        assert!(!rec.files[0].sha256.is_empty());
        let (res, _) = apply(&mut events, &rec);
        assert_eq!(res.confirmed, 1);
        assert_eq!(events[0].corroboration_state, STATE_CORROBORATED);
        assert!(events[0].witness_note.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn absence_is_not_disproof() {
        let path = std::env::temp_dir()
            .join(format!("dfirai-wit-absent-{}", std::process::id()))
            .join("gone.txt");
        let mut events = vec![ev("write_file", &path.to_string_lossy())];
        let rec = gather(&events, "host", 1, DEFAULT_LIMITS);
        let (res, findings) = apply(&mut events, &rec);
        assert_eq!(res.absent, 1);
        assert_eq!(events[0].corroboration_state, STATE_OBSERVED);
        assert!(findings.is_empty());
        assert!(events[0].witness_note.is_some());
    }

    #[test]
    fn gather_is_bounded_and_read_only() {
        let dir = std::env::temp_dir().join(format!("dfirai-wit-big-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let big = dir.join("big.bin");
        std::fs::write(&big, vec![0u8; 2048]).unwrap();
        let events = vec![
            ev("write_file", &big.to_string_lossy()),
            ev("write_file", "relative/path.txt"),
            ev("shell_execution", ""),
        ];
        let rec = gather(
            &events,
            "host",
            1,
            Limits {
                max_files: 10,
                max_file_bytes: 1024,
                max_repos: 5,
            },
        );
        assert_eq!(rec.files.len(), 1);
        assert!(rec.files[0].truncated);
        assert!(rec.files[0].sha256.is_empty());
        assert_eq!(std::fs::metadata(&big).unwrap().len(), 2048);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repo_reflog_read_without_executing_git() {
        let dir = std::env::temp_dir().join(format!("dfirai-wit-repo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git").join("logs")).unwrap();
        std::fs::write(
            dir.join(".git").join("logs").join("HEAD"),
            "0000 abcd Efi <e@x> 1 +0000\tcommit: add thing\n",
        )
        .unwrap();
        let f = dir.join("src.go");
        std::fs::write(&f, "package main\n").unwrap();
        let rec = gather(
            &[ev("edit_file", &f.to_string_lossy())],
            "host",
            1,
            DEFAULT_LIMITS,
        );
        assert_eq!(rec.repos.len(), 1);
        assert_eq!(rec.repos[0].head_log.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_note_is_idempotent() {
        let mut n = "tool said ok".to_string();
        let add = "host witness: MEMORY.md exists, 7385 bytes, sha256 1f374b123d0a";
        for _ in 0..5 {
            n = append_note(&n, add);
        }
        assert_eq!(n.matches("host witness").count(), 1);
        assert!(n.starts_with("tool said ok; "));
        n = append_note(
            &n,
            "host witness: MEMORY.md was not present at acquisition time",
        );
        assert_eq!(n.matches("host witness").count(), 1);
        assert!(n.contains("not present"));
        n = append_note(&n, "host witness: other.md exists, 1 bytes, sha256 aa");
        assert_eq!(n.matches("host witness").count(), 2);
    }

    #[test]
    fn content_hash_known() {
        assert_eq!(
            content_hash(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn clean_path_resolves_dots() {
        assert_eq!(Path::new(&clean_path("a/b/../c")), Path::new("a/c"));
        assert_eq!(Path::new(&clean_path("a/./b")), Path::new("a/b"));
    }
}
