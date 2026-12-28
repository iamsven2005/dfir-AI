//! Chain of custody of a case as a whole: the sealed custody log
//! (`chain-of-custody.jsonl`, covered by SHA256SUMS) plus the activity log
//! that records what was done with the case after it was sealed.
//!
//! The sealed log cannot take another line without breaking the seal, and
//! re-sealing a case because someone generated a report would make the seal
//! mean less, not more. So post-seal activity goes to
//! `<pkg>/custody/activity.jsonl`: a hash chain of its own, outside the
//! sealed zone, where every record names the seal digest it was made
//! against. A record that cites a seal digest the case no longer has, or a
//! chain that no longer links, is visible to anyone who reads the file.
//!
//! Ported from `.upstream/internal/custody`.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use agentdfir_casepkg::{read_case_info, CasePkgError};
use agentdfir_hashchain::{append_chain, verify_chain, HashChainError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const DIR: &str = "custody";
pub const FILE: &str = "activity.jsonl";

pub const EVENT_REPORT_GENERATED: &str = "report_generated";
pub const EVENT_CUSTODY_EXPORTED: &str = "custody_exported";
pub const EVENT_AUTHORIZED: &str = "acquisition_authorized";
pub const EVENT_VERIFIED: &str = "verify_run";
pub const EVENT_PRODUCTION_GENERATED: &str = "production_generated";

/// Keys `append` sets itself; caller fields with these names are refused
/// rather than silently overwritten.
const RESERVED: &[&str] = &[
    "seq",
    "ts_utc",
    "prev",
    "event",
    "case_id",
    "actor_os_user",
    "actor_host",
    "tool_version",
    "tool_binary_sha256",
    "local_time",
    "timezone",
    "seal_digest",
    "round",
];

#[derive(Debug, Error)]
pub enum CustodyError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("hash chain error: {0}")]
    HashChain(#[from] HashChainError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("case package error: {0}")]
    CasePkg(#[from] CasePkgError),
    #[error("{0}")]
    Msg(String),
}

impl CustodyError {
    fn msg<S: Into<String>>(s: S) -> Self {
        Self::Msg(s.into())
    }
}

/// One activity line, decoded. `fields` holds the event-specific keys
/// verbatim (the JSON object minus the reserved keys).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Record {
    #[serde(default)]
    pub seq: i32,
    #[serde(default, rename = "ts_utc")]
    pub ts_utc: String,
    #[serde(default)]
    pub prev: String,
    #[serde(default)]
    pub event: String,
    #[serde(default, rename = "case_id")]
    pub case_id: String,
    #[serde(default, rename = "actor_os_user")]
    pub actor_os_user: String,
    #[serde(default, rename = "actor_host")]
    pub actor_host: String,
    #[serde(default, rename = "tool_version")]
    pub tool_version: String,
    #[serde(
        default,
        rename = "tool_binary_sha256",
        skip_serializing_if = "String::is_empty"
    )]
    pub tool_binary_sha256: String,
    #[serde(default, rename = "local_time")]
    pub local_time: String,
    #[serde(default)]
    pub timezone: String,
    #[serde(
        default,
        rename = "seal_digest",
        skip_serializing_if = "String::is_empty"
    )]
    pub seal_digest: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub round: i32,
    /// Event-specific keys, flattened into the JSON object on write and
    /// collected from the remaining keys on read.
    #[serde(default, flatten)]
    pub fields: Map<String, Value>,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

/// The sealed-zone custody record kept for backwards compatibility with
/// the `custody` CLI command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyRecord {
    pub actor: String,
    pub action: String,
    pub artifact: String,
    pub note: String,
}

pub fn log(pkg: &Path, record: CustodyRecord) -> Result<(), CustodyError> {
    append_chain(pkg.join("chain-of-custody.jsonl"), &[record])?;
    Ok(())
}

pub fn verify(pkg: &Path) -> Result<agentdfir_hashchain::ChainState, CustodyError> {
    Ok(verify_chain(pkg.join("chain-of-custody.jsonl"))?)
}

/// The activity file of a package.
pub fn path(pkg: &Path) -> PathBuf {
    pkg.join(DIR).join(FILE)
}

/// The sha256 of the package's current SHA256SUMS, or `""` when the
/// package has none.
pub fn seal_digest(pkg: &Path) -> String {
    match fs::read(pkg.join("SHA256SUMS")) {
        Ok(data) => sha256_hex(&data),
        Err(_) => String::new(),
    }
}

/// Hash a file on disk.
pub fn file_sha256(path: &Path) -> Result<String, CustodyError> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(sha256_hex_digest(&hasher.finalize()))
}

/// Record one post-seal activity on the case. The record carries who (OS
/// user, host, tool version, binary hash), when (UTC and local) and against
/// which seal, plus the caller's fields.
pub fn append(pkg: &Path, event: &str, fields: Map<String, Value>) -> Result<Record, CustodyError> {
    for k in fields.keys() {
        if RESERVED.contains(&k.as_str()) {
            return Err(CustodyError::msg(format!(
                "custody: field {k:?} is set by the log itself"
            )));
        }
    }
    let ci = read_case_info(pkg).map_err(|e| {
        CustodyError::msg(format!(
            "custody: {} is not a sealed case: {e}",
            pkg.display()
        ))
    })?;
    fs::create_dir_all(pkg.join(DIR))?;
    let path = path(pkg);
    let seq = match verify_chain(&path) {
        Ok(state) => state.count as i32,
        Err(HashChainError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
    };
    let now = SystemTime::now();
    let record = Record {
        seq,
        ts_utc: rfc3339_utc(now),
        prev: String::new(), // filled in by append_chain
        event: event.to_string(),
        case_id: ci.case_id.clone(),
        actor_os_user: os_user(),
        actor_host: hostname(),
        tool_version: agentdfir_version::VERSION.to_string(),
        tool_binary_sha256: self_hash(),
        local_time: rfc3339_utc(now),
        timezone: "UTC".to_string(),
        seal_digest: seal_digest(pkg),
        round: ci.rounds.len() as i32,
        fields,
    };
    append_chain(&path, &[record])?;
    let (recs, chain_err) = read(pkg)?;
    if !chain_err.is_empty() {
        return Err(CustodyError::msg(format!(
            "custody activity log: {chain_err}"
        )));
    }
    recs.last()
        .cloned()
        .ok_or_else(|| CustodyError::msg("custody: activity log is empty after append"))
}

/// Read every activity record in order and the chain's state: an empty
/// string when every link holds, otherwise the first break. A missing file
/// is an empty log, not an error.
pub fn read(pkg: &Path) -> Result<(Vec<Record>, String), CustodyError> {
    let path = path(pkg);
    let data = match fs::read(&path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((Vec::new(), String::new()))
        }
        Err(e) => return Err(e.into()),
    };
    Ok(decode(&path, &data))
}

/// The case's whole custody record: the sealed log and the post-seal
/// activity log, each with its chain state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct All {
    pub sealed: Vec<Record>,
    pub sealed_chain_err: String,
    pub activity: Vec<Record>,
    pub activity_chain_err: String,
}

/// Read both logs of a package.
pub fn load(pkg: &Path) -> Result<All, CustodyError> {
    let sealed_path = pkg.join("chain-of-custody.jsonl");
    let data = fs::read(&sealed_path).map_err(|e| {
        CustodyError::msg(format!("{} is not an evidence package: {e}", pkg.display()))
    })?;
    let (sealed, sealed_chain_err) = decode(&sealed_path, &data);
    let (activity, activity_chain_err) = read(pkg)?;
    Ok(All {
        sealed,
        sealed_chain_err,
        activity,
        activity_chain_err,
    })
}

fn decode(path: &Path, data: &[u8]) -> (Vec<Record>, String) {
    if data.len() > 64 << 20 {
        return (Vec::new(), "activity log exceeds 64 MiB".to_string());
    }
    let chain_err = match verify_chain(path) {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    };
    let mut out = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        if line.trim_ascii().is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_slice::<Record>(line) {
            out.push(rec);
        }
    }
    (out, chain_err)
}

/// The `acquisition_authorized` records, oldest first.
pub fn authorizations(recs: &[Record]) -> Vec<Record> {
    recs.iter()
        .filter(|r| r.event == EVENT_AUTHORIZED)
        .cloned()
        .collect()
}

impl Record {
    /// The record's event-specific keys in a fixed (sorted) order.
    pub fn sorted_field_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.fields.keys().cloned().collect();
        keys.sort();
        keys
    }

    /// A field as text (`""` when absent).
    pub fn field_string(&self, k: &str) -> String {
        match self.fields.get(k) {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
        }
    }
}

/// Render a record's event-specific fields on one line.
pub fn describe(r: &Record) -> String {
    let mut parts: Vec<String> = Vec::new();
    for k in r.sorted_field_keys() {
        let v = r.field_string(&k);
        if v.is_empty() || v == "null" || v == "0" || v == "[]" {
            continue;
        }
        let v = if v.len() > 80 {
            format!("{}…", &v[..77.min(v.len())])
        } else {
            v
        };
        parts.push(format!("{k}={v}"));
    }
    parts.sort();
    parts.join(" ")
}

fn os_user() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default()
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

/// Hash the running binary (best effort), the same value the sealed custody
/// log records for the collector.
fn self_hash() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return String::new();
    };
    file_sha256(&exe).unwrap_or_default()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    sha256_hex_digest(&hasher.finalize())
}

fn sha256_hex_digest(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Format a `SystemTime` as RFC3339 UTC (`2026-12-29T00:00:00Z`).
fn rfc3339_utc(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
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
    format!(
        "{year:04}-{m:02}-{:02}T{:02}:{:02}:{:02}Z",
        d,
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_casepkg::{Builder, CaseInfo};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_root(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "agentdfir-custody-{tag}-{}-{n}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A minimal sealed package so `append` has a case.json and a
    /// SHA256SUMS to read.
    fn sealed_case() -> PathBuf {
        let root = unique_root("sealed");
        let pkg = root.join("c.adfir");
        let mut b = Builder::new(&pkg, "CUST-1", CaseInfo::default()).unwrap();
        b.seal().unwrap();
        pkg
    }

    fn fields(pairs: &[(&str, Value)]) -> Map<String, Value> {
        let mut m = Map::new();
        for (k, v) in pairs {
            m.insert((*k).to_string(), v.clone());
        }
        m
    }

    #[test]
    fn append_chains_and_cites_seal() {
        let pkg = sealed_case();
        let digest = seal_digest(&pkg);
        assert!(!digest.is_empty(), "no seal digest");
        let r1 = append(
            &pkg,
            EVENT_AUTHORIZED,
            fields(&[
                ("by", Value::String("Alice".into())),
                ("basis", Value::String("policy".into())),
            ]),
        )
        .unwrap();
        assert_eq!(r1.seal_digest, digest);
        assert_eq!(r1.seq, 0);
        append(
            &pkg,
            EVENT_REPORT_GENERATED,
            fields(&[("report", Value::String("accountability".into()))]),
        )
        .unwrap();
        let (recs, chain_err) = read(&pkg).unwrap();
        assert_eq!(chain_err, "");
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[1].seq, 1);
        let auth = authorizations(&recs);
        assert_eq!(auth.len(), 1);
        assert_eq!(auth[0].field_string("by"), "Alice");
        let _ = std::fs::remove_dir_all(pkg.parent().unwrap());
    }

    #[test]
    fn activity_chain_break_detected() {
        let pkg = sealed_case();
        append(
            &pkg,
            EVENT_AUTHORIZED,
            fields(&[
                ("by", Value::String("A".into())),
                ("basis", Value::String("b".into())),
            ]),
        )
        .unwrap();
        append(
            &pkg,
            EVENT_VERIFIED,
            fields(&[("result", Value::String("ok".into()))]),
        )
        .unwrap();
        // Tamper the first line's content.
        let p = path(&pkg);
        let data = std::fs::read(&p).unwrap();
        let nl = data.iter().position(|&c| c == b'\n').unwrap();
        let mut out = b"{\"evil\":1}\n".to_vec();
        out.extend_from_slice(&data[nl + 1..]);
        std::fs::write(&p, &out).unwrap();
        let (_, chain_err) = read(&pkg).unwrap();
        assert!(
            !chain_err.is_empty(),
            "tampered activity log verified clean"
        );
        let _ = std::fs::remove_dir_all(pkg.parent().unwrap());
    }

    #[test]
    fn reserved_field_refused() {
        let pkg = sealed_case();
        let err = append(
            &pkg,
            EVENT_VERIFIED,
            fields(&[("seal_digest", Value::String("forged".into()))]),
        );
        assert!(
            err.is_err(),
            "a caller was allowed to set the reserved seal_digest field"
        );
        let _ = std::fs::remove_dir_all(pkg.parent().unwrap());
    }

    #[test]
    fn read_missing_file_is_empty_log() {
        let root = unique_root("missing");
        let (recs, chain_err) = read(&root.join("nope.adfir")).unwrap();
        assert!(recs.is_empty());
        assert_eq!(chain_err, "");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn load_reads_both_logs() {
        let pkg = sealed_case();
        append(
            &pkg,
            EVENT_VERIFIED,
            fields(&[("result", Value::String("ok".into()))]),
        )
        .unwrap();
        let all = load(&pkg).unwrap();
        assert_eq!(all.activity.len(), 1);
        assert_eq!(all.activity_chain_err, "");
        assert!(
            !all.sealed.is_empty(),
            "sealed custody log should have entries"
        );
        let _ = std::fs::remove_dir_all(pkg.parent().unwrap());
    }

    #[test]
    fn describe_skips_empty_and_truncates() {
        let mut rec = Record::default();
        rec.fields
            .insert("by".into(), Value::String("Alice".into()));
        rec.fields
            .insert("empty".into(), Value::String(String::new()));
        rec.fields.insert("zero".into(), Value::Number(0.into()));
        rec.fields
            .insert("long".into(), Value::String("x".repeat(100)));
        let out = describe(&rec);
        assert!(out.contains("by=Alice"), "{out}");
        assert!(!out.contains("empty="), "{out}");
        assert!(!out.contains("zero="), "{out}");
        assert!(out.contains('…'), "{out}");
    }

    #[test]
    fn file_sha256_matches_known_value() {
        let root = unique_root("sha");
        let f = root.join("hello.txt");
        std::fs::write(&f, b"hello").unwrap();
        assert_eq!(
            file_sha256(&f).unwrap(),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn seal_digest_empty_without_sums() {
        let root = unique_root("nosums");
        assert_eq!(seal_digest(&root), "");
        let _ = std::fs::remove_dir_all(&root);
    }
}
