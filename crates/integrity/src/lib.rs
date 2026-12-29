//! Proves a case's earlier rounds are intact before a new round is added
//! to it, and signs and anchors each round once it is sealed.
//!
//! The order matters. A new round's seal re-states every earlier blob's
//! hash, and a new signature covers that seal. Signing without checking
//! first would put this machine's signature on whatever someone left in the
//! case since the last run. So before collecting, the previous signature
//! is checked against the current SHA256SUMS, the seal is checked against
//! the anchor recorded outside the case, and the sealed files, both hash
//! chains and every blob's presence and length are verified. A full
//! re-hash of every blob is available on request; it is not needed for
//! this guarantee, because the new seal carries the old hashes forward
//! rather than re-deriving them, so a swapped blob stays detectable by any
//! later verify.
//!
//! Ported from `.upstream/internal/integrity`. The Rust `store` crate is
//! a content-addressed blob store, not the Go anchor store, so the machine
//! key and anchor log live here, in the AgentDFIR home
//! (`AGENTDFIR_HOME`, else `LOCALAPPDATA\AgentDFIR` on Windows or
//! `~/.agentdfir`).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use agentdfir_casepkg::{read_case_info, verify, Builder, CasePkgError, VerifyResult};
use agentdfir_hashchain::{append_chain, verify_chain, HashChainError};
use agentdfir_seal::{self as seal, SealError};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const VERIFIED: &str = "verified";
pub const UNSIGNED: &str = "unsigned";
pub const FAILED: &str = "FAILED";

pub const ENV_HOME: &str = "AGENTDFIR_HOME";
const KEYS_DIR: &str = "keys";
const SEAL_KEY: &str = "seal.ed25519";
const SEAL_PUB: &str = "seal.ed25519.pub";
const ANCHOR_FILE: &str = "anchors.jsonl";

#[derive(Debug, Error)]
pub enum IntegrityError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("hash chain error: {0}")]
    HashChain(#[from] HashChainError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("case package error: {0}")]
    CasePkg(#[from] CasePkgError),
    #[error("seal error: {0}")]
    Seal(#[from] SealError),
    #[error("{0}")]
    Msg(String),
}

impl IntegrityError {
    fn msg<S: Into<String>>(s: S) -> Self {
        Self::Msg(s.into())
    }
}

/// What checking a case's earlier rounds found.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Prior {
    pub status: String,
    pub problems: Vec<String>,
    /// Public key the previous round was signed with, if any.
    pub signer: String,
    /// The anchor log had a record for this case and it matched.
    pub anchored: bool,
    /// `"quick"` or `"full"`.
    pub depth: String,
    pub notes: Vec<String>,
}

impl Prior {
    fn fail(&mut self, msg: String) {
        self.problems.push(msg);
    }
}

/// Verify an existing case before a round is added. `full` also re-hashes
/// every stored blob.
pub fn check_prior(pkg: &Path, full: bool) -> Prior {
    let mut p = Prior {
        depth: "quick".to_string(),
        ..Prior::default()
    };
    let ci = match read_case_info(pkg) {
        Ok(ci) => ci,
        Err(e) => {
            p.fail(format!("case.json: {e}"));
            p.status = FAILED.to_string();
            return p;
        }
    };
    let mut expected = String::new();
    for r in &ci.rounds {
        if !r.signer.is_empty() {
            expected = r.signer.clone();
        }
    }

    match seal::verify(
        pkg,
        if expected.is_empty() {
            None
        } else {
            Some(&expected)
        },
    ) {
        Err(e) => p.fail(format!("signature: {e}")),
        Ok(sig) => {
            if sig.present && !sig.valid && expected.is_empty() {
                // No round recorded a signer, so this SEAL.sig predates
                // signed rounds. `run --sign` in those versions signed
                // before sealing, so its signature never matched the
                // seal it sat next to. It proves nothing either way; it is
                // reported, not trusted, and not counted as tampering.
                p.notes.push(format!(
                    "SEAL.sig from an earlier version does not match the seal ({}); not trusted",
                    sig.reason.as_deref().unwrap_or("invalid")
                ));
            } else if sig.present && !sig.valid {
                p.fail(format!(
                    "signature: {}",
                    sig.reason.as_deref().unwrap_or("invalid")
                ));
            } else if !sig.present && !expected.is_empty() {
                p.fail(format!(
                    "signature: {} is missing, but an earlier round was sealed for key {}",
                    seal::SIG_FILE,
                    seal::fingerprint(&expected)
                ));
            } else if sig.present && sig.valid {
                p.signer = sig.public_key.clone().unwrap_or_default();
            }
        }
    }

    let abs = absolute(pkg);
    match latest_anchor(&ci.case_id, &abs) {
        Err(e) => p.fail(format!("anchor log: {e}")),
        Ok(Some(a)) => match seal::digest(pkg) {
            Err(e) => p.fail(format!("seal: {e}")),
            Ok(digest) if digest != a.seals_digest => {
                p.fail(format!(
                    "seal: SHA256SUMS does not match the anchor recorded when round {} was sealed ({}) — the case was changed or rolled back since",
                    a.round, a.time_utc
                ));
            }
            Ok(_) => p.anchored = true,
        },
        Ok(None) => {}
    }

    match verify(pkg, full) {
        Err(e) => p.fail(format!("verify: {e}")),
        Ok(res) => {
            for pr in res.problems {
                p.fail(format!("verify: {pr}"));
            }
        }
    }

    if !p.problems.is_empty() {
        p.status = FAILED.to_string();
    } else if !p.signer.is_empty() {
        p.status = VERIFIED.to_string();
    } else {
        p.status = UNSIGNED.to_string();
    }
    if full {
        p.depth = "full".to_string();
    }
    p
}

/// Record the result on the round about to be collected.
///
/// Note: the Rust `Builder` keeps its `signer` / `prior_integrity` fields
/// private with no setters, so this logs the check to the collection chain
/// (the Go version also writes the fields directly). Callers that need the
/// round to record the status must set it through the Builder once a
/// setter exists.
pub fn apply(p: &Prior, b: &mut Builder) -> Result<(), CasePkgError> {
    let mut fields = Map::new();
    fields.insert("status".into(), Value::String(p.status.clone()));
    fields.insert(
        "problems".into(),
        Value::Array(p.problems.iter().cloned().map(Value::String).collect()),
    );
    fields.insert("depth".into(), Value::String(p.depth.clone()));
    fields.insert("anchored".into(), Value::Bool(p.anchored));
    fields.insert("signer".into(), Value::String(p.signer.clone()));
    b.log("prior_integrity_checked", fields)
}

/// How a round will be signed: the key file, its public half, and why
/// there is none when there is none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signing {
    pub key_path: Option<PathBuf>,
    pub public: String,
    pub skipped: String,
}

/// Pick the key a round will be signed with: an explicit key file, else this
/// machine's key (created on first use). `no_sign` turns signing off and
/// says so. Call before sealing and set the round's signer to `public`, so
/// the round records which key it was sealed for.
pub fn prepare(explicit_key: Option<&Path>, no_sign: bool) -> Signing {
    if no_sign {
        return Signing {
            skipped: "--no-sign".to_string(),
            ..Signing::default()
        };
    }
    let key = match explicit_key {
        Some(k) => k.to_path_buf(),
        None => match machine_key() {
            Ok(k) => k,
            Err(e) => {
                return Signing {
                    skipped: format!("no machine key: {e}"),
                    ..Signing::default()
                }
            }
        },
    };
    match public_key_hex(&key) {
        Ok(pub_hex) => Signing {
            key_path: Some(key),
            public: pub_hex,
            skipped: String::new(),
        },
        Err(e) => Signing {
            skipped: format!("signing key: {e}"),
            ..Signing::default()
        },
    }
}

/// What `finish` did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sealed {
    /// sha256 of SHA256SUMS.
    pub digest: String,
    pub signed: bool,
    pub anchored: bool,
    pub notes: Vec<String>,
}

/// Sign a freshly sealed package and record its anchor. Runs after `seal`,
/// because the signature covers the SHA256SUMS the seal writes.
/// `anchor` is false for runs that must leave nothing on the machine.
pub fn finish(
    pkg: &Path,
    s: &Signing,
    case_id: &str,
    round: i32,
    anchor: bool,
) -> Result<Sealed, IntegrityError> {
    let mut out = Sealed::default();
    if let Some(key) = &s.key_path {
        seal::sign(pkg, key)?;
        out.signed = true;
    } else if !s.skipped.is_empty() {
        out.notes.push(format!("round not signed ({})", s.skipped));
    }
    out.digest = seal::digest(pkg)?;
    if anchor {
        let abs = absolute(pkg);
        let anchor = Anchor {
            case_id: case_id.to_string(),
            round,
            seals_digest: out.digest.clone(),
            signer: s.public.clone(),
            package: abs.to_string_lossy().into_owned(),
            time_utc: rfc3339_utc(SystemTime::now()),
        };
        match record_anchor(&anchor) {
            Ok(()) => out.anchored = true,
            Err(e) => out.notes.push(format!("anchor not recorded: {e}")),
        }
    }
    Ok(out)
}

/// What `agentdfir verify` found: the package verification and the
/// signature result, with every problem in `package.problems`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Check {
    pub package: VerifyResult,
    pub signature: Option<seal::VerifyResult>,
    pub sig_err: Option<String>,
}

/// Run the full `agentdfir verify` check: every sealed file and blob
/// re-hashed, content addresses, both hash chains, and SEAL.sig (pinned to
/// `pubkey` when one is given).
///
/// A signature that is missing is a problem when it was expected: when the
/// caller pinned a key, or when the round that wrote the current seal
/// recorded the key it was sealed for. Deleting SEAL.sig is otherwise a
/// silent downgrade from "signed" to "unsigned". A valid signature by a
/// different key is not a problem here unless a key is pinned, because
/// `agentdfir sign` legitimately re-signs a package; `check_prior`, which
/// guards adding a round, is stricter.
pub fn verify_package(pkg: &Path, pubkey: Option<&str>) -> Result<Check, IntegrityError> {
    let res = verify(pkg, true)?;
    let mut c = Check {
        package: res,
        ..Check::default()
    };
    match seal::verify(pkg, pubkey) {
        Err(e) => c.sig_err = Some(e.to_string()),
        Ok(sig) => {
            c.signature = Some(sig.clone());
            if sig.present && !sig.valid {
                c.package.problems.push(format!(
                    "SEAL.sig: {}",
                    sig.reason.as_deref().unwrap_or("invalid")
                ));
            } else if !sig.present && pubkey.is_some() {
                c.package
                    .problems
                    .push("SEAL.sig: missing, but a signer key was pinned".to_string());
            } else if !sig.present {
                // Whether a signature was expected is read from
                // case.json, which is itself sealed. If it cannot be read
                // the question has no answer, and that is a problem in its
                // own right, never a silent pass.
                match read_case_info(pkg) {
                    Err(e) => c.package.problems.push(format!(
                        "SEAL.sig: missing, and case.json is unreadable, so whether the package was signed cannot be determined: {e}"
                    )),
                    Ok(ci) => {
                        if let Some(last) = ci.rounds.last() {
                            if !last.signer.is_empty() {
                                c.package.problems.push(format!(
                                    "SEAL.sig: missing, but round {} was sealed for key {}",
                                    last.round,
                                    seal::fingerprint(&last.signer)
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(c)
}

/// Verify a file's SHA-256 against an expected hex digest.
pub fn verify_file(path: &Path, expected_hex: &str) -> std::io::Result<bool> {
    let bytes = fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let mut actual = String::with_capacity(64);
    for byte in hasher.finalize() {
        actual.push_str(&format!("{byte:02x}"));
    }
    Ok(actual.eq_ignore_ascii_case(expected_hex))
}

// ---------------------------------------------------------------------------
// Machine key + anchor log (Go `store` keys.go)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Anchor {
    #[serde(default, rename = "case_id")]
    pub case_id: String,
    #[serde(default)]
    pub round: i32,
    #[serde(default, rename = "seals_digest")]
    pub seals_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package: String,
    #[serde(default, rename = "ts_utc")]
    pub time_utc: String,
}

fn home() -> Result<PathBuf, IntegrityError> {
    if let Ok(dir) = std::env::var(ENV_HOME) {
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.is_empty() {
            return Ok(PathBuf::from(local).join("AgentDFIR"));
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| IntegrityError::msg("no home directory"))?;
    Ok(PathBuf::from(home).join(".agentdfir"))
}

/// This machine's sealing key, creating it on first use.
pub fn machine_key() -> Result<PathBuf, IntegrityError> {
    let dir = home()?.join(KEYS_DIR);
    fs::create_dir_all(&dir)?;
    let priv_path = dir.join(SEAL_KEY);
    if !priv_path.exists() {
        seal::generate_key(&priv_path, &dir.join(SEAL_PUB))
            .map_err(|e| IntegrityError::msg(format!("create machine key: {e}")))?;
    }
    check_key_file(&priv_path)?;
    Ok(priv_path)
}

fn check_key_file(path: &Path) -> Result<(), IntegrityError> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(IntegrityError::msg(format!(
            "{} is not a regular file; refusing to use it as a signing key",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(IntegrityError::msg(format!(
                "{} is accessible to other users; refusing to sign with it",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Append a sealed round to the anchor log, a hash chain of its own in
/// the AgentDFIR home.
pub fn record_anchor(a: &Anchor) -> Result<(), IntegrityError> {
    let path = home()?.join(ANCHOR_FILE);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut rec = Map::new();
    rec.insert("event".into(), Value::String("round_sealed".into()));
    rec.insert("case_id".into(), Value::String(a.case_id.clone()));
    rec.insert("round".into(), Value::Number(a.round.into()));
    rec.insert("seals_digest".into(), Value::String(a.seals_digest.clone()));
    rec.insert("signer".into(), Value::String(a.signer.clone()));
    rec.insert("package".into(), Value::String(a.package.clone()));
    rec.insert("ts_utc".into(), Value::String(a.time_utc.clone()));
    append_chain(&path, &[Value::Object(rec)])?;
    Ok(())
}

/// The newest anchor recorded for a case at a given package path, or
/// `None` when there is none (or no anchor log). The path is part of the
/// key because a copied case legitimately diverges from the original. An
/// anchor log whose own chain is broken is an error.
pub fn latest_anchor(case_id: &str, pkg_path: &Path) -> Result<Option<Anchor>, IntegrityError> {
    let path = home()?.join(ANCHOR_FILE);
    if !path.exists() {
        return Ok(None);
    }
    verify_chain(&path)?;
    let data = fs::read(&path)?;
    let mut latest = None;
    for line in data.split(|&b| b == b'\n') {
        if line.trim_ascii().is_empty() {
            continue;
        }
        if let Ok(a) = serde_json::from_slice::<Anchor>(line) {
            if a.case_id == case_id && a.package == pkg_path.to_string_lossy() {
                latest = Some(a);
            }
        }
    }
    Ok(latest)
}

/// Hex public key of a private key file, accepting both the PEM form
/// `seal::load_private_key` reads and the hex seed `seal::generate_key`
/// writes.
fn public_key_hex(key_path: &Path) -> Result<String, IntegrityError> {
    if let Ok(key) = seal::load_private_key(key_path) {
        return Ok(hex_encode(key.verifying_key().as_bytes()));
    }
    let text = fs::read_to_string(key_path)?;
    let bytes = decode_hex(text.trim())?;
    if bytes.len() != 32 {
        return Err(IntegrityError::msg(format!(
            "invalid private key size: expected 32 bytes, found {}",
            bytes.len()
        )));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(hex_encode(
        SigningKey::from_bytes(&seed).verifying_key().as_bytes(),
    ))
}

fn decode_hex(text: &str) -> Result<Vec<u8>, IntegrityError> {
    if !text.len().is_multiple_of(2) {
        return Err(IntegrityError::msg("odd hex length"));
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut chars = text.chars();
    while let (Some(a), Some(b)) = (chars.next(), chars.next()) {
        out.push(
            u8::from_str_radix(&format!("{a}{b}"), 16)
                .map_err(|_| IntegrityError::msg(format!("invalid hex digit in {text}")))?,
        );
    }
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

fn rfc3339_utc(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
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
    use agentdfir_casepkg::{ArtifactRecord, Builder, CaseInfo};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    // AGENTDFIR_HOME is process-global; serialize tests that set it.
    static HOME_LOCK: Mutex<()> = Mutex::new(());

    fn unique_root(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "agentdfir-integrity-{tag}-{}-{n}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn set_home() -> std::sync::MutexGuard<'static, ()> {
        let guard = HOME_LOCK.lock().unwrap();
        let dir = unique_root("home");
        std::env::set_var(ENV_HOME, &dir);
        guard
    }

    fn ingest(b: &mut Builder, src: &Path, logical: &str) {
        b.ingest_file(
            src,
            ArtifactRecord {
                source_path: src.to_string_lossy().into_owned(),
                logical_path: logical.into(),
                artifact_type: "transcript".into(),
                ..Default::default()
            },
        )
        .unwrap();
    }

    /// Seal one round of `content` into `pkg`, signed and anchored.
    fn round(root: &Path, pkg: &Path, content: &str, explicit_key: Option<&Path>) -> Sealed {
        let src = root.join(format!("t-{}.jsonl", unique_suffix()));
        std::fs::write(&src, content).unwrap();
        let mut b = if pkg.exists() {
            Builder::reopen(pkg, CaseInfo::default()).unwrap()
        } else {
            Builder::new(pkg, "CASE-1", CaseInfo::default()).unwrap()
        };
        ingest(&mut b, &src, "t.jsonl");
        let s = prepare(explicit_key, false);
        assert!(s.key_path.is_some(), "no signing key: {}", s.skipped);
        b.seal().unwrap();
        finish(pkg, &s, "CASE-1", b.round(), true).unwrap()
    }

    fn unique_suffix() -> u64 {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        COUNTER.fetch_add(1, Ordering::Relaxed)
    }

    fn new_case() -> (std::sync::MutexGuard<'static, ()>, PathBuf, PathBuf) {
        let guard = set_home();
        let root = unique_root("case");
        let pkg = root.join("c.adfir");
        let sealed = round(&root, &pkg, "one\n", None);
        assert!(sealed.signed && sealed.anchored, "{sealed:?}");
        (guard, root, pkg)
    }

    /// Set the last round's signer in case.json (the Rust Builder has no
    /// signer setter, so the Go tests' `b.Signer = s.Public` is done here).
    fn set_round_signer(pkg: &Path, pub_hex: &str) {
        let mut ci: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(pkg.join("case.json")).unwrap()).unwrap();
        ci["rounds"][0]["signer"] = serde_json::json!(pub_hex);
        std::fs::write(
            pkg.join("case.json"),
            serde_json::to_string_pretty(&ci).unwrap() + "\n",
        )
        .unwrap();
    }

    #[test]
    fn clean_case_verifies() {
        let (_guard, root, pkg) = new_case();
        let p = check_prior(&pkg, false);
        assert_eq!(p.status, VERIFIED, "{p:?}");
        assert!(p.anchored);
        assert!(p.problems.is_empty(), "{:?}", p.problems);
        let full = check_prior(&pkg, true);
        assert_eq!(full.status, VERIFIED);
        assert_eq!(full.depth, "full");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rewritten_seal_fails() {
        let (_guard, root, pkg) = new_case();
        let case_path = pkg.join("case.json");
        let data = std::fs::read_to_string(&case_path).unwrap();
        let forged = data.replace(
            "\"operator_os_user\": \"\"",
            "\"operator_os_user\": \"someone-else\"",
        );
        assert_ne!(forged, data, "forgery did not change case.json");
        std::fs::write(&case_path, forged).unwrap();
        let pub_hex = seal::verify(&pkg, None).unwrap().public_key.unwrap();
        set_round_signer(&pkg, &pub_hex);
        // Regenerate SHA256SUMS over the sealed zone, as someone covering
        // their tracks would do.
        reseal_sums(&pkg);
        let p = check_prior(&pkg, false);
        assert_eq!(p.status, FAILED, "{p:?}");
        assert!(
            p.problems.iter().any(|s| s.contains("signature")),
            "{:?}",
            p.problems
        );
        assert!(
            p.problems.iter().any(|s| s.contains("anchor")),
            "{:?}",
            p.problems
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resigned_with_another_key_fails() {
        let (_guard, root, pkg) = new_case();
        let pub_hex = seal::verify(&pkg, None).unwrap().public_key.unwrap();
        set_round_signer(&pkg, &pub_hex);
        reseal_sums(&pkg);
        let other = root.join("other.key");
        seal::generate_key(&other, &root.join("other.pub")).unwrap();
        seal::sign(&pkg, &other).unwrap();
        let p = check_prior(&pkg, false);
        assert_eq!(p.status, FAILED, "{p:?}");
        assert!(
            p.problems.iter().any(|s| s.contains("expected public key")),
            "{:?}",
            p.problems
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn swapped_blob_fails_full_check() {
        let (_guard, root, pkg) = new_case();
        let raw = std::fs::read_dir(pkg.join("raw"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let junk = vec![b'x'; raw.metadata().unwrap().len() as usize];
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(raw.path(), std::fs::Permissions::from_mode(0o600));
        }
        std::fs::write(raw.path(), junk).unwrap();
        let p = check_prior(&pkg, true);
        assert_eq!(p.status, FAILED, "{p:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_package_clean_and_signed() {
        let (_guard, root, pkg) = new_case();
        let c = verify_package(&pkg, None).unwrap();
        assert!(c.package.problems.is_empty(), "{:?}", c.package.problems);
        assert!(c.signature.as_ref().is_some_and(|s| s.valid));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_package_missing_signature_is_a_problem() {
        let (_guard, root, pkg) = new_case();
        let pub_hex = seal::verify(&pkg, None).unwrap().public_key.unwrap();
        set_round_signer(&pkg, &pub_hex);
        reseal_sums(&pkg);
        std::fs::remove_file(pkg.join(seal::SIG_FILE)).unwrap();
        let c = verify_package(&pkg, None).unwrap();
        assert!(
            c.package
                .problems
                .iter()
                .any(|s| s.contains("SEAL.sig: missing")),
            "{:?}",
            c.package.problems
        );
        let c = verify_package(&pkg, Some("ab")).unwrap();
        assert!(
            c.package.problems.iter().any(|s| s.contains("pinned")),
            "{:?}",
            c.package.problems
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_package_missing_signature_with_corrupt_case_json() {
        let (_guard, root, pkg) = new_case();
        std::fs::remove_file(pkg.join(seal::SIG_FILE)).unwrap();
        std::fs::write(pkg.join("case.json"), b"{not json").unwrap();
        let c = verify_package(&pkg, None).unwrap();
        assert!(
            c.package
                .problems
                .iter()
                .any(|s| s.contains("case.json is unreadable")),
            "{:?}",
            c.package.problems
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_package_other_key_needs_a_pin() {
        let (_guard, root, pkg) = new_case();
        let first = seal::verify(&pkg, None).unwrap();
        let first_pub = first.public_key.clone().unwrap();
        let other = root.join("other.key");
        seal::generate_key(&other, &root.join("other.pub")).unwrap();
        seal::sign(&pkg, &other).unwrap();
        let c = verify_package(&pkg, None).unwrap();
        assert!(c.package.problems.is_empty(), "{:?}", c.package.problems);
        let c = verify_package(&pkg, Some(&first_pub)).unwrap();
        assert!(
            c.package
                .problems
                .iter()
                .any(|s| s.contains("expected public key")),
            "{:?}",
            c.package.problems
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn prepare_no_sign_and_explicit_key() {
        let _guard = set_home();
        let s = prepare(None, true);
        assert_eq!(s.skipped, "--no-sign");
        assert!(s.key_path.is_none());
        let key = unique_root("key").join("k.key");
        seal::generate_key(&key, &unique_root("key").join("k.pub")).unwrap();
        let s = prepare(Some(&key), false);
        assert!(s.key_path.is_some(), "{s:?}");
        assert!(!s.public.is_empty());
        assert!(s.skipped.is_empty());
    }

    #[test]
    fn apply_logs_prior_integrity_check() {
        let _guard = set_home();
        let root = unique_root("apply");
        let pkg = root.join("c.adfir");
        let mut b = Builder::new(&pkg, "CASE-1", CaseInfo::default()).unwrap();
        let p = Prior {
            status: UNSIGNED.to_string(),
            depth: "quick".to_string(),
            ..Prior::default()
        };
        apply(&p, &mut b).unwrap();
        b.seal().unwrap();
        let state = verify_chain(pkg.join("collection.jsonl")).unwrap();
        assert!(state.count >= 1, "prior_integrity_checked not logged");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_file_hello() {
        let root = unique_root("hello");
        let path = root.join("hello.txt");
        std::fs::write(&path, b"hello").unwrap();
        assert!(verify_file(
            &path,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )
        .unwrap());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Regenerate SHA256SUMS over the sealed zone.
    fn reseal_sums(pkg: &Path) {
        let mut lines = Vec::new();
        let mut stack = vec![pkg.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    stack.push(p);
                    continue;
                }
                let rel = p
                    .strip_prefix(pkg)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel == "SHA256SUMS"
                    || rel == seal::SIG_FILE
                    || rel.starts_with("normalized/")
                    || rel.starts_with('.')
                {
                    continue;
                }
                let data = std::fs::read(&p).unwrap();
                let mut h = Sha256::new();
                h.update(&data);
                lines.push(format!("{}  {rel}", hex_encode(&h.finalize())));
            }
        }
        lines.sort();
        std::fs::write(pkg.join("SHA256SUMS"), lines.join("\n") + "\n").unwrap();
    }
}
