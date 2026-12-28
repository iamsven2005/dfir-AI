//! Remember what a per-artifact scan found, so a scan that depends
//! only on one artifact's bytes runs once per artifact, not once per
//! collection round.
//!
//! The content scans — rule packs over raw transcripts and configs, the
//! credential, injection and invisible-character scans — read every
//! artifact in full. Their result is a function of the artifact (its
//! content address and the record fields the scan reads) and of the
//! scanning code and rules. That is the memo key; nothing else can reach
//! the result.
//!
//! The memo is derived data in the analysis overlay, and it is trusted
//! only when it is authenticated: it is written with an HMAC under the
//! machine's cache key and read back only if the MAC verifies and it was
//! produced by the same scanning code with the same rules and options.
//! Without a key it is neither read nor written, and every scan runs.
//! A tampered memo is a re-scan, never a hidden finding.
//!
//! Port of `.upstream/internal/artmemo`.

use std::collections::HashMap;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use agentdfir_casepkg::ArtifactRecord;
use agentdfir_fingerprint::analysis;

/// One scan's remembered results, by artifact.
pub struct Memo<T> {
    path: PathBuf,
    key: Option<Vec<u8>>,
    scope: String,
    inner: Mutex<Inner<T>>,
}

struct Inner<T> {
    entries: HashMap<String, T>,
    used: std::collections::HashSet<String>,
    hits: usize,
}

#[derive(Serialize, Deserialize)]
struct File<T> {
    scope: String,
    entries: HashMap<String, T>,
}

/// A note attached to an artifact (the pre-port helper's return type).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoNote {
    pub artifact_id: String,
    pub note: String,
}

/// Attach a note to an artifact.
pub fn add_memo(artifact_id: &str, note: &str) -> MemoNote {
    MemoNote {
        artifact_id: artifact_id.to_string(),
        note: note.to_string(),
    }
}

fn cache_key() -> Option<Vec<u8>> {
    // The machine sealing key, if one exists. Never creates one, so
    // opening a case somewhere else leaves no trace in that home.
    let home = std::env::var("AGENTDFIR_HOME")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var("HOME").ok())
        .or_else(|| std::env::var("USERPROFILE").ok())?;
    let priv_path = Path::new(&home).join("keys").join("seal.ed25519");
    let bytes = std::fs::read(&priv_path).ok()?;
    if bytes.is_empty() {
        return None;
    }
    // HMAC-SHA256 over the key material, domain-separated.
    Some(hmac_sha256(
        &bytes,
        b"agentdfir derived-cache authentication v1",
    ))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().to_vec()
}

fn sum(key: &[u8], data: &[u8]) -> String {
    hmac_sha256(key, data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl<T> Memo<T> {
    /// Load the memo named `name` for the package. `scope` names
    /// everything besides the artifact the scan depends on (rules,
    /// options); the analysis code fingerprint is always part of it. A
    /// memo that is missing, from other code or rules, or fails
    /// authentication starts empty.
    pub fn open(pkg_dir: &Path, name: &str, scope: &str) -> Self
    where
        T: serde::de::DeserializeOwned,
    {
        let path = pkg_dir
            .join("detections")
            .join("memo")
            .join(format!("{name}.json.gz"));
        let key = cache_key();
        let m = Memo {
            path,
            key,
            scope: format!("{}\0{scope}", analysis()),
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                used: std::collections::HashSet::new(),
                hits: 0,
            }),
        };
        let Some(key) = &m.key else {
            return m;
        };
        let Ok(data) = std::fs::read(&m.path) else {
            return m;
        };
        let Ok(mac) = std::fs::read_to_string(format!("{}.mac", m.path.display())) else {
            return m;
        };
        if mac.trim() != sum(key, &data) {
            return m;
        }
        let mut dec = GzDecoder::new(&data[..]);
        let mut plain = Vec::new();
        if dec.read_to_end(&mut plain).is_err() || plain.len() > 512 << 20 {
            return m;
        }
        let Ok(f) = serde_json::from_slice::<File<T>>(&plain) else {
            return m;
        };
        if f.scope != m.scope {
            return m;
        }
        m.inner.lock().unwrap().entries = f.entries;
        m
    }

    /// Whether results can be remembered at all (this machine has a
    /// cache key).
    pub fn enabled(&self) -> bool {
        self.key.is_some()
    }

    /// Return a remembered result. Safe for concurrent use.
    pub fn get(&self, a: &ArtifactRecord) -> Option<T>
    where
        T: Clone,
    {
        let k = key(a);
        let mut g = self.inner.lock().unwrap();
        let hit = g.entries.get(&k).cloned();
        if hit.is_some() {
            g.used.insert(k);
            g.hits += 1;
        }
        hit
    }

    /// Remember a result. Safe for concurrent use.
    pub fn put(&self, a: &ArtifactRecord, v: T) {
        if self.key.is_none() {
            return;
        }
        let k = key(a);
        let mut g = self.inner.lock().unwrap();
        g.entries.insert(k.clone(), v);
        g.used.insert(k);
    }

    /// How many results were served from the memo.
    pub fn hits(&self) -> usize {
        self.inner.lock().unwrap().hits
    }

    /// Write the memo, keeping only the artifacts this run touched, so
    /// it never grows past the case's current evidence. Does nothing
    /// without a key.
    pub fn save(&self) -> std::io::Result<()>
    where
        T: Serialize + Clone,
    {
        let Some(key) = &self.key else {
            return Ok(());
        };
        let keep: HashMap<String, T> = {
            let g = self.inner.lock().unwrap();
            g.used
                .iter()
                .filter_map(|k| g.entries.get(k).map(|v| (k.clone(), v.clone())))
                .collect()
        };
        let plain = serde_json::to_vec(&File {
            scope: self.scope.clone(),
            entries: keep,
        })
        .map_err(std::io::Error::other)?;
        let mut buf = Vec::new();
        {
            let mut enc = GzEncoder::new(&mut buf, Compression::default());
            enc.write_all(&plain)?;
            enc.finish()?;
        }
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // MAC first: a crash between the two writes leaves a memo that
        // fails authentication and is re-scanned, never one trusted without
        // a MAC.
        write_atomic(
            &PathBuf::from(format!("{}.mac", self.path.display())),
            format!("{}\n", sum(key, &buf)).as_bytes(),
        )?;
        write_atomic(&self.path, &buf)
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let tmp = PathBuf::from(format!("{}.tmp", tmp.display()));
    std::fs::write(&tmp, data)?;
    std::fs::rename(tmp, path)
}

/// Name an artifact by everything a scan reads off its record.
pub fn key(a: &ArtifactRecord) -> String {
    let mut h = Sha256::new();
    for f in [
        &a.artifact_id,
        &a.logical_path,
        &a.source_path,
        &a.artifact_type,
        &a.product,
        &a.status,
        &a.codec,
    ] {
        h.update(f.as_bytes());
        h.update([0]);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    static ENV_LOCK: StdMutex<()> = StdMutex::new(());

    fn with_key() -> (PathBuf, std::sync::MutexGuard<'static, ()>) {
        let guard = ENV_LOCK.lock().unwrap();
        let home =
            std::env::temp_dir().join(format!("agentdfir-artmemo-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("keys")).unwrap();
        std::fs::write(
            home.join("keys").join("seal.ed25519"),
            b"test-seed-0123456789abcdef",
        )
        .unwrap();
        std::env::set_var("AGENTDFIR_HOME", &home);
        (home, guard)
    }

    fn art() -> ArtifactRecord {
        ArtifactRecord {
            artifact_id: "abc".into(),
            logical_path: "t.jsonl".into(),
            artifact_type: "agent_session".into(),
            status: agentdfir_casepkg::STATUS_OK.into(),
            ..Default::default()
        }
    }

    #[test]
    fn round_trip_and_scope() {
        let (_home, _guard) = with_key();
        let pkg =
            std::env::temp_dir().join(format!("agentdfir-artmemo-pkg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&pkg);
        std::fs::create_dir_all(&pkg).unwrap();
        let m = Memo::open(&pkg, "x", "rules-v1");
        assert!(m.enabled());
        m.put(&art(), vec!["finding".to_string()]);
        m.save().unwrap();
        let again = Memo::open(&pkg, "x", "rules-v1");
        assert_eq!(again.get(&art()), Some(vec!["finding".to_string()]));
        assert_eq!(again.hits(), 1);
        assert_eq!(
            Memo::<Vec<String>>::open(&pkg, "x", "rules-v2").get(&art()),
            None
        );
        let mut other = art();
        other.logical_path = "u.jsonl".into();
        assert_eq!(again.get(&other), None);
        let _ = std::fs::remove_dir_all(&pkg);
    }

    #[test]
    fn tampered_memo_is_ignored() {
        let (_home, _guard) = with_key();
        let pkg =
            std::env::temp_dir().join(format!("agentdfir-artmemo-tamper-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&pkg);
        std::fs::create_dir_all(&pkg).unwrap();
        let m = Memo::open(&pkg, "x", "s");
        m.put(&art(), vec!["finding".to_string()]);
        m.save().unwrap();
        let p = pkg.join("detections").join("memo").join("x.json.gz");
        let mut data = std::fs::read(&p).unwrap();
        let last = data.len() - 1;
        data[last] ^= 0xff;
        std::fs::write(&p, data).unwrap();
        assert_eq!(Memo::<Vec<String>>::open(&pkg, "x", "s").get(&art()), None);
        let _ = std::fs::remove_dir_all(&pkg);
    }

    #[test]
    fn no_key_no_memo() {
        let (_home, _guard) = with_key();
        std::fs::remove_file(
            Path::new(&std::env::var("AGENTDFIR_HOME").unwrap())
                .join("keys")
                .join("seal.ed25519"),
        )
        .ok();
        let pkg =
            std::env::temp_dir().join(format!("agentdfir-artmemo-nokey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&pkg);
        std::fs::create_dir_all(&pkg).unwrap();
        let m = Memo::open(&pkg, "x", "s");
        assert!(!m.enabled());
        m.put(&art(), vec!["f".to_string()]);
        m.save().unwrap();
        assert!(!pkg.join("detections").join("memo").exists());
        let _ = std::fs::remove_dir_all(&pkg);
    }

    #[test]
    fn adds_memo() {
        assert_eq!(add_memo("a1", "reviewed").note, "reviewed");
    }
}
