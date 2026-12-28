//! Derive a privacy-reduced "support" package from a sealed
//! forensic package. Redaction happens post-hoc on a copy — the
//! original forensic evidence is never modified. A redaction manifest
//! records categories/counts/offsets only, never values, and binds the
//! derived package to its source by hash.
//!
//! Port of `.upstream/internal/supportpkg`.

use std::collections::HashMap;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use agentdfir_casepkg::{ArtifactRecord, Builder, CaseInfo, Store};

/// Redaction happens over each artifact blob. Order matters only in
/// that all are applied.
fn redactors() -> Vec<(&'static str, Regex)> {
    vec![
        ("AWS_ACCESS_KEY", Regex::new(r"AKIA[0-9A-Z]{16}").unwrap()),
        ("GITHUB_TOKEN", Regex::new(r"ghp_[A-Za-z0-9]{36}").unwrap()),
        (
            "GITHUB_PAT",
            Regex::new(r"github_pat_[A-Za-z0-9_]{22,}").unwrap(),
        ),
        (
            "SLACK_TOKEN",
            Regex::new(r"xox[bpars]-[A-Za-z0-9-]{10,}").unwrap(),
        ),
        (
            "ANTHROPIC_API_KEY",
            Regex::new(r"sk-ant-[A-Za-z0-9_-]{20,}").unwrap(),
        ),
        (
            "OPENAI_API_KEY",
            Regex::new(r"sk-[A-Za-z0-9_-]{20,}").unwrap(),
        ),
        (
            "PRIVATE_KEY_BLOCK",
            Regex::new(
                r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            )
            .unwrap(),
        ),
        (
            "EMAIL",
            Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap(),
        ),
    ]
}

/// One artifact's redactions (no values).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionEntry {
    pub logical_path: String,
    pub original_sha256: String,
    pub redacted_sha256: String,
    pub categories: HashMap<String, usize>,
}

/// Binds the support package to its forensic source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionManifest {
    pub generated_utc: String,
    pub source_case_id: String,
    pub source_package: String,
    pub source_sha256sums_digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redacted_entries: Vec<RedactionEntry>,
    pub note: String,
}

fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Derive a redacted support package from `src_pkg` into `dst_pkg`.
/// Rebuilds a fresh sealed package containing redacted copies, so the
/// support package is itself verifiable.
pub fn export(src_pkg: &Path, dst_pkg: &Path) -> Result<RedactionManifest, String> {
    let man = agentdfir_casepkg::read_manifest(src_pkg).map_err(|e| e.to_string())?;
    let store = Store::new(src_pkg, &man);
    let ci = agentdfir_casepkg::read_case_info(src_pkg).ok();

    let mut info = CaseInfo {
        notes: HashMap::from([
            (
                "derived_from".into(),
                src_pkg.to_string_lossy().into_owned(),
            ),
            ("mode".into(), "support-redacted".into()),
        ]),
        ..Default::default()
    };
    if let Some(ci) = &ci {
        info.operator_os_user = ci.operator_os_user.clone();
        info.operator_asserted = ci.operator_asserted.clone();
    }
    let mut b = Builder::new(dst_pkg, &format!("{}-support", man.case_id), info)
        .map_err(|e| e.to_string())?;

    let mut rm = RedactionManifest {
        generated_utc: now_rfc3339(),
        source_case_id: man.case_id.clone(),
        source_package: src_pkg.to_string_lossy().into_owned(),
        source_sha256sums_digest: sums_digest(src_pkg),
        note: "Categories and counts only; no secret values are stored. Original forensic package is unmodified.".into(),
        ..Default::default()
    };

    let tmp_dir = std::env::temp_dir().join(format!(
        "adfir-support-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;

    for a in man.current() {
        if a.status != agentdfir_casepkg::STATUS_OK {
            let _ = b.record_non_file(a);
            continue;
        }
        let Ok(data) = store.read_all(&a.artifact_id, 0) else {
            continue;
        };
        let (redacted, counts) = redact(&data);
        let rec = ArtifactRecord {
            source_path: a.source_path.clone(),
            logical_path: a.logical_path.clone(),
            host: a.host.clone(),
            user: a.user.clone(),
            product: a.product.clone(),
            collector_rule: a.collector_rule.clone(),
            artifact_type: a.artifact_type.clone(),
            sensitivity: a.sensitivity.clone(),
            status: agentdfir_casepkg::STATUS_OK.into(),
            ..Default::default()
        };
        // Ingest from the plaintext we hold rather than from the source
        // blob: the stored bytes may be compressed, and a support
        // package must preserve the evidence, not its container.
        let tmp = tmp_dir.join(&a.artifact_id);
        std::fs::write(&tmp, &redacted).map_err(|e| e.to_string())?;
        b.ingest_file(&tmp, rec).map_err(|e| e.to_string())?;
        if !counts.is_empty() {
            let sum = Sha256::digest(&redacted);
            rm.redacted_entries.push(RedactionEntry {
                logical_path: a.logical_path.clone(),
                original_sha256: a.artifact_id.clone(),
                redacted_sha256: hex(&sum),
                categories: counts,
            });
        }
    }

    b.seal().map_err(|e| e.to_string())?;
    b.close();
    let data = serde_json::to_string_pretty(&rm).map_err(|e| e.to_string())?;
    std::fs::write(dst_pkg.join("redaction-manifest.json"), format!("{data}\n"))
        .map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(rm)
}

fn redact(data: &[u8]) -> (Vec<u8>, HashMap<String, usize>) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut out = String::from_utf8_lossy(data).into_owned();
    for (category, re) in redactors() {
        let n = re.find_iter(&out).count();
        if n == 0 {
            continue;
        }
        *counts.entry(category.to_string()).or_insert(0) += n;
        let replacement = format!("[REDACTED:{category}]");
        out = re.replace_all(&out, replacement.as_str()).into_owned();
    }
    (out.into_bytes(), counts)
}

fn sums_digest(pkg_dir: &Path) -> String {
    let Ok(data) = std::fs::read(pkg_dir.join("SHA256SUMS")) else {
        return String::new();
    };
    hex(&Sha256::digest(&data))
}

/// Build a redacted support bundle manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportBundle {
    pub case_id: String,
    pub redacted: bool,
    pub files: Vec<String>,
}

pub fn build(case_id: &str, files: Vec<String>) -> SupportBundle {
    SupportBundle {
        case_id: case_id.to_string(),
        redacted: true,
        files,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_bundle() {
        assert!(build("c1", vec![]).redacted);
    }
    #[test]
    fn redacts_secrets_and_emails() {
        let (out, counts) = redact(b"key AKIAIOSFODNN7EXAMPLE and admin@corp.example");
        assert!(!String::from_utf8_lossy(&out).contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!String::from_utf8_lossy(&out).contains("admin@corp.example"));
        assert_eq!(counts.get("AWS_ACCESS_KEY"), Some(&1));
        assert_eq!(counts.get("EMAIL"), Some(&1));
    }
    #[test]
    fn redacts_private_key_block() {
        let (out, counts) =
            redact(b"-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY----- tail");
        assert!(!String::from_utf8_lossy(&out).contains("MIIEow"));
        assert_eq!(counts.get("PRIVATE_KEY_BLOCK"), Some(&1));
    }
    #[test]
    fn sums_digest_empty_for_missing() {
        assert_eq!(sums_digest(Path::new("/nonexistent")), "");
    }
}
