//! The measurement harness for detection precision.
//!
//! Port of `.upstream/internal/corpus`. A corpus case is a directory of
//! files that get collected into a real sealed package and analysed by
//! the real pipeline — not a mocked one — with an expectation attached:
//!
//! - `benign/` activity that must NOT fire. Every finding is a false
//!   positive and is counted against the rule's budget.
//! - `attack/` activity that MUST fire. A named rule that stops firing is
//!   a lost detection and fails the build.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use agentdfir_casepkg::{ArtifactRecord, Builder, CaseInfo};
use agentdfir_collector::{self, CollectError, FileSpec, Ingest, Options as CollectOptions};
use agentdfir_products::{self, ManifestEntry};
use sha2::{Digest, Sha256};
use thiserror::Error;

include!(concat!(env!("OUT_DIR"), "/embedded.rs"));

#[derive(Debug, Error)]
pub enum CorpusError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("casepkg error: {0}")]
    CasePkg(#[from] agentdfir_casepkg::CasePkgError),
    #[error("collector error: {0}")]
    Collect(#[from] CollectError),
    #[error("products error: {0}")]
    Products(#[from] agentdfir_products::ProductsError),
    #[error("aiexport error: {0}")]
    AiExport(#[from] agentdfir_aiexport::AiExportError),
    #[error("{0}")]
    Msg(String),
}

/// One corpus directory plus what it asserts.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Case {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub kind: String, // "benign" or "attack"
    #[serde(default)]
    pub note: String,
    /// Rule IDs an attack case must produce. Ignored for benign.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expect: Vec<String>,
    /// Rule IDs a benign case may legitimately produce, with the reason.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub allow: BTreeMap<String, String>,
    /// Product IDs the case is acquired with. Empty means claude-code.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub products: Vec<String>,
    /// How the case directory becomes a package. Empty means a Claude Code
    /// profile; `"ai-export"` seals the `export/` subdirectory the way
    /// `collect --ai-export` does.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub collect: String,
    /// OS telemetry files in the case directory, analysed as endpoint logs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoint: Vec<String>,
    /// MCP gateway log in the case directory, analysed as `--gateway-log`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway: String,
    /// The case of the other kind this case pairs with.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub twin: String,
    #[serde(skip)]
    pub dir: PathBuf,
}

/// The `Case.collect` value for AI-service export cases.
pub const COLLECT_AI_EXPORT: &str = "ai-export";

impl Case {
    /// The case's MCP gateway log as a path, or `None`.
    pub fn gateway_log(&self) -> Option<PathBuf> {
        if self.gateway.is_empty() {
            None
        } else {
            Some(
                self.dir
                    .join(self.gateway.replace('/', std::path::MAIN_SEPARATOR_STR)),
            )
        }
    }

    /// The case's endpoint telemetry files as paths.
    pub fn endpoint_logs(&self) -> Vec<PathBuf> {
        self.endpoint
            .iter()
            .map(|e| self.dir.join(e.replace('/', std::path::MAIN_SEPARATOR_STR)))
            .collect()
    }

    /// The products a case is collected with.
    pub fn product_ids(&self) -> Vec<String> {
        if self.products.is_empty() {
            vec!["claude-code".to_string()]
        } else {
            self.products.clone()
        }
    }
}

/// Caps how many false positives a rule may produce across the whole
/// benign corpus. Zero means the rule must not fire on benign activity
/// at all. A rule over budget fails the build.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Budget {
    #[serde(default)]
    pub rules: BTreeMap<String, i64>,
    #[serde(default)]
    pub total: i64,
    #[serde(default)]
    pub note: String,
}

/// What one corpus run measured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CorpusResult {
    /// Rule → count across benign cases.
    pub false_positives: BTreeMap<String, i64>,
    /// `"case: RULE"` an attack case expected and did not get.
    pub missed: Vec<String>,
    /// `"case: RULE"` a benign case produced.
    pub unexpected: Vec<String>,
    pub total_fp: i64,
}

impl CorpusResult {
    /// Render a per-rule table, worst first.
    pub fn report(&self) -> String {
        let mut rows: Vec<(&String, &i64)> = self.false_positives.iter().collect();
        rows.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let mut out = format!("false positives on the benign corpus: {}\n", self.total_fp);
        for (rule, n) in rows {
            out.push_str(&format!("  {n:5}  {rule}\n"));
        }
        if !self.unexpected.is_empty() {
            let mut u = self.unexpected.clone();
            u.sort();
            out.push_str("by case:\n");
            for x in u {
                out.push_str(&format!("  {x}\n"));
            }
        }
        if !self.missed.is_empty() {
            out.push_str(&format!("lost detections: {}\n", self.missed.join(", ")));
        }
        out
    }
}

/// Read every case under `root` (`benign` and `attack` subdirectories),
/// sorted by kind then name.
pub fn load(root: &Path) -> Result<Vec<Case>, CorpusError> {
    let mut cases = Vec::new();
    for kind in ["benign", "attack"] {
        let sub = root.join(kind);
        let Ok(rd) = std::fs::read_dir(&sub) else {
            continue;
        };
        let mut names: Vec<String> = rd
            .flatten()
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            let dir = sub.join(&name);
            let data = std::fs::read(dir.join("case.json"))?;
            let mut c: Case = serde_json::from_slice(&data)?;
            if c.note.is_empty() {
                return Err(CorpusError::Msg(format!(
                    "{kind}/{name}: case.json needs a note explaining what this shape is"
                )));
            }
            c.name = name;
            c.kind = kind.to_string();
            c.dir = dir;
            cases.push(c);
        }
    }
    cases.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    Ok(cases)
}

/// Read the per-rule false-positive budget.
pub fn load_budget(path: &Path) -> Result<Budget, CorpusError> {
    let data = std::fs::read(path)?;
    let b: Budget = serde_json::from_slice(&data)?;
    // serde already defaults `rules` to an empty map.
    Ok(b)
}

/// Collect one corpus case into a sealed package at `pkg`, the way the
/// product acquires the same evidence: product collectors over the case
/// directory, or `collect --ai-export` for export cases.
pub fn build_package(
    c: &Case,
    pkg: &Path,
    case_id: &str,
    operator: &str,
) -> Result<(), CorpusError> {
    let mut b = Builder::new(
        pkg,
        case_id,
        CaseInfo {
            operator_os_user: operator.to_string(),
            ..Default::default()
        },
    )?;
    if c.collect == COLLECT_AI_EXPORT {
        ingest_export(&mut b, c)?;
    } else {
        collect_products(&mut b, c)?;
    }
    b.seal()?;
    Ok(())
}

fn collect_products(b: &mut Builder, c: &Case) -> Result<(), CorpusError> {
    for pid in c.product_ids() {
        let man = agentdfir_products::manifest_for(&pid)?;
        let Some(man) = man else {
            return Err(CorpusError::Msg(format!("product {pid}: no manifest")));
        };
        let prod = agentdfir_products::by_id(&pid)?;
        let Some(prod) = prod else {
            return Err(CorpusError::Msg(format!("product {pid}: no definition")));
        };
        let config_root = if prod.config_dirs.is_empty() {
            c.dir.clone()
        } else {
            c.dir
                .join(prod.config_dirs[0].replace('/', std::path::MAIN_SEPARATOR_STR))
        };
        let mut adapter = BuilderIngest { builder: b };
        agentdfir_collector::run(
            &mut adapter,
            &man,
            CollectOptions {
                profile_root: c.dir.clone(),
                config_root,
                system_root: c.dir.clone(),
                product: pid.clone(),
                ..Default::default()
            },
        )?;
    }
    // IDE extensions, for the cases that carry an editor profile.
    if !c.product_ids().iter().any(|p| p == "ide-extensions") {
        if let Some(ext) = agentdfir_products::manifest_for("ide-extensions")? {
            let mut adapter = BuilderIngest { builder: b };
            agentdfir_collector::run(
                &mut adapter,
                &ext,
                CollectOptions {
                    profile_root: c.dir.clone(),
                    system_root: c.dir.clone(),
                    product: "ide-extensions".to_string(),
                    ..Default::default()
                },
            )?;
        }
    }
    Ok(())
}

/// Seal a case's `export/` tree the way `collect --ai-export` does.
/// `@@RUNTIME_SECRET@@` is replaced by a credential-shaped string built
/// here, because a key-shaped literal in the repository is refused by
/// push protection.
fn ingest_export(b: &mut Builder, c: &Case) -> Result<(), CorpusError> {
    let tmp = std::env::temp_dir().join(format!(
        "corpus-export-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let src = c.dir.join("export");
    let sum = Sha256::digest(format!("agentdfir corpus {}", c.name).as_bytes());
    let hex: String = sum.iter().map(|x| format!("{x:02x}")).collect();
    let secret = format!("ghp_{}", &hex[..36]);
    let mut stack = vec![src.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            let Ok(ft) = std::fs::symlink_metadata(&p).map(|m| m.file_type()) else {
                continue;
            };
            let rel = p.strip_prefix(&src).unwrap_or(&p);
            let out = tmp.join(rel);
            if ft.is_dir() {
                std::fs::create_dir_all(&out)?;
                stack.push(p);
            } else if ft.is_file() {
                let data = std::fs::read(&p)?;
                let text = String::from_utf8_lossy(&data).replace("@@RUNTIME_SECRET@@", &secret);
                std::fs::write(&out, text.as_bytes())?;
            }
        }
    }
    let pl = agentdfir_aiexport::plan_tree(
        &tmp.to_string_lossy(),
        agentdfir_aiexport::PlanMode::All,
        None,
    )?;
    if !pl.found() {
        return Err(CorpusError::Msg("export not recognized".into()));
    }
    let specs: Vec<FileSpec> = pl
        .files
        .iter()
        .map(|f| FileSpec {
            path: PathBuf::from(&f.path),
            entry: ManifestEntry {
                id: f.rule.clone(),
                platforms: Vec::new(),
                paths: Vec::new(),
                category: Some(f.artifact_type.clone()),
                sensitivity: Some("high".to_string()),
            },
            product: f.product.clone(),
        })
        .collect();
    let mut adapter = BuilderIngest { builder: b };
    agentdfir_collector::ingest_files(
        &mut adapter,
        &specs,
        CollectOptions {
            profile_root: tmp.clone(),
            system_root: tmp.clone(),
            ..Default::default()
        },
    )?;
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

/// Write the embedded corpus to `dst` and return the root to pass to
/// [`load`].
pub fn extract(dst: &Path) -> Result<PathBuf, CorpusError> {
    std::fs::create_dir_all(dst)?;
    for (rel, bytes) in FILES {
        let out = dst.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out, bytes)?;
    }
    Ok(dst.to_path_buf())
}

/// Adapter from the collector's generic `Ingest` sink to a casepkg
/// `Builder`: files are re-ingested through `ingest_file`, metadata-only
/// records through `prepare_record` + `commit_pending`.
struct BuilderIngest<'a> {
    builder: &'a mut Builder,
}

impl Ingest for BuilderIngest<'_> {
    fn ingest(
        &mut self,
        _artifact: agentdfir_collector::CollectedArtifact,
        record: agentdfir_collector::ArtifactRecord,
    ) -> Result<(), CollectError> {
        let tmp = std::env::temp_dir().join(format!(
            "corpus-ingest-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let result = std::fs::copy(&record.source_path, &tmp)
            .map_err(|e| agentdfir_collector::io_error(e))
            .and_then(|_| {
                self.builder
                    .ingest_file(&tmp, to_casepkg_record(record))
                    .map_err(|e| {
                        agentdfir_collector::io_error(std::io::Error::other(e.to_string()))
                    })
            });
        let _ = std::fs::remove_file(&tmp);
        result
    }

    fn record(&mut self, record: agentdfir_collector::ArtifactRecord) -> Result<(), CollectError> {
        let pending = self.builder.prepare_record(to_casepkg_record(record));
        self.builder
            .commit_pending(pending)
            .map_err(|e| agentdfir_collector::io_error(std::io::Error::other(e.to_string())))
    }
}

fn to_casepkg_record(r: agentdfir_collector::ArtifactRecord) -> ArtifactRecord {
    ArtifactRecord {
        artifact_id: r.artifact_id,
        source_path: r.source_path,
        logical_path: r.logical_path,
        host: r.host,
        user: r.user,
        product: r.product,
        collector_rule: r.collector_rule,
        artifact_type: r.artifact_type,
        sensitivity: r.sensitivity,
        size: r.size as i64,
        mode: r.mode,
        status: r.status,
        method: r.method,
        error: r.error,
        symlink_target: r.symlink_target,
        ..Default::default()
    }
}

// ---- legacy stub API (kept)

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CorpusCase {
    pub id: String,
    pub expected_rules: Vec<String>,
}

/// Load a corpus case from JSON.
pub fn load_case(text: &str) -> Result<CorpusCase, serde_json::Error> {
    serde_json::from_str(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_root(tag: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("corpus-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn embedded_corpus_loads() {
        let dst = temp_root("extract");
        let root = extract(&dst).unwrap();
        let cases = load(&root).unwrap();
        assert!(
            cases.len() > 100,
            "expected >100 cases, got {}",
            cases.len()
        );
        for c in &cases {
            assert!(c.note.len() >= 40, "{}: note too short", c.name);
            assert!(!c.dir.as_os_str().is_empty());
        }
        let kinds: Vec<&str> = cases.iter().map(|c| c.kind.as_str()).collect();
        assert!(kinds.contains(&"benign") && kinds.contains(&"attack"));
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[test]
    fn budget_loads() {
        let dst = temp_root("budget");
        extract(&dst).unwrap();
        let b = load_budget(&dst.join("budget.json")).unwrap();
        assert_eq!(b.total, 0);
        assert!(b.rules.is_empty());
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[test]
    fn build_package_seals() {
        let dst = temp_root("build");
        extract(&dst).unwrap();
        let cases = load(&dst).unwrap();
        let c = cases
            .iter()
            .find(|c| c.kind == "benign" && c.collect.is_empty())
            .expect("a plain benign case");
        let pkg = dst.join("case.adfir");
        build_package(c, &pkg, "CORPUS-TEST", "corpus").unwrap();
        let man = agentdfir_casepkg::read_manifest(&pkg).unwrap();
        assert!(!man.artifacts.is_empty(), "package has no artifacts");
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[test]
    fn build_package_ai_export() {
        let dst = temp_root("export");
        extract(&dst).unwrap();
        let cases = load(&dst).unwrap();
        let c = cases
            .iter()
            .find(|c| c.collect == COLLECT_AI_EXPORT)
            .expect("an ai-export case");
        let pkg = dst.join("case.adfir");
        build_package(c, &pkg, "CORPUS-EXPORT", "corpus").unwrap();
        let man = agentdfir_casepkg::read_manifest(&pkg).unwrap();
        assert!(!man.artifacts.is_empty());
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[test]
    fn helpers() {
        let mut c = Case {
            name: "x".into(),
            kind: "attack".into(),
            note: "n".into(),
            gateway: "gw.jsonl".into(),
            endpoint: vec!["ev.evtx".into()],
            ..Default::default()
        };
        c.dir = PathBuf::from("/tmp/case");
        assert_eq!(
            c.gateway_log().unwrap(),
            PathBuf::from("/tmp/case/gw.jsonl")
        );
        assert_eq!(c.endpoint_logs(), vec![PathBuf::from("/tmp/case/ev.evtx")]);
        assert_eq!(c.product_ids(), vec!["claude-code".to_string()]);
        c.products = vec!["codex-cli".into()];
        assert_eq!(c.product_ids(), vec!["codex-cli".to_string()]);
        let mut r = CorpusResult::default();
        r.false_positives.insert("RULE_A".into(), 2);
        r.total_fp = 2;
        assert!(r.report().contains("RULE_A"));
    }

    #[test]
    fn legacy_load_case() {
        let case = load_case(r#"{"id":"c1","expected_rules":["reverse-shell"]}"#).unwrap();
        assert_eq!(case.id, "c1");
    }
}
