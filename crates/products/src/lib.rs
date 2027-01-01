//! Product knowledge pack: which AI agent products exist, how to detect
//! them, and their collector manifests.
//!
//! Forensic rule: detection NEVER executes a discovered binary (a suspect
//! host's binaries may be trojaned). Presence, paths and hashes only.
//!
//! Port of `.reference/internal/products`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const PRODUCTS_JSON: &str = include_str!("products.json");
const CLAUDE_MANIFEST: &str = include_str!("claude_manifest.json");
const CODEX_MANIFEST: &str = include_str!("codex_manifest.json");
const TIER23_MANIFESTS: &str = include_str!("tier23_manifests.json");
const OPTIN_JSON: &str = include_str!("optin_products.json");
const IDE_EXTENSIONS_MANIFEST: &str = include_str!("ide_extensions_manifest.json");

#[derive(Debug, Error)]
pub enum ProductsError {
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Message(String),
}

impl ProductsError {
    fn msg<S: Into<String>>(s: S) -> Self {
        Self::Message(s.into())
    }
}

/// `config_env`: the environment variables that replace a product's
/// config directory, in precedence order. JSON accepts one name (the
/// original form) or a list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EnvVars(Vec<String>);

impl EnvVars {
    pub fn new(names: Vec<String>) -> Self {
        Self(names)
    }

    pub fn names(&self) -> &[String] {
        &self.0
    }

    /// Value of the first variable that is set in this process's
    /// environment, or `""`.
    pub fn lookup(&self) -> String {
        for name in &self.0 {
            if let Ok(v) = std::env::var(name) {
                if !v.is_empty() {
                    return v;
                }
            }
        }
        String::new()
    }

    /// Go-style alias: `EnvVars::Lookup`.
    pub fn lookup_env(&self) -> String {
        self.lookup()
    }
}

impl<'de> Deserialize<'de> for EnvVars {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error;
        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::String(one) => Ok(Self(if one.is_empty() {
                Vec::new()
            } else {
                vec![one]
            })),
            serde_json::Value::Array(items) => {
                let mut names = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        serde_json::Value::String(s) => names.push(s),
                        _ => {
                            return Err(D::Error::custom(
                                "config_env: want a variable name or a list of names",
                            ))
                        }
                    }
                }
                Ok(Self(names))
            }
            _ => Err(D::Error::custom(
                "config_env: want a variable name or a list of names",
            )),
        }
    }
}

impl From<Vec<String>> for EnvVars {
    fn from(names: Vec<String>) -> Self {
        Self(names)
    }
}

impl From<&[String]> for EnvVars {
    fn from(names: &[String]) -> Self {
        Self(names.to_vec())
    }
}

impl IntoIterator for EnvVars {
    type Item = String;
    type IntoIter = std::vec::IntoIter<String>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a EnvVars {
    type Item = &'a String;
    type IntoIter = std::slice::Iter<'a, String>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// How to detect one AI agent product.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Product {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub config_dirs: Vec<String>,
    #[serde(default)]
    pub config_files: Vec<String>,
    #[serde(default)]
    pub config_env: Option<EnvVars>,
    #[serde(default)]
    pub binaries: Vec<String>,
}

/// One declarative collector rule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ManifestEntry {
    pub id: String,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub sensitivity: Option<String>,
}

/// A product's full collector manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CollectorManifest {
    pub product: String,
    #[serde(default)]
    pub entries: Vec<ManifestEntry>,
}

/// Backwards-compatible name for [`CollectorManifest`].
pub type ProductManifest = CollectorManifest;

#[derive(Debug, Deserialize)]
struct ProductsFile {
    products: Vec<Product>,
}

#[derive(Debug, Deserialize)]
struct Tier23File {
    manifests: Vec<CollectorManifest>,
}

#[derive(Debug, Deserialize)]
struct OptInDoc {
    #[serde(default)]
    products: Vec<Product>,
    #[serde(default)]
    manifests: Vec<CollectorManifest>,
}

struct Registry {
    products: Vec<Product>,
    manifests: HashMap<String, CollectorManifest>,
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            products: Vec::new(),
            manifests: HashMap::new(),
        })
    })
}

/// Register a product and its collector manifest from a product pack.
/// A pack may not shadow an embedded product ID.
pub fn register(p: Product, m: CollectorManifest) -> Result<(), ProductsError> {
    let file: ProductsFile = serde_json::from_str(PRODUCTS_JSON)?;
    if file.products.iter().any(|e| e.id == p.id) {
        return Err(ProductsError::msg(format!(
            "product pack {:?} shadows an embedded product",
            p.id
        )));
    }
    if is_opt_in(&p.id) {
        return Err(ProductsError::msg(format!(
            "product pack {:?} shadows an embedded product",
            p.id
        )));
    }
    if m.product != p.id {
        return Err(ProductsError::msg(format!(
            "manifest product {:?} does not match pack product {:?}",
            m.product, p.id
        )));
    }
    let mut reg = registry()
        .lock()
        .map_err(|_| ProductsError::msg("registry poisoned"))?;
    if let Some(existing) = reg.products.iter_mut().find(|e| e.id == p.id) {
        *existing = p.clone();
        reg.manifests.insert(p.id.clone(), m);
        return Ok(());
    }
    let id = p.id.clone();
    reg.products.push(p);
    reg.manifests.insert(id, m);
    Ok(())
}

/// Clear runtime registrations (tests).
pub fn reset_registered() {
    let mut reg = registry().lock().expect("registry poisoned");
    reg.products.clear();
    reg.manifests.clear();
}

/// All embedded products followed by pack-registered products.
pub fn all() -> Result<Vec<Product>, ProductsError> {
    let file: ProductsFile = serde_json::from_str(PRODUCTS_JSON)?;
    let mut out = file.products;
    let reg = registry()
        .lock()
        .map_err(|_| ProductsError::msg("registry poisoned"))?;
    out.extend(reg.products.iter().cloned());
    Ok(out)
}

/// Collector manifest for a product ID, filtered to the running OS,
/// or `None` if no collector is implemented yet.
pub fn manifest(product_id: &str) -> Result<Option<CollectorManifest>, ProductsError> {
    let Some(m) = raw_manifest(product_id)? else {
        return Ok(None);
    };
    Ok(Some(filter_platform(m)))
}

/// Manifest with every platform's entries. Used when collecting from a
/// triage tree or image that may come from a different OS than the
/// analysis host; absent paths are simply not found.
pub fn manifest_all_platforms(
    product_id: &str,
) -> Result<Option<CollectorManifest>, ProductsError> {
    raw_manifest(product_id)
}

fn raw_manifest(product_id: &str) -> Result<Option<CollectorManifest>, ProductsError> {
    {
        let reg = registry()
            .lock()
            .map_err(|_| ProductsError::msg("registry poisoned"))?;
        if let Some(m) = reg.manifests.get(product_id) {
            return Ok(Some(m.clone()));
        }
    }
    match product_id {
        "claude-code" => Ok(Some(serde_json::from_str(CLAUDE_MANIFEST)?)),
        "codex-cli" => Ok(Some(serde_json::from_str(CODEX_MANIFEST)?)),
        "ide-extensions" => Ok(Some(serde_json::from_str(IDE_EXTENSIONS_MANIFEST)?)),
        _ => {
            let tier23: Tier23File = serde_json::from_str(TIER23_MANIFESTS)?;
            if let Some(m) = tier23
                .manifests
                .into_iter()
                .find(|m| m.product == product_id)
            {
                return Ok(Some(m));
            }
            let optin: OptInDoc = serde_json::from_str(OPTIN_JSON)?;
            Ok(optin
                .manifests
                .into_iter()
                .find(|m| m.product == product_id))
        }
    }
}

fn filter_platform(m: CollectorManifest) -> CollectorManifest {
    let current = current_platform();
    let entries = m
        .entries
        .into_iter()
        .filter(|e| e.platforms.is_empty() || e.platforms.iter().any(|p| p == current))
        .collect();
    CollectorManifest {
        product: m.product,
        entries,
    }
}

fn load_opt_in() -> Result<OptInDoc, ProductsError> {
    Ok(serde_json::from_str(OPTIN_JSON)?)
}

/// Products collected only on explicit request (`collect --product
/// browser`, `--include-browser`).
pub fn opt_in() -> Result<Vec<Product>, ProductsError> {
    Ok(load_opt_in()?.products)
}

/// Whether a product ID names an opt-in product.
pub fn is_opt_in(id: &str) -> bool {
    opt_in()
        .map(|prods| prods.iter().any(|p| p.id == id))
        .unwrap_or(false)
}

/// One product definition by ID, opt-in products included.
pub fn by_id(id: &str) -> Result<Option<Product>, ProductsError> {
    let mut prods = all()?;
    if let Ok(extra) = opt_in() {
        prods.extend(extra);
    }
    Ok(prods.into_iter().find(|p| p.id == id))
}

/// Result of detecting one product on a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub product: Product,
    pub detected: bool,
    /// Existing config dirs/files.
    pub config_paths: Vec<PathBuf>,
    pub binary_path: Option<PathBuf>,
    pub binary_sha256: String,
    pub install_hint: String,
}

/// Probe `profile_root` (typically the current user's home) for every
/// known product. Never executes discovered binaries.
pub fn detect_all(profile_root: &Path) -> Result<Vec<Detection>, ProductsError> {
    let mut out = Vec::new();
    for p in all()? {
        let mut d = Detection {
            product: p.clone(),
            detected: false,
            config_paths: Vec::new(),
            binary_path: None,
            binary_sha256: String::new(),
            install_hint: String::new(),
        };
        if let Some(env) = &p.config_env {
            if let Some(v) = env.lookup().into_option() {
                if path_exists(Path::new(&v)) {
                    d.config_paths.push(PathBuf::from(v));
                }
            }
        }
        for dir in &p.config_dirs {
            let path = profile_root.join(dir);
            if path_exists(&path) {
                d.config_paths.push(path);
            }
        }
        for file in &p.config_files {
            let path = profile_root.join(file);
            // Regular files only: a ~/artex checkout dir is not the artex binary.
            if path.is_file() {
                d.config_paths.push(path);
            }
        }
        for bin in &p.binaries {
            if let Some(path) = find_in_path(bin) {
                d.binary_path = Some(path.clone());
                d.binary_sha256 = file_sha256(&path);
                d.install_hint = install_hint(&path);
                break;
            }
        }
        d.detected = !d.config_paths.is_empty() || d.binary_path.is_some();
        out.push(d);
    }
    Ok(out)
}

trait IntoOption {
    fn into_option(self) -> Option<String>;
}

impl IntoOption for String {
    fn into_option(self) -> Option<String> {
        if self.is_empty() {
            None
        } else {
            Some(self)
        }
    }
}

fn path_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{binary}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

fn file_sha256(path: &Path) -> String {
    // Resolve symlinks so we hash the real binary, and record content only.
    let Ok(mut f) = std::fs::File::open(path) else {
        return String::new();
    };
    use std::io::Read;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return String::new(),
        }
    }
    hex_encode(&hasher.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn install_hint(path: &Path) -> String {
    let s = path.display().to_string();
    if s.contains("homebrew") {
        "homebrew".into()
    } else if s.contains("node_modules") || s.contains("npm") {
        "npm".into()
    } else if s.contains(".local/bin") {
        "user-local installer".into()
    } else if s.starts_with("/usr/bin") || s.starts_with("/usr/local/bin") {
        "system".into()
    } else {
        String::new()
    }
}

/// Knowledge-pack override directory
/// (`$DFIR_AI_PACKS_DIR` or `~/.dfir-ai/packs`).
pub fn packs_dir() -> Option<PathBuf> {
    if let Ok(v) = std::env::var("DFIR_AI_PACKS_DIR") {
        if !v.is_empty() {
            return Some(PathBuf::from(v));
        }
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(home).join(".dfir-ai").join("packs"))
}

/// A signed collector-manifest override for a product, if one is
/// installed AND its detached signature verifies against the trusted
/// key in the packs dir. Invalid or unsigned packs are never loaded.
/// The verify function is injected to avoid a dependency cycle.
pub fn load_override(
    product_id: &str,
    verify: &dyn Fn(&Path, &Path, &Path) -> Result<(), String>,
) -> Result<Option<(CollectorManifest, PathBuf)>, ProductsError> {
    let Some(dir) = packs_dir() else {
        return Ok(None);
    };
    let pack = dir.join(format!("{product_id}.json"));
    let sig = PathBuf::from(format!("{}.sig", pack.display()));
    let pub_path = dir.join("trusted.pub");
    if !pack.exists() {
        return Ok(None); // no override installed
    }
    if let Err(e) = verify(&pack, &sig, &pub_path) {
        return Err(ProductsError::msg(format!(
            "pack override REJECTED (signature): {e}"
        )));
    }
    let data = std::fs::read(&pack)?;
    let mut m: CollectorManifest = serde_json::from_slice(&data)
        .map_err(|e| ProductsError::msg(format!("pack override REJECTED (invalid JSON): {e}")))?;
    if m.product != product_id {
        return Err(ProductsError::msg(format!(
            "pack override REJECTED (product mismatch: {:?})",
            m.product
        )));
    }
    m.entries
        .retain(|e| e.platforms.is_empty() || e.platforms.iter().any(|p| p == current_platform()));
    Ok(Some((m, pack)))
}

/// Expand `${PROFILE_ROOT}`, `${CONFIG_ROOT}`, `${SYSTEM_ROOT}` and
/// `${DATA_ROOT}` against `home`. `${CONFIG_ROOT}` is `home/.config` on
/// Unix-like systems; `${DATA_ROOT}` is `home/.local/share`.
pub fn expand_path(template: &str, home: &Path) -> PathBuf {
    let mut expanded = template.to_string();
    expanded = expanded.replace("${PROFILE_ROOT}", &home.display().to_string());
    expanded = expanded.replace(
        "${CONFIG_ROOT}",
        &home.join(".config").display().to_string(),
    );
    expanded = expanded.replace("${SYSTEM_ROOT}", &home.display().to_string());
    expanded = expanded.replace(
        "${DATA_ROOT}",
        &home.join(".local/share").display().to_string(),
    );
    PathBuf::from(expanded)
}

/// Expanded paths for one product's manifest. When `all_platforms` is
/// false, entries restricted to other platforms are skipped.
pub fn manifest_paths(
    product_id: &str,
    home: &Path,
    all_platforms: bool,
) -> Result<Vec<PathBuf>, ProductsError> {
    let Some(manifest) = manifest_all_platforms(product_id)? else {
        return Ok(Vec::new());
    };
    let current = current_platform();
    let mut out = Vec::new();
    for entry in &manifest.entries {
        if !all_platforms
            && !entry.platforms.is_empty()
            && !entry.platforms.iter().any(|p| p == current)
        {
            continue;
        }
        for template in &entry.paths {
            out.push(expand_path(template, home));
        }
    }
    Ok(out)
}

fn current_platform() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    }
}

/// All embedded collector manifests: claude-code, codex-cli, the
/// tier-2/3 set (cursor, gemini, copilot, cline, roo, openclaw, ...)
/// and the opt-in products.
pub fn manifests() -> Result<Vec<CollectorManifest>, ProductsError> {
    let mut out = Vec::new();
    out.push(serde_json::from_str(CLAUDE_MANIFEST)?);
    out.push(serde_json::from_str(CODEX_MANIFEST)?);
    out.push(serde_json::from_str(IDE_EXTENSIONS_MANIFEST)?);
    let tier23: Tier23File = serde_json::from_str(TIER23_MANIFESTS)?;
    out.extend(tier23.manifests);
    let optin: OptInDoc = serde_json::from_str(OPTIN_JSON)?;
    out.extend(optin.manifests);
    Ok(out)
}

pub fn manifest_for(product_id: &str) -> Result<Option<CollectorManifest>, ProductsError> {
    manifest_all_platforms(product_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registry is process-global: tests that mutate it must not
    /// run concurrently with tests that count it.
    static REGISTRY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn loads_twenty_three_products() {
        let _guard = REGISTRY_LOCK.lock().unwrap();
        reset_registered();
        assert_eq!(all().unwrap().len(), 23);
    }

    #[test]
    fn loads_all_manifests() {
        let manifests = manifests().unwrap();
        // claude + codex + ide-extensions + 20 tier23 + 2 opt-in.
        assert_eq!(manifests.len(), 25);
        assert!(manifest_for("crewai").unwrap().is_some());
        assert!(manifest_for("autogen").unwrap().is_some());
        assert!(manifest_for("langgraph").unwrap().is_some());
        let crewai = manifest_for("crewai").unwrap().unwrap();
        assert!(crewai
            .entries
            .iter()
            .any(|e| e.id == "crewai.traces" && e.paths.iter().any(|p| p.contains(".crewai"))));
        assert_eq!(
            manifest_for("claude-code").unwrap().unwrap().entries.len(),
            25
        );
        assert_eq!(
            manifest_for("codex-cli").unwrap().unwrap().entries.len(),
            25
        );
        assert!(manifest_for("antigravity").unwrap().is_some());
        assert!(manifest_for("browser").unwrap().is_some());
        assert!(manifest_for("nope").unwrap().is_none());
    }

    #[test]
    fn expands_roots_against_home() {
        let home = Path::new("/home/tester");
        assert_eq!(
            expand_path("${PROFILE_ROOT}/.claude.json", home),
            PathBuf::from("/home/tester/.claude.json")
        );
        assert_eq!(
            expand_path("${CONFIG_ROOT}/config.toml", home),
            PathBuf::from("/home/tester/.config/config.toml")
        );
        let paths = manifest_paths("claude-code", home, true).unwrap();
        assert!(paths
            .iter()
            .any(|p| p.to_string_lossy().contains(".claude.json")));
    }

    #[test]
    fn finds_claude_code() {
        let product = by_id("claude-code").unwrap().unwrap();
        assert_eq!(product.name, "Claude Code");
        assert_eq!(product.config_dirs, vec![".claude".to_string()]);
    }

    #[test]
    fn detects_config_dir_without_executing() {
        let dir = std::env::temp_dir().join(format!("dfir-ai-products-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".claude")).unwrap();
        let detections = detect_all(&dir).unwrap();
        let claude = detections
            .iter()
            .find(|d| d.product.id == "claude-code")
            .unwrap();
        assert!(claude.detected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn opt_in_products_are_not_in_all_but_by_id_finds_them() {
        assert!(!all().unwrap().iter().any(|p| p.id == "browser"));
        assert!(is_opt_in("browser"));
        assert!(!is_opt_in("claude-code"));
        assert!(by_id("browser").unwrap().unwrap().name.contains("Browser"));
        assert_eq!(opt_in().unwrap().len(), 2);
    }

    #[test]
    fn env_vars_accept_string_or_list_and_lookup_precedence() {
        let one: EnvVars = serde_json::from_str(r#""CLAUDE_CONFIG_DIR""#).unwrap();
        assert_eq!(one.names(), ["CLAUDE_CONFIG_DIR"]);
        let many: EnvVars = serde_json::from_str(r#"["A","B"]"#).unwrap();
        assert_eq!(many.names(), ["A", "B"]);
        std::env::set_var("DFIR_AI_TEST_ENV_A", "first");
        std::env::set_var("DFIR_AI_TEST_ENV_B", "second");
        let both: EnvVars =
            serde_json::from_str(r#"["DFIR_AI_TEST_ENV_A","DFIR_AI_TEST_ENV_B"]"#).unwrap();
        assert_eq!(both.lookup(), "first");
        let missing: EnvVars =
            serde_json::from_str(r#"["DFIR_AI_TEST_ENV_MISSING","DFIR_AI_TEST_ENV_B"]"#).unwrap();
        assert_eq!(missing.lookup(), "second");
        std::env::remove_var("DFIR_AI_TEST_ENV_A");
        std::env::remove_var("DFIR_AI_TEST_ENV_B");
    }

    #[test]
    fn register_rejects_embedded_shadow_and_accepts_new() {
        let _guard = REGISTRY_LOCK.lock().unwrap();
        reset_registered();
        let p = Product {
            id: "pack-one".into(),
            name: "Pack One".into(),
            config_dirs: vec![],
            config_files: vec![],
            config_env: None,
            binaries: vec![],
        };
        let m = CollectorManifest {
            product: "pack-one".into(),
            entries: vec![],
        };
        register(p.clone(), m).unwrap();
        assert!(all().unwrap().iter().any(|x| x.id == "pack-one"));
        assert!(manifest_all_platforms("pack-one").unwrap().is_some());
        // Idempotent re-registration replaces.
        register(
            p.clone(),
            CollectorManifest {
                product: "pack-one".into(),
                entries: vec![],
            },
        )
        .unwrap();
        assert_eq!(
            all().unwrap().iter().filter(|x| x.id == "pack-one").count(),
            1
        );
        // Embedded IDs cannot be shadowed.
        let shadow = Product {
            id: "claude-code".into(),
            name: "Shadow".into(),
            config_dirs: vec![],
            config_files: vec![],
            config_env: None,
            binaries: vec![],
        };
        assert!(register(
            shadow,
            CollectorManifest {
                product: "claude-code".into(),
                entries: vec![]
            }
        )
        .is_err());
        reset_registered();
        assert!(!all().unwrap().iter().any(|x| x.id == "pack-one"));
    }

    #[test]
    fn load_override_absent_and_rejected() {
        let dir = std::env::temp_dir().join(format!("dfir-ai-packs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("DFIR_AI_PACKS_DIR", &dir);
        assert_eq!(packs_dir().unwrap(), dir);
        let verify_ok = |_: &Path, _: &Path, _: &Path| -> Result<(), String> { Ok(()) };
        assert!(load_override("claude-code", &verify_ok).unwrap().is_none());
        std::fs::write(
            dir.join("claude-code.json"),
            r#"{"product":"claude-code","entries":[]}"#,
        )
        .unwrap();
        let (m, path) = load_override("claude-code", &verify_ok).unwrap().unwrap();
        assert_eq!(m.product, "claude-code");
        assert_eq!(path, dir.join("claude-code.json"));
        let verify_bad =
            |_: &Path, _: &Path, _: &Path| -> Result<(), String> { Err("bad sig".into()) };
        assert!(load_override("claude-code", &verify_bad).is_err());
        std::env::remove_var("DFIR_AI_PACKS_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_filters_to_current_platform() {
        let m = manifest("claude-code").unwrap().unwrap();
        let all = manifest_all_platforms("claude-code").unwrap().unwrap();
        assert!(m.entries.len() <= all.entries.len());
        for e in &m.entries {
            assert!(e.platforms.is_empty() || e.platforms.iter().any(|p| p == current_platform()));
        }
    }
}
