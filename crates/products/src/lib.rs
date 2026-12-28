use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;

const PRODUCTS_JSON: &str = include_str!("products.json");
const CLAUDE_MANIFEST: &str = include_str!("claude_manifest.json");
const CODEX_MANIFEST: &str = include_str!("codex_manifest.json");
const TIER23_MANIFESTS: &str = include_str!("tier23_manifests.json");

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Product {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub config_dirs: Vec<String>,
    #[serde(default)]
    pub config_files: Vec<String>,
    #[serde(default)]
    pub config_env: Option<String>,
    #[serde(default)]
    pub binaries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub product: Product,
    pub detected: bool,
    pub config_paths: Vec<PathBuf>,
    pub binary_path: Option<PathBuf>,
}

#[derive(Debug, Error)]
pub enum ProductsError {
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Deserialize)]
struct ProductsFile {
    products: Vec<Product>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ManifestEntry {
    pub id: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub sensitivity: Option<String>,
    #[serde(default)]
    pub platforms: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProductManifest {
    pub product: String,
    pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Deserialize)]
struct Tier23File {
    manifests: Vec<ProductManifest>,
}

/// All embedded collector manifests: claude-code, codex-cli and the
/// tier-2/3 set (cursor, gemini, copilot, cline, roo, openclaw, ...).
pub fn manifests() -> Result<Vec<ProductManifest>, ProductsError> {
    let mut out = Vec::new();
    out.push(serde_json::from_str(CLAUDE_MANIFEST)?);
    out.push(serde_json::from_str(CODEX_MANIFEST)?);
    let tier23: Tier23File = serde_json::from_str(TIER23_MANIFESTS)?;
    out.extend(tier23.manifests);
    Ok(out)
}

pub fn manifest_for(product_id: &str) -> Result<Option<ProductManifest>, ProductsError> {
    Ok(manifests()?.into_iter().find(|m| m.product == product_id))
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
    let Some(manifest) = manifest_for(product_id)? else {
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

pub fn all() -> Result<Vec<Product>, ProductsError> {
    let file: ProductsFile = serde_json::from_str(PRODUCTS_JSON)?;
    Ok(file.products)
}

pub fn by_id(id: &str) -> Result<Option<Product>, ProductsError> {
    Ok(all()?.into_iter().find(|product| product.id == id))
}

pub fn detect_all(home: &Path) -> Result<Vec<Detection>, ProductsError> {
    let mut detections = Vec::new();

    for product in all()? {
        let mut config_paths = Vec::new();

        for dir in &product.config_dirs {
            let path = home.join(dir);
            if path.exists() {
                config_paths.push(path);
            }
        }

        for file in &product.config_files {
            let path = home.join(file);
            if path.exists() {
                config_paths.push(path);
            }
        }

        let binary_path = product
            .binaries
            .iter()
            .find_map(|binary| find_in_path(binary));

        detections.push(Detection {
            detected: !config_paths.is_empty() || binary_path.is_some(),
            config_paths,
            binary_path,
            product,
        });
    }

    Ok(detections)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_twenty_products() {
        assert_eq!(all().unwrap().len(), 20);
    }

    #[test]
    fn loads_all_manifests() {
        let manifests = manifests().unwrap();
        assert_eq!(manifests.len(), 19);
        assert_eq!(
            manifest_for("claude-code").unwrap().unwrap().entries.len(),
            25
        );
        assert_eq!(
            manifest_for("codex-cli").unwrap().unwrap().entries.len(),
            25
        );
        assert!(manifest_for("antigravity").unwrap().is_some());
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
        let dir = std::env::temp_dir().join(format!("agentdfir-products-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".claude")).unwrap();
        let detections = detect_all(&dir).unwrap();
        let claude = detections
            .iter()
            .find(|d| d.product.id == "claude-code")
            .unwrap();
        assert!(claude.detected);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
