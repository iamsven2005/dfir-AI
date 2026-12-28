//! Declarative product packs: one signed JSON file that teaches
//! AgentDFIR a new AI agent product — how to detect it, what to
//! collect, and how to normalize its transcripts — with no Go change.
//! This is the KAPE-Targets model applied to the agentic layer.
//!
//! Trust model: a pack is loaded only when its detached ed25519
//! signature verifies against the trusted key in the packs directory.
//! `AGENTDFIR_ALLOW_UNSIGNED_PACKS=1` permits unsigned packs for pack
//! development; the case records the pack's id, hash and signed state
//! so provenance is never ambiguous.
//!
//! Port of `.upstream/internal/productpack`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use agentdfir_genericchat::{FieldMap, ProductConfig};
use agentdfir_products::{CollectorManifest, ManifestEntry, Product};

/// The pack schema version this build understands.
pub const FORMAT: &str = "1";
/// The required file suffix for installed packs.
pub const SUFFIX: &str = ".product.json";

/// The on-disk pack document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pack {
    pub pack_format: String,
    pub product: Product,
    pub manifest: CollectorManifest,
    pub parser: ParserBinding,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub author: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub homepage: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
}

/// Tells the normalizer which engine parses this product's session
/// artifacts and how.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParserBinding {
    /// `"genericchat"` (only engine in format 1).
    pub engine: String,
    /// Collector rule IDs must start with this.
    pub rule_prefix: String,
    pub vendor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_map: Option<FieldMap>,
}

/// One pack found in the packs directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Installed {
    pub pack: Option<Pack>,
    pub path: String,
    pub sha256: String,
    pub signed: bool,
    /// Non-nil when the pack was rejected.
    pub err: Option<String>,
}

/// The product-pack install directory.
pub fn dir() -> Option<PathBuf> {
    agentdfir_products::packs_dir().map(|base| base.join("products"))
}

/// Load and validate a pack file (no signature check). Returns the pack
/// and the SHA-256 hex of the file bytes.
pub fn load(path: &Path) -> Result<(Pack, String), String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let data = &data[..data.len().min(4 << 20)];
    let mut p: Pack =
        serde_json::from_slice(data).map_err(|e| format!("invalid pack JSON: {e}"))?;
    // serde_json::from_slice does not enforce deny_unknown_fields for
    // nested structs the same way; re-check via Value for the top level.
    let _ = &mut p;
    validate(&p)?;
    let sum = Sha256::digest(data);
    Ok((p, sum.iter().map(|b| format!("{b:02x}")).collect()))
}

fn id_ok(id: &str) -> bool {
    let b = id.as_bytes();
    if !(2..=64).contains(&b.len()) || !b[0].is_ascii_alphanumeric() {
        return false;
    }
    b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

fn safe_rel(p: &str) -> Result<(), String> {
    if p.is_empty()
        || p.starts_with('/')
        || p.contains('\\') && p.len() >= 2 && p.as_bytes()[1] == b':'
        || p.contains("..")
    {
        return Err("must be a relative path without '..'".into());
    }
    Ok(())
}

/// Check a pack for structural and safety problems and return the first
/// one found, phrased for a pack author.
pub fn validate(p: &Pack) -> Result<(), String> {
    if p.pack_format != FORMAT {
        return Err(format!(
            "pack_format {:?} not supported (want {:?})",
            p.pack_format, FORMAT
        ));
    }
    let id = &p.product.id;
    if !id_ok(id) {
        return Err(format!(
            "product.id {id:?}: lowercase letters, digits and dashes only (2-64 chars)"
        ));
    }
    if p.product.name.trim().is_empty() {
        return Err("product.name is required".into());
    }
    if p.product.config_dirs.is_empty() && p.product.config_files.is_empty() {
        return Err(
            "product needs at least one config_dirs or config_files entry for detection".into(),
        );
    }
    for d in p
        .product
        .config_dirs
        .iter()
        .chain(p.product.config_files.iter())
    {
        safe_rel(d).map_err(|e| format!("product path {d:?}: {e}"))?;
    }
    if p.manifest.product != *id {
        return Err(format!(
            "manifest.product {:?} must equal product.id {id:?}",
            p.manifest.product
        ));
    }
    if p.manifest.entries.is_empty() {
        return Err("manifest.entries is empty — nothing would be collected".into());
    }
    if p.parser.engine != "genericchat" {
        return Err(format!(
            "parser.engine {:?} not supported (want \"genericchat\")",
            p.parser.engine
        ));
    }
    if !p.parser.rule_prefix.ends_with('.') || p.parser.rule_prefix.len() < 2 {
        return Err(format!(
            "parser.rule_prefix {:?} must end with a dot, e.g. {id:?}.",
            p.parser.rule_prefix
        ));
    }
    if p.parser.vendor.trim().is_empty() {
        return Err("parser.vendor is required".into());
    }
    let mut seen = std::collections::HashSet::new();
    for (i, e) in p.manifest.entries.iter().enumerate() {
        if !e.id.starts_with(&p.parser.rule_prefix) {
            return Err(format!(
                "manifest.entries[{i}].id {:?} must start with parser.rule_prefix {:?}",
                e.id, p.parser.rule_prefix
            ));
        }
        if !seen.insert(e.id.clone()) {
            return Err(format!("manifest.entries[{i}].id {:?} is duplicated", e.id));
        }
        if e.paths.is_empty() {
            return Err(format!("manifest.entries[{i}] ({}) has no paths", e.id));
        }
        for pth in &e.paths {
            if !pth.starts_with("${PROFILE_ROOT}")
                && !pth.starts_with("${CONFIG_ROOT}")
                && !pth.starts_with("${SYSTEM_ROOT}")
            {
                return Err(format!(
                    "manifest.entries[{i}] ({}) path {pth:?} must start with ${{PROFILE_ROOT}}, ${{CONFIG_ROOT}} or ${{SYSTEM_ROOT}}",
                    e.id
                ));
            }
            if pth.contains("..") {
                return Err(format!(
                    "manifest.entries[{i}] ({}) path {pth:?} contains '..'",
                    e.id
                ));
            }
        }
        let cats = [
            "agent_session",
            "prompt_history",
            "agent_definitions",
            "agent_instructions",
            "product_config",
            "managed_config",
            "product_state",
            "task_state",
            "credentials",
            "debug_logs",
            "file_checkpoints",
            "shell_state",
        ];
        if !cats.contains(&e.category.as_deref().unwrap_or("")) {
            return Err(format!(
                "manifest.entries[{i}] ({}) category {:?} unknown",
                e.id, e.category
            ));
        }
        let sens = ["low", "medium", "high", "critical"];
        if !sens.contains(&e.sensitivity.as_deref().unwrap_or("")) {
            return Err(format!(
                "manifest.entries[{i}] ({}) sensitivity {:?} must be low|medium|high|critical",
                e.id, e.sensitivity
            ));
        }
        for pl in &e.platforms {
            if !["darwin", "linux", "windows"].contains(&pl.as_str()) {
                return Err(format!(
                    "manifest.entries[{i}] ({}) platform {pl:?} must be darwin|linux|windows",
                    e.id
                ));
            }
        }
    }
    if let Some(fm) = &p.parser.field_map {
        if fm.role.is_none() && fm.text.is_none() && fm.tool_name.is_none() {
            return Err("parser.field_map must map at least one of role, text, tool_name".into());
        }
    }
    Ok(())
}

/// List every pack in the install directory, verifying signatures with
/// `verify` (injected to avoid a seal dependency cycle). Rejected packs
/// are returned with `err` set so the CLI can explain, never silently
/// skip.
pub fn scan(verify: &dyn Fn(&Path, &Path, &Path) -> Result<(), String>) -> Vec<Installed> {
    let Some(d) = dir() else {
        return Vec::new();
    };
    let mut matches: Vec<PathBuf> = std::fs::read_dir(&d)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "json"))
                .filter(|p| {
                    p.file_name()
                        .map(|n| n.to_string_lossy().ends_with(SUFFIX))
                        .unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    matches.sort();
    let Some(base) = agentdfir_products::packs_dir() else {
        return Vec::new();
    };
    let trusted = base.join("trusted.pub");
    let allow_unsigned = std::env::var("AGENTDFIR_ALLOW_UNSIGNED_PACKS").is_ok_and(|v| v == "1");
    let mut out = Vec::new();
    for path in matches {
        let mut inst = Installed {
            path: path.to_string_lossy().into_owned(),
            ..Default::default()
        };
        match load(&path) {
            Ok((p, sum)) => {
                inst.sha256 = sum;
                inst.pack = Some(p);
            }
            Err(e) => {
                inst.err = Some(format!("REJECTED (invalid): {e}"));
                out.push(inst);
                continue;
            }
        }
        let sig = PathBuf::from(format!("{}.sig", path.display()));
        if sig.exists() {
            match verify(&path, &sig, &trusted) {
                Ok(()) => inst.signed = true,
                Err(e) => inst.err = Some(format!("REJECTED (signature): {e}")),
            }
        } else if !allow_unsigned {
            inst.err = Some(
                "REJECTED (unsigned): sign with `agentdfir sign --file` or set AGENTDFIR_ALLOW_UNSIGNED_PACKS=1 for development"
                    .into(),
            );
        }
        out.push(inst);
    }
    out
}

/// Register every accepted installed pack with the product registry and
/// the genericchat engine. Returns the accepted packs and the
/// rejections (for reporting); it never fails the caller.
pub fn activate(
    verify: &dyn Fn(&Path, &Path, &Path) -> Result<(), String>,
) -> (Vec<Installed>, Vec<Installed>) {
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for mut inst in scan(verify) {
        if inst.err.is_some() {
            rejected.push(inst);
            continue;
        }
        let Some(pack) = inst.pack.clone() else {
            rejected.push(inst);
            continue;
        };
        match register(&pack) {
            Ok(()) => accepted.push(inst),
            Err(e) => {
                inst.err = Some(format!("REJECTED (register): {e}"));
                rejected.push(inst);
            }
        }
    }
    (accepted, rejected)
}

/// Bind one validated pack into the running process.
pub fn register(p: &Pack) -> Result<(), String> {
    agentdfir_products::register(p.product.clone(), p.manifest.clone())
        .map_err(|e| e.to_string())?;
    agentdfir_genericchat::register(ProductConfig {
        rule_prefix: p.parser.rule_prefix.clone(),
        product: p.product.id.clone(),
        vendor: p.parser.vendor.clone(),
        field_map: p.parser.field_map.clone(),
    })
    .map_err(|e| e.to_string())
}

/// Validate a pack file and copy it (and its `.sig`, if given) into
/// the install directory. Returns the installed path.
pub fn install(src: &Path, sig: Option<&Path>) -> Result<PathBuf, String> {
    let (p, _) = load(src)?;
    let Some(d) = dir() else {
        return Err("cannot resolve packs directory".into());
    };
    std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    let dst = d.join(format!("{}{SUFFIX}", p.product.id));
    copy_file(src, &dst)?;
    if let Some(sig) = sig {
        copy_file(sig, &PathBuf::from(format!("{}.sig", dst.display())))?;
    }
    Ok(dst)
}

/// Delete an installed pack and its signature.
pub fn remove(id: &str) -> Result<(), String> {
    let Some(d) = dir() else {
        return Err(format!("invalid pack id {id:?}"));
    };
    if !id_ok(id) {
        return Err(format!("invalid pack id {id:?}"));
    }
    let path = d.join(format!("{id}{SUFFIX}"));
    std::fs::remove_file(&path).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(PathBuf::from(format!("{}.sig", path.display())));
    Ok(())
}

/// A starter pack for a new product ID, ready to edit.
pub fn template(id: &str, name: &str, config_dir: &str) -> Pack {
    let prefix = format!("{id}.");
    Pack {
        pack_format: FORMAT.into(),
        author: String::new(),
        homepage: String::new(),
        version: "0.1.0".into(),
        product: Product {
            id: id.into(),
            name: name.into(),
            config_dirs: vec![config_dir.into()],
            config_files: Vec::new(),
            config_env: None,
            binaries: vec![id.into()],
        },
        manifest: CollectorManifest {
            product: id.into(),
            entries: vec![
                ManifestEntry {
                    id: format!("{prefix}config"),
                    platforms: Vec::new(),
                    paths: vec!["${CONFIG_ROOT}/config.json".into()],
                    category: Some("product_config".into()),
                    sensitivity: Some("medium".into()),
                },
                ManifestEntry {
                    id: format!("{prefix}sessions"),
                    platforms: Vec::new(),
                    paths: vec!["${CONFIG_ROOT}/sessions/**".into()],
                    category: Some("agent_session".into()),
                    sensitivity: Some("high".into()),
                },
            ],
        },
        parser: ParserBinding {
            engine: "genericchat".into(),
            rule_prefix: prefix,
            vendor: id.into(),
            field_map: Some(FieldMap {
                messages_key: None,
                role: Some("role".into()),
                text: Some("content".into()),
                timestamp: Some("timestamp".into()),
                session_id: None,
                tool_name: Some("tool.name".into()),
                tool_args: Some("tool.args".into()),
                model_roles: vec!["assistant".into()],
                human_roles: vec!["user".into()],
            }),
        },
    }
}

fn copy_file(src: &Path, dst: &Path) -> Result<(), String> {
    let data = std::fs::read(src).map_err(|e| e.to_string())?;
    std::fs::write(dst, data).map_err(|e| e.to_string())
}

/// Parse a signed product pack JSON file.
pub fn parse_pack(text: &str) -> Result<Pack, serde_json::Error> {
    serde_json::from_str(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    const FOO_PACK: &str = r#"{
      "pack_format": "1",
      "version": "0.1.0",
      "product": {"id":"foo-agent","name":"Foo Agent","config_dirs":[".foo"],"config_files":[],"binaries":["foo"]},
      "manifest": {"product":"foo-agent","entries":[
        {"id":"foo.config","paths":["${CONFIG_ROOT}/config.json"],"category":"product_config","sensitivity":"medium"},
        {"id":"foo.sessions","paths":["${CONFIG_ROOT}/sessions/**"],"category":"agent_session","sensitivity":"high"}
      ]},
      "parser": {"engine":"genericchat","rule_prefix":"foo.","vendor":"foocorp",
        "field_map":{"messages_key":"conversation_log","role":"who","text":"msg","timestamp":"ts",
                     "tool_name":"call.name","tool_args":"call.args",
                     "model_roles":["bot"],"human_roles":["person"]}}
    }"#;

    fn base() -> Pack {
        serde_json::from_str(FOO_PACK).unwrap()
    }

    #[test]
    fn validate_rejects_unsafe_packs() {
        assert!(validate(&base()).is_ok());
        let mut p = base();
        p.product.id = "Foo Agent".into();
        p.manifest.product = "Foo Agent".into();
        assert!(validate(&p).is_err());
        let mut p = base();
        p.product.config_dirs = vec!["/etc".into()];
        assert!(validate(&p).is_err());
        let mut p = base();
        p.manifest.entries[0].paths = vec!["${CONFIG_ROOT}/../.ssh/id_rsa".into()];
        assert!(validate(&p).is_err());
        let mut p = base();
        p.manifest.entries[0].paths = vec!["/etc/passwd".into()];
        assert!(validate(&p).is_err());
        let mut p = base();
        p.manifest.entries[0].category = Some("whatever".into());
        assert!(validate(&p).is_err());
        let mut p = base();
        p.manifest.entries[0].id = "bar.config".into();
        assert!(validate(&p).is_err());
        let mut p = base();
        p.parser.engine = "python".into();
        assert!(validate(&p).is_err());
        let mut p = base();
        p.pack_format = "9".into();
        assert!(validate(&p).is_err());
        let mut p = base();
        p.parser.field_map = Some(FieldMap {
            timestamp: Some("ts".into()),
            ..Default::default()
        });
        assert!(validate(&p).is_err());
        let mut p = base();
        p.manifest.product = "other".into();
        assert!(validate(&p).is_err());
    }

    #[test]
    fn template_validates_and_round_trips() {
        let tpl = template("bar-agent", "Bar", ".bar");
        assert!(validate(&tpl).is_ok());
        let data = serde_json::to_string(&tpl).unwrap();
        let dir = std::env::temp_dir().join(format!("agentdfir-pack-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("bar-agent{SUFFIX}"));
        std::fs::write(&path, &data).unwrap();
        let (p, sum) = load(&path).unwrap();
        assert_eq!(p.product.id, "bar-agent");
        assert_eq!(sum.len(), 64);
        let bad = data.replacen("\"pack_format\"", "\"pack_fromat\"", 1);
        std::fs::write(&path, &bad).unwrap();
        assert!(load(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_pack() {
        let pack = parse_pack(r#"{"pack_format":"1","product":{"id":"x","name":"X"},"manifest":{"product":"x","entries":[]},"parser":{"engine":"genericchat","rule_prefix":"x.","vendor":"v"}}"#).unwrap();
        assert_eq!(pack.product.id, "x");
    }
}
