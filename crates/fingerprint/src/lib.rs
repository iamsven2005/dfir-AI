//! Fingerprints naming the code that produced a derived result.
//!
//! A cached overlay or a stored analysis is only reusable if it came from
//! the same parsing and detection code the running binary carries. The
//! values are generated (Go: `go generate ./internal/fingerprint`) and a
//! test recomputes them, so a parser or rule change cannot ship under a
//! stale fingerprint. Port of `.reference/internal/fingerprint`.

use sha2::{Digest, Sha256};

/// Content fingerprint: SHA-256 of the bytes, hex-encoded.
pub fn fingerprint(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let mut out = String::with_capacity(64);
    for byte in hasher.finalize() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Identifies the code that turns evidence into normalized events: every
/// in-module package `internal/normalize` depends on.
pub fn parse() -> &'static str {
    "e3fceae81430321d2e922a2ef78fb7681811e7588b22eb987a34afb0bcfb8cf9"
}

/// Identifies the code that turns normalized events into findings: every
/// in-module package `internal/analysis` depends on, embedded rule packs
/// included. A superset of [`parse`].
pub fn analysis() -> &'static str {
    "4906964b4e3f484958d21e0c62a10f01c4156e299fc0b9d2041f89fc5b5c9b01"
}

/// Package roots whose dependency closures are fingerprinted.
pub mod compute {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use sha2::{Digest, Sha256};

    /// Roots are the packages whose dependency closures are fingerprinted.
    pub fn roots() -> BTreeMap<&'static str, &'static str> {
        BTreeMap::from([
            ("parse", "internal/normalize"),
            ("analysis", "internal/analysis"),
        ])
    }

    /// Packages never fingerprinted: version changes every release
    /// without changing what any parser or rule does, and fingerprint
    /// would otherwise hash its own output.
    pub const EXCLUDED: [&str; 2] = ["internal/version", "internal/fingerprint"];

    #[derive(serde::Deserialize)]
    struct GoPkg {
        #[serde(default)]
        import_path: String,
        #[serde(default)]
        dir: String,
        #[serde(default)]
        module: Option<Module>,
        #[serde(default)]
        embed_files: Vec<String>,
    }
    #[derive(serde::Deserialize)]
    struct Module {
        #[serde(default)]
        path: String,
    }

    /// Compute the fingerprint of `rel`'s in-module dependency closure,
    /// run from the module root. Same on every OS/arch: the closure is
    /// listed for one fixed target and every non-test `.go` file in each
    /// package directory is hashed regardless of build tags, with line
    /// endings normalized.
    pub fn compute(root: &Path, rel: &str) -> Result<String, String> {
        let out = Command::new("go")
            .args(["list", "-deps", "-json", &format!("./{rel}")])
            .current_dir(root)
            .env("GOOS", "linux")
            .env("GOARCH", "amd64")
            .env("CGO_ENABLED", "0")
            .env("GOFLAGS", "-mod=mod")
            .output()
            .map_err(|e| format!("go list {rel}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "go list {rel}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let mod_path = module_path(root)?;
        let mut pkgs: Vec<(String, PathBuf, Vec<String>)> = Vec::new();
        let text = String::from_utf8_lossy(&out.stdout);
        for chunk in text.split("}\n{") {
            let chunk = chunk.trim().trim_start_matches('{').trim_end_matches('}');
            if chunk.is_empty() {
                continue;
            }
            let p: GoPkg = match serde_json::from_str(chunk) {
                Ok(p) => p,
                Err(_) => continue,
            };
            let Some(module) = &p.module else { continue };
            if module.path != mod_path {
                continue;
            }
            let rel_pkg = p
                .import_path
                .strip_prefix(&mod_path)
                .unwrap_or(&p.import_path);
            let rel_pkg = rel_pkg.strip_prefix('/').unwrap_or(rel_pkg);
            if EXCLUDED
                .iter()
                .any(|x| rel_pkg == *x || rel_pkg.starts_with(&format!("{x}/")))
            {
                continue;
            }
            pkgs.push((rel_pkg.to_string(), PathBuf::from(&p.dir), p.embed_files));
        }
        pkgs.sort_by(|a, b| a.0.cmp(&b.0));
        let mut h = Sha256::new();
        for (import_path, dir, embed_files) in &pkgs {
            let mut files: Vec<PathBuf> = Vec::new();
            if let Ok(entries) = std::fs::read_dir(dir) {
                for e in entries.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name.ends_with(".go") && !name.ends_with("_test.go") {
                        files.push(e.path());
                    }
                }
            }
            for f in embed_files {
                files.push(dir.join(f));
            }
            let mut names: Vec<String> = files
                .iter()
                .filter_map(|f| {
                    f.strip_prefix(dir)
                        .ok()
                        .map(|r| r.to_string_lossy().into_owned())
                })
                .collect();
            names.sort();
            for name in names {
                let data = std::fs::read(dir.join(&name)).map_err(|e| e.to_string())?;
                let mut normalized = Vec::with_capacity(data.len());
                let mut i = 0;
                while i < data.len() {
                    if data[i] == b'\r' && i + 1 < data.len() && data[i + 1] == b'\n' {
                        normalized.push(b'\n');
                        i += 2;
                    } else {
                        normalized.push(data[i]);
                        i += 1;
                    }
                }
                let data = normalized;
                use std::io::Write as _;
                let line = format!("{import_path}/{name}\0{}\0", data.len());
                h.update(line.as_bytes());
                h.write_all(&data).map_err(|e| e.to_string())?;
            }
        }
        Ok(hex(&h.finalize()))
    }

    fn module_path(root: &Path) -> Result<String, String> {
        let data = std::fs::read_to_string(root.join("go.mod")).map_err(|e| e.to_string())?;
        for line in data.lines() {
            let mut f = line.split_whitespace();
            if f.next() == Some("module") {
                if let Some(p) = f.next() {
                    return Ok(p.to_string());
                }
            }
        }
        Err("no module line in go.mod".into())
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fingerprints_hello() {
        assert_eq!(
            fingerprint(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }
    #[test]
    fn parse_and_analysis_differ_and_are_hex() {
        assert_ne!(parse(), analysis());
        for v in [parse(), analysis()] {
            assert_eq!(v.len(), 64, "{v}");
            assert!(v.bytes().all(|b| b.is_ascii_hexdigit()), "{v}");
        }
    }
    #[test]
    fn compute_roots() {
        let r = compute::roots();
        assert_eq!(r["parse"], "internal/normalize");
        assert_eq!(r["analysis"], "internal/analysis");
    }
}
