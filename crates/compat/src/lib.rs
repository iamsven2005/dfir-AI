//! Backward-compatibility guarantee for the `.adfir` evidence format:
//! packages actually produced by released binaries, which the current
//! binary must verify, read and analyze.
//!
//! Port of `.upstream/internal/compat`. Historical packages are embedded
//! (the v1.0.0 directory and one `.tar.gz` per later tag) so they can be
//! checked from an installed binary.

use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;

/// Bounds for unpacking an archive. The archives are ours, but the code
/// that reads them is written as if they were not.
pub const MAX_ENTRIES: usize = 2000;
pub const MAX_TOTAL_BYTES: i64 = 32 << 20;

/// One historical package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Tag that produced it, e.g. `v2.7.0`.
    pub version: String,
    source: &'static str,
}

const V1_FILES: &[(&str, &[u8])] = &[
    (
        "case.json",
        include_bytes!("../../../.upstream/internal/compat/testdata/v1.0.0-package/case.json"),
    ),
    (
        "chain-of-custody.jsonl",
        include_bytes!("../../../.upstream/internal/compat/testdata/v1.0.0-package/chain-of-custody.jsonl"),
    ),
    (
        "collection.jsonl",
        include_bytes!("../../../.upstream/internal/compat/testdata/v1.0.0-package/collection.jsonl"),
    ),
    (
        "manifest.json",
        include_bytes!("../../../.upstream/internal/compat/testdata/v1.0.0-package/manifest.json"),
    ),
    (
        "raw/12c0a124b18cec278914e666bd9e04ce0f8c84e8cec4b502e1e49b134e302e64",
        include_bytes!("../../../.upstream/internal/compat/testdata/v1.0.0-package/raw/12c0a124b18cec278914e666bd9e04ce0f8c84e8cec4b502e1e49b134e302e64"),
    ),
    (
        "raw/6c9ec6b7d6d89ab11383eeba3e531186197da14960c46a42613d268aadca65de",
        include_bytes!("../../../.upstream/internal/compat/testdata/v1.0.0-package/raw/6c9ec6b7d6d89ab11383eeba3e531186197da14960c46a42613d268aadca65de"),
    ),
    (
        "raw/b05873eb2f06874691081892f899a93eed3d0ef6646048c1bdf5dcc0bd3a0707",
        include_bytes!("../../../.upstream/internal/compat/testdata/v1.0.0-package/raw/b05873eb2f06874691081892f899a93eed3d0ef6646048c1bdf5dcc0bd3a0707"),
    ),
    (
        "raw/d98556ec077cc98f9ae41e5460513d4635ccb48ab2c10ae19dc7231823b81d3a",
        include_bytes!("../../../.upstream/internal/compat/testdata/v1.0.0-package/raw/d98556ec077cc98f9ae41e5460513d4635ccb48ab2c10ae19dc7231823b81d3a"),
    ),
    (
        "SHA256SUMS",
        include_bytes!("../../../.upstream/internal/compat/testdata/v1.0.0-package/SHA256SUMS"),
    ),
];

const TARS: &[(&str, &[u8])] = &[
    (
        "v2.0.0",
        include_bytes!("../../../.upstream/internal/compat/testdata/v2.0.0-package.tar.gz"),
    ),
    (
        "v2.7.0",
        include_bytes!("../../../.upstream/internal/compat/testdata/v2.7.0-package.tar.gz"),
    ),
    (
        "v3.0.0",
        include_bytes!("../../../.upstream/internal/compat/testdata/v3.0.0-package.tar.gz"),
    ),
    (
        "v3.2.0",
        include_bytes!("../../../.upstream/internal/compat/testdata/v3.2.0-package.tar.gz"),
    ),
];

/// List every historical package, oldest first.
pub fn packages() -> Vec<Package> {
    let mut out = vec![Package {
        version: "v1.0.0".into(),
        source: "testdata/v1.0.0-package",
    }];
    let mut tars: Vec<Package> = TARS
        .iter()
        .map(|(v, _)| Package {
            version: (*v).into(),
            source: "",
        })
        .collect();
    tars.sort_by(|a, b| version_cmp(&a.version, &b.version));
    out.extend(tars);
    out
}

/// Extract writes the package into `dst` (which must not exist) and
/// returns the package directory. Files are made writable so a caller may
/// analyze or extend its copy.
pub fn extract(p: &Package, dst: &Path) -> Result<PathBuf, String> {
    if p.version == "v1.0.0" {
        for (rel, data) in V1_FILES {
            let target = dst.join(rel);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&target, data).map_err(|e| e.to_string())?;
        }
        return make_writable(dst);
    }
    let Some((_, data)) = TARS.iter().find(|(v, _)| *v == p.version) else {
        return Err(format!("unknown package {}", p.version));
    };
    extract_tar_gz(data, dst)
}

fn extract_tar_gz(data: &[u8], dst: &Path) -> Result<PathBuf, String> {
    let mut dec = GzDecoder::new(data);
    let mut plain = Vec::new();
    dec.read_to_end(&mut plain).map_err(|e| e.to_string())?;
    let mut total: i64 = 0;
    let mut root = String::new();
    let mut offset = 0usize;
    let mut n = 0usize;
    while offset + 512 <= plain.len() {
        let header = &plain[offset..offset + 512];
        if header.iter().all(|b| *b == 0) {
            break;
        }
        let name = cstr(&header[0..100]);
        let size = parse_octal(&header[124..136]).unwrap_or(0);
        let typeflag = header[156];
        offset += 512;
        if n >= MAX_ENTRIES {
            return Err(format!("more than {MAX_ENTRIES} entries"));
        }
        n += 1;
        let clean = clean_path(&name);
        let (top, rest) = match clean.split_once('/') {
            Some((t, r)) => (t.to_string(), r.to_string()),
            None => (clean.clone(), String::new()),
        };
        if root.is_empty() {
            root = top;
        } else if top != root {
            return Err(format!("more than one top-level directory: {name}"));
        }
        if rest.is_empty() {
            continue;
        }
        let target = dst.join(&rest);
        match typeflag {
            b'5' => {
                std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
            }
            b'0' | b'\0' => {
                total += size;
                if size < 0 || total > MAX_TOTAL_BYTES {
                    return Err(format!("larger than {MAX_TOTAL_BYTES} bytes"));
                }
                if offset + size as usize > plain.len() {
                    return Err(format!("truncated entry {name}"));
                }
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                std::fs::write(&target, &plain[offset..offset + size as usize])
                    .map_err(|e| e.to_string())?;
            }
            _ => return Err(format!("unsupported entry type {typeflag:?} for {name}")),
        }
        offset += (size as usize).div_ceil(512) * 512;
    }
    make_writable(dst)
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn parse_octal(b: &[u8]) -> Option<i64> {
    let owned = String::from_utf8_lossy(b).into_owned();
    let s = owned.trim().trim_end_matches('\0').trim();
    if s.is_empty() {
        return Some(0);
    }
    i64::from_str_radix(s, 8).ok()
}

fn clean_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(seg),
        }
    }
    parts.join("/")
}

#[cfg(unix)]
fn make_writable(dir: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    for entry in walk(dir) {
        let _ = std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir.to_path_buf())
}

#[cfg(not(unix))]
fn make_writable(dir: &Path) -> Result<PathBuf, String> {
    Ok(dir.to_path_buf())
}

#[cfg(unix)]
fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(p) = stack.pop() {
        out.push(p.clone());
        if let Ok(entries) = std::fs::read_dir(&p) {
            for e in entries.flatten() {
                if e.path().is_dir() {
                    stack.push(e.path());
                } else {
                    out.push(e.path());
                }
            }
        }
    }
    out
}

/// Order `vMAJOR.MINOR.PATCH` numerically.
pub fn version_less(a: &str, b: &str) -> bool {
    version_cmp(a, b) == std::cmp::Ordering::Less
}

pub fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let pa = parts(a);
    let pb = parts(b);
    for i in 0..3 {
        if pa[i] != pb[i] {
            return pa[i].cmp(&pb[i]);
        }
    }
    a.cmp(b)
}

fn parts(v: &str) -> [i32; 3] {
    let mut out = [0; 3];
    for (i, s) in v.trim_start_matches('v').splitn(3, '.').enumerate() {
        let mut n = 0i32;
        for c in s.chars() {
            if !c.is_ascii_digit() {
                break;
            }
            n = n * 10 + (c as i32 - '0' as i32);
        }
        out[i] = n;
    }
    out
}

/// Detect the format version of a package directory.
pub fn detect_version(pkg: &Path) -> String {
    if pkg.join("case.json").exists() {
        return "v5".into();
    }
    if pkg.join("manifest.json").exists() {
        return "v1".into();
    }
    "unknown".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packages_oldest_first() {
        let ps = packages();
        assert_eq!(ps.len(), 5);
        assert_eq!(ps[0].version, "v1.0.0");
        assert!(ps
            .windows(2)
            .all(|w| version_less(&w[0].version, &w[1].version)));
    }
    #[test]
    fn version_ordering() {
        assert!(version_less("v2.0.0", "v2.7.0"));
        assert!(version_less("v2.7.0", "v3.0.0"));
        assert!(!version_less("v3.2.0", "v3.2.0"));
        assert!(!version_less("v2.10.0", "v2.9.0"));
        assert!(version_less("v2.9.0", "v2.10.0"));
    }
    #[test]
    fn extract_v1_and_tar() {
        let dir = std::env::temp_dir().join(format!("agentdfir-compat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v1 = &packages()[0];
        let dst = dir.join("v1");
        extract(v1, &dst).unwrap();
        assert!(dst.join("manifest.json").exists());
        assert!(dst.join("SHA256SUMS").exists());
        let v2 = &packages()[1];
        let dst2 = dir.join("v2");
        extract(v2, &dst2).unwrap();
        assert!(
            dst2.join("manifest.jsonl").exists(),
            "v2.0.0 should have manifest.jsonl"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn detects_v5() {
        let dir =
            std::env::temp_dir().join(format!("agentdfir-compat-detect-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("case.json"), "{}").unwrap();
        assert_eq!(detect_version(&dir), "v5");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
