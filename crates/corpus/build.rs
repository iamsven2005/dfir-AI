//! Embed the corpus testdata into the binary.
//!
//! Generates `embedded.rs` in OUT_DIR with a `FILES` table of
//! `(relative path, bytes)` pairs, each file pulled in with
//! `include_bytes!` so the corpus travels with the installed binary,
//! the same way Go's `//go:embed all:testdata` does.

use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let root = Path::new("testdata");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("embedded.rs");
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                entries.push((rel, p.to_string_lossy().into_owned()));
            }
        }
    }
    entries.sort();
    let mut s = String::from("pub static FILES: &[(&str, &[u8])] = &[\n");
    for (rel, path) in &entries {
        // include_bytes! resolves relative to the generated file in
        // OUT_DIR, so emit absolute paths.
        let abs = fs::canonicalize(path).unwrap_or_else(|_| PathBuf::from(path));
        s.push_str(&format!("    ({rel:?}, include_bytes!({abs:?})),\n"));
    }
    s.push_str("];\n");
    fs::write(&out, s).unwrap();
    println!("cargo:rerun-if-changed=testdata");
}
