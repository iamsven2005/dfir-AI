use std::path::Path;

use sha2::{Digest, Sha256};

/// Verify a file's SHA-256 against an expected hex digest.
pub fn verify_file(path: &Path, expected_hex: &str) -> std::io::Result<bool> {
    let bytes = std::fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let mut actual = String::with_capacity(64);
    for byte in hasher.finalize() {
        actual.push_str(&format!("{byte:02x}"));
    }
    Ok(actual.eq_ignore_ascii_case(expected_hex))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verifies_hello() {
        let dir = std::env::temp_dir().join(format!("agentdfir-int-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hello.txt");
        std::fs::write(&path, b"hello").unwrap();
        assert!(verify_file(
            &path,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )
        .unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
