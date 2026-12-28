use std::path::Path;

use agentdfir_casepkg::verify_package;

/// Verify a sealed package: manifest hashes, raw blobs, and the
/// collection hash chain.
pub fn verify(pkg: &Path) -> Result<usize, agentdfir_casepkg::CasePkgError> {
    Ok(verify_package(pkg)?.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_package_verifies_zero() {
        let dir = std::env::temp_dir().join(format!("agentdfir-verify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(verify(&dir).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
