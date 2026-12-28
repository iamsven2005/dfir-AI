/// Detect the format version of a package directory.
pub fn detect_version(pkg: &std::path::Path) -> String {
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
    fn detects_v5() {
        let dir = std::env::temp_dir().join(format!("agentdfir-compat-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("case.json"), "{}").unwrap();
        assert_eq!(detect_version(&dir), "v5");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
