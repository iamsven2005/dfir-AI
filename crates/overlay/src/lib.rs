use std::path::Path;

/// The analysis overlay (normalized/, detections/, reports/, index/)
/// is regenerable and excluded from SHA256SUMS.
pub fn overlay_dir(pkg: &Path) -> std::path::PathBuf {
    pkg.join("overlay")
}

pub fn is_overlay_path(pkg: &Path, path: &Path) -> bool {
    path.starts_with(pkg.join("overlay"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_overlay() {
        let pkg = std::path::Path::new("/case");
        assert!(is_overlay_path(
            pkg,
            std::path::Path::new("/case/overlay/x")
        ));
        assert!(!is_overlay_path(pkg, std::path::Path::new("/case/raw/x")));
    }
}
