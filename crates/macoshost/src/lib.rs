use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosHostState {
    pub launchd: Vec<String>,
    pub tcc_db: Option<String>,
    pub keychain_listing: Vec<String>,
}

/// Collect macOS host state (launchd, TCC.db, keychain listing).
/// Keychains are listed, never opened.
pub fn collect(home: &std::path::Path) -> MacosHostState {
    let launchd = home.join("Library/LaunchAgents");
    let launchd = if launchd.is_dir() {
        std::fs::read_dir(&launchd)
            .map(|e| {
                e.flatten()
                    .map(|x| x.path().display().to_string())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    MacosHostState {
        launchd,
        tcc_db: home
            .join("Library/Application Support/com.apple.TCC/TCC.db")
            .exists()
            .then(|| "present".into()),
        keychain_listing: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn collects_empty_home() {
        let dir = std::env::temp_dir().join(format!("agentdfir-mac-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(collect(&dir).launchd.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
