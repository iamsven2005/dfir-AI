use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Content-addressed blob store: identical bytes are stored once.
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn new(root: &Path) -> Self {
        let _ = std::fs::create_dir_all(root.join("blobs"));
        Self {
            root: root.to_path_buf(),
        }
    }

    pub fn put(&self, bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let mut hash = String::with_capacity(64);
        for byte in hasher.finalize() {
            hash.push_str(&format!("{byte:02x}"));
        }
        let path = self.root.join("blobs").join(&hash);
        if !path.exists() {
            let _ = std::fs::write(&path, bytes);
        }
        hash
    }

    pub fn get(&self, hash: &str) -> std::io::Result<Vec<u8>> {
        std::fs::read(self.root.join("blobs").join(hash))
    }

    pub fn count(&self) -> usize {
        std::fs::read_dir(self.root.join("blobs"))
            .map(|entries| entries.flatten().count())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deduplicates_blobs() {
        let dir = std::env::temp_dir().join(format!("agentdfir-store-{}", std::process::id()));
        let store = Store::new(&dir);
        let first = store.put(b"same");
        let second = store.put(b"same");
        assert_eq!(first, second);
        assert_eq!(store.count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
