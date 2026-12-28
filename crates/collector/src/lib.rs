use std::path::Path;

use agentdfir_core::{ArtifactMetadata, EvidenceState};
#[cfg(unix)]
use rustix::fd::AsFd;
#[cfg(unix)]
use rustix::fs::{fstat, open, openat, FileType, Mode, OFlags};
use sha2::{Digest, Sha256};
#[cfg(windows)]
use std::fs::File;
#[cfg(windows)]
use std::io::Read;
use thiserror::Error;

pub const MAX_COLLECT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CollectError {
    #[cfg(unix)]
    #[error("io error: {0}")]
    Io(#[from] rustix::io::Errno),

    #[cfg(windows)]
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("path is not a regular file: {0}")]
    NotRegularFile(String),

    #[error("file exceeds maximum size {limit} bytes: {path}")]
    TooLarge { path: String, limit: u64 },

    #[error("invalid file stat size")]
    InvalidStat,

    #[error("path has no parent directory: {0}")]
    MissingParent(String),

    #[error("path has no file name: {0}")]
    MissingFileName(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedArtifact {
    pub metadata: ArtifactMetadata,
    pub bytes_read: u64,
}

enum FileHandle {
    #[cfg(unix)]
    Unix(rustix::fd::OwnedFd),
    #[cfg(windows)]
    Windows(File),
}

impl FileHandle {
    fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, CollectError> {
        match self {
            #[cfg(unix)]
            Self::Unix(fd) => Ok(rustix::io::read(fd.as_fd(), buf)?),
            #[cfg(windows)]
            Self::Windows(file) => file.read(buf).map_err(CollectError::Io),
        }
    }
}

/// Open the parent directory first, then open the final component with
/// `O_NOFOLLOW`. This avoids a second path lookup and prevents the final
/// component from being a symlink. Parent ancestors are trusted by the caller;
/// use a trusted root directory when the whole path is hostile.
#[cfg(unix)]
fn open_regular_file(path: &Path) -> Result<(FileHandle, u64), CollectError> {
    let parent = path
        .parent()
        .ok_or_else(|| CollectError::MissingParent(path.display().to_string()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| CollectError::MissingFileName(path.display().to_string()))?;

    let parent_fd = open(
        parent,
        OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;

    let fd = openat(
        &parent_fd,
        file_name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;

    let stat = fstat(&fd)?;

    if !matches!(FileType::from_raw_mode(stat.st_mode), FileType::RegularFile) {
        return Err(CollectError::NotRegularFile(path.display().to_string()));
    }

    let size = u64::try_from(stat.st_size).map_err(|_| CollectError::InvalidStat)?;
    Ok((FileHandle::Unix(fd), size))
}

/// Windows has no `O_NOFOLLOW` in rustix's Unix-only `fs` module, so this
/// fallback opens once and verifies with `File::metadata`. The Unix path above
/// is the strict forensic path.
#[cfg(windows)]
fn open_regular_file(path: &Path) -> Result<(FileHandle, u64), CollectError> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;

    if !metadata.is_file() {
        return Err(CollectError::NotRegularFile(path.display().to_string()));
    }

    Ok((FileHandle::Windows(file), metadata.len()))
}

pub fn collect_file(
    path: &Path,
    prev_chain_hash: Option<String>,
    collected_at: &str,
) -> Result<CollectedArtifact, CollectError> {
    let (mut handle, size) = open_regular_file(path)?;

    if size > MAX_COLLECT_BYTES {
        return Err(CollectError::TooLarge {
            path: path.display().to_string(),
            limit: MAX_COLLECT_BYTES,
        });
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut bytes_read: u64 = 0;

    loop {
        let n = handle.read_chunk(&mut buf)?;
        if n == 0 {
            break;
        }

        hasher.update(&buf[..n]);
        bytes_read += n as u64;

        if bytes_read > MAX_COLLECT_BYTES {
            return Err(CollectError::TooLarge {
                path: path.display().to_string(),
                limit: MAX_COLLECT_BYTES,
            });
        }
    }

    let sha256 = hex_encode(&hasher.finalize());

    Ok(CollectedArtifact {
        metadata: ArtifactMetadata {
            id: sha256.clone(),
            sha256: sha256.clone(),
            size_bytes: bytes_read,
            source: path.display().to_string(),
            collected_at: collected_at.to_string(),
            prev_chain_hash,
            state: EvidenceState::Hashed,
            dedup_key: sha256,
        },
        bytes_read,
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn collects_regular_file_and_hashes_it() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "agentdfir-test-{}-{unique}.txt",
            std::process::id()
        ));

        std::fs::write(&path, b"agentdfir evidence").unwrap();
        let artifact = collect_file(&path, None, "unix:0").unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(artifact.bytes_read, 18);
        assert_eq!(artifact.metadata.size_bytes, 18);
        assert_eq!(artifact.metadata.sha256.len(), 64);
        assert_eq!(artifact.metadata.dedup_key, artifact.metadata.sha256);
        assert_eq!(artifact.metadata.state, EvidenceState::Hashed);
    }
}
