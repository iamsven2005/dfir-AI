use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use aes_gcm::aead::AeadMutInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use thiserror::Error;

pub const MAGIC: &[u8; 8] = b"ADFIRENC";
pub const VERSION: u8 = 1;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const ITERATIONS: u32 = 600_000;

#[derive(Debug, Error)]
pub enum EncryptError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("bad magic: expected ADFIRENC")]
    BadMagic,

    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),

    #[error("file too short for header")]
    TooShort,

    #[error("decryption failed: wrong passphrase or tampered ciphertext")]
    DecryptFailed,

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("tar error: {0}")]
    Tar(String),
}

pub fn encrypt_file(input: &Path, output: &Path, passphrase: &str) -> Result<(), EncryptError> {
    let plaintext = fs::read(input)?;
    let salt = rand::random::<[u8; SALT_LEN]>();
    let nonce_bytes = rand::random::<[u8; NONCE_LEN]>();

    let key = derive_key(passphrase, &salt);
    let mut cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| EncryptError::Crypto(e.to_string()))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut ciphertext = plaintext;
    cipher
        .encrypt_in_place(nonce, b"", &mut ciphertext)
        .map_err(|e| EncryptError::Crypto(e.to_string()))?;

    let mut out = Vec::with_capacity(MAGIC.len() + 1 + 4 + SALT_LEN + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&ITERATIONS.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    fs::write(output, out)?;
    Ok(())
}

pub fn decrypt_file(input: &Path, output: &Path, passphrase: &str) -> Result<(), EncryptError> {
    let data = fs::read(input)?;
    if data.len() < MAGIC.len() + 1 + 4 + SALT_LEN + NONCE_LEN {
        return Err(EncryptError::TooShort);
    }
    if &data[..MAGIC.len()] != MAGIC {
        return Err(EncryptError::BadMagic);
    }
    if data[MAGIC.len()] != VERSION {
        return Err(EncryptError::UnsupportedVersion(data[MAGIC.len()]));
    }

    let iterations = u32::from_be_bytes(data[9..13].try_into().unwrap());
    let salt = &data[13..13 + SALT_LEN];
    let nonce_bytes = &data[13 + SALT_LEN..13 + SALT_LEN + NONCE_LEN];
    let ciphertext = &data[13 + SALT_LEN + NONCE_LEN..];

    let key = derive_key_with_iterations(passphrase, salt, iterations);
    let mut cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| EncryptError::Crypto(e.to_string()))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let mut plaintext = ciphertext.to_vec();
    cipher
        .decrypt_in_place(nonce, b"", &mut plaintext)
        .map_err(|_| EncryptError::DecryptFailed)?;

    fs::write(output, plaintext)?;
    Ok(())
}

/// Archive a package directory (tar) and encrypt it to a single file, so
/// logical paths (which can leak confidential project/repo names) never
/// appear in the clear. The envelope header is authenticated as GCM
/// additional data, so it cannot be altered without failing decryption.
pub fn encrypt_package(
    pkg_dir: &Path,
    out_file: &Path,
    passphrase: &str,
) -> Result<(), EncryptError> {
    let plain = tar_dir(pkg_dir)?;
    let salt = rand::random::<[u8; SALT_LEN]>();
    let nonce_bytes = rand::random::<[u8; NONCE_LEN]>();
    let header = build_header(&salt, &nonce_bytes);
    let key = derive_key(passphrase, &salt);
    let mut cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| EncryptError::Crypto(e.to_string()))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut ciphertext = plain;
    cipher
        .encrypt_in_place(nonce, &header, &mut ciphertext)
        .map_err(|e| EncryptError::Crypto(e.to_string()))?;
    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    fs::write(out_file, out)?;
    Ok(())
}

/// Read an encrypted package file and extract the package into `dest_dir`.
pub fn decrypt_package(
    in_file: &Path,
    dest_dir: &Path,
    passphrase: &str,
) -> Result<(), EncryptError> {
    let data = fs::read(in_file)?;
    let (salt, nonce_bytes, header_len) = parse_header(&data)?;
    let iterations = u32::from_be_bytes(data[9..13].try_into().unwrap());
    let key = derive_key_with_iterations(passphrase, salt, iterations);
    let mut cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| EncryptError::Crypto(e.to_string()))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let mut plaintext = data[header_len..].to_vec();
    cipher
        .decrypt_in_place(nonce, &data[..header_len], &mut plaintext)
        .map_err(|_| EncryptError::DecryptFailed)?;
    untar(&plaintext, dest_dir)
}

fn build_header(salt: &[u8], nonce: &[u8]) -> Vec<u8> {
    let mut h = Vec::with_capacity(MAGIC.len() + 1 + 4 + SALT_LEN + NONCE_LEN);
    h.extend_from_slice(MAGIC);
    h.push(VERSION);
    h.extend_from_slice(&ITERATIONS.to_be_bytes());
    h.extend_from_slice(salt);
    h.extend_from_slice(nonce);
    h
}

/// Returns `(salt, nonce, header_len)`.
fn parse_header(data: &[u8]) -> Result<(&[u8], &[u8], usize), EncryptError> {
    let header_len = MAGIC.len() + 1 + 4 + SALT_LEN + NONCE_LEN;
    if data.len() < header_len {
        return Err(EncryptError::TooShort);
    }
    if &data[..MAGIC.len()] != MAGIC {
        return Err(EncryptError::BadMagic);
    }
    if data[MAGIC.len()] != VERSION {
        return Err(EncryptError::UnsupportedVersion(data[MAGIC.len()]));
    }
    let off = MAGIC.len() + 1 + 4;
    Ok((
        &data[off..off + SALT_LEN],
        &data[off + SALT_LEN..off + SALT_LEN + NONCE_LEN],
        header_len,
    ))
}

// ---------------------------------------------------------------------------
// Minimal ustar archive (no third-party tar crate in the workspace).
// ---------------------------------------------------------------------------

fn tar_dir(dir: &Path) -> Result<Vec<u8>, EncryptError> {
    let mut out: Vec<u8> = Vec::new();
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    // Walk in a deterministic order: collect, sort, then emit.
    let mut entries: Vec<PathBuf> = Vec::new();
    while let Some(d) = stack.pop() {
        let rd = fs::read_dir(&d)
            .map_err(|e| EncryptError::Tar(format!("read_dir {}: {e}", d.display())))?;
        for entry in rd.flatten() {
            let p = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(p.clone());
            }
            entries.push(p);
        }
    }
    entries.sort();
    for path in &entries {
        let rel = path
            .strip_prefix(dir)
            .map_err(|e| EncryptError::Tar(e.to_string()))?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let ft = fs::symlink_metadata(path)?;
        if ft.file_type().is_symlink() {
            continue; // never archive symlinks
        }
        let name = rel.to_string_lossy().replace('\\', "/");
        if ft.is_dir() {
            write_tar_header(&mut out, &name, 0, b'5', mtime_of(&ft))?;
        } else if ft.is_file() {
            let data = fs::read(path)?;
            write_tar_header(&mut out, &name, data.len() as u64, b'0', mtime_of(&ft))?;
            out.extend_from_slice(&data);
            out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
        }
    }
    out.resize(out.len() + 1024, 0); // two zero blocks: end of archive
    Ok(out)
}

fn mtime_of(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_tar_header(
    out: &mut Vec<u8>,
    name: &str,
    size: u64,
    typeflag: u8,
    mtime: u64,
) -> Result<(), EncryptError> {
    let mut header = [0u8; 512];
    // Split into name/prefix at a '/' so long paths stay within ustar limits.
    let (prefix, base) = if name.len() <= 100 {
        ("", name)
    } else {
        match name.rfind('/') {
            Some(i) if i > 0 && i < 155 && name.len() - i - 1 <= 100 => {
                (&name[..i], &name[i + 1..])
            }
            _ => {
                return Err(EncryptError::Tar(format!("path too long for tar: {name}")));
            }
        }
    };
    header[0..base.len()].copy_from_slice(base.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    write_octal(&mut header[124..136], size);
    write_octal(&mut header[136..148], mtime);
    header[148..156].copy_from_slice(b"        ");
    header[156] = typeflag;
    header[157..163].copy_from_slice(b"ustar\0");
    header[163..165].copy_from_slice(b"00");
    if !prefix.is_empty() {
        header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    let checksum: u32 = header.iter().map(|&b| b as u32).sum();
    write_octal(&mut header[148..156], checksum as u64);
    header[155] = b'\0';
    out.extend_from_slice(&header);
    Ok(())
}

fn write_octal(field: &mut [u8], value: u64) {
    let digits = format!("{value:o}");
    let width = field.len() - 1;
    let start = width.saturating_sub(digits.len());
    field[..start].fill(b'0');
    field[start..width].copy_from_slice(digits.as_bytes());
    field[width] = b'\0';
}

fn untar(data: &[u8], dest_dir: &Path) -> Result<(), EncryptError> {
    fs::create_dir_all(dest_dir)?;
    let mut offset = 0usize;
    while offset + 512 <= data.len() {
        let header = &data[offset..offset + 512];
        if header.iter().all(|&b| b == 0) {
            break; // end-of-archive zero block
        }
        let name = cstr(&header[0..100]);
        let prefix = cstr(&header[345..500]);
        let full_name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let size = parse_octal(&header[124..136]).unwrap_or(0);
        let typeflag = header[156];
        offset += 512;
        let body = &data[offset..(offset + size as usize).min(data.len())];
        let padded = (size as usize).div_ceil(512) * 512;
        offset += padded;
        if full_name.is_empty() {
            continue;
        }
        // Path-traversal defense (zip-slip): resolve `.`/`..` component
        // by component and refuse anything that climbs above the root.
        let mut parts: Vec<&str> = Vec::new();
        for part in full_name.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    if parts.pop().is_none() {
                        return Err(EncryptError::Tar(format!(
                            "archive entry escapes destination: {full_name}"
                        )));
                    }
                }
                p => parts.push(p),
            }
        }
        let target = parts
            .iter()
            .fold(dest_dir.to_path_buf(), |acc, p| acc.join(p));
        match typeflag {
            b'5' => {
                fs::create_dir_all(&target)?;
            }
            b'0' | b'\0' => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut file = fs::File::create(&target)?;
                file.write_all(body)?;
            }
            _ => {} // skip other entry types (symlinks, devices, ...)
        }
    }
    Ok(())
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field)
        .ok()?
        .trim_matches(|c| c == ' ' || c == '\0');
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

fn derive_key(passphrase: &str, salt: &[u8]) -> [u8; 32] {
    derive_key_with_iterations(passphrase, salt, ITERATIONS)
}

fn derive_key_with_iterations(passphrase: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, iterations, &mut key);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let dir = std::env::temp_dir().join(format!("agentdfir-enc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join("plain.txt");
        let encrypted = dir.join("plain.enc");
        let output = dir.join("roundtrip.txt");
        std::fs::write(&input, b"sealed evidence").unwrap();

        encrypt_file(&input, &encrypted, "correct horse battery staple").unwrap();
        decrypt_file(&encrypted, &output, "correct horse battery staple").unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"sealed evidence");

        assert!(decrypt_file(&encrypted, &output, "wrong").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_pkg(root: &Path) -> PathBuf {
        let dir = root.join("case.adfir");
        std::fs::create_dir_all(dir.join("raw")).unwrap();
        std::fs::write(dir.join("manifest.json"), r#"{"case_id":"E-1"}"#).unwrap();
        std::fs::write(dir.join("SHA256SUMS"), "abc  manifest.json\n").unwrap();
        std::fs::write(dir.join("raw").join("deadbeef"), "secret evidence bytes").unwrap();
        dir
    }

    #[test]
    fn encrypt_package_round_trip() {
        let dir = std::env::temp_dir().join(format!("agentdfir-enc-pkg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = make_pkg(&dir);
        let enc = dir.join("case.adfir.enc");
        encrypt_package(&src, &enc, "correct horse battery staple").unwrap();

        let data = std::fs::read(&enc).unwrap();
        assert_eq!(&data[..8], b"ADFIRENC");
        for leak in ["manifest.json", "secret evidence bytes", "case_id"] {
            assert!(
                !data.windows(leak.len()).any(|w| w == leak.as_bytes()),
                "plaintext {leak:?} leaked into encrypted file"
            );
        }
        let out = dir.join("restored");
        decrypt_package(&enc, &out, "correct horse battery staple").unwrap();
        assert_eq!(
            std::fs::read(out.join("raw").join("deadbeef")).unwrap(),
            b"secret evidence bytes"
        );
        assert_eq!(
            std::fs::read(out.join("manifest.json")).unwrap(),
            br#"{"case_id":"E-1"}"#
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decrypt_package_wrong_passphrase_and_tampered() {
        let dir = std::env::temp_dir().join(format!("agentdfir-enc-pkg2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = make_pkg(&dir);
        let enc = dir.join("c.enc");
        encrypt_package(&src, &enc, "right").unwrap();
        assert!(decrypt_package(&enc, &dir.join("o1"), "wrong").is_err());
        let mut data = std::fs::read(&enc).unwrap();
        let last = data.len() - 1;
        data[last] ^= 0xFF;
        std::fs::write(&enc, &data).unwrap();
        assert!(decrypt_package(&enc, &dir.join("o2"), "right").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn untar_rejects_traversal() {
        let dir = std::env::temp_dir().join(format!("agentdfir-enc-slip-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut tar = Vec::new();
        write_tar_header(&mut tar, "../escape.txt", 3, b'0', 0).unwrap();
        tar.extend_from_slice(b"abc");
        tar.resize(tar.len() + 509, 0);
        assert!(untar(&tar, &dir.join("out")).is_err());
        assert!(!dir.join("escape.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
