use std::fs;
use std::path::Path;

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
}
