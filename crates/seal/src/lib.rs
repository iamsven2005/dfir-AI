use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SealError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid hex: {0}")]
    Hex(String),

    #[error("invalid key length: expected {expected} bytes, found {found}")]
    KeyLength { expected: usize, found: usize },

    #[error("invalid signature")]
    InvalidSignature,

    #[error("digest mismatch: expected {expected}, found {found}")]
    DigestMismatch { expected: String, found: String },

    #[error("public key mismatch: expected {expected}, found {found}")]
    PublicKeyMismatch { expected: String, found: String },

    #[error("missing field {0} in SEAL.sig")]
    MissingField(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyResult {
    pub present: bool,
    pub valid: bool,
    pub public_key: Option<String>,
    pub reason: Option<String>,
}

/// Write a new Ed25519 keypair as hex files (seed and public key).
pub fn generate_key(priv_path: &Path, pub_path: &Path) -> Result<(), SealError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|_| SealError::Io(std::io::Error::other("random source failed")))?;
    let signing_key = SigningKey::from_bytes(&seed);
    fs::write(priv_path, hex_encode(&seed))?;
    fs::write(pub_path, hex_encode(signing_key.verifying_key().as_bytes()))?;
    Ok(())
}

/// Sign the package's SHA256SUMS with the private key at `key_path`.
pub fn sign(pkg_dir: &Path, key_path: &Path) -> Result<(), SealError> {
    let seed_vec = parse_key_hex(&fs::read_to_string(key_path)?, 32)?;
    let seed_len = seed_vec.len();
    let seed: [u8; 32] = seed_vec.try_into().map_err(|_| SealError::KeyLength {
        expected: 32,
        found: seed_len,
    })?;
    let signing_key = SigningKey::from_bytes(&seed);
    let digest = sums_digest(pkg_dir)?;
    let signature = signing_key.sign(&digest);

    let text = format!(
        "algorithm: ed25519\nsha256sums_digest: {}\nsignature: {}\npublic_key: {}\n",
        hex_encode(&digest),
        hex_encode(&signature.to_bytes()),
        hex_encode(signing_key.verifying_key().as_bytes()),
    );
    fs::write(pkg_dir.join("SEAL.sig"), text)?;
    Ok(())
}

pub fn verify(pkg_dir: &Path, expected_pub_hex: Option<&str>) -> Result<VerifyResult, SealError> {
    let sig_path = pkg_dir.join("SEAL.sig");
    if !sig_path.exists() {
        return Ok(VerifyResult {
            present: false,
            valid: false,
            public_key: None,
            reason: Some("no SEAL.sig".into()),
        });
    }

    let text = fs::read_to_string(&sig_path)?;
    let mut fields = std::collections::HashMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':') {
            fields.insert(key.trim().to_string(), value.trim().to_string());
        }
    }

    let digest_hex = fields
        .get("sha256sums_digest")
        .ok_or_else(|| SealError::MissingField("sha256sums_digest".into()))?;
    let signature_hex = fields
        .get("signature")
        .ok_or_else(|| SealError::MissingField("signature".into()))?;
    let public_key_hex = fields
        .get("public_key")
        .ok_or_else(|| SealError::MissingField("public_key".into()))?;

    let actual_digest = sums_digest(pkg_dir)?;
    if hex_encode(&actual_digest) != *digest_hex {
        return Ok(VerifyResult {
            present: true,
            valid: false,
            public_key: Some(public_key_hex.clone()),
            reason: Some("SHA256SUMS changed after signing".into()),
        });
    }

    if let Some(expected) = expected_pub_hex {
        if expected != public_key_hex {
            return Ok(VerifyResult {
                present: true,
                valid: false,
                public_key: Some(public_key_hex.clone()),
                reason: Some(format!(
                    "expected public key {expected}, found {public_key_hex}"
                )),
            });
        }
    }

    let public_vec = parse_key_hex(public_key_hex, 32)?;
    let public_len = public_vec.len();
    let public_bytes: [u8; 32] = public_vec.try_into().map_err(|_| SealError::KeyLength {
        expected: 32,
        found: public_len,
    })?;
    let signature_bytes = parse_key_hex(signature_hex, 64)?;
    let mut signature_array = [0u8; 64];
    signature_array.copy_from_slice(&signature_bytes);
    let signature = Signature::from_bytes(&signature_array);
    let verifying_key =
        VerifyingKey::from_bytes(&public_bytes).map_err(|_| SealError::InvalidSignature)?;

    match verifying_key.verify(&actual_digest, &signature) {
        Ok(()) => Ok(VerifyResult {
            present: true,
            valid: true,
            public_key: Some(public_key_hex.clone()),
            reason: None,
        }),
        Err(_) => Ok(VerifyResult {
            present: true,
            valid: false,
            public_key: Some(public_key_hex.clone()),
            reason: Some("signature verification failed".into()),
        }),
    }
}

fn sums_digest(pkg_dir: &Path) -> Result<[u8; 32], SealError> {
    let bytes = fs::read(pkg_dir.join("SHA256SUMS"))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hasher.finalize().into())
}

fn parse_key_hex(text: &str, expected_len: usize) -> Result<Vec<u8>, SealError> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return Err(SealError::Hex("odd hex length".into()));
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    let mut chars = text.chars();
    while let (Some(a), Some(b)) = (chars.next(), chars.next()) {
        let byte = u8::from_str_radix(&format!("{a}{b}"), 16)
            .map_err(|_| SealError::Hex(format!("invalid hex digit in {text}")))?;
        bytes.push(byte);
    }
    if bytes.len() != expected_len {
        return Err(SealError::KeyLength {
            expected: expected_len,
            found: bytes.len(),
        });
    }
    Ok(bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn sign_and_verify_roundtrip() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root =
            std::env::temp_dir().join(format!("agentdfir-seal-{}-{unique}", std::process::id()));
        let pkg = root.join("case.adfir");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(pkg.join("SHA256SUMS"), "abc123  raw/abc123\n").unwrap();

        let priv_path = root.join("priv.key");
        let pub_path = root.join("pub.key");
        generate_key(&priv_path, &pub_path).unwrap();
        sign(&pkg, &priv_path).unwrap();

        let result = verify(&pkg, Some(&std::fs::read_to_string(&pub_path).unwrap())).unwrap();
        assert!(result.present);
        assert!(result.valid);

        let _ = std::fs::remove_dir_all(&root);
    }
}
