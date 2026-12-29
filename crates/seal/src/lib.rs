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
    write_key_file(priv_path, &hex_encode(&seed))?;
    fs::write(pub_path, hex_encode(signing_key.verifying_key().as_bytes()))?;
    Ok(())
}

/// Write a private key file, owner-only (0o600) on unix.
fn write_key_file(path: &Path, contents: &str) -> Result<(), SealError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut f = opts.open(path)?;
        use std::io::Write;
        f.write_all(contents.as_bytes())?;
        drop(f);
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        return Ok(());
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)?;
        Ok(())
    }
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

pub const SIG_FILE: &str = "SEAL.sig";
const PUB_BLOCK: &str = "AGENTDFIR ED25519 PUBLIC KEY";
const PRIV_BLOCK: &str = "AGENTDFIR ED25519 PRIVATE KEY";

pub fn sign_file(data_path: &Path, key_path: &Path, sig_path: &Path) -> Result<(), SealError> {
    let signing_key = load_private_key(key_path)?;
    let data = fs::read(data_path)?;
    let digest = Sha256::digest(&data);
    let signature = signing_key.sign(&digest);
    let text = format!(
        "algorithm: ed25519\nfile_sha256: {}\nsignature: {}\npublic_key: {}\n",
        hex_encode(&digest),
        hex_encode(&signature.to_bytes()),
        hex_encode(signing_key.verifying_key().as_bytes()),
    );
    fs::write(sig_path, text)?;
    Ok(())
}

pub fn verify_file_sig(
    data_path: &Path,
    sig_path: &Path,
    trusted_pub_path: &Path,
) -> Result<(), SealError> {
    let pub_bytes = read_pem_key(trusted_pub_path, PUB_BLOCK)?;
    if pub_bytes.len() != 32 {
        return Err(SealError::KeyLength {
            expected: 32,
            found: pub_bytes.len(),
        });
    }
    let text = fs::read_to_string(sig_path)?;
    let fields = parse_fields(&text);
    let signature_hex = fields
        .get("signature")
        .ok_or_else(|| SealError::MissingField("signature".into()))?;
    let signature_bytes = parse_hex(signature_hex)?;
    if signature_bytes.len() != 64 {
        return Err(SealError::KeyLength {
            expected: 64,
            found: signature_bytes.len(),
        });
    }
    let data = fs::read(data_path)?;
    let expected_pub = hex_encode(&pub_bytes);
    if fields.get("public_key").map(|s| s.as_str()) != Some(expected_pub.as_str()) {
        return Err(SealError::PublicKeyMismatch {
            expected: expected_pub,
            found: fields.get("public_key").cloned().unwrap_or_default(),
        });
    }
    if !verify_digest(&pub_bytes, &data, &signature_bytes) {
        return Err(SealError::InvalidSignature);
    }
    Ok(())
}

pub fn verify_file_sig_key(
    data_path: &Path,
    sig_path: &Path,
    pinned_hex: Option<&str>,
) -> Result<String, SealError> {
    let bytes = fs::read(sig_path)?;
    if bytes.len() > 64 << 10 {
        return Err(SealError::Io(std::io::Error::other(
            "signature file too large",
        )));
    }
    let text = String::from_utf8_lossy(&bytes);
    let fields = parse_fields(&text);
    if let Some(a) = fields.get("algorithm") {
        if a != "ed25519" {
            return Err(SealError::Io(std::io::Error::other(format!(
                "unsupported algorithm {a:?}"
            ))));
        }
    }
    let pub_bytes = parse_hex(
        fields
            .get("public_key")
            .ok_or_else(|| SealError::MissingField("public_key".into()))?,
    )?;
    if pub_bytes.len() != 32 {
        return Err(SealError::KeyLength {
            expected: 32,
            found: pub_bytes.len(),
        });
    }
    let sig_bytes = parse_hex(
        fields
            .get("signature")
            .ok_or_else(|| SealError::MissingField("signature".into()))?,
    )?;
    if sig_bytes.len() != 64 {
        return Err(SealError::KeyLength {
            expected: 64,
            found: sig_bytes.len(),
        });
    }
    let pub_hex = hex_encode(&pub_bytes);
    if let Some(pinned) = pinned_hex {
        if !pinned.eq_ignore_ascii_case(&pub_hex) {
            return Err(SealError::PublicKeyMismatch {
                expected: pinned.to_string(),
                found: pub_hex,
            });
        }
    }
    let data = fs::read(data_path)?;
    if let Some(fd) = fields.get("file_sha256") {
        if *fd != hex_encode(&Sha256::digest(&data)) {
            return Err(SealError::DigestMismatch {
                expected: fd.clone(),
                found: hex_encode(&Sha256::digest(&data)),
            });
        }
    }
    if !verify_digest(&pub_bytes, &data, &sig_bytes) {
        return Err(SealError::InvalidSignature);
    }
    Ok(pub_hex)
}

pub fn digest(pkg_dir: &Path) -> Result<String, SealError> {
    Ok(hex_encode(&sums_digest(pkg_dir)?))
}

pub fn fingerprint(pub_hex: &str) -> String {
    let sum = Sha256::digest(pub_hex.as_bytes());
    hex_encode(&sum)[..16].to_string()
}

pub fn load_private_key(path: &Path) -> Result<SigningKey, SealError> {
    let bytes = read_pem_key(path, PRIV_BLOCK)?;
    if bytes.len() != 64 {
        return Err(SealError::KeyLength {
            expected: 64,
            found: bytes.len(),
        });
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes[..32]);
    Ok(SigningKey::from_bytes(&seed))
}

pub fn public_key_hex(key_path: &Path) -> Result<String, SealError> {
    let signing_key = load_private_key(key_path)?;
    Ok(hex_encode(signing_key.verifying_key().as_bytes()))
}

pub fn verify_digest(pub_bytes: &[u8], data: &[u8], sig: &[u8]) -> bool {
    if pub_bytes.len() != 32 || sig.len() != 64 {
        return false;
    }
    let mut pub_array = [0u8; 32];
    pub_array.copy_from_slice(pub_bytes);
    let mut sig_array = [0u8; 64];
    sig_array.copy_from_slice(sig);
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pub_array) else {
        return false;
    };
    let digest = Sha256::digest(data);
    verifying_key
        .verify(&digest, &Signature::from_bytes(&sig_array))
        .is_ok()
}

fn parse_fields(text: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            out.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

fn parse_hex(text: &str) -> Result<Vec<u8>, SealError> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return Err(SealError::Hex("odd hex length".into()));
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    let mut chars = text.chars();
    while let (Some(a), Some(b)) = (chars.next(), chars.next()) {
        bytes.push(
            u8::from_str_radix(&format!("{a}{b}"), 16)
                .map_err(|_| SealError::Hex(format!("invalid hex digit in {text}")))?,
        );
    }
    Ok(bytes)
}

#[allow(dead_code)]
fn write_pem(path: &Path, block_type: &str, key: &[u8]) -> Result<(), SealError> {
    let b64 = base64_encode(key);
    let mut out = format!("-----BEGIN {block_type}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {block_type}-----\n"));
    fs::write(path, out)?;
    Ok(())
}

fn read_pem_key(path: &Path, block_type: &str) -> Result<Vec<u8>, SealError> {
    let text = fs::read_to_string(path)?;
    let begin = format!("-----BEGIN {block_type}-----");
    let end = format!("-----END {block_type}-----");
    let Some(start) = text.find(&begin) else {
        return Err(SealError::Io(std::io::Error::other(format!(
            "not a {block_type} PEM file"
        ))));
    };
    let after = &text[start + begin.len()..];
    let Some(end_idx) = after.find(&end) else {
        return Err(SealError::Io(std::io::Error::other(format!(
            "unterminated {block_type} PEM file"
        ))));
    };
    let b64: String = after[..end_idx]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64_decode(&b64).map_err(|e| SealError::Io(std::io::Error::other(e)))
}

fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut buf = [0u8; 3];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = (buf[0] as u32) << 16 | (buf[1] as u32) << 8 | buf[2] as u32;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::new();
    for c in text.chars() {
        match c {
            'A'..='Z' => vals.push(c as u8 - b'A'),
            'a'..='z' => vals.push(c as u8 - b'a' + 26),
            '0'..='9' => vals.push(c as u8 - b'0' + 52),
            '+' => vals.push(62),
            '/' => vals.push(63),
            '=' => vals.push(64),
            _ => return Err(format!("invalid base64 character {c:?}")),
        }
    }
    if vals.len() % 4 != 0 {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let pad = chunk.iter().filter(|&&v| v == 64).count();
        let n = (chunk[0] as u32) << 18
            | (chunk[1] as u32) << 12
            | (chunk[2] as u32) << 6
            | (chunk[3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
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

    fn pem_keypair(root: &Path) -> (PathBuf, PathBuf) {
        let priv_path = root.join("k.key");
        let pub_path = root.join("k.pub");
        // generate_key writes hex; PEM helpers need PEM, so write PEM directly.
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let signing_key = SigningKey::from_bytes(&seed);
        let mut priv_bytes = seed.to_vec();
        priv_bytes.extend_from_slice(signing_key.verifying_key().as_bytes());
        write_pem(&priv_path, PRIV_BLOCK, &priv_bytes).unwrap();
        write_pem(&pub_path, PUB_BLOCK, signing_key.verifying_key().as_bytes()).unwrap();
        (priv_path, pub_path)
    }

    #[test]
    fn sign_file_and_verify_file_sig_roundtrip() {
        let root = std::env::temp_dir().join(format!(
            "agentdfir-seal-file-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let (priv_path, pub_path) = pem_keypair(&root);
        let data = root.join("data.json");
        std::fs::write(&data, b"hello").unwrap();
        let sig = root.join("data.sig");
        sign_file(&data, &priv_path, &sig).unwrap();
        verify_file_sig(&data, &sig, &pub_path).unwrap();
        std::fs::write(&data, b"tampered").unwrap();
        assert!(verify_file_sig(&data, &sig, &pub_path).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_file_sig_key_pinned_and_unpinned() {
        let root = std::env::temp_dir().join(format!(
            "agentdfir-seal-key-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let (priv_path, _pub_path) = pem_keypair(&root);
        let data = root.join("data.bin");
        std::fs::write(&data, b"payload").unwrap();
        let sig = root.join("data.sig");
        sign_file(&data, &priv_path, &sig).unwrap();
        let pub_hex = public_key_hex(&priv_path).unwrap();
        assert_eq!(
            verify_file_sig_key(&data, &sig, Some(&pub_hex)).unwrap(),
            pub_hex
        );
        assert!(verify_file_sig_key(&data, &sig, Some("00")).is_err());
        assert_eq!(verify_file_sig_key(&data, &sig, None).unwrap(), pub_hex);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_digest_and_fingerprint() {
        let root = std::env::temp_dir().join(format!(
            "agentdfir-seal-digest-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let (priv_path, _pub_path) = pem_keypair(&root);
        let data = root.join("d");
        std::fs::write(&data, b"abc").unwrap();
        let sig = root.join("d.sig");
        sign_file(&data, &priv_path, &sig).unwrap();
        let fields = parse_fields(&std::fs::read_to_string(&sig).unwrap());
        let pub_bytes = parse_hex(&fields["public_key"]).unwrap();
        let sig_bytes = parse_hex(&fields["signature"]).unwrap();
        assert!(verify_digest(&pub_bytes, b"abc", &sig_bytes));
        assert!(!verify_digest(&pub_bytes, b"abd", &sig_bytes));
        assert!(!verify_digest(&pub_bytes[..31], b"abc", &sig_bytes));
        let fp = fingerprint(&fields["public_key"]);
        assert_eq!(fp.len(), 16);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn digest_and_load_private_key() {
        let root = std::env::temp_dir().join(format!(
            "agentdfir-seal-digest2-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("SHA256SUMS"), "abc123  manifest.json\n").unwrap();
        let d = digest(&root).unwrap();
        assert_eq!(d.len(), 64);
        let (priv_path, _pub) = pem_keypair(&root);
        let key = load_private_key(&priv_path).unwrap();
        assert_eq!(
            public_key_hex(&priv_path).unwrap(),
            hex_encode(key.verifying_key().as_bytes())
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
