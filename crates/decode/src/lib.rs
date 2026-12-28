use base64::Engine as _;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DecodeError {
    #[error("not base64, hex, or utf-16le")]
    NotDecodable,
    #[error("invalid utf-8")]
    InvalidUtf8,
}

/// Decode a payload: base64, then hex, then UTF-16LE. Offline only;
/// nothing is executed.
pub fn decode_payload(input: &str) -> Result<String, DecodeError> {
    let trimmed = input.trim();
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        if let Ok(text) = String::from_utf8(bytes) {
            return Ok(text);
        }
    }
    if trimmed.len().is_multiple_of(2) && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut bytes = Vec::with_capacity(trimmed.len() / 2);
        let mut chars = trimmed.chars();
        while let (Some(a), Some(b)) = (chars.next(), chars.next()) {
            if let Ok(byte) = u8::from_str_radix(&format!("{a}{b}"), 16) {
                bytes.push(byte);
            }
        }
        if let Ok(text) = String::from_utf8(bytes) {
            return Ok(text);
        }
    }
    if trimmed.len().is_multiple_of(2) {
        let mut units = Vec::new();
        let bytes = trimmed.as_bytes();
        for pair in bytes.as_chunks::<2>().0 {
            units.push(u16::from_le_bytes([pair[0], pair[1]]));
        }
        let text: String = String::from_utf16_lossy(&units);
        if !text.is_empty() {
            return Ok(text);
        }
    }
    Err(DecodeError::NotDecodable)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decodes_base64() {
        assert_eq!(decode_payload("aGVsbG8=").unwrap(), "hello");
    }
    #[test]
    fn decodes_hex() {
        assert_eq!(decode_payload("68656c6c6f").unwrap(), "hello");
    }
}
