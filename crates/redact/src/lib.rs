use regex::Regex;

/// Redact secrets, emails, paths, and IPs from text.
pub fn redact(text: &str) -> String {
    let mut out = text.to_string();
    for pattern in [
        r"(?i)(password|token|secret|api[_-]?key)\s*[:=]\s*\S+",
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
        r"/Users/[^/\s]+",
        r"C:\\Users\\[^\\\s]+",
    ] {
        if let Ok(re) = Regex::new(pattern) {
            out = re.replace_all(&out, "[REDACTED]").into_owned();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redacts_email_and_ip() {
        let out = redact("mail a@b.com from 10.0.0.1");
        assert!(out.contains("[REDACTED]"));
        assert!(!out.contains("a@b.com"));
    }
}
