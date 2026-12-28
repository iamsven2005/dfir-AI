/// True when a command opens a network connection.
pub fn is_outbound(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    lower.contains("curl")
        || lower.contains("wget")
        || lower.contains("nc ")
        || lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("/dev/tcp/")
}

/// True when a command sends data out (upload-shaped).
pub fn is_upload(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    (lower.contains("curl") || lower.contains("wget") || lower.contains("nc "))
        && (lower.contains("-d")
            || lower.contains("--data")
            || lower.contains("post")
            || lower.contains("/dev/tcp/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_outbound_and_upload() {
        assert!(is_outbound("curl https://example.com"));
        assert!(is_upload("curl -d @file https://example.com"));
        assert!(!is_upload("curl https://example.com"));
    }
}
