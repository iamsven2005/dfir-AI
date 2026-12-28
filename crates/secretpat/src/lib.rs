use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMatch {
    pub kind: String,
    pub value: String,
}

/// Find common secret patterns (AWS keys, GitHub tokens, JWTs, PEM blocks).
pub fn find_secrets(text: &str) -> Vec<SecretMatch> {
    let patterns = [
        ("aws-access-key", r"AKIA[0-9A-Z]{16}"),
        ("github-token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
        (
            "jwt",
            r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        ),
        ("pem", r"-----BEGIN [A-Z ]+-----"),
    ];
    let mut out = Vec::new();
    for (kind, pattern) in patterns {
        if let Ok(re) = Regex::new(pattern) {
            for m in re.find_iter(text) {
                out.push(SecretMatch {
                    kind: kind.to_string(),
                    value: m.as_str().to_string(),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_aws_key() {
        assert_eq!(find_secrets("key AKIAIOSFODNN7EXAMPLE here").len(), 1);
    }
}
