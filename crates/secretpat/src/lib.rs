use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMatch {
    pub kind: String,
    pub value: String,
}

/// One credential format, ported from `.reference/internal/secretpat/secretpat.go`.
///
/// `lit` is a literal every match contains and is used as a cheap prefilter
/// before the regex is run. `re` is the exact regex from the Go source.
#[derive(Debug)]
pub struct Pattern {
    pub name: &'static str,
    pub lit: &'static str,
    pub re: Regex,
}

fn compiled_patterns() -> &'static [Pattern] {
    static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();
    PATTERNS
        .get_or_init(|| {
            vec![
                Pattern {
                    name: "AWS_ACCESS_KEY",
                    lit: "AKIA",
                    re: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").expect("AWS_ACCESS_KEY regex"),
                },
                Pattern {
                    name: "GITHUB_TOKEN",
                    lit: "ghp_",
                    re: Regex::new(r"\bghp_[A-Za-z0-9]{36}\b").expect("GITHUB_TOKEN regex"),
                },
                Pattern {
                    name: "GITHUB_FINE_GRAINED_TOKEN",
                    lit: "github_pat_",
                    re: Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")
                        .expect("GITHUB_FINE_GRAINED_TOKEN regex"),
                },
                Pattern {
                    name: "SLACK_TOKEN",
                    lit: "xox",
                    re: Regex::new(r"\bxox[bpars]-[A-Za-z0-9-]{10,}\b").expect("SLACK_TOKEN regex"),
                },
                Pattern {
                    name: "ANTHROPIC_API_KEY",
                    lit: "sk-ant-",
                    re: Regex::new(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")
                        .expect("ANTHROPIC_API_KEY regex"),
                },
                Pattern {
                    name: "OPENAI_API_KEY",
                    lit: "sk-",
                    re: Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}\b").expect("OPENAI_API_KEY regex"),
                },
                Pattern {
                    name: "GOOGLE_API_KEY",
                    lit: "AIza",
                    re: Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").expect("GOOGLE_API_KEY regex"),
                },
                Pattern {
                    name: "ALIBABA_ACCESS_KEY",
                    lit: "LTAI",
                    re: Regex::new(r"\bLTAI[0-9A-Za-z]{12,20}\b")
                        .expect("ALIBABA_ACCESS_KEY regex"),
                },
                Pattern {
                    name: "TENCENT_SECRET_ID",
                    lit: "AKID",
                    re: Regex::new(r"\bAKID[0-9A-Za-z]{32}\b").expect("TENCENT_SECRET_ID regex"),
                },
                Pattern {
                    name: "PRIVATE_KEY_BLOCK",
                    lit: "-----BEGIN ",
                    re: Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
                        .expect("PRIVATE_KEY_BLOCK regex"),
                },
                Pattern {
                    name: "JWT",
                    lit: "eyJ",
                    re: Regex::new(
                        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
                    )
                    .expect("JWT regex"),
                },
            ]
        })
        .as_slice()
}

/// The credential formats in rule order, matching the Go `Patterns` table.
///
/// The returned slice is shared and safe for concurrent use; callers must not
/// modify it.
pub fn patterns() -> &'static [Pattern] {
    compiled_patterns()
}

/// Cheap literal prefilter: does `text` contain the literal marker `lit`?
fn lit_present(text: &str, lit: &str) -> bool {
    text.contains(lit)
}

/// Cheap global prefilter: does `text` contain any pattern's literal marker?
/// If none is present, no regex can match and `find_secrets` can return early.
fn any_lit_present(text: &str, patterns: &[Pattern]) -> bool {
    patterns.iter().any(|p| lit_present(text, p.lit))
}

/// Find common secret patterns (AWS keys, GitHub tokens, JWTs, PEM blocks,
/// and the other formats in [`patterns`]).
///
/// Each pattern is only run when its literal marker is present in `text`
/// (see [`lit_present`]); a text with no marker at all short-circuits before
/// any regex runs. Matches are returned in pattern order, then in the
/// order they appear in `text`.
pub fn find_secrets(text: &str) -> Vec<SecretMatch> {
    let patterns = patterns();
    if !any_lit_present(text, patterns) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for pattern in patterns {
        if !lit_present(text, pattern.lit) {
            continue;
        }
        for m in pattern.re.find_iter(text) {
            out.push(SecretMatch {
                kind: pattern.name.to_string(),
                value: m.as_str().to_string(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<String> {
        find_secrets(text).iter().map(|m| m.kind.clone()).collect()
    }

    fn values(text: &str) -> Vec<String> {
        find_secrets(text).iter().map(|m| m.value.clone()).collect()
    }

    #[test]
    fn patterns_match_go_table() {
        let expected: [(&str, &str, &str); 11] = [
            ("AWS_ACCESS_KEY", "AKIA", r"\bAKIA[0-9A-Z]{16}\b"),
            ("GITHUB_TOKEN", "ghp_", r"\bghp_[A-Za-z0-9]{36}\b"),
            (
                "GITHUB_FINE_GRAINED_TOKEN",
                "github_pat_",
                r"\bgithub_pat_[A-Za-z0-9_]{22,}\b",
            ),
            ("SLACK_TOKEN", "xox", r"\bxox[bpars]-[A-Za-z0-9-]{10,}\b"),
            (
                "ANTHROPIC_API_KEY",
                "sk-ant-",
                r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
            ),
            ("OPENAI_API_KEY", "sk-", r"\bsk-[A-Za-z0-9_-]{20,}\b"),
            ("GOOGLE_API_KEY", "AIza", r"\bAIza[0-9A-Za-z_-]{35}\b"),
            ("ALIBABA_ACCESS_KEY", "LTAI", r"\bLTAI[0-9A-Za-z]{12,20}\b"),
            ("TENCENT_SECRET_ID", "AKID", r"\bAKID[0-9A-Za-z]{32}\b"),
            (
                "PRIVATE_KEY_BLOCK",
                "-----BEGIN ",
                r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
            ),
            (
                "JWT",
                "eyJ",
                r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            ),
        ];
        let actual = patterns();
        assert_eq!(actual.len(), expected.len());
        for (pattern, (name, lit, re)) in actual.iter().zip(expected.iter()) {
            assert_eq!(pattern.name, *name);
            assert_eq!(pattern.lit, *lit);
            assert_eq!(pattern.re.as_str(), *re);
        }
    }

    #[test]
    fn finds_aws_key() {
        let text = "key AKIAIOSFODNN7EXAMPLE here";
        assert_eq!(kinds(text), vec!["AWS_ACCESS_KEY".to_string()]);
        assert_eq!(values(text), ["AKIAIOSFODNN7EXAMPLE"]);
    }

    #[test]
    fn finds_github_token() {
        let token = format!("ghp_{}", "0123456789abcdefghijklmnopqrstuvwxyz");
        assert_eq!(kinds(&token), vec!["GITHUB_TOKEN".to_string()]);
        assert_eq!(values(&token), [token]);
    }

    #[test]
    fn finds_github_fine_grained_token() {
        let token = format!("github_pat_{}", "abcdefghijklmnopqrstuv");
        assert_eq!(kinds(&token), vec!["GITHUB_FINE_GRAINED_TOKEN".to_string()]);
        assert_eq!(values(&token), [token]);
    }

    #[test]
    fn finds_slack_token() {
        let token = "xoxb-1234567890abcdef";
        assert_eq!(kinds(token), vec!["SLACK_TOKEN".to_string()]);
        assert_eq!(values(token), [token]);
    }

    #[test]
    fn finds_anthropic_api_key() {
        let key = format!("sk-ant-{}", "a".repeat(20));
        assert!(kinds(&key).contains(&"ANTHROPIC_API_KEY".to_string()));
        assert!(values(&key).contains(&key));
    }

    #[test]
    fn finds_openai_api_key() {
        let key = format!("sk-{}", "a".repeat(20));
        assert_eq!(kinds(&key), vec!["OPENAI_API_KEY".to_string()]);
        assert_eq!(values(&key), [key]);
    }

    #[test]
    fn finds_google_api_key() {
        let key = format!("AIza{}", "x".repeat(35));
        assert_eq!(kinds(&key), vec!["GOOGLE_API_KEY".to_string()]);
        assert_eq!(values(&key), [key]);
    }

    #[test]
    fn finds_alibaba_access_key() {
        let key = "LTAIabcdefghijkl";
        assert_eq!(kinds(key), vec!["ALIBABA_ACCESS_KEY".to_string()]);
        assert_eq!(values(key), [key]);
    }

    #[test]
    fn finds_tencent_secret_id() {
        let id = format!("AKID{}", "a".repeat(32));
        assert_eq!(kinds(&id), vec!["TENCENT_SECRET_ID".to_string()]);
        assert_eq!(values(&id), [id]);
    }

    #[test]
    fn finds_private_key_block() {
        for header in [
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
        ] {
            assert_eq!(
                kinds(header),
                vec!["PRIVATE_KEY_BLOCK".to_string()],
                "{header}"
            );
            assert_eq!(values(header), [header]);
        }
    }

    #[test]
    fn finds_jwt() {
        let jwt = format!(
            "eyJ{}.{}.{}",
            "a".repeat(11),
            "b".repeat(11),
            "c".repeat(11)
        );
        assert_eq!(kinds(&jwt), vec!["JWT".to_string()]);
        assert_eq!(values(&jwt), [jwt]);
    }

    #[test]
    fn finds_multiple_in_pattern_order() {
        let jwt = format!(
            "eyJ{}.{}.{}",
            "a".repeat(11),
            "b".repeat(11),
            "c".repeat(11)
        );
        let text = format!("token {jwt} key AKIAIOSFODNN7EXAMPLE");
        // Pattern order (AWS before JWT), not position in the text.
        assert_eq!(
            kinds(&text),
            vec!["AWS_ACCESS_KEY".to_string(), "JWT".to_string()]
        );
    }

    #[test]
    fn negative_cases() {
        assert!(find_secrets("").is_empty());
        assert!(find_secrets("no secrets here at all").is_empty());
        // Literal present but body too short.
        assert!(find_secrets("AKIA").is_empty());
        assert!(find_secrets("AKIAIOSFODNN7EXAMPL").is_empty()); // 15 after AKIA
        assert!(find_secrets(&format!("ghp_{}", "a".repeat(35))).is_empty());
        assert!(find_secrets(&format!("github_pat_{}", "a".repeat(21))).is_empty());
        assert!(find_secrets("xoxz-1234567890").is_empty()); // invalid xox letter
        assert!(find_secrets("xoxb-123").is_empty());
        assert!(find_secrets(&format!("sk-{}", "a".repeat(19))).is_empty());
        assert!(find_secrets(&format!("AIza{}", "x".repeat(34))).is_empty());
        assert!(find_secrets("LTAIabcdefghijk").is_empty()); // 11 after LTAI
        assert!(find_secrets(&format!("AKID{}", "a".repeat(31))).is_empty());
        assert!(find_secrets("-----BEGIN FOO-----").is_empty());
        assert!(find_secrets("-----BEGIN PRIVATE KEY").is_empty());
        assert!(
            find_secrets(&format!("eyJ{}.short.{}", "a".repeat(11), "c".repeat(11))).is_empty()
        );
    }

    #[test]
    fn prefilter_helpers() {
        assert!(lit_present("hello AKIA world", "AKIA"));
        assert!(!lit_present("hello AKI world", "AKIA"));
        assert!(!lit_present("", "AKIA"));
        assert!(any_lit_present("xoxb-1234567890", patterns()));
        assert!(!any_lit_present("nothing to see", patterns()));
        assert!(!any_lit_present("", patterns()));
    }

    #[test]
    fn prefilter_skips_regex_when_lit_absent() {
        // No literal marker at all: no match, even for long alnum runs.
        assert!(find_secrets(&"a".repeat(100)).is_empty());
        // Literal present but regex fails: still no match (prefilter is a
        // necessary, not sufficient, condition).
        assert!(find_secrets("AKIA short").is_empty());
        assert!(find_secrets("-----BEGIN ").is_empty());
    }
}
