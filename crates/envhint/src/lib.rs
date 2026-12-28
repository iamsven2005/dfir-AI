/// Hint about the current environment (home, platform, user).
pub fn hint() -> String {
    format!(
        "home={} platform={} user={}",
        std::env::var("HOME")
            .unwrap_or_else(|_| std::env::var("USERPROFILE").unwrap_or_else(|_| "?".into())),
        std::env::consts::OS,
        std::env::var("USER")
            .unwrap_or_else(|_| std::env::var("USERNAME").unwrap_or_else(|_| "?".into())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hints() {
        assert!(hint().contains("platform="));
    }
}
