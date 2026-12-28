pub const VERSION: &str = "0.1.0";
pub const ADFIR_FORMAT: &str = "rust-0.1";

pub fn version_string() -> String {
    format!("agentdfir {VERSION} (adfir format {ADFIR_FORMAT})")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_string_contains_version() {
        assert!(version_string().contains(VERSION));
    }
}
