/// Gentle mode: prefer human-readable summaries over raw dumps.
pub fn summarize(findings: &[String]) -> String {
    if findings.is_empty() {
        return "No findings.".into();
    }
    format!("{} finding(s): {}", findings.len(), findings.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn summarizes() {
        assert!(summarize(&["a".into()]).contains("1 finding"));
    }
}
