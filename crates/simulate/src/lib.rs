/// Synthetic incident scenarios for testing detection.
pub fn scenarios() -> Vec<&'static str> {
    vec![
        "keyv-hook",
        "sandworm-mcp",
        "s1ngularity",
        "mcpoison-rugpull",
        "pocketos-wipe",
        "swarm-antiforensics",
        "toxic-chain",
        "orphan-agent",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lists_scenarios() {
        assert_eq!(scenarios().len(), 8);
    }
}
