use serde_json::Value;

/// Extract the primary argument (path, command, or text) from tool input.
pub fn primary_arg(input: &Value) -> Option<String> {
    for key in [
        "file_path",
        "path",
        "target_file",
        "command",
        "text",
        "content",
    ] {
        if let Some(value) = input.get(key).and_then(|v| v.as_str()) {
            return Some(value.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_file_path() {
        assert_eq!(
            primary_arg(&serde_json::json!({"file_path": "a.rs"})).unwrap(),
            "a.rs"
        );
    }
}
