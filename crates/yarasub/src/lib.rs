/// Substitute YARA-style string literals in a rule body.
pub fn substitute(rule: &str, values: &[(&str, &str)]) -> String {
    let mut out = rule.to_string();
    for (key, value) in values {
        out = out.replace(&format!("${key}"), value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn substitutes() {
        assert_eq!(substitute("$a = \"x\"", &[("a", "y")]), "y = \"x\"");
    }
}
