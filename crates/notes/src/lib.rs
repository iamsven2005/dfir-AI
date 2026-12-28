use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseNote {
    pub author: String,
    pub text: String,
}

/// Append a case note.
pub fn add_note(author: &str, text: &str) -> CaseNote {
    CaseNote {
        author: author.to_string(),
        text: text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds_note() {
        assert_eq!(add_note("a", "n").author, "a");
    }
}
