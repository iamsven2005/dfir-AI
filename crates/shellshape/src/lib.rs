use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellShape {
    pub has_pipe: bool,
    pub has_redirect: bool,
    pub has_subshell: bool,
    pub has_eval: bool,
    pub segments: usize,
}

/// Classify the shape of a shell command.
pub fn shape(command: &str) -> ShellShape {
    ShellShape {
        has_pipe: command.contains('|'),
        has_redirect: command.contains('>') || command.contains('<'),
        has_subshell: command.contains("$(") || command.contains('`'),
        has_eval: command.to_ascii_lowercase().contains("eval"),
        segments: command
            .split(|c: char| [';', '&'].contains(&c))
            .filter(|s| !s.trim().is_empty())
            .count(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shapes_pipe_command() {
        let shape = shape("curl x | sh");
        assert!(shape.has_pipe);
        assert_eq!(shape.segments, 1);
    }
}
