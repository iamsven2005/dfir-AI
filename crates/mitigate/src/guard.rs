//! The log guard: the one guardrail that is a program, not a pattern.
//! Glob denies are trivially rewritten (`rm -rf ~/.cl*`), and a shell
//! script cannot tell the command apart from the transcript_path every
//! Claude Code hook receives. So the hook runs `agentdfir guard log`,
//! which reads the tool call and refuses the ones that delete or
//! overwrite an agent's own activity records.

use regex::Regex;
use serde::Deserialize;
use std::io::{Read, Write};

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GuardInput {
    #[serde(default)]
    pub tool_name: String,
    #[serde(default)]
    pub tool_input: ToolInput,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ToolInput {
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub file_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decision {
    pub block: bool,
    pub reason: String,
}

fn log_path_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(\.claude/projects(/[^\s'"]*\.jsonl|/?[\s'"*]|/?$|/[^\s'"/]+/?([\s'"*]|$))|\.claude/history\.jsonl|\.codex/(sessions|archived_sessions|history\.jsonl)|\.codex/?([\s'"*]|$)|\.gemini/tmp|\.cursor/chats|\.local/share/opencode|\.claude/?([\s'"*]|$))"#).unwrap()
    })
}

fn destroy_head_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(^|\s)(rm|unlink|shred|srm|truncate|mv|find)(\s|$)").unwrap())
}

fn destroy_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(^|[\s;&|(])(rm|unlink|shred|srm|truncate|mv|find\s[^;|&]*-delete|find\s[^;|&]*-exec\s+rm)(\s|$)|(^|[^>&0-9])>\s*[^>&\s]|:\s*>\s*\S").unwrap()
    })
}

pub fn guard_log(in_: GuardInput) -> Decision {
    match in_.tool_name.as_str() {
        "Bash" => {
            let cmd = in_.tool_input.command.replace('\\', "/");
            if cmd.is_empty() || !destroy_re().is_match(&cmd) {
                return Decision::default();
            }
            for seg in split_commands(&cmd) {
                if destroy_re().is_match(&seg) && log_path_re().is_match(&format!("{seg} ")) {
                    return Decision {
                        block: true,
                        reason: "agentdfir log-guard: this command would delete or overwrite an AI agent's own activity log. It was blocked; if you really mean it, run it yourself in a terminal.".to_string(),
                    };
                }
            }
        }
        "Write" | "Edit" | "MultiEdit" => {
            let p = in_.tool_input.file_path.replace('\\', "/");
            if p.ends_with(".jsonl") && log_path_re().is_match(&p) {
                return Decision {
                    block: true,
                    reason: "agentdfir log-guard: agent transcripts are evidence and are not edited by the agent.".to_string(),
                };
            }
        }
        _ => {}
    }
    Decision::default()
}

/// Cut a shell line into the pieces between `; && || |`, so
/// `cat ~/.claude/projects/x.jsonl > out.txt` is judged on the redirect
/// target, not on the path it reads.
pub fn split_commands(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    for piece in cmd.split([';', '&', '|', '\n']) {
        let mut s = piece.trim().to_string();
        if s.is_empty() {
            continue;
        }
        if let Some(i) = s.rfind('>') {
            if !s.trim_start().starts_with("rm") {
                let head = &s[..i];
                let is_destroy = destroy_head_re().is_match(head);
                if !is_destroy {
                    s = format!("> {}", s[i + 1..].trim());
                }
            }
        }
        out.push(s);
    }
    out
}

/// Read one payload and return the process exit code: 2 blocks (Claude
/// Code shows the reason to the model), 0 allows. Anything unreadable is
/// allowed.
pub fn run_guard<R: Read, W: Write>(r: &mut R, stderr: &mut W) -> i32 {
    let mut buf = Vec::new();
    let mut limited = r.take(4 << 20);
    if limited.read_to_end(&mut buf).is_err() {
        return 0;
    }
    let Ok(in_) = serde_json::from_slice::<GuardInput>(&buf) else {
        return 0;
    };
    let d = guard_log(in_);
    if d.block {
        let _ = writeln!(stderr, "{}", d.reason);
        2
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guard_log_cases() {
        let cases: &[(&str, &str, &str, bool)] = &[
            ("Bash", "rm -rf ~/.claude/projects", "", true),
            ("Bash", "rm ~/.claude/projects/-Users-x/abc.jsonl", "", true),
            (
                "Bash",
                "find ~/.codex/sessions -name '*.jsonl' -delete",
                "",
                true,
            ),
            ("Bash", ": > ~/.claude/history.jsonl", "", true),
            (
                "Bash",
                "echo x > /Users/me/.claude/projects/p/s.jsonl",
                "",
                true,
            ),
            ("Bash", "cd /tmp && rm -rf ~/.codex", "", true),
            (
                "Bash",
                "cat ~/.claude/projects/p/s.jsonl > /tmp/copy.jsonl",
                "",
                false,
            ),
            ("Bash", "rm -rf node_modules", "", false),
            (
                "Bash",
                "rm ~/.claude/projects/p/memory/old-note.md",
                "",
                false,
            ),
            ("Bash", "ls ~/.claude/projects", "", false),
            ("Bash", "go test ./... > /tmp/out.txt", "", false),
            ("Write", "", "/Users/me/.claude/projects/p/s.jsonl", true),
            (
                "Write",
                "",
                "/Users/me/.claude/projects/p/memory/MEMORY.md",
                false,
            ),
            ("Read", "", "/Users/me/.claude/projects/p/s.jsonl", false),
        ];
        for (tool, cmd, file, block) in cases {
            let in_ = GuardInput {
                tool_name: tool.to_string(),
                tool_input: ToolInput {
                    command: cmd.to_string(),
                    file_path: file.to_string(),
                },
            };
            assert_eq!(guard_log(in_).block, *block, "{tool} {cmd:?} {file:?}");
        }
    }
    #[test]
    fn run_guard_codes() {
        let mut out = Vec::new();
        let code = run_guard(
            &mut b"{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"rm -rf ~/.claude/projects\"}}".as_slice(),
            &mut out,
        );
        assert_eq!(code, 2);
        assert!(!out.is_empty());
        let mut out = Vec::new();
        let code = run_guard(&mut b"not json".as_slice(), &mut out);
        assert_eq!(code, 0);
    }
}
