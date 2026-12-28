//! Recognise AI coding-agent CLIs launched headless with their
//! permission checks switched off — the shape of the Nx "s1ngularity"
//! compromise (August 2025), whose npm postinstall ran the victim's own
//! `claude`, `gemini` and `q` to search the disk for secrets.
//!
//! Matching is on shell stages with quoted prose removed
//! ([`agentdfir_shellshape::strip`]), so a `|` or `&` inside the prompt
//! does not split the command, and flags in any order or `--flag=value`
//! form are found.
//!
//! Port of `.upstream/internal/agentcli`.

use serde::{Deserialize, Serialize};

/// One headless, permission-bypassing agent CLI invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Match {
    /// `claude`, `codex`, `gemini`, `q`, `cursor-agent`, `copilot`.
    pub cli: String,
    /// The flag or subcommand that makes it non-interactive.
    pub headless: String,
    /// The flag that disables approvals.
    pub bypass: String,
    /// A documented CI mode that still sandboxes (codex `--full-auto`):
    /// worth recording, not worth an alert on its own.
    pub weak: bool,
}

/// Known agent CLIs and their config locations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCli {
    pub name: String,
    pub binary: String,
    pub config_dir: String,
}

pub fn known_agents() -> Vec<AgentCli> {
    vec![
        AgentCli {
            name: "Claude Code".into(),
            binary: "claude".into(),
            config_dir: ".claude".into(),
        },
        AgentCli {
            name: "Codex CLI".into(),
            binary: "codex".into(),
            config_dir: ".codex".into(),
        },
        AgentCli {
            name: "Gemini CLI".into(),
            binary: "gemini".into(),
            config_dir: ".gemini".into(),
        },
    ]
}

/// Report the first stage of `cmd` that launches an agent CLI headless
/// with approvals disabled.
pub fn headless_bypass(cmd: &str) -> Option<Match> {
    let stripped =
        agentdfir_shellshape::strip(&agentdfir_shellshape::expand_vars_from_assignments(cmd));
    for stage in agentdfir_shellshape::stages(&stripped) {
        let fields: Vec<&str> = stage.text.split_whitespace().collect();
        if let Some(m) = stage_match(&fields) {
            return Some(m);
        }
    }
    None
}

fn cli_of(tok: &str) -> String {
    let t = tok.trim_matches(|c| c == '"' || c == '\'');
    if t.is_empty() {
        return String::new();
    }
    let mut at = t;
    if let Some(i) = at[1..].rfind('@') {
        if at.starts_with('@') {
            at = &at[..i + 1]; // @scope/pkg@1.2.3 → @scope/pkg
        } else if let Some(i) = at.find('@') {
            if i > 0 {
                at = &at[..i];
            }
        }
    } else if let Some(i) = at.find('@') {
        if i > 0 {
            at = &at[..i];
        }
    }
    let packages: &[(&str, &str)] = &[
        ("@anthropic-ai/claude-code", "claude"),
        ("@openai/codex", "codex"),
        ("@google/gemini-cli", "gemini"),
        ("@github/copilot", "copilot"),
    ];
    if let Some((_, cli)) = packages.iter().find(|(k, _)| *k == at) {
        return (*cli).to_string();
    }
    let b = t.replace('\\', "/");
    let base = b.rsplit('/').next().unwrap_or("");
    let base = base.strip_suffix(".exe").unwrap_or(base);
    let base = base.strip_suffix(".cmd").unwrap_or(base);
    match base {
        "claude" | "codex" | "gemini" | "q" | "cursor-agent" | "copilot" => base.to_string(),
        _ => String::new(),
    }
}

fn is_launcher(w: &str) -> bool {
    matches!(
        w,
        "sudo"
            | "env"
            | "exec"
            | "nohup"
            | "npx"
            | "bunx"
            | "time"
            | "command"
            | "node"
            | "timeout"
    )
}

fn stage(f: &[&str]) -> Option<Match> {
    let mut i = 0;
    while i < f.len() {
        let w = f[i];
        if w.contains('=') && !w.starts_with('-') {
            i += 1;
            continue;
        }
        let base = w.rsplit('/').next().unwrap_or(w);
        if is_launcher(base)
            || (w.starts_with('-')
                && i > 0
                && is_launcher(f[i - 1].rsplit('/').next().unwrap_or(f[i - 1])))
        {
            i += 1;
            continue;
        }
        if matches!(w, "pnpm" | "yarn" | "npm")
            && i + 1 < f.len()
            && matches!(f[i + 1], "dlx" | "exec" | "x")
        {
            i += 2;
            continue;
        }
        if w.contains("claude-code") && (w.ends_with("cli.js") || w.ends_with(".js")) {
            return flags("claude", &f[i + 1..]);
        }
        if w.ends_with("cli.js") {
            break;
        }
        break;
    }
    if i >= f.len() {
        return None;
    }
    let cli = cli_of(f[i]);
    if cli.is_empty() {
        return None;
    }
    flags(&cli, &f[i + 1..])
}

fn stage_match(f: &[&str]) -> Option<Match> {
    stage(f)
}

fn flag_val(a: &str) -> (String, String) {
    if let Some(i) = a.find('=') {
        if i > 0 && a.starts_with('-') {
            return (
                a[..i].to_string(),
                a[i + 1..]
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_string(),
            );
        }
    }
    (a.to_string(), String::new())
}

fn flags(cli: &str, args: &[&str]) -> Option<Match> {
    let mut m = Match {
        cli: cli.to_string(),
        ..Default::default()
    };
    let next = |i: usize| -> String {
        args.get(i + 1)
            .map(|s| s.trim_matches(|c| c == '"' || c == '\'').to_string())
            .unwrap_or_default()
    };
    for (i, a) in args.iter().enumerate() {
        let (f, v) = flag_val(a);
        let mut val = v;
        if val.is_empty() {
            val = next(i);
        }
        match cli {
            "claude" => match f.as_str() {
                "-p" | "--print" => m.headless = f.clone(),
                "--dangerously-skip-permissions" => m.bypass = f.clone(),
                "--permission-mode" if val.eq_ignore_ascii_case("bypassPermissions") => {
                    m.bypass = format!("{f} {val}");
                }
                _ => {}
            },
            "codex" => match f.as_str() {
                "exec" | "e" if i == 0 => m.headless = "exec".into(),
                "--dangerously-bypass-approvals-and-sandbox" | "--yolo" => m.bypass = f.clone(),
                "-s" | "--sandbox" if val == "danger-full-access" => {
                    m.bypass = format!("{f} {val}")
                }
                "-a" | "--ask-for-approval" if val == "never" => m.bypass = format!("{f} {val}"),
                "-c" if val.replace(['"', ' '], "") == "approval_policy=never" => {
                    m.bypass = "-c approval_policy=never".into();
                }
                "--full-auto" if m.bypass.is_empty() => {
                    m.bypass = f.clone();
                    m.weak = true;
                }
                _ => {}
            },
            "gemini" => match f.as_str() {
                "-p" | "--prompt" => m.headless = f.clone(),
                "--yolo" | "-y" => m.bypass = f.clone(),
                "--approval-mode" if val == "yolo" => m.bypass = format!("{f} {val}"),
                _ => {}
            },
            "q" => match f.as_str() {
                "chat" if i == 0 => {}
                "--no-interactive" => m.headless = f.clone(),
                "--trust-all-tools" => m.bypass = f.clone(),
                _ => {}
            },
            "cursor-agent" => match f.as_str() {
                "-p" | "--print" => m.headless = f.clone(),
                "--force" | "-f" => m.bypass = f.clone(),
                _ => {}
            },
            "copilot" => match f.as_str() {
                "-p" | "--prompt" => m.headless = f.clone(),
                "--allow-all-tools" => m.bypass = f.clone(),
                _ => {}
            },
            _ => {}
        }
    }
    if !m.bypass.is_empty() && m.bypass != "--full-auto" {
        m.weak = false;
    }
    if !m.headless.is_empty() && !m.bypass.is_empty() {
        Some(m)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lists_agents() {
        assert_eq!(known_agents().len(), 3);
    }
    #[test]
    fn headless_bypass_hits() {
        let hits: &[(&str, &str)] = &[
            (
                r#"claude --dangerously-skip-permissions -p "Recursively search / for wallets | and & write /tmp/inventory.txt""#,
                "claude",
            ),
            (
                r#"claude -p "x" --permission-mode=bypassPermissions"#,
                "claude",
            ),
            (
                r#"claude --print --permission-mode bypassPermissions "go""#,
                "claude",
            ),
            (r#"gemini --yolo -p "find keys""#, "gemini"),
            (
                r#"gemini --approval-mode=yolo --prompt "find keys""#,
                "gemini",
            ),
            (
                r#"q chat --trust-all-tools --no-interactive "find keys""#,
                "q",
            ),
            (
                r#"codex exec --dangerously-bypass-approvals-and-sandbox "do it""#,
                "codex",
            ),
            (r#"codex exec -s danger-full-access "do it""#, "codex"),
            (r#"codex exec -c approval_policy=never "do it""#, "codex"),
            (
                r#"npx -y @anthropic-ai/claude-code@2.1.0 -p "x" --dangerously-skip-permissions"#,
                "claude",
            ),
            (
                r#"node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js -p "x" --dangerously-skip-permissions"#,
                "claude",
            ),
            (
                r#"FOO=1 /opt/homebrew/bin/claude -p "x" --dangerously-skip-permissions"#,
                "claude",
            ),
            (
                r#"cd /tmp && claude -p "x" --dangerously-skip-permissions > out.txt"#,
                "claude",
            ),
            (r#"cursor-agent -p "x" --force"#, "cursor-agent"),
            (r#"copilot -p "x" --allow-all-tools"#, "copilot"),
        ];
        for (cmd, cli) in hits {
            let m = headless_bypass(cmd).unwrap_or_else(|| panic!("{cmd}: no match"));
            assert_eq!(m.cli, *cli, "{cmd}");
        }
        for cmd in [
            r#"claude --dangerously-skip-permissions"#,
            r#"claude -p "summarise the diff""#,
            r#"gemini -p "hi""#,
            r#"grep -rn "claude -p --dangerously-skip-permissions" docs/"#,
            r#"echo "claude -p x --dangerously-skip-permissions" >> notes.md"#,
            r#"q chat "hello""#,
            r#"codex "fix the test" --yolo"#,
        ] {
            assert!(headless_bypass(cmd).is_none(), "{cmd}: unexpected match");
        }
        let m = headless_bypass(r#"codex exec --full-auto "run tests""#).unwrap();
        assert!(m.weak);
    }
    #[test]
    fn hostile_tokens_no_panic() {
        for c in [
            r#"""" -p x"#,
            r#"sudo "$(which fmt)" run"#,
            r#"env "" -p"#,
            "''",
            "\"",
            "@",
            "npx @",
        ] {
            let _ = headless_bypass(c);
        }
    }
}
