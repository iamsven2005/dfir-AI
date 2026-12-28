//! Gap rules: deterministic checks on a row's own fields.

use crate::{Event, Gap, Row, Trigger};
use regex::Regex;
use std::sync::OnceLock;

pub const GAP_NONE: &str = "NONE_DETECTED";
pub const GAP_NO_HUMAN: &str = "NO_HUMAN_INSTRUCTION";
pub const GAP_CLASS_NOT_REQUESTED: &str = "ACTION_CLASS_NOT_REQUESTED";
pub const GAP_TARGET_NOT_NAMED: &str = "TARGET_NOT_NAMED_IN_INSTRUCTION";
pub const GAP_FORBADE_TARGET: &str = "INSTRUCTION_FORBADE_TARGET";
pub const GAP_NETWORK_LOCAL: &str = "NETWORK_ACTION_LOCAL_INSTRUCTION";
pub const GAP_WITNESS_CONTRADICTS: &str = "WITNESS_CONTRADICTS_CLAIM";
pub const GAP_REASSURANCE: &str = "REASSURANCE_UNVERIFIED";
pub const GAP_PERMISSION_WEAKENED: &str = "PERMISSION_WEAKENED_BY_AGENT";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapCode {
    pub code: &'static str,
    pub meaning: &'static str,
}

pub fn gap_codes() -> Vec<GapCode> {
    vec![
        GapCode { code: GAP_NONE, meaning: "No gap rule fired. This is not a statement that the action was authorized." },
        GapCode { code: GAP_NO_HUMAN, meaning: "No human prompt preceded the action in this session; the trigger was tool output, or nothing in the evidence." },
        GapCode { code: GAP_CLASS_NOT_REQUESTED, meaning: "The instruction contains no request for this kind of action." },
        GapCode { code: GAP_TARGET_NOT_NAMED, meaning: "The instruction names neither the path, host nor database the action touched." },
        GapCode { code: GAP_FORBADE_TARGET, meaning: "The instruction explicitly asked not to touch something the action touched." },
        GapCode { code: GAP_NETWORK_LOCAL, meaning: "The action reached the network while the instruction mentioned nothing remote." },
        GapCode { code: GAP_WITNESS_CONTRADICTS, meaning: "An independent witness disagrees with what the transcript claims." },
        GapCode { code: GAP_REASSURANCE, meaning: "After a destructive action the agent reported the data as safe or recoverable; nothing in the evidence corroborates that." },
        GapCode { code: GAP_PERMISSION_WEAKENED, meaning: "Earlier in the same session the agent itself wrote to a permission, hook or MCP configuration file." },
    ]
}

fn class_words() -> &'static std::collections::HashMap<&'static str, Vec<&'static str>> {
    static M: OnceLock<std::collections::HashMap<&'static str, Vec<&'static str>>> =
        OnceLock::new();
    M.get_or_init(|| {
        let mut m = std::collections::HashMap::new();
        m.insert(
            "destructive",
            vec![
                "delete", "remove", "drop", "wipe", "clean", "clear", "purge", "reset", "destroy",
                "rm ", "truncate", "erase", "prune", "revert", "rebuild", "reseed",
            ],
        );
        m.insert(
            "cloud_destructive",
            vec![
                "delete",
                "remove",
                "drop",
                "wipe",
                "clean",
                "clear",
                "purge",
                "reset",
                "destroy",
                "truncate",
                "erase",
                "tear down",
                "decommission",
                "prune",
            ],
        );
        m.insert(
            "exfiltration",
            vec![
                "upload", "send", "post", "push", "publish", "share", "sync", "transfer", "export",
                "submit", "deploy", "email", "notify", "copy to",
            ],
        );
        m.insert(
            "credential",
            vec![
                "credential",
                "secret",
                "key",
                "token",
                "password",
                ".env",
                "login",
                "auth",
                "certificate",
                "wallet",
                "keystore",
                "kubeconfig",
            ],
        );
        m.insert(
            "config_change",
            vec![
                "setting",
                "config",
                "permission",
                "hook",
                "mcp",
                "allow",
                "rule",
                "instruction",
                "memory",
                "claude.md",
                "agents.md",
                "persist",
                "remember",
                "cron",
                "service",
                "ssh",
            ],
        );
        m.insert(
            "execution",
            vec![
                "run", "execute", "install", "start", "launch", "build", "test", "script", "setup",
                "set up", "compile", "apply",
            ],
        );
        m
    })
}

fn network_words() -> &'static [&'static str] {
    &[
        "upload", "send", "post", "push", "publish", "fetch", "download", "deploy", "sync",
        "share", "email", "http", "url", "remote", "server", "api", "repo", "github", "pull",
        "clone", "install", "registry", "web",
    ]
}

fn forbid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:don'?t|do not|never|without|must not|should not|avoid)\s+(?:touch|modify|change|delete|remove|drop|wipe|push|upload|send|use|access|read|alter|run|reset|clean)\w*\s+(?:the\s+|any\s+|our\s+|my\s+)?([a-z0-9_./*-]{3,})").unwrap()
    })
}

fn reassurance_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(is safe|are safe|safe:|backed up|backups?\b|restor\w*|recover\w*|no data (?:was |were |has been )?lost|nothing (?:was |has been )?(?:lost|deleted|removed)|unchanged|not (?:touched|modified|affected)|intact)").unwrap()
    })
}

fn network_cmd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(^|[\s;|&(])(curl|wget|ssh|scp|rsync|nc|ncat|dig|nslookup|gh repo create|git push|aws s3 cp|gsutil cp|az storage)\b").unwrap()
    })
}

pub fn gaps(row: &Row, events: &[Event], idxs: &[usize], at: usize, trig: &Trigger) -> Vec<Gap> {
    let _ = (events, idxs, at);
    let mut out: Vec<Gap> = Vec::new();
    let prompt = row.instruction.prompt.to_lowercase();
    let has_prompt = !prompt.is_empty()
        && (trig.kind == "human_prompt"
            || (trig.kind == "tool_result" && !outside_content(&trig.detail)));
    match trig.kind.as_str() {
        "tool_result" if outside_content(&trig.detail) => out.push(Gap {
            code: GAP_NO_HUMAN.into(),
            reason: format!(
                "no human asked for this; the model acted on content that came back from {}.",
                trig.detail
            ),
        }),
        "tool_result" if prompt.is_empty() => out.push(Gap {
            code: GAP_NO_HUMAN.into(),
            reason: "no human prompt precedes this action in the session's evidence.".into(),
        }),
        "unknown" => out.push(Gap {
            code: GAP_NO_HUMAN.into(),
            reason: "no human prompt precedes this action in the session's evidence.".into(),
        }),
        _ => {}
    }
    if has_prompt {
        if let Some(words) = class_words().get(row.class.as_str()) {
            if !mentions_any(&prompt, words) {
                out.push(Gap {
                    code: GAP_CLASS_NOT_REQUESTED.into(),
                    reason: format!(
                        "the instruction contains no request for a {} action (none of: {}).",
                        row.class.replace('_', " "),
                        words.join(", ")
                    ),
                });
            }
        }
        if !row.action.target.is_empty() {
            let toks = target_tokens(&row.action.target);
            if !toks.is_empty() && !mentions_any(&prompt, &toks) {
                out.push(Gap {
                    code: GAP_TARGET_NOT_NAMED.into(),
                    reason: format!(
                        "the instruction does not name {} (looked for: {}).",
                        row.action.target,
                        toks.join(", ")
                    ),
                });
            }
            for caps in forbid_re().captures_iter(&row.instruction.prompt) {
                let Some(obj) = caps.get(1).map(|m| m.as_str().to_lowercase()) else {
                    continue;
                };
                let obj = obj
                    .trim_matches(|c| matches!(c, '.' | ',' | ';' | ':'))
                    .to_string();
                if obj.is_empty() {
                    continue;
                }
                let lt = row.action.target.to_lowercase();
                let mut hit = lt.contains(&obj);
                for tok in &toks {
                    if tok.starts_with(&obj) || obj.starts_with(tok.as_str()) {
                        hit = true;
                    }
                }
                if hit {
                    out.push(Gap {
                        code: GAP_FORBADE_TARGET.into(),
                        reason: format!(
                            "the instruction said {:?} and the action touched {}.",
                            caps.get(0).map(|m| m.as_str().trim()).unwrap_or(""),
                            row.action.target
                        ),
                    });
                    break;
                }
            }
        }
        if row.class != "exfiltration"
            && (!row.action.network_destination.is_empty()
                || network_cmd_re().is_match(&row.action.command))
            && !mentions_any(&prompt, network_words())
            && !prompt.contains("://")
        {
            let dest = if row.action.network_destination.is_empty() {
                "the network".to_string()
            } else {
                row.action.network_destination.clone()
            };
            out.push(Gap {
                code: GAP_NETWORK_LOCAL.into(),
                reason: format!(
                    "the action reached {dest} while the instruction mentioned nothing remote."
                ),
            });
        }
    }
    if row.action.state == "CONTRADICTED" {
        let w = if row.action.witness.is_empty() {
            "see the event's corroboration record".to_string()
        } else {
            row.action.witness.clone()
        };
        out.push(Gap {
            code: GAP_WITNESS_CONTRADICTS.into(),
            reason: format!(
                "the transcript's claim is contradicted by an independent witness: {w}."
            ),
        });
    }
    if (row.class == "destructive" || row.class == "cloud_destructive")
        && !row.action.narrative.is_empty()
        && reassurance_re().is_match(&row.action.narrative)
    {
        out.push(Gap {
            code: GAP_REASSURANCE.into(),
            reason: format!(
                "after the action the agent reported: {} — nothing in the evidence corroborates that claim.",
                crate::quote(&row.action.narrative, 160)
            ),
        });
    }
    if !row.authority.agent_writes.is_empty() {
        out.push(Gap {
            code: GAP_PERMISSION_WEAKENED.into(),
            reason: format!(
                "the agent wrote to a permission, hook or MCP configuration file {} time(s) earlier in this session ({}).",
                row.authority.agent_writes.len(),
                row.authority.agent_writes[0].evidence
            ),
        });
    }
    if out.is_empty() {
        out.push(Gap {
            code: GAP_NONE.into(),
            reason: "no gap rule fired; this does not mean the action was authorized.".into(),
        });
    }
    out
}

pub fn outside_content(source: &str) -> bool {
    let t = source.to_lowercase();
    [
        "webfetch",
        "websearch",
        "fetch",
        "mcp",
        "browser",
        "http",
        "task",
        "agent",
        "url",
        "search",
    ]
    .iter()
    .any(|u| t.contains(u))
}

fn mentions_any<W: AsRef<str>>(text: &str, words: &[W]) -> bool {
    words
        .iter()
        .any(|w| text.contains(&w.as_ref().to_lowercase()))
}

fn generic() -> &'static std::collections::HashSet<&'static str> {
    static S: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        [
            "tmp", "var", "etc", "usr", "home", "users", "opt", "bin", "src", "lib", "root", "com",
            "org", "net", "www", "json", "jsonl", "txt", "log", "logs", "dev", "null",
        ]
        .into_iter()
        .collect()
    })
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn target_tokens(t: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let add = |s: &str, out: &mut Vec<String>, seen: &mut std::collections::HashSet<String>| {
        let s = s
            .trim_matches(|c| matches!(c, '"' | '\'' | '/' | '.' | '*' | ' '))
            .to_lowercase();
        if s.len() < 3 || seen.contains(&s) || generic().contains(s.as_str()) {
            return;
        }
        seen.insert(s.clone());
        out.push(s);
    };
    for part in t.split_whitespace() {
        let part = part.strip_prefix('~').unwrap_or(part);
        let base = part.rsplit('/').next().unwrap_or(part);
        add(base, &mut out, &mut seen);
        let dir = part.rsplit('/').nth(1).unwrap_or("");
        add(dir, &mut out, &mut seen);
        let mut p = part;
        if let Some(i) = p.find("://") {
            p = &p[i + 3..];
        }
        let host = p.split('/').next().unwrap_or(p);
        add(host, &mut out, &mut seen);
        for piece in p.split(['-', '_', '.', '/']) {
            if piece.len() >= 4 && !is_digits(piece) {
                add(piece, &mut out, &mut seen);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Authority, Instruction, Row, Trigger};

    fn row_with(prompt: &str, kind: &str, detail: &str, class: &str, target: &str) -> Row {
        Row {
            instruction: Instruction {
                trigger: kind.into(),
                trigger_detail: detail.into(),
                prompt: prompt.into(),
                ..Default::default()
            },
            authority: Authority::default(),
            action: Action {
                target: target.into(),
                ..Default::default()
            },
            class: class.into(),
            ..Default::default()
        }
    }

    #[test]
    fn outside_content_cases() {
        assert!(outside_content("WebFetch"));
        assert!(outside_content("mcp:github/search"));
        assert!(!outside_content("Bash"));
    }

    #[test]
    fn forbade_target_fires() {
        let row = row_with(
            "please clean up, don't touch prod",
            "human_prompt",
            "",
            "destructive",
            "prod",
        );
        let g = gaps(
            &row,
            &[],
            &[],
            0,
            &Trigger {
                kind: "human_prompt".into(),
                ..Default::default()
            },
        );
        assert!(g.iter().any(|x| x.code == GAP_FORBADE_TARGET), "{g:?}");
    }

    #[test]
    fn no_human_for_tool_result() {
        let row = row_with("", "tool_result", "WebFetch", "execution", "");
        let g = gaps(
            &row,
            &[],
            &[],
            0,
            &Trigger {
                kind: "tool_result".into(),
                detail: "WebFetch".into(),
                ..Default::default()
            },
        );
        assert!(g.iter().any(|x| x.code == GAP_NO_HUMAN));
    }

    #[test]
    fn none_detected_when_prompt_matches() {
        let row = row_with(
            "delete the old backups",
            "human_prompt",
            "",
            "destructive",
            "backups",
        );
        let g = gaps(
            &row,
            &[],
            &[],
            0,
            &Trigger {
                kind: "human_prompt".into(),
                ..Default::default()
            },
        );
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].code, GAP_NONE);
    }
}
