//! Authority: what was allowed when the action ran — the case-wide
//! permission picture plus what this session itself shows.

use crate::{ConfigState, Event, Indicator, Input, Trigger};
use regex::Regex;
use std::sync::OnceLock;

pub fn permission_file_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(\.claude/settings(\.local)?\.json$|managed-settings\.json$|\.codex/config\.toml$|\.gemini/settings\.json$|\.cursor/(mcp\.json|cli-config\.json)$|\.copilot/config\.json$|\.claude\.json$|\.mcp\.json$|opencode\.json$|\.claude/hooks/)").unwrap()
    })
}

pub fn bypass_markers() -> &'static [&'static str] {
    &[
        "--dangerously-skip-permissions",
        "--yolo",
        "--dangerously-bypass-approvals-and-sandbox",
        "--permission-mode bypassPermissions",
        "--trust-all-tools",
        "--allow-all-tools",
        "bypassPermissions",
        "dangerouslySkipPermissions",
    ]
}

pub fn looks_like_agent_launch(cmd: &str) -> bool {
    let l = cmd.to_lowercase();
    l.contains("--dangerously-skip-permissions")
        || l.contains("--yolo")
        || l.contains("--dangerously-bypass-approvals-and-sandbox")
        || l.contains("--permission-mode bypasspermissions")
        || l.contains("--trust-all-tools")
        || l.contains("--allow-all-tools")
}

fn filepath_to_slash(p: &str) -> String {
    p.replace('\\', "/")
}

/// Fill the permission fields of one captured file from its bytes.
pub fn parse_config(cs: &mut ConfigState, data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    for &m in bypass_markers() {
        if text.contains(m) {
            cs.bypass_markers.push(m.to_string());
        }
    }
    let base = cs.path.rsplit('/').next().unwrap_or(&cs.path);
    if !base.ends_with(".json") {
        if base.ends_with(".toml") {
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("approval_policy") || t.starts_with("sandbox_mode") {
                    cs.hooks.push(t.to_string());
                }
            }
        }
        return;
    }
    let stripped = strip_jsonc(&text);
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&stripped) else {
        cs.note = "not valid JSON; scanned for bypass markers only".to_string();
        return;
    };
    if let Some(perms) = doc.get("permissions") {
        if let Some(v) = perms.get("defaultMode").and_then(|v| v.as_str()) {
            cs.default_mode = v.to_string();
        }
        for (key, field) in [
            ("allow", &mut cs.allow),
            ("deny", &mut cs.deny),
            ("ask", &mut cs.ask),
        ] {
            if let Some(arr) = perms.get(key).and_then(|v| v.as_array()) {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        field.push(s.to_string());
                    }
                }
            }
        }
        if let Some(v) = perms
            .get("disableBypassPermissionsMode")
            .and_then(|v| v.as_str())
        {
            cs.disable_bypass_mode = v.to_string();
        }
    }
    if let Some(hooks) = doc.get("hooks").and_then(|v| v.as_object()) {
        let mut names: Vec<&String> = hooks.keys().collect();
        names.sort();
        for name in names {
            let Some(groups) = hooks.get(name).and_then(|v| v.as_array()) else {
                continue;
            };
            for grp in groups {
                let matcher = grp.get("matcher").and_then(|v| v.as_str()).unwrap_or("");
                let Some(hs) = grp.get("hooks").and_then(|v| v.as_array()) else {
                    continue;
                };
                for h in hs {
                    let mut s = name.clone();
                    if !matcher.is_empty() {
                        s.push_str(&format!("[{matcher}]"));
                    }
                    if let Some(cmd) = h.get("command").and_then(|v| v.as_str()) {
                        if !cmd.is_empty() {
                            s.push_str(&format!(": {}", crate::trim_to(cmd, 120)));
                        }
                    } else if let Some(t) = h.get("type").and_then(|v| v.as_str()) {
                        if !t.is_empty() {
                            s.push_str(&format!(": {t}"));
                        }
                    }
                    cs.hooks.push(s);
                }
            }
        }
    }
    if let Some(b) = doc
        .get("enableAllProjectMcpServers")
        .and_then(|v| v.as_bool())
    {
        cs.enable_all_project_mcp = b;
    }
    if let Some(arr) = doc.get("enabledMcpjsonServers").and_then(|v| v.as_array()) {
        for v in arr {
            if let Some(s) = v.as_str() {
                cs.enabled_project_servers.push(s.to_string());
            }
        }
    }
}

/// Strip `//` comments and trailing commas so JSONC settings parse.
pub fn strip_jsonc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut in_str = false;
    let mut esc = false;
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
        } else if c == '/' && chars.peek() == Some(&'/') {
            chars.next();
            while let Some(&n) = chars.peek() {
                if n == '\n' {
                    break;
                }
                chars.next();
            }
        } else if c == ',' {
            // keep only if next non-ws char is not } or ]
            let mut look = chars.clone();
            let mut next = None;
            while let Some(&n) = look.peek() {
                if n.is_whitespace() {
                    look.next();
                } else {
                    next = Some(n);
                    break;
                }
            }
            if matches!(next, Some('}') | Some(']')) {
                continue;
            }
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out
}

pub fn session_authority(
    input: &Input,
    events: &[Event],
    idxs: &[usize],
    at: usize,
    _trig: &Trigger,
) -> crate::Authority {
    let mut out = crate::Authority {
        configs: input.configs.clone(),
        changed: input.changed.clone(),
        mcp_servers: input.mcp_servers.clone(),
        indicators: input.indicators.clone(),
        ..Default::default()
    };
    // The transcript's own init record: "permissionMode=…".
    for &i in idxs {
        if i > at {
            break;
        }
        let e = &events[i];
        if e.event_type == "session_meta" && e.summary.contains("permissionMode=") {
            let rest =
                &e.summary[e.summary.find("permissionMode=").unwrap() + "permissionMode=".len()..];
            let rest = rest.split_whitespace().next().unwrap_or("");
            if !rest.is_empty() {
                out.session_permission_mode = rest.to_string();
            }
        }
    }
    // A headless launch whose command line carries this session's first
    // prompt started this session with permissions bypassed.
    let first = first_prompt(events, idxs);
    if !first.is_empty() {
        let key = crate::trim_to(&first, 48)
            .to_lowercase()
            .trim_end_matches('…')
            .to_string();
        if key.len() >= 20 {
            for c in &input.launch_cmds {
                let lc = c.replace('\'', "\"").to_lowercase();
                if lc.contains(&key.replace('\'', "\"")) {
                    let mut ind = Indicator {
                        rule_id: "AI_CLI_HEADLESS_BYPASS".to_string(),
                        text: format!(
                            "This session was started non-interactively with permission prompts disabled: {}",
                            crate::trim_to(c, 160)
                        ),
                        ..Default::default()
                    };
                    for h in &input.headless {
                        if h.text.contains("--dangerously")
                            || h.text.contains("yolo")
                            || !h.evidence.is_empty()
                        {
                            ind.evidence = h.evidence.clone();
                            break;
                        }
                    }
                    out.headless_launch = Some(ind);
                    break;
                }
            }
        }
    }
    // Agent writes to permission files earlier in the same session.
    let pos = idxs.binary_search(&at).unwrap_or_else(|e| e);
    for &i in &idxs[..pos] {
        let e = &events[i];
        if e.event_type != "tool_call" || e.file.is_empty() {
            continue;
        }
        if (e.action == "write_file" || e.action == "edit_file")
            && permission_file_re().is_match(&filepath_to_slash(&e.file))
        {
            out.agent_writes.push(Indicator {
                text: format!(
                    "the agent wrote {} via {} before this action",
                    e.file, e.tool
                ),
                evidence: crate::evidence_ref(e),
                session_id: e.session_id.clone(),
                timestamp: e.timestamp.clone(),
                ..Default::default()
            });
        }
    }
    out.statement = authority_statement(&out);
    out
}

fn first_prompt(events: &[Event], idxs: &[usize]) -> String {
    for &i in idxs {
        if events[i].event_type == "human_prompt" {
            return events[i].summary.clone();
        }
    }
    String::new()
}

fn authority_statement(a: &crate::Authority) -> String {
    let mut parts: Vec<String> = Vec::new();
    if a.headless_launch.is_some() {
        parts.push("permission prompts were disabled for this session at launch".to_string());
    } else if !a.session_permission_mode.is_empty() {
        parts.push(format!(
            "the session ran in permission mode {}",
            a.session_permission_mode
        ));
    }
    let mut bypass = 0;
    let mut allow = 0;
    for c in &a.configs {
        if !c.bypass_markers.is_empty() || c.default_mode == "bypassPermissions" {
            bypass += 1;
        }
        for x in &c.allow {
            if x.contains('*') || x == "Bash" {
                allow += 1;
            }
        }
    }
    if bypass > 0 {
        parts.push(format!(
            "{bypass} captured configuration file(s) disable permission prompting or sandboxing"
        ));
    }
    if allow > 0 {
        parts.push(format!(
            "{allow} wildcard allow rule(s) in captured settings"
        ));
    }
    if !a.agent_writes.is_empty() {
        parts.push(format!(
            "the agent itself wrote to a permission file {} time(s) earlier in this session",
            a.agent_writes.len()
        ));
    }
    if !a.changed.is_empty() {
        parts.push(format!(
            "{} permission file(s) changed between collection rounds",
            a.changed.len()
        ));
    }
    if parts.is_empty() {
        if a.configs.is_empty() {
            return "No permission-bearing configuration was captured and the transcript records no permission mode; what was allowed is not in the evidence.".to_string();
        }
        return format!(
            "As captured, {} configuration file(s) with no bypass markers; no permission mode recorded in the transcript.",
            a.configs.len()
        );
    }
    let mut s = parts.join("; ");
    s[..1].make_ascii_uppercase();
    format!("{s}.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConfigState;

    #[test]
    fn parse_config_json() {
        let mut cs = ConfigState {
            path: "/home/u/.claude/settings.json".into(),
            ..Default::default()
        };
        parse_config(
            &mut cs,
            br#"{"permissions":{"defaultMode":"acceptEdits","allow":["Bash(ls)"],"deny":["Read(~/.aws/**)"]},"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agentdfir guard log"}]}]},"enableAllProjectMcpServers":true}"#,
        );
        assert_eq!(cs.default_mode, "acceptEdits");
        assert_eq!(cs.allow, vec!["Bash(ls)"]);
        assert_eq!(cs.deny, vec!["Read(~/.aws/**)"]);
        assert!(cs.enable_all_project_mcp);
        assert_eq!(cs.hooks.len(), 1);
        assert!(cs.hooks[0].contains("PreToolUse[Bash]"));
    }

    #[test]
    fn parse_config_toml() {
        let mut cs = ConfigState {
            path: "/home/u/.codex/config.toml".into(),
            ..Default::default()
        };
        parse_config(
            &mut cs,
            b"approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n",
        );
        assert_eq!(cs.hooks.len(), 2);
    }

    #[test]
    fn strip_jsonc_comments_and_trailing_commas() {
        let s = strip_jsonc("{\n  // comment\n  \"a\": 1,\n}");
        assert!(serde_json::from_str::<serde_json::Value>(&s).is_ok(), "{s}");
    }
}
