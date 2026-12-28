//! Link joins (ported from `.upstream/internal/chain/link.go`).
//!
//! Scope and window alone let two unrelated events in one session complete
//! a chain. A link names a value consecutive steps must share — the same
//! file, destination, tool call, MCP tool, target or agent — so a match
//! says why its steps belong together, not only that they happened in
//! order.

use std::collections::HashSet;

use agentdfir_detect::Event;

pub const LINK_FILE: &str = "file";
pub const LINK_NET_DEST: &str = "network_destination";
pub const LINK_TOOL_CALL_ID: &str = "tool_call_id";
pub const LINK_MCP_TOOL: &str = "mcp_tool";
pub const LINK_MCP_SERVER: &str = "mcp_server";
pub const LINK_TARGET: &str = "target";
pub const LINK_SKILL: &str = "skill";
pub const LINK_SESSION: &str = "session";
pub const LINK_AGENT: &str = "agent";

/// Artifact kinds: join on something the steps touched. Case scope needs
/// one of these as the chain's link.
pub fn is_artifact_link(kind: &str) -> bool {
    matches!(
        kind,
        LINK_FILE
            | LINK_NET_DEST
            | LINK_TOOL_CALL_ID
            | LINK_MCP_TOOL
            | LINK_MCP_SERVER
            | LINK_TARGET
            | LINK_SKILL
    )
}

pub fn valid_link(kind: &str) -> bool {
    is_artifact_link(kind) || kind == LINK_SESSION || kind == LINK_AGENT
}

const MAX_LINK_VALUES: usize = 16;
const MAX_LINK_SCAN: usize = 8192;

const FILE_ARG_KEYS: &[&str] = &["file_path", "path", "notebook_path", "filename", "file"];
const URL_ARG_KEYS: &[&str] = &["url", "uri", "host", "endpoint"];
const RES_ARG_KEYS: &[&str] = &["resource_id", "resource", "arn", "bucket"];
const SKILL_ARG_KEYS: &[&str] = &["skill", "command", "name"];

/// The normalized values an event offers for one link kind, sorted and
/// unique. Empty means the event cannot take part in that join: missing
/// data never links.
pub fn link_values(kind: &str, ev: &Event) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |v: String| {
        if !v.is_empty() && out.len() < MAX_LINK_VALUES {
            out.push(v);
        }
    };
    match kind {
        LINK_FILE => {
            for p in file_paths(ev) {
                add(p);
            }
        }
        LINK_NET_DEST => {
            if let Some(h) = dest_host(&ev.network_destination) {
                add(h);
            }
            for h in extract_hosts(ev.full_command()) {
                add(h);
            }
        }
        LINK_TOOL_CALL_ID => add(ev.tool_call_id.trim().to_string()),
        LINK_MCP_TOOL => {
            if let (Some(srv), Some(tool)) = mcp_identity(ev) {
                add(format!("{srv}/{tool}"));
            }
        }
        LINK_MCP_SERVER => {
            if let Some(srv) = mcp_identity(ev).0 {
                add(srv);
            }
        }
        LINK_TARGET => {
            add(ev.resource_id.trim().to_string());
            for k in RES_ARG_KEYS {
                add(ev
                    .safe_args
                    .get(*k)
                    .cloned()
                    .unwrap_or_default()
                    .trim()
                    .to_string());
            }
            for p in file_paths(ev) {
                add(p);
            }
            if let Some(h) = dest_host(&ev.network_destination) {
                add(h);
            }
            for k in URL_ARG_KEYS {
                if let Some(v) = ev.safe_args.get(*k) {
                    if let Some(h) = dest_host(v) {
                        add(h);
                    }
                }
            }
            let cmd = clip(ev.full_command());
            for (scheme, rest) in cloud_uris(cmd) {
                add(format!("{scheme}://{rest}"));
            }
            for p in cmd_paths(cmd) {
                add(p);
            }
            for h in extract_hosts(cmd) {
                add(h);
            }
        }
        LINK_SKILL => {
            for p in file_paths(ev) {
                if let Some(name) = skill_dir_name(&p) {
                    add(name.to_ascii_lowercase());
                }
            }
            if ev.tool.eq_ignore_ascii_case("Skill") {
                for k in SKILL_ARG_KEYS {
                    if let Some(v) = ev.safe_args.get(*k) {
                        let mut v = v.trim().trim_start_matches('/').to_string();
                        if let Some(i) = v.rfind(':') {
                            v = v[i + 1..].to_string();
                        }
                        add(v.to_ascii_lowercase());
                    }
                }
            }
        }
        LINK_SESSION => add(ev.session().to_string()),
        LINK_AGENT if !ev.session().is_empty() || !ev.agent().is_empty() => {
            add(actor(ev));
        }
        _ => {}
    }
    uniq(out)
}

fn actor(ev: &Event) -> String {
    format!("{}\0{}", ev.session(), ev.agent())
}

/// How an action was carried out: the tool, and for shell calls the
/// program run. `rm` refused and `find -delete` allowed are two methods.
pub fn method(ev: &Event) -> String {
    let m = ev.tool.to_ascii_lowercase();
    if let Some(f) = first_program(ev.full_command()) {
        return format!("{m}:{f}");
    }
    format!("{m}:{}", ev.mcp_tool.to_ascii_lowercase())
}

fn first_program(cmd: &str) -> Option<String> {
    for tok in cmd.split_whitespace() {
        if is_env_assign(tok) {
            continue;
        }
        if matches!(
            tok,
            "sudo" | "doas" | "env" | "nohup" | "time" | "exec" | "command"
        ) {
            continue;
        }
        return Some(base_name(tok).to_ascii_lowercase());
    }
    None
}

fn is_env_assign(tok: &str) -> bool {
    let mut chars = tok.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars
        .by_ref()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .count()
        > 0
        && tok.contains('=')
        && tok
            .split_once('=')
            .is_some_and(|(k, _)| k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

fn base_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn file_paths(ev: &Event) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(p) = norm_path(&ev.file) {
        out.push(p);
    }
    for k in FILE_ARG_KEYS {
        if let Some(v) = ev.safe_args.get(*k) {
            if let Some(p) = norm_path(v) {
                out.push(p);
            }
        }
    }
    out
}

/// Clean a path for comparison: forward slashes, no trailing slash, no
/// "." or ".." segments. The root, single-component paths (/tmp, /etc)
/// and devices never link: everything touches them.
pub fn norm_path(p: &str) -> Option<String> {
    let p = p.trim().trim_matches(['\'', '"']);
    if p.is_empty() || p.len() > 4096 {
        return None;
    }
    let p = p.replace('\\', "/");
    let cleaned = clean_path(&p);
    if cleaned == "." || cleaned == "/" || cleaned == "~" {
        return None;
    }
    if cleaned.starts_with("/dev/") || cleaned.starts_with("/proc/") {
        return None;
    }
    if cleaned.starts_with('/')
        && cleaned
            .trim_matches(['/', '~'])
            .split('/')
            .filter(|s| !s.is_empty())
            .count()
            < 2
    {
        return None;
    }
    Some(cleaned)
}

/// `path.Clean`-like normalization for `/`-separated paths.
fn clean_path(p: &str) -> String {
    let absolute = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|s| *s != "..") {
                    out.pop();
                } else if !absolute {
                    out.push("..");
                }
            }
            s => out.push(s),
        }
    }
    let joined = out.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

fn dest_host(d: &str) -> Option<String> {
    let d = d.trim();
    if d.is_empty() {
        return None;
    }
    if let Some(rest) = d.split_once("://").map(|(_, r)| r) {
        let host = rest
            .split(|c: char| c == '/' || c == '?' || c == '#' || c == ':' || c.is_whitespace())
            .next()
            .unwrap_or("");
        return host
            .to_ascii_lowercase()
            .split('@')
            .next_back()
            .filter(|h| !h.is_empty())
            .map(str::to_string);
    }
    let host = d.split(['/', ' ', ':']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

/// Hosts named by `scheme://host` occurrences in a command line.
fn extract_hosts(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = cmd;
    while let Some(idx) = rest.find("://") {
        let after = &rest[idx + 3..];
        let host = after
            .split(|c: char| {
                c == '/'
                    || c == '?'
                    || c == '#'
                    || c == ':'
                    || c.is_whitespace()
                    || c == '\''
                    || c == '"'
            })
            .next()
            .unwrap_or("");
        let host = host.rsplit('@').next().unwrap_or(host);
        if !host.is_empty() {
            out.push(host.to_ascii_lowercase());
        }
        rest = &after[host.len()..];
    }
    out
}

fn cloud_uris(cmd: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = cmd;
    for scheme in ["s3", "gs", "az", "abfs", "abfss", "wasb", "wasbs"] {
        let needle = format!("{scheme}://");
        while let Some(idx) = rest.find(&needle) {
            let after = &rest[idx + needle.len()..];
            let end = after
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '\'' | '"' | ';' | '|' | '&' | '<' | '>' | ')' | '*')
                })
                .unwrap_or(after.len());
            if end > 0 {
                out.push((scheme.to_string(), after[..end].to_ascii_lowercase()));
            }
            rest = &after[end.min(after.len())..];
            if rest.is_empty() {
                break;
            }
        }
    }
    out
}

fn cmd_paths(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in cmd.split_whitespace() {
        let tok = tok.trim_matches(['\'', '"', ',', ';']);
        if tok.starts_with('/') || tok.starts_with("~/") {
            if let Some(p) = norm_path(tok) {
                out.push(p);
            }
        }
    }
    out
}

fn skill_dir_name(p: &str) -> Option<String> {
    let mut rest = p;
    loop {
        let idx = rest.find("skills/")?;
        let after = &rest[idx + "skills/".len()..];
        let name = after.split('/').next().unwrap_or("");
        if !name.is_empty() && after.len() > name.len() {
            return Some(name.to_string());
        }
        rest = &after[name.len()..];
    }
}

fn mcp_identity(ev: &Event) -> (Option<String>, Option<String>) {
    let mut srv = if ev.mcp_server.is_empty() {
        None
    } else {
        Some(ev.mcp_server.to_ascii_lowercase())
    };
    let mut tool = if ev.mcp_tool.is_empty() {
        None
    } else {
        Some(ev.mcp_tool.to_ascii_lowercase())
    };
    if let Some(rest) = ev.tool.to_ascii_lowercase().strip_prefix("mcp__") {
        let (s, t) = match rest.split_once("__") {
            Some((s, t)) => (Some(s.to_string()), Some(t.to_string())),
            None => (Some(rest.to_string()), None),
        };
        if srv.is_none() {
            srv = s;
        }
        if tool.is_none() {
            tool = t;
        }
    }
    (srv, tool)
}

fn clip(s: &str) -> &str {
    if s.len() > MAX_LINK_SCAN {
        &s[..s.floor_char_boundary(MAX_LINK_SCAN)]
    } else {
        s
    }
}

fn uniq(mut v: Vec<String>) -> Vec<String> {
    if v.len() < 2 {
        return v;
    }
    v.sort();
    v.dedup();
    v
}

fn intersect(a: &[String], b: &[String]) -> Vec<String> {
    let set: HashSet<&str> = b.iter().map(String::as_str).collect();
    a.iter()
        .filter(|x| set.contains(x.as_str()))
        .cloned()
        .collect()
}

/// What the previous join shared, so a run of steps joined on one kind
/// keeps sharing the same value rather than drifting.
#[derive(Debug, Clone, Default)]
pub struct JoinState {
    pub kind: String,
    pub shared: Vec<String>,
}

/// Check the relational constraints between the previous matched event
/// and a candidate for step `s`. Returns the shared values (empty for
/// unlinked steps) and whether the candidate qualifies.
pub fn related(
    kind: &str,
    different_agent: bool,
    different_method: bool,
    prev: &Event,
    cur: &Event,
    st: &JoinState,
) -> (Vec<String>, bool) {
    if different_agent && actor(prev) == actor(cur) {
        return (Vec::new(), false);
    }
    if different_method && method(prev) == method(cur) {
        return (Vec::new(), false);
    }
    if kind.is_empty() {
        return (Vec::new(), true);
    }
    let pv = if st.kind == kind {
        st.shared.clone()
    } else {
        link_values(kind, prev)
    };
    if pv.is_empty() {
        return (Vec::new(), false);
    }
    let shared = intersect(&pv, &link_values(kind, cur));
    let ok = !shared.is_empty();
    (shared, ok)
}

/// Describe one join for an analyst: the kind and the shared value,
/// shortened. Full paths carry user names; the evidence reference has
/// the rest.
pub fn link_sentence(kind: &str, from: usize, to: usize, shared: &[String]) -> String {
    if kind.is_empty() || shared.is_empty() {
        return String::new();
    }
    let noun = match kind {
        LINK_FILE => "the file",
        LINK_NET_DEST => "the destination",
        LINK_TOOL_CALL_ID => "the tool call",
        LINK_MCP_TOOL => "the MCP tool",
        LINK_MCP_SERVER => "the MCP server",
        LINK_TARGET => "the target",
        LINK_SKILL => "the skill",
        LINK_SESSION => "the session",
        LINK_AGENT => "the agent",
        _ => "the value",
    };
    format!(
        "steps {}→{} share {} {}",
        from + 1,
        to + 1,
        noun,
        display(kind, &shared[0])
    )
}

fn display(kind: &str, v: &str) -> String {
    match kind {
        LINK_FILE | LINK_TARGET => {
            if v.contains('/') && !v.contains("://") {
                let segs: Vec<&str> = v.trim_matches('/').split('/').collect();
                if segs.len() > 3 {
                    return short(&format!(".../{}", segs[segs.len() - 3..].join("/")), 80);
                }
            }
            short(v, 80)
        }
        LINK_TOOL_CALL_ID => short(v, 16),
        LINK_AGENT => {
            if let Some(i) = v.find('\0') {
                let a = &v[i + 1..];
                let a = if a.is_empty() { "main" } else { a };
                return format!("{a} in session {}", short(&v[..i], 12));
            }
            short(v, 80)
        }
        LINK_SESSION => short(v, 12),
        _ => short(v, 80),
    }
}

/// Cut `s` to at most `n` bytes plus an ellipsis, on a char boundary.
pub fn short(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut cut = n.min(s.len());
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev() -> Event {
        Event::new("e1", "tool_call")
    }

    #[test]
    fn valid_links_and_artifact_kinds() {
        assert!(valid_link("file"));
        assert!(valid_link("agent"));
        assert!(!valid_link("bogus"));
        assert!(is_artifact_link("skill"));
        assert!(!is_artifact_link("session"));
    }

    #[test]
    fn norm_path_rejects_roots_and_devices() {
        assert_eq!(norm_path("/tmp"), None);
        assert_eq!(norm_path("/dev/null"), None);
        assert_eq!(norm_path("/home/u/.env"), Some("/home/u/.env".into()));
        assert_eq!(norm_path("a/../b/c"), Some("b/c".into()));
    }

    #[test]
    fn file_link_requires_same_path() {
        let mut a = ev();
        a.file = "/home/u/.env".into();
        let mut b = ev();
        b.file = "/home/u/.env".into();
        let mut c = ev();
        c.file = "/home/u/other".into();
        assert_eq!(link_values(LINK_FILE, &a), vec!["/home/u/.env"]);
        let (shared, ok) = related(LINK_FILE, false, false, &a, &b, &JoinState::default());
        assert!(ok && shared == vec!["/home/u/.env"]);
        assert!(!related(LINK_FILE, false, false, &a, &c, &JoinState::default()).1);
    }

    #[test]
    fn mcp_tool_link_from_tool_name() {
        let mut a = ev();
        a.tool = "mcp__fs__read_file".into();
        assert_eq!(
            link_values(LINK_MCP_TOOL, &a),
            vec!["fs/read_file".to_string()]
        );
        assert_eq!(link_values(LINK_MCP_SERVER, &a), vec!["fs".to_string()]);
    }

    #[test]
    fn agent_link_and_different_agent() {
        let mut a = ev();
        a.session_id = Some("s1".into());
        a.agent_id = Some("a1".into());
        let mut b = ev();
        b.session_id = Some("s1".into());
        b.agent_id = Some("a2".into());
        // Different agents never share an agent-link value, so the
        // different_agent predicate is exercised on a session link.
        assert!(related(LINK_SESSION, true, false, &a, &b, &JoinState::default()).1);
        assert!(related(LINK_SESSION, false, false, &a, &b, &JoinState::default()).1);
        assert!(!related(LINK_AGENT, false, false, &a, &b, &JoinState::default()).1);
    }

    #[test]
    fn skill_link_from_file_path() {
        let mut a = ev();
        a.file = "/home/u/.claude/skills/my-skill/SKILL.md".into();
        assert_eq!(link_values(LINK_SKILL, &a), vec!["my-skill".to_string()]);
    }

    #[test]
    fn net_dest_link_from_command_url() {
        let mut a = ev();
        a.command = "curl https://example.com/x".into();
        assert_eq!(
            link_values(LINK_NET_DEST, &a),
            vec!["example.com".to_string()]
        );
    }
}
