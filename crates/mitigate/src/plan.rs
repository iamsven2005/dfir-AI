//! Build a plan of guardrail changes, render them into each agent's own
//! permission syntax, and apply/revert through the ledger.

use crate::diff::unified_diff;
use crate::jsonedit::{detect_style, marshal_json, parse_json, strings_in, Json, Obj, Style};
use crate::packs::{pack_by_id, pack_ids, Level, Pack};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Env {
    pub home: String,
    pub state_dir: String,
    pub guard_command: String,
}

impl Env {
    pub fn path(&self, rel: &str) -> PathBuf {
        Path::new(&self.home).join(rel.replace('/', std::path::MAIN_SEPARATOR_STR))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    pub packs: Vec<String>,
    pub fix: bool,
    pub deny: HashMap<String, bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Item {
    #[serde(rename = "kind")]
    pub kind: String,
    pub key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pack: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Change {
    pub product: String,
    pub kind: String,
    pub target: String,
    pub items: Vec<Item>,
    pub existed: bool,
    #[serde(skip)]
    pub before: Vec<u8>,
    #[serde(skip)]
    pub after: Vec<u8>,
    pub diff: String,
    pub summary: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Plan {
    pub changes: Vec<Change>,
    pub in_place: Vec<String>,
    pub recommend: Vec<String>,
    pub refused: Vec<String>,
}

pub const KIND_CLAUDE: &str = "claude-settings";
pub const KIND_CURSOR: &str = "cursor-cli";
pub const KIND_CODEX: &str = "codex-rules";
pub const KIND_MCP: &str = "mcp";

pub fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex(&h.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn dir_exists(p: &Path) -> bool {
    p.is_dir()
}

fn owned_by_me(fi: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        let _ = fi;
        true
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = fi.uid();
        let mine = std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(uid);
        uid == mine
    }
}

fn refuse(target: &Path) -> String {
    match std::fs::symlink_metadata(target) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let dir = target.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            if let Ok(di) = std::fs::symlink_metadata(&dir) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::FileTypeExt;
                    if di.file_type().is_symlink() {
                        return "its directory is a symlink".to_string();
                    }
                }
                if !owned_by_me(&di) {
                    return "its directory belongs to another user".to_string();
                }
            }
            String::new()
        }
        Err(e) => e.to_string(),
        Ok(fi) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if fi.file_type().is_symlink() {
                    return "is a symlink (never followed)".to_string();
                }
            }
            #[cfg(windows)]
            {
                if fi.file_type().is_symlink() {
                    return "is a symlink (never followed)".to_string();
                }
            }
            if !fi.is_file() {
                return "is not a regular file".to_string();
            }
            if !owned_by_me(&fi) {
                return "belongs to another user (managed settings are an administrator's change: see --export managed)".to_string();
            }
            String::new()
        }
    }
}

pub fn build_plan(env: &Env, sel: &Selection) -> Result<Plan, String> {
    if env.home.is_empty() {
        return Err("mitigate: no home directory".to_string());
    }
    let mut chosen: Vec<Pack> = Vec::new();
    for id in &sel.packs {
        let Some(mut p) = pack_by_id(id) else {
            return Err(format!(
                "unknown pack {id:?} (known: {})",
                pack_ids().join(", ")
            ));
        };
        if sel.deny.get(id).copied().unwrap_or(false) {
            p.level = Level::Deny;
        }
        chosen.push(p);
    }
    let mut pl = Plan::default();
    let mut want: HashMap<String, Change> = HashMap::new();
    let mut add = |product: &str, kind: &str, target: &str, it: Item| {
        let c = want.entry(target.to_string()).or_insert_with(|| Change {
            product: product.to_string(),
            kind: kind.to_string(),
            target: target.to_string(),
            items: Vec::new(),
            existed: false,
            before: Vec::new(),
            after: Vec::new(),
            diff: String::new(),
            summary: Vec::new(),
        });
        if c.items.iter().any(|x| x.kind == it.kind && x.key == it.key) {
            return;
        }
        c.items.push(it);
    };

    let claude = dir_exists(&env.path(".claude"));
    let cursor_cfg = env.path(".cursor/cli-config.json");
    let cursor_exists = cursor_cfg.exists();
    let codex = dir_exists(&env.path(".codex"));

    for p in &chosen {
        if claude {
            let t = env
                .path(".claude/settings.json")
                .to_string_lossy()
                .into_owned();
            for pat in &p.claude {
                add(
                    "claude-code",
                    KIND_CLAUDE,
                    &t,
                    Item {
                        kind: p.level.as_str().to_string(),
                        key: pat.clone(),
                        value: String::new(),
                        pack: p.id.clone(),
                    },
                );
            }
            if p.claude_hook && !env.guard_command.is_empty() {
                add(
                    "claude-code",
                    KIND_CLAUDE,
                    &t,
                    Item {
                        kind: "hook".to_string(),
                        key: "log-guard".to_string(),
                        value: env.guard_command.clone(),
                        pack: p.id.clone(),
                    },
                );
            }
            if let Some(setting) = &p.setting {
                add(
                    "claude-code",
                    KIND_CLAUDE,
                    &t,
                    Item {
                        kind: "setting".to_string(),
                        key: setting.path.join("."),
                        value: setting.value.clone(),
                        pack: p.id.clone(),
                    },
                );
            }
        }
        if !p.cursor.is_empty() && cursor_exists {
            let t = cursor_cfg.to_string_lossy().into_owned();
            if p.level == Level::Deny {
                for pat in &p.cursor {
                    add(
                        "cursor-cli",
                        KIND_CURSOR,
                        &t,
                        Item {
                            kind: "deny".to_string(),
                            key: pat.clone(),
                            value: String::new(),
                            pack: p.id.clone(),
                        },
                    );
                }
            } else {
                pl.recommend.push(format!(
                    "Cursor CLI has no ask list, so {:?} is not written there. Keep those commands out of permissions.allow in {}, or pass --deny {} to block them.",
                    p.id,
                    t,
                    p.id
                ));
            }
        }
        if !p.codex.is_empty() && codex {
            let t = env
                .path(".codex/rules/agentdfir.rules")
                .to_string_lossy()
                .into_owned();
            let dec = if p.level == Level::Deny {
                "forbidden"
            } else {
                "prompt"
            };
            for r in &p.codex {
                for pat in expand_codex(&env.home, &r.pattern) {
                    add(
                        "codex-cli",
                        KIND_CODEX,
                        &t,
                        Item {
                            kind: "codex".to_string(),
                            key: pat.join("\u{1f}"),
                            value: dec.to_string(),
                            pack: p.id.clone(),
                        },
                    );
                }
            }
        }
        if p.id == "secret-paths" && codex {
            pl.recommend.push("Codex CLI has no per-path read rule. Keep sandbox_mode = \"workspace-write\" in ~/.codex/config.toml so the sandbox, not the prompt, decides what it can reach.".to_string());
        }
        if p.id == "no-bypass" && codex {
            pl.recommend.push("Codex: do not run with approval_policy = \"never\" together with sandbox_mode = \"danger-full-access\"; that is Codex's equivalent of skipping every permission check.".to_string());
        }
    }
    if sel.fix {
        for f in crate::mcp::scan_mcp(env) {
            for it in f.items {
                add(&f.product, KIND_MCP, &f.path.to_string_lossy(), it);
            }
        }
    }

    let mut targets: Vec<String> = want.keys().cloned().collect();
    targets.sort();
    for t in targets {
        let c = want.remove(&t).unwrap();
        let why = refuse(Path::new(&t));
        if !why.is_empty() {
            pl.refused.push(format!("{t}: {why}"));
            continue;
        }
        let (cur, existed) = match std::fs::read(&t) {
            Ok(b) => (b, true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), false),
            Err(e) => {
                pl.refused.push(format!("{t}: {e}"));
                continue;
            }
        };
        let after = match render(&c.kind, &cur, &c.items) {
            Ok(a) => a,
            Err(e) => {
                pl.refused.push(format!("{t}: {e}"));
                continue;
            }
        };
        if after == cur {
            pl.in_place.push(t);
            continue;
        }
        let mut c = c;
        c.existed = existed;
        c.before = cur;
        c.after = after.clone();
        c.diff = unified_diff(&t, &c.before, &after);
        c.summary = summarize(&c);
        pl.changes.push(c);
    }
    Ok(pl)
}

fn expand_codex(home: &str, pat: &[String]) -> Vec<Vec<String>> {
    let mut out = vec![pat.to_vec()];
    let mut abs: Vec<String> = Vec::new();
    let mut changed = false;
    for t in pat {
        if let Some(rest) = t.strip_prefix("~/") {
            abs.push(
                Path::new(home)
                    .join(rest)
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
            changed = true;
        } else {
            abs.push(t.clone());
        }
    }
    if changed {
        out.push(abs);
    }
    out
}

pub fn render(kind: &str, cur: &[u8], items: &[Item]) -> Result<Vec<u8>, String> {
    match kind {
        KIND_CLAUDE | KIND_CURSOR => render_permissions(kind, cur, items),
        KIND_CODEX => Ok(render_codex(cur, items)),
        KIND_MCP => crate::mcp::render_mcp(cur, items),
        _ => Err(format!("unknown target kind {kind:?}")),
    }
}

pub fn missing(kind: &str, cur: &[u8], items: &[Item]) -> Vec<Item> {
    items
        .iter()
        .filter(|it| match render(kind, cur, std::slice::from_ref(*it)) {
            Ok(after) => after != cur,
            Err(_) => true,
        })
        .cloned()
        .collect()
}

pub fn load_obj(cur: &[u8]) -> Result<(Obj, Style), String> {
    let st = detect_style(cur);
    if cur
        .iter()
        .all(|&c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
    {
        return Ok((Obj::new(), st));
    }
    let v = parse_json(cur).map_err(|e| format!("not valid JSON ({e}); left alone"))?;
    match v {
        Json::Object(o) => Ok((o, st)),
        _ => Err("top level is not a JSON object; left alone".to_string()),
    }
}

fn render_permissions(kind: &str, cur: &[u8], items: &[Item]) -> Result<Vec<u8>, String> {
    let (mut root, st) = load_obj(cur)?;
    let mut changed = false;
    for it in items {
        match it.kind.as_str() {
            "deny" | "ask" => {
                let mut perms = root.child("permissions")?;
                let mut list = perms.list(&it.kind)?;
                if !strings_in(&list).contains(&it.key) {
                    list.push(Json::Str(it.key.clone()));
                    perms.set(&it.kind, Json::Array(list));
                    changed = true;
                }
            }
            "setting" => {
                let path: Vec<&str> = it.key.split('.').collect();
                if set_nested(&mut root, &path, Json::Str(it.value.clone()))? {
                    changed = true;
                }
            }
            "hook" => {
                if kind != KIND_CLAUDE {
                    continue;
                }
                let ok = add_guard_hook(&mut root, &it.value)?;
                changed |= ok;
            }
            _ => {}
        }
    }
    if !changed {
        return Ok(cur.to_vec());
    }
    marshal_json(&Json::Object(root), &st)
}

/// Set `path` (dotted) to `value`, creating intermediate objects.
/// Returns true when the value actually changed.
fn set_nested(root: &mut Obj, path: &[&str], value: Json) -> Result<bool, String> {
    if path.is_empty() {
        return Ok(false);
    }
    if path.len() == 1 {
        let changed = root.get(path[0]) != Some(&value);
        root.set(path[0], value);
        return Ok(changed);
    }
    let child = match root.get_mut(path[0]) {
        Some(Json::Object(o)) => o,
        Some(_) => return Err(format!("{:?} is not an object", path[0])),
        None => {
            root.set(path[0], Json::Object(Obj::new()));
            match root.get_mut(path[0]) {
                Some(Json::Object(o)) => o,
                _ => unreachable!(),
            }
        }
    };
    set_nested(child, &path[1..], value)
}

fn add_guard_hook(root: &mut Obj, command: &str) -> Result<bool, String> {
    let mut hooks = root.child("hooks")?;
    let pre = hooks.list("PreToolUse")?;
    for e in &pre {
        if let Json::Object(eo) = e {
            if let Ok(inner) = eo.list("hooks") {
                for h in inner {
                    if let Json::Object(ho) = h {
                        if let Some(Json::Str(c)) = ho.get("command") {
                            if is_guard_command(c) {
                                return Ok(false);
                            }
                        }
                    }
                }
            }
        }
    }
    let mut h = Obj::new();
    h.set("type", Json::Str("command".to_string()));
    h.set("command", Json::Str(command.to_string()));
    let mut entry = Obj::new();
    entry.set(
        "matcher",
        Json::Str("Bash|Write|Edit|MultiEdit".to_string()),
    );
    entry.set("hooks", Json::Array(vec![Json::Object(h)]));
    hooks.set(
        "PreToolUse",
        Json::Array([Json::Object(entry)].into_iter().chain(pre).collect()),
    );
    Ok(true)
}

fn is_guard_command(s: &str) -> bool {
    s.contains("agentdfir") && s.contains("guard log")
}

const CODEX_HEADER: &str = "# Written by `agentdfir mitigate`. Every rule here came from a guardrail pack;\n# `agentdfir mitigate --status` shows them, `--revert-all` removes this file.\n";

fn render_codex(cur: &[u8], items: &[Item]) -> Vec<u8> {
    #[derive(Clone)]
    struct R {
        pat: Vec<String>,
        dec: String,
        why: String,
    }
    let mut rules: Vec<R> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for line in String::from_utf8_lossy(cur).split('\n') {
        if let Some(rest) = line.strip_prefix("prefix_rule(pattern = ") {
            if let Some(end) = rest.find("], decision = \"") {
                let pat: Vec<String> = serde_json::from_str(&rest[..end + 1]).unwrap_or_default();
                let dec = rest[end + 16..].split('"').next().unwrap_or("").to_string();
                let k = pat.join("\u{1f}");
                if !seen.contains(&k) {
                    seen.push(k);
                    rules.push(R {
                        pat,
                        dec,
                        why: String::new(),
                    });
                }
            }
        }
    }
    let mut changed = false;
    for it in items {
        if it.kind != "codex" || seen.contains(&it.key) {
            continue;
        }
        seen.push(it.key.clone());
        rules.push(R {
            pat: it.key.split('\u{1f}').map(str::to_string).collect(),
            dec: it.value.clone(),
            why: it.pack.clone(),
        });
        changed = true;
    }
    if !changed && !cur.is_empty() {
        return cur.to_vec();
    }
    let mut out = String::from(CODEX_HEADER);
    for r in &rules {
        let pat = serde_json::to_string(&r.pat).unwrap_or_default();
        let why = if r.why.is_empty() {
            "agentdfir guardrail".to_string()
        } else {
            format!("agentdfir {}", r.why)
        };
        out.push_str(&format!(
            "prefix_rule(pattern = {}, decision = {:?}, justification = {:?})\n",
            pat.replace(',', ", "),
            r.dec,
            why
        ));
    }
    out.into_bytes()
}

pub fn summarize(c: &Change) -> Vec<String> {
    let mut out = Vec::new();
    for it in &c.items {
        match it.kind.as_str() {
            "deny" => out.push(format!("block  {}", it.key)),
            "ask" => out.push(format!("ask    {}", it.key)),
            "setting" => out.push(format!("set    {} = {}", it.key, it.value)),
            "hook" => out.push(format!("hook   PreToolUse → {}", it.value)),
            "codex" => {
                let label = match it.value.as_str() {
                    "forbidden" => "block",
                    "prompt" => "ask",
                    _ => "",
                };
                out.push(format!("{label:<6} {}", it.key.replace('\u{1f}', " ")));
            }
            "pin" => out.push(format!("pin    {}", it.value)),
            "noauto" => out.push(format!("clear  auto-approve on {}", it.value)),
            _ => {}
        }
    }
    out
}

pub fn default_env(state_root: &str) -> Result<Env, String> {
    let home = std::env::home_dir().ok_or("no home directory")?;
    Ok(Env {
        home: home.to_string_lossy().into_owned(),
        state_dir: Path::new(state_root)
            .join("mitigations")
            .to_string_lossy()
            .into_owned(),
        guard_command: guard_command(),
    })
}

pub fn guard_command() -> String {
    let mut p = std::env::var_os("PATH")
        .and_then(|path| {
            std::env::split_paths(&path).find_map(|d| {
                let cand = d.join("agentdfir");
                if cand.is_file() {
                    Some(cand)
                } else {
                    None
                }
            })
        })
        .or_else(|| std::env::current_exe().ok())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if p.is_empty() {
        return String::new();
    }
    if let Ok(abs) = std::fs::canonicalize(&p) {
        p = abs.to_string_lossy().into_owned();
    }
    if p.contains([' ', '\t', '\'', '"']) {
        p = format!("\"{}\"", p.replace('"', "\\\""));
    }
    format!("{p} guard log")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn render_deny_idempotent() {
        let cur = b"{\n  \"model\": \"opus\",\n  \"permissions\": {\n    \"allow\": [\"Bash(ls)\"]\n  },\n  \"theme\": \"dark\"\n}\n";
        let items = vec![Item {
            kind: "deny".into(),
            key: "Read(~/.aws/**)".into(),
            value: String::new(),
            pack: "secret-paths".into(),
        }];
        let after = render(KIND_CLAUDE, cur, &items).unwrap();
        let s = String::from_utf8(after.clone()).unwrap();
        assert!(s.contains("\"Read(~/.aws/**)\""));
        assert!(s.contains("\"Bash(ls)\""));
        assert!(s.contains("\"model\": \"opus\""));
        assert!(s.contains("\"theme\": \"dark\""));
        let again = render(KIND_CLAUDE, &after, &items).unwrap();
        assert_eq!(again, after);
    }
    #[test]
    fn render_hook_once() {
        let cur = b"{}\n";
        let items = vec![Item {
            kind: "hook".into(),
            key: "log-guard".into(),
            value: "/usr/local/bin/agentdfir guard log".into(),
            pack: "log-protect".into(),
        }];
        let after = render(KIND_CLAUDE, cur, &items).unwrap();
        let s = String::from_utf8(after.clone()).unwrap();
        assert!(s.contains("guard log"));
        assert!(s.contains("\"matcher\": \"Bash|Write|Edit|MultiEdit\""));
        let again = render(KIND_CLAUDE, &after, &items).unwrap();
        assert_eq!(again, after);
    }
}
