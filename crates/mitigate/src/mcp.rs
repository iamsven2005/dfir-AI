//! MCP fixes: pin unpinned servers from the local npx cache, and empty
//! auto-approve lists. Nothing is executed and nothing is fetched.

use crate::jsonedit::{parse_json, Json, Obj};
use crate::plan::{Env, Item};
use std::path::{Path, PathBuf};

struct McpFile {
    product: &'static str,
    rel: &'static str,
}

const MCP_FILES: &[McpFile] = &[
    McpFile {
        product: "claude-code",
        rel: ".claude.json",
    },
    McpFile {
        product: "cursor",
        rel: ".cursor/mcp.json",
    },
    McpFile {
        product: "kiro",
        rel: ".kiro/settings/mcp.json",
    },
    McpFile {
        product: "gemini-cli",
        rel: ".gemini/settings.json",
    },
    McpFile {
        product: "copilot-cli",
        rel: ".copilot/mcp-config.json",
    },
    McpFile {
        product: "claude-desktop",
        rel: "Library/Application Support/Claude/claude_desktop_config.json",
    },
    McpFile {
        product: "claude-desktop",
        rel: ".config/Claude/claude_desktop_config.json",
    },
    McpFile {
        product: "claude-desktop",
        rel: "AppData/Roaming/Claude/claude_desktop_config.json",
    },
];

pub struct McpFilePlan {
    pub product: String,
    pub path: PathBuf,
    pub items: Vec<Item>,
}

fn is_exact_version(v: &str) -> bool {
    let v = v.strip_prefix('v').unwrap_or(v);
    let mut parts = v.split(['-', '+']);
    let core = parts.next().unwrap_or("");
    let mut nums = core.split('.');
    let ok = (0..3).all(|_| {
        nums.next()
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    });
    ok && nums.next().is_none()
}

fn npm_ref(s: &str) -> Option<(String, String)> {
    // ^(@[^/@\s]+/[^@\s]+|[^@\s][^@\s]*)(?:@([^@\s]+))?$
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    if let Some(rest) = s.strip_prefix('@') {
        // scoped: @scope/pkg[@version]
        let (name, ver) = match rest.rfind('@') {
            Some(i) if i > 0 => (&rest[..i], Some(&rest[i + 1..])),
            _ => (rest, None),
        };
        if !name.contains('/') || name.split('/').any(|p| p.is_empty()) {
            return None;
        }
        return Some((name.to_string(), ver.unwrap_or("").to_string()));
    }
    let (name, ver) = match s.rfind('@') {
        Some(i) if i > 0 => (&s[..i], Some(&s[i + 1..])),
        _ => (s, None),
    };
    if name.is_empty() || name.contains(char::is_whitespace) {
        return None;
    }
    Some((name.to_string(), ver.unwrap_or("").to_string()))
}

/// An npx-style server whose package has no exact version.
fn unpinned(srv: &Obj) -> Option<(String, Vec<Json>, usize, String)> {
    let cmd = match srv.get("command") {
        Some(Json::Str(s)) => s.clone(),
        _ => return None,
    };
    let base = cmd.rsplit('/').next().unwrap_or(&cmd);
    let base = base.strip_suffix(".cmd").unwrap_or(base);
    if !matches!(base, "npx" | "bunx" | "pnpx") {
        return None;
    }
    let args = match srv.get("args") {
        Some(Json::Array(a)) => a.clone(),
        _ => return None,
    };
    for (i, a) in args.iter().enumerate() {
        let Json::Str(s) = a else { continue };
        if s.is_empty() || s.starts_with('-') {
            continue;
        }
        let (name, ver) = npm_ref(s)?;
        if is_exact_version(&ver) {
            return None;
        }
        return Some((base.to_string(), args, i, name));
    }
    None
}

fn walk_servers(root: &Obj, mut visit: impl FnMut(Vec<String>, &Obj)) {
    fn visit_obj(prefix: Vec<String>, o: &Obj, visit: &mut impl FnMut(Vec<String>, &Obj)) {
        let Some(Json::Object(ms)) = o.get("mcpServers") else {
            return;
        };
        for name in &ms.keys {
            if let Some(Json::Object(srv)) = ms.get(name) {
                let mut path = prefix.clone();
                path.push("mcpServers".to_string());
                path.push(name.clone());
                visit(path, srv);
            }
        }
    }
    visit_obj(Vec::new(), root, &mut visit);
    if let Some(Json::Object(projs)) = root.get("projects") {
        for dir in &projs.keys {
            if let Some(Json::Object(po)) = projs.get(dir) {
                visit_obj(vec!["projects".to_string(), dir.clone()], po, &mut visit);
            }
        }
    }
}

fn cached_version(home: &Path, pkg: &str) -> String {
    let mut matches: Vec<PathBuf> = Vec::new();
    let base = home.join(".npm").join("_npx");
    let Ok(entries) = std::fs::read_dir(&base) else {
        return String::new();
    };
    for e in entries.flatten() {
        let p = e.path().join("node_modules").join(pkg).join("package.json");
        if p.is_file() {
            matches.push(p);
        }
    }
    matches.sort_by(|a, b| {
        let ma = std::fs::metadata(a)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        let mb = std::fs::metadata(b)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        mb.cmp(&ma)
    });
    for m in matches {
        let Ok(data) = std::fs::read(&m) else {
            continue;
        };
        if data.len() > 1 << 20 {
            continue;
        }
        let Ok(Json::Object(pj)) = parse_json(&data) else {
            continue;
        };
        let name = match pj.get("name") {
            Some(Json::Str(s)) => s.clone(),
            _ => continue,
        };
        let ver = match pj.get("version") {
            Some(Json::Str(s)) => s.clone(),
            _ => continue,
        };
        if name == pkg && is_exact_version(&ver) {
            return ver;
        }
    }
    String::new()
}

pub fn scan_mcp(env: &Env) -> Vec<McpFilePlan> {
    let mut out = Vec::new();
    for f in MCP_FILES {
        let p = env.path(f.rel);
        let Ok(data) = std::fs::read(&p) else {
            continue;
        };
        let Ok(Json::Object(root)) = parse_json(&data) else {
            continue;
        };
        let mut mf = McpFilePlan {
            product: f.product.to_string(),
            path: p,
            items: Vec::new(),
        };
        walk_servers(&root, |path, srv| {
            let key = serde_json::to_string(&path).unwrap_or_default();
            if let Some((_cmd, _args, _idx, refname)) = unpinned(srv) {
                let ver = cached_version(Path::new(&env.home), &refname);
                if !ver.is_empty() {
                    mf.items.push(Item {
                        kind: "pin".to_string(),
                        key: key.clone(),
                        value: format!("{refname}@{ver}"),
                        pack: String::new(),
                    });
                }
            }
            for k in ["autoApprove", "alwaysAllow"] {
                if let Ok(l) = srv.list(k) {
                    if !l.is_empty() {
                        mf.items.push(Item {
                            kind: "noauto".to_string(),
                            key: key.clone(),
                            value: path.last().cloned().unwrap_or_default(),
                            pack: String::new(),
                        });
                        break;
                    }
                }
            }
        });
        if !mf.items.is_empty() {
            out.push(mf);
        }
    }
    out
}

pub fn mcp_recommendations(env: &Env) -> Vec<String> {
    let mut out = Vec::new();
    for f in MCP_FILES {
        let p = env.path(f.rel);
        let Ok(data) = std::fs::read(&p) else {
            continue;
        };
        let Ok(Json::Object(root)) = parse_json(&data) else {
            continue;
        };
        walk_servers(&root, |path, srv| {
            if let Some((cmd, _args, _idx, refname)) = unpinned(srv) {
                if cached_version(Path::new(&env.home), &refname).is_empty() {
                    out.push(format!(
                        "MCP server {:?} in {} runs {} {} without a version and no copy is cached here. Pin it by hand: `npm view {} version`, then use {}@<that version>.",
                        path.last().unwrap_or(&String::new()),
                        p.display(),
                        cmd,
                        refname,
                        refname,
                        refname
                    ));
                }
            }
        });
    }
    out
}

fn server_at(root: &Obj, key: &str) -> Result<Obj, String> {
    let path: Vec<String> = serde_json::from_str(key).map_err(|e| e.to_string())?;
    let mut cur = root.clone();
    for k in &path {
        match cur.get(k) {
            Some(Json::Object(o)) => cur = o.clone(),
            _ => return Err("server no longer in the file".to_string()),
        }
    }
    Ok(cur)
}

pub fn render_mcp(cur: &[u8], items: &[Item]) -> Result<Vec<u8>, String> {
    let (mut root, st) = crate::plan::load_obj(cur)?;
    let mut changed = false;
    for it in items {
        let Ok(mut srv) = server_at(&root, &it.key) else {
            continue; // removed since the plan: nothing to fix
        };
        match it.kind.as_str() {
            "pin" => {
                if let Some((_cmd, mut args, idx, refname)) = unpinned(&srv) {
                    if it.value.starts_with(&format!("{refname}@")) {
                        args[idx] = Json::Str(it.value.clone());
                        srv.set("args", Json::Array(args));
                        changed = true;
                    }
                }
            }
            "noauto" => {
                for k in ["autoApprove", "alwaysAllow"] {
                    if let Ok(l) = srv.list(k) {
                        if !l.is_empty() {
                            srv.set(k, Json::Array(Vec::new()));
                            changed = true;
                        }
                    }
                }
            }
            _ => {}
        }
        // write back into root at the same path
        if changed {
            let path: Vec<String> = serde_json::from_str(&it.key).unwrap_or_default();
            set_at(&mut root, &path, Json::Object(srv));
        }
    }
    if !changed {
        return Ok(cur.to_vec());
    }
    crate::jsonedit::marshal_json(&Json::Object(root), &st)
}

fn set_at(root: &mut Obj, path: &[String], value: Json) {
    if path.is_empty() {
        return;
    }
    if path.len() == 1 {
        root.set(&path[0], value);
        return;
    }
    if let Some(Json::Object(child)) = root.get_mut(&path[0]) {
        set_at(child, &path[1..], value);
    }
}
