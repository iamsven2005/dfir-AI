//! Claude Code plugins, marketplaces, skills, Gemini CLI extensions and
//! Codex plugin stores. Port of `.reference/internal/extinv/agentplugins.go`.

use super::*;
use serde_json::Value;

pub const CLAUDE_PLUGINS: &str = ".claude/plugins";
pub const DEFAULT_MARKETPLACE_REPO: &str = "anthropics/claude-plugins-official";
pub const DEFAULT_MARKETPLACE_NAME: &str = "claude-plugins-official";

#[derive(Debug, Default, Clone)]
struct InstallRecord {
    scope: String,
    install_path: String,
    version: String,
    installed_at: String,
    last_updated: String,
    git_commit_sha: String,
    project_path: String,
}

impl InstallRecord {
    fn from_value(v: &Value) -> InstallRecord {
        InstallRecord {
            scope: get_str(v, "scope").unwrap_or_default(),
            install_path: get_str(v, "installPath").unwrap_or_default(),
            version: get_str(v, "version").unwrap_or_default(),
            installed_at: get_str(v, "installedAt").unwrap_or_default(),
            last_updated: get_str(v, "lastUpdated").unwrap_or_default(),
            git_commit_sha: get_str(v, "gitCommitSha").unwrap_or_default(),
            project_path: get_str(v, "projectPath").unwrap_or_default(),
        }
    }
}

pub fn scan_claude_plugins(inv: &mut Inventory, t: &Arc<dyn Tree>) {
    let is_dir = t.stat(CLAUDE_PLUGINS).map(|e| e.is_dir).unwrap_or(false);
    if !is_dir {
        scan_claude_settings_marketplaces(inv, &**t);
        return;
    }
    inv.roots_seen.push(t.ref_path(CLAUDE_PLUGINS));
    scan_marketplaces(inv, &**t);
    scan_claude_settings_marketplaces(inv, &**t);

    let mut registered: HashSet<String> = HashSet::new();
    let mut have_registry = false;
    let reg_path = join(&[CLAUDE_PLUGINS, "installed_plugins.json"]);
    if let Ok((b, trunc)) = t.read(&reg_path, MAX_REGISTRY_BYTES) {
        if trunc {
            inv.problems.push(format!(
                "{}: exceeds size bound, not parsed",
                t.ref_path(&reg_path)
            ));
        } else {
            match serde_json::from_slice::<Value>(&b) {
                Ok(doc) => {
                    let version = doc.get("version").and_then(Value::as_i64).unwrap_or(0);
                    if version > 2 {
                        inv.unsupported.push(format!(
                            "{}: registry version {version} is newer than the versions this build reads (1, 2); parsed best-effort",
                            t.ref_path(&reg_path)
                        ));
                    }
                    have_registry = true;
                    let mut keys: Vec<String> = doc
                        .get("plugins")
                        .and_then(Value::as_object)
                        .map(|m| m.keys().cloned().collect())
                        .unwrap_or_default();
                    keys.sort();
                    for k in keys {
                        let raw = doc["plugins"][&k].clone();
                        let recs: Vec<InstallRecord> = match raw.as_array() {
                            Some(a) => a.iter().map(InstallRecord::from_value).collect(),
                            None => match InstallRecord::from_value(&raw).install_path.is_empty()
                                && raw.get("installPath").is_none()
                            {
                                true => {
                                    inv.problems.push(format!(
                                        "{}: plugin {k}: unrecognized install record",
                                        t.ref_path(&reg_path)
                                    ));
                                    continue;
                                }
                                false => vec![InstallRecord::from_value(&raw)],
                            },
                        };
                        let (name, mk) = match k.rfind('@') {
                            Some(i) if i > 0 => (k[..i].to_string(), k[i + 1..].to_string()),
                            _ => (k.clone(), String::new()),
                        };
                        for r in recs {
                            let mut p = Plugin {
                                host: "claude-code".into(),
                                name: name.clone(),
                                marketplace: mk.clone(),
                                version: r.version.clone(),
                                scope: r.scope.clone(),
                                installed_at: r.installed_at.clone(),
                                last_updated: r.last_updated.clone(),
                                git_commit: r.git_commit_sha.clone(),
                                dir: String::new(),
                                registered: true,
                                present: false,
                                ..Default::default()
                            };
                            if !r.project_path.is_empty() {
                                p.notes.push(format!("project: {}", r.project_path));
                            }
                            match t.from_source(&r.install_path) {
                                Some(dir) => {
                                    registered.insert(dir.clone());
                                    read_claude_plugin(inv, t, &dir, &mut p);
                                }
                                None => {
                                    p.dir = r.install_path.clone();
                                    p.notes.push(
                                        "install path outside the plugin store; not read".into(),
                                    );
                                }
                            }
                            inv.plugins.push(p);
                        }
                    }
                }
                Err(e) => inv
                    .problems
                    .push(format!("{}: invalid JSON: {e}", t.ref_path(&reg_path))),
            }
        }
    }

    // Plugin directories in the cache the registry does not list: old
    // versions, failed installs, or something dropped in by hand.
    let cache = join(&[CLAUDE_PLUGINS, "cache"]);
    let mut n = 0usize;
    for mk in t.list(&cache) {
        if !mk.is_dir || mk.name.starts_with("temp_git_") {
            continue;
        }
        for pl in t.list(&join(&[&cache, &mk.name])) {
            if !pl.is_dir {
                continue;
            }
            for ver in t.list(&join(&[&cache, &mk.name, &pl.name])) {
                if !ver.is_dir {
                    continue;
                }
                let dir = join(&[&cache, &mk.name, &pl.name, &ver.name]);
                if registered.contains(&dir) || !looks_like_plugin(&**t, &dir) {
                    continue;
                }
                n += 1;
                if n > MAX_PLUGIN_DIRS {
                    inv.problems.push(format!(
                        "{}: more than {MAX_PLUGIN_DIRS} plugin directories, the rest were not read",
                        t.ref_path(&cache)
                    ));
                    return;
                }
                let mut p = Plugin {
                    host: "claude-code".into(),
                    name: pl.name.clone(),
                    marketplace: mk.name.clone(),
                    version: ver.name.clone(),
                    ..Default::default()
                };
                if have_registry {
                    p.notes.push(
                        "in the plugin cache but not in installed_plugins.json (an old version, or not installed through the host)"
                            .into(),
                    );
                } else {
                    p.notes.push(
                        "installed_plugins.json not in the evidence: registration state unknown"
                            .into(),
                    );
                }
                read_claude_plugin(inv, t, &dir, &mut p);
                inv.plugins.push(p);
            }
        }
    }
}

fn looks_like_plugin(t: &dyn Tree, dir: &str) -> bool {
    for f in [
        ".claude-plugin/plugin.json",
        "hooks/hooks.json",
        ".mcp.json",
    ] {
        if t.stat(&join(&[dir, f])).is_some() {
            return true;
        }
    }
    for d in ["commands", "agents", "skills"] {
        if let Some(e) = t.stat(&join(&[dir, d])) {
            if e.is_dir {
                return true;
            }
        }
    }
    false
}

fn read_claude_plugin(inv: &mut Inventory, t: &Arc<dyn Tree>, dir: &str, p: &mut Plugin) {
    p.dir = t.ref_path(dir);
    p.tree = Some(t.clone());
    p.rel = dir.to_string();
    let Some(e) = t.stat(dir) else {
        p.notes.push("plugin directory not in the evidence".into());
        return;
    };
    if !e.is_dir {
        p.notes.push("plugin directory not in the evidence".into());
        return;
    }
    p.present = true;
    let manifest = join(&[dir, ".claude-plugin/plugin.json"]);
    let mut hooks_ref: Option<Value> = None;
    let mut mcp_ref: Option<Value> = None;
    match t.read(&manifest, MAX_MANIFEST_BYTES) {
        Ok((b, trunc)) if !trunc => {
            p.manifest_sha = t.sha256(&manifest);
            match serde_json::from_slice::<Value>(&strip_jsonc(&b)) {
                Ok(doc) => {
                    if p.name.is_empty() {
                        p.name = get_str(&doc, "name").unwrap_or_default();
                    }
                    if p.version.is_empty() {
                        p.version = get_str(&doc, "version").unwrap_or_default();
                    }
                    hooks_ref = doc.get("hooks").cloned();
                    mcp_ref = doc.get("mcpServers").cloned();
                }
                Err(e) => inv
                    .problems
                    .push(format!("{}: invalid JSON: {e}", t.ref_path(&manifest))),
            }
        }
        Ok((_, true)) => inv.problems.push(format!(
            "{}: exceeds size bound, not parsed",
            t.ref_path(&manifest)
        )),
        Err(_) => {}
        _ => {}
    }

    // Hooks: hooks/hooks.json, plus whatever plugin.json declares inline
    // or by path.
    let mut hook_files = vec![join(&[dir, "hooks/hooks.json"])];
    if let Some(h) = &hooks_ref {
        if let Some(s) = h.as_str() {
            if let Some(r) = inside(s.trim_start_matches("${CLAUDE_PLUGIN_ROOT}/")) {
                hook_files.push(join(&[dir, &r]));
            }
        } else {
            p.hooks.extend(hooks_from(h, &t.ref_path(&manifest)));
        }
    }
    let mut seen_hook_file: HashSet<String> = HashSet::new();
    for hf in hook_files {
        if !seen_hook_file.insert(hf.clone()) {
            continue;
        }
        let Ok((b, trunc)) = t.read(&hf, MAX_MANIFEST_BYTES) else {
            continue;
        };
        if trunc {
            inv.problems.push(format!(
                "{}: exceeds size bound, not parsed",
                t.ref_path(&hf)
            ));
            continue;
        }
        let Ok(doc) = serde_json::from_slice::<Value>(&strip_jsonc(&b)) else {
            inv.problems
                .push(format!("{}: invalid JSON", t.ref_path(&hf)));
            continue;
        };
        let raw = doc.get("hooks").cloned().unwrap_or(doc.clone());
        p.hooks.extend(hooks_from(&raw, &t.ref_path(&hf)));
    }

    // MCP servers: .mcp.json in the plugin root, or plugin.json mcpServers.
    if let Ok((b, trunc)) = t.read(&join(&[dir, ".mcp.json"]), MAX_MANIFEST_BYTES) {
        if !trunc {
            p.mcp_servers.extend(server_names(&b));
        }
    }
    if let Some(Value::Object(map)) = &mcp_ref {
        for k in map.keys() {
            p.mcp_servers.push(k.clone());
        }
    }
    p.mcp_servers.sort();

    // Definitions the model reads.
    for e in t.list(&join(&[dir, "commands"])) {
        if !e.is_dir && e.name.to_ascii_lowercase().ends_with(".md") {
            p.commands.push(stem(&e.name));
        }
    }
    for e in t.list(&join(&[dir, "agents"])) {
        if !e.is_dir && e.name.to_ascii_lowercase().ends_with(".md") {
            p.agents.push(stem(&e.name));
        }
    }
    for e in t.list(&join(&[dir, "skills"])) {
        if e.is_dir {
            p.skills.push(e.name.clone());
        }
    }
    let label = if p.marketplace.is_empty() {
        p.name.clone()
    } else {
        format!("{}@{}", p.name, p.marketplace)
    };
    add_skill_dir(
        inv,
        &**t,
        "claude-code",
        "command",
        &join(&[dir, "commands"]),
        &label,
        3,
    );
    add_skill_dir(
        inv,
        &**t,
        "claude-code",
        "agent",
        &join(&[dir, "agents"]),
        &label,
        2,
    );
    add_skill_dir(
        inv,
        &**t,
        "claude-code",
        "skill",
        &join(&[dir, "skills"]),
        &label,
        4,
    );
}

fn stem(name: &str) -> String {
    match name.rfind('.') {
        Some(i) if i > 0 => name[..i].to_string(),
        _ => name.to_string(),
    }
}

pub fn server_names(b: &[u8]) -> Vec<String> {
    let Ok(doc) = serde_json::from_slice::<Value>(&strip_jsonc(b)) else {
        return Vec::new();
    };
    let raw = doc
        .get("mcpServers")
        .or_else(|| doc.get("servers"))
        .cloned();
    let Some(Value::Object(map)) = raw else {
        return Vec::new();
    };
    let mut out: Vec<String> = map.keys().cloned().collect();
    out.sort();
    out
}

/// Read `{"Event": [{"matcher": …, "hooks": [{"command": …}]}]}`.
pub fn hooks_from(raw: &Value, file: &str) -> Vec<Hook> {
    let Some(map) = raw.as_object() else {
        return Vec::new();
    };
    let mut events: Vec<String> = map.keys().cloned().collect();
    events.sort();
    let mut out = Vec::new();
    for ev in events {
        for c in commands_under(&map[&ev], 0) {
            out.push(Hook {
                event: ev.clone(),
                command: c,
                file: file.to_string(),
            });
            if out.len() >= 256 {
                return out;
            }
        }
    }
    out
}

/// Collect command strings at any depth (bounded).
pub fn commands_under(v: &Value, depth: usize) -> Vec<String> {
    if depth > 8 {
        return Vec::new();
    }
    let mut out = Vec::new();
    match v {
        Value::Object(t) => {
            for k in ["command", "cmd", "bash", "powershell"] {
                if let Some(Value::String(c)) = t.get(k) {
                    if !c.is_empty() {
                        out.push(c.clone());
                    }
                }
                if let Some(Value::Array(a)) = t.get(k) {
                    let parts: Vec<String> = a
                        .iter()
                        .filter_map(|p| p.as_str().map(str::to_string))
                        .collect();
                    if !parts.is_empty() {
                        out.push(parts.join(" "));
                    }
                }
            }
            let mut keys: Vec<&String> = t.keys().collect();
            keys.sort();
            for k in keys {
                if matches!(k.as_str(), "command" | "cmd" | "bash" | "powershell") {
                    continue;
                }
                out.extend(commands_under(&t[k], depth + 1));
            }
        }
        Value::Array(a) => {
            for e in a {
                out.extend(commands_under(e, depth + 1));
            }
        }
        _ => {}
    }
    out
}

// ---- marketplaces

#[derive(Debug, Default, Clone)]
struct MkSource {
    source: String,
    repo: String,
    url: String,
    path: String,
}

impl MkSource {
    fn from_value(v: &Value) -> MkSource {
        MkSource {
            source: get_str(v, "source").unwrap_or_default(),
            repo: get_str(v, "repo").unwrap_or_default(),
            url: get_str(v, "url").unwrap_or_default(),
            path: get_str(v, "path").unwrap_or_default(),
        }
    }
}

fn scan_marketplaces(inv: &mut Inventory, t: &dyn Tree) {
    let p = join(&[CLAUDE_PLUGINS, "known_marketplaces.json"]);
    let Ok((b, trunc)) = t.read(&p, MAX_REGISTRY_BYTES) else {
        return;
    };
    if trunc {
        inv.problems.push(format!(
            "{}: exceeds size bound, not parsed",
            t.ref_path(&p)
        ));
        return;
    }
    let Ok(doc) = serde_json::from_slice::<Value>(&b) else {
        inv.problems
            .push(format!("{}: invalid JSON", t.ref_path(&p)));
        return;
    };
    let Some(Value::Object(map)) = doc.get("plugins") else {
        // Top-level map of name -> {source, lastUpdated}.
        let Value::Object(top) = &doc else {
            inv.problems
                .push(format!("{}: invalid JSON", t.ref_path(&p)));
            return;
        };
        let mut names: Vec<String> = top.keys().cloned().collect();
        names.sort();
        for n in names {
            let entry = &top[&n];
            let src = entry
                .get("source")
                .map(MkSource::from_value)
                .unwrap_or_default();
            let updated = get_str(entry, "lastUpdated").unwrap_or_default();
            inv.marketplaces
                .push(marketplace(&n, &src, &updated, &t.ref_path(&p)));
        }
        return;
    };
    let _ = map;
}

fn scan_claude_settings_marketplaces(inv: &mut Inventory, t: &dyn Tree) {
    for sp in [".claude/settings.json", ".claude/settings.local.json"] {
        let Ok((b, trunc)) = t.read(sp, MAX_MANIFEST_BYTES) else {
            continue;
        };
        if trunc {
            continue;
        }
        let Ok(doc) = serde_json::from_slice::<Value>(&strip_jsonc(&b)) else {
            continue; // settings parse errors are the MCP audit's to report
        };
        let Some(Value::Object(extra)) = doc.get("extraKnownMarketplaces") else {
            continue;
        };
        let mut names: Vec<String> = extra.keys().cloned().collect();
        names.sort();
        for n in names {
            let src = extra[&n]
                .get("source")
                .map(MkSource::from_value)
                .unwrap_or_default();
            let m = marketplace(&n, &src, "", &t.ref_path(sp));
            let dup = inv.marketplaces.iter().any(|k| {
                k.host == m.host && k.name == m.name && k.location.eq_ignore_ascii_case(&m.location)
            });
            if !dup {
                inv.marketplaces.push(m);
            }
        }
    }
}

fn marketplace(name: &str, s: &MkSource, updated: &str, evidence: &str) -> Marketplace {
    let location = first_non_empty([s.repo.as_str(), s.url.as_str(), s.path.as_str()]);
    let kind = if s.source.is_empty() {
        "unknown".to_string()
    } else {
        s.source.to_ascii_lowercase()
    };
    Marketplace {
        host: "claude-code".into(),
        name: name.to_string(),
        kind: kind.clone(),
        location,
        default: name == DEFAULT_MARKETPLACE_NAME
            && kind == "github"
            && s.repo.eq_ignore_ascii_case(DEFAULT_MARKETPLACE_REPO),
        updated: updated.to_string(),
        evidence: evidence.to_string(),
    }
}

// ---- skills and other markdown definitions

pub fn scan_skills(inv: &mut Inventory, t: &dyn Tree) {
    for (host, kind, dir) in [
        ("claude-code", "skill", ".claude/skills"),
        ("claude-code", "agent", ".claude/agents"),
        ("claude-code", "command", ".claude/commands"),
        ("codex-cli", "skill", ".codex/skills"),
        ("kiro", "skill", ".kiro/skills"),
    ] {
        if let Some(e) = t.stat(dir) {
            if e.is_dir {
                inv.roots_seen.push(t.ref_path(dir));
                add_skill_dir(inv, t, host, kind, dir, "", 4);
            }
        }
    }
}

/// Record every markdown file under `dir` (to `max_depth`) and read it for
/// hidden content.
pub fn add_skill_dir(
    inv: &mut Inventory,
    t: &dyn Tree,
    host: &str,
    kind: &str,
    dir: &str,
    plugin: &str,
    max_depth: usize,
) {
    #[allow(clippy::too_many_arguments)]
    fn walk(
        inv: &mut Inventory,
        t: &dyn Tree,
        host: &str,
        kind: &str,
        dir: &str,
        plugin: &str,
        depth: usize,
        max_depth: usize,
    ) {
        if depth > max_depth {
            return;
        }
        for e in t.list(dir) {
            let p = join(&[dir, &e.name]);
            if e.is_link {
                continue;
            }
            if e.is_dir {
                if matches!(
                    e.name.to_ascii_lowercase().as_str(),
                    "node_modules" | ".git" | "tests" | "test" | "__tests__"
                ) {
                    continue;
                }
                walk(inv, t, host, kind, &p, plugin, depth + 1, max_depth);
                continue;
            }
            let ln = e.name.to_ascii_lowercase();
            if !ln.ends_with(".md") && !ln.ends_with(".mdc") {
                continue;
            }
            if inv.skills.len() >= MAX_SKILL_FILES {
                inv.problems.push(format!(
                    "more than {MAX_SKILL_FILES} skill/agent/command files; the rest were not read"
                ));
                return;
            }
            let mut s = Skill {
                host: host.to_string(),
                kind: kind.to_string(),
                name: skill_name(dir, &p),
                plugin: plugin.to_string(),
                path: t.ref_path(&p),
                size: e.size,
                sha256: String::new(),
                hidden: HiddenSignals::default(),
            };
            match t.read(&p, MAX_MANIFEST_BYTES) {
                Ok((b, trunc)) => {
                    s.sha256 = t.sha256(&p);
                    s.hidden = scan_hidden(&String::from_utf8_lossy(&b), &p);
                    if trunc {
                        inv.problems.push(format!(
                            "{}: larger than {MAX_MANIFEST_BYTES} bytes; the first {MAX_MANIFEST_BYTES} were read",
                            t.ref_path(&p)
                        ));
                    }
                }
                Err(err) => {
                    inv.problems.push(format!("{}: {err}", t.ref_path(&p)));
                }
            }
            inv.skills.push(s);
        }
    }
    walk(inv, t, host, kind, dir, plugin, 1, max_depth);
}

fn skill_name(root: &str, p: &str) -> String {
    let rel = p.strip_prefix(root).unwrap_or(p).trim_start_matches('/');
    if let Some(i) = rel.find('/') {
        if i > 0 {
            return rel[..i].to_string();
        }
    }
    stem(rel)
}

// ---- Gemini CLI extensions and Codex plugins

pub fn scan_gemini_extensions(inv: &mut Inventory, t: &dyn Tree) {
    let root = ".gemini/extensions";
    let Some(e) = t.stat(root) else {
        return;
    };
    if !e.is_dir {
        return;
    }
    inv.roots_seen.push(t.ref_path(root));
    let mut n = 0usize;
    for e in t.list(root) {
        if !e.is_dir {
            continue;
        }
        n += 1;
        if n > MAX_PLUGIN_DIRS {
            inv.problems.push(format!(
                "{}: more than {MAX_PLUGIN_DIRS} extensions, the rest were not read",
                t.ref_path(root)
            ));
            return;
        }
        let dir = join(&[root, &e.name]);
        let mut p = Plugin {
            host: "gemini-cli".into(),
            name: e.name.clone(),
            dir: t.ref_path(&dir),
            present: true,
            ..Default::default()
        };
        let mf = join(&[&dir, "gemini-extension.json"]);
        let Ok((b, trunc)) = t.read(&mf, MAX_MANIFEST_BYTES) else {
            p.notes.push("gemini-extension.json not readable".into());
            inv.unsupported.push(format!(
                "{}: no readable gemini-extension.json; extension not analyzed",
                t.ref_path(&dir)
            ));
            inv.plugins.push(p);
            continue;
        };
        if trunc {
            p.notes.push("gemini-extension.json not readable".into());
            inv.unsupported.push(format!(
                "{}: no readable gemini-extension.json; extension not analyzed",
                t.ref_path(&dir)
            ));
            inv.plugins.push(p);
            continue;
        }
        p.manifest_sha = t.sha256(&mf);
        let mut ctx: Vec<String> = vec!["GEMINI.md".into()];
        if let Ok(doc) = serde_json::from_slice::<Value>(&strip_jsonc(&b)) {
            if let Some(name) = get_str(&doc, "name") {
                if !name.is_empty() {
                    p.name = name;
                }
            }
            if let Some(v) = get_str(&doc, "version") {
                p.version = v;
            }
            p.mcp_servers = server_names(&b);
            match doc.get("contextFileName") {
                Some(Value::String(one)) if !one.is_empty() => ctx = vec![one.clone()],
                Some(Value::Array(a)) if !a.is_empty() => {
                    ctx = a
                        .iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect();
                }
                _ => {}
            }
        }
        if let Ok((ib, trunc)) = t.read(
            &join(&[&dir, ".gemini-extension-install.json"]),
            MAX_MANIFEST_BYTES,
        ) {
            if !trunc {
                if let Ok(ir) = serde_json::from_slice::<Value>(&ib) {
                    if let Some(src) = get_str(&ir, "source") {
                        p.marketplace = src;
                    }
                    p.registered = true;
                    if let Some(ty) = get_str(&ir, "type") {
                        if !ty.is_empty() {
                            p.notes.push(format!("install type: {ty}"));
                        }
                    }
                }
            }
        }
        for c in &ctx {
            let Some(r) = inside(c) else {
                continue;
            };
            let cp = join(&[&dir, &r]);
            let Some(st) = t.stat(&cp) else {
                continue;
            };
            if st.is_dir {
                continue;
            }
            if let Ok((cb, _)) = t.read(&cp, MAX_MANIFEST_BYTES) {
                inv.skills.push(Skill {
                    host: "gemini-cli".into(),
                    kind: "context".into(),
                    name: r.clone(),
                    plugin: p.name.clone(),
                    path: t.ref_path(&cp),
                    size: st.size,
                    sha256: t.sha256(&cp),
                    hidden: scan_hidden(&String::from_utf8_lossy(&cb), &cp),
                });
            }
        }
        add_skill_dir(
            inv,
            t,
            "gemini-cli",
            "command",
            &join(&[&dir, "commands"]),
            &p.name.clone(),
            3,
        );
        inv.plugins.push(p);
    }
}

/// Record that a Codex plugin store exists. Its on-disk layout is not
/// documented well enough to parse without guessing, so it is reported
/// as UNSUPPORTED rather than half-read.
pub fn scan_codex_plugins(inv: &mut Inventory, t: &dyn Tree) {
    let root = ".codex/plugins";
    if let Some(e) = t.stat(root) {
        if e.is_dir && !t.list(root).is_empty() {
            inv.roots_seen.push(t.ref_path(root));
            inv.unsupported.push(format!(
                "{}: Codex plugin store present; its layout is not parsed by this build (UNSUPPORTED). The files are in the evidence for manual review.",
                t.ref_path(root)
            ));
        }
    }
}
