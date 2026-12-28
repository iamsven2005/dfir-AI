//! VS Code-family extension inventory: registry (`extensions.json`),
//! `package.json` manifests, entry-file resolution and `contributes`.

use super::*;
use serde_json::Value;

pub const REG_MICROSOFT: &str = "vs-marketplace";
pub const REG_OPEN: &str = "open-vsx-or-vendor";

pub struct Editor {
    pub id: &'static str,
    pub dir: &'static str, // relative to the home
    pub registry: &'static str,
}

pub const EDITORS: &[Editor] = &[
    Editor {
        id: "vscode",
        dir: ".vscode/extensions",
        registry: REG_MICROSOFT,
    },
    Editor {
        id: "vscode-insiders",
        dir: ".vscode-insiders/extensions",
        registry: REG_MICROSOFT,
    },
    Editor {
        id: "vscode-server",
        dir: ".vscode-server/extensions",
        registry: REG_MICROSOFT,
    },
    Editor {
        id: "vscode-server-insiders",
        dir: ".vscode-server-insiders/extensions",
        registry: REG_MICROSOFT,
    },
    Editor {
        id: "vscodium",
        dir: ".vscode-oss/extensions",
        registry: REG_OPEN,
    },
    Editor {
        id: "vscodium-server",
        dir: ".vscodium-server/extensions",
        registry: REG_OPEN,
    },
    Editor {
        id: "cursor",
        dir: ".cursor/extensions",
        registry: REG_OPEN,
    },
    Editor {
        id: "cursor-server",
        dir: ".cursor-server/extensions",
        registry: REG_OPEN,
    },
    Editor {
        id: "windsurf",
        dir: ".windsurf/extensions",
        registry: REG_OPEN,
    },
    Editor {
        id: "windsurf-server",
        dir: ".windsurf-server/extensions",
        registry: REG_OPEN,
    },
    Editor {
        id: "kiro",
        dir: ".kiro/extensions",
        registry: REG_OPEN,
    },
    Editor {
        id: "trae",
        dir: ".trae/extensions",
        registry: REG_OPEN,
    },
    Editor {
        id: "positron",
        dir: ".positron/extensions",
        registry: REG_OPEN,
    },
];

#[derive(Debug, Default, Clone)]
pub struct Metadata {
    pub installed_timestamp: f64,
    pub source: String,
    pub publisher_display_name: String,
    pub is_pre_release_version: bool,
    pub pre_release: bool,
}

impl Metadata {
    fn from_value(v: &Value) -> Metadata {
        Metadata {
            installed_timestamp: v
                .get("installedTimestamp")
                .and_then(Value::as_f64)
                .unwrap_or(0.0),
            source: get_str(v, "source").unwrap_or_default(),
            publisher_display_name: get_str(v, "publisherDisplayName").unwrap_or_default(),
            is_pre_release_version: get_bool(v, "isPreReleaseVersion"),
            pre_release: get_bool(v, "preRelease"),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct RegistryEntry {
    pub id: String,
    pub version: String,
    pub location_path: String,
    pub relative_location: String,
    pub metadata: Metadata,
}

impl RegistryEntry {
    fn from_value(v: &Value) -> RegistryEntry {
        let ident = v.get("identifier").cloned().unwrap_or(Value::Null);
        let loc = v.get("location").cloned().unwrap_or(Value::Null);
        RegistryEntry {
            id: get_str(&ident, "id").unwrap_or_default(),
            version: get_str(v, "version").unwrap_or_default(),
            location_path: first_non_empty([
                get_str(&loc, "path").unwrap_or_default().as_str(),
                get_str(&loc, "fsPath").unwrap_or_default().as_str(),
            ]),
            relative_location: get_str(v, "relativeLocation").unwrap_or_default(),
            metadata: v
                .get("metadata")
                .map(Metadata::from_value)
                .unwrap_or_default(),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct PackageJson {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub display_name: String,
    pub main: String,
    pub browser: String,
    pub activation_events: Vec<String>,
    pub contributes: Value,
    pub metadata: Option<Metadata>,
}

/// Decode field by field: a manifest with one field of the wrong type
/// (hostile or just sloppy) still yields everything else. Returns the
/// manifest and the names of fields whose type was unexpected.
pub fn parse_package_json(b: &[u8]) -> Result<(PackageJson, Vec<String>), String> {
    let raw: Value = serde_json::from_slice(&strip_jsonc(b)).map_err(|e| e.to_string())?;
    let Some(obj) = raw.as_object() else {
        return Err("expected a JSON object".into());
    };
    let mut m = PackageJson::default();
    let mut bad = Vec::new();
    let mut field = |name: &str, dst: &mut String| {
        if let Some(v) = obj.get(name) {
            match v.as_str() {
                Some(s) => *dst = s.to_string(),
                None => bad.push(name.to_string()),
            }
        }
    };
    field("name", &mut m.name);
    field("publisher", &mut m.publisher);
    field("version", &mut m.version);
    field("displayName", &mut m.display_name);
    field("main", &mut m.main);
    field("browser", &mut m.browser);
    if let Some(v) = obj.get("activationEvents") {
        match v.as_array() {
            Some(a) => {
                m.activation_events = a
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect();
                if a.iter().any(|x| !x.is_string()) {
                    bad.push("activationEvents".into());
                }
            }
            None => bad.push("activationEvents".into()),
        }
    }
    if let Some(v) = obj.get("__metadata") {
        if v.is_object() {
            m.metadata = Some(Metadata::from_value(v));
        } else {
            bad.push("__metadata".into());
        }
    }
    m.contributes = obj.get("contributes").cloned().unwrap_or(Value::Null);
    Ok((m, bad))
}

pub fn scan_editors(inv: &mut Inventory, t: &dyn Tree) {
    for ed in EDITORS {
        if let Some(e) = t.stat(ed.dir) {
            if e.is_dir {
                inv.roots_seen.push(t.ref_path(ed.dir));
                scan_editor(inv, t, ed);
            }
        }
    }
}

fn scan_editor(inv: &mut Inventory, t: &dyn Tree, ed: &Editor) {
    // The registry: what the editor believes is installed.
    let reg_path = join(&[ed.dir, "extensions.json"]);
    let mut by_dir: BTreeMap<String, RegistryEntry> = BTreeMap::new();
    let mut have_registry = false;
    if let Ok((b, trunc)) = t.read(&reg_path, MAX_REGISTRY_BYTES) {
        if trunc {
            inv.problems.push(format!(
                "{}: exceeds size bound, not parsed",
                t.ref_path(&reg_path)
            ));
        } else {
            match serde_json::from_slice::<Value>(&strip_jsonc(&b)) {
                Ok(Value::Array(list)) => {
                    have_registry = true;
                    for r in list {
                        let entry = RegistryEntry::from_value(&r);
                        let mut d = entry.relative_location.clone();
                        if d.is_empty() {
                            let p = entry.location_path.clone();
                            d = Path::new(&p)
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default();
                        }
                        if d.is_empty() || d == "." || d == "/" {
                            d = format!("{}-{}", entry.id.to_ascii_lowercase(), entry.version);
                        }
                        by_dir.insert(d, entry);
                    }
                }
                Ok(_) => inv.problems.push(format!(
                    "{}: invalid JSON: expected an array",
                    t.ref_path(&reg_path)
                )),
                Err(e) => inv
                    .problems
                    .push(format!("{}: invalid JSON: {e}", t.ref_path(&reg_path))),
            }
        }
    }

    // `.obsolete`: directories the editor has marked for removal.
    let mut obsolete: HashSet<String> = HashSet::new();
    if let Ok((b, _)) = t.read(&join(&[ed.dir, ".obsolete"]), MAX_MANIFEST_BYTES) {
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&b) {
            for (k, v) in map {
                if v.as_bool().unwrap_or(false) {
                    obsolete.insert(k);
                }
            }
        }
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut n = 0usize;
    for e in t.list(ed.dir) {
        if !e.is_dir || e.name.starts_with('.') {
            if e.is_link {
                inv.problems.push(format!(
                    "{}: symbolic link, not followed",
                    t.ref_path(&join(&[ed.dir, &e.name]))
                ));
            }
            continue;
        }
        n += 1;
        if n > MAX_EXTENSION_DIRS {
            inv.problems.push(format!(
                "{}: more than {MAX_EXTENSION_DIRS} extension directories, the rest were not read",
                t.ref_path(ed.dir)
            ));
            break;
        }
        seen.insert(e.name.clone());
        let (registered, r) = match by_dir.get(&e.name) {
            Some(r) => (true, r.clone()),
            None => (false, RegistryEntry::default()),
        };
        let mut x = read_extension(inv, t, ed, &e.name, registered, &r);
        x.registered = registered;
        x.registry_known = have_registry;
        if !have_registry {
            x.notes.push(
                "editor registry extensions.json not present: registration state unknown".into(),
            );
        }
        x.obsolete = obsolete.contains(&e.name);
        inv.extensions.push(x);
    }

    // Listed but absent: the editor thinks it is installed; the evidence
    // does not have it (removed, or not collected).
    for (d, r) in &by_dir {
        if seen.contains(d) {
            continue;
        }
        let mut x = Extension {
            editor: ed.id.to_string(),
            registry: ed.registry.to_string(),
            registered: true,
            dir: t.ref_path(&join(&[ed.dir, d])),
            id: r.id.to_ascii_lowercase(),
            version: r.version.clone(),
            ..Default::default()
        };
        apply_metadata(&mut x, &r.metadata);
        let (pub_, name) = split_id(&x.id);
        x.publisher = pub_;
        x.name = name;
        x.notes
            .push("listed in extensions.json but the directory is not in the evidence".into());
        inv.extensions.push(x);
    }
}

pub fn apply_metadata(x: &mut Extension, m: &Metadata) {
    if x.installed_at.is_empty() {
        x.installed_at = ms_time(m.installed_timestamp);
    }
    if x.source.is_empty() {
        x.source = m.source.to_ascii_lowercase();
    }
    if x.publisher_display_name.is_empty() {
        x.publisher_display_name = m.publisher_display_name.clone();
    }
    x.pre_release = x.pre_release || m.is_pre_release_version || m.pre_release;
}

fn read_extension(
    inv: &mut Inventory,
    t: &dyn Tree,
    ed: &Editor,
    dir_name: &str,
    registered: bool,
    r: &RegistryEntry,
) -> Extension {
    let dir = join(&[ed.dir, dir_name]);
    let mut x = Extension {
        editor: ed.id.to_string(),
        registry: ed.registry.to_string(),
        dir: t.ref_path(&dir),
        present: true,
        ..Default::default()
    };
    if registered {
        x.id = r.id.to_ascii_lowercase();
        x.version = r.version.clone();
        apply_metadata(&mut x, &r.metadata);
    }
    let pj = join(&[&dir, "package.json"]);
    let (b, trunc) = match t.read(&pj, MAX_MANIFEST_BYTES) {
        Ok(v) => v,
        Err(e) => {
            x.notes.push(format!("package.json not readable: {e}"));
            inv.unsupported.push(format!(
                "{}: no readable package.json; extension not analyzed",
                t.ref_path(&dir)
            ));
            if x.id.is_empty() {
                x.id = dir_name.to_ascii_lowercase();
            }
            return x;
        }
    };
    if trunc {
        inv.problems.push(format!(
            "{}: exceeds size bound, not parsed",
            t.ref_path(&pj)
        ));
        if x.id.is_empty() {
            x.id = dir_name.to_ascii_lowercase();
        }
        return x;
    }
    x.package_sha256 = t.sha256(&pj);
    let (m, bad_fields) = match parse_package_json(&b) {
        Ok(v) => v,
        Err(e) => {
            inv.problems
                .push(format!("{}: invalid JSON: {e}", t.ref_path(&pj)));
            if x.id.is_empty() {
                x.id = dir_name.to_ascii_lowercase();
            }
            return x;
        }
    };
    for f in bad_fields {
        x.notes.push(format!(
            "package.json field {f} has an unexpected type; ignored"
        ));
    }
    x.publisher = m.publisher.clone();
    x.name = m.name.clone();
    x.display_name = m.display_name.clone();
    if x.id.is_empty() {
        if !m.publisher.is_empty() && !m.name.is_empty() {
            x.id = format!("{}.{}", m.publisher, m.name).to_ascii_lowercase();
        } else {
            x.id = dir_name.to_ascii_lowercase();
        }
    }
    if x.version.is_empty() {
        x.version = m.version.clone();
    } else if !m.version.is_empty() && m.version != x.version {
        x.notes.push(format!(
            "registry says version {}, package.json says {}",
            x.version, m.version
        ));
    }
    if x.publisher.is_empty() {
        x.publisher = split_id(&x.id).0;
    }
    if let Some(md) = &m.metadata {
        apply_metadata(&mut x, md);
    }
    x.activation_events = cap_strings(m.activation_events.clone(), 64);
    x.startup_activation = m
        .activation_events
        .iter()
        .any(|a| a == "*" || a == "onStartupFinished");
    x.contributes = parse_contributes(&m.contributes);

    // Entry files: resolved inside the extension directory only.
    let mut main_code: Option<Vec<u8>> = None;
    let mut browser_code: Option<Vec<u8>> = None;
    if !m.main.is_empty() {
        if let Some(rel) = resolve_entry(t, &dir, &m.main) {
            x.main = t.ref_path(&rel);
            if let Some(e) = t.stat(&rel) {
                x.main_size = e.size;
            }
            x.main_sha256 = t.sha256(&rel);
            main_code = read_code(t, &rel, &mut x);
        } else {
            x.notes.push(format!(
                "entry file {:?} not present in the evidence",
                m.main
            ));
        }
    }
    if !m.browser.is_empty() {
        if let Some(rel) = resolve_entry(t, &dir, &m.browser) {
            x.browser = t.ref_path(&rel);
            browser_code = read_code(t, &rel, &mut x);
        }
    }
    match (main_code.as_deref(), browser_code.as_deref()) {
        (Some(_), _) | (_, Some(_)) => {
            x.code_scanned = true;
            let mut sig = scan_code(main_code.as_deref().unwrap_or(&[]));
            sig.merge(scan_code(browser_code.as_deref().unwrap_or(&[])));
            x.signals = sig;
        }
        _ if m.main.is_empty() && m.browser.is_empty() => {
            // Declarative extensions (themes, grammars, snippets) have no code.
            x.code_scanned = true;
        }
        _ => {
            inv.unsupported.push(format!(
                "{}: entry file not available; code heuristics not run",
                x.dir
            ));
        }
    }
    x
}

fn read_code(t: &dyn Tree, rel: &str, x: &mut Extension) -> Option<Vec<u8>> {
    match t.read(rel, MAX_CODE_BYTES) {
        Ok((b, trunc)) => {
            if trunc {
                x.notes.push(format!(
                    "entry file larger than {MAX_CODE_BYTES} bytes: the first {MAX_CODE_BYTES} bytes were scanned"
                ));
            }
            Some(b)
        }
        Err(e) => {
            x.notes.push(format!("entry file not readable: {e}"));
            None
        }
    }
}

/// Resolve a manifest `main` the Node way: the path, then `.js`/`.cjs`/`.mjs`,
/// then `index.js` inside it.
pub fn resolve_entry(t: &dyn Tree, dir: &str, ref_: &str) -> Option<String> {
    let r = inside(ref_)?;
    let base = join(&[dir, &r]);
    for cand in [
        base.clone(),
        format!("{base}.js"),
        format!("{base}.cjs"),
        format!("{base}.mjs"),
        format!("{base}/index.js"),
    ] {
        if let Some(e) = t.stat(&cand) {
            if !e.is_dir && !e.is_link {
                return Some(cand);
            }
        }
    }
    None
}

pub fn parse_contributes(raw: &Value) -> Contributes {
    let mut c = Contributes::default();
    let Some(obj) = raw.as_object() else {
        return c;
    };
    if let Some(Value::Array(a)) = obj.get("commands") {
        c.commands = a.len();
    }
    let pick = |arr: Option<&Value>, keys: &[&str]| -> Vec<String> {
        let mut out = Vec::new();
        if let Some(Value::Array(a)) = arr {
            for item in a {
                let mut v = String::new();
                for k in keys {
                    if let Some(s) = get_str(item, k) {
                        if !s.is_empty() {
                            v = s;
                            break;
                        }
                    }
                }
                if !v.is_empty() {
                    out.push(v);
                }
            }
        }
        out
    };
    c.mcp_server_providers = cap_strings(
        pick(obj.get("mcpServerDefinitionProviders"), &["id", "label"]),
        64,
    );
    c.chat_participants = cap_strings(pick(obj.get("chatParticipants"), &["id", "name"]), 64);
    c.language_model_tools = cap_strings(
        obj.get("languageModelTools")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|i| get_str(i, "name"))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        256,
    );
    c
}
