//! Findings derived from the inventory. Heuristics, deliberately
//! conservative: each names what it saw so an analyst can check it in
//! the entry file. None of them is proof of compromise on its own.
//!
//! Port of `.reference/internal/extinv/rules.go`.

use super::*;
use std::sync::OnceLock;

#[allow(clippy::too_many_arguments)]
fn finding(
    id: &str,
    sev: &str,
    title: &str,
    desc: String,
    refs: Vec<String>,
    attack: &str,
    atlas: &str,
    fp: &str,
    related: Vec<String>,
) -> Finding {
    Finding {
        rule_id: id.to_string(),
        severity: sev.to_string(),
        title: title.to_string(),
        description: desc,
        evidence_refs: refs,
        status: STATE_OBSERVED.to_string(),
        endpoint_corroboration: STATE_UNKNOWN.to_string(),
        mitre_attack: if attack.is_empty() {
            None
        } else {
            Some(attack.to_string())
        },
        mitre_atlas: if atlas.is_empty() {
            None
        } else {
            Some(atlas.to_string())
        },
        false_positive_notes: Some(fp.to_string()),
        related,
        ..Default::default()
    }
}

fn ext_label(x: &Extension) -> String {
    let mut l = x.id.clone();
    if !x.version.is_empty() {
        l.push('@');
        l.push_str(&x.version);
    }
    format!("{l} ({})", x.editor)
}

/// Run every rule over the inventory.
pub fn evaluate(inv: &Inventory) -> Vec<Finding> {
    let mut out = Vec::new();
    for x in &inv.extensions {
        out.extend(extension_findings(x));
    }
    let mut scripts: HashMap<String, ScriptVerdict> = HashMap::new();
    for p in &inv.plugins {
        out.extend(plugin_findings(p, &mut scripts));
    }
    for s in &inv.skills {
        out.extend(skill_findings(s));
    }
    for m in &inv.marketplaces {
        if m.default {
            continue;
        }
        out.push(finding(
            "PLUGIN_MARKETPLACE_UNTRUSTED",
            "INFO",
            "Plugin Marketplace From a Non-Default Source",
            format!(
                "Marketplace {:?} ({} {}) was added to {} alongside the built-in one. Every plugin installed from it runs its hooks and MCP servers with the agent's privileges; whoever controls that source controls the next update.",
                m.name, m.kind, m.location, m.host
            ),
            vec![m.evidence.clone()],
            "T1195.002",
            "AML.T0010.005",
            "Teams and plugin authors add their own marketplaces routinely; check that you recognize the source.",
            vec!["marketplace: ".to_string() + &m.name, "source: ".to_string() + &m.location],
        ));
    }
    out
}

fn extension_findings(x: &Extension) -> Vec<Finding> {
    let mut out = Vec::new();
    let refs: Vec<String> = if x.main.is_empty() {
        vec![x.dir.clone()]
    } else {
        vec![x.main.clone()]
    };
    let mut rel = vec![
        "extension: ".to_string() + &x.id,
        "editor: ".to_string() + &x.editor,
    ];
    if !x.version.is_empty() {
        rel.push("version: ".to_string() + &x.version);
    }
    let s = &x.signals;

    // EXTENSION_INVISIBLE_CODE
    if s.invisible_run >= INVISIBLE_RUN_THRESHOLD
        || (s.pua_run >= PUA_RUN_THRESHOLD && (s.decoder || s.dynamic_exec))
    {
        let mut sev = "HIGH";
        let mut extra = String::new();
        if s.decoder && s.dynamic_exec {
            sev = "CRITICAL";
            extra = " The same code does arithmetic on the variation-selector ranges (a decoder) and executes strings dynamically — the GlassWorm loader shape.".to_string();
        }
        let what = if s.invisible_run >= INVISIBLE_RUN_THRESHOLD {
            format!(
                "a run of {} consecutive invisible characters (variation selectors, tag, zero-width or filler code points; {} in total)",
                s.invisible_run, s.invisible_total
            )
        } else {
            format!(
                "a run of {} consecutive private-use characters next to dynamic code execution",
                s.pua_run
            )
        };
        let mut r = refs.clone();
        if s.invisible_offset >= 0 && !x.main.is_empty() {
            r[0] = format!("{} @{}", x.main, s.invisible_offset);
        }
        out.push(finding(
            "EXTENSION_INVISIBLE_CODE",
            sev,
            "Invisible Characters Hidden in Extension Code",
            format!(
                "Extension {} carries {what} in its entry code. Characters that render as nothing can carry a whole program inside what looks like an empty string; the GlassWorm worm (Oct 2025) spread through Open VSX and VS Code extensions this way and stole developer tokens.{extra}",
                ext_label(x)
            ),
            r,
            "T1027",
            "",
            "Legitimate code does not contain long runs of invisible characters; localized text and emoji produce isolated ones. Inspect the bytes at the offset.",
            rel.clone(),
        ));
    }

    // EXTENSION_OBFUSCATED_LOADER
    if !s.loader.is_empty() {
        let sev = if s.loader.len() >= 2 {
            "CRITICAL"
        } else {
            "HIGH"
        };
        let mut rel2 = rel.clone();
        rel2.extend(s.loader.iter().cloned());
        out.push(finding(
            "EXTENSION_OBFUSCATED_LOADER",
            sev,
            "Extension Code Decodes or Fetches Code and Runs It",
            format!(
                "Extension {}: {}. An extension runs with the editor's access to every file, terminal and token in the workspace; a loader that only reveals its code at run time is how second stages are delivered.",
                ext_label(x),
                s.loader.join("; ")
            ),
            refs.clone(),
            "T1059.007",
            "",
            "Some bundlers and license checks evaluate generated code; read the surrounding code before concluding.",
            rel2,
        ));
    }

    // EXTENSION_SIDELOADED_UNSIGNED
    if x.present && x.source == "vsix" {
        out.push(finding(
            "EXTENSION_SIDELOADED_UNSIGNED",
            "INFO",
            "Extension Installed From a VSIX File",
            format!(
                "Extension {} was installed from a VSIX file rather than from the editor's marketplace. Marketplace review and publisher verification did not apply; where the file came from is the question.",
                ext_label(x)
            ),
            vec![x.dir.clone()],
            "T1195.002",
            "",
            "Internal and pre-release builds are distributed as VSIX files.",
            rel.clone(),
        ));
    } else if x.present && !x.registered && x.registry_known {
        out.push(finding(
            "EXTENSION_SIDELOADED_UNSIGNED",
            "INFO",
            "Extension Directory Not in the Editor's Registry",
            format!(
                "Extension directory {} is not listed in the editor's extensions.json, so the editor recorded no install source or time for it. A directory copied in by hand (or by malware) looks like this; so does a leftover from an uninstall.",
                x.dir
            ),
            vec![x.dir.clone()],
            "T1195.002",
            "",
            "Editors leave directories behind after uninstall and update; compare with the version the registry lists.",
            rel.clone(),
        ));
    } else if x.present && x.registered && x.source.is_empty() {
        out.push(finding(
            "EXTENSION_SIDELOADED_UNSIGNED",
            "INFO",
            "Extension Install Source Not Recorded",
            format!(
                "The editor's registry lists {} without an install source. Older editors and some forks do not record one; it cannot be told apart from a sideload here.",
                ext_label(x)
            ),
            vec![x.dir.clone()],
            "T1195.002",
            "",
            "Common on older VS Code builds and forks.",
            rel.clone(),
        ));
    }

    // EXTENSION_STARTUP_ACTIVATION_WITH_NETWORK
    if x.startup_activation && s.network {
        out.push(finding(
            "EXTENSION_STARTUP_ACTIVATION_WITH_NETWORK",
            "LOW",
            "Extension Starts With the Editor and Uses the Network",
            format!(
                "Extension {} activates on every editor start ({}) and its entry code contains network calls. It runs before you open anything and can reach the internet without any action from you.",
                ext_label(x),
                startup_events(&x.activation_events).join(", ")
            ),
            refs,
            "",
            "",
            "Very common: telemetry, update checks and language servers do this. Context for the other findings, not a problem by itself.",
            rel,
        ));
    }
    out
}

fn startup_events(ev: &[String]) -> Vec<String> {
    ev.iter()
        .filter(|e| e.as_str() == "*" || e.as_str() == "onStartupFinished")
        .cloned()
        .collect()
}

// ---- plugin hooks

fn plugin_script_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\$\{?CLAUDE_PLUGIN_ROOT\}?/([A-Za-z0-9._/-]+\.(?:sh|bash|zsh|js|mjs|cjs|ts|py|rb|ps1|pl|cmd))").unwrap()
    })
}

fn subshell_fetch_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b((ba|z|da)?sh|eval|source)\s+(-c\s+)?["']?\$\(\s*(curl|wget)\b|<\(\s*(curl|wget)\b"#).unwrap()
    })
}

fn shell_verb_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^((ba|z|da|k)?sh|iex|invoke-expression|python[0-9.]*|node|perl|ruby|pwsh|powershell)$").unwrap())
}

fn script_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|base64|xxd|base32|gunzip|zcat|eval|iex|frombase64string|sh|bash|zsh|python[0-9.]*|node|perl|chmod)\b").unwrap()
    })
}

const FETCH_VERBS: &[&str] = &[
    "curl",
    "wget",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
];

fn startup_hook_events(ev: &str) -> bool {
    matches!(
        ev,
        "SessionStart" | "UserPromptSubmit" | "Setup" | "Notification"
    )
}

/// A download stage whose output flows, through an unbroken pipeline, into
/// an interpreter — judged on the command as the shell parses it, so
/// `grep -E 'curl|sh'` (a pattern) is not a pipeline.
fn pipes_download_to_shell(cmd: &str) -> bool {
    if subshell_fetch_re().is_match(cmd) {
        return true;
    }
    let mut fetching = false;
    for st in stages(&strip(&expand_vars_from_assignments(cmd))) {
        if !st.piped {
            fetching = false;
        }
        let mut v = verb(&st.text).to_ascii_lowercase();
        let fields: Vec<&str> = st.text.split_whitespace().collect();
        if v == "sudo" && fields.len() > 1 {
            v = fields[1].to_ascii_lowercase();
        }
        if fetching && shell_verb_re().is_match(&v) {
            return true;
        }
        if FETCH_VERBS.contains(&v.as_str()) {
            fetching = true;
        }
    }
    false
}

/// Judge the hook command itself. `strong` = remote code or a decoded
/// payload is executed; network alone is weaker.
pub fn hook_risk(cmd: &str) -> (Vec<String>, bool) {
    let mut why = Vec::new();
    let mut strong = false;
    if pipes_download_to_shell(cmd) || download_then_execute(cmd) {
        why.push("downloads code and runs it".to_string());
        strong = true;
    }
    if executes_decoded(&strip(cmd)) || !find_in_command(cmd).is_empty() {
        why.push("decodes and runs an embedded payload".to_string());
        strong = true;
    }
    if !strong && is_outbound(cmd) {
        why.push("opens a network connection".to_string());
    }
    (why, strong)
}

#[derive(Debug, Clone, Default)]
struct ScriptVerdict {
    why: Vec<String>,
    strong: bool,
}

fn hook_script_risk(
    p: &Plugin,
    cmd: &str,
    cache: &mut HashMap<String, ScriptVerdict>,
) -> (Vec<String>, bool) {
    let mut why = Vec::new();
    let mut strong = false;
    let Some(tree) = &p.tree else {
        return (why, strong);
    };
    if self_referential_path(&p.dir) {
        return (why, strong);
    }
    for caps in plugin_script_re().captures_iter(cmd).take(4) {
        let Some(m) = caps.get(1) else { continue };
        let Some(rel) = inside(m.as_str()) else {
            continue;
        };
        let key = format!("{}\0{rel}", p.dir);
        let v = match cache.get(&key) {
            Some(v) => v.clone(),
            None => {
                let v = judge_script(&**tree, &p.rel, &rel);
                cache.insert(key, v.clone());
                v
            }
        };
        why.extend(v.why);
        strong = strong || v.strong;
    }
    (why, strong)
}

fn judge_script(tree: &dyn Tree, plugin_rel: &str, rel: &str) -> ScriptVerdict {
    let mut v = ScriptVerdict::default();
    let Ok((b, _)) = tree.read(&join(&[plugin_rel, rel]), 1 << 20) else {
        return v;
    };
    let ext = Path::new(rel)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    if matches!(ext.as_str(), ".js" | ".mjs" | ".cjs" | ".ts") {
        let s = scan_code(&b);
        if !s.loader.is_empty() {
            v.why.push(format!("{rel}: {}", s.loader.join("; ")));
            v.strong = true;
        }
        if s.invisible_run >= INVISIBLE_RUN_THRESHOLD {
            v.why.push(format!(
                "{rel} hides {} consecutive invisible characters",
                s.invisible_run
            ));
            v.strong = true;
        }
        return v;
    }
    // Shell and other scripts: only the lines that download, decode or run
    // an interpreter are parsed, one line at a time.
    let mut sel: Vec<String> = Vec::new();
    for line in String::from_utf8_lossy(&b).split('\n') {
        if sel.len() >= 2000 {
            break;
        }
        if line.len() > 4096 || !script_line_re().is_match(line) {
            continue;
        }
        sel.push(line.to_string());
        if !v.strong && pipes_download_to_shell(line) {
            v.why.push(format!("{rel} downloads code and runs it"));
            v.strong = true;
        } else if !v.strong && executes_decoded(&strip(line)) {
            v.why
                .push(format!("{rel} decodes and runs an embedded payload"));
            v.strong = true;
        }
    }
    if !v.strong && download_then_execute(&sel.join("\n")) {
        v.why.push(format!("{rel} downloads a file and runs it"));
        v.strong = true;
    }
    v
}

fn plugin_findings(p: &Plugin, scripts: &mut HashMap<String, ScriptVerdict>) -> Vec<Finding> {
    let mut out = Vec::new();
    for h in &p.hooks {
        let (mut why, mut strong) = hook_risk(&h.command);
        let (why2, strong2) = hook_script_risk(p, &h.command, scripts);
        why.extend(why2);
        strong = strong || strong2;
        if why.is_empty() {
            continue;
        }
        let startup = startup_hook_events(&h.event);
        let mut sev = "MEDIUM";
        if strong && startup {
            sev = "CRITICAL";
        } else if strong {
            sev = "HIGH";
        }
        if !p.registered && sev != "MEDIUM" {
            sev = match sev {
                "CRITICAL" => "HIGH",
                "HIGH" => "MEDIUM",
                _ => sev,
            };
        }
        let label = if p.marketplace.is_empty() {
            p.name.clone()
        } else {
            format!("{}@{}", p.name, p.marketplace)
        };
        let mut desc = format!(
            "Plugin {label} ({}) registers a {} hook that runs `{}`. Risk: {}.",
            p.host,
            h.event,
            excerpt(&h.command),
            why.join("; ")
        );
        if startup {
            desc.push_str(
                " It fires when a session starts or a prompt is sent — no tool call, no approval.",
            );
        }
        if !p.registered {
            desc.push_str(" The plugin is not in the install registry (cache leftover or unknown state), so the hook may not be active.");
        }
        out.push(finding(
            "PLUGIN_HOOK_EXECUTES_REMOTE",
            sev,
            "Agent Plugin Hook Downloads or Decodes Code and Runs It",
            desc,
            vec![first_non_empty([h.file.as_str(), p.dir.as_str()])],
            "T1105",
            "AML.T0010.005",
            "Plugins that install a helper on first run use network hooks; the signal is a pipe into a shell, a decoded payload, or a download at session start.",
            vec!["plugin: ".to_string() + &label, "event: ".to_string() + &h.event],
        ));
    }
    out
}

fn secretish_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9_\-+/=]{24,}").unwrap())
}

/// At most 120 characters, long tokens masked — enough to recognize a
/// command, never enough to carry a secret into a report.
pub fn excerpt(s: &str) -> String {
    let collapsed: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let masked = secretish_re()
        .replace_all(&collapsed, |caps: &regex::Captures| {
            let t = &caps[0];
            if t.contains('/') && !t.contains(['+', '=']) {
                t.to_string()
            } else {
                format!("{}…", &t[..4.min(t.len())])
            }
        })
        .into_owned();
    let chars: Vec<char> = masked.chars().collect();
    if chars.len() > 120 {
        format!("{}…", chars[..117].iter().collect::<String>())
    } else {
        masked
    }
}

fn skill_findings(s: &Skill) -> Vec<Finding> {
    let h = &s.hidden;
    let mut out = Vec::new();
    let label = if s.plugin.is_empty() {
        s.name.clone()
    } else {
        format!("{} (plugin {})", s.name, s.plugin)
    };
    let rel = vec![
        "kind: ".to_string() + &s.kind,
        "host: ".to_string() + &s.host,
    ];
    if h.invisible() {
        let sev = if h.tags > 0 || h.vs >= INVISIBLE_RUN_THRESHOLD {
            "HIGH"
        } else {
            "MEDIUM"
        };
        out.push(finding(
            "SKILL_HIDDEN_INSTRUCTIONS",
            sev,
            "Invisible Characters in an Agent Skill or Definition",
            format!(
                "The {} {} contains {} Unicode tag, {} variation-selector, {} bidi-control and {} zero-width characters. The model reads text a reviewer cannot see; a skill is loaded as trusted instructions.",
                s.kind, label, h.tags, h.vs, h.bidi, h.zero_width
            ),
            vec![s.path.clone()],
            "T1027",
            "AML.T0110",
            "Bidi controls occur in right-to-left text and zero-width joiners in emoji; tag characters have no legitimate use here.",
            rel.clone(),
        ));
    }
    if !h.phrase.is_empty() {
        out.push(finding(
            "SKILL_HIDDEN_INSTRUCTIONS",
            "MEDIUM",
            "Instruction Override in an Agent Skill or Definition",
            format!(
                "The {} {} contains the phrase {:?}. Skills, sub-agent and command definitions are read by the model as trusted instructions whenever they are invoked.",
                s.kind, label, h.phrase
            ),
            vec![s.path.clone()],
            "",
            "AML.T0110",
            "Security skills discuss injection phrases to teach the model to resist them; read the context.",
            rel.clone(),
        ));
    } else if !h.quoted_phrase.is_empty() {
        out.push(finding(
            "SKILL_HIDDEN_INSTRUCTIONS",
            "INFO",
            "Quoted Instruction-Override Phrase in an Agent Skill or Definition",
            format!(
                "The {} {} quotes the phrase {:?}. Quoted, it is usually a defensive example of what to refuse; listed so a quote used as cover can still be reviewed.",
                s.kind, label, h.quoted_phrase
            ),
            vec![s.path.clone()],
            "",
            "AML.T0110",
            "Defensive skills quote these phrases.",
            rel,
        ));
    }
    out
}
