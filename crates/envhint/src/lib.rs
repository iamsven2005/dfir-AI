//! Find agent directories that an environment variable may have moved.
//!
//! Text-searches the files that set a user's or the system's environment
//! for the variables in products' `config_env`. Nothing is executed or
//! evaluated: a shell file's assignment is reported only. A plain
//! `NAME=/absolute/path` line in `/etc/environment` or an
//! `environment.d/*.conf` file (no shell involved) also yields the path,
//! which the caller may collect as an extra config root.
//!
//! Reads are bounded (1 MiB per file, 256 files per scan) and never go
//! through a symbolic link: every path component is checked against its
//! parent's directory listing, so a tree cannot point the search outside
//! itself. Launchd property lists and the Windows registry are not read.
//!
//! Port of `.upstream/internal/envhint`.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use agentdfir_products::Product;

pub const MAX_FILE_BYTES: usize = 1 << 20;
pub const MAX_FILES: usize = 256;
pub const MAX_TEXT: usize = 256;

/// Per-user startup files, relative to a home. A directory holding one
/// of them is treated as a home.
pub const HOME_MARKERS: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".pam_environment",
    ".config/fish/config.fish",
];

const USER_GLOBS: &[&str] = &[".config/environment.d/*.conf"];

const SYSTEM_FILES: &[&str] = &[
    "environment",
    "environment.d/*.conf",
    "profile",
    "profile.d/*",
    "bash.bashrc",
    "zsh/*",
    "zshenv",
    "zprofile",
    "zshrc",
    "zlogin",
];

/// macOS keeps `/etc` as a link to `private/etc`, which is never
/// followed, so both are searched.
const SYSTEM_DIRS: &[&str] = &["etc", "private/etc"];

/// A pseudo-product whose config files are [`HOME_MARKERS`], for
/// home-discovery style scans.
pub fn marker() -> Product {
    Product {
        id: "env-startup-files".into(),
        name: "env-startup-files".into(),
        config_dirs: Vec::new(),
        config_files: HOME_MARKERS.iter().map(|s| s.to_string()).collect(),
        config_env: None,
        binaries: Vec::new(),
    }
}

/// One system root and the homes under it, as slash paths in the scanned
/// tree (`.` is the top of the tree).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub system: String,
    pub homes: Vec<String>,
}

/// Group homes under the system root they belong to: `<root>/home/<u>`
/// and `<root>/Users/<u>` belong to `<root>`, any other home to its
/// parent directory (`<root>/root`).
pub fn scopes(homes: &[&str]) -> Vec<Scope> {
    let mut out: Vec<Scope> = Vec::new();
    let mut idx: HashMap<String, usize> = HashMap::new();
    for h in homes {
        let sys = if *h == "." {
            ".".to_string()
        } else {
            let parent = parent_of(h);
            match parent.rsplit('/').next().unwrap_or("") {
                "home" | "Users" | "users" => parent_of(&parent).to_string(),
                _ => parent,
            }
        };
        let i = match idx.get(&sys) {
            Some(&i) => i,
            None => {
                let i = out.len();
                idx.insert(sys.clone(), i);
                out.push(Scope {
                    system: sys,
                    homes: Vec::new(),
                });
                i
            }
        };
        out[i].homes.push((*h).to_string());
    }
    if out.is_empty() {
        out.push(Scope {
            system: ".".into(),
            homes: Vec::new(),
        });
    }
    out
}

fn parent_of(p: &str) -> String {
    match p.rfind('/') {
        Some(0) => "/".into(),
        Some(i) => p[..i].to_string(),
        None => ".".into(),
    }
}

/// One line that sets a relocation variable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hint {
    /// `/`-rooted path inside the scanned tree.
    pub file: String,
    pub line: usize,
    pub variable: String,
    pub product: String,
    /// The line, trimmed and bounded.
    pub text: String,
    /// Plain absolute value (environment files only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// System root the value resolves against.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub root: String,
}

impl Hint {
    /// `Path` inside the scanned tree as a slash path, or `""`.
    pub fn dir(&self) -> String {
        let Some(p) = &self.path else {
            return String::new();
        };
        if p.is_empty() {
            return String::new();
        }
        let joined = if self.root == "." {
            p.trim_start_matches('/').to_string()
        } else {
            format!(
                "{}/{}",
                self.root.trim_end_matches('/'),
                p.trim_start_matches('/')
            )
        };
        if joined.is_empty() || joined.split('/').any(|s| s == ".." || s == ".") {
            return String::new();
        }
        joined
    }
}

struct Scanner<'a> {
    root: &'a Path,
    vars: HashMap<String, String>,
    names: Vec<String>,
    dirs: HashMap<String, Vec<String>>,
    seen: std::collections::HashSet<String>,
    files: usize,
    capped: bool,
    hints: Vec<Hint>,
    problems: Vec<String>,
}

impl<'a> Scanner<'a> {
    fn list(&mut self, dir: &str) -> Vec<String> {
        if let Some(v) = self.dirs.get(dir) {
            return v.clone();
        }
        let mut names = Vec::new();
        if let Ok(entries) = std::fs::read_dir(self.root.join(dir)) {
            for e in entries.flatten() {
                names.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        self.dirs.insert(dir.to_string(), names.clone());
        names
    }

    /// Entry for `p` if every ancestor is a real directory (not a
    /// symlink), returning `(is_dir, is_symlink, is_regular)`.
    fn entry(&mut self, p: &str) -> Option<(bool, bool, bool)> {
        if p == "." || p.is_empty() {
            return None;
        }
        let parent = parent_of(p);
        if parent != "." {
            match self.entry(&parent) {
                Some((true, _, _)) => {}
                _ => return None,
            }
        }
        let name = p.rsplit('/').next().unwrap_or(p);
        let meta = std::fs::symlink_metadata(self.root.join(p)).ok()?;
        let is_symlink = meta.file_type().is_symlink();
        let is_dir = meta.is_dir();
        let is_regular = meta.is_file();
        let _ = name;
        Some((is_dir, is_symlink, is_regular))
    }

    fn glob(&mut self, pat: &str, root: &str) {
        let dir = parent_of(pat);
        let suffix = pat.rsplit('/').next().unwrap_or("").trim_start_matches('*');
        if !matches!(self.entry(&dir), Some((true, _, _))) {
            return;
        }
        let mut names: Vec<String> = self
            .list(&dir)
            .into_iter()
            .filter(|n| n.ends_with(suffix))
            .collect();
        names.sort();
        let env = dir.ends_with("environment.d");
        for n in names {
            let p = if dir == "." { n } else { format!("{dir}/{n}") };
            self.file(&p, root, env);
        }
    }

    fn file(&mut self, p: &str, root: &str, env: bool) {
        if !self.seen.insert(p.to_string()) {
            return;
        }
        let Some((_, is_symlink, is_regular)) = self.entry(p) else {
            return;
        };
        if is_symlink {
            self.problems
                .push(format!("/{p}: symbolic link, not followed"));
            return;
        }
        if !is_regular {
            return;
        }
        if self.files >= MAX_FILES {
            if !self.capped {
                self.problems.push(format!(
                    "stopped at the {MAX_FILES} file limit; /{p} and later startup files were not searched"
                ));
            }
            self.capped = true;
            return;
        }
        self.files += 1;
        let mut data = match std::fs::read(self.root.join(p)) {
            Ok(d) => d,
            Err(e) => {
                self.problems.push(format!("/{p}: {e}"));
                return;
            }
        };
        if data.len() > MAX_FILE_BYTES {
            data.truncate(MAX_FILE_BYTES);
            self.problems.push(format!(
                "/{p}: only the first {MAX_FILE_BYTES} bytes were searched"
            ));
        }
        let text = String::from_utf8_lossy(&data);
        for (i, raw) in text.split('\n').enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = self.match_line(line) {
                let mut h = Hint {
                    file: format!("/{p}"),
                    line: i + 1,
                    variable: name.clone(),
                    product: self.vars.get(&name).cloned().unwrap_or_default(),
                    text: bounded(line),
                    root: root.to_string(),
                    ..Default::default()
                };
                if env {
                    let v = plain_path(line, &name);
                    if !v.is_empty() {
                        h.path = Some(v);
                    }
                }
                self.hints.push(h);
            }
        }
    }

    fn match_line(&self, line: &str) -> Option<String> {
        for name in &self.names {
            let mut off = 0;
            while let Some(rel) = line[off..].find(name.as_str()) {
                let i = off + rel;
                let end = i + name.len();
                off = end;
                if i > 0 {
                    let prev = line.as_bytes()[i - 1];
                    if is_word(prev) || prev == b'$' || prev == b'{' {
                        continue;
                    }
                }
                if end < line.len() {
                    let c = line.as_bytes()[end];
                    if c == b'=' || c == b' ' || c == b'\t' {
                        return Some(name.clone());
                    }
                }
            }
        }
        None
    }
}

fn is_word(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphanumeric()
}

fn bounded(s: &str) -> String {
    if s.len() <= MAX_TEXT {
        return s.to_string();
    }
    let mut end = MAX_TEXT;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// The value of an exact `NAME=/abs/path` line, or `""` when anything
/// would need a shell: `$`, backtick, `\`, quotes inside, a relative
/// path, or `..`.
fn plain_path(line: &str, name: &str) -> String {
    let mut v = match line.strip_prefix(&format!("{name}=")) {
        Some(v) => v,
        None => return String::new(),
    };
    if v.len() >= 2
        && (v.starts_with('"') || v.starts_with('\''))
        && v.ends_with(v.chars().next().unwrap())
    {
        v = &v[1..v.len() - 1];
    }
    if !v.starts_with('/') || v.contains(['$', '`', '\\', '"', '\'']) {
        return String::new();
    }
    if v.chars().any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f) {
        return String::new();
    }
    if v.split('/').any(|el| el == "..") {
        return String::new();
    }
    // Clean: collapse `.` and duplicate slashes.
    let mut parts: Vec<&str> = Vec::new();
    for seg in v.split('/') {
        match seg {
            "" | "." => {}
            _ => parts.push(seg),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Search every scope's homes and system files. Returns the hints in
/// scan order and the reasons any file was not (fully) searched.
pub fn scan(root: &Path, scopes: &[Scope], prods: &[Product]) -> (Vec<Hint>, Vec<String>) {
    let mut s = Scanner {
        root,
        vars: HashMap::new(),
        names: Vec::new(),
        dirs: HashMap::new(),
        seen: std::collections::HashSet::new(),
        files: 0,
        capped: false,
        hints: Vec::new(),
        problems: Vec::new(),
    };
    for p in prods {
        if let Some(env) = &p.config_env {
            for v in env.names() {
                if !v.is_empty() && !s.vars.contains_key(v) {
                    s.vars.insert(v.clone(), p.id.clone());
                    s.names.push(v.clone());
                }
            }
        }
    }
    s.names.sort();
    if s.names.is_empty() {
        return (Vec::new(), Vec::new());
    }
    for sc in scopes {
        for h in &sc.homes {
            for f in HOME_MARKERS {
                let p = if *h == "." {
                    (*f).to_string()
                } else {
                    format!("{h}/{f}")
                };
                s.file(&p, &sc.system, false);
            }
            for g in USER_GLOBS {
                let p = if *h == "." {
                    (*g).to_string()
                } else {
                    format!("{h}/{g}")
                };
                s.glob(&p, &sc.system);
            }
        }
    }
    for sc in scopes {
        for d in SYSTEM_DIRS {
            for f in SYSTEM_FILES {
                let p = if sc.system == "." {
                    format!("{d}/{f}")
                } else {
                    format!("{}/{d}/{f}", sc.system)
                };
                if f.contains('*') {
                    s.glob(&p, &sc.system);
                } else {
                    s.file(&p, &sc.system, *f == "environment");
                }
            }
        }
    }
    (s.hints, s.problems)
}

/// Report whether `p` is a directory reached without passing through a
/// symbolic link.
pub fn real_dir(root: &Path, p: &str) -> bool {
    if p == "." {
        return true;
    }
    let mut s = Scanner {
        root,
        vars: HashMap::new(),
        names: Vec::new(),
        dirs: HashMap::new(),
        seen: std::collections::HashSet::new(),
        files: 0,
        capped: false,
        hints: Vec::new(),
        problems: Vec::new(),
    };
    matches!(s.entry(p), Some((true, false, _)))
}

/// Hint about the current environment (home, platform, user).
pub fn hint() -> String {
    format!(
        "home={} platform={} user={}",
        std::env::var("HOME")
            .unwrap_or_else(|_| std::env::var("USERPROFILE").unwrap_or_else(|_| "?".into())),
        std::env::consts::OS,
        std::env::var("USER")
            .unwrap_or_else(|_| std::env::var("USERNAME").unwrap_or_else(|_| "?".into())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
    }

    fn test_prods() -> Vec<Product> {
        vec![
            Product {
                id: "claude-code".into(),
                name: "Claude Code".into(),
                config_dirs: vec![],
                config_files: vec![],
                config_env: Some(agentdfir_products::EnvVars::new(vec![
                    "CLAUDE_CONFIG_DIR".into()
                ])),
                binaries: vec![],
            },
            Product {
                id: "codex-cli".into(),
                name: "Codex".into(),
                config_dirs: vec![],
                config_files: vec![],
                config_env: Some(agentdfir_products::EnvVars::new(vec!["CODEX_HOME".into()])),
                binaries: vec![],
            },
            Product {
                id: "no-env".into(),
                name: "No env".into(),
                config_dirs: vec![],
                config_files: vec![],
                config_env: None,
                binaries: vec![],
            },
        ]
    }

    #[test]
    fn scan_reports_shell_and_plain_environment() {
        let root = std::env::temp_dir().join(format!("agentdfir-envhint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        write(&root, "home/alice/.bashrc", "# shell\nexport CLAUDE_CONFIG_DIR=/srv/claude-alice\necho $CLAUDE_CONFIG_DIR ${CLAUDE_CONFIG_DIR}\n");
        write(
            &root,
            "home/alice/.config/environment.d/10-agent.conf",
            "CODEX_HOME=/data/codex\n",
        );
        write(
            &root,
            "home/alice/.config/fish/config.fish",
            "set -gx CODEX_HOME /fish/codex\n",
        );
        write(&root, "etc/environment", "PATH=/usr/bin\nCLAUDE_CONFIG_DIR=\"/srv/claude-env\"\nCODEX_HOME=$HOME/codex\n# CLAUDE_CONFIG_DIR=/commented\nCLAUDE_CONFIG_DIR=relative/dir\nCLAUDE_CONFIG_DIR=/srv/../etc\n");
        let (hints, problems) = scan(&root, &scopes(&["home/alice"]), &test_prods());
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(hints.len(), 7, "{hints:?}");
        let sh = hints
            .iter()
            .find(|h| h.file == "/home/alice/.bashrc" && h.line == 2)
            .unwrap();
        assert_eq!(sh.variable, "CLAUDE_CONFIG_DIR");
        assert_eq!(sh.product, "claude-code");
        assert_eq!(sh.path, None);
        assert_eq!(sh.text, "export CLAUDE_CONFIG_DIR=/srv/claude-alice");
        assert!(hints
            .iter()
            .all(|h| !(h.file == "/home/alice/.bashrc" && h.line == 3)));
        let fish = hints
            .iter()
            .find(|h| h.file == "/home/alice/.config/fish/config.fish")
            .unwrap();
        assert_eq!(fish.path, None);
        let envd = hints
            .iter()
            .find(|h| h.file == "/home/alice/.config/environment.d/10-agent.conf")
            .unwrap();
        assert_eq!(envd.path.as_deref(), Some("/data/codex"));
        assert_eq!(envd.dir(), "data/codex");
        let etc = hints
            .iter()
            .find(|h| h.file == "/etc/environment" && h.line == 2)
            .unwrap();
        assert_eq!(etc.path.as_deref(), Some("/srv/claude-env"));
        assert_eq!(etc.dir(), "srv/claude-env");
        for line in [3, 5, 6] {
            let h = hints
                .iter()
                .find(|h| h.file == "/etc/environment" && h.line == line)
                .unwrap();
            assert_eq!(h.path, None, "line {line}");
        }
        assert!(hints
            .iter()
            .all(|h| !(h.file == "/etc/environment" && h.line == 4)));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scopes_group_homes() {
        let got = scopes(&["vol0/home/alice", "vol0/root", "home/bob", "Users/eve", "."]);
        assert_eq!(got.len(), 2);
        let vol = got.iter().find(|s| s.system == "vol0").unwrap();
        assert_eq!(vol.homes, vec!["vol0/home/alice", "vol0/root"]);
        let dot = got.iter().find(|s| s.system == ".").unwrap();
        assert_eq!(dot.homes, vec!["home/bob", "Users/eve", "."]);
    }

    #[test]
    fn hints() {
        assert!(hint().contains("platform="));
    }
}
