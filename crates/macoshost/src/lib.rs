//! macOS host state: launchd plists, TCC.db, BTM and keychain indicators.
//!
//! Port of `.upstream/internal/macoshost`. Everything here reads the
//! sealed package, never the live host. XML property lists are parsed for
//! Label, Program, ProgramArguments, RunAtLoad and KeepAlive; the TCC.db
//! `access` table is read through `agentdfir-sqlitero`. Binary property
//! lists and the BTM store (an NSKeyedArchiver binary plist) are sealed
//! losslessly and reported UNSUPPORTED. Keychains are listed by metadata
//! only — contents are never opened.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use agentdfir_casepkg::{
    ArtifactRecord, Builder, CasePkgError, Manifest, Store, STATUS_NOT_PRESENT, STATUS_OK,
};
use agentdfir_endpoint::{Record, KIND_TCC};
use agentdfir_sqlitero::{int_value, str_value, Db};
use serde::{Deserialize, Serialize};

pub const PRODUCT: &str = "macos-host";
pub const CAT_LAUNCHD: &str = "macos_launchd_plist";
pub const CAT_BTM: &str = "macos_btm";
pub const CAT_LOGIN_ITEMS: &str = "macos_login_items";
pub const CAT_TCC: &str = "macos_tcc_db";
pub const CAT_KEYCHAIN_INDEX: &str = "macos_keychain_index";

const MAX_PLIST_BYTES: i64 = 4 << 20;
const MAX_TCC_BYTES: i64 = 64 << 20;
const MAX_TCC_ROWS: usize = 50_000;
const MAX_INDEX_BYTES: i64 = 8 << 20;
const MAX_ARGS: usize = 64;
const MAX_KEYCHAIN_ENTS: usize = 2000;
const MAX_KEYCHAIN_DEEP: usize = 3;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchItem {
    #[serde(default)]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub program: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub run_at_load: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub keep_alive: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mtime_utc: String,
    #[serde(default)]
    pub status: String, // parsed | UNSUPPORTED | malformed
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeychainEntry {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub mtime_utc: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub dir: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub launchd: Vec<LaunchItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcc_rows: Vec<Record>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keychains: Vec<KeychainEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
    #[serde(default)]
    pub artifacts: usize,
}

impl State {
    /// A package without macOS host-state artifacts.
    pub fn empty(&self) -> bool {
        self.artifacts == 0 && self.skipped.is_empty()
    }

    /// One-line operator summary.
    pub fn summary(&self) -> String {
        let parsed = self.launchd.iter().filter(|i| i.status == "parsed").count();
        format!(
            "{} artifact(s): {} launchd plist(s) ({} parsed), {} TCC access row(s), {} keychain file(s) listed (metadata only), {} unsupported, {} not readable",
            self.artifacts,
            self.launchd.len(),
            parsed,
            self.tcc_rows.len(),
            self.keychains.len(),
            self.unsupported.len(),
            self.skipped.len()
        )
    }
}

fn is_ours(cat: &str) -> bool {
    matches!(
        cat,
        CAT_LAUNCHD | CAT_BTM | CAT_LOGIN_ITEMS | CAT_TCC | CAT_KEYCHAIN_INDEX
    )
}

/// Inventory the macOS host-state artifacts of a sealed package.
pub fn read(man: &Manifest, store: &Store) -> State {
    let mut st = State::default();
    let cur = man.current();
    let mut by_path: HashMap<String, ArtifactRecord> = HashMap::new();
    for a in &cur {
        if a.status == STATUS_OK && is_ours(&a.artifact_type) {
            by_path.insert(a.logical_path.clone(), a.clone());
        }
    }
    for a in &cur {
        if !is_ours(&a.artifact_type) {
            continue;
        }
        if a.status != STATUS_OK {
            if a.status != STATUS_NOT_PRESENT {
                st.skipped.push(if a.error.is_empty() {
                    format!("{}: {}", a.source_path, a.status)
                } else {
                    format!("{}: {} {}", a.source_path, a.status, a.error)
                });
            }
            continue;
        }
        st.artifacts += 1;
        match a.artifact_type.as_str() {
            CAT_LAUNCHD => st.launchd.push(read_launchd(store, a)),
            CAT_TCC => {
                if a.logical_path.ends_with("-wal") {
                    continue;
                }
                let wal = by_path.get(&format!("{}-wal", a.logical_path)).cloned();
                read_tcc(store, a, wal.as_ref(), &mut st);
            }
            CAT_BTM => st.unsupported.push(format!(
                "UNSUPPORTED {}: Background Task Management store (NSKeyedArchiver binary plist); sealed, not parsed",
                a.logical_path
            )),
            CAT_LOGIN_ITEMS => {
                if a.logical_path.ends_with(".plist") {
                    let it = read_launchd(store, a);
                    if it.status != "parsed" {
                        st.unsupported
                            .push(format!("{} {}: login items list; {}", it.status, a.logical_path, it.reason));
                    } else {
                        st.launchd.push(it);
                    }
                } else {
                    st.unsupported.push(format!(
                        "UNSUPPORTED {}: login items store (binary plist); sealed, not parsed",
                        a.logical_path
                    ));
                }
            }
            CAT_KEYCHAIN_INDEX => read_keychain_index(store, a, &mut st),
            _ => {}
        }
    }
    for it in &st.launchd {
        if it.status == "UNSUPPORTED" {
            st.unsupported
                .push(format!("UNSUPPORTED {}: {}", it.path, it.reason));
        }
    }
    st.tcc_rows.sort_by(|x, y| x.time.cmp(&y.time));
    st
}

fn read_launchd(store: &Store, a: &ArtifactRecord) -> LaunchItem {
    let mut it = LaunchItem {
        path: a.source_path.clone(),
        mtime_utc: a.mtime_utc.clone(),
        ..Default::default()
    };
    match store.read_all(&a.artifact_id, MAX_PLIST_BYTES) {
        Ok(data) => parse_plist_into(&data, &mut it),
        Err(e) => {
            it.status = "malformed".into();
            it.reason = format!("not readable: {e}");
        }
    }
    it
}

fn parse_plist_into(data: &[u8], it: &mut LaunchItem) {
    if data.starts_with(b"bplist") {
        it.status = "UNSUPPORTED".into();
        it.reason = "binary property list; sealed, not parsed".into();
        return;
    }
    let top = match parse_xml_plist(data) {
        Ok(top) => top,
        Err(e) => {
            it.status = "malformed".into();
            it.reason = e;
            return;
        }
    };
    let Value::Dict(d) = top else {
        it.status = "malformed".into();
        it.reason = "top-level value is not a dict".into();
        return;
    };
    it.status = "parsed".into();
    let get = |k: &str| d.iter().find(|(kk, _)| kk == k).map(|(_, v)| v);
    if let Some(Value::Text(s)) = get("Label") {
        it.label = s.clone();
    }
    if let Some(Value::Text(s)) = get("Program") {
        it.program = s.clone();
    }
    if let Some(Value::Array(arr)) = get("ProgramArguments") {
        for v in arr {
            if let Value::Text(s) = v {
                if it.args.len() < MAX_ARGS {
                    it.args.push(s.clone());
                }
            }
        }
    }
    if let Some(Value::Bool(b)) = get("RunAtLoad") {
        it.run_at_load = *b;
    }
    match get("KeepAlive") {
        Some(Value::Bool(b)) => it.keep_alive = *b,
        Some(Value::Dict(_)) => it.keep_alive = true, // conditional keep-alive
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// XML property list parser (dict -> map, array -> slice, string/date/data ->
// text, integer/real -> text, true/false -> bool). Nesting and element
// counts are bounded.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Value {
    Dict(Vec<(String, Value)>),
    Array(Vec<Value>),
    Bool(bool),
    Text(String),
}

impl Value {}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Start(String),
    End(String),
    Text(String),
}

fn tokenize(data: &[u8]) -> Result<Vec<Tok>, String> {
    let s = String::from_utf8_lossy(data).into_owned();
    let mut toks = Vec::new();
    let mut rest = s.as_str();
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("<?") {
            match after.find("?>") {
                Some(i) => rest = &after[i + 2..],
                None => return Err("plist: unterminated processing instruction".into()),
            }
        } else if let Some(after) = rest.strip_prefix("<!--") {
            match after.find("-->") {
                Some(i) => rest = &after[i + 3..],
                None => return Err("plist: unterminated comment".into()),
            }
        } else if let Some(after) = rest.strip_prefix("<!") {
            // DOCTYPE and other declarations: skip to '>' outside brackets.
            let mut depth = 0usize;
            let mut i = 0;
            let bytes = after.as_bytes();
            while i < bytes.len() {
                match bytes[i] {
                    b'[' => depth += 1,
                    b']' => depth = depth.saturating_sub(1),
                    b'>' if depth == 0 => {
                        i += 1;
                        break;
                    }
                    _ => {}
                }
                i += 1;
            }
            if i == 0 {
                return Err("plist: unterminated declaration".into());
            }
            rest = &after[i..];
        } else if let Some(after) = rest.strip_prefix("</") {
            let end = after.find('>').ok_or("plist: unterminated end tag")?;
            let name = after[..end].trim().to_string();
            toks.push(Tok::End(name));
            rest = &after[end + 1..];
        } else if let Some(after) = rest.strip_prefix('<') {
            let end = after.find('>').ok_or("plist: unterminated start tag")?;
            let mut inner = &after[..end];
            let self_closing = inner.ends_with('/');
            if self_closing {
                inner = &inner[..inner.len() - 1];
            }
            let name = inner
                .split_whitespace()
                .next()
                .ok_or("plist: empty tag")?
                .to_string();
            toks.push(Tok::Start(name.clone()));
            if self_closing {
                toks.push(Tok::End(name));
            }
            rest = &after[end + 1..];
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            let text = decode_entities(&rest[..end]);
            if !text.is_empty() {
                toks.push(Tok::Text(text));
            }
            rest = &rest[end..];
        }
    }
    Ok(toks)
}

fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let ent = &after[..semi];
        let decoded = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                u32::from_str_radix(&ent[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match decoded {
            Some(c) => out.push(c),
            None => {
                out.push('&');
                out.push_str(ent);
                out.push(';');
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

fn parse_xml_plist(data: &[u8]) -> Result<Value, String> {
    let toks = tokenize(data)?;
    let mut p = Parser {
        toks: &toks,
        pos: 0,
        budget: 100_000,
    };
    // Skip to the first value element (the <plist> wrapper is skipped).
    loop {
        match p.peek() {
            Some(Tok::Start(name)) if name != "plist" => {
                return p.parse_value(name, 0);
            }
            Some(Tok::Start(_)) => {
                p.pos += 1;
            }
            Some(_) => {
                p.pos += 1;
            }
            None => return Err("plist: no plist element".into()),
        }
    }
}

struct Parser<'a> {
    toks: &'a [Tok],
    pos: usize,
    budget: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<&'a Tok> {
        let t = self.toks.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }
    fn parse_value(&mut self, name: &str, depth: usize) -> Result<Value, String> {
        if depth > 32 {
            return Err("plist: nested deeper than 32".into());
        }
        if self.budget == 0 {
            return Err("plist: too many elements".into());
        }
        self.budget -= 1;
        let Tok::Start(start) = self.next().ok_or("plist: unexpected end of input")? else {
            return Err("plist: expected element".into());
        };
        if start != name {
            return Err(format!("plist: expected <{name}>, found <{start}>"));
        }
        match name {
            "dict" => {
                let mut out: Vec<(String, Value)> = Vec::new();
                loop {
                    match self.next() {
                        Some(Tok::End(n)) if n == "dict" => return Ok(Value::Dict(out)),
                        Some(Tok::Start(n)) if n == "key" => {
                            let key = self.read_text("key")?;
                            while matches!(self.peek(), Some(Tok::Text(_))) {
                                self.pos += 1;
                            }
                            let Some(Tok::Start(vname)) = self.peek() else {
                                return Err("plist: expected value after <key>".into());
                            };
                            let v = self.parse_value(vname, depth + 1)?;
                            out.push((key, v));
                        }
                        Some(Tok::Text(_)) => {}
                        Some(Tok::Start(_)) => {
                            return Err("plist: expected <key> in dict".into());
                        }
                        Some(Tok::End(n)) => {
                            return Err(format!("plist: unexpected </{n}> in dict"));
                        }
                        None => return Err("plist: unterminated dict".into()),
                    }
                }
            }
            "array" => {
                let mut out = Vec::new();
                loop {
                    match self.peek() {
                        Some(Tok::End(n)) if n == "array" => {
                            self.pos += 1;
                            return Ok(Value::Array(out));
                        }
                        Some(Tok::Start(n)) => {
                            let n = n.clone();
                            out.push(self.parse_value(&n, depth + 1)?);
                        }
                        Some(Tok::Text(_)) => {
                            self.pos += 1;
                        }
                        Some(Tok::End(n)) => {
                            return Err(format!("plist: unexpected </{n}> in array"));
                        }
                        None => return Err("plist: unterminated array".into()),
                    }
                }
            }
            "true" | "false" => {
                // Consume the matching end tag.
                match self.next() {
                    Some(Tok::End(n)) if n == name => Ok(Value::Bool(name == "true")),
                    _ => Err(format!("plist: expected </{name}>")),
                }
            }
            _ => self.read_text(name).map(Value::Text),
        }
    }

    /// Read character data up to the element's end, bounded; nested
    /// elements are skipped.
    fn read_text(&mut self, name: &str) -> Result<String, String> {
        let mut b = String::new();
        loop {
            match self.next() {
                Some(Tok::Text(t)) => {
                    if b.len() < 64 << 10 {
                        b.push_str(t);
                    }
                }
                Some(Tok::Start(n)) => {
                    self.skip_subtree(n)?;
                }
                Some(Tok::End(n)) if n == name => {
                    return Ok(b.trim().to_string());
                }
                Some(Tok::End(n)) => {
                    return Err(format!("plist: unexpected </{n}> in <{name}>"));
                }
                None => return Err(format!("plist: unterminated <{name}>")),
            }
        }
    }

    fn skip_subtree(&mut self, name: &str) -> Result<(), String> {
        loop {
            match self.next() {
                Some(Tok::End(n)) if n == name => return Ok(()),
                Some(Tok::Start(n)) => self.skip_subtree(n)?,
                Some(_) => {}
                None => return Err(format!("plist: unterminated <{name}>")),
            }
        }
    }
}

fn read_tcc(store: &Store, a: &ArtifactRecord, wal_art: Option<&ArtifactRecord>, st: &mut State) {
    let data = match store.read_all(&a.artifact_id, MAX_TCC_BYTES) {
        Ok(d) => d,
        Err(e) => {
            st.unsupported.push(format!(
                "{}: TCC.db not readable from the package: {e}",
                a.logical_path
            ));
            return;
        }
    };
    let mut wal: Vec<u8> = Vec::new();
    if let Some(w) = wal_art {
        wal = store
            .read_all(&w.artifact_id, MAX_TCC_BYTES)
            .unwrap_or_default();
    }
    let db = match Db::open(&data, &wal) {
        Ok(db) => db,
        Err(e) => {
            st.unsupported.push(format!(
                "UNSUPPORTED {}: not a readable SQLite database ({e}); sealed",
                a.logical_path
            ));
            return;
        }
    };
    let table = match db.table("access") {
        Ok(t) => t,
        Err(_) => {
            st.unsupported.push(format!(
                "UNSUPPORTED {}: no access table; sealed, not parsed",
                a.logical_path
            ));
            return;
        }
    };
    let col =
        |row: &[agentdfir_sqlitero::Value], name: &str| -> Option<agentdfir_sqlitero::Value> {
            table.index(name).and_then(|i| row.get(i).cloned())
        };
    let auth_col = if table.index("auth_value").is_some() {
        "auth_value"
    } else {
        "allowed" // pre-Big Sur schema
    };
    let mut n = 0usize;
    let _ = db.each(&table, |rowid, row| {
        if n >= MAX_TCC_ROWS {
            return Err(agentdfir_sqlitero::SqliteError::Callback("bound".into()));
        }
        n += 1;
        let mut r = Record::default();
        r.kind = KIND_TCC.into();
        r.source = "tcc-db".into();
        r.operation = "tcc-db-row".into();
        r.resource = col(row, "service")
            .map(|v| str_value(&v))
            .unwrap_or_default();
        r.exe = col(row, "client")
            .map(|v| str_value(&v))
            .unwrap_or_default();
        r.ref_ = format!(
            "{} access row {} (artifact {:.12})",
            a.logical_path, rowid, a.artifact_id
        );
        r.message = format!(
            "{auth_col}={} client_type={} db={}",
            col(row, auth_col).map(|v| int_value(&v)).unwrap_or(0),
            col(row, "client_type").map(|v| int_value(&v)).unwrap_or(0),
            a.source_path
        );
        if let Some(v) = col(row, "last_modified") {
            let lm = int_value(&v);
            if lm > 0 && lm < 1 << 40 {
                r.time = rfc3339_from_unix(lm);
            }
        }
        st.tcc_rows.push(r);
        Ok(())
    });
    if n >= MAX_TCC_ROWS {
        st.unsupported.push(format!(
            "{}: access rows past {} not read (bound)",
            a.logical_path, MAX_TCC_ROWS
        ));
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct KeychainIndex {
    #[serde(default)]
    note: String,
    #[serde(default)]
    entries: Vec<KeychainEntry>,
    #[serde(default)]
    errors: Vec<String>,
}

fn read_keychain_index(store: &Store, a: &ArtifactRecord, st: &mut State) {
    let data = match store.read_all(&a.artifact_id, MAX_INDEX_BYTES) {
        Ok(d) => d,
        Err(e) => {
            st.unsupported.push(format!(
                "{}: keychain index not readable: {e}",
                a.logical_path
            ));
            return;
        }
    };
    let idx: KeychainIndex = match serde_json::from_slice(&data) {
        Ok(i) => i,
        Err(e) => {
            st.unsupported.push(format!(
                "UNSUPPORTED {}: keychain index format not recognized ({e})",
                a.logical_path
            ));
            return;
        }
    };
    st.keychains.extend(idx.entries);
    for e in idx.errors {
        st.skipped.push(format!("keychain listing: {e}"));
    }
}

/// List keychain files under the profile's and the system's
/// `Library/Keychains` with lstat only (name, size, times; never opened,
/// never followed) and seal the listing as one artifact.
pub fn collect_keychain_index(
    builder: &mut Builder,
    profile_root: &Path,
    system_root: &Path,
    host: &str,
    user: &str,
) -> Result<(), CasePkgError> {
    let mut idx = KeychainIndex {
        note: "metadata only: keychain files were listed with lstat and never opened; no secret was read".into(),
        ..Default::default()
    };
    let mut seen: Vec<PathBuf> = Vec::new();
    for root in [
        profile_root.join("Library").join("Keychains"),
        system_root.join("Library").join("Keychains"),
    ] {
        if !seen.contains(&root) {
            seen.push(root.clone());
            walk_keychains(&root, 0, &mut idx);
        }
    }
    let data = serde_json::to_string_pretty(&idx).map_err(CasePkgError::Json)?;
    let tmp = unique_temp_path("adfir-keychain");
    std::fs::write(&tmp, data)?;
    let result = builder.ingest_file(
        &tmp,
        ArtifactRecord {
            source_path: format!(
                "metadata:{}",
                profile_root.join("Library").join("Keychains").display()
            ),
            logical_path: "macos-host/keychain_index.json".into(),
            host: host.into(),
            user: user.into(),
            product: PRODUCT.into(),
            collector_rule: "macos.keychain_index".into(),
            artifact_type: CAT_KEYCHAIN_INDEX.into(),
            sensitivity: "low".into(),
            method: "metadata_listing".into(),
            ..Default::default()
        },
    );
    let _ = std::fs::remove_file(&tmp);
    result
}

fn walk_keychains(dir: &Path, depth: usize, idx: &mut KeychainIndex) {
    if depth > MAX_KEYCHAIN_DEEP || idx.entries.len() >= MAX_KEYCHAIN_ENTS {
        return;
    }
    let mut ents: Vec<_> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.flatten().collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            idx.errors.push(format!("{}: {e}", dir.display()));
            return;
        }
    };
    ents.sort_by_key(|e| e.file_name());
    for entry in ents {
        if idx.entries.len() >= MAX_KEYCHAIN_ENTS {
            idx.errors.push(format!(
                "{}: listing stopped at {} entries (bound)",
                dir.display(),
                MAX_KEYCHAIN_ENTS
            ));
            return;
        }
        let p = entry.path();
        let md = match std::fs::symlink_metadata(&p) {
            Ok(md) => md,
            Err(e) => {
                idx.errors.push(format!("{}: {e}", p.display()));
                continue;
            }
        };
        idx.entries.push(KeychainEntry {
            path: to_slash(&p),
            size: md.len() as i64,
            mtime_utc: system_time_rfc3339(&md),
            dir: md.is_dir(),
        });
        if md.is_dir() {
            walk_keychains(&p, depth + 1, idx);
        }
    }
}

fn to_slash(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_path(tag: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{tag}-{}-{n}.json", std::process::id()))
}

/// RFC 3339 (seconds precision, UTC) from a Unix timestamp.
pub fn rfc3339_from_unix(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        m,
        d,
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

fn system_time_rfc3339(t: &std::fs::Metadata) -> String {
    t.modified()
        .ok()
        .and_then(|st| st.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| rfc3339_from_unix(d.as_secs() as i64))
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Legacy live-home collection (kept for the CLI `macoshost` command).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosHostState {
    #[serde(default)]
    pub launchd: Vec<String>,
    #[serde(default)]
    pub tcc_db: Option<String>,
    #[serde(default)]
    pub keychain_listing: Vec<String>,
}

/// Collect macOS host state (launchd, TCC.db, keychain listing).
/// Keychains are listed, never opened.
pub fn collect(home: &Path) -> MacosHostState {
    let launchd = home.join("Library/LaunchAgents");
    let launchd = if launchd.is_dir() {
        std::fs::read_dir(&launchd)
            .map(|e| {
                e.flatten()
                    .map(|x| x.path().display().to_string())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    MacosHostState {
        launchd,
        tcc_db: home
            .join("Library/Application Support/com.apple.TCC/TCC.db")
            .exists()
            .then(|| "present".into()),
        keychain_listing: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    pub(crate) const AGENT_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.example.agent</string>
	<key>ProgramArguments</key>
	<array>
		<string>/Users/user/.local/bin/helper</string>
		<string>--daemon</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
</dict>
</plist>
"#;

    fn parse(data: &[u8]) -> LaunchItem {
        let mut it = LaunchItem::default();
        parse_plist_into(data, &mut it);
        it
    }

    #[test]
    fn parses_xml_plist() {
        let it = parse(AGENT_PLIST.as_bytes());
        assert_eq!(it.status, "parsed", "{it:?}");
        assert_eq!(it.label, "com.example.agent");
        assert_eq!(it.args.len(), 2);
        assert_eq!(it.args[0], "/Users/user/.local/bin/helper");
        assert!(it.run_at_load);
        assert!(it.keep_alive); // dict KeepAlive => conditional
    }

    #[test]
    fn binary_plist_is_unsupported() {
        let it = parse(b"bplist00 opaque");
        assert_eq!(it.status, "UNSUPPORTED");
        assert!(it.reason.contains("binary property list"));
    }

    #[test]
    fn malformed_and_deep_plists() {
        assert_eq!(
            parse(b"<plist><dict><key>Label</key><string>x").status,
            "malformed"
        );
        let deep = "<array>".repeat(100);
        assert_eq!(parse(deep.as_bytes()).status, "malformed");
        assert_eq!(parse(b"not xml at all").status, "malformed");
        assert_eq!(
            parse(b"<plist><string>hi</string></plist>").status,
            "malformed"
        );
    }

    #[test]
    fn program_and_bool_keepalive() {
        let xml = r#"<plist><dict>
            <key>Program</key><string>/usr/bin/x</string>
            <key>KeepAlive</key><false/>
            <key>RunAtLoad</key><false/>
        </dict></plist>"#;
        let it = parse(xml.as_bytes());
        assert_eq!(it.status, "parsed");
        assert_eq!(it.program, "/usr/bin/x");
        assert!(!it.keep_alive);
        assert!(!it.run_at_load);
    }

    #[test]
    fn rfc3339_known_value() {
        // 2026-10-20T09:00:05Z
        assert_eq!(rfc3339_from_unix(1_792_486_805), "2026-10-20T09:00:05Z");
        assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
    }

    fn temp_root(tag: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentdfir-mac-{}-{}-{}",
            tag,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(root: &Path, rel: &str, data: &[u8]) -> PathBuf {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        p
    }

    fn ingest(b: &mut Builder, src: &Path, logical: &str, artifact_type: &str) -> ArtifactRecord {
        let rec = ArtifactRecord {
            source_path: src.display().to_string(),
            logical_path: logical.into(),
            host: "h".into(),
            user: "u".into(),
            product: PRODUCT.into(),
            collector_rule: "test".into(),
            artifact_type: artifact_type.into(),
            sensitivity: "low".into(),
            ..Default::default()
        };
        b.ingest_file(src, rec.clone()).unwrap();
        rec
    }

    #[test]
    fn read_parses_launchd_tcc_and_keychain_index() {
        let root = temp_root("read");
        let pkg = root.join("c.adfir");
        let mut b = Builder::new(&pkg, "C", agentdfir_casepkg::CaseInfo::default()).unwrap();
        let plist = write(
            &root,
            "Library/LaunchAgents/com.example.agent.plist",
            AGENT_PLIST.as_bytes(),
        );
        ingest(
            &mut b,
            &plist,
            "Library/LaunchAgents/com.example.agent.plist",
            CAT_LAUNCHD,
        );
        let bin = write(
            &root,
            "Library/LaunchDaemons/com.example.binary.plist",
            b"bplist00 opaque",
        );
        ingest(
            &mut b,
            &bin,
            "Library/LaunchDaemons/com.example.binary.plist",
            CAT_LAUNCHD,
        );
        let tcc = write(
            &root,
            "Library/Application Support/com.apple.TCC/TCC.db",
            include_bytes!("../../../.upstream/internal/macoshost/testdata/TCC.db"),
        );
        ingest(
            &mut b,
            &tcc,
            "Library/Application Support/com.apple.TCC/TCC.db",
            CAT_TCC,
        );
        let btm = write(
            &root,
            "private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v13.btm",
            b"bplist00 opaque",
        );
        ingest(
            &mut b,
            &btm,
            "private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v13.btm",
            CAT_BTM,
        );
        // Keychain index artifact (as CollectKeychainIndex would seal it).
        let idx = serde_json::json!({
            "note": "metadata only",
            "entries": [
                {"path": "/Users/u/Library/Keychains/login.keychain-db", "size": 42, "mtime_utc": "2026-01-01T00:00:00Z"},
                {"path": "/Users/u/Library/Keychains/ABCD-1234/keychain-2.db", "size": 7, "mtime_utc": "2026-01-01T00:00:00Z", "dir": false}
            ],
            "errors": ["Library/Keychains/sub: permission denied"]
        });
        let idx_path = write(
            &root,
            "idx.json",
            serde_json::to_vec(&idx).unwrap().as_slice(),
        );
        ingest(
            &mut b,
            &idx_path,
            "macos-host/keychain_index.json",
            CAT_KEYCHAIN_INDEX,
        );
        b.seal().unwrap();
        b.close();
        let man = agentdfir_casepkg::read_manifest(&pkg).unwrap();
        let store = Store::new(&pkg, &man);
        let st = read(&man, &store);
        assert_eq!(st.artifacts, 5, "{st:?}");
        let agent = st
            .launchd
            .iter()
            .find(|i| i.path.ends_with("com.example.agent.plist"))
            .unwrap();
        assert_eq!(agent.status, "parsed");
        assert_eq!(agent.label, "com.example.agent");
        assert_eq!(agent.args.len(), 2);
        assert!(agent.run_at_load && agent.keep_alive);
        assert!(st.launchd.iter().any(|i| i.status == "UNSUPPORTED"));
        assert_eq!(st.tcc_rows.len(), 3, "tcc rows: {:?}", st.tcc_rows);
        let last = st.tcc_rows.last().unwrap();
        assert_eq!(last.resource, "kTCCServiceSystemPolicyAllFiles");
        assert_eq!(last.exe, "com.updater.agent");
        assert_eq!(last.source, "tcc-db");
        assert_eq!(last.time, "2026-10-20T09:00:05Z");
        assert!(last.message.contains("auth_value=2"), "{}", last.message);
        assert_eq!(st.keychains.len(), 2);
        assert!(st.skipped.iter().any(|s| s.contains("keychain listing")));
        assert!(st
            .unsupported
            .iter()
            .any(|u| u.contains("Background Task Management store")));
        assert!(st
            .unsupported
            .iter()
            .any(|u| u.contains("binary property list")));
        assert!(
            st.summary().contains("3 TCC access row(s)"),
            "{}",
            st.summary()
        );
        assert!(!st.empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn collect_keychain_index_lists_metadata_only() {
        let root = temp_root("kc");
        let kc = root.join("Library/Keychains");
        fs::create_dir_all(kc.join("ABCD-1234")).unwrap();
        fs::write(kc.join("login.keychain-db"), b"SECRET-MUST-NOT-BE-READ").unwrap();
        fs::write(
            kc.join("ABCD-1234/keychain-2.db"),
            b"SECRET-MUST-NOT-BE-READ",
        )
        .unwrap();
        let pkg = root.join("k.adfir");
        let mut b = Builder::new(&pkg, "K", agentdfir_casepkg::CaseInfo::default()).unwrap();
        collect_keychain_index(&mut b, &root, &root, "h", "u").unwrap();
        b.seal().unwrap();
        b.close();
        let man = agentdfir_casepkg::read_manifest(&pkg).unwrap();
        let store = Store::new(&pkg, &man);
        // No artifact may contain the keychain contents.
        for a in man.current() {
            if a.artifact_id.is_empty() {
                continue;
            }
            let data = store.read_all(&a.artifact_id, 1 << 20).unwrap();
            assert!(
                !data.windows(6).any(|w| w == b"SECRET"),
                "keychain content sealed in {}",
                a.logical_path
            );
        }
        let st = read(&man, &store);
        assert_eq!(st.keychains.len(), 3, "{:?}", st.keychains); // file, dir, nested file
        assert!(st
            .keychains
            .iter()
            .any(|e| e.dir && e.path.ends_with("ABCD-1234")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn collects_empty_home() {
        let dir = temp_root("empty");
        assert!(collect(&dir).launchd.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
