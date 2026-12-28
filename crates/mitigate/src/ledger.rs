//! The mitigation ledger: a hash-chained JSONL record of every apply and
//! revert, with byte-exact backups so a revert restores the file exactly.

use crate::plan::{build_plan, Env, Plan, Selection};
use crate::sha256_hex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Record {
    pub seq: u64,
    pub ts_utc: String,
    pub op: String,
    pub product: String,
    pub kind: String,
    pub target: String,
    pub existed: bool,
    pub before_sha256: String,
    pub after_sha256: String,
    pub operator: String,
    pub prev: String,
}

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn ledger_path(env: &Env) -> PathBuf {
    Path::new(&env.state_dir).join("ledger.jsonl")
}

pub fn backup_path(env: &Env, target: &str) -> PathBuf {
    Path::new(&env.state_dir)
        .join("backups")
        .join(format!("{}.bak", sha256_hex(target.as_bytes())))
}

pub fn now_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_rfc3339(secs)
}

/// Civil-from-days (Howard Hinnant's algorithm) → `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 146_097;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

pub fn operator() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default()
}

fn read_records(path: &Path) -> Result<Vec<Record>, String> {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&data).lines() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("ledger line is not JSON: {e}"))?;
        let rec: Record =
            serde_json::from_value(v).map_err(|e| format!("ledger line is not a record: {e}"))?;
        out.push(rec);
    }
    Ok(out)
}

pub fn verify(path: &Path) -> Result<(), String> {
    let recs = read_records(path)?;
    let mut prev = GENESIS.to_string();
    for (i, r) in recs.iter().enumerate() {
        if r.seq != i as u64 + 1 {
            return Err(format!("ledger seq gap at {}: got {}", i + 1, r.seq));
        }
        if r.prev != prev {
            return Err(format!("ledger chain broken at seq {}", r.seq));
        }
        prev = sha256_hex(serde_json::to_string(r).unwrap_or_default().as_bytes());
    }
    Ok(())
}

pub fn append_ledger(env: &Env, rec: &mut Record) -> Result<(), String> {
    let path = ledger_path(env);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let recs = read_records(&path)?;
    rec.seq = recs.len() as u64 + 1;
    rec.prev = if recs.is_empty() {
        GENESIS.to_string()
    } else {
        sha256_hex(
            serde_json::to_string(&recs.last().unwrap())
                .unwrap_or_default()
                .as_bytes(),
        )
    };
    rec.ts_utc = now_utc();
    rec.operator = operator();
    let line = serde_json::to_string(rec).map_err(|e| e.to_string())?;
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    writeln!(f, "{line}").map_err(|e| e.to_string())
}

pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

pub fn apply(env: &Env, sel: &Selection) -> Result<Plan, String> {
    let plan = build_plan(env, sel)?;
    for c in &plan.changes {
        if c.existed {
            std::fs::create_dir_all(backup_path(env, &c.target).parent().unwrap())
                .map_err(|e| e.to_string())?;
            std::fs::write(backup_path(env, &c.target), &c.before).map_err(|e| e.to_string())?;
        }
        write_atomic(Path::new(&c.target), &c.after)?;
        let mut rec = Record {
            seq: 0,
            ts_utc: String::new(),
            op: "apply".to_string(),
            product: c.product.clone(),
            kind: c.kind.clone(),
            target: c.target.clone(),
            existed: c.existed,
            before_sha256: sha256_hex(&c.before),
            after_sha256: sha256_hex(&c.after),
            operator: String::new(),
            prev: String::new(),
        };
        append_ledger(env, &mut rec)?;
    }
    Ok(plan)
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct State {
    pub product: String,
    pub kind: String,
    pub target: String,
    pub existed: bool,
    pub before_sha256: String,
    pub after_sha256: String,
    pub seq: u64,
    pub ts_utc: String,
    pub operator: String,
}

pub fn status(env: &Env) -> Result<Vec<State>, String> {
    let recs = read_records(&ledger_path(env))?;
    let mut by_target: HashMap<String, Record> = HashMap::new();
    for r in recs {
        if r.op == "apply" {
            by_target.insert(r.target.clone(), r);
        } else if r.op == "revert" {
            by_target.remove(&r.target);
        }
    }
    let mut out: Vec<State> = by_target
        .into_values()
        .map(|r| State {
            product: r.product,
            kind: r.kind,
            target: r.target,
            existed: r.existed,
            before_sha256: r.before_sha256,
            after_sha256: r.after_sha256,
            seq: r.seq,
            ts_utc: r.ts_utc,
            operator: r.operator,
        })
        .collect();
    out.sort_by_key(|s| s.seq);
    Ok(out)
}

pub fn revert(env: &Env, target: &str) -> Result<bool, String> {
    let recs = read_records(&ledger_path(env))?;
    let Some(last) = recs
        .iter()
        .rev()
        .find(|r| r.target == target && r.op == "apply")
    else {
        return Ok(false);
    };
    let bak = backup_path(env, target);
    let before = if last.existed {
        std::fs::read(&bak).map_err(|e| format!("backup for {target}: {e}"))?
    } else {
        Vec::new()
    };
    if last.existed && sha256_hex(&before) != last.before_sha256 {
        return Err(format!("backup for {target} does not match the ledger"));
    }
    if last.existed {
        write_atomic(Path::new(target), &before)?;
    } else {
        let _ = std::fs::remove_file(target);
    }
    let mut rec = Record {
        seq: 0,
        ts_utc: String::new(),
        op: "revert".to_string(),
        product: last.product.clone(),
        kind: last.kind.clone(),
        target: target.to_string(),
        existed: last.existed,
        before_sha256: last.after_sha256.clone(),
        after_sha256: last.before_sha256.clone(),
        operator: String::new(),
        prev: String::new(),
    };
    append_ledger(env, &mut rec)?;
    Ok(true)
}

pub fn revert_all(env: &Env) -> Result<Vec<String>, String> {
    let mut targets: Vec<String> = status(env)?.into_iter().map(|s| s.target).collect();
    targets.sort();
    let mut done = Vec::new();
    for t in targets {
        if revert(env, &t)? {
            done.push(t);
        }
    }
    Ok(done)
}

pub fn coverage(env: &Env, sel: &Selection) -> Result<Vec<(String, Vec<String>)>, String> {
    let plan = build_plan(env, sel)?;
    let mut out = Vec::new();
    for c in &plan.changes {
        out.push((c.target.clone(), c.summary.clone()));
    }
    for t in &plan.in_place {
        out.push((t.clone(), vec!["already in place".to_string()]));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{missing, render, Item, KIND_CLAUDE};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn tmp_env() -> (Env, std::path::PathBuf) {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("agentdfir-mit-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        let env = Env {
            home: root.to_string_lossy().into_owned(),
            state_dir: root.join("state").to_string_lossy().into_owned(),
            guard_command: "agentdfir guard log".to_string(),
        };
        (env, root)
    }

    #[test]
    fn apply_status_drift_revert() {
        let (env, root) = tmp_env();
        let settings = root.join(".claude/settings.json");
        std::fs::write(&settings, b"{\n  \"model\": \"opus\"\n}\n").unwrap();
        let sel = Selection {
            packs: vec!["secret-paths".into()],
            fix: false,
            deny: HashMap::new(),
        };
        let plan = apply(&env, &sel).unwrap();
        assert_eq!(plan.changes.len(), 1);
        let after = std::fs::read(&settings).unwrap();
        assert!(String::from_utf8_lossy(&after).contains("Read(~/.aws/**)"));
        assert!(String::from_utf8_lossy(&after).contains("\"model\": \"opus\""));
        let st = status(&env).unwrap();
        assert_eq!(st.len(), 1);
        assert!(st[0].target.ends_with("settings.json"), "{}", st[0].target);
        // second apply is a no-op
        let plan2 = apply(&env, &sel).unwrap();
        assert!(plan2.changes.is_empty());
        assert_eq!(plan2.in_place.len(), 1);
        // drift: hand-edit, then revert restores byte-exact original
        std::fs::write(&settings, b"{\"hand\": \"edited\"}\n").unwrap();
        assert!(revert(&env, &st[0].target).unwrap());
        assert_eq!(
            std::fs::read(&settings).unwrap(),
            b"{\n  \"model\": \"opus\"\n}\n"
        );
        assert!(status(&env).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn revert_all_removes_created_files() {
        let (env, root) = tmp_env();
        let sel = Selection {
            packs: vec!["log-protect".into()],
            fix: false,
            deny: HashMap::new(),
        };
        apply(&env, &sel).unwrap();
        let settings = root.join(".claude/settings.json");
        assert!(settings.exists());
        let done = revert_all(&env).unwrap();
        assert_eq!(done.len(), 1);
        assert!(!settings.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn symlink_refused() {
        let (env, root) = tmp_env();
        let real = root.join("real.json");
        std::fs::write(&real, b"{}\n").unwrap();
        let link = root.join(".claude/settings.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&real, &link).unwrap();
        let sel = Selection {
            packs: vec!["secret-paths".into()],
            fix: false,
            deny: HashMap::new(),
        };
        let plan = build_plan(&env, &sel).unwrap();
        assert_eq!(plan.changes.len(), 0);
        assert_eq!(plan.refused.len(), 1);
        assert!(plan.refused[0].contains("symlink"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ledger_chain_verifies() {
        let (env, root) = tmp_env();
        let sel = Selection {
            packs: vec!["secret-paths".into()],
            fix: false,
            deny: HashMap::new(),
        };
        apply(&env, &sel).unwrap();
        verify(&ledger_path(&env)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_reports_unapplied() {
        let cur = b"{\"permissions\": {\"deny\": []}}\n";
        let items = vec![Item {
            kind: "deny".into(),
            key: "Read(~/.aws/**)".into(),
            value: String::new(),
            pack: "secret-paths".into(),
        }];
        assert_eq!(missing(KIND_CLAUDE, cur, &items).len(), 1);
        let after = render(KIND_CLAUDE, cur, &items).unwrap();
        assert!(missing(KIND_CLAUDE, &after, &items).is_empty());
    }
}
