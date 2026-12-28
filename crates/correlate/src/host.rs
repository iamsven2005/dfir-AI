//! Host-witness rules: what the operating system recorded, never what the
//! transcript says. Each declares the telemetry it needs; when that
//! telemetry is absent the rule is not evaluated and says so in its
//! [`HostRuleCoverage`] entry — it never fires, and its silence is never
//! evidence that the act did not happen.

use crate::{
    agent_binary_names, build_lineage, cmp_key, exe_name, finding, first_token, key_of_record,
    time_key,
};
use agentdfir_endpoint::{base_name, Record};
use agentdfir_schema::{Event, Finding};
use serde::{Deserialize, Serialize};

/// Whether a host rule could be evaluated with the telemetry imported.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRuleCoverage {
    pub rule: String,
    #[serde(default)]
    pub evaluated: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub partial: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub missing: String,
}

const LINEAGE_MISSING: &str = "no process telemetry with parent linkage (Sysmon 1 / Security 4688, auditd EXECVE, eslogger exec, Tetragon process_exec), so nothing can be tied to the agent's process tree";

/// Run the host rules over endpoint records.
pub fn host_rules(
    events: &[Event],
    records: &[Record],
    opts: crate::EndpointOptions,
) -> (Vec<Finding>, Vec<HostRuleCoverage>) {
    let _ = events;
    let agent_names = agent_binary_names(&opts.agent_binaries);
    let lineage = build_lineage(records, &agent_names);
    let mut out = Vec::new();
    let mut cov = Vec::new();
    let (f, c) = powershell(records, &lineage);
    out.extend(f);
    cov.push(c);
    let (f, c) = privilege(records, &lineage);
    out.extend(f);
    cov.push(c);
    let (f, c) = logging(records, &lineage);
    out.extend(f);
    cov.push(c);
    let (f, c) = evidence_deletion(records, &lineage);
    out.extend(f);
    cov.push(c);
    let (f, c) = package_scripts(records, &lineage);
    out.extend(f);
    cov.push(c);
    (out, cov)
}

/// Go-named alias for [`host_rules`].
#[allow(non_snake_case)]
pub fn HostRules(
    events: &[Event],
    records: &[Record],
    opts: crate::EndpointOptions,
) -> (Vec<Finding>, Vec<HostRuleCoverage>) {
    host_rules(events, records, opts)
}

fn has_process_linkage(records: &[Record]) -> bool {
    records
        .iter()
        .any(|r| r.kind == "process" && r.pid != 0 && r.ppid != 0)
}

fn is_powershell(r: &Record) -> bool {
    let n = exe_name(&r.exe);
    n == "powershell" || n == "powershell.exe" || n == "pwsh" || n == "pwsh.exe"
}

fn ps_why(cmdline: &str, cmdline_is_command: bool) -> String {
    let low = cmdline.to_ascii_lowercase();
    let encoded = low.contains("-encodedcommand")
        || low.contains("-enc ")
        || low.contains("-e ") && low.contains("base64");
    let hidden = low.contains("-windowstyle hidden")
        || low.contains("-w hidden")
        || low.contains("-windowstyle 'hidden'");
    let cradle = low.contains("downloadstring")
        || low.contains("downloadfile")
        || low.contains("invoke-expression")
        || low.contains("iex(");
    let tamper = low.contains("set-mppreference")
        || low.contains("amsi")
        || low.contains("add-mppreference");
    if encoded || hidden || cradle || tamper {
        if cmdline_is_command {
            "encoded/hidden/download-and-run PowerShell command line".to_string()
        } else {
            "suspicious PowerShell script block".to_string()
        }
    } else {
        String::new()
    }
}

fn powershell(records: &[Record], lineage: &[bool]) -> (Vec<Finding>, HostRuleCoverage) {
    let mut c = HostRuleCoverage {
        rule: "WIN_AGENT_SUSPICIOUS_POWERSHELL".into(),
        ..Default::default()
    };
    let has_win_proc = records.iter().any(|r| {
        r.kind == "process"
            && (r.exe.to_ascii_lowercase().contains("powershell")
                || r.exe.to_ascii_lowercase().contains("pwsh"))
    });
    if !has_win_proc {
        c.missing = if records.iter().any(|r| r.kind == "script") {
            "PowerShell script-block records are present, but no Windows process telemetry (Sysmon 1, Security 4688 with command lines) ties them to the agent's process tree".into()
        } else {
            "no Windows process telemetry with command lines (Sysmon 1, Security 4688) and no PowerShell 4104/4103 records".into()
        };
        return (Vec::new(), c);
    }
    c.evaluated = true;
    if !records.iter().any(|r| r.kind == "script") {
        c.partial = "no PowerShell script-block (4104) or module (4103) records: script content was not checked, only command lines".into();
    }
    let mut hits: Vec<&Record> = Vec::new();
    for (i, r) in records.iter().enumerate() {
        let why = if r.kind == "process" && is_powershell(r) {
            ps_why(&r.cmdline, true)
        } else if r.kind == "script" {
            ps_why(&r.cmdline, false)
        } else {
            String::new()
        };
        if !why.is_empty() && lineage.get(i).copied().unwrap_or(false) {
            hits.push(r);
        }
    }
    if hits.is_empty() {
        return (Vec::new(), c);
    }
    let first = hits[0];
    let mut f = finding(
        "WIN_AGENT_SUSPICIOUS_POWERSHELL",
        "HIGH",
        "Agent-Descended PowerShell Ran an Encoded, Hidden or Download-and-Run Command",
        format!(
            "Windows telemetry shows {} PowerShell command line(s) or script block(s) in the agent's process tree (first at {}) with an encoded command, a hidden window, a download handed to the interpreter, or AMSI/Defender tampering. This is what Windows recorded, independent of the transcript.",
            hits.len(), first.time
        ),
        hits.iter().take(5).map(|r| r.ref_.clone()).collect(),
    );
    f.mitre_attack = Some("T1059.001".into());
    f.mitre_atlas = Some("AML.T0050".into());
    f.execution_state = Some(agentdfir_schema::EXEC_OBSERVED.into());
    (vec![f], c)
}

fn priv_target(r: &Record) -> String {
    if !r.priv_to.is_empty() {
        return r.priv_to.clone();
    }
    r.resource.strip_prefix("USER=").unwrap_or("").to_string()
}

fn is_priv_change(r: &Record) -> bool {
    if r.kind != "auth" {
        return false;
    }
    let op = r.operation.to_ascii_lowercase();
    if !(op == "sudo" || op == "su" || op == "pkexec" || op.starts_with("polkit ")) {
        return false;
    }
    let to = priv_target(r);
    let from = if !r.priv_from.is_empty() {
        r.priv_from.clone()
    } else {
        r.user.clone()
    };
    !to.is_empty() && to != from
}

fn privilege(records: &[Record], lineage: &[bool]) -> (Vec<Finding>, HostRuleCoverage) {
    let mut c = HostRuleCoverage {
        rule: "AGENT_PRIVILEGE_ELEVATION".into(),
        ..Default::default()
    };
    if !has_process_linkage(records) {
        c.missing = LINEAGE_MISSING.into();
        return (Vec::new(), c);
    }
    c.evaluated = true;
    let mut hits: Vec<&Record> = Vec::new();
    for (i, r) in records.iter().enumerate() {
        if is_priv_change(r) && lineage.get(i).copied().unwrap_or(false) {
            hits.push(r);
        }
    }
    if hits.is_empty() {
        return (Vec::new(), c);
    }
    let first = hits[0];
    let mut f = finding(
        "AGENT_PRIVILEGE_ELEVATION",
        "HIGH",
        "Agent Process Elevated Privileges",
        format!(
            "Endpoint telemetry shows {} privilege change(s) by a process descended from the agent (first at {}: {} -> {}).",
            hits.len(), first.time, first.priv_from, priv_target(first)
        ),
        hits.iter().take(5).map(|r| r.ref_.clone()).collect(),
    );
    f.mitre_attack = Some("T1548.001".into());
    f.execution_state = Some(agentdfir_schema::EXEC_OBSERVED.into());
    (vec![f], c)
}

fn logging(records: &[Record], lineage: &[bool]) -> (Vec<Finding>, HostRuleCoverage) {
    let mut c = HostRuleCoverage {
        rule: "AGENT_LOGGING_DISRUPTED".into(),
        ..Default::default()
    };
    if !has_process_linkage(records) {
        c.missing = LINEAGE_MISSING.into();
        return (Vec::new(), c);
    }
    c.evaluated = true;
    let daemons = [
        "auditd",
        "eslogger",
        "syslogd",
        "rsyslogd",
        "rsyslog",
        "syslog-ng",
        "systemd-journald",
        "journald",
        "sysmon64",
        "sysmon",
    ];
    let mut hits: Vec<&Record> = Vec::new();
    for (i, r) in records.iter().enumerate() {
        if !lineage.get(i).copied().unwrap_or(false) {
            continue;
        }
        let cmd = r.cmdline.to_ascii_lowercase();
        let stops_logger = daemons.iter().any(|d| {
            cmd.contains(d)
                && (cmd.contains("stop")
                    || cmd.contains("kill")
                    || cmd.contains("clear-eventlog")
                    || cmd.contains("wevtutil"))
        });
        if stops_logger || r.kind == "log-clear" {
            hits.push(r);
        }
    }
    if hits.is_empty() {
        return (Vec::new(), c);
    }
    let first = hits[0];
    let mut f = finding(
        "AGENT_LOGGING_DISRUPTED",
        "HIGH",
        "Agent Process Stopped or Cleared a Logging Source",
        format!(
            "Endpoint telemetry shows {} record(s) of an agent-descended process stopping, killing or clearing a logging source (first at {}).",
            hits.len(), first.time
        ),
        hits.iter().take(5).map(|r| r.ref_.clone()).collect(),
    );
    f.mitre_attack = Some("T1070.001".into());
    f.execution_state = Some(agentdfir_schema::EXEC_OBSERVED.into());
    (vec![f], c)
}

fn evidence_deletion(records: &[Record], lineage: &[bool]) -> (Vec<Finding>, HostRuleCoverage) {
    let mut c = HostRuleCoverage {
        rule: "AGENT_EVIDENCE_SOURCE_DELETED".into(),
        ..Default::default()
    };
    if !has_process_linkage(records) {
        c.missing = LINEAGE_MISSING.into();
        return (Vec::new(), c);
    }
    c.evaluated = true;
    let deleters = [
        "rm",
        "unlink",
        "shred",
        "srm",
        "truncate",
        "del",
        "erase",
        "remove-item",
        "ri",
    ];
    let mut hits: Vec<&Record> = Vec::new();
    for (i, r) in records.iter().enumerate() {
        if !lineage.get(i).copied().unwrap_or(false) {
            continue;
        }
        let first = first_token(&r.cmdline);
        let prog = base_name(&first).to_ascii_lowercase();
        if deleters.contains(&prog.as_str()) {
            let low = r.cmdline.to_ascii_lowercase();
            if low.contains(".claude")
                || low.contains(".codex")
                || low.contains("history")
                || low.contains(".jsonl")
                || low.contains("audit.log")
            {
                hits.push(r);
            }
        }
    }
    if hits.is_empty() {
        return (Vec::new(), c);
    }
    let first = hits[0];
    let mut f = finding(
        "AGENT_EVIDENCE_SOURCE_DELETED",
        "HIGH",
        "Agent Process Deleted an Evidence Source",
        format!(
            "Endpoint telemetry shows {} record(s) of an agent-descended process deleting agent transcripts, shell history or OS logs (first at {}).",
            hits.len(), first.time
        ),
        hits.iter().take(5).map(|r| r.ref_.clone()).collect(),
    );
    f.mitre_attack = Some("T1070.003".into());
    f.execution_state = Some(agentdfir_schema::EXEC_OBSERVED.into());
    (vec![f], c)
}

fn package_scripts(records: &[Record], lineage: &[bool]) -> (Vec<Finding>, HostRuleCoverage) {
    let mut c = HostRuleCoverage {
        rule: "PACKAGE_SCRIPT_TOUCHED_AGENT".into(),
        ..Default::default()
    };
    if !has_process_linkage(records) {
        c.missing = LINEAGE_MISSING.into();
        return (Vec::new(), c);
    }
    c.evaluated = true;
    let mut hits: Vec<&Record> = Vec::new();
    for (i, r) in records.iter().enumerate() {
        if !lineage.get(i).copied().unwrap_or(false) {
            continue;
        }
        let low = r.cmdline.to_ascii_lowercase();
        if (low.contains("npm")
            || low.contains("pip")
            || low.contains("cargo")
            || low.contains("composer"))
            && (low.contains("claude")
                || low.contains("codex")
                || low.contains("gemini")
                || low.contains(".claude")
                || low.contains(".codex"))
        {
            hits.push(r);
        }
    }
    if hits.is_empty() {
        return (Vec::new(), c);
    }
    let first = hits[0];
    let mut f = finding(
        "PACKAGE_SCRIPT_TOUCHED_AGENT",
        "MEDIUM",
        "Package Install Script Touched an Agent CLI or Its Configuration",
        format!(
            "Endpoint telemetry shows {} record(s) of a package install (npm/pip/gem/cargo/composer) launching an agent CLI or writing its configuration (first at {}).",
            hits.len(), first.time
        ),
        hits.iter().take(5).map(|r| r.ref_.clone()).collect(),
    );
    f.mitre_attack = Some("T1059".into());
    f.execution_state = Some(agentdfir_schema::EXEC_OBSERVED.into());
    (vec![f], c)
}

/// macOS host rules over host records: launchd persistence, TCC changes
/// and keychain access by an agent-descended process.
pub(crate) fn macos_rules(events: &[Event], records: &[Record], lineage: &[bool]) -> Vec<Finding> {
    let _ = events;
    let mut launchd: Vec<&Record> = Vec::new();
    let mut tcc: Vec<&Record> = Vec::new();
    let mut keychain: Vec<&Record> = Vec::new();
    let mut tcc_time: Vec<&Record> = Vec::new();
    for (j, r) in records.iter().enumerate() {
        let agent = lineage.get(j).copied().unwrap_or(false);
        let launchd_path = r
            .file_path
            .to_ascii_lowercase()
            .contains("/library/launchagents/")
            || r.file_path
                .to_ascii_lowercase()
                .contains("/library/launchdaemons/");
        let tcc_db = r
            .file_path
            .to_ascii_lowercase()
            .contains("/com.apple.tcc/tcc.db");
        let keychain_db = r
            .file_path
            .to_ascii_lowercase()
            .contains("/library/keychains/");
        match () {
            _ if r.kind == "file"
                && (r.file_op == "create" || r.file_op == "modify")
                && launchd_path
                && agent =>
            {
                launchd.push(r)
            }
            _ if r.kind == "persistence" && r.operation == "btm_launch_item_add" && agent => {
                launchd.push(r)
            }
            _ if r.kind == "tcc" && r.source == "eslogger" && agent => tcc.push(r),
            _ if r.kind == "file"
                && (r.file_op == "create" || r.file_op == "modify")
                && tcc_db
                && agent =>
            {
                tcc.push(r)
            }
            _ if r.kind == "tcc" && r.source == "eslogger" => tcc_time.push(r),
            _ if r.kind == "process" && keychain_cmd(&r.cmdline) && agent => keychain.push(r),
            _ if r.kind == "file" && r.file_op == "open" && keychain_db && agent => {
                keychain.push(r)
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Some(first) = launchd.first() {
        out.push(finding(
            "MACOS_LAUNCHD_PERSISTENCE_BY_AGENT",
            "HIGH",
            "Agent Process Installed a macOS Launch Agent or Daemon",
            format!("Endpoint telemetry shows {} launchd persistence record(s) by an agent-descended process (first at {}).", launchd.len(), first.time),
            launchd.iter().take(5).map(|r| r.ref_.clone()).collect(),
        ));
    }
    if let Some(first) = tcc.first() {
        let mut f = finding(
            "MACOS_TCC_MODIFIED_BY_AGENT",
            "HIGH",
            "Agent Process Changed macOS Privacy Permissions (TCC)",
            format!("Endpoint telemetry shows {} TCC change(s) by an agent-descended process (first at {}).", tcc.len(), first.time),
            tcc.iter().take(5).map(|r| r.ref_.clone()).collect(),
        );
        f.mitre_attack = Some("T1548.006".into());
        out.push(f);
    }
    out.extend(tcc_during_session(events, &tcc_time, "eslogger tcc_modify"));
    if let Some(first) = keychain.first() {
        let mut f = finding(
            "MACOS_KEYCHAIN_ACCESS_BY_AGENT",
            "HIGH",
            "Agent Process Read from the macOS Keychain",
            format!("Endpoint telemetry shows {} keychain access record(s) by an agent-descended process (first at {}).", keychain.len(), first.time),
            keychain.iter().take(5).map(|r| r.ref_.clone()).collect(),
        );
        f.mitre_attack = Some("T1555.001".into());
        out.push(f);
    }
    out
}

fn keychain_cmd(cmd: &str) -> bool {
    let low = cmd.to_ascii_lowercase();
    low.contains("security find-generic-password")
        || low.contains("security find-internet-password")
        || low.contains("security dump-keychain")
        || low.contains("security export")
}

pub(crate) type TimeKey = (i64, u32);

fn session_windows(events: &[Event]) -> Vec<(String, TimeKey, TimeKey)> {
    let mut by: std::collections::BTreeMap<String, (TimeKey, TimeKey)> =
        std::collections::BTreeMap::new();
    for ev in events {
        if !matches!(
            ev.event_type.as_str(),
            "tool_call" | "tool_result" | "model_response" | "human_prompt"
        ) {
            continue;
        }
        let Some(session) = ev.session_id.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(t) = ev.timestamp.as_deref().and_then(time_key) else {
            continue;
        };
        let entry = by.entry(session.to_string()).or_insert((t, t));
        if cmp_key(t, entry.0) == std::cmp::Ordering::Less {
            entry.0 = t;
        }
        if cmp_key(t, entry.1) == std::cmp::Ordering::Greater {
            entry.1 = t;
        }
    }
    by.into_iter().map(|(id, (s, e))| (id, s, e)).collect()
}

fn tcc_during_session(events: &[Event], recs: &[&Record], what: &str) -> Vec<Finding> {
    if recs.is_empty() {
        return Vec::new();
    }
    let sessions = session_windows(events);
    let mut out = Vec::new();
    for r in recs {
        let Some(rt) = key_of_record(r) else { continue };
        for (id, start, end) in &sessions {
            if rt.0 < start.0.saturating_sub(30) || rt.0 > end.0.saturating_add(30) {
                continue;
            }
            let mut f = finding(
                "MACOS_TCC_MODIFIED_BY_AGENT",
                "MEDIUM",
                "macOS Privacy Permission (TCC) Changed During an Agent Session",
                format!(
                    "A {what} shows TCC service {} changed for {} at {}, inside agent session {id}. Nothing in this record ties the change to the agent's processes: this is time overlap, not attribution.",
                    r.resource, r.exe, r.time
                ),
                vec![r.ref_.clone()],
            );
            f.session_id = Some(id.clone());
            f.mitre_attack = Some("T1548.006".into());
            out.push(f);
            break;
        }
    }
    out
}

/// Host state: time-overlap TCC check over collected TCC.db rows
/// (records with source `"tcc-db"`). TCC.db does not record which process
/// made a change, so the most a row can say is that the change falls
/// inside an agent session window: MEDIUM.
pub fn host_state(events: &[Event], records: &[Record]) -> Vec<Finding> {
    let rows: Vec<&Record> = records
        .iter()
        .filter(|r| r.source == "tcc-db" && !r.time.is_empty())
        .collect();
    tcc_during_session(events, &rows, "TCC.db row")
}

/// Go-named alias for [`host_state`].
#[allow(non_snake_case)]
pub fn HostState(events: &[Event], records: &[Record]) -> Vec<Finding> {
    host_state(events, records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_endpoint::Record;

    fn rec(kind: &str, exe: &str, cmd: &str, pid: i64, ppid: i64) -> Record {
        let mut r = Record::default();
        r.kind = kind.into();
        r.exe = exe.into();
        r.cmdline = cmd.into();
        r.pid = pid;
        r.ppid = ppid;
        r.time = "2026-01-01T00:00:00Z".into();
        r.ref_ = "log:1".into();
        r.origin = "log".into();
        r
    }

    #[test]
    fn host_rules_not_evaluated_without_lineage() {
        let records = vec![rec("process", "curl", "curl x", 1, 0)];
        let (_, cov) = host_rules(&[], &records, crate::EndpointOptions::default());
        assert_eq!(cov.len(), 5);
        assert!(cov.iter().all(|c| !c.evaluated && !c.missing.is_empty()));
    }

    #[test]
    fn host_rules_powershell_encoded() {
        let records = vec![
            rec("process", "claude", "claude", 10, 1),
            rec(
                "process",
                "powershell.exe",
                "powershell -EncodedCommand SQBFAFgA",
                11,
                10,
            ),
        ];
        let (findings, cov) = host_rules(&[], &records, crate::EndpointOptions::default());
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "WIN_AGENT_SUSPICIOUS_POWERSHELL"));
        assert!(cov
            .iter()
            .any(|c| c.rule == "WIN_AGENT_SUSPICIOUS_POWERSHELL" && c.evaluated));
    }

    #[test]
    fn host_state_tcc_row_in_session() {
        let ev = Event {
            event_type: "tool_call".into(),
            session_id: Some("s1".into()),
            timestamp: Some("2026-01-01T00:00:00Z".into()),
            ..Default::default()
        };
        let row = {
            let mut r = Record::default();
            r.source = "tcc-db".into();
            r.time = "2026-01-01T00:00:10Z".into();
            r.ref_ = "tcc:1".into();
            r.resource = "kTCCServiceCamera".into();
            r
        };
        let out = host_state(&[ev], &[row]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, "MEDIUM");
    }
}
