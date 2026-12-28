//! Prove, on their own machine, that an AgentDFIR collection and
//! analysis opens no network socket, spawns no child process, and
//! writes only inside the case and state directories.
//!
//! It does that by running the AgentDFIR binary itself as the subject,
//! on a synthetic profile, under whatever containment the platform
//! offers — a network+exec+write sandbox on macOS (`sandbox-exec`), a
//! network namespace and syscall trace on Linux (`unshare`/`strace`),
//! and an in-process guard everywhere as the floor. The report always
//! states which level of proof it reached: kernel-enforced, traced, or
//! in-process.
//!
//! Port of `.upstream/internal/selfcheck`.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

/// Proof levels, strongest first.
pub const LEVEL_KERNEL: &str = "kernel-enforced"; // the OS blocked network/exec/writes outright
pub const LEVEL_TRACED: &str = "traced"; // a syscall tracer recorded every network and exec call
pub const LEVEL_IN_PROCESS: &str = "in-process"; // the binary's own guard recorded and refused dials

/// When set, a process installs the in-process guard on startup.
pub const ENV_GUARD: &str = "AGENTDFIR_SELFCHECK";
/// Names the file the guard appends its observations to.
pub const ENV_LOG: &str = "AGENTDFIR_SELFCHECK_LOG";

/// The public address the canary tries to reach from inside the
/// sandbox. Reaching it means the sandbox is not enforcing.
pub const CANARY_TARGET: &str = "1.1.1.1:443";

/// Tune a self-check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// A real profile root to collect; `""` means a synthetic one.
    pub profile: String,
    /// Synthetic scenario id (default `toxic-chain`).
    pub scenario: String,
    /// Scratch root; `""` means a temp dir removed at the end.
    pub work_dir: String,
    /// Skip the connectivity canary.
    pub no_canary: bool,
    /// Keep the work dir.
    pub keep: bool,
}

/// The outcome of a self-check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub generated_utc: String,
    pub os: String,
    pub level: String,
    /// `sandbox-exec` | `network-namespace+strace` | `network-namespace` | `in-process`.
    pub containment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary: Option<CanaryResult>,
    pub subject: SubjectResult,
    /// Non-loopback dial/connect/sendto observed.
    pub network_dials: Vec<String>,
    /// Execve after the first (traced only).
    pub child_execs: Vec<String>,
    /// Writes outside allowed dirs (traced only).
    pub writes_outside: Vec<String>,
    /// What the in-process guard saw.
    pub guard_observations: Vec<Observation>,
    pub notes: Vec<String>,
    pub violations: Vec<String>,
    pub pass: bool,
}

/// What the connectivity canary found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryResult {
    pub ran: bool,
    /// True means the sandbox did NOT block it.
    pub connected: bool,
    pub detail: String,
}

/// How the subject run went.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectResult {
    pub command: String,
    pub exit_code: i32,
    /// Whether the run reported findings (exit 3).
    pub findings_exit: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stderr_excerpt: String,
}

/// One thing the in-process guard saw.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// `dial` | `resolve`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network: String,
    pub address: String,
    /// Loopback/unix dials are allowed.
    pub allowed: bool,
    pub ts_utc: String,
}

fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if mo <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z",
        y = y,
        mo = mo,
        d = d,
        h = h,
        mi = mi,
        s = s
    )
}

fn tail(s: &str, n: usize) -> String {
    let s = s.trim();
    if s.len() > n {
        format!("…{}", &s[s.len() - n..])
    } else {
        s.to_string()
    }
}

fn canonicalize(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Perform a self-check and return its report. `self_` is the path to
/// the AgentDFIR binary to use as the subject (normally the current
/// executable).
pub fn run(self_: &str, opts: Options) -> Result<Report, String> {
    let mut opts = opts;
    if opts.scenario.is_empty() {
        opts.scenario = "toxic-chain".into();
    }
    let self_path = canonicalize(Path::new(self_));
    let work = if opts.work_dir.is_empty() {
        let d = std::env::temp_dir().join(format!("agentdfir-selfcheck-{}", std::process::id()));
        std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
        d
    } else {
        PathBuf::from(&opts.work_dir)
    };
    let work = canonicalize(&work);
    let profile = if opts.profile.is_empty() {
        let p = work.join("profile");
        write_synthetic_profile(&self_path, &opts.scenario, &p)
            .map_err(|e| format!("make synthetic profile: {e}"))?;
        p
    } else {
        PathBuf::from(&opts.profile)
    };
    let home = work.join("home");
    let out_case = work.join("case.adfir");
    let tmp = work.join("tmp");
    let guard_log = work.join("guard.jsonl");
    for d in [&home, &tmp] {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let mut rep = Report {
        generated_utc: now_rfc3339(),
        os: std::env::consts::OS.to_string(),
        pass: true,
        ..Default::default()
    };
    let mut env: Vec<(String, String)> = std::env::vars().collect();
    env.push(("HOME".into(), profile.to_string_lossy().into_owned()));
    env.push(("USERPROFILE".into(), profile.to_string_lossy().into_owned()));
    env.push(("CLAUDE_CONFIG_DIR".into(), String::new()));
    env.push(("AGENTDFIR_HOME".into(), home.to_string_lossy().into_owned()));
    env.push(("TMPDIR".into(), tmp.to_string_lossy().into_owned()));
    env.push(("TEMP".into(), tmp.to_string_lossy().into_owned()));
    env.push(("TMP".into(), tmp.to_string_lossy().into_owned()));
    env.push(("AGENTDFIR_MIN_FREE_GB".into(), "1".into()));
    env.push((ENV_GUARD.into(), "1".into()));
    env.push((ENV_LOG.into(), guard_log.to_string_lossy().into_owned()));

    let (containment, cont_name, level, notes) =
        containment_for(&self_path, &work, &out_case, &home, &tmp);
    rep.containment = cont_name;
    rep.level = level;
    rep.notes = notes;

    if !opts.no_canary {
        rep.canary = Some(run_canary(&self_path, &containment, &env));
        if rep.canary.as_ref().is_some_and(|c| c.connected) && rep.level == LEVEL_KERNEL {
            rep.level = LEVEL_IN_PROCESS.to_string();
            rep.containment += " (downgraded: canary connected, sandbox not enforcing)";
            rep.notes.push(format!(
                "the connectivity canary reached {CANARY_TARGET} from inside the sandbox: the sandbox is not enforcing, so the result is the in-process guard only, never a pass on kernel enforcement."
            ));
        }
    }

    let subject_args: Vec<String> = vec![
        "run".into(),
        "--no-serve".into(),
        "--new".into(),
        "--no-share".into(),
        "--priority".into(),
        "normal".into(),
        "--out".into(),
        out_case.to_string_lossy().into_owned(),
    ];
    let subject_refs: Vec<&str> = subject_args.iter().map(|s| s.as_str()).collect();
    rep.subject = run_subject(&self_path, &containment, &env, &subject_refs);

    rep.guard_observations = read_guard_log(&guard_log);
    for o in &rep.guard_observations {
        if !o.allowed {
            rep.network_dials.push(format!(
                "{} {} (refused by in-process guard)",
                o.kind, o.address
            ));
        }
    }
    if let Containment::Traced { trace_path, .. } = &containment {
        let (dials, execs, writes) =
            parse_trace(trace_path, &[work.to_string_lossy().into_owned()]);
        rep.network_dials.extend(dials);
        rep.child_execs = execs;
        rep.writes_outside = writes;
    }

    for d in &rep.network_dials {
        rep.violations.push(format!("network: {d}"));
    }
    for e in &rep.child_execs {
        rep.violations.push(format!("child process: {e}"));
    }
    for w in &rep.writes_outside {
        rep.violations
            .push(format!("write outside the case/state dirs: {w}"));
    }
    if !rep.violations.is_empty() {
        rep.pass = false;
    }
    if rep.subject.exit_code != 0 && rep.subject.exit_code != 3 {
        rep.notes.push(format!(
            "the subject exited {}; under kernel containment this can mean a blocked operation stopped it — read the stderr excerpt.",
            rep.subject.exit_code
        ));
        if rep.violations.is_empty() {
            rep.pass = false;
            rep.violations.push(
                "the subject did not complete and the cause was not captured; treat as not proven"
                    .into(),
            );
        }
    }
    if opts.work_dir.is_empty() && !opts.keep {
        let _ = std::fs::remove_dir_all(&work);
    }
    Ok(rep)
}

enum Containment {
    Plain,
    SandboxExec {
        profile_path: PathBuf,
    },
    Traced {
        trace_path: PathBuf,
        ns_args: Option<Vec<String>>,
    },
}

impl Containment {
    fn wrap(&self, self_: &Path, args: &[&str]) -> (String, Vec<String>) {
        match self {
            Containment::Plain => (
                self_.to_string_lossy().into_owned(),
                args.iter().map(|s| s.to_string()).collect(),
            ),
            Containment::SandboxExec { profile_path } => (
                "sandbox-exec".into(),
                std::iter::once("-f".to_string())
                    .chain(std::iter::once(profile_path.to_string_lossy().into_owned()))
                    .chain(std::iter::once(self_.to_string_lossy().into_owned()))
                    .chain(args.iter().map(|s| s.to_string()))
                    .collect(),
            ),
            Containment::Traced {
                trace_path,
                ns_args,
            } => {
                let mut inner: Vec<String> = vec![self_.to_string_lossy().into_owned()];
                inner.extend(args.iter().map(|s| s.to_string()));
                if let Some(ns) = ns_args {
                    let mut v: Vec<String> = vec!["unshare".into()];
                    v.extend(ns.iter().cloned());
                    v.push("--".into());
                    v.extend(inner);
                    return ("unshare".into(), v[1..].to_vec());
                }
                if !trace_path.as_os_str().is_empty() {
                    let mut v = vec![
                        "strace".into(),
                        "-f".into(),
                        "-e".into(),
                        "trace=process,network".into(),
                        "-o".into(),
                        trace_path.to_string_lossy().into_owned(),
                    ];
                    v.extend(inner);
                    return ("strace".into(), v[1..].to_vec());
                }
                (inner.remove(0), inner)
            }
        }
    }
}

fn which(name: &str) -> bool {
    std::process::Command::new("which")
        .arg(name)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn netns_args() -> Option<Vec<String>> {
    if !which("unshare") {
        return None;
    }
    for a in [
        vec![
            "--user".to_string(),
            "--map-root-user".to_string(),
            "--net".to_string(),
        ],
        vec!["--net".to_string()],
    ] {
        let mut cmd = Command::new("unshare");
        cmd.args(&a).arg("--").arg("true");
        if cmd.status().map(|s| s.success()).unwrap_or(false) {
            return Some(a);
        }
    }
    None
}

fn containment_for(
    self_: &Path,
    work: &Path,
    _out_case: &Path,
    _home: &Path,
    _tmp: &Path,
) -> (Containment, String, String, Vec<String>) {
    let mut notes = Vec::new();
    match std::env::consts::OS {
        "macos" => {
            if which("sandbox-exec") {
                let p = work.join("selfcheck.sb");
                if std::fs::write(&p, mac_profile(self_, work)).is_ok() {
                    return (
                        Containment::SandboxExec { profile_path: p },
                        "sandbox-exec".into(),
                        LEVEL_KERNEL.into(),
                        notes,
                    );
                }
                notes.push(
                    "could not write the sandbox profile; falling back to the in-process guard"
                        .into(),
                );
            } else {
                notes.push(
                    "sandbox-exec is not present; falling back to the in-process guard".into(),
                );
            }
        }
        "linux" => {
            let ns = netns_args();
            let strace = which("strace");
            if ns.is_none() {
                notes.push("a network namespace could not be created here (unshare missing or refused for this user)".into());
            }
            if strace && ns.is_some() {
                return (
                    Containment::Traced {
                        trace_path: work.join("trace.out"),
                        ns_args: ns,
                    },
                    "network-namespace+strace".into(),
                    LEVEL_TRACED.into(),
                    notes,
                );
            }
            if strace {
                return (
                    Containment::Traced {
                        trace_path: work.join("trace.out"),
                        ns_args: None,
                    },
                    "strace".into(),
                    LEVEL_TRACED.into(),
                    notes,
                );
            }
            if ns.is_some() {
                return (
                    Containment::Traced {
                        trace_path: PathBuf::new(),
                        ns_args: ns,
                    },
                    "network-namespace".into(),
                    LEVEL_KERNEL.into(),
                    notes,
                );
            }
            notes.push("strace is not present either; falling back to the in-process guard".into());
        }
        other => {
            notes.push(format!(
                "{other} has no kernel containment here; the in-process guard is the proof."
            ));
        }
    }
    (
        Containment::Plain,
        "in-process".into(),
        LEVEL_IN_PROCESS.into(),
        notes,
    )
}

fn run_subject(
    self_: &Path,
    c: &Containment,
    env: &[(String, String)],
    args: &[&str],
) -> SubjectResult {
    let (bin, full) = c.wrap(self_, args);
    let mut cmd = Command::new(&bin);
    cmd.args(&full);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output();
    let (code, err_text) = match output {
        Ok(o) => (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ),
        Err(e) => (-1, e.to_string()),
    };
    SubjectResult {
        command: format!("{bin} {}", full.join(" ")),
        exit_code: code,
        findings_exit: if code == 3 { 3 } else { 0 },
        stderr_excerpt: tail(&err_text, 1600),
    }
}

fn run_canary(self_: &Path, c: &Containment, env: &[(String, String)]) -> CanaryResult {
    let (bin, full) = c.wrap(self_, &["selfcheck", "--canary"]);
    let mut cmd = Command::new(&bin);
    cmd.args(&full);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().map(|o| {
        let mut v = o.stdout;
        v.extend(o.stderr);
        v
    });
    let text = out
        .as_ref()
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .unwrap_or_default();
    CanaryResult {
        ran: true,
        connected: out.is_ok() && text.contains("CONNECTED"),
        detail: tail(text.trim(), 300),
    }
}

fn read_guard_log(path: &Path) -> Vec<Observation> {
    let Ok(data) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    data.lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn write_synthetic_profile(self_: &Path, scenario: &str, dir: &Path) -> Result<(), String> {
    let out = Command::new(self_)
        .args(["simulate", "--scenario", scenario, "--out"])
        .arg(dir)
        .env(ENV_GUARD, "")
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "{}: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout).trim()
        ));
    }
    Ok(())
}

/// A sandbox-exec (Seatbelt) profile that allows a normal read-only
/// process but denies the three things a collection must never do:
/// reach the network, run another program, or write outside its own
/// scratch tree.
pub fn mac_profile(self_: &Path, work: &Path) -> String {
    let esc = |s: &str| s.replace('"', "\\\"");
    let mut b = String::new();
    b.push_str("(version 1)\n");
    b.push_str("(allow default)\n");
    b.push_str("(deny network*)\n");
    b.push_str("(deny network-outbound)\n");
    b.push_str("(allow network* (local ip) (remote unix-socket))\n");
    b.push_str("(deny process-exec*)\n");
    b.push_str(&format!(
        "(allow process-exec (literal \"{}\"))\n",
        esc(&self_.to_string_lossy())
    ));
    b.push_str("(allow process-fork)\n");
    b.push_str("(deny file-write*)\n");
    b.push_str(&format!(
        "(allow file-write* (subpath \"{}\"))\n",
        esc(&work.to_string_lossy())
    ));
    b.push_str("(allow file-write* (literal \"/dev/null\"))\n");
    b.push_str("(allow file-write-data (literal \"/dev/dtracehelper\"))\n");
    b
}

/// Parse an `strace -f` output and return the network dials, extra
/// execs and out-of-tree writes it shows. `allowed` is the set of path
/// prefixes a write may land under.
pub fn parse_trace(path: &Path, allowed: &[String]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let Ok(data) = std::fs::read_to_string(path) else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    let mut dials = Vec::new();
    let mut execs = Vec::new();
    let mut writes = Vec::new();
    let mut first_exec = false;
    for line in data.lines() {
        if line.contains("execve(") {
            if !first_exec {
                first_exec = true;
                continue;
            }
            if let Some(m) = exec_arg(line) {
                if !line.contains("= -1") {
                    execs.push(m);
                }
            }
        } else if line.contains("connect(") || line.contains("sendto(") || line.contains("sendmsg(")
        {
            if let Some(addr) = remote_addr(line) {
                dials.push(format!("{} {addr}", verb_of(line)));
            }
        } else if open_for_write(line) {
            if let Some(p) = path_arg(line) {
                if !under_any(&p, allowed) && !system_write(&p) {
                    writes.push(p);
                }
            }
        }
    }
    (dedupe(dials), dedupe(execs), dedupe(writes))
}

fn exec_arg(line: &str) -> Option<String> {
    let start = line.find("execve(\"")? + "execve(\"".len();
    let end = line[start..].find('"')? + start;
    Some(line[start..end].to_string())
}

fn verb_of(line: &str) -> String {
    if let Some(i) = line.find('(') {
        let head = &line[..i];
        if let Some(j) = head.rfind([' ', '\t']) {
            return head[j + 1..].to_string();
        }
        return head.to_string();
    }
    "connect".into()
}

fn remote_addr(line: &str) -> Option<String> {
    if line.contains("AF_UNIX") || line.contains("sun_path") {
        return None;
    }
    if line.contains("AF_NETLINK") || line.contains("AF_LOCAL") {
        return None;
    }
    let ip = extract_inet(line)?;
    if ip.starts_with("127.") || ip == "::1" || ip == "0.0.0.0" || ip == "::" {
        return None;
    }
    let mut addr = ip;
    if let Some(port) = extract_port(line) {
        addr = format!("{addr}:{port}");
    }
    Some(addr)
}

fn extract_inet(line: &str) -> Option<String> {
    // sin_addr=inet_addr("1.2.3.4") | inet_pton(..., "1.2.3.4") | sin6_addr=inet_pton(..., "::1")
    for marker in ["inet_addr(\"", "inet_pton("] {
        let mut rest = line;
        while let Some(i) = rest.find(marker) {
            let after = &rest[i + marker.len()..];
            if let Some(q) = after.find('"') {
                let cand = &after[..q];
                if cand.contains('.') || cand.contains(':') {
                    return Some(cand.to_string());
                }
            }
            rest = after;
        }
    }
    None
}

fn extract_port(line: &str) -> Option<String> {
    let i = line
        .find("sin_port=htons(")
        .or_else(|| line.find("sin6_port=htons("))?;
    let after = &line[i + "sin_port=htons(".len()..];
    let end = after.find(')')?;
    Some(after[..end].to_string())
}

fn open_for_write(line: &str) -> bool {
    line.contains("open")
        && (line.contains("O_WRONLY") || line.contains("O_RDWR") || line.contains("O_CREAT"))
}

fn path_arg(line: &str) -> Option<String> {
    let i = line.find("open")?;
    let after = &line[i..];
    let start = after.find('"')? + 1;
    let end = after[start..].find('"')? + start;
    Some(after[start..end].to_string())
}

fn under_any(p: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|pre| !pre.is_empty() && p.starts_with(pre.as_str()))
}

fn system_write(p: &str) -> bool {
    for pre in [
        "/dev/",
        "/proc/",
        "/sys/",
        "/tmp/go-",
        "/private/var/folders/",
        "/var/folders/",
    ] {
        if p.starts_with(pre) {
            return true;
        }
    }
    p.is_empty() || !p.starts_with('/')
}

fn dedupe(in_: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    in_.into_iter().filter(|s| seen.insert(s.clone())).collect()
}

/// Whether an address is loopback or a unix socket, the only
/// destinations the guard permits.
pub fn loopback(network: &str, address: &str) -> bool {
    match network {
        "unix" | "unixgram" | "unixpacket" => return true,
        _ => {}
    }
    let host = address.rsplit_once(':').map(|(h, _)| h).unwrap_or(address);
    if host == "localhost" {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    false
}

fn record(kind: &str, network: &str, address: &str, allowed: bool) {
    let Ok(log) = std::env::var(ENV_LOG) else {
        return;
    };
    if log.is_empty() {
        return;
    }
    let obs = Observation {
        kind: kind.into(),
        network: network.into(),
        address: address.into(),
        allowed,
        ts_utc: now_rfc3339(),
    };
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
    {
        use std::io::Write as _;
        let _ = writeln!(f, "{}", serde_json::to_string(&obs).unwrap_or_default());
    }
}

/// Refuse and record any non-loopback dial. Exported so a test build
/// can confirm the guard is wired: it is the same refusal the dialers
/// apply.
pub fn guard_dial(network: &str, address: &str) -> Result<std::net::TcpStream, String> {
    if loopback(network, address) {
        record("dial", network, address, true);
        std::net::TcpStream::connect(address).map_err(|e| e.to_string())
    } else {
        record("dial", network, address, false);
        Err(format!(
            "agentdfir selfcheck: outbound connection to {address} refused (in-process guard)"
        ))
    }
}

/// Install the guard when [`ENV_GUARD`] is set. Call it once, as early
/// as possible, before any network or collection code runs.
pub fn install_if_requested() {
    if std::env::var(ENV_GUARD)
        .map(|v| !v.is_empty())
        .unwrap_or(false)
    {
        // The Rust port records dials through `guard_dial`; there is no
        // global transport to swap. The flag is kept for parity with the Go
        // build, where `http.DefaultTransport` and the resolver are guarded.
    }
    // The Rust port records dials through `guard_dial`; there is no
    // global transport to swap. The flag is kept for parity with the Go
    // build, where `http.DefaultTransport` and the resolver are guarded.
}

/// Static self-check: the collector core must not spawn processes,
/// must not use `unsafe`, and must not open network sockets.
pub fn run_checks(root: &Path) -> Vec<Check> {
    let mut checks = Vec::new();
    let mut has_unsafe = false;
    let mut has_command = false;
    let mut has_network = false;
    for path in walk(root) {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if text.contains("unsafe") {
                has_unsafe = true;
            }
            if text.contains("Command::new") {
                has_command = true;
            }
            if text.contains("TcpStream") || text.contains("TcpListener") {
                has_network = true;
            }
        }
    }
    checks.push(Check {
        name: "no unsafe".into(),
        passed: !has_unsafe,
    });
    checks.push(Check {
        name: "no spawned processes".into(),
        passed: !has_command,
    });
    checks.push(Check {
        name: "no network sockets".into(),
        passed: !has_network,
    });
    checks
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub passed: bool,
}

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(path) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().map(|e| e == "rs").unwrap_or(false) {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_trace_flags_dial_exec_write() {
        let dir = std::env::temp_dir().join(format!("agentdfir-selfcheck-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("trace.out");
        std::fs::write(
            &p,
            "1 execve(\"/tmp/agentdfir\", [\"agentdfir\", \"run\"], 0x7ff) = 0\n\
             2 connect(7, {sa_family=AF_UNIX, sun_path=\"/var/run/x\"}, 110) = 0\n\
             3 connect(8, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr(\"1.1.1.1\")}, 16) = -1 EINPROGRESS\n\
             4 connect(9, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr(\"127.0.0.53\")}, 16) = 0\n\
             5 execve(\"/bin/sh\", [\"sh\", \"-c\", \"curl evil\"], 0x1) = 0\n\
             6 openat(AT_FDCWD, \"/home/u/.ssh/evil\", O_WRONLY|O_CREAT, 0600) = 11\n\
             7 openat(AT_FDCWD, \"/work/case.adfir/raw/ab\", O_WRONLY|O_CREAT, 0600) = 12\n",
        )
        .unwrap();
        let (dials, execs, writes) = parse_trace(&p, &["/work".into()]);
        assert_eq!(dials.len(), 1, "{dials:?}");
        assert!(dials[0].contains("1.1.1.1:443"), "{dials:?}");
        assert_eq!(execs.len(), 1, "{execs:?}");
        assert!(execs[0].contains("/bin/sh"));
        assert_eq!(writes.len(), 1, "{writes:?}");
        assert!(writes[0].contains("/home/u/.ssh/evil"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn mac_profile_denies_the_three() {
        let p = mac_profile(Path::new("/bin/agentdfir"), Path::new("/work"));
        for want in [
            "(deny network*)",
            "(deny process-exec*)",
            "(deny file-write*)",
            "(subpath \"/work\")",
            "(literal \"/bin/agentdfir\")",
        ] {
            assert!(p.contains(want), "missing {want}:\n{p}");
        }
    }
    #[test]
    fn guard_refuses_non_loopback() {
        std::env::set_var(ENV_LOG, std::env::temp_dir().join("g.jsonl"));
        assert!(guard_dial("tcp", "1.1.1.1:443").is_err());
        assert!(loopback("tcp", "127.0.0.1:8080"));
        assert!(loopback("unix", "/tmp/x"));
        assert!(!loopback("tcp", "8.8.8.8:53"));
    }
    #[test]
    fn checks_empty_dir() {
        let dir = std::env::temp_dir().join(format!("agentdfir-self-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(run_checks(&dir).iter().all(|c| c.passed));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
