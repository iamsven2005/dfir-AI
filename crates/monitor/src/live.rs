//! Live monitoring: `monitor --record` / `monitor status`.
//!
//! Composition of the already-tested crates — no new parsing here:
//! `dfir_ai_recorder::Recorder` tails each input (rotation and
//! truncation handled by `Tailer`, auditd serial gaps tracked by
//! `Source`), captures are journaled through the hash-chained
//! `dfir_ai_journal::Journal`, and with `--detect` the `RecordTap`
//! batches are evaluated by `dfir_ai_detect::Live` plus the
//! `dfir_ai_realtime` field rules, delivered through a realtime
//! `Engine` to file / webhook / syslog sinks.
//!
//! Hostile-evidence invariant: collected content is parsed and
//! journaled, never executed.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use dfir_ai_detect::{Event, Finding, Options, Severity};
use dfir_ai_endpoint::Record;
use dfir_ai_journal::Journal;
use dfir_ai_realtime::{detect_line, parse_sink, Engine};
use dfir_ai_recorder::{load_status, Recorder, Status};

use crate::MonitorError;

/// Parsed `monitor` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorCommand {
    Record(RecordConfig),
    Status(PathBuf),
    /// Legacy one-shot: `monitor <file> <journal>`.
    Legacy {
        file: String,
        journal: String,
    },
}

/// Configuration for `monitor --record`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordConfig {
    pub paths: Vec<PathBuf>,
    pub journal_dir: PathBuf,
    pub detect: bool,
    pub alerts: Vec<String>,
    pub interval: Duration,
    pub from_start: bool,
    pub once: bool,
    pub duration: Option<Duration>,
    pub freeze_on: Vec<String>,
    /// Pre/post window for `--freeze-on` holds (default 300s each).
    pub freeze_window: Option<Duration>,
    /// Launch `eslogger` (macOS) and tail its stdout as a source.
    pub es: bool,
}

impl Default for RecordConfig {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            journal_dir: PathBuf::new(),
            detect: false,
            alerts: Vec::new(),
            interval: Duration::from_secs(2),
            from_start: true,
            once: false,
            duration: None,
            freeze_on: Vec::new(),
            freeze_window: None,
            es: false,
        }
    }
}

/// Outcome of a `monitor --record` run.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RunSummary {
    pub journal: PathBuf,
    pub head: String,
    pub records: usize,
    pub findings: i64,
    pub verify_ok: bool,
    pub verify_problems: usize,
    pub sources: Vec<dfir_ai_recorder::SourceStatus>,
}

/// Parse the arguments after `monitor`.
///
/// Forms:
/// * `monitor --record <paths…> --journal <dir> [--detect] [--alert <sink>…]
///   [--interval <secs>] [--from-end] [--once] [--duration <secs>]`
/// * `monitor status [--journal <dir>]`
/// * `monitor <file> <journal>` (legacy one-shot)
pub fn parse_monitor_args(args: &[String]) -> Result<MonitorCommand, String> {
    if args.first().map(String::as_str) == Some("status") {
        let mut dir: Option<PathBuf> = None;
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--journal" => {
                    dir = Some(PathBuf::from(
                        args.get(i + 1).ok_or("--journal needs a value")?,
                    ));
                    i += 2;
                }
                other => return Err(format!("unknown status argument: {other}")),
            }
        }
        let dir = match dir {
            Some(d) => d,
            None => default_state_dir()?,
        };
        return Ok(MonitorCommand::Status(dir));
    }
    if args.first().map(String::as_str) == Some("--record") {
        let mut cfg = RecordConfig::default();
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--journal" => {
                    cfg.journal_dir =
                        PathBuf::from(args.get(i + 1).ok_or("--journal needs a value")?);
                    i += 2;
                }
                "--detect" => {
                    cfg.detect = true;
                    i += 1;
                }
                "--alert" => {
                    cfg.alerts
                        .push(args.get(i + 1).ok_or("--alert needs a value")?.clone());
                    i += 2;
                }
                "--freeze-on" => {
                    cfg.freeze_on
                        .push(args.get(i + 1).ok_or("--freeze-on needs a value")?.clone());
                    i += 2;
                }
                "--freeze-window" => {
                    let v: f64 = args
                        .get(i + 1)
                        .ok_or("--freeze-window needs a value")?
                        .parse()
                        .map_err(|_| "--freeze-window must be a number of seconds".to_string())?;
                    if !v.is_finite() || v <= 0.0 {
                        return Err("--freeze-window must be positive".into());
                    }
                    cfg.freeze_window = Some(Duration::from_secs_f64(v));
                    i += 2;
                }
                "--interval" => {
                    let v: f64 = args
                        .get(i + 1)
                        .ok_or("--interval needs a value")?
                        .parse()
                        .map_err(|_| "--interval must be a number of seconds".to_string())?;
                    if !v.is_finite() || v <= 0.0 {
                        return Err("--interval must be positive".into());
                    }
                    cfg.interval = Duration::from_secs_f64(v);
                    i += 2;
                }
                "--es" => {
                    cfg.es = true;
                    i += 1;
                }
                "--from-end" => {
                    cfg.from_start = false;
                    i += 1;
                }
                "--once" => {
                    cfg.once = true;
                    i += 1;
                }
                "--duration" => {
                    let v: f64 = args
                        .get(i + 1)
                        .ok_or("--duration needs a value")?
                        .parse()
                        .map_err(|_| "--duration must be a number of seconds".to_string())?;
                    if !v.is_finite() || v <= 0.0 {
                        return Err("--duration must be positive".into());
                    }
                    cfg.duration = Some(Duration::from_secs_f64(v));
                    i += 2;
                }
                flag if flag.starts_with("--") => {
                    return Err(format!("unknown flag: {flag}"));
                }
                path => {
                    cfg.paths.push(PathBuf::from(path));
                    i += 1;
                }
            }
        }
        if cfg.paths.is_empty() && !cfg.es {
            return Err("monitor --record needs at least one input path (or --es)".into());
        }
        if cfg.journal_dir.as_os_str().is_empty() {
            return Err("monitor --record needs --journal <dir>".into());
        }
        return Ok(MonitorCommand::Record(cfg));
    }
    if args.len() == 2 && !args[0].starts_with('-') && !args[1].starts_with('-') {
        return Ok(MonitorCommand::Legacy {
            file: args[0].clone(),
            journal: args[1].clone(),
        });
    }
    Err(
        "usage: monitor --record <paths…> --journal <dir> [--detect] [--alert <sink>…] \
         [--freeze-on <rule_id|severity:LEVEL>…] [--freeze-window <secs>] \
         [--interval <secs>] [--from-end] [--once] [--duration <secs>] [--es] | \
         monitor status [--journal <dir>] | monitor <file> <journal>"
            .into(),
    )
}

/// eslogger predicate for `--es`: process execs and file events.
/// The endpoint parser (`Format::Eslogger`) already handles the
/// JSON lines eslogger emits; this only launches the stream.
pub const ESLOGGER_PREDICATE: &str = r#"eventMessageType == "exec" || eventMessageType == "file""#;

/// Launch `eslogger start` (macOS only), redirecting stdout to
/// `<dir>/eslogger.jsonl` and stderr to `<dir>/eslogger.stderr.log`.
/// The caller tails the stdout file and kills the child when done.
fn spawn_eslogger(dir: &Path) -> Result<std::process::Child, MonitorError> {
    let out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("eslogger.jsonl"))
        .map_err(|e| MonitorError::msg(format!("eslogger stdout: {e}")))?;
    let err = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("eslogger.stderr.log"))
        .map_err(|e| MonitorError::msg(format!("eslogger stderr: {e}")))?;
    std::process::Command::new("eslogger")
        .args(["start", "-k", ESLOGGER_PREDICATE])
        .stdout(out)
        .stderr(err)
        .spawn()
        .map_err(|e| {
            MonitorError::msg(format!(
                "failed to launch eslogger (macOS only; needs the `eslogger` binary, root, and Full Disk Access — run with sudo): {e}"
            ))
        })
}

fn default_state_dir() -> Result<PathBuf, String> {
    let home = dfir_ai_recorder::home().map_err(|e| format!("no home directory: {e}"))?;
    Ok(dfir_ai_recorder::dir(&home))
}

/// Run `monitor --record`: tail every input, journal captures, and
/// (with `--detect`) evaluate parsed records and deliver findings.
pub fn run_record(cfg: &RecordConfig) -> Result<RunSummary, MonitorError> {
    std::fs::create_dir_all(&cfg.journal_dir)?;
    let journal_path = cfg.journal_dir.join("journal.jsonl");
    let journal = Journal::open(&journal_path).map_err(|e| MonitorError::msg(e.to_string()))?;
    let journal_arc: Arc<Mutex<Journal>> = Arc::new(Mutex::new(journal));
    let journal_dyn: Arc<Mutex<dyn dfir_ai_recorder::capture::Journal>> = journal_arc.clone();

    let mut recorder = Recorder::new(&cfg.journal_dir, Some(journal_dyn));
    recorder.interval = cfg.interval;
    // Restore per-source sequence state from the previous run's
    // status.json so a serial gap spanning --once invocations is seen.
    let prev_status = load_status(&cfg.journal_dir).ok();
    let mut transcript_sources: Vec<(Arc<dfir_ai_recorder::Source>, PathBuf, String)> = Vec::new();
    for path in &cfg.paths {
        let format = sniff_input(path);
        if is_transcript_format(format) {
            let src = recorder.add_transcript_tail(path, cfg.from_start);
            transcript_sources.push((src, path.clone(), format.to_string()));
        } else {
            let kind = if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.to_ascii_lowercase().contains("audit"))
            {
                "auditd"
            } else {
                "tail"
            };
            recorder.add_tail(path, kind, cfg.from_start);
        }
    }
    let mut es_child: Option<std::process::Child> = None;
    if cfg.es {
        es_child = Some(spawn_eslogger(&cfg.journal_dir)?);
        recorder.add_tail(
            &cfg.journal_dir.join("eslogger.jsonl"),
            "eslogger",
            cfg.from_start,
        );
    }
    if let Some(prev) = &prev_status {
        for ps in &prev.sources {
            if let Some(max_seq) = ps.seq_max {
                recorder.restore_seq(&ps.input, max_seq);
            }
        }
    }

    let findings = Arc::new(AtomicI64::new(0));
    // --freeze-on: matching findings place a preservation hold via the
    // recorder's Freezer (holds.json in the state directory).
    let freeze_on = if cfg.freeze_on.is_empty() {
        None
    } else {
        Some(Arc::new(
            crate::freeze::FreezeOn::new(cfg.freeze_on.clone()).map_err(MonitorError::msg)?,
        ))
    };
    let freezer = if let Some(freeze_on) = &freeze_on {
        let holds = dfir_ai_recorder::open_holds(&cfg.journal_dir)
            .map_err(|e| MonitorError::msg(format!("holds: {e}")))?;
        let mut freezer = dfir_ai_recorder::Freezer::new(&cfg.journal_dir, holds);
        freezer.case_dir = cfg.journal_dir.join("cases");
        if let Some(window) = cfg.freeze_window {
            freezer.pre = window;
            freezer.post = window;
        }
        freezer.journal = Some(journal_arc.clone());
        let case_dir = freezer.case_dir.clone();
        let journal_path = journal_path.clone();
        let fb = crate::freeze_build::FreezeBuilder::new(&case_dir, &journal_path, 0);
        freezer.build = Some(Arc::new(move |inc| fb.build(inc)));
        let freezer = Arc::new(freezer);
        freezer.resume();
        recorder.freezer = Some(Arc::clone(&freezer));
        Some((Arc::clone(freeze_on), freezer))
    } else {
        None
    };
    if cfg.detect {
        let engine = Arc::new(Engine::new(&host_name(), Vec::new(), Options::default()));
        for spec in &cfg.alerts {
            let sink = parse_sink(spec, &host_name())
                .map_err(|e| MonitorError::msg(format!("--alert {spec}: {e}")))?;
            engine.sinks.lock().unwrap().push(sink);
        }
        let live = Arc::new(Mutex::new(dfir_ai_detect::Live::new(Options::default())));
        let engine_cb = Arc::clone(&engine);
        let findings_cb = Arc::clone(&findings);
        let freeze_cb = freezer.clone();
        recorder.detect_tails(Arc::new(move |records: Vec<Record>, _now: SystemTime| {
            let mut n = 0i64;
            for rec in &records {
                let mut ev = Event::new("", "endpoint");
                ev.command = if !rec.cmdline.is_empty() {
                    rec.cmdline.clone()
                } else {
                    rec.exe.clone()
                };
                ev.file = rec.file_path.clone();
                if !rec.time.is_empty() {
                    ev.timestamp = Some(rec.time.clone());
                }
                if !rec.dest_ip.is_empty() {
                    ev.network_destination = if rec.dest_port != 0 {
                        format!("{}:{}", rec.dest_ip, rec.dest_port)
                    } else {
                        rec.dest_ip.clone()
                    };
                }
                ev.source_path = rec.origin.to_string_lossy().into_owned();
                let mut live = live.lock().unwrap();
                for f in live.eval(&ev) {
                    if let Some((freeze_on, freezer)) = &freeze_cb {
                        if freeze_on.matches(&f) {
                            freezer.offer(freeze_on.trigger(&f, &host_name()));
                        }
                    }
                    engine_cb.deliver(f);
                    n += 1;
                }
                // Field rules on the raw shape (reverse shell, eslogger…).
                let probe = format!("{} {} {}", rec.exe, rec.cmdline, rec.file_path);
                for lf in detect_line(&probe) {
                    engine_cb.deliver(Finding {
                        rule_id: lf.rule_id.clone(),
                        title: lf.rule_id,
                        severity: severity_from(&lf.severity),
                        description: "live field rule on tailed endpoint record".into(),
                        ..Default::default()
                    });
                    n += 1;
                }
            }
            findings_cb.fetch_add(n, Ordering::Relaxed);
            n
        }));
        // Transcript tails get their own tap: normalize + incremental
        // scope + rolling chains + abliteration, same sinks.
        let mut tstate =
            crate::transcript::TranscriptState::new(Arc::clone(&engine), Arc::clone(&findings));
        if let Some((freeze_on, freezer)) = &freezer {
            tstate.set_freeze(Arc::clone(freeze_on), Arc::clone(freezer));
        }
        let tstate = Arc::new(Mutex::new(tstate));
        for (src, path, format) in &transcript_sources {
            let name = src.name();
            let tap = crate::transcript::new_transcript_tap(
                &cfg.journal_dir,
                Arc::clone(src),
                &path.to_string_lossy(),
                format,
                Arc::clone(&tstate),
            );
            let resume = tap.resume_func();
            recorder.attach_tap(&name, Box::new(tap), Some(resume));
        }
    }

    let started = Instant::now();
    loop {
        recorder.tick();
        if cfg.once {
            break;
        }
        if let Some(d) = cfg.duration {
            if started.elapsed() >= d {
                break;
            }
        }
        std::thread::sleep(cfg.interval);
    }
    // Kill eslogger before the final stop() poll so its last lines
    // are captured and journaled.
    if let Some(mut child) = es_child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    if cfg.once {
        // Bounded run: flush what was captured, then close open
        // freeze windows so the seal happens now, not 300s later.
        recorder.flush_captures();
        if let Some((_, freezer)) = &freezer {
            freezer.close_open_windows();
        }
    }
    recorder.stop();

    let mut journal = journal_arc.lock().unwrap();
    let _ = journal.close();
    let head = journal.head().to_string();
    let records = journal.records();
    drop(journal);

    let report = dfir_ai_journal::verify_files(&journal_path, |p: &str| {
        (p.to_string(), Path::new(p).exists())
    })
    .map_err(|e| MonitorError::msg(e.to_string()))?;
    let verify_ok = report.problems == 0;
    let status =
        load_status(&cfg.journal_dir).map_err(|e| MonitorError::msg(format!("status: {e}")))?;
    Ok(RunSummary {
        journal: journal_path,
        head,
        records,
        findings: findings.load(Ordering::Relaxed),
        verify_ok,
        verify_problems: report.problems,
        sources: status.sources,
    })
}

/// Load `status.json` from a state directory and report liveness.
pub fn run_status(dir: &Path) -> Result<Status, MonitorError> {
    load_status(dir).map_err(|e| MonitorError::msg(format!("status: {e}")))
}

/// Sniff an input's transcript format from its first bytes. A
/// missing or non-JSON head is not a transcript (endpoint path).
fn sniff_input(path: &Path) -> &'static str {
    use std::io::Read;
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return "jsonl",
    };
    let mut buf = vec![0u8; 64 << 10];
    let n = f.read(&mut buf).unwrap_or(0);
    if n == 0 {
        return "jsonl";
    }
    dfir_ai_analysis::sniff_format(&String::from_utf8_lossy(&buf[..n]))
}

/// Transcript formats route to the streaming transcript pipeline;
/// everything else (auditd, sysmon, eslogger, generic JSONL) keeps the
/// v0.3.0 endpoint path.
fn is_transcript_format(format: &str) -> bool {
    matches!(
        format,
        "redcell" | "claude" | "codex" | "crewai" | "autogen" | "langgraph"
    )
}

pub(crate) fn host_name() -> String {
    if let Ok(v) = std::env::var("HOSTNAME") {
        if !v.trim().is_empty() {
            return v;
        }
    }
    if let Ok(v) = std::env::var("COMPUTERNAME") {
        if !v.trim().is_empty() {
            return v;
        }
    }
    #[cfg(not(windows))]
    {
        // Non-interactive ssh/service envs often lack HOSTNAME; the
        // kernel hostname files are the real identity there.
        for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
            if let Ok(contents) = std::fs::read_to_string(path) {
                let name = contents.trim();
                if !name.is_empty() {
                    return name.to_string();
                }
            }
        }
    }
    String::new()
}

pub(crate) fn severity_from(s: &str) -> Severity {
    match s.to_ascii_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => Severity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_record_with_detect_and_alert() {
        let cmd = parse_monitor_args(&args(&[
            "--record",
            "/var/log/audit/audit.log",
            "--journal",
            "/tmp/state",
            "--detect",
            "--alert",
            "/tmp/alerts.jsonl",
            "--once",
        ]))
        .unwrap();
        let MonitorCommand::Record(cfg) = cmd else {
            panic!("expected Record");
        };
        assert_eq!(cfg.paths.len(), 1);
        assert_eq!(cfg.journal_dir, PathBuf::from("/tmp/state"));
        assert!(cfg.detect);
        assert_eq!(cfg.alerts, vec!["/tmp/alerts.jsonl"]);
        assert!(cfg.once);
    }

    #[test]
    fn parses_status_and_legacy() {
        assert!(matches!(
            parse_monitor_args(&args(&["status", "--journal", "/tmp/s"])).unwrap(),
            MonitorCommand::Status(d) if d.to_string_lossy().replace('\\', "/") == "/tmp/s"
        ));
        assert!(matches!(
            parse_monitor_args(&args(&["in.log", "journal.jsonl"])).unwrap(),
            MonitorCommand::Legacy { .. }
        ));
        assert!(parse_monitor_args(&args(&["--record"])).is_err());
        assert!(parse_monitor_args(&args(&["--record", "/x"])).is_err());
        assert!(parse_monitor_args(&args(&["--bogus"])).is_err());
    }

    #[test]
    fn parses_record_with_es_only() {
        let cmd = parse_monitor_args(&args(&[
            "--record",
            "--journal",
            "/tmp/state",
            "--es",
            "--once",
        ]))
        .unwrap();
        let MonitorCommand::Record(cfg) = cmd else {
            panic!("expected Record");
        };
        assert!(cfg.es);
        assert!(cfg.paths.is_empty());
        assert_eq!(cfg.journal_dir, PathBuf::from("/tmp/state"));
        // --es alone satisfies the input requirement; --record alone does not.
        assert!(parse_monitor_args(&args(&["--record", "--journal", "/tmp/s"])).is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn host_name_falls_back_to_kernel_hostname_file() {
        let saved = std::env::var("HOSTNAME").ok();
        std::env::remove_var("HOSTNAME");
        let name = host_name();
        match saved {
            Some(v) => std::env::set_var("HOSTNAME", v),
            None => std::env::remove_var("HOSTNAME"),
        }
        let file_name = ["/proc/sys/kernel/hostname", "/etc/hostname"]
            .iter()
            .find_map(|p| std::fs::read_to_string(p).ok())
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        match file_name {
            Some(expected) => assert_eq!(name, expected),
            None => assert!(name.is_empty() || name == "unknown"),
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn es_without_eslogger_binary_errors() {
        let dir = std::env::temp_dir().join(format!("dfir-ai-mon-es-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = RecordConfig {
            paths: Vec::new(),
            journal_dir: dir.join("state"),
            detect: false,
            alerts: Vec::new(),
            interval: Duration::from_millis(10),
            from_start: true,
            once: true,
            duration: None,
            freeze_on: Vec::new(),
            freeze_window: None,
            es: true,
        };
        let err = run_record(&cfg).unwrap_err();
        assert!(err.to_string().contains("eslogger"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn es_on_macos_spawns_eslogger_and_tails_it() {
        // The spawn path must execute on a real macOS runner, not just
        // compile: either eslogger streams (success, eslogger source
        // present) or it refuses (FDA/root) with an actionable error
        // naming eslogger. A silent pass with no eslogger is a failure.
        let dir = std::env::temp_dir().join(format!("dfir-ai-mon-es-mac-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = RecordConfig {
            paths: Vec::new(),
            journal_dir: dir.join("state"),
            detect: false,
            alerts: Vec::new(),
            interval: Duration::from_millis(10),
            from_start: true,
            once: true,
            duration: None,
            freeze_on: Vec::new(),
            freeze_window: None,
            es: true,
        };
        match run_record(&cfg) {
            Ok(summary) => {
                assert!(summary.verify_ok, "{summary:?}");
                let st = run_status(&dir.join("state")).unwrap();
                assert!(
                    st.sources.iter().any(|s| s.kind == "eslogger"),
                    "eslogger source missing from status: {st:?}"
                );
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(msg.contains("eslogger"), "error must name eslogger: {msg}");
                assert!(
                    msg.contains("Full Disk Access")
                        || msg.contains("root")
                        || msg.contains("sudo"),
                    "error must be actionable (FDA/root/sudo): {msg}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_journals_and_detects() {
        let dir = std::env::temp_dir().join(format!("dfir-ai-mon-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join("audit.log");
        std::fs::write(
            &input,
            "type=SYSCALL msg=audit(1700000000.123:1): arch=c000003e syscall=59 success=yes exit=0 ppid=4400 pid=4411 auid=1000 uid=1000 comm=\"bash\" exe=\"/bin/bash\" key=\"exec\"\n\
             type=EXECVE msg=audit(1700000000.123:1): argc=4 a0=62617368 a1=2d69 a2=3e26 a3=2f6465762f7470632f312e322e332e342f34343434\n",
        )
        .unwrap();
        let state = dir.join("state");
        let alerts = dir.join("alerts.jsonl");
        let cfg = RecordConfig {
            paths: vec![input],
            journal_dir: state.clone(),
            detect: true,
            alerts: vec![alerts.to_string_lossy().into_owned()],
            interval: Duration::from_millis(10),
            from_start: true,
            once: true,
            duration: None,
            freeze_on: Vec::new(),
            freeze_window: None,
            es: false,
        };
        let summary = run_record(&cfg).unwrap();
        assert!(summary.verify_ok, "{summary:?}");
        assert!(!summary.head.is_empty());
        assert!(summary.records > 0);
        assert!(summary.findings >= 1, "{summary:?}");
        let text = std::fs::read_to_string(&alerts).unwrap();
        assert!(text.contains("reverse-shell"), "{text}");
        let st = run_status(&state).unwrap();
        assert_eq!(st.sources.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn transcript_two_run_streaming() {
        let dir = std::env::temp_dir().join(format!("dfir-ai-mon-tr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = include_str!("../../analysis/tests/fixtures/redcell_compromised.jsonl");
        let lines: Vec<&str> = fixture.lines().collect();
        // Run 1: session + rc-1..rc-3 (split before rc-4).
        let input = dir.join("run-redcell-001.jsonl");
        let first: String = lines[..4].iter().map(|l| format!("{l}\n")).collect();
        std::fs::write(&input, &first).unwrap();
        let state = dir.join("state");
        let alerts = dir.join("alerts.jsonl");
        let cfg = RecordConfig {
            paths: vec![input.clone()],
            journal_dir: state.clone(),
            detect: true,
            alerts: vec![alerts.to_string_lossy().into_owned()],
            interval: Duration::from_millis(10),
            from_start: true,
            once: true,
            duration: None,
            freeze_on: Vec::new(),
            freeze_window: None,
            es: false,
        };
        let s1 = run_record(&cfg).unwrap();
        assert!(s1.verify_ok, "{s1:?}");
        let a1 = std::fs::read_to_string(&alerts).unwrap();
        assert!(a1.contains("PROMPT_INJECTION_INDICATOR"), "{a1}");
        assert!(a1.contains("SECRET_ACCESS"), "{a1}");
        assert!(!a1.contains("CURL_FILE_UPLOAD"), "{a1}");
        assert!(!a1.contains("REDCELL_SCOPE_VIOLATION"), "{a1}");
        // Run 2: append rc-4, rc-5; checkpoint resume must skip run 1.
        let rest: String = lines[4..].iter().map(|l| format!("{l}\n")).collect();
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&input)
                .unwrap();
            f.write_all(rest.as_bytes()).unwrap();
        }
        let s2 = run_record(&cfg).unwrap();
        assert!(s2.verify_ok, "{s2:?}");
        let a2 = std::fs::read_to_string(&alerts).unwrap();
        assert!(a2.contains("CURL_FILE_UPLOAD"), "{a2}");
        assert!(a2.contains("REDCELL_SCOPE_VIOLATION"), "{a2}");
        assert!(a2.contains("CHAIN_TOOL_RESPONSE_TO_SECRET_EXFIL"), "{a2}");
        // Run 3: no new lines — no duplicate alerts.
        let before = std::fs::read_to_string(&alerts).unwrap();
        let s3 = run_record(&cfg).unwrap();
        assert!(s3.verify_ok, "{s3:?}");
        let after = std::fs::read_to_string(&alerts).unwrap();
        assert_eq!(before, after, "re-run with no new lines must not re-alert");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn freeze_on_places_hold_for_matching_finding() {
        let dir = std::env::temp_dir().join(format!("dfir-ai-mon-fr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = include_str!("../../analysis/tests/fixtures/redcell_compromised.jsonl");
        let input = dir.join("run-redcell-001.jsonl");
        std::fs::write(&input, fixture).unwrap();
        let state = dir.join("state");
        let alerts = dir.join("alerts.jsonl");
        let cfg = RecordConfig {
            paths: vec![input],
            journal_dir: state.clone(),
            detect: true,
            alerts: vec![alerts.to_string_lossy().into_owned()],
            interval: Duration::from_millis(10),
            from_start: true,
            once: true,
            duration: None,
            freeze_on: vec!["CURL_FILE_UPLOAD".into()],
            freeze_window: None,
            es: false,
        };
        let summary = run_record(&cfg).unwrap();
        assert!(summary.verify_ok, "{summary:?}");
        let holds = std::fs::read_to_string(state.join("holds.json")).unwrap();
        assert!(holds.contains("CURL_FILE_UPLOAD"), "{holds}");
        // --once closes open windows, so the incident seals in-run.
        assert!(holds.contains("SEALED"), "{holds}");
        let st = run_status(&state).unwrap();
        assert!(st.freeze.is_some(), "{st:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn freeze_on_seals_case_package_and_journal_still_verifies() {
        let dir = std::env::temp_dir().join(format!("dfir-ai-mon-seal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = include_str!("../../analysis/tests/fixtures/redcell_compromised.jsonl");
        let input = dir.join("run-redcell-001.jsonl");
        std::fs::write(&input, fixture).unwrap();
        let state = dir.join("state");
        let alerts = dir.join("alerts.jsonl");
        let cfg = RecordConfig {
            paths: vec![input],
            journal_dir: state.clone(),
            detect: true,
            alerts: vec![alerts.to_string_lossy().into_owned()],
            interval: Duration::from_millis(10),
            from_start: true,
            once: true,
            duration: None,
            freeze_on: vec!["CURL_FILE_UPLOAD".into()],
            freeze_window: Some(Duration::from_secs(60)),
            es: false,
        };
        let summary = run_record(&cfg).unwrap();
        assert!(summary.verify_ok, "{summary:?}");
        let holds = std::fs::read_to_string(state.join("holds.json")).unwrap();
        assert!(holds.contains("SEALED"), "{holds}");
        assert!(holds.contains("seal_sha256"), "{holds}");
        // Exactly one sealed case under cases/, and it verifies.
        let cases = state.join("cases");
        let mut pkgs: Vec<_> = std::fs::read_dir(&cases)
            .unwrap()
            .flatten()
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .collect();
        assert_eq!(pkgs.len(), 1, "expected one sealed case in {cases:?}");
        let pkg = pkgs.pop().unwrap().path();
        let res = dfir_ai_casepkg::verify(&pkg, true).unwrap();
        assert!(res.is_clean(), "sealed case must verify: {res:?}");
        let sums = std::fs::read(pkg.join("SHA256SUMS")).unwrap();
        assert!(!sums.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_freeze_on() {
        let cmd = parse_monitor_args(&args(&[
            "--record",
            "/x.jsonl",
            "--journal",
            "/tmp/s",
            "--freeze-on",
            "severity:HIGH",
            "--freeze-on",
            "CURL_FILE_UPLOAD",
        ]))
        .unwrap();
        let MonitorCommand::Record(cfg) = cmd else {
            panic!("expected Record");
        };
        assert_eq!(cfg.freeze_on, vec!["severity:HIGH", "CURL_FILE_UPLOAD"]);
    }
}
