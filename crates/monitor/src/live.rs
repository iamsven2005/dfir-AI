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
        if cfg.paths.is_empty() {
            return Err("monitor --record needs at least one input path".into());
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
         [--interval <secs>] [--from-end] [--once] [--duration <secs>] | \
         monitor status [--journal <dir>] | monitor <file> <journal>"
            .into(),
    )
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
    for path in &cfg.paths {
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

    let findings = Arc::new(AtomicI64::new(0));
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

fn host_name() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_default()
}

fn severity_from(s: &str) -> Severity {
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
}
