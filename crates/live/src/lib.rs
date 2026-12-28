//! Live volatile-evidence acquisition, ported from `.upstream/internal/live`.
//!
//! Runs OS-supplied utilities in RFC 3227 order of volatility (clock,
//! logged-in users, processes, network state) and ingests each output
//! into a case package, prefixed with a provenance header naming the
//! exact command line. Agent processes are never terminated or signalled.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentdfir_casepkg::{ArtifactRecord, Builder, CasePkgError, STATUS_ERROR};
use serde::{Deserialize, Serialize};

/// Per-step timeout: a hung utility must not stall later evidence.
pub const PER_STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// One volatile acquisition: a named artifact and the command producing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub name: String,
    /// Logical path inside the package.
    pub artifact: String,
    pub argv: Vec<String>,
}

/// Volatile acquisition steps, most-volatile-first, for this OS.
pub fn steps() -> Vec<Step> {
    let s = |name: &str, artifact: &str, argv: &[&str]| Step {
        name: name.into(),
        artifact: artifact.into(),
        argv: argv.iter().map(|a| a.to_string()).collect(),
    };
    #[cfg(target_os = "macos")]
    {
        vec![
            s(
                "system_time",
                "live/system_time.txt",
                &["date", "-u", "+%Y-%m-%dT%H:%M:%SZ %z %Z"],
            ),
            s("uptime", "live/uptime.txt", &["uptime"]),
            s("logged_in_users", "live/who.txt", &["who", "-a"]),
            s(
                "process_list",
                "live/ps.txt",
                &["ps", "axww", "-o", "pid,ppid,user,lstart,command"],
            ),
            s(
                "listening_sockets",
                "live/netstat_listen.txt",
                &["netstat", "-anv", "-p", "tcp"],
            ),
            s(
                "open_files_agents",
                "live/lsof_agents.txt",
                &["lsof", "-n", "-P", "+c", "0"],
            ),
        ]
    }
    #[cfg(target_os = "linux")]
    {
        vec![
            s(
                "system_time",
                "live/system_time.txt",
                &["date", "-u", "+%Y-%m-%dT%H:%M:%SZ %z %Z"],
            ),
            s("uptime", "live/uptime.txt", &["uptime"]),
            s("logged_in_users", "live/who.txt", &["who", "-a"]),
            s(
                "process_list",
                "live/ps.txt",
                &["ps", "axww", "-o", "pid,ppid,user,lstart,cmd"],
            ),
            s("network_connections", "live/ss.txt", &["ss", "-tunap"]),
        ]
    }
    #[cfg(windows)]
    {
        vec![
            s(
                "system_time",
                "live/system_time.txt",
                &[
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-Date -Format o; (Get-TimeZone).Id",
                ],
            ),
            s("logged_in_users", "live/quser.txt", &["quser"]),
            s(
                "process_list",
                "live/tasklist.txt",
                &["tasklist", "/v", "/fo", "csv"],
            ),
            s(
                "network_connections",
                "live/netstat.txt",
                &["netstat", "-ano"],
            ),
        ]
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Vec::new()
    }
}

/// Summary of a live acquisition pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    pub collected: usize,
    pub failed: usize,
}

/// Run all volatile steps and ingest output into the builder.
pub fn collect(builder: &mut Builder, host: &str, user: &str) -> Result<Stats, CasePkgError> {
    let mut st = Stats::default();
    let tmp_dir = std::env::temp_dir().join(format!(
        "adfir-live-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&tmp_dir)?;
    let result = collect_inner(builder, host, user, &tmp_dir, &mut st);
    let _ = std::fs::remove_dir_all(&tmp_dir);
    result.map(|_| st)
}

fn collect_inner(
    builder: &mut Builder,
    host: &str,
    user: &str,
    tmp_dir: &Path,
    st: &mut Stats,
) -> Result<(), CasePkgError> {
    for (i, step) in steps().iter().enumerate() {
        let mut rec = ArtifactRecord {
            source_path: format!(
                "live:{}",
                step.argv.first().map(String::as_str).unwrap_or("")
            ),
            logical_path: step.artifact.clone(),
            host: host.to_string(),
            user: user.to_string(),
            product: "host".into(),
            collector_rule: format!("live.{}", step.name),
            artifact_type: "volatile".into(),
            sensitivity: "medium".into(),
            method: "live_command".into(),
            ..Default::default()
        };
        let result = run_bounded(&step.argv, PER_STEP_TIMEOUT);
        let _ = builder.log(
            "live_step",
            serde_json::json!({
                "step": step.name,
                "argv": step.argv,
                "order": i,
                "ok": result.is_ok(),
            })
            .as_object()
            .cloned()
            .unwrap_or_default(),
        );
        match result {
            Ok(out) => {
                let header = format!(
                    "# agentdfir live acquisition\n# command: {:?}\n# collected_utc: {}\n\n",
                    step.argv,
                    format_rfc3339_nano(SystemTime::now())
                );
                let tmp = tmp_dir.join(&step.name);
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(header.as_bytes())?;
                f.write_all(&out)?;
                drop(f);
                builder.ingest_file(&tmp, rec)?;
                st.collected += 1;
            }
            Err(e) => {
                rec.status = STATUS_ERROR.into();
                rec.error = e.to_string();
                builder.record_non_file(rec)?;
                st.failed += 1;
            }
        }
    }
    Ok(())
}

/// Run `argv` bounded by `timeout`, capturing stdout+stderr together.
/// A non-zero exit with output is still evidence.
pub fn run_bounded(argv: &[String], timeout: Duration) -> std::io::Result<Vec<u8>> {
    if argv.is_empty() {
        return Err(std::io::Error::other("empty argv"));
    }
    let mut cmd = Command::new(&argv[0]);
    if !argv.is_empty() {
        cmd.args(&argv[1..]);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child: Child = cmd.spawn()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait()? {
            Some(status) => {
                let mut out = Vec::new();
                if let Some(mut so) = child.stdout.take() {
                    let _ = so.read_to_end(&mut out);
                }
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_end(&mut out);
                }
                if status.success() || !out.is_empty() {
                    return Ok(out);
                }
                return Err(std::io::Error::other(format!(
                    "{} exited with {status}",
                    argv[0]
                )));
            }
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(std::io::Error::other(format!(
                        "{} timed out after {:?}",
                        argv[0], timeout
                    )));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn format_rfc3339_nano(t: SystemTime) -> String {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let nanos = dur.subsec_nanos();
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        y,
        m,
        d,
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60,
        nanos
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolatileEvidence {
    pub kind: String,
    pub value: String,
}

/// Collect volatile evidence first (RFC 3227 order): processes, then
/// memory, then disk.
pub fn volatile_order() -> Vec<&'static str> {
    vec!["processes", "memory", "disk"]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_volatile_first() {
        assert_eq!(volatile_order()[0], "processes");
    }

    #[test]
    fn steps_are_ordered_and_nonempty() {
        let s = steps();
        assert!(!s.is_empty(), "expected steps on this platform");
        assert_eq!(s[0].name, "system_time");
        assert!(s.iter().all(|x| !x.argv.is_empty()));
        assert!(s.iter().all(|x| x.artifact.starts_with("live/")));
    }

    #[test]
    fn run_bounded_captures_output() {
        #[cfg(windows)]
        let argv = vec![
            "cmd".to_string(),
            "/C".to_string(),
            "echo hello".to_string(),
        ];
        #[cfg(not(windows))]
        let argv = vec!["echo".to_string(), "hello".to_string()];
        let out = run_bounded(&argv, Duration::from_secs(5)).unwrap();
        assert!(String::from_utf8_lossy(&out).contains("hello"));
    }

    #[test]
    fn run_bounded_times_out() {
        #[cfg(windows)]
        let argv = vec![
            "cmd".to_string(),
            "/C".to_string(),
            "ping -n 10 127.0.0.1 >nul".to_string(),
        ];
        #[cfg(not(windows))]
        let argv = vec!["sleep".to_string(), "5".to_string()];
        let err = run_bounded(&argv, Duration::from_millis(200)).unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[test]
    fn run_bounded_missing_binary() {
        let err = run_bounded(
            &["adfir-no-such-binary-xyz".to_string()],
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(!err.to_string().is_empty());
    }
}
