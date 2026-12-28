//! Case reports: JSON, CSV, HTML, PDF, Timesketch, l2tcsv and RSMF.
//!
//! Port of `.upstream/internal/report`. HTML reports are network-silent:
//! no external resource loads, a restrictive CSP meta tag, and every
//! evidence-derived string HTML-escaped and control/invisible-char
//! sanitized before it reaches the document.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use agentdfir_casepkg::{self as casepkg, CaseInfo, Manifest, VerifyResult};
use agentdfir_detect::{Finding as DetectFinding, Severity};
use agentdfir_lineage as lineage;
use agentdfir_notes as notes;
use agentdfir_redact as redact;
use agentdfir_sanitize as sanitize;
use agentdfir_schema as schema;
use agentdfir_version::VERSION;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Case model
// ---------------------------------------------------------------------------

/// Everything a report renders. Port of Go `report.Case`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Case {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<Manifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_info: Option<CaseInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<VerifyResult>,
    #[serde(default)]
    pub events: Vec<schema::Event>,
    #[serde(default)]
    pub entities: Vec<schema::Entity>,
    #[serde(default)]
    pub findings: Vec<schema::Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<notes::State>,
    /// Generation time (RFC 3339) printed instead of the clock, so a
    /// production run can be reproduced byte for byte.
    #[serde(skip)]
    pub generated_at: Option<String>,
}

impl Case {
    /// The time a report says it was generated: `generated_at` when set,
    /// otherwise now (UTC).
    pub fn generated(&self) -> String {
        if let Some(g) = &self.generated_at {
            if !g.is_empty() {
                return g.clone();
            }
        }
        now_rfc3339()
    }

    pub fn case_id(&self) -> &str {
        self.manifest
            .as_ref()
            .map(|m| m.case_id.as_str())
            .unwrap_or("")
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_rfc3339() -> String {
    lineage::format_rfc3339(now_secs())
}

/// Parse an RFC 3339 timestamp into `(secs, nanos)` UTC, or `None`.
pub fn parse_event_time(ts: &str) -> Option<(i64, u32)> {
    if ts.is_empty() {
        return None;
    }
    lineage::parse_rfc3339(ts)
}

/// Format epoch seconds + nanos as RFC 3339 UTC (trimmed fraction).
pub fn format_rfc3339_nano(secs: i64, nanos: u32) -> String {
    lineage::format_rfc3339_nano(secs, nanos)
}

/// Format epoch seconds + nanos as `YYYY-MM-DDTHH:MM:SS.ffffff+00:00`
/// (Timesketch `datetime` shape).
pub fn format_timesketch(secs: i64, nanos: u32) -> String {
    let (y, mo, d, hh, mm, ss) = epoch_parts(secs);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}+00:00",
        y,
        mo,
        d,
        hh,
        mm,
        ss,
        nanos / 1000
    )
}

/// Format epoch seconds as `MM/DD/YYYY` (l2tcsv date).
pub fn format_l2t_date(secs: i64) -> String {
    let (y, mo, d, _, _, _) = epoch_parts(secs);
    format!("{:02}/{:02}/{:04}", mo, d, y)
}

/// Format epoch seconds as `HH:MM:SS` (l2tcsv time).
pub fn format_l2t_time(secs: i64) -> String {
    let (_, _, _, hh, mm, ss) = epoch_parts(secs);
    format!("{hh:02}:{mm:02}:{ss:02}")
}

/// Format epoch seconds as `D:YYYYMMDDHHMMSSZ` (PDF /Info date).
pub fn format_pdf_date(secs: i64) -> String {
    let (y, mo, d, hh, mm, ss) = epoch_parts(secs);
    format!("D:{y:04}{mo:02}{d:02}{hh:02}{mm:02}{ss:02}Z")
}

/// Format epoch seconds as RFC 1123 with a `Z` zone (RSMF `Date` header).
pub fn format_rfc1123z(secs: i64) -> String {
    let (y, mo, d, hh, mm, ss) = epoch_parts(secs);
    let weekday = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    // 1970-01-01 was a Thursday.
    let wd = weekday[((secs.div_euclid(86_400) + 4).rem_euclid(7)) as usize];
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{wd}, {d:02} {} {y:04} {hh:02}:{mm:02}:{ss:02} GMT",
        month[(mo - 1) as usize]
    )
}

fn epoch_parts(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    (
        y,
        m,
        d,
        (tod / 3600) as u32,
        ((tod % 3600) / 60) as u32,
        (tod % 60) as u32,
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("casepkg error: {0}")]
    CasePkg(#[from] casepkg::CasePkgError),
    #[error("{0}")]
    Message(String),
}

impl ReportError {
    fn msg<S: Into<String>>(s: S) -> Self {
        Self::Message(s.into())
    }
}

fn write_file(path: &Path, data: &[u8]) -> Result<(), ReportError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    Ok(())
}

fn safe(s: &str) -> String {
    html_escape(&sanitize::terminal(s))
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn write_csv(path: &Path, rows: &[Vec<String>]) -> Result<(), ReportError> {
    let mut out = String::new();
    for row in rows {
        out.push_str(
            &row.iter()
                .map(|c| csv_escape(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    write_file(path, out.as_bytes())
}

fn opt_str(v: &Option<String>) -> &str {
    v.as_deref().unwrap_or("")
}

fn sorted_events(in_: &[schema::Event]) -> Vec<schema::Event> {
    let mut out = in_.to_vec();
    out.sort_by(|a, b| {
        let ka = a.timestamp.as_deref().unwrap_or("");
        let kb = b.timestamp.as_deref().unwrap_or("");
        ka.cmp(kb).then_with(|| a.sequence.cmp(&b.sequence))
    });
    out
}

fn sev_rank(s: &str) -> i32 {
    match s {
        "CRITICAL" => 5,
        "HIGH" => 4,
        "MEDIUM" => 3,
        "LOW" => 2,
        "INFO" => 1,
        _ => 0,
    }
}

fn sev_class(s: &str) -> &'static str {
    match s {
        "CRITICAL" => "crit",
        "HIGH" => "high",
        "MEDIUM" => "med",
        "LOW" => "low",
        "INFO" => "info",
        _ => "",
    }
}

// ---------------------------------------------------------------------------
// JSON / CSV writers
// ---------------------------------------------------------------------------

/// Write the full case as one JSON document.
pub fn write_json(c: &Case, path: &Path) -> Result<(), ReportError> {
    let mut data = serde_json::to_string_pretty(c)?;
    data.push('\n');
    write_file(path, data.as_bytes())
}

/// Go-named alias for [`write_json`].
#[allow(non_snake_case)]
pub fn WriteJSON(c: &Case, path: &Path) -> Result<(), ReportError> {
    write_json(c, path)
}

/// Write findings as CSV.
pub fn write_findings_csv(c: &Case, path: &Path) -> Result<(), ReportError> {
    let mut rows: Vec<Vec<String>> = vec![vec![
        "rule_id".into(),
        "severity".into(),
        "title".into(),
        "session".into(),
        "agent".into(),
        "parent".into(),
        "status".into(),
        "endpoint".into(),
        "evidence".into(),
        "mitre_atlas".into(),
        "mitre_attack".into(),
    ]];
    for fd in &c.findings {
        let ev = fd.evidence_refs.first().cloned().unwrap_or_default();
        rows.push(vec![
            fd.rule_id.clone(),
            fd.severity.clone(),
            fd.title.clone(),
            opt_str(&fd.session_id).to_string(),
            opt_str(&fd.agent_id).to_string(),
            opt_str(&fd.parent_agent_id).to_string(),
            fd.status.clone(),
            fd.endpoint_corroboration.clone(),
            ev,
            opt_str(&fd.mitre_atlas).to_string(),
            opt_str(&fd.mitre_attack).to_string(),
        ]);
    }
    write_csv(path, &rows)
}

/// Go-named alias for [`write_findings_csv`].
#[allow(non_snake_case)]
pub fn WriteFindingsCSV(c: &Case, path: &Path) -> Result<(), ReportError> {
    write_findings_csv(c, path)
}

/// Write the timeline as CSV.
pub fn write_timeline_csv(c: &Case, path: &Path) -> Result<(), ReportError> {
    let mut rows: Vec<Vec<String>> = vec![vec![
        "timestamp".into(),
        "state".into(),
        "evidence".into(),
        "actor".into(),
        "event_type".into(),
        "tool".into(),
        "command".into(),
        "summary".into(),
        "evidence_path".into(),
        "evidence_line".into(),
        "artifact".into(),
    ]];
    for e in sorted_events(&c.events) {
        rows.push(vec![
            e.timestamp.clone().unwrap_or_default(),
            e.corroboration_state.clone(),
            schema::label(&e.corroboration_state).to_string(),
            opt_str(&e.actor_type).to_string(),
            e.event_type.clone(),
            opt_str(&e.tool).to_string(),
            opt_str(&e.command).to_string(),
            opt_str(&e.summary).to_string(),
            opt_str(&e.source_logical_path).to_string(),
            e.source_line.to_string(),
            e.source_artifact.clone(),
        ]);
    }
    write_csv(path, &rows)
}

/// Go-named alias for [`write_timeline_csv`].
#[allow(non_snake_case)]
pub fn WriteTimelineCSV(c: &Case, path: &Path) -> Result<(), ReportError> {
    write_timeline_csv(c, path)
}

// ---------------------------------------------------------------------------
// HTML report
// ---------------------------------------------------------------------------

/// Maximum timeline/inventory rows in HTML (full data lives in
/// normalized/events.jsonl and reports/timeline.csv).
pub const MAX_HTML_ROWS: usize = 2000;

pub const BASE_CSS: &str = include_str!("report.css");

fn card(label: &str, value: &str, class: Option<&str>) -> String {
    let cls = class.map(|c| format!(" {c}")).unwrap_or_default();
    format!(
        "<div class=\"metric{cls}\"><div class=\"mv\">{}</div><div class=\"ml\">{}</div></div>",
        safe(value),
        safe(label)
    )
}

fn kv(k: &str, v: &str) -> String {
    let v = if v.is_empty() { "—" } else { v };
    format!("<tr><th>{}</th><td>{}</td></tr>", safe(k), safe(v))
}

/// Render a self-contained, network-silent HTML report.
pub fn write_html(c: &Case, path: &Path) -> Result<(), ReportError> {
    let mut w = String::new();
    let integrity = if c.verify.as_ref().is_some_and(|v| !v.problems.is_empty()) {
        format!(
            "FAILED — {} problem(s)",
            c.verify.as_ref().unwrap().problems.len()
        )
    } else {
        "VERIFIED — no modifications detected".to_string()
    };
    let int_class = if integrity.starts_with("FAILED") {
        "bad"
    } else {
        "ok"
    };
    let case_id = c.case_id();

    w.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    w.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">");
    w.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    w.push_str(&format!(
        "<title>AgentDFIR Report — {}</title>",
        safe(case_id)
    ));
    w.push_str(&format!("<style>{}</style></head><body>", BASE_CSS));
    w.push_str(&format!(
        "<header><h1>AgentDFIR Incident Report</h1><p class=\"sub\">Case {}</p></header><main>",
        safe(case_id)
    ));

    // Executive summary.
    let mut sev: HashMap<&str, usize> = HashMap::new();
    for fd in &c.findings {
        *sev.entry(fd.severity.as_str()).or_default() += 1;
    }
    w.push_str("<section><h2>Executive Summary</h2><div class=\"cards\">");
    w.push_str(&card("Findings", &c.findings.len().to_string(), None));
    w.push_str(&card(
        "HIGH+",
        &(sev.get("CRITICAL").copied().unwrap_or(0) + sev.get("HIGH").copied().unwrap_or(0))
            .to_string(),
        None,
    ));
    w.push_str(&card("Timeline events", &c.events.len().to_string(), None));
    w.push_str(&card("Integrity", &integrity, Some(int_class)));
    let chains = c
        .findings
        .iter()
        .filter(|f| !f.chain_steps.is_empty())
        .count();
    if chains > 0 {
        w.push_str(&card("Attack chains", &chains.to_string(), Some("bad")));
    }
    w.push_str("</div></section>");

    // Analyst investigation.
    if let Some(n) = &c.notes {
        if n.records > 0 {
            w.push_str("<section><h2>Analyst Investigation</h2>");
            if !n.chain_ok {
                w.push_str(&format!(
                    "<p class=\"bad\">Case-file hash chain BROKEN: {}</p>",
                    safe(&n.chain_error)
                ));
            }
            let (mut tp, mut benign, mut fp, mut nr) = (0usize, 0usize, 0usize, 0usize);
            for v in n.verdicts.values() {
                match v.verdict.as_str() {
                    "benign" => benign += 1,
                    "true_positive" => tp += 1,
                    "false_positive" => fp += 1,
                    _ => nr += 1,
                }
            }
            w.push_str(&format!(
                "<p>{} analyst record(s) · verdicts: {} true positive, {} benign, {} false positive, {} needs review · {} pinned item(s)</p>",
                n.records,
                tp,
                benign,
                fp,
                nr,
                n.pins.len()
            ));
            if !n.verdicts.is_empty() {
                w.push_str("<table class=\"tl\"><thead><tr><th>Finding</th><th>Verdict</th><th>Note</th><th>By</th><th>When (UTC)</th></tr></thead><tbody>");
                for fd in &c.findings {
                    let key = notes::finding_key(&fd.rule_id, &fd.evidence_refs);
                    if let Some(v) = n.verdicts.get(&key) {
                        w.push_str(&format!(
                            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                            safe(&format!("{} {}", fd.severity, fd.title)),
                            safe(&v.verdict),
                            safe(&v.note),
                            safe(&v.operator),
                            safe(&v.ts_utc)
                        ));
                    }
                }
                w.push_str("</tbody></table>");
            }
            if !n.pins.is_empty() {
                let mut by_id: HashMap<String, &schema::Event> = HashMap::new();
                for e in &c.events {
                    by_id.insert(format!("event:{}", e.event_id), e);
                }
                w.push_str("<h3>Pinned evidence</h3><table class=\"tl\"><thead><tr><th>Time</th><th>Event</th><th>Detail</th><th>Evidence</th><th>Analyst note</th></tr></thead><tbody>");
                for p in &n.pins {
                    if let Some(e) = by_id.get(&p.target) {
                        let detail = if !e.command.as_deref().unwrap_or("").is_empty() {
                            format!("$ {}", e.command.as_deref().unwrap_or(""))
                        } else if !e.file.as_deref().unwrap_or("").is_empty() {
                            format!(
                                "{} {}",
                                e.tool.as_deref().unwrap_or(""),
                                e.file.as_deref().unwrap_or("")
                            )
                        } else {
                            e.summary.as_deref().unwrap_or("").to_string()
                        };
                        w.push_str(&format!(
                            "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono ev\">{}</td><td>{}</td></tr>",
                            safe(e.timestamp.as_deref().unwrap_or("")),
                            safe(&format!("{} {}", e.event_type, e.agent_id.as_deref().unwrap_or(""))),
                            safe(&detail),
                            safe(&format!(
                                "{}:{}",
                                e.source_logical_path.as_deref().unwrap_or(""),
                                e.source_line
                            )),
                            safe(&p.note)
                        ));
                    } else {
                        w.push_str(&format!(
                            "<tr><td></td><td class=\"mono\">{}</td><td></td><td></td><td>{}</td></tr>",
                            safe(&p.target),
                            safe(&p.note)
                        ));
                    }
                }
                w.push_str("</tbody></table>");
            }
            if !n.tags.is_empty() {
                w.push_str("<h3>Session tags</h3><table class=\"kv\">");
                let mut keys: Vec<&String> = n.tags.keys().collect();
                keys.sort();
                for sid in keys {
                    let tags = &n.tags[sid];
                    if !tags.is_empty() {
                        w.push_str(&kv(sid, &tags.join(", ")));
                    }
                }
                w.push_str("</table>");
            }
            let has_notes = n.notes.values().any(|l| !l.is_empty());
            if has_notes {
                w.push_str("<h3>Notes</h3><table class=\"tl\"><thead><tr><th>When (UTC)</th><th>By</th><th>On</th><th>Note</th></tr></thead><tbody>");
                let mut targets: Vec<&String> = n.notes.keys().collect();
                targets.sort();
                for target in targets {
                    for rec in &n.notes[target] {
                        w.push_str(&format!(
                            "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                            safe(&rec.ts_utc),
                            safe(&rec.operator),
                            safe(target),
                            safe(&rec.text)
                        ));
                    }
                }
                w.push_str("</tbody></table>");
            }
            w.push_str("</section>");
        }
    }

    // Case / collection / environment.
    w.push_str("<section><h2>Case &amp; Collection</h2><table class=\"kv\">");
    w.push_str(&kv("Case ID", case_id));
    if let Some(ci) = &c.case_info {
        w.push_str(&kv("Operator (OS user)", &ci.operator_os_user));
        w.push_str(&kv("Operator (asserted)", &ci.operator_asserted));
        w.push_str(&kv("Authorization", &ci.authorization_reference));
        w.push_str(&kv(
            "Timezone",
            &format!("{} (UTC{:+}s)", ci.timezone, ci.utc_offset_seconds),
        ));
    }
    if let Some(m) = &c.manifest {
        w.push_str(&kv("Host", &m.host));
        w.push_str(&kv("OS / Arch", &format!("{} / {}", m.os, m.arch)));
        w.push_str(&kv(
            "Collector",
            &format!("{} {}", m.collector_name, m.collector_version),
        ));
        w.push_str(&kv("Collector binary SHA-256", &m.collector_binary_sha256));
        w.push_str(&kv("Created (UTC)", &m.created_utc));
    }
    w.push_str("</table></section>");

    // Findings.
    w.push_str("<section><h2>Suspicious Behaviour &amp; Findings</h2>");
    if c.findings.is_empty() {
        w.push_str("<p class=\"muted\">No findings.</p>");
    }
    for fd in &c.findings {
        let cls = sev_class(&fd.severity);
        w.push_str(&format!(
            "<div class=\"finding {cls}\"><div class=\"fhead\"><span class=\"badge {cls}\">{}</span> <strong>{}</strong> <span class=\"rule\">{}</span></div>",
            safe(&fd.severity),
            safe(&fd.title),
            safe(&fd.rule_id)
        ));
        w.push_str(&format!(
            "<p>{}</p><table class=\"kv\">",
            safe(&fd.description)
        ));
        if let Some(s) = &fd.session_id {
            if !s.is_empty() {
                w.push_str(&kv("Session", s));
            }
        }
        if let Some(a) = &fd.agent_id {
            if !a.is_empty() {
                w.push_str(&kv("Agent", a));
                w.push_str(&kv("Parent", fd.parent_agent_id.as_deref().unwrap_or("")));
            }
        }
        w.push_str(&kv("Status", &fd.status));
        w.push_str(&kv(
            "Second witness",
            schema::label(&fd.endpoint_corroboration),
        ));
        if let Some(conf) = &fd.confidence {
            if !conf.is_empty() {
                w.push_str(&kv("Confidence", conf));
            }
        }
        for r in &fd.confidence_reasons {
            w.push_str(&kv("", r));
        }
        let atlas = fd
            .mitre_atlas
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("not mapped");
        w.push_str(&kv("MITRE ATLAS", atlas));
        if let Some(a) = &fd.mitre_attack {
            if !a.is_empty() {
                w.push_str(&kv("MITRE ATT&CK", a));
            }
        }
        for r in &fd.related {
            w.push_str(&kv("Related", r));
        }
        if let Some(n) = &c.notes {
            let key = notes::finding_key(&fd.rule_id, &fd.evidence_refs);
            if let Some(v) = n.verdicts.get(&key) {
                w.push_str(&kv(
                    "Analyst verdict",
                    &format!("{} — {} ({}, {})", v.verdict, v.note, v.operator, v.ts_utc),
                ));
            }
        }
        if !fd.chain_steps.is_empty() {
            w.push_str("</table><p><strong>How it happened</strong> — the matched steps, in order:</p><ol class=\"chain\">");
            for st in &fd.chain_steps {
                w.push_str(&format!(
                    "<li><span class=\"mono\">{}</span> <strong>{}</strong>: {} <span class=\"mono ev\">{}</span></li>",
                    safe(st.timestamp.as_deref().unwrap_or("")),
                    safe(&st.step),
                    safe(st.summary.as_deref().unwrap_or("")),
                    safe(&st.evidence)
                ));
            }
            w.push_str("</ol><table class=\"kv\">");
        }
        for e in &fd.evidence_refs {
            w.push_str(&kv("Evidence", e));
        }
        w.push_str("</table></div>");
    }
    w.push_str("</section>");

    // Timeline.
    w.push_str("<section><h2>Incident Timeline</h2><table class=\"tl\"><thead><tr><th>Time</th><th>State</th><th>Actor</th><th>Event</th><th>Detail</th><th>Evidence</th></tr></thead><tbody>");
    let tl_events = sorted_events(&c.events);
    let shown: Vec<&schema::Event> = tl_events.iter().take(MAX_HTML_ROWS).collect();
    for e in shown {
        let detail = if !e.command.as_deref().unwrap_or("").is_empty() {
            format!("$ {}", e.command.as_deref().unwrap_or(""))
        } else {
            e.summary.as_deref().unwrap_or("").to_string()
        };
        let mut label = e.event_type.clone();
        if let Some(t) = &e.tool {
            if !t.is_empty() {
                label.push(':');
                label.push_str(t);
            }
        }
        w.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td><span class=\"st st-{}\">{}</span></td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono ev\">{}</td></tr>",
            safe(e.timestamp.as_deref().unwrap_or("")),
            e.corroboration_state,
            safe(schema::label(&e.corroboration_state)),
            safe(e.actor_type.as_deref().unwrap_or("")),
            safe(&label),
            safe(&detail),
            safe(&format!(
                "{}:{}",
                e.source_logical_path.as_deref().unwrap_or(""),
                e.source_line
            ))
        ));
    }
    w.push_str("</tbody></table>");
    if tl_events.len() > MAX_HTML_ROWS {
        w.push_str(&format!(
            "<p class=\"muted\">Showing first {} of {} events. Full timeline: normalized/events.jsonl and reports/timeline.csv.</p>",
            MAX_HTML_ROWS,
            tl_events.len()
        ));
    }
    w.push_str("</section>");

    // Evidence inventory.
    w.push_str("<section><h2>Evidence Inventory</h2><table class=\"tl\"><thead><tr><th>Logical path</th><th>Type</th><th>Status</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>");
    if let Some(m) = &c.manifest {
        for a in m.current() {
            w.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"mono ev\">{}</td></tr>",
                safe(&a.logical_path),
                safe(&a.artifact_type),
                safe(&a.status),
                a.size,
                safe(&a.artifact_id)
            ));
        }
    }
    w.push_str("</tbody></table></section>");

    if let Some(v) = &c.verify {
        if !v.problems.is_empty() {
            w.push_str("<section><h2 class=\"bad\">Integrity Problems</h2><ul>");
            for p in &v.problems {
                w.push_str(&format!("<li class=\"mono\">{}</li>", safe(p)));
            }
            w.push_str("</ul></section>");
        }
    }

    w.push_str(&format!(
        "<footer>Generated by AgentDFIR at {} · This report is self-contained and loads no external resources. AI-generated narrative (REPORTED) is not evidence of execution.</footer>",
        safe(&c.generated())
    ));
    w.push_str("</main></body></html>");
    write_file(path, w.as_bytes())
}

/// Go-named alias for [`write_html`].
#[allow(non_snake_case)]
pub fn WriteHTML(c: &Case, path: &Path) -> Result<(), ReportError> {
    write_html(c, path)
}

/// Load `case.json` from a package.
pub fn read_case_info(pkg_dir: &Path) -> Result<CaseInfo, ReportError> {
    Ok(casepkg::read_case_info(pkg_dir)?)
}

/// Go-named alias for [`read_case_info`].
#[allow(non_snake_case)]
pub fn ReadCaseInfo(pkg_dir: &Path) -> Result<CaseInfo, ReportError> {
    read_case_info(pkg_dir)
}

/// Load a package manifest (append-only `manifest.jsonl`, or legacy
/// `manifest.json` array).
pub fn read_manifest(pkg_dir: &Path) -> Result<Manifest, ReportError> {
    Ok(casepkg::read_manifest(pkg_dir)?)
}

/// Go-named alias for [`read_manifest`].
#[allow(non_snake_case)]
pub fn ReadManifest(pkg_dir: &Path) -> Result<Manifest, ReportError> {
    read_manifest(pkg_dir)
}

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

/// Redacts evidence-derived strings. Port of Go `redact.Redactor`: a
/// stateless walker that masks secrets, emails, IPs and user paths in
/// every string of a value.
#[derive(Debug, Clone, Copy, Default)]
pub struct Redactor;

impl Redactor {
    pub fn new() -> Self {
        Self
    }

    /// Redact every string in `value`, in place.
    pub fn walk<T: Serialize + for<'de> Deserialize<'de>>(&self, value: &mut T, _location: &str) {
        let Ok(mut v) = serde_json::to_value(&*value) else {
            return;
        };
        redact_value(&mut v);
        if let Ok(out) = serde_json::from_value::<T>(v) {
            *value = out;
        }
    }
}

fn redact_value(v: &mut Value) {
    match v {
        Value::String(s) => *s = redact::redact(s),
        Value::Array(a) => {
            for item in a.iter_mut() {
                redact_value(item);
            }
        }
        Value::Object(m) => {
            for (_, item) in m.iter_mut() {
                redact_value(item);
            }
        }
        _ => {}
    }
}

/// Return a redacted deep copy of `c`; the input is left untouched.
/// A `None` redactor returns `c` itself.
pub fn redact_case(c: &Case, r: Option<&Redactor>) -> Result<Case, ReportError> {
    let Some(redactor) = r else {
        return Ok(c.clone());
    };
    let mut out = c.clone();
    for e in &mut out.events {
        redactor.walk(e, &format!("event {}", e.event_id));
    }
    for f in &mut out.findings {
        redactor.walk(f, &format!("finding {}#{}", f.rule_id, 0));
    }
    for en in &mut out.entities {
        redactor.walk(en, &format!("entity {}", en.entity_id));
    }
    if let Some(m) = &mut out.manifest {
        redactor.walk(m, "manifest");
    }
    if let Some(ci) = &mut out.case_info {
        redactor.walk(ci, "case");
    }
    if let Some(v) = &mut out.verify {
        redactor.walk(v, "verify");
    }
    if let Some(n) = &mut out.notes {
        redactor.walk(n, "notes");
    }
    Ok(out)
}

/// Go-named alias for [`redact_case`].
#[allow(non_snake_case)]
pub fn RedactCase(c: &Case, r: Option<&Redactor>) -> Result<Case, ReportError> {
    redact_case(c, r)
}

/// Mask the custody excerpt the PDF prints.
pub fn redact_custody(recs: &[CustodyRecord], r: Option<&Redactor>) -> Vec<CustodyRecord> {
    let Some(redactor) = r else {
        return recs.to_vec();
    };
    let mut out = recs.to_vec();
    for rec in &mut out {
        redactor.walk(rec, &format!("custody #{}", rec.seq));
    }
    out
}

/// Go-named alias for [`redact_custody`].
#[allow(non_snake_case)]
pub fn RedactCustody(recs: &[CustodyRecord], r: Option<&Redactor>) -> Vec<CustodyRecord> {
    redact_custody(recs, r)
}

// ---------------------------------------------------------------------------
// Timesketch / l2tcsv
// ---------------------------------------------------------------------------

/// What a timeline export wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineStats {
    pub written: usize,
    pub undated: usize,
}

fn event_message(e: &schema::Event) -> String {
    let mut parts = vec![e.event_type.clone()];
    if let Some(v) = &e.actor_type {
        if !v.is_empty() {
            parts.push(format!("actor={v}"));
        }
    }
    if let Some(v) = &e.tool {
        if !v.is_empty() {
            parts.push(format!("tool={v}"));
        }
    }
    if let Some(v) = &e.mcp_server {
        if !v.is_empty() {
            parts.push(format!("mcp={v}"));
        }
    }
    if let Some(v) = &e.command {
        if !v.is_empty() {
            parts.push(format!("cmd={v}"));
        }
    }
    if let Some(v) = &e.file {
        if !v.is_empty() {
            parts.push(format!("file={v}"));
        }
    }
    if let Some(v) = &e.network_destination {
        if !v.is_empty() {
            parts.push(format!("dst={v}"));
        }
    }
    if let Some(v) = &e.summary {
        if !v.is_empty() {
            parts.push(format!("summary={v}"));
        }
    }
    parts.push(format!("corroboration={}", e.corroboration_state));
    sanitize::terminal(&parts.join(" | "))
}

/// Write one Timesketch-importable JSON object per dated event.
pub fn write_timesketch_jsonl(c: &Case, path: &Path) -> Result<TimelineStats, ReportError> {
    let mut st = TimelineStats::default();
    let mut out = String::new();
    for e in &c.events {
        let Some((secs, nanos)) = e.timestamp.as_deref().and_then(parse_event_time) else {
            st.undated += 1;
            continue;
        };
        let row = json!({
            "message": event_message(e),
            "datetime": format_timesketch(secs, nanos),
            "timestamp_desc": "Agent Event Time",
            "data_type": "agentdfir:event",
            "event_id": e.event_id,
            "case_id": e.case_id,
            "event_type": e.event_type,
            "actor_type": e.actor_type,
            "vendor": e.vendor,
            "product": e.product,
            "session_id": e.session_id,
            "agent_id": e.agent_id,
            "parent_agent_id": e.parent_agent_id,
            "task_id": e.task_id,
            "tool": e.tool,
            "mcp_server": e.mcp_server,
            "command": e.command.as_deref().map(sanitize::terminal),
            "file": e.file.as_deref().map(sanitize::terminal),
            "network_destination": e.network_destination,
            "action": e.action,
            "result": e.result.as_deref().map(sanitize::terminal),
            "corroboration_state": e.corroboration_state,
            "hostname": e.host,
            "username": e.user,
            "source_artifact": e.source_artifact,
            "source_path": e.source_logical_path.as_deref().map(sanitize::terminal),
            "source_line": e.source_line,
            "source_offset": e.source_offset,
            "tag": ["agentdfir", e.event_type],
        });
        out.push_str(&serde_json::to_string(&row)?);
        out.push('\n');
        st.written += 1;
    }
    write_file(path, out.as_bytes())?;
    Ok(st)
}

/// Go-named alias for [`write_timesketch_jsonl`].
#[allow(non_snake_case)]
pub fn WriteTimesketchJSONL(c: &Case, path: &Path) -> Result<TimelineStats, ReportError> {
    write_timesketch_jsonl(c, path)
}

/// The canonical 17-column log2timeline CSV header.
pub const L2T_HEADER: [&str; 17] = [
    "date",
    "time",
    "timezone",
    "MACB",
    "source",
    "sourcetype",
    "type",
    "user",
    "host",
    "short",
    "desc",
    "version",
    "filename",
    "inode",
    "notes",
    "format",
    "extra",
];

/// Write the timeline in l2tcsv format (Plaso psort's classic output).
pub fn write_l2t_csv(c: &Case, path: &Path) -> Result<TimelineStats, ReportError> {
    let mut st = TimelineStats::default();
    let mut rows: Vec<Vec<String>> = vec![L2T_HEADER.map(str::to_string).to_vec()];
    for e in &c.events {
        let (date, clock) = match e.timestamp.as_deref().and_then(parse_event_time) {
            Some((secs, _)) => (format_l2t_date(secs), format_l2t_time(secs)),
            None => {
                st.undated += 1;
                (String::new(), String::new())
            }
        };
        let mut short = sanitize::terminal(e.summary.as_deref().unwrap_or(""));
        if short.is_empty() {
            short = e.event_type.clone();
            if let Some(cmd) = &e.command {
                if !cmd.is_empty() {
                    short = sanitize::terminal(cmd);
                }
            }
        }
        let short: String = short.chars().take(120).collect();
        let short = if short.chars().count() >= 120 && short.chars().count() == 120 {
            // Only truncate when the original was longer than 120 chars.
            short
        } else {
            short
        };
        let extra = format!(
            "session_id: {}  agent_id: {}  parent_agent_id: {}  tool: {}  mcp_server: {}  network_destination: {}  source_artifact: {}  source_offset: {}",
            e.session_id.as_deref().unwrap_or(""),
            e.agent_id.as_deref().unwrap_or(""),
            e.parent_agent_id.as_deref().unwrap_or(""),
            e.tool.as_deref().unwrap_or(""),
            e.mcp_server.as_deref().unwrap_or(""),
            e.network_destination.as_deref().unwrap_or(""),
            e.source_artifact,
            e.source_offset
        );
        rows.push(vec![
            date,
            clock,
            "UTC".into(),
            "...B".into(),
            "AGENTDFIR".into(),
            format!("AI Agent {}", e.event_type),
            "Agent Event Time".into(),
            e.user.clone().unwrap_or_default(),
            e.host.clone().unwrap_or_default(),
            short,
            event_message(e),
            "2".into(),
            sanitize::terminal(e.source_logical_path.as_deref().unwrap_or("")),
            e.source_line.to_string(),
            format!(
                "corroboration={} product={}",
                e.corroboration_state,
                e.product.as_deref().unwrap_or("")
            ),
            "agentdfir:event".into(),
            sanitize::terminal(&extra),
        ]);
        st.written += 1;
    }
    write_csv(path, &rows)?;
    Ok(st)
}

/// Go-named alias for [`write_l2t_csv`].
#[allow(non_snake_case)]
pub fn WriteL2TCSV(c: &Case, path: &Path) -> Result<TimelineStats, ReportError> {
    write_l2t_csv(c, path)
}

// ---------------------------------------------------------------------------
// PDF
// ---------------------------------------------------------------------------

/// One decoded chain-of-custody line.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyRecord {
    #[serde(default)]
    pub seq: i64,
    #[serde(default)]
    pub ts: String,
    #[serde(default)]
    pub event: String,
    #[serde(default)]
    pub extra: String,
}

/// Decode `chain-of-custody.jsonl` for reporting.
pub fn read_custody(pkg_dir: &Path) -> Result<Vec<CustodyRecord>, ReportError> {
    let data = fs::read_to_string(pkg_dir.join("chain-of-custody.jsonl"))?;
    let mut out = Vec::new();
    for line in data.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(obj) = v.as_object() else {
            continue;
        };
        let mut rec = CustodyRecord::default();
        if let Some(n) = obj.get("seq").and_then(Value::as_i64) {
            rec.seq = n;
        }
        rec.ts = obj
            .get("ts_utc")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        rec.event = obj
            .get("event")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut keys: Vec<&String> = obj.keys().collect();
        keys.sort();
        let mut extras = Vec::new();
        for k in keys {
            if matches!(k.as_str(), "seq" | "ts_utc" | "event" | "prev" | "case_id") {
                continue;
            }
            let val = &obj[k];
            let rendered = match val {
                Value::String(s) => s.clone(),
                other => serde_json::to_string(other).unwrap_or_default(),
            };
            extras.push(format!("{k}={rendered}"));
        }
        rec.extra = extras.join("  ");
        out.push(rec);
    }
    Ok(out)
}

/// Go-named alias for [`read_custody`].
#[allow(non_snake_case)]
pub fn ReadCustody(pkg_dir: &Path) -> Result<Vec<CustodyRecord>, ReportError> {
    read_custody(pkg_dir)
}

/// PDF report options: excerpt sizes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PDFOptions {
    /// Default 300.
    pub max_timeline_rows: usize,
    /// Default 300.
    pub max_artifact_rows: usize,
}

impl PDFOptions {
    pub fn normalized(mut self) -> Self {
        if self.max_timeline_rows == 0 {
            self.max_timeline_rows = 300;
        }
        if self.max_artifact_rows == 0 {
            self.max_artifact_rows = 300;
        }
        self
    }
}

const PDF_PAGE_W: f64 = 595.28;
const PDF_PAGE_H: f64 = 841.89;
const PDF_MARGIN: f64 = 48.0;
const PDF_LINE_GAP: f64 = 1.35;
const PDF_BODY_SIZE: f64 = 9.5;
const PDF_MONO_SIZE: f64 = 8.0;
const PDF_H1_SIZE: f64 = 18.0;
const PDF_H2_SIZE: f64 = 12.5;

struct PdfDoc {
    pages: Vec<String>,
    cur: String,
    y: f64,
    replaced: usize,
    now_secs: i64,
}

impl PdfDoc {
    fn new_page(&mut self) {
        self.pages.push(String::new());
        self.cur = String::new();
        self.y = PDF_PAGE_H - PDF_MARGIN;
    }

    fn ensure(&mut self, h: f64) {
        if self.pages.is_empty() || self.y - h < PDF_MARGIN {
            self.new_page();
        }
    }

    /// Map a string to WinAnsi bytes with PDF string escaping.
    fn encode(&mut self, s: &str) -> String {
        let mut b = String::new();
        for r in sanitize::terminal(s).chars() {
            let c: u8 = match r {
                '\\' | '(' | ')' => {
                    b.push('\\');
                    r as u8
                }
                '\t' => b' ',
                '…' => 0x85,
                '—' => 0x97,
                '–' => 0x96,
                '‘' | '’' => b'\'',
                '“' | '”' => b'"',
                c if (0x20..0x7f).contains(&(c as u32)) => c as u8,
                c if (0xa0..=0xff).contains(&(c as u32)) => c as u8,
                _ => {
                    self.replaced += 1;
                    b'?'
                }
            };
            if !(0x20..0x7f).contains(&c) {
                b.push_str(&format!("\\{c:03o}"));
            } else {
                b.push(c as char);
            }
        }
        b
    }

    fn text(&mut self, font: &str, size: f64, x: f64, s: &str) {
        let width = PDF_PAGE_W - 2.0 * PDF_MARGIN - x;
        for line in wrap(font, size, s, width) {
            self.ensure(size * PDF_LINE_GAP);
            self.y -= size * PDF_LINE_GAP;
            let enc = self.encode(&line);
            self.cur.push_str(&format!(
                "BT /{font} {size:.1} Tf {:.2} {:.2} Td ({enc}) Tj ET\n",
                PDF_MARGIN + x,
                self.y
            ));
        }
    }

    fn gap(&mut self, h: f64) {
        self.ensure(h);
        self.y -= h;
    }

    fn h1(&mut self, s: &str) {
        self.gap(6.0);
        self.text("F2", PDF_H1_SIZE, 0.0, s);
        self.gap(4.0);
    }

    fn h2(&mut self, s: &str) {
        self.gap(10.0);
        self.ensure(PDF_H2_SIZE * PDF_LINE_GAP + 30.0);
        self.text("F2", PDF_H2_SIZE, 0.0, s);
        self.rule();
        self.gap(3.0);
    }

    fn rule(&mut self) {
        self.ensure(4.0);
        self.cur.push_str(&format!(
            "0.6 w {:.2} {:.2} m {:.2} {:.2} l S\n",
            PDF_MARGIN,
            self.y - 2.0,
            PDF_PAGE_W - PDF_MARGIN,
            self.y - 2.0
        ));
        self.y -= 4.0;
    }

    fn kv(&mut self, k: &str, v: &str) {
        let v = if v.is_empty() { "—" } else { v };
        self.text("F1", PDF_BODY_SIZE, 0.0, &format!("{k}: {v}"));
    }

    fn mono(&mut self, s: &str) {
        self.text("F3", PDF_MONO_SIZE, 8.0, s);
    }

    fn render(&mut self, title: &str) -> Vec<u8> {
        if self.pages.is_empty() {
            self.new_page();
        }
        let total = self.pages.len();
        let mut objs: Vec<String> = Vec::new();
        let mut kids = Vec::new();
        for i in 0..total {
            kids.push(format!("{} 0 R", 8 + 2 * i));
        }
        objs.push("<< /Type /Catalog /Pages 2 0 R >>".to_string());
        objs.push(format!(
            "<< /Type /Pages /Kids [{}] /Count {total} >>",
            kids.join(" ")
        ));
        objs.push(
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_string(),
        );
        objs.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".to_string());
        objs.push(
            "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"
                .to_string(),
        );
        let enc_title = self.encode(title);
        objs.push(format!(
            "<< /Title ({enc_title}) /Producer (AgentDFIR {VERSION}) /Creator (AgentDFIR) /CreationDate ({}) >>",
            format_pdf_date(self.now_secs)
        ));
        let pages = self.pages.clone();
        for (i, pg) in pages.iter().enumerate() {
            let footer = format!(
                "BT /F1 7.5 Tf {:.2} {:.2} Td ({}) Tj ET\n",
                PDF_MARGIN,
                PDF_MARGIN - 18.0,
                self.encode(&format!(
                    "{title} — page {} of {total} — generated by AgentDFIR {VERSION}",
                    i + 1
                ))
            );
            let content = format!("{pg}{footer}");
            objs.push(format!(
                "<< /Length {} >>\nstream\n{content}endstream",
                content.len()
            ));
            objs.push(format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PDF_PAGE_W:.2} {PDF_PAGE_H:.2}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {} 0 R >>",
                7 + 2 * i
            ));
        }
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");
        let mut offsets = Vec::new();
        for (i, body) in objs.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
        }
        let xref = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in offsets {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        out
    }
}

fn char_width(font: &str, r: char) -> f64 {
    if font == "F3" {
        return 0.6;
    }
    match r {
        ' ' => 0.28,
        c if "iljtfI.,:;'|!".contains(c) => 0.28,
        c if "mwMW@".contains(c) => 0.85,
        c if c.is_ascii_uppercase() => 0.68,
        _ => 0.53,
    }
}

fn text_width(font: &str, size: f64, s: &str) -> f64 {
    s.chars().map(|r| char_width(font, r) * size).sum()
}

fn wrap(font: &str, size: f64, s: &str, width: f64) -> Vec<String> {
    let mut lines = Vec::new();
    for para in s.split('\n') {
        let words: Vec<&str> = para.split_whitespace().collect();
        if words.is_empty() {
            lines.push(String::new());
            continue;
        }
        let mut line = String::new();
        for word in words {
            let mut w = word.to_string();
            while text_width(font, size, &w) > width {
                let chars: Vec<char> = w.chars().collect();
                let mut cut = chars.len();
                while cut > 1
                    && text_width(font, size, &chars[..cut].iter().collect::<String>()) > width
                {
                    cut -= 1;
                }
                if !line.is_empty() {
                    lines.push(std::mem::take(&mut line));
                }
                lines.push(chars[..cut].iter().collect());
                w = chars[cut..].iter().collect::<String>();
            }
            let cand = if line.is_empty() {
                w.to_string()
            } else {
                format!("{line} {w}")
            };
            if text_width(font, size, &cand) > width && !line.is_empty() {
                lines.push(std::mem::take(&mut line));
                line = w.to_string();
            } else {
                line = cand;
            }
        }
        lines.push(line);
    }
    lines
}

fn pdf_sev_rank(s: &str) -> i32 {
    sev_rank(s)
}

fn short_state(s: &str) -> &str {
    match s {
        schema::STATE_CORROBORATED => "CORROB",
        schema::STATE_PARTIAL => "PARTIAL",
        schema::STATE_CONTRADICTED => "CONTRA",
        schema::STATE_OBSERVED => "OBSERV",
        schema::STATE_REPORTED => "REPORT",
        schema::STATE_REQUESTED => "REQUES",
        _ => "UNKNOWN",
    }
}

fn short_id(s: &str) -> String {
    s.chars().take(11).collect()
}

/// Render the case as a PDF report. Returns the number of non-WinAnsi
/// runes replaced (reported to the operator, never hidden).
pub fn write_pdf(
    c: &Case,
    custody: &[CustodyRecord],
    signature: &str,
    path: &Path,
    opts: PDFOptions,
) -> Result<usize, ReportError> {
    let opts = opts.normalized();
    let now_secs = c
        .generated_at
        .as_deref()
        .and_then(parse_event_time)
        .map(|(s, _)| s)
        .unwrap_or_else(now_secs);
    let mut d = PdfDoc {
        pages: Vec::new(),
        cur: String::new(),
        y: 0.0,
        replaced: 0,
        now_secs,
    };
    d.new_page();
    let case_id = c.case_id();
    let title = format!("AgentDFIR Report — {case_id}");
    d.h1("AgentDFIR Report");
    d.text(
        "F1",
        PDF_BODY_SIZE,
        0.0,
        &format!(
            "Case {case_id}  ·  generated {}  ·  agentdfir {VERSION}",
            lineage::format_rfc3339(now_secs)
        ),
    );
    d.text(
        "F1",
        8.5,
        0.0,
        "Findings state what the evidence shows. Evidence strength: ASKED / CLAIMED / RECORDED / PARTLY CONFIRMED / CONFIRMED / DISPROVED / UNKNOWN. Model text is never treated as proof of execution.",
    );

    d.h2("1. Case summary");
    if let Some(m) = &c.manifest {
        d.kv("Host", &format!("{} ({}/{})", m.host, m.os, m.arch));
        d.kv("Created (UTC)", &m.created_utc);
        d.kv(
            "Collector",
            &format!("{} {}", m.collector_name, m.collector_version),
        );
        d.kv("Collector binary SHA-256", &m.collector_binary_sha256);
        d.kv("Package format", &format!(".adfir {}", m.adfir_version));
        d.kv("Artifacts in manifest", &m.artifacts.len().to_string());
    }
    if let Some(ci) = &c.case_info {
        d.kv("Operator (OS user)", &ci.operator_os_user);
        d.kv("Operator (asserted)", &ci.operator_asserted);
        d.kv("Authorization reference", &ci.authorization_reference);
        d.kv(
            "Local time / timezone",
            &format!("{} {}", ci.local_time, ci.timezone),
        );
        let mut keys: Vec<&String> = ci.notes.keys().collect();
        keys.sort();
        for k in keys {
            d.kv(&format!("Note {k}"), &ci.notes[k]);
        }
        if !ci.collection_args.is_empty() {
            d.kv("Collection arguments", &ci.collection_args.join(" "));
        }
    }

    d.h2("2. Package integrity");
    if let Some(v) = &c.verify {
        d.kv("Files checked", &v.files_checked.to_string());
        d.kv(
            "Artifacts OK / not acquired",
            &format!("{} / {}", v.artifacts_ok, v.artifacts_failed),
        );
        d.kv(
            "Collection log records (hash chain)",
            &v.collection_recs.to_string(),
        );
        d.kv(
            "Custody log records (hash chain)",
            &v.custody_recs.to_string(),
        );
        if v.problems.is_empty() {
            d.kv("Verification", "VERIFIED — no modifications detected");
        } else {
            d.kv(
                "Verification",
                &format!("FAILED — {} problem(s)", v.problems.len()),
            );
            for p in &v.problems {
                d.mono(&format!("- {p}"));
            }
        }
    } else {
        d.kv("Verification", "not run");
    }
    d.kv("Seal signature", signature);

    d.h2("3. Findings");
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for f in &c.findings {
        *counts.entry(f.severity.as_str()).or_default() += 1;
    }
    d.kv(
        "Total",
        &format!(
            "{}  (CRITICAL {} · HIGH {} · MEDIUM {} · LOW {} · INFO {})",
            c.findings.len(),
            counts.get("CRITICAL").copied().unwrap_or(0),
            counts.get("HIGH").copied().unwrap_or(0),
            counts.get("MEDIUM").copied().unwrap_or(0),
            counts.get("LOW").copied().unwrap_or(0),
            counts.get("INFO").copied().unwrap_or(0)
        ),
    );
    let mut sorted = c.findings.clone();
    sorted.sort_by_key(|f| std::cmp::Reverse(pdf_sev_rank(&f.severity)));
    for (i, f) in sorted.iter().enumerate() {
        d.gap(5.0);
        d.ensure(60.0);
        d.text(
            "F2",
            PDF_BODY_SIZE,
            0.0,
            &format!("{}. [{}] {} — {}", i + 1, f.severity, f.rule_id, f.title),
        );
        d.text("F1", PDF_BODY_SIZE, 8.0, &f.description);
        let mut meta = format!(
            "Evidence: {}  ·  Second witness: {}",
            schema::label(&f.status),
            schema::label(&f.endpoint_corroboration)
        );
        if let Some(conf) = &f.confidence {
            if !conf.is_empty() {
                meta.push_str(&format!("  ·  Confidence: {conf}"));
            }
        }
        if let Some(s) = &f.session_id {
            if !s.is_empty() {
                meta.push_str(&format!("  ·  Session: {s}"));
            }
        }
        if let Some(a) = &f.agent_id {
            if !a.is_empty() {
                meta.push_str(&format!("  ·  Agent: {a}"));
            }
        }
        if let Some(p) = &f.parent_agent_id {
            if !p.is_empty() {
                meta.push_str(&format!("  ·  Parent: {p}"));
            }
        }
        d.text("F1", 8.5, 8.0, &meta);
        let mut mitre = String::new();
        if let Some(a) = &f.mitre_attack {
            if !a.is_empty() {
                mitre.push_str(&format!("ATT&CK {a}  "));
            }
        }
        if let Some(a) = &f.mitre_atlas {
            if !a.is_empty() {
                mitre.push_str(&format!("ATLAS {a}"));
            }
        }
        if !mitre.is_empty() {
            d.text("F1", 8.5, 8.0, &format!("MITRE: {mitre}"));
        }
        for r in &f.related {
            d.text("F1", 8.5, 8.0, &format!("Related: {r}"));
        }
        for (si, st) in f.chain_steps.iter().enumerate() {
            d.text(
                "F1",
                8.5,
                8.0,
                &format!(
                    "Step {} — {}: {}",
                    si + 1,
                    st.step,
                    st.summary.as_deref().unwrap_or("")
                ),
            );
            d.mono(&format!(
                "        {}  {}",
                st.timestamp.as_deref().unwrap_or(""),
                st.evidence
            ));
        }
        if let Some(n) = &c.notes {
            let key = notes::finding_key(&f.rule_id, &f.evidence_refs);
            if let Some(v) = n.verdicts.get(&key) {
                d.text(
                    "F2",
                    8.5,
                    8.0,
                    &format!(
                        "Analyst verdict: {} — {} ({}, {})",
                        v.verdict, v.note, v.operator, v.ts_utc
                    ),
                );
            }
        }
        for e in &f.evidence_refs {
            d.mono(&format!("Evidence: {e}"));
        }
        if let Some(fp) = &f.false_positive_notes {
            if !fp.is_empty() {
                d.text("F1", 8.5, 8.0, &format!("False-positive notes: {fp}"));
            }
        }
    }
    if sorted.is_empty() {
        d.text("F1", PDF_BODY_SIZE, 8.0, "No findings.");
    }

    if let Some(n) = &c.notes {
        if n.records > 0 {
            d.h2("Analyst investigation");
            if !n.chain_ok {
                d.text(
                    "F2",
                    PDF_BODY_SIZE,
                    0.0,
                    &format!("Case-file hash chain BROKEN: {}", n.chain_error),
                );
            }
            d.kv(
                "Records",
                &format!(
                    "{}  ·  verdicts {}  ·  pinned {}",
                    n.records,
                    n.verdicts.len(),
                    n.pins.len()
                ),
            );
            let mut by_id: HashMap<String, &schema::Event> = HashMap::new();
            for e in &c.events {
                by_id.insert(format!("event:{}", e.event_id), e);
            }
            for p in &n.pins {
                d.ensure(24.0);
                if let Some(e) = by_id.get(&p.target) {
                    let detail = if !e.command.as_deref().unwrap_or("").is_empty() {
                        format!("$ {}", e.command.as_deref().unwrap_or(""))
                    } else if !e.file.as_deref().unwrap_or("").is_empty() {
                        format!(
                            "{} {}",
                            e.tool.as_deref().unwrap_or(""),
                            e.file.as_deref().unwrap_or("")
                        )
                    } else {
                        e.summary.as_deref().unwrap_or("").to_string()
                    };
                    d.text(
                        "F1",
                        8.5,
                        8.0,
                        &format!(
                            "Pinned: {}  {}  {}  {detail}",
                            e.timestamp.as_deref().unwrap_or(""),
                            e.event_type,
                            e.agent_id.as_deref().unwrap_or("")
                        ),
                    );
                    d.mono(&format!(
                        "        {}:{}",
                        e.source_logical_path.as_deref().unwrap_or(""),
                        e.source_line
                    ));
                } else {
                    d.text("F1", 8.5, 8.0, &format!("Pinned: {}", p.target));
                }
                if !p.note.is_empty() {
                    d.text("F1", 8.5, 16.0, &format!("Note: {}", p.note));
                }
            }
            let mut sids: Vec<&String> = n.tags.keys().collect();
            sids.sort();
            for sid in sids {
                let tags = &n.tags[sid];
                if !tags.is_empty() {
                    d.text(
                        "F1",
                        8.5,
                        8.0,
                        &format!("Session {sid} tags: {}", tags.join(", ")),
                    );
                }
            }
            let mut targets: Vec<&String> = n.notes.keys().collect();
            targets.sort();
            for target in targets {
                for rec in &n.notes[target] {
                    d.ensure(20.0);
                    d.text(
                        "F1",
                        8.5,
                        8.0,
                        &format!(
                            "{}  {}  on {target}: {}",
                            rec.ts_utc, rec.operator, rec.text
                        ),
                    );
                }
            }
        }
    }

    d.h2("4. Timeline (excerpt)");
    let mut events = c.events.clone();
    events.sort_by(|a, b| {
        a.timestamp
            .as_deref()
            .unwrap_or("")
            .cmp(b.timestamp.as_deref().unwrap_or(""))
    });
    let shown: Vec<&schema::Event> = events.iter().take(opts.max_timeline_rows).collect();
    d.text(
        "F1",
        8.5,
        0.0,
        &format!(
            "{} of {} events shown, oldest first. Full timeline: normalized/events.jsonl, reports/timeline.csv.",
            shown.len(),
            events.len()
        ),
    );
    for e in shown {
        let mut what = e.event_type.clone();
        if let Some(cmd) = &e.command {
            if !cmd.is_empty() {
                what.push_str(&format!(" {}: {cmd}", e.tool.as_deref().unwrap_or("")));
            }
        } else if let Some(f) = &e.file {
            if !f.is_empty() {
                what.push_str(&format!(" {}: {f}", e.tool.as_deref().unwrap_or("")));
            }
        } else if let Some(t) = &e.tool {
            if !t.is_empty() {
                what.push_str(&format!(" {t}"));
            }
        }
        if let Some(s) = &e.summary {
            if !s.is_empty() {
                what.push_str(&format!(" — {s}"));
            }
        }
        let line = format!(
            "{:<24} {:<7} {:<11} {what}",
            e.timestamp.as_deref().unwrap_or(""),
            short_state(schema::label(&e.corroboration_state)),
            short_id(e.agent_id.as_deref().unwrap_or(""))
        );
        let line: String = line.chars().take(220).collect();
        d.mono(&line);
    }

    d.h2("5. Artifact inventory");
    if let Some(m) = &c.manifest {
        d.text(
            "F1",
            8.5,
            0.0,
            &format!(
                "{} artifacts; showing up to {}. Full inventory: the package manifest and SHA256SUMS.",
                m.artifacts.len(),
                opts.max_artifact_rows
            ),
        );
        for a in m.artifacts.iter().take(opts.max_artifact_rows) {
            let mut status = a.status.clone();
            if !a.error.is_empty() {
                status.push_str(&format!(" ({})", a.error));
            }
            d.mono(&format!(
                "{:<12} {:>9}  {}  {}  [{}]",
                short_id(&a.artifact_id),
                a.size,
                a.artifact_type,
                a.logical_path,
                status
            ));
        }
    }

    d.h2("6. Chain of custody");
    if custody.is_empty() {
        d.text(
            "F1",
            PDF_BODY_SIZE,
            8.0,
            "chain-of-custody.jsonl not available.",
        );
    }
    for r in custody {
        d.mono(&format!(
            "#{} {:<30} {:<22} {}",
            r.seq, r.ts, r.event, r.extra
        ));
    }
    d.gap(6.0);
    d.text(
        "F1",
        8.5,
        0.0,
        "Both logs are hash-chained (each record carries the SHA-256 of the previous one) and covered by SHA256SUMS; `agentdfir verify` re-checks them independently of this report.",
    );
    if d.replaced > 0 {
        d.gap(8.0);
        d.text(
            "F1",
            8.0,
            0.0,
            &format!(
                "Rendering note: {} character(s) outside the PDF core-font character set were shown as '?'. The sealed evidence is unaffected.",
                d.replaced
            ),
        );
    }
    let data = d.render(&title);
    write_file(path, &data)?;
    Ok(d.replaced)
}

/// Go-named alias for [`write_pdf`].
#[allow(non_snake_case)]
pub fn WritePDF(
    c: &Case,
    custody: &[CustodyRecord],
    signature: &str,
    path: &Path,
    opts: PDFOptions,
) -> Result<usize, ReportError> {
    write_pdf(c, custody, signature, path, opts)
}

// ---------------------------------------------------------------------------
// RSMF
// ---------------------------------------------------------------------------

/// Manifest/header version this writer emits.
pub const RSMF_VERSION: &str = "2.0.0";
/// Cap on a command's length in an event body.
pub const RSMF_BODY_MAX: usize = 2048;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsmfManifest {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub participants: Vec<RsmfParticipant>,
    #[serde(default)]
    pub conversations: Vec<RsmfConversation>,
    #[serde(default)]
    pub events: Vec<RsmfEvent>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsmfParticipant {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub display: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom: Vec<RsmfCustom>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsmfConversation {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub display: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub type_: String,
    #[serde(default)]
    pub participants: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub custodian: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom: Vec<RsmfCustom>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsmfEvent {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub type_: String,
    #[serde(default)]
    pub conversation: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub participant: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<RsmfAttachment>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub edited: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom: Vec<RsmfCustom>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsmfAttachment {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub display: String,
    #[serde(default)]
    pub size: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsmfCustom {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
}

/// RSMF export options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RsmfOptions {
    /// Sessions to export (all when empty).
    pub sessions: Vec<String>,
}

/// One exported RSMF event tied to the evidence it came from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsmfTrace {
    pub event_id: String,
    pub artifact_id: String,
    pub logical_path: String,
    pub line: i64,
    pub offset: i64,
}

/// An event that could not be represented, and why.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsmfOmission {
    pub event_id: String,
    pub artifact_id: String,
    pub logical_path: String,
    pub line: i64,
    pub reason: String,
}

/// One generated `.rsmf` message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsmfFile {
    pub name: String,
    pub conversation: String,
    pub session_id: String,
    #[serde(skip)]
    pub data: Vec<u8>,
    pub manifest: RsmfManifest,
    #[serde(default)]
    pub trace: Vec<RsmfTrace>,
    #[serde(default)]
    pub omitted: Vec<RsmfOmission>,
}

struct RsmfConv {
    session: String,
    product: String,
    events: Vec<schema::Event>,
}

fn product_display(id: &str) -> String {
    if id.is_empty() {
        return "Unknown product".to_string();
    }
    if let Ok(Some(p)) = agentdfir_products::by_id(id) {
        if !p.name.is_empty() {
            return p.name;
        }
    }
    id.to_string()
}

fn short_agent(id: &str) -> String {
    let id = id.strip_prefix("main:").unwrap_or(id);
    if id.len() > 8 {
        id.chars().take(8).collect()
    } else if id.is_empty() {
        "(unattributed)".to_string()
    } else {
        id.to_string()
    }
}

fn rsmf_time(secs: i64, nanos: u32) -> String {
    lineage::format_rfc3339_nano(secs, nanos)
}

fn safe_file_name(s: &str, empty: &str) -> String {
    let mut out = String::new();
    for r in s.chars() {
        if out.chars().count() >= 80 {
            break;
        }
        if r.is_ascii_alphanumeric() || r == '-' || r == '_' {
            out.push(r);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        empty.to_string()
    } else {
        out
    }
}

fn unique_name(used: &mut HashSet<String>, base: &str, ext: &str) -> String {
    let mut name = format!("{base}{ext}");
    let mut i = 2;
    while used.contains(&name.to_ascii_lowercase()) {
        name = format!("{base}-{i}{ext}");
        i += 1;
    }
    used.insert(name.to_ascii_lowercase());
    name
}

fn customs(pairs: &[(&str, &str)]) -> Vec<RsmfCustom> {
    pairs
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(n, v)| RsmfCustom {
            name: n.to_string(),
            value: v.to_string(),
        })
        .collect()
}

fn first_non_empty<'a>(ss: &[&'a str]) -> &'a str {
    ss.iter().find(|s| !s.is_empty()).copied().unwrap_or("")
}

fn dedup_sorted(mut in_: Vec<String>) -> Vec<String> {
    if in_.is_empty() {
        return Vec::new();
    }
    in_.sort();
    in_.dedup();
    in_
}

fn finding_index(fs: &[schema::Finding]) -> HashMap<String, Vec<String>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for f in fs {
        for ref_ in &f.evidence_refs {
            let key = ref_.split(" (").next().unwrap_or(ref_).to_string();
            out.entry(key).or_default().push(f.rule_id.clone());
        }
        for st in &f.chain_steps {
            if !st.event_id.is_empty() {
                out.entry(format!("event:{}", st.event_id))
                    .or_default()
                    .push(f.rule_id.clone());
            }
        }
    }
    out
}

fn event_custom(e: &schema::Event, findings: &HashMap<String, Vec<String>>) -> Vec<RsmfCustom> {
    let mut ids: Vec<String> = Vec::new();
    if let Some(v) = findings.get(&format!(
        "{}:{}",
        e.source_logical_path.as_deref().unwrap_or(""),
        e.source_line
    )) {
        ids.extend(v.iter().cloned());
    }
    if let Some(v) = findings.get(&format!("event:{}", e.event_id)) {
        ids.extend(v.iter().cloned());
    }
    let ids = dedup_sorted(ids);
    customs(&[
        ("agentdfir_event_id", &e.event_id),
        ("agentdfir_event_type", &e.event_type),
        (
            "agentdfir_actor_type",
            e.actor_type.as_deref().unwrap_or(""),
        ),
        ("agentdfir_agent_id", e.agent_id.as_deref().unwrap_or("")),
        (
            "agentdfir_parent_agent_id",
            e.parent_agent_id.as_deref().unwrap_or(""),
        ),
        ("evidence_state", schema::label(&e.corroboration_state)),
        ("evidence_state_code", &e.corroboration_state),
        ("source_artifact_id", &e.source_artifact),
        (
            "source_logical_path",
            e.source_logical_path.as_deref().unwrap_or(""),
        ),
        ("source_line", &e.source_line.to_string()),
        ("source_offset", &e.source_offset.to_string()),
        (
            "timestamp_source",
            e.timestamp_source.as_deref().unwrap_or(""),
        ),
        ("tool", e.tool.as_deref().unwrap_or("")),
        ("tool_call_id", e.tool_call_id.as_deref().unwrap_or("")),
        ("mcp_server", e.mcp_server.as_deref().unwrap_or("")),
        ("mcp_tool", e.mcp_tool.as_deref().unwrap_or("")),
        ("model", e.model.as_deref().unwrap_or("")),
        ("cwd", e.cwd.as_deref().unwrap_or("")),
        ("file", e.file.as_deref().unwrap_or("")),
        (
            "network_destination",
            e.network_destination.as_deref().unwrap_or(""),
        ),
        ("result", e.result.as_deref().unwrap_or("")),
        ("witness_note", e.witness_note.as_deref().unwrap_or("")),
        ("finding_ids", &ids.join(",")),
    ])
}

/// Build one RSMF file per session in `c`.
pub fn build_rsmf(
    c: &Case,
    opts: RsmfOptions,
) -> Result<(Vec<RsmfFile>, Vec<RsmfOmission>), ReportError> {
    let want: HashSet<&str> = opts.sessions.iter().map(String::as_str).collect();
    let mut convs: HashMap<String, RsmfConv> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for e in sorted_events(&c.events) {
        let sid = e.session_id.clone().unwrap_or_default();
        if !want.is_empty() && !want.contains(sid.as_str()) {
            continue;
        }
        let cv = convs.entry(sid.clone()).or_insert_with(|| {
            order.push(sid.clone());
            RsmfConv {
                session: sid.clone(),
                product: e.product.clone().unwrap_or_default(),
                events: Vec::new(),
            }
        });
        if cv.product.is_empty() {
            cv.product = e.product.clone().unwrap_or_default();
        }
        cv.events.push(e);
    }
    order.sort();
    let mut sidechain: HashSet<String> = HashSet::new();
    for en in &c.entities {
        if en.kind == "agent" && en.attributes.get("sidechain").map(String::as_str) == Some("true")
        {
            sidechain.insert(
                en.entity_id
                    .strip_prefix("agent:")
                    .unwrap_or(&en.entity_id)
                    .to_string(),
            );
        }
    }
    let findings_by_ref = finding_index(&c.findings);
    let mut out = Vec::new();
    let mut omitted_all = Vec::new();
    let mut used: HashSet<String> = HashSet::new();
    for sid in &order {
        let cv = &convs[sid];
        let f = build_conversation(cv, &sidechain, &findings_by_ref)?;
        omitted_all.extend(f.omitted.iter().cloned());
        if f.manifest.events.is_empty() {
            continue;
        }
        let mut f = f;
        f.name = unique_name(
            &mut used,
            &format!("session-{}", safe_file_name(sid, "unattributed")),
            ".rsmf",
        );
        out.push(f);
    }
    Ok((out, omitted_all))
}

/// Go-named alias for [`build_rsmf`].
#[allow(non_snake_case)]
pub fn BuildRSMF(
    c: &Case,
    opts: RsmfOptions,
) -> Result<(Vec<RsmfFile>, Vec<RsmfOmission>), ReportError> {
    build_rsmf(c, opts)
}

/// Build the RSMF files into `dir`, validating every one before returning.
pub fn write_rsmf(
    c: &Case,
    dir: &Path,
    opts: RsmfOptions,
) -> Result<(Vec<RsmfFile>, Vec<RsmfOmission>), ReportError> {
    let (files, omitted) = build_rsmf(c, opts)?;
    fs::create_dir_all(dir)?;
    for f in &files {
        let probs = validate_rsmf(&f.data);
        if !probs.is_empty() {
            return Err(ReportError::msg(format!(
                "rsmf {} failed validation: {}",
                f.name,
                probs.join("; ")
            )));
        }
        write_file(&dir.join(&f.name), &f.data)?;
    }
    Ok((files, omitted))
}

/// Go-named alias for [`write_rsmf`].
#[allow(non_snake_case)]
pub fn WriteRSMF(
    c: &Case,
    dir: &Path,
    opts: RsmfOptions,
) -> Result<(Vec<RsmfFile>, Vec<RsmfOmission>), ReportError> {
    write_rsmf(c, dir, opts)
}

fn build_conversation(
    cv: &RsmfConv,
    sidechain: &HashSet<String>,
    findings: &HashMap<String, Vec<String>>,
) -> Result<RsmfFile, ReportError> {
    let conv_id = if cv.session.is_empty() {
        "session:unattributed".to_string()
    } else {
        format!("session:{}", cv.session)
    };
    let product_name = product_display(&cv.product);
    let mut f = RsmfFile {
        conversation: conv_id.clone(),
        session_id: cv.session.clone(),
        ..Default::default()
    };
    let mut manifest = RsmfManifest {
        version: RSMF_VERSION.to_string(),
        ..Default::default()
    };
    let mut parts: BTreeMap<String, RsmfParticipant> = BTreeMap::new();
    let mut part_order: Vec<String> = Vec::new();
    let add_part = |p: RsmfParticipant,
                    parts: &mut BTreeMap<String, RsmfParticipant>,
                    order: &mut Vec<String>| {
        if !parts.contains_key(&p.id) {
            parts.insert(p.id.clone(), p.clone());
            order.push(p.id.clone());
        }
        p.id
    };
    let agent_part = |id: &str, product: &str| -> RsmfParticipant {
        let name = product_display(product);
        let short = short_agent(id);
        let role = if sidechain.contains(id) || (!id.is_empty() && !id.starts_with("main:")) {
            "subagent"
        } else {
            "agent"
        };
        let (disp, pid) = if id.is_empty() {
            (
                format!("{name} agent (id not recorded)"),
                format!("unknown:{}", cv.session),
            )
        } else {
            (format!("{name} {role} {short}"), format!("agent:{id}"))
        };
        RsmfParticipant {
            id: pid,
            display: disp,
            custom: customs(&[
                ("agentdfir_actor", role),
                ("agentdfir_agent_id", id),
                ("agentdfir_product", product),
            ]),
            ..Default::default()
        }
    };
    let mut call_event: HashMap<String, String> = HashMap::new();
    let mut attach: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut humans: Vec<String> = Vec::new();
    let mut min_ts: Option<(i64, u32)> = None;
    let mut max_ts: Option<(i64, u32)> = None;
    for e in &cv.events {
        let Some((secs, nanos)) = e.timestamp.as_deref().and_then(parse_event_time) else {
            let reason = if e.timestamp.as_deref().unwrap_or("").is_empty() {
                "no timestamp recorded"
            } else {
                "unparseable timestamp"
            };
            f.omitted.push(RsmfOmission {
                event_id: e.event_id.clone(),
                artifact_id: e.source_artifact.clone(),
                logical_path: e.source_logical_path.clone().unwrap_or_default(),
                line: e.source_line,
                reason: reason.to_string(),
            });
            continue;
        };
        if min_ts.is_none_or(|m| (secs, nanos) < m) {
            min_ts = Some((secs, nanos));
        }
        if max_ts.is_none_or(|m| (secs, nanos) > m) {
            max_ts = Some((secs, nanos));
        }
        let mut ev = RsmfEvent {
            id: e.event_id.clone(),
            type_: "message".to_string(),
            conversation: conv_id.clone(),
            timestamp: rsmf_time(secs, nanos),
            ..Default::default()
        };
        match e.actor_type.as_deref().unwrap_or("") {
            schema::ACTOR_HUMAN => {
                let user = e.user.clone().unwrap_or_default();
                let mut p = RsmfParticipant {
                    id: format!("human:{user}"),
                    display: format!("User {user}"),
                    account_id: user.clone(),
                    custom: customs(&[("agentdfir_actor", "human")]),
                    ..Default::default()
                };
                if user.is_empty() {
                    p.id = "human:unknown".to_string();
                    p.display = "User (account not recorded)".to_string();
                }
                if !parts.contains_key(&p.id) {
                    humans.push(p.display.clone());
                }
                ev.participant = add_part(p, &mut parts, &mut part_order);
            }
            schema::ACTOR_MODEL | schema::ACTOR_AGENT => {
                ev.participant = add_part(
                    agent_part(
                        e.agent_id.as_deref().unwrap_or(""),
                        e.product.as_deref().unwrap_or(""),
                    ),
                    &mut parts,
                    &mut part_order,
                );
            }
            _ => {
                ev.participant = add_part(
                    RsmfParticipant {
                        id: "system:agentdfir".to_string(),
                        display: "AgentDFIR (parser notice)".to_string(),
                        custom: customs(&[("agentdfir_actor", "system")]),
                        ..Default::default()
                    },
                    &mut parts,
                    &mut part_order,
                );
            }
        }
        let mut body = e.summary.clone().unwrap_or_default();
        match e.event_type.as_str() {
            schema::EVENT_TOOL_CALL => {
                let name = if !e.mcp_server.as_deref().unwrap_or("").is_empty() {
                    format!(
                        "{}/{}",
                        e.mcp_server.as_deref().unwrap_or(""),
                        e.mcp_tool.as_deref().unwrap_or("")
                    )
                } else {
                    e.tool.clone().unwrap_or_default()
                };
                let mut detail = e.full_command().to_string();
                if detail.is_empty() {
                    detail = first_non_empty(&[
                        e.summary.as_deref().unwrap_or(""),
                        e.file.as_deref().unwrap_or(""),
                    ])
                    .to_string();
                }
                if detail.len() > RSMF_BODY_MAX {
                    let aid = format!("att-{}-command", e.event_id);
                    attach.insert(aid.clone(), detail.as_bytes().to_vec());
                    ev.attachments.push(RsmfAttachment {
                        id: aid.clone(),
                        display: format!("command-{}.txt", e.event_id),
                        size: detail.len() as i64,
                    });
                    detail = format!(
                        "{}… [full text in attachment {aid}]",
                        trunc_utf8(&detail, RSMF_BODY_MAX)
                    );
                }
                body = format!("Tool call {name}: {detail}");
                if let Some(tcid) = &e.tool_call_id {
                    if !tcid.is_empty() {
                        call_event.insert(tcid.clone(), e.event_id.clone());
                    }
                }
            }
            schema::EVENT_TOOL_RESULT => {
                body = "Tool result".to_string();
                if let Some(r) = &e.result {
                    if !r.is_empty() {
                        body.push_str(&format!(" ({r})"));
                    }
                }
                body.push_str(": ");
                body.push_str(e.summary.as_deref().unwrap_or(""));
                if let Some(tcid) = &e.tool_call_id {
                    if !tcid.is_empty() {
                        if let Some(p) = call_event.get(tcid) {
                            ev.parent = p.clone();
                        }
                    }
                }
            }
            schema::EVENT_AGENT_SPAWN => {
                if let Some(tid) = &e.task_id {
                    if !tid.is_empty() {
                        ev.type_ = "join".to_string();
                        ev.participant = add_part(
                            agent_part(tid, e.product.as_deref().unwrap_or("")),
                            &mut parts,
                            &mut part_order,
                        );
                    }
                }
            }
            schema::EVENT_TRACE_GAP => {
                ev.type_ = "disclaimer".to_string();
                body = format!(
                    "Transcript gap: {}",
                    first_non_empty(&[
                        e.summary.as_deref().unwrap_or(""),
                        e.result.as_deref().unwrap_or(""),
                        "unreadable region",
                    ])
                );
            }
            schema::EVENT_SESSION_META => {
                ev.type_ = "disclaimer".to_string();
            }
            schema::EVENT_HUMAN_PROMPT
            | schema::EVENT_MODEL_RESPONSE
            | schema::EVENT_AGENT_MESSAGE => {}
            _ => {
                ev.type_ = "unknown".to_string();
            }
        }
        ev.body = body;
        ev.custom = event_custom(e, findings);
        manifest.events.push(ev);
        f.trace.push(RsmfTrace {
            event_id: e.event_id.clone(),
            artifact_id: e.source_artifact.clone(),
            logical_path: e.source_logical_path.clone().unwrap_or_default(),
            line: e.source_line,
            offset: e.source_offset,
        });
    }
    for id in &part_order {
        if let Some(p) = parts.get(id) {
            manifest.participants.push(p.clone());
        }
    }
    let mut conv = RsmfConversation {
        id: conv_id.clone(),
        display: format!("{product_name} session {}", short_agent(&cv.session)),
        platform: product_name.clone(),
        type_: "direct".to_string(),
        participants: part_order.clone(),
        custom: customs(&[
            ("agentdfir_session_id", &cv.session),
            ("agentdfir_product", &cv.product),
        ]),
        ..Default::default()
    };
    if cv.session.is_empty() {
        conv.display = format!("{product_name} events without a session id");
    }
    if part_order.len() > 2 {
        conv.type_ = "channel".to_string();
    }
    if humans.len() == 1 {
        conv.custodian = humans[0].clone();
    }
    manifest.conversations.push(conv.clone());
    f.manifest = manifest;
    let (begin, end) = match (min_ts, max_ts) {
        (Some(b), Some(e)) => (b, e),
        _ => ((0, 0), (0, 0)),
    };
    f.data = render_rsmf(&f.manifest, &conv, &attach, begin, end)?;
    Ok(f)
}

fn trunc_utf8(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut end = n;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn header_text(s: &str) -> String {
    let s = sanitize::terminal(s);
    let s: String = s
        .chars()
        .filter(|r| (*r as u32) >= 0x20 && *r != '\u{7f}')
        .collect();
    let s = trunc_utf8(&s, 200);
    if s.chars()
        .all(|r| (0x20..=0x7e).contains(&(r as u32)) && !"= ?".contains(r))
    {
        return s;
    }
    // RFC 2047 Q-encoding.
    let mut out = String::from("=?utf-8?q?");
    for b in s.bytes() {
        match b {
            b' ' => out.push('_'),
            b'=' | b'?' | b'_' => out.push_str(&format!("={b:02X}")),
            0x21..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("={b:02X}")),
        }
    }
    out.push_str("?=");
    out
}

fn qp_encode(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut col = 0usize;
    for &b in data {
        if b == b'\n' {
            out.extend_from_slice(b"\r\n");
            col = 0;
        } else if b == b'\r' {
            // CRLF handled by \n branch; lone \r becomes =0D.
            out.extend_from_slice(b"=0D");
            col += 3;
        } else if (0x20..=0x7e).contains(&b) && b != b'=' {
            out.push(b);
            col += 1;
        } else {
            out.extend_from_slice(format!("={b:02X}").as_bytes());
            col += 3;
        }
        if col >= 75 {
            out.extend_from_slice(b"=\r\n");
            col = 0;
        }
    }
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn zip_store(entries: &[(String, Vec<u8>)], mod_time: (u16, u16, u16, u16, u16, u16)) -> Vec<u8> {
    // DOS date/time from (year, month, day, hour, min, sec).
    let (y, mo, d, hh, mm, ss) = mod_time;
    let dos_time: u16 = (hh << 11) | (mm << 5) | (ss / 2);
    let dos_date: u16 = (((y - 1980) << 9) | (mo << 5)) | d;
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        out.extend_from_slice(&0x04034b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&dos_time.to_le_bytes());
        central.extend_from_slice(&dos_date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x06054b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn render_rsmf(
    m: &RsmfManifest,
    conv: &RsmfConversation,
    attach: &BTreeMap<String, Vec<u8>>,
    begin: (i64, u32),
    end: (i64, u32),
) -> Result<Vec<u8>, ReportError> {
    let man = serde_json::to_string_pretty(m)?;
    let mut entries: Vec<(String, Vec<u8>)> = vec![(
        "rsmf_manifest.json".to_string(),
        format!("{man}\n").into_bytes(),
    )];
    for (id, data) in attach {
        entries.push((id.clone(), data.clone()));
    }
    let (ey, emo, ed, eh, emi, es) = epoch_parts(end.0);
    let mod_time = (
        ey as u16, emo as u16, ed as u16, eh as u16, emi as u16, es as u16,
    );
    let zb = zip_store(&entries, mod_time);
    let mut tb = String::new();
    tb.push_str(&format!("{}\r\n", sanitize::terminal(&conv.display)));
    tb.push_str(&format!(
        "Exported by AgentDFIR {VERSION} in RSMF {RSMF_VERSION}. Evidence strength per event: ASKED / CLAIMED / RECORDED / PARTLY CONFIRMED / CONFIRMED / DISPROVED / UNKNOWN. Model text (CLAIMED) is not proof that anything ran.\r\n"
    ));
    tb.push_str("Each event's source artifact and line are in rsmf_manifest.json (custom fields source_artifact_id, source_line).\r\n\r\n");
    let disp: HashMap<&str, &str> = m
        .participants
        .iter()
        .map(|p| (p.id.as_str(), p.display.as_str()))
        .collect();
    for ev in &m.events {
        let who = disp
            .get(ev.participant.as_str())
            .copied()
            .unwrap_or("notice");
        let state = ev
            .custom
            .iter()
            .find(|c| c.name == "evidence_state")
            .map(|c| c.value.as_str())
            .unwrap_or("");
        let body = sanitize::terminal(&ev.body).replace('\n', "\r\n    ");
        tb.push_str(&format!(
            "[{}] {} ({}, {}): {}\r\n",
            ev.timestamp, who, ev.type_, state, body
        ));
    }
    let qp = qp_encode(tb.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(&qp);
    hasher.update(&zb);
    let sum = format!("{:x}", hasher.finalize());
    let boundary = format!("=_rsmf_{}", &sum[..32]);
    let mut out = String::new();
    let h = |out: &mut String, k: &str, v: &str| {
        out.push_str(&format!("{k}: {v}\r\n"));
    };
    h(&mut out, "From", "AgentDFIR <rsmf@agentdfir.invalid>");
    h(&mut out, "Subject", &header_text(&conv.display));
    h(&mut out, "Date", &format_rfc1123z(end.0));
    h(
        &mut out,
        "Message-ID",
        &format!("<{}@agentdfir.invalid>", &sum[..40]),
    );
    h(&mut out, "MIME-Version", "1.0");
    h(&mut out, "X-RSMF-Version", RSMF_VERSION);
    h(
        &mut out,
        "X-RSMF-Generator",
        &format!("AgentDFIR {VERSION}"),
    );
    h(&mut out, "X-RSMF-Application", &header_text(&conv.platform));
    h(&mut out, "X-RSMF-BeginDate", &rsmf_time(begin.0, begin.1));
    h(&mut out, "X-RSMF-EndDate", &rsmf_time(end.0, end.1));
    h(&mut out, "X-RSMF-EventCount", &m.events.len().to_string());
    h(
        &mut out,
        "X-RSMF-AttachmentCount",
        &attach.len().to_string(),
    );
    if !conv.custodian.is_empty() {
        h(&mut out, "X-RSMF-Custodian", &header_text(&conv.custodian));
    }
    if !m.participants.is_empty() {
        let pd: Vec<String> = m
            .participants
            .iter()
            .map(|p| header_text(&p.display))
            .collect();
        h(&mut out, "X-RSMF-Participants", &pd.join(";\r\n "));
    }
    h(
        &mut out,
        "Content-Type",
        &format!("multipart/mixed; boundary=\"{boundary}\""),
    );
    out.push_str("\r\nThis is a multi-part message in RSMF format.\r\n");
    out.push_str(&format!("--{boundary}\r\n"));
    out.push_str("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n");
    out.push_str(&String::from_utf8_lossy(&qp));
    out.push_str(&format!("\r\n--{boundary}\r\n"));
    out.push_str("Content-Type: application/zip; name=\"rsmf.zip\"\r\nContent-Disposition: attachment; filename=\"rsmf.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n");
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &zb);
    let mut rest = b64.as_str();
    while rest.len() > 76 {
        out.push_str(&format!("{}\r\n", &rest[..76]));
        rest = &rest[76..];
    }
    if !rest.is_empty() {
        out.push_str(&format!("{rest}\r\n"));
    }
    out.push_str(&format!("--{boundary}--\r\n"));
    Ok(out.into_bytes())
}

// ---------------------------------------------------------------------------
// RSMF validation
// ---------------------------------------------------------------------------

const MAX_RSMF_BYTES: usize = 512 << 20;
const MAX_RSMF_ZIP_BYTES: usize = 512 << 20;
const MAX_RSMF_ENTRIES: usize = 100_000;
const MAX_MANIFEST_BYTES: usize = 256 << 20;
const MAX_RSMF_PROBLEMS: usize = 200;

const RSMF_EVENT_TYPES: &[&str] = &[
    "message",
    "disclaimer",
    "join",
    "leave",
    "history",
    "unknown",
    "call",
];

fn cap_problems(mut p: Vec<String>) -> Vec<String> {
    if p.len() > MAX_RSMF_PROBLEMS {
        let n = p.len() - MAX_RSMF_PROBLEMS;
        p.truncate(MAX_RSMF_PROBLEMS);
        p.push(format!("… and {n} more problem(s)"));
    }
    p
}

fn check_custom(cs: &[RsmfCustom], where_: &str, probs: &mut Vec<String>) {
    for c in cs {
        if c.name.trim().is_empty() {
            probs.push(format!("{where_}: custom field without a name"));
        }
    }
}

/// Validate a manifest against the rules this writer implements.
pub fn validate_rsmf_manifest(
    m: &RsmfManifest,
    files: Option<&HashMap<String, i64>>,
) -> Vec<String> {
    let mut probs = Vec::new();
    if m.version != RSMF_VERSION {
        probs.push(format!(
            "manifest version {:?}, want {RSMF_VERSION}",
            m.version
        ));
    }
    let mut parts: HashSet<&str> = HashSet::new();
    for (i, p) in m.participants.iter().enumerate() {
        if p.id.is_empty() {
            probs.push(format!("participants[{i}]: missing id"));
        } else if !parts.insert(p.id.as_str()) {
            probs.push(format!("participants[{i}]: duplicate id {:?}", p.id));
        }
        if p.display.trim().is_empty() {
            probs.push(format!("participant {:?}: missing display", p.id));
        }
        check_custom(&p.custom, &format!("participant {}", p.id), &mut probs);
    }
    let mut convs: HashSet<&str> = HashSet::new();
    if m.conversations.is_empty() {
        probs.push("no conversations".to_string());
    }
    for (i, c) in m.conversations.iter().enumerate() {
        if c.id.is_empty() {
            probs.push(format!("conversations[{i}]: missing id"));
        } else if !convs.insert(c.id.as_str()) {
            probs.push(format!("conversations[{i}]: duplicate id {:?}", c.id));
        }
        if c.display.trim().is_empty() {
            probs.push(format!("conversation {:?}: missing display", c.id));
        }
        if !c.type_.is_empty() && c.type_ != "direct" && c.type_ != "channel" {
            probs.push(format!(
                "conversation {:?}: type {:?} is not direct or channel",
                c.id, c.type_
            ));
        }
        for pid in &c.participants {
            if !parts.contains(pid.as_str()) {
                probs.push(format!(
                    "conversation {:?}: participant {:?} is not in participants",
                    c.id, pid
                ));
            }
        }
        check_custom(&c.custom, &format!("conversation {}", c.id), &mut probs);
    }
    let mut events: HashSet<&str> = HashSet::new();
    for e in &m.events {
        if !e.id.is_empty() && !events.insert(e.id.as_str()) {
            probs.push(format!("duplicate event id {:?}", e.id));
        }
    }
    let mut atts: HashSet<&str> = HashSet::new();
    for (i, e) in m.events.iter().enumerate() {
        let where_ = format!("events[{i}] {:?}", e.id);
        if e.id.is_empty() {
            probs.push(format!("events[{i}]: missing id"));
        }
        if !RSMF_EVENT_TYPES.contains(&e.type_.as_str()) {
            probs.push(format!("{where_}: unknown type {:?}", e.type_));
        }
        if !convs.contains(e.conversation.as_str()) {
            probs.push(format!(
                "{where_}: conversation {:?} is not in conversations",
                e.conversation
            ));
        }
        match e.participant.as_str() {
            "" if matches!(e.type_.as_str(), "message" | "join" | "leave") => {
                probs.push(format!("{where_}: {} event without a participant", e.type_));
            }
            "" => {}
            pid if !parts.contains(pid) => {
                probs.push(format!(
                    "{where_}: participant {pid:?} is not in participants"
                ));
            }
            _ => {}
        }
        match parse_event_time(&e.timestamp) {
            Some((secs, _)) => {
                // Must be UTC: the writer always emits Z.
                if !e.timestamp.ends_with('Z') {
                    probs.push(format!("{where_}: timestamp {:?} is not UTC", e.timestamp));
                }
                let _ = secs;
            }
            None => {
                probs.push(format!(
                    "{where_}: timestamp {:?} is not ISO-8601",
                    e.timestamp
                ));
            }
        }
        if !e.parent.is_empty() && (!events.contains(e.parent.as_str()) || e.parent == e.id) {
            probs.push(format!(
                "{where_}: parent {:?} is not another event",
                e.parent
            ));
        }
        for a in &e.attachments {
            if a.id.is_empty() {
                probs.push(format!("{where_}: attachment without id"));
                continue;
            }
            if !atts.insert(a.id.as_str()) {
                probs.push(format!("{where_}: duplicate attachment id {:?}", a.id));
            }
            if a.display.trim().is_empty() {
                probs.push(format!("{where_}: attachment {:?} without display", a.id));
            }
            if let Some(files) = files {
                match files.get(&a.id) {
                    None => probs.push(format!(
                        "{where_}: attachment {:?} missing from rsmf.zip",
                        a.id
                    )),
                    Some(sz) if *sz != a.size => probs.push(format!(
                        "{where_}: attachment {:?} size {}, archive has {}",
                        a.id, a.size, sz
                    )),
                    _ => {}
                }
            }
        }
        check_custom(&e.custom, &where_, &mut probs);
    }
    cap_problems(probs)
}

/// Go-named alias for [`validate_rsmf_manifest`].
#[allow(non_snake_case)]
pub fn ValidateRSMFManifest(m: &RsmfManifest, files: Option<&HashMap<String, i64>>) -> Vec<String> {
    validate_rsmf_manifest(m, files)
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

#[allow(clippy::type_complexity)]
fn read_zip(data: &[u8]) -> Result<(Option<RsmfManifest>, HashMap<String, i64>), Vec<String>> {
    // Find EOCD.
    let mut eocd: Option<usize> = None;
    if data.len() >= 22 {
        for i in (data.len().saturating_sub(22 + 65535)..=data.len().saturating_sub(22)).rev() {
            if data.get(i..i + 4) == Some(&0x06054b50u32.to_le_bytes()) {
                eocd = Some(i);
                break;
            }
        }
    }
    let Some(eocd) = eocd else {
        return Err(vec!["rsmf.zip is not a zip archive".to_string()]);
    };
    let total = read_u16(data, eocd + 10).unwrap_or(0) as usize;
    let cd_offset = read_u32(data, eocd + 16).unwrap_or(0) as usize;
    if total > MAX_RSMF_ENTRIES {
        return Err(vec!["rsmf.zip has too many entries".to_string()]);
    }
    let mut files: HashMap<String, i64> = HashMap::new();
    let mut man: Option<RsmfManifest> = None;
    let mut probs: Vec<String> = Vec::new();
    let mut off = cd_offset;
    for _ in 0..total {
        if data.get(off..off + 4) != Some(&0x02014b50u32.to_le_bytes()) {
            break;
        }
        let method = read_u16(data, off + 10).unwrap_or(0);
        let comp_size = read_u32(data, off + 20).unwrap_or(0) as usize;
        let uncomp_size = read_u32(data, off + 24).unwrap_or(0) as i64;
        let name_len = read_u16(data, off + 28).unwrap_or(0) as usize;
        let extra_len = read_u16(data, off + 30).unwrap_or(0) as usize;
        let comment_len = read_u16(data, off + 32).unwrap_or(0) as usize;
        let local_off = read_u32(data, off + 42).unwrap_or(0) as usize;
        let name = String::from_utf8_lossy(&data[off + 46..off + 46 + name_len]).into_owned();
        off += 46 + name_len + extra_len + comment_len;
        if files.contains_key(&name) || (name == "rsmf_manifest.json" && man.is_some()) {
            probs.push(format!("duplicate zip entry {name:?}"));
            continue;
        }
        if name != "rsmf_manifest.json" {
            files.insert(name, uncomp_size);
            continue;
        }
        // Parse local header to find data start.
        if data.get(local_off..local_off + 4) != Some(&0x04034b50u32.to_le_bytes()) {
            probs.push("rsmf_manifest.json unreadable".to_string());
            continue;
        }
        let ln = read_u16(data, local_off + 26).unwrap_or(0) as usize;
        let le = read_u16(data, local_off + 28).unwrap_or(0) as usize;
        let start = local_off + 30 + ln + le;
        let raw = &data[start..start + comp_size.min(data.len().saturating_sub(start))];
        let decoded: Vec<u8> = match method {
            0 => raw.to_vec(),
            8 => {
                use std::io::Read;
                let mut dec = flate2::read::DeflateDecoder::new(raw);
                let mut buf = Vec::new();
                if dec.read_to_end(&mut buf).is_err() || buf.len() > MAX_MANIFEST_BYTES {
                    probs.push("rsmf_manifest.json unreadable or too large".to_string());
                    continue;
                }
                buf
            }
            _ => {
                probs.push("rsmf_manifest.json unreadable".to_string());
                continue;
            }
        };
        if decoded.len() > MAX_MANIFEST_BYTES {
            probs.push("rsmf_manifest.json unreadable or too large".to_string());
            continue;
        }
        match serde_json::from_slice::<RsmfManifest>(&decoded) {
            Ok(m) => man = Some(m),
            Err(e) => probs.push(format!("rsmf_manifest.json is not valid JSON: {e}")),
        }
    }
    if man.is_none() && probs.is_empty() {
        probs.push("rsmf.zip has no rsmf_manifest.json".to_string());
    }
    Ok((man, files))
}

/// Validate one `.rsmf` message. Returns human-readable problems; none
/// means valid.
#[allow(clippy::while_let_loop)]
pub fn validate_rsmf(data: &[u8]) -> Vec<String> {
    let mut probs: Vec<String> = Vec::new();
    if data.len() > MAX_RSMF_BYTES {
        return vec!["file larger than validator bound".to_string()];
    }
    let text = String::from_utf8_lossy(data);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return vec!["not an RFC 5322 message".to_string()];
    };
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let hv = |k: &str| {
        headers
            .get(&k.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default()
    };
    if hv("x-rsmf-version") != RSMF_VERSION {
        probs.push(format!(
            "X-RSMF-Version is {:?}, want {RSMF_VERSION}",
            hv("x-rsmf-version")
        ));
    }
    for k in [
        "X-RSMF-Generator",
        "X-RSMF-BeginDate",
        "X-RSMF-EndDate",
        "X-RSMF-EventCount",
        "From",
        "Date",
    ] {
        if hv(k).trim().is_empty() {
            probs.push(format!("missing header {k}"));
        }
    }
    let ct = hv("Content-Type");
    let (mt, ct_params) = parse_media_type(&ct);
    let boundary = ct_params.get("boundary").cloned().unwrap_or_default();
    if mt != "multipart/mixed" || boundary.is_empty() {
        probs.push("Content-Type must be multipart/mixed with a boundary".to_string());
        return probs;
    }
    let mut zip_data: Option<Vec<u8>> = None;
    let mut saw_text = false;
    let mut parts: Vec<&str> = Vec::new();
    let mut rest = body;
    loop {
        let Some(idx) = rest.find(&format!("--{boundary}")) else {
            break;
        };
        let after = &rest[idx + boundary.len() + 2..];
        if after.starts_with("--") {
            break;
        }
        let Some(end) = after.find(&format!("\r\n--{boundary}")) else {
            parts.push(after);
            break;
        };
        parts.push(&after[..end]);
        rest = &after[end + 2..];
        if parts.len() > 64 {
            probs.push("too many MIME parts".to_string());
            break;
        }
    }
    for part in parts {
        let Some((ph, pb)) = part.split_once("\r\n\r\n") else {
            continue;
        };
        let mut ph_map: HashMap<String, String> = HashMap::new();
        for line in ph.lines() {
            if let Some((k, v)) = line.split_once(':') {
                ph_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let (pt, _) =
            parse_media_type(ph_map.get("content-type").map(String::as_str).unwrap_or(""));
        let (_, dp) = parse_media_type(
            ph_map
                .get("content-disposition")
                .map(String::as_str)
                .unwrap_or(""),
        );
        if pt == "text/plain" && !dp.contains_key("filename") {
            saw_text = true;
        }
        if dp.get("filename").map(String::as_str) == Some("rsmf.zip") {
            if zip_data.is_some() {
                probs.push("more than one rsmf.zip attachment".to_string());
                continue;
            }
            let decoded = if ph_map
                .get("content-transfer-encoding")
                .map(String::as_str)
                .is_some_and(|v| v.eq_ignore_ascii_case("base64"))
            {
                let cleaned: String = pb.chars().filter(|c| !c.is_whitespace()).collect();
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, cleaned).ok()
            } else {
                Some(pb.as_bytes().to_vec())
            };
            match decoded {
                Some(z) if z.len() <= MAX_RSMF_ZIP_BYTES => zip_data = Some(z),
                Some(_) => {
                    probs.push("rsmf.zip larger than validator bound".to_string());
                    zip_data = None;
                }
                None => {
                    probs.push("rsmf.zip attachment unreadable".to_string());
                    zip_data = None;
                }
            }
        }
    }
    if !saw_text {
        probs.push("no text/plain body part".to_string());
    }
    let Some(zip_data) = zip_data else {
        probs.push("no rsmf.zip attachment".to_string());
        return probs;
    };
    let (man, files, zprobs) = match read_zip(&zip_data) {
        Ok((m, f)) => (m, f, Vec::new()),
        Err(p) => (None, HashMap::new(), p),
    };
    probs.extend(zprobs);
    let Some(man) = man else {
        return probs;
    };
    probs.extend(validate_rsmf_manifest(&man, Some(&files)));
    if let Ok(n) = hv("X-RSMF-EventCount").parse::<usize>() {
        if n != man.events.len() {
            probs.push(format!(
                "X-RSMF-EventCount {:?} does not match {} manifest events",
                hv("X-RSMF-EventCount"),
                man.events.len()
            ));
        }
    } else {
        probs.push(format!(
            "X-RSMF-EventCount {:?} does not match {} manifest events",
            hv("X-RSMF-EventCount"),
            man.events.len()
        ));
    }
    if let Ok(n) = hv("X-RSMF-AttachmentCount").parse::<usize>() {
        let natt: usize = man.events.iter().map(|e| e.attachments.len()).sum();
        if n != natt {
            probs.push(format!(
                "X-RSMF-AttachmentCount {:?} does not match {natt} manifest attachments",
                hv("X-RSMF-AttachmentCount")
            ));
        }
    }
    let mut lo: Option<(i64, u32)> = None;
    let mut hi: Option<(i64, u32)> = None;
    for e in &man.events {
        if let Some(t) = parse_event_time(&e.timestamp) {
            if lo.is_none_or(|m| t < m) {
                lo = Some(t);
            }
            if hi.is_none_or(|m| t > m) {
                hi = Some(t);
            }
        }
    }
    if let (Some(lo), Some(hi)) = (lo, hi) {
        if parse_event_time(&hv("X-RSMF-BeginDate")) != Some(lo) {
            probs.push(format!(
                "X-RSMF-BeginDate {:?} is not the earliest event time {}",
                hv("X-RSMF-BeginDate"),
                rsmf_time(lo.0, lo.1)
            ));
        }
        if parse_event_time(&hv("X-RSMF-EndDate")) != Some(hi) {
            probs.push(format!(
                "X-RSMF-EndDate {:?} is not the latest event time {}",
                hv("X-RSMF-EndDate"),
                rsmf_time(hi.0, hi.1)
            ));
        }
    }
    cap_problems(probs)
}

/// Go-named alias for [`validate_rsmf`].
#[allow(non_snake_case)]
pub fn ValidateRSMF(data: &[u8]) -> Vec<String> {
    validate_rsmf(data)
}

fn parse_media_type(v: &str) -> (String, HashMap<String, String>) {
    let mut params: HashMap<String, String> = HashMap::new();
    let mut parts = v.split(';');
    let mt = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    for p in parts {
        if let Some((k, val)) = p.split_once('=') {
            let val = val.trim().trim_matches('"').to_string();
            params.insert(k.trim().to_ascii_lowercase(), val);
        }
    }
    (mt, params)
}

// ---------------------------------------------------------------------------
// Pre-existing detect-based render API
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Json,
    Csv,
    Stix,
    Ocsf,
    Sarif,
    Html,
}

impl ReportFormat {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "csv" => Some(Self::Csv),
            "stix" => Some(Self::Stix),
            "ocsf" => Some(Self::Ocsf),
            "sarif" => Some(Self::Sarif),
            "html" => Some(Self::Html),
            _ => None,
        }
    }
}

pub fn render(findings: &[DetectFinding], format: ReportFormat) -> Result<String, ReportError> {
    match format {
        ReportFormat::Json => Ok(serde_json::to_string_pretty(findings)?),
        ReportFormat::Csv => Ok(render_csv(findings)),
        ReportFormat::Stix => Ok(render_stix(findings)?),
        ReportFormat::Ocsf => Ok(render_ocsf(findings)?),
        ReportFormat::Sarif => Ok(render_sarif(findings)?),
        ReportFormat::Html => Ok(render_html(findings)),
    }
}

fn render_csv(findings: &[DetectFinding]) -> String {
    let mut out = String::from("rule_id,title,severity,event_ids,mitre_atlas,mitre_attack\n");
    for finding in findings {
        out.push_str(&format!(
            "{},{},{},{},{},{}\n",
            csv_escape(&finding.rule_id),
            csv_escape(&finding.title),
            severity_name(finding.severity),
            csv_escape(&finding.event_ids.join(";")),
            csv_escape(finding.mitre_atlas.as_deref().unwrap_or("")),
            csv_escape(finding.mitre_attack.as_deref().unwrap_or("")),
        ));
    }
    out
}

fn render_stix(findings: &[DetectFinding]) -> Result<String, ReportError> {
    let objects: Vec<Value> = findings
        .iter()
        .map(|finding| {
            json!({
                "type": "indicator",
                "id": format!("indicator--{}", finding.rule_id),
                "name": finding.title,
                "labels": ["agentdfir", severity_name(finding.severity)],
                "external_references": [
                    { "source_name": "agentdfir", "external_id": finding.rule_id }
                ],
                "created": "1970-01-01T00:00:00Z",
                "modified": "1970-01-01T00:00:00Z",
            })
        })
        .collect();
    Ok(serde_json::to_string_pretty(&json!({
        "type": "bundle",
        "id": "bundle--agentdfir",
        "objects": objects,
    }))?)
}

fn render_ocsf(findings: &[DetectFinding]) -> Result<String, ReportError> {
    let events: Vec<Value> = findings
        .iter()
        .map(|finding| {
            json!({
                "class_uid": 2001,
                "category_uid": 2,
                "type_uid": 200100,
                "severity_id": severity_id(finding.severity),
                "activity_id": 1,
                "message": finding.title,
                "metadata": { "product": { "name": "agentdfir" }, "version": "0.1.0" },
                "finding": { "title": finding.title, "uid": finding.rule_id },
                "evidence": finding.event_ids,
            })
        })
        .collect();
    Ok(serde_json::to_string_pretty(&events)?)
}

fn render_sarif(findings: &[DetectFinding]) -> Result<String, ReportError> {
    let rules: Vec<Value> = findings
        .iter()
        .map(|finding| {
            json!({
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": { "text": finding.title },
                "defaultConfiguration": { "level": sarif_level(finding.severity) },
            })
        })
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|finding| {
            json!({
                "ruleId": finding.rule_id,
                "level": sarif_level(finding.severity),
                "message": { "text": finding.title },
                "locations": finding.event_ids.iter().map(|event_id| {
                    json!({ "physicalLocation": { "artifactLocation": { "uri": format!("event:{event_id}") } } })
                }).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(serde_json::to_string_pretty(&json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": { "driver": { "name": "agentdfir", "version": "0.1.0", "rules": rules } },
            "results": results,
        }],
    }))?)
}

fn render_html(findings: &[DetectFinding]) -> String {
    let mut out = String::from(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>AgentDFIR findings</title></head><body><h1>AgentDFIR findings</h1><table><thead><tr><th>Rule</th><th>Title</th><th>Severity</th><th>Events</th></tr></thead><tbody>",
    );
    for finding in findings {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&finding.rule_id),
            html_escape(&finding.title),
            severity_name(finding.severity),
            html_escape(&finding.event_ids.join(", ")),
        ));
    }
    out.push_str("</tbody></table></body></html>");
    out
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn severity_id(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 1,
        Severity::Low => 2,
        Severity::Medium => 3,
        Severity::High => 4,
        Severity::Critical => 5,
    }
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Info | Severity::Low => "note",
        Severity::Medium => "warning",
        Severity::High | Severity::Critical => "error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_detect::Severity as DetectSeverity;

    fn sample_detect() -> Vec<DetectFinding> {
        vec![DetectFinding {
            rule_id: "reverse-shell".into(),
            title: "Reverse shell pattern".into(),
            severity: DetectSeverity::Critical,
            event_ids: vec!["e1".into()],
            mitre_atlas: Some("AML.T0005".into()),
            mitre_attack: Some("T1059.004".into()),
            ..Default::default()
        }]
    }

    fn sample_event() -> schema::Event {
        schema::Event {
            event_id: "e1".into(),
            case_id: "case-1".into(),
            schema_version: "1".into(),
            sequence: 1,
            timestamp: Some("2026-01-02T03:04:05Z".into()),
            actor_type: Some("agent".into()),
            event_type: "tool_call".into(),
            tool: Some("Bash".into()),
            command: Some("curl evil.example".into()),
            summary: Some("ran curl".into()),
            source_artifact: "abc123".into(),
            source_logical_path: Some("transcript.jsonl".into()),
            source_offset: 42,
            source_line: 7,
            corroboration_state: "OBSERVED".into(),
            ..Default::default()
        }
    }

    fn sample_case() -> Case {
        Case {
            manifest: Some(Manifest {
                case_id: "case-1".into(),
                created_utc: "2026-01-02T03:04:05Z".into(),
                collector_name: "agentdfir".into(),
                collector_version: "0.1.0".into(),
                collector_binary_sha256: "deadbeef".into(),
                host: "host1".into(),
                os: "windows".into(),
                arch: "amd64".into(),
                ..Default::default()
            }),
            events: vec![sample_event()],
            findings: vec![schema::Finding {
                rule_id: "reverse-shell".into(),
                severity: "CRITICAL".into(),
                title: "Reverse shell".into(),
                description: "desc".into(),
                session_id: Some("s1".into()),
                agent_id: Some("a1".into()),
                evidence_refs: vec!["transcript.jsonl:7".into()],
                status: "OBSERVED".into(),
                endpoint_corroboration: "none".into(),
                mitre_atlas: Some("AML.T0005".into()),
                mitre_attack: Some("T1059.004".into()),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("agentdfir-report-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn renders_json_csv_and_stix() {
        assert!(render(&sample_detect(), ReportFormat::Json)
            .unwrap()
            .contains("reverse-shell"));
        assert!(render(&sample_detect(), ReportFormat::Csv)
            .unwrap()
            .contains("reverse-shell,Reverse shell pattern,critical"));
        assert!(render(&sample_detect(), ReportFormat::Stix)
            .unwrap()
            .contains("\"type\": \"bundle\""));
    }

    #[test]
    fn write_json_round_trips() {
        let dir = tmp("json");
        let path = dir.join("case.json");
        write_json(&sample_case(), &path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("case-1"));
        assert!(text.ends_with('\n'));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn findings_and_timeline_csv() {
        let dir = tmp("csv");
        write_findings_csv(&sample_case(), &dir.join("findings.csv")).unwrap();
        let f = fs::read_to_string(dir.join("findings.csv")).unwrap();
        assert!(f.starts_with("rule_id,severity,title,session,agent,parent,status,endpoint,evidence,mitre_atlas,mitre_attack\n"));
        assert!(f.contains("reverse-shell,CRITICAL,Reverse shell,s1,a1,,OBSERVED,none,transcript.jsonl:7,AML.T0005,T1059.004"));
        write_timeline_csv(&sample_case(), &dir.join("timeline.csv")).unwrap();
        let t = fs::read_to_string(dir.join("timeline.csv")).unwrap();
        assert!(t.contains("2026-01-02T03:04:05Z,OBSERVED,RECORDED,agent,tool_call,Bash,curl evil.example,ran curl,transcript.jsonl,7,abc123"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn html_is_network_silent_and_escaped() {
        let dir = tmp("html");
        let mut c = sample_case();
        c.events[0].command = Some("<script>alert(1)</script>".into());
        write_html(&c, &dir.join("report.html")).unwrap();
        let h = fs::read_to_string(dir.join("report.html")).unwrap();
        assert!(h.contains("Content-Security-Policy"));
        assert!(h.contains("default-src 'none'"));
        assert!(h.contains("&lt;script&gt;"));
        assert!(!h.contains("<script>alert"));
        assert!(h.contains("Executive Summary"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn timesketch_and_l2t() {
        let dir = tmp("l2t");
        let mut c = sample_case();
        c.events.push(schema::Event {
            event_id: "e2".into(),
            event_type: "session_meta".into(),
            corroboration_state: "UNKNOWN".into(),
            ..Default::default()
        });
        let st = write_timesketch_jsonl(&c, &dir.join("ts.jsonl")).unwrap();
        assert_eq!(st.written, 1);
        assert_eq!(st.undated, 1);
        let line = fs::read_to_string(dir.join("ts.jsonl")).unwrap();
        assert!(line.contains("\"datetime\":\"2026-01-02T03:04:05.000000+00:00\""));
        assert!(line.contains("\"timestamp_desc\":\"Agent Event Time\""));
        let st = write_l2t_csv(&c, &dir.join("l2t.csv")).unwrap();
        assert_eq!(st.written, 2);
        assert_eq!(st.undated, 1);
        let csv = fs::read_to_string(dir.join("l2t.csv")).unwrap();
        assert!(csv.starts_with("date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra\n"));
        assert!(csv.contains("01/02/2026,03:04:05,UTC,...B,AGENTDFIR"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pdf_is_valid_and_reports_replacements() {
        let dir = tmp("pdf");
        let mut c = sample_case();
        c.events[0].summary = Some("café ☃".into());
        let replaced = write_pdf(
            &c,
            &[],
            "VALID",
            &dir.join("report.pdf"),
            PDFOptions::default(),
        )
        .unwrap();
        assert!(replaced >= 1, "non-WinAnsi runes should be counted");
        let data = fs::read(dir.join("report.pdf")).unwrap();
        assert!(data.starts_with(b"%PDF-1.4"));
        assert!(data.windows(5).any(|w| w == b"%%EOF"));
        assert!(String::from_utf8_lossy(&data).contains("AgentDFIR Report"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rsmf_build_write_validate() {
        let dir = tmp("rsmf");
        let (files, omitted) = build_rsmf(&sample_case(), RsmfOptions::default()).unwrap();
        assert_eq!(files.len(), 1);
        assert!(omitted.is_empty());
        assert!(files[0].name.ends_with(".rsmf"));
        assert_eq!(validate_rsmf(&files[0].data), Vec::<String>::new());
        let (written, _) = write_rsmf(&sample_case(), &dir, RsmfOptions::default()).unwrap();
        assert_eq!(written.len(), 1);
        assert!(dir.join(&written[0].name).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rsmf_validate_rejects_garbage_and_bad_manifest() {
        assert!(!validate_rsmf(b"not a message").is_empty());
        let mut m = RsmfManifest {
            version: RSMF_VERSION.into(),
            ..Default::default()
        };
        assert!(!validate_rsmf_manifest(&m, None).is_empty());
        m.version = "9.9".into();
        assert!(validate_rsmf_manifest(&m, None)
            .iter()
            .any(|p| p.contains("version")));
    }

    #[test]
    fn redact_case_masks_secrets_without_mutating_input() {
        let mut c = sample_case();
        c.events[0].command = Some("curl -H 'password: hunter2' https://x".into());
        let out = redact_case(&c, Some(&Redactor::new())).unwrap();
        assert!(out.events[0]
            .command
            .as_deref()
            .unwrap()
            .contains("[REDACTED]"));
        assert!(c.events[0].command.as_deref().unwrap().contains("hunter2"));
        let none = redact_case(&c, None).unwrap();
        assert_eq!(none.events[0].command, c.events[0].command);
    }

    #[test]
    fn read_manifest_and_case_info() {
        let dir = tmp("read");
        fs::write(
            dir.join("manifest.jsonl"),
            "{\"adfir_version\":\"rust-0.1\",\"case_id\":\"case-1\",\"host\":\"h\"}\n{\"artifact_id\":\"a1\",\"logical_path\":\"x.jsonl\",\"status\":\"OK\",\"size\":3}\n",
        )
        .unwrap();
        fs::write(
            dir.join("case.json"),
            "{\"case_id\":\"case-1\",\"operator_os_user\":\"alice\",\"timezone\":\"UTC\",\"utc_offset_seconds\":0}",
        )
        .unwrap();
        let m = read_manifest(&dir).unwrap();
        assert_eq!(m.case_id, "case-1");
        assert_eq!(m.artifacts.len(), 1);
        let ci = read_case_info(&dir).unwrap();
        assert_eq!(ci.operator_os_user, "alice");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn time_formats() {
        assert_eq!(
            format_timesketch(1767315845, 0),
            "2026-01-02T01:04:05.000000+00:00"
        );
        assert_eq!(format_l2t_date(1767315845), "01/02/2026");
        assert_eq!(format_l2t_time(1767315845), "01:04:05");
        assert_eq!(format_pdf_date(1767315845), "D:20260102010405Z");
        assert_eq!(format_rfc1123z(1767315845), "Fri, 02 Jan 2026 01:04:05 GMT");
    }
}
