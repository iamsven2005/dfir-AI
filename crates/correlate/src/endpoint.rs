//! Endpoint correlation: the transcript is witness #1, OS telemetry is
//! witness #2. Each agent tool call is matched against process, file and
//! network records inside a time window; matches raise OBSERVED ->
//! CORROBORATED, misses inside the telemetry's coverage lower it to
//! CONTRADICTED, and agent-lineage activity with no transcript counterpart
//! becomes an UNLOGGED_* finding. Outside coverage nothing changes: absence
//! of evidence is UNKNOWN, never a contradiction.

use crate::coverage::{assess_coverage, build_coverage, source_health};
use crate::{
    add_match, agent_binary_names, append_note, build_lineage, cmp_key, dedupe_lineage, finding,
    is_loopback, is_noise, key_of_record, origin_file, score_event, short_id, time_key, trim_str,
    unknown_attribution, CoverageDecision, Match, RelatedRecord, COVER_HEALTHY, COVER_OUTSIDE,
    COVER_PARTIAL, COVER_UNVERIFIED,
};
use agentdfir_endpoint::{is_context, is_sighting, is_witness_cloud, Record, SourceHealth};
use agentdfir_netdest::is_allowed;
use agentdfir_schema::{
    Event, Finding, STATE_CONTRADICTED, STATE_CORROBORATED, STATE_OBSERVED, STATE_REPORTED,
    STATE_UNKNOWN,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

/// Endpoint correlation options.
#[derive(Clone, Default)]
pub struct EndpointOptions {
    /// Match window around a tool call (default 3s).
    pub window: Duration,
    /// Extra allowlisted network destinations.
    pub known_dests: Vec<String>,
    /// Extra agent process names for lineage.
    pub agent_binaries: Vec<String>,
    /// Collection-health report per source file (from `endpoint::load`).
    pub health: Vec<SourceHealth>,
    /// Reports whether a record reference cites bytes sealed in the case.
    pub sealed: Option<crate::SealedFn>,
}

impl EndpointOptions {
    pub fn resolved_window(&self) -> Duration {
        if self.window.is_zero() {
            Duration::from_secs(3)
        } else {
            self.window
        }
    }
}

/// Summary of an endpoint correlation pass.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EndpointResult {
    #[serde(default)]
    pub records: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coverage_start: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coverage_end: String,
    #[serde(default)]
    pub tool_calls_checked: usize,
    #[serde(default)]
    pub corroborated: usize,
    #[serde(default)]
    pub contradicted: usize,
    #[serde(default)]
    pub outside_coverage: usize,
    #[serde(default)]
    pub agent_processes: usize,
    #[serde(default)]
    pub unlogged: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub script_corroborated: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub image_partial: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub cloud_records: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub cloud_commands_checked: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub cloud_corroborated: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub cloud_refused: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub duplicate_records: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub cloud_bursts: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub cloud_partial: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub witness_records: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub witness_corroborated: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub witness_partial: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub context_records: usize,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub context_kinds: std::collections::BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub context_findings_omitted: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cloud_coverage_start: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cloud_coverage_end: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matches: Vec<Match>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub matches_omitted: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kind_coverage: Vec<crate::KindCoverage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health: Vec<SourceHealth>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub outside_reasons: std::collections::BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<CoverageDecision>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub decisions_omitted: usize,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub window_ms: i64,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

impl EndpointResult {
    fn outside(&mut self, reason: &str) {
        *self.outside_reasons.entry(reason.to_string()).or_default() += 1;
    }

    fn decide(&mut self, ev: &Event, needs: &str, a: crate::Assessment) {
        if self.decisions.len() >= crate::MAX_MATCHES {
            self.decisions_omitted += 1;
            return;
        }
        self.decisions.push(CoverageDecision {
            event_id: ev.event_id.clone(),
            needs: needs.to_string(),
            host: ev.host.clone().unwrap_or_default(),
            coverage: a.coverage,
            reason: a.reason,
            sources: a.sources,
        });
    }
}

/// Correlate events in place against endpoint records; returns the summary
/// and the findings the pass produced.
pub fn endpoint(
    events: &mut [Event],
    records: &[Record],
    opts: EndpointOptions,
) -> (EndpointResult, Vec<Finding>) {
    let window = opts.resolved_window();
    let mut res = EndpointResult {
        window_ms: window.as_millis() as i64,
        ..Default::default()
    };
    let (records, dup) = dedupe_lineage(records);
    res.duplicate_records = dup;
    res.records = records.len();

    // Partition: cloud audit, witness-cloud, sightings, script blocks,
    // process-image, context and host-state records are corroborate-only
    // witnesses; only `host` records can disprove a command.
    let mut host: Vec<Record> = Vec::new();
    let mut cloud: Vec<Record> = Vec::new();
    let mut witness_cloud: Vec<Record> = Vec::new();
    let mut sightings: Vec<Record> = Vec::new();
    let mut script: Vec<Record> = Vec::new();
    let mut image: Vec<Record> = Vec::new();
    let mut ctx: Vec<Record> = Vec::new();
    let mut host_state: Vec<Record> = Vec::new();
    for r in &records {
        match r.kind.as_str() {
            "tcc-db" if r.source == "tcc-db" => host_state.push(r.clone()),
            _ if is_witness_cloud(r) => witness_cloud.push(r.clone()),
            "cloud" => cloud.push(r.clone()),
            _ if is_sighting(r) => sightings.push(r.clone()),
            "script" => script.push(r.clone()),
            "process-image" => image.push(r.clone()),
            "service" | "log-clear" => {}
            _ if is_context(r) => ctx.push(r.clone()),
            _ => host.push(r.clone()),
        }
    }
    res.cloud_records = cloud.len();
    res.witness_records = sightings.len() + witness_cloud.len();
    res.context_records = ctx.len();
    for r in &ctx {
        *res.context_kinds.entry(r.kind.clone()).or_default() += 1;
    }
    let (health_by, health_list) = source_health(&records, &opts.health);
    res.health = health_list;
    let mut listed: Vec<Record> = sightings.clone();
    listed.extend(ctx.iter().cloned());
    res.kind_coverage = build_coverage(&records, &host, &listed, &health_by);

    let mut findings = endpoint_host(events, &host, &opts, &mut res);
    findings.extend(windows_pass(events, &host, &ctx, &opts, &mut res));
    findings.extend(cloud_pass(events, &cloud, &mut res));
    findings.extend(witness_cloud_pass(events, &witness_cloud, &mut res));
    findings.extend(linux_agent_rules(&records, &opts));
    sighting_pass(events, &sightings, &opts, &mut res);
    script_pass(events, &script, &opts, &mut res);
    image_pass(events, &image, &opts, &mut res);
    findings.extend(crate::host_state(events, &host_state));
    grade_matches(&mut res, opts.sealed.as_ref());
    (res, findings)
}

/// Go-named alias for [`endpoint`].
#[allow(non_snake_case)]
pub fn Endpoint(
    events: &mut [Event],
    records: &[Record],
    opts: EndpointOptions,
) -> (EndpointResult, Vec<Finding>) {
    endpoint(events, records, opts)
}

fn grade_matches(res: &mut EndpointResult, sealed: Option<&crate::SealedFn>) {
    for m in &mut res.matches {
        if m.attribution.is_none() {
            m.attribution = Some(unknown_attribution());
        }
        if let Some(sealed) = sealed {
            let sealed = sealed.as_ref();
            m.proof_grade = if sealed(&m.record.ref_) {
                agentdfir_schema::PROOF_CORROBORATED
            } else {
                agentdfir_schema::PROOF_EXTERNAL_UNVERIFIED
            }
            .to_string();
        }
    }
}

fn endpoint_host(
    events: &mut [Event],
    records_in: &[Record],
    opts: &EndpointOptions,
    res: &mut EndpointResult,
) -> Vec<Finding> {
    if records_in.is_empty() {
        return Vec::new();
    }
    let mut records = records_in.to_vec();
    records.sort_by(|a, b| {
        cmp_key(
            key_of_record(a).unwrap_or((0, 0)),
            key_of_record(b).unwrap_or((0, 0)),
        )
    });
    if let (Some(first), Some(last)) = (
        key_of_record(&records[0]),
        key_of_record(records.last().unwrap()),
    ) {
        res.coverage_start = format_epoch(first);
        res.coverage_end = format_epoch(last);
    }
    let window = opts.resolved_window();
    let agent_names = agent_binary_names(&opts.agent_binaries);
    let lineage = build_lineage(&records, &agent_names);
    let mut matched_rec = vec![false; records.len()];
    let mut findings = Vec::new();

    for ev in events.iter_mut() {
        if ev.event_type != agentdfir_schema::EVENT_TOOL_CALL {
            continue;
        }
        let has_cmd = ev.command.as_deref().is_some_and(|c| !c.is_empty());
        let has_file = ev.file.as_deref().is_some_and(|f| !f.is_empty());
        let has_dest = ev
            .network_destination
            .as_deref()
            .is_some_and(|d| !d.is_empty());
        if !has_cmd && !has_file && !has_dest {
            continue;
        }
        let Some(t) = ev.timestamp.as_deref().and_then(time_key) else {
            continue;
        };
        res.tool_calls_checked += 1;
        let needs = if has_cmd {
            "process"
        } else if has_dest {
            "network"
        } else {
            "file"
        };
        let assess = assess_coverage(
            &res.kind_coverage,
            ev.host.as_deref().unwrap_or(""),
            needs,
            ev.timestamp.as_deref().unwrap_or(""),
            window,
        );
        let lo = t.0.saturating_sub(window.as_secs() as i64);
        let hi = t.0.saturating_add(window.as_secs() as i64);
        let outside_range = match (
            key_of_record(&records[0]),
            key_of_record(records.last().unwrap()),
        ) {
            (Some(first), Some(last)) => {
                t.0 < first.0.saturating_sub(window.as_secs() as i64)
                    || t.0 > last.0.saturating_add(window.as_secs() as i64)
            }
            _ => false,
        };
        if outside_range {
            res.outside_coverage += 1;
            res.outside(COVER_OUTSIDE);
            res.decide(
                ev,
                needs,
                crate::Assessment {
                    coverage: COVER_OUTSIDE.into(),
                    reason: "outside the time range of all endpoint telemetry".into(),
                    sources: Vec::new(),
                },
            );
            continue;
        }
        let mut best: Option<usize> = None;
        let mut best_score = 0;
        for (j, r) in records.iter().enumerate() {
            let Some(rt) = key_of_record(r) else { continue };
            if rt.0 < lo || rt.0 > hi || matched_rec[j] {
                continue;
            }
            let s = score_event(ev, r);
            if s > best_score {
                best_score = s;
                best = Some(j);
            }
        }
        if let Some(j) = best {
            matched_rec[j] = true;
            let r = records[j].clone();
            if matches!(
                ev.corroboration_state.as_str(),
                STATE_OBSERVED | STATE_REPORTED | STATE_UNKNOWN
            ) {
                ev.corroboration_state = STATE_CORROBORATED.to_string();
            }
            let note = format!("corroborated by {} {} ({})", r.source, r.kind, r.ref_);
            ev.summary = Some(append_note(ev.summary.as_deref().unwrap_or(""), &note));
            let related = related_of(&records, j);
            add_match(
                res,
                crate::WITNESS_ENDPOINT,
                ev,
                &r,
                best_score,
                window,
                related,
            );
            res.corroborated += 1;
            res.decide(ev, needs, assess.clone());
            continue;
        }
        res.decide(ev, needs, assess.clone());
        if !has_cmd {
            continue; // file/network-only calls without a match stay OBSERVED
        }
        match assess.coverage.as_str() {
            COVER_HEALTHY | COVER_UNVERIFIED => {}
            COVER_PARTIAL => {
                res.outside_coverage += 1;
                res.outside(&assess.coverage);
                ev.summary = Some(append_note(
                    ev.summary.as_deref().unwrap_or(""),
                    &format!("not checked for absence: {}", assess.reason),
                ));
                continue;
            }
            _ => {
                res.outside_coverage += 1;
                res.outside(&assess.coverage);
                continue;
            }
        }
        ev.corroboration_state = STATE_CONTRADICTED.to_string();
        ev.summary = Some(append_note(
            ev.summary.as_deref().unwrap_or(""),
            &format!(
                "no matching process in endpoint telemetry within ±{}s",
                window.as_secs()
            ),
        ));
        res.contradicted += 1;
        let completeness = if assess.coverage == COVER_HEALTHY {
            agentdfir_schema::COMPLETENESS_SEQUENCED
        } else {
            agentdfir_schema::COMPLETENESS_UNVERIFIED
        };
        let mut f = finding(
            "ENDPOINT_CONTRADICTED_COMMAND",
            "HIGH",
            "Transcript Command Not Seen by the Operating System",
            format!(
                "Transcript records tool {} running {:?} at {}, but endpoint telemetry covering that time shows no matching process. Either the command never executed (model narrative recorded as a tool call, or a sandbox/dry-run), the telemetry missed it, or the transcript was altered. Limitation: {}; the telemetry's filter configuration is not established, so this absence is graded unverified_negative, not a verified negative.",
                ev.tool.as_deref().unwrap_or(""),
                trim_str(ev.command.as_deref().unwrap_or(""), 160),
                ev.timestamp.as_deref().unwrap_or(""),
                assess.reason
            ),
            vec![format!(
                "{}:{} (artifact {}, offset {})",
                ev.source_logical_path.as_deref().unwrap_or(""),
                ev.source_line,
                short_id(&ev.source_artifact),
                ev.source_offset
            )],
        );
        f.status = STATE_CONTRADICTED.into();
        f.endpoint_corroboration = STATE_CONTRADICTED.into();
        f.mitre_attack = Some("T1070".into());
        f.proof_grade = Some(agentdfir_schema::PROOF_UNVERIFIED_NEGATIVE.into());
        f.source_completeness = Some(completeness.into());
        f.execution_state = Some(agentdfir_schema::EXEC_NOT_OBSERVED.into());
        f.session_id = ev.session_id.clone();
        f.agent_id = ev.agent_id.clone();
        findings.push(f);
    }

    // Pass 2: agent-lineage records with no transcript counterpart.
    let mut unlogged_proc: HashMap<String, (usize, Record, Vec<String>, Vec<String>)> =
        HashMap::new();
    let mut unlogged_net: Vec<Record> = Vec::new();
    for (j, r) in records.iter().enumerate() {
        if !lineage[j] || matched_rec[j] {
            continue;
        }
        match r.kind.as_str() {
            "process" => {
                if agent_names.contains(&crate::exe_name(&r.exe)) || is_noise(r) {
                    continue;
                }
                res.unlogged += 1;
                let key = agentdfir_endpoint::base_name(&r.exe).to_ascii_lowercase();
                let key = if key.is_empty() {
                    crate::first_token(&r.cmdline)
                } else {
                    key
                };
                let entry = unlogged_proc
                    .entry(key.clone())
                    .or_insert_with(|| (0, r.clone(), Vec::new(), Vec::new()));
                entry.0 += 1;
                if entry.2.len() < 3 {
                    entry.2.push(trim_str(&r.cmdline, 120));
                    entry.3.push(r.ref_.clone());
                }
            }
            "network" => {
                let dest = if !r.dest_host.is_empty() {
                    r.dest_host.clone()
                } else {
                    r.dest_ip.clone()
                };
                if dest.is_empty()
                    || is_allowed(
                        &dest,
                        &opts
                            .known_dests
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>(),
                    )
                    || is_loopback(&dest)
                {
                    continue;
                }
                res.unlogged += 1;
                unlogged_net.push(r.clone());
            }
            _ => {}
        }
    }
    let mut keys: Vec<String> = unlogged_proc.keys().cloned().collect();
    keys.sort_unstable();
    for key in keys {
        let (count, first, lines, refs) = unlogged_proc.remove(&key).unwrap();
        let mut f = finding(
            "UNLOGGED_AGENT_ACTIVITY",
            "MEDIUM",
            "Process Spawned by the Agent Has No Transcript Entry",
            format!(
                "Endpoint telemetry shows {count} execution(s) of {key:?} under the agent's process tree with no matching tool call in the transcripts (first at {}). Either the transcript is incomplete/edited, a tool ran a subprocess without logging it, or the session was not collected.",
                first.time
            ),
            refs,
        );
        f.related = lines;
        f.mitre_attack = Some("T1070".into());
        f.execution_state = Some(agentdfir_schema::EXEC_OBSERVED.into());
        findings.push(f);
    }
    for r in unlogged_net {
        let dest = if !r.dest_host.is_empty() {
            r.dest_host.clone()
        } else {
            r.dest_ip.clone()
        };
        let mut f = finding(
            "UNLOGGED_AGENT_NETWORK",
            "HIGH",
            "Agent Process Connected to a Destination Not in the Transcript",
            format!(
                "Endpoint telemetry shows {} (pid {}, under the agent's process tree) connecting to {}:{} at {}; no tool call in the transcripts references that destination. Model-provider and package-registry endpoints are allowlisted, so this is an unexplained outbound connection.",
                agentdfir_endpoint::base_name(&r.exe), r.pid, dest, r.dest_port, r.time
            ),
            vec![r.ref_.clone()],
        );
        f.mitre_attack = Some("T1071".into());
        f.execution_state = Some(agentdfir_schema::EXEC_OBSERVED.into());
        findings.push(f);
    }
    findings.extend(crate::host::macos_rules(events, &records, &lineage));
    findings
}

fn related_of(records: &[Record], idx: usize) -> Vec<RelatedRecord> {
    let r = &records[idx];
    let mut out = Vec::new();
    for other in records.iter().skip(idx + 1).take(20) {
        if other.pid == r.pid && other.pid != 0 {
            out.push(RelatedRecord {
                basis: "endpoint pid".into(),
                record: other.clone(),
                source_file: origin_file(&other.origin),
            });
        }
        if other.ppid == r.pid && r.pid != 0 {
            out.push(RelatedRecord {
                basis: "endpoint ppid".into(),
                record: other.clone(),
                source_file: origin_file(&other.origin),
            });
        }
    }
    out.truncate(20);
    out
}

fn format_epoch(k: (i64, u32)) -> String {
    let days = k.0.div_euclid(86_400);
    let secs = k.0.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let mut out = format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}");
    if k.1 != 0 {
        let mut frac = format!("{:09}", k.1);
        while frac.ends_with('0') {
            frac.pop();
        }
        out.push('.');
        out.push_str(&frac);
    }
    out.push('Z');
    out
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// Corroborate-only passes: cloud, witness-cloud, sightings, script blocks
// and process-image records can only corroborate, never contradict.

fn cloud_pass(events: &mut [Event], cloud: &[Record], res: &mut EndpointResult) -> Vec<Finding> {
    let out: Vec<Finding> = Vec::new();
    for ev in events.iter_mut() {
        if ev.event_type != agentdfir_schema::EVENT_TOOL_CALL {
            continue;
        }
        let Some(cmd) = ev.command.clone() else {
            continue;
        };
        if cmd.is_empty() {
            continue;
        }
        res.cloud_commands_checked += 1;
        for r in cloud {
            if r.kind != "cloud" {
                continue;
            }
            let Some(rt) = key_of_record(r) else { continue };
            let Some(t) = ev.timestamp.as_deref().and_then(time_key) else {
                continue;
            };
            if (rt.0 - t.0).unsigned_abs() > 300 {
                continue;
            }
            let op = r.operation.to_ascii_lowercase();
            if !cmd.to_ascii_lowercase().contains(&op) && !op.is_empty() {
                continue;
            }
            if matches!(
                ev.corroboration_state.as_str(),
                STATE_OBSERVED | STATE_REPORTED | STATE_UNKNOWN
            ) {
                ev.corroboration_state = STATE_CORROBORATED.to_string();
            }
            let note = format!("corroborated by cloud audit ({})", r.ref_);
            ev.summary = Some(append_note(ev.summary.as_deref().unwrap_or(""), &note));
            add_match(
                res,
                crate::WITNESS_CLOUD,
                ev,
                r,
                95,
                Duration::from_secs(300),
                Vec::new(),
            );
            res.cloud_corroborated += 1;
            if r.failed == "true" || r.failed == "denied" {
                res.cloud_refused += 1;
            }
            break;
        }
    }
    out
}

fn witness_cloud_pass(
    events: &mut [Event],
    records: &[Record],
    res: &mut EndpointResult,
) -> Vec<Finding> {
    for ev in events.iter_mut() {
        if ev.event_type != agentdfir_schema::EVENT_TOOL_CALL {
            continue;
        }
        let Some(cmd) = ev.command.clone() else {
            continue;
        };
        for r in records {
            if r.kind != "cloud" {
                continue;
            }
            let Some(rt) = key_of_record(r) else { continue };
            let Some(t) = ev.timestamp.as_deref().and_then(time_key) else {
                continue;
            };
            if (rt.0 - t.0).unsigned_abs() > 300 {
                continue;
            }
            if !cmd
                .to_ascii_lowercase()
                .contains(&r.operation.to_ascii_lowercase())
                && !r.operation.is_empty()
            {
                continue;
            }
            if matches!(
                ev.corroboration_state.as_str(),
                STATE_OBSERVED | STATE_REPORTED | STATE_UNKNOWN
            ) {
                ev.corroboration_state = STATE_CORROBORATED.to_string();
            }
            add_match(
                res,
                crate::WITNESS_CLOUD,
                ev,
                r,
                75,
                Duration::from_secs(300),
                Vec::new(),
            );
            res.witness_corroborated += 1;
            break;
        }
    }
    Vec::new()
}

fn sighting_pass(
    events: &mut [Event],
    sightings: &[Record],
    opts: &EndpointOptions,
    res: &mut EndpointResult,
) {
    let window = opts.resolved_window();
    for ev in events.iter_mut() {
        if ev.event_type != agentdfir_schema::EVENT_TOOL_CALL {
            continue;
        }
        let Some(dest) = ev.network_destination.clone() else {
            continue;
        };
        if dest.is_empty() {
            continue;
        }
        let want = agentdfir_netdest::host(&dest).to_ascii_lowercase();
        let Some(t) = ev.timestamp.as_deref().and_then(time_key) else {
            continue;
        };
        for r in sightings {
            let Some(rt) = key_of_record(r) else { continue };
            if (rt.0 - t.0).unsigned_abs() > window.as_secs() {
                continue;
            }
            let hit = !r.dest_host.is_empty()
                && (r.dest_host.to_ascii_lowercase() == want
                    || r.dest_host
                        .to_ascii_lowercase()
                        .ends_with(&format!(".{want}")));
            if hit {
                if matches!(
                    ev.corroboration_state.as_str(),
                    STATE_OBSERVED | STATE_REPORTED | STATE_UNKNOWN
                ) {
                    ev.corroboration_state = STATE_CORROBORATED.to_string();
                }
                add_match(res, crate::WITNESS_SIGHTING, ev, r, 80, window, Vec::new());
                res.witness_corroborated += 1;
                break;
            }
        }
    }
}

fn script_pass(
    events: &mut [Event],
    script: &[Record],
    opts: &EndpointOptions,
    res: &mut EndpointResult,
) {
    let window = opts.resolved_window();
    for ev in events.iter_mut() {
        if ev.event_type != agentdfir_schema::EVENT_TOOL_CALL {
            continue;
        }
        let Some(cmd) = ev.command.clone() else {
            continue;
        };
        if cmd.is_empty() {
            continue;
        }
        let Some(t) = ev.timestamp.as_deref().and_then(time_key) else {
            continue;
        };
        for r in script {
            let Some(rt) = key_of_record(r) else { continue };
            if (rt.0 - t.0).unsigned_abs() > window.as_secs() {
                continue;
            }
            let score = if r.cmdline == cmd {
                100
            } else if r.cmdline.contains(&cmd) {
                90
            } else {
                continue;
            };
            if matches!(
                ev.corroboration_state.as_str(),
                STATE_OBSERVED | STATE_REPORTED | STATE_UNKNOWN
            ) {
                ev.corroboration_state = STATE_CORROBORATED.to_string();
            }
            add_match(res, crate::WITNESS_SCRIPT, ev, r, score, window, Vec::new());
            res.script_corroborated += 1;
            break;
        }
    }
}

fn image_pass(
    events: &mut [Event],
    image: &[Record],
    opts: &EndpointOptions,
    res: &mut EndpointResult,
) {
    let window = opts.resolved_window();
    for ev in events.iter_mut() {
        if ev.event_type != agentdfir_schema::EVENT_TOOL_CALL {
            continue;
        }
        let Some(cmd) = ev.command.clone() else {
            continue;
        };
        let Some(t) = ev.timestamp.as_deref().and_then(time_key) else {
            continue;
        };
        for r in image {
            let Some(rt) = key_of_record(r) else { continue };
            if (rt.0 - t.0).unsigned_abs() > window.as_secs() {
                continue;
            }
            let first = crate::first_token(&cmd);
            if !first.is_empty() && crate::exe_name(&first) == crate::exe_name(&r.exe) {
                add_match(
                    res,
                    crate::WITNESS_PROCESS_IMAGE,
                    ev,
                    r,
                    60,
                    window,
                    Vec::new(),
                );
                res.image_partial += 1;
                break;
            }
        }
    }
}

fn windows_pass(
    events: &mut [Event],
    host: &[Record],
    ctx: &[Record],
    opts: &EndpointOptions,
    res: &mut EndpointResult,
) -> Vec<Finding> {
    // Windows persistence / credential rules over context records: a
    // registry Run key or an explicit-credentials auth record descended
    // from the agent is a finding; the rest is counted, not correlated.
    let agent_names = agent_binary_names(&opts.agent_binaries);
    let lineage = build_lineage(host, &agent_names);
    let mut out = Vec::new();
    for (i, r) in host.iter().enumerate() {
        if !lineage[i] {
            continue;
        }
        if r.kind == "registry" && !agentdfir_endpoint::persistence_key(r).is_empty() {
            out.push(finding(
                "WIN_PERSISTENCE_BY_AGENT",
                "HIGH",
                "Agent Process Installed Windows Persistence",
                format!(
                    "Endpoint telemetry shows {} (pid {}) writing {} at {}.",
                    agentdfir_endpoint::base_name(&r.exe),
                    r.pid,
                    r.resource,
                    r.time
                ),
                vec![r.ref_.clone()],
            ));
        }
    }
    for r in ctx {
        if r.kind == agentdfir_endpoint::KIND_AUTH && r.operation == "explicit-credentials" {
            out.push(finding(
                "WIN_AGENT_EXPLICIT_CREDENTIALS",
                "MEDIUM",
                "Explicit Credentials Used in an Agent Session",
                format!(
                    "Endpoint telemetry shows explicit credentials for {} at {}.",
                    r.subject_user, r.time
                ),
                vec![r.ref_.clone()],
            ));
        }
    }
    if out.len() > 100 {
        res.context_findings_omitted = out.len() - 100;
        out.truncate(100);
    }
    let _ = events;
    out
}

fn linux_agent_rules(records: &[Record], opts: &EndpointOptions) -> Vec<Finding> {
    // Linux persistence rules: crontab writes, systemctl enable and
    // nsenter-to-init by an agent-descended process.
    let agent_names = agent_binary_names(&opts.agent_binaries);
    let lineage = build_lineage(records, &agent_names);
    let mut out = Vec::new();
    for (i, r) in records.iter().enumerate() {
        if !lineage[i] || r.kind != "process" {
            continue;
        }
        let cmd = r.cmdline.to_ascii_lowercase();
        if cmd.contains("crontab") && (cmd.contains("-") || cmd.contains("install")) {
            out.push(finding(
                "LINUX_CRON_PERSISTENCE_BY_AGENT",
                "HIGH",
                "Agent Process Installed a Cron Job",
                format!(
                    "Endpoint telemetry shows {} (pid {}) running a crontab command at {}.",
                    agentdfir_endpoint::base_name(&r.exe),
                    r.pid,
                    r.time
                ),
                vec![r.ref_.clone()],
            ));
        }
        if cmd.contains("systemctl") && (cmd.contains(" enable") || cmd.contains("enable ")) {
            out.push(finding(
                "LINUX_SYSTEMD_PERSISTENCE_BY_AGENT",
                "HIGH",
                "Agent Process Enabled a systemd Unit",
                format!(
                    "Endpoint telemetry shows {} (pid {}) enabling a unit at {}.",
                    agentdfir_endpoint::base_name(&r.exe),
                    r.pid,
                    r.time
                ),
                vec![r.ref_.clone()],
            ));
        }
        if cmd.contains("nsenter") && cmd.contains("--target 1") {
            out.push(finding(
                "LINUX_NSENTER_INIT_BY_AGENT",
                "MEDIUM",
                "Agent Process Entered the Init Namespace",
                format!(
                    "Endpoint telemetry shows {} (pid {}) running nsenter --target 1 at {}.",
                    agentdfir_endpoint::base_name(&r.exe),
                    r.pid,
                    r.time
                ),
                vec![r.ref_.clone()],
            ));
        }
    }
    let _ = opts;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_schema::Event;

    fn ev(id: &str, cmd: &str, ts: &str) -> Event {
        Event {
            event_id: id.into(),
            event_type: agentdfir_schema::EVENT_TOOL_CALL.into(),
            command: Some(cmd.into()),
            timestamp: Some(ts.into()),
            corroboration_state: agentdfir_schema::STATE_OBSERVED.into(),
            ..Default::default()
        }
    }

    fn proc_rec(cmd: &str, ts: &str) -> Record {
        let mut r = Record::default();
        r.kind = "process".into();
        r.cmdline = cmd.into();
        r.time = ts.into();
        r.ref_ = "log:1".into();
        r.origin = "log".into();
        r
    }

    #[test]
    fn endpoint_corroborates_exact_command() {
        let mut events = vec![ev("e1", "curl https://example.com", "2026-01-01T00:00:00Z")];
        let records = vec![proc_rec("curl https://example.com", "2026-01-01T00:00:01Z")];
        let (res, _) = endpoint(&mut events, &records, EndpointOptions::default());
        assert_eq!(res.corroborated, 1);
        assert_eq!(events[0].corroboration_state, STATE_CORROBORATED);
        assert_eq!(res.matches.len(), 1);
        assert_eq!(res.matches[0].score, 100);
        assert_eq!(res.matches[0].basis, "same command line");
    }

    #[test]
    fn endpoint_contradicts_inside_coverage() {
        let mut events = vec![ev("e1", "rm -rf /tmp/x", "2026-01-01T00:00:00Z")];
        let records = vec![
            proc_rec("ls -la", "2026-01-01T00:00:00Z"),
            proc_rec("id", "2026-01-01T00:00:10Z"),
        ];
        let (res, findings) = endpoint(&mut events, &records, EndpointOptions::default());
        assert_eq!(res.contradicted, 1);
        assert_eq!(events[0].corroboration_state, STATE_CONTRADICTED);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "ENDPOINT_CONTRADICTED_COMMAND"));
    }

    #[test]
    fn endpoint_outside_coverage_stays_observed() {
        let mut events = vec![ev("e1", "curl x", "2026-01-02T00:00:00Z")];
        let records = vec![proc_rec("ls", "2026-01-01T00:00:00Z")];
        let (res, _) = endpoint(&mut events, &records, EndpointOptions::default());
        assert_eq!(res.corroborated, 0);
        assert_eq!(res.contradicted, 0);
        assert_eq!(events[0].corroboration_state, STATE_OBSERVED);
    }

    #[test]
    fn endpoint_unlogged_agent_activity() {
        let mut events: Vec<Event> = Vec::new();
        let records = vec![
            {
                let mut r = Record::default();
                r.kind = "process".into();
                r.exe = "claude".into();
                r.pid = 10;
                r.ppid = 1;
                r.time = "2026-01-01T00:00:00Z".into();
                r.ref_ = "log:1".into();
                r.origin = "log".into();
                r
            },
            {
                let mut r = Record::default();
                r.kind = "process".into();
                r.exe = "curl".into();
                r.cmdline = "curl https://evil.example".into();
                r.pid = 11;
                r.ppid = 10;
                r.time = "2026-01-01T00:00:01Z".into();
                r.ref_ = "log:2".into();
                r.origin = "log".into();
                r
            },
        ];
        let (_, findings) = endpoint(&mut events, &records, EndpointOptions::default());
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UNLOGGED_AGENT_ACTIVITY"),
            "{findings:?}"
        );
    }
}
