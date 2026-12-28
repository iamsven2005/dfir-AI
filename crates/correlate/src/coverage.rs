//! Per-kind, per-host coverage.
//!
//! A missing record means something only for the kind of telemetry that
//! would have recorded it, on the machine it would have been recorded on,
//! at a time that telemetry was recording completely. Coverage is
//! therefore computed per (host, kind) from the records that count as
//! coverage (host process / file / network telemetry; sightings, context
//! and cloud records never do), as one window per source file.

use crate::{cmp_key, key_of_record, time_key};
use agentdfir_endpoint::{Record, SourceHealth};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

pub const COVER_HEALTHY: &str = "healthy"; // covered, sequence numbers contiguous
pub const COVER_UNVERIFIED: &str = "unverified"; // covered, source has no sequence numbers
pub const COVER_PARTIAL: &str = "partial"; // covered, but a gap or drop touches the window
pub const COVER_NO_KIND: &str = "no_telemetry"; // no telemetry of the needed kind for that host
pub const COVER_OUTSIDE: &str = "outside_window"; // telemetry of that kind exists, not at that time

/// Coverage of one kind of telemetry on one host.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct KindCoverage {
    pub host: String, // empty: the records name no host (they cover any host)
    pub kind: String,
    /// False for corroborate-only telemetry (DNS, proxy, auth logs,
    /// journal): listed for completeness, never used to disprove.
    pub counts_as_coverage: bool,
    pub records: usize,
    pub start: String,
    pub end: String,
    #[serde(default)]
    pub windows: Vec<CoverWindow>,
    /// HEALTHY | PARTIAL | UNKNOWN
    pub health: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partial: Vec<Interval>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub partial_omitted: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// The span one source file covers for a kind.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CoverWindow {
    pub source: String, // telemetry file name
    pub start: String,
    pub end: String,
    pub records: usize,
    /// The source's sequence numbers apply to this kind.
    pub sequenced: bool,
}

/// A span in which collection may have missed events. An empty start or
/// end is open towards that side (to the edge of the window).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Interval {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub start: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub end: String,
    pub source: String,
    pub reason: String,
}

/// What coverage says about one kind on one host at a time.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Assessment {
    pub coverage: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
}

/// Records, for one checked tool call, the kind of telemetry the claim
/// needs, what coverage said, and why.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CoverageDecision {
    pub event_id: String,
    /// process | file | network
    pub needs: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    pub coverage: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
}

/// Map a record kind to the coverage kind it counts towards.
pub fn family(kind: &str) -> String {
    match kind {
        "process" | "file" | "network" => kind.to_string(),
        _ => kind.to_string(),
    }
}

/// Go-named alias for [`family`].
#[allow(non_snake_case)]
#[allow(dead_code)]
pub fn Family(kind: &str) -> String {
    family(kind)
}

/// Normalize a host name for comparison: lowercased, first label only.
pub fn host_key(h: &str) -> String {
    let h = h.trim().to_ascii_lowercase();
    if h.is_empty() || is_ip_like(&h) {
        return h;
    }
    match h.find('.') {
        Some(i) if i > 0 => h[..i].to_string(),
        _ => h,
    }
}

fn is_ip_like(h: &str) -> bool {
    h.chars().all(|c| c.is_ascii_digit() || c == '.') || h.contains(':')
}

fn dedupe_sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort_unstable();
    v.dedup();
    v
}

/// Build the per-(host, kind) coverage model from all records, the
/// coverage-counting host records, and the corroborate-only records.
pub(crate) fn build_coverage(
    all: &[Record],
    host: &[Record],
    sight: &[Record],
    health_by_origin: &HashMap<String, SourceHealth>,
) -> Vec<KindCoverage> {
    // (host, kind) -> per-origin span. A source covers a kind for the
    // whole span its records show the collector running on that host.
    #[derive(Default)]
    struct Span {
        start: Option<(i64, u32)>,
        end: Option<(i64, u32)>,
        n: usize,
    }
    let mut spans: BTreeMap<(String, String, String), Span> = BTreeMap::new();
    let mut alive: BTreeMap<(String, String), Span> = BTreeMap::new();
    for r in all {
        let Some(t) = key_of_record(r) else { continue };
        let hk = host_key(&r.host);
        let a = alive
            .entry((r.origin.to_string_lossy().into_owned(), hk.clone()))
            .or_default();
        if a.start
            .is_none_or(|s| cmp_key(t, s) == std::cmp::Ordering::Less)
        {
            a.start = Some(t);
        }
        if a.end
            .is_none_or(|e| cmp_key(t, e) == std::cmp::Ordering::Greater)
        {
            a.end = Some(t);
        }
    }
    let add = |spans: &mut BTreeMap<(String, String, String), Span>, r: &Record, counts: bool| {
        let Some(t) = key_of_record(r) else { return };
        let hk = host_key(&r.host);
        let key = (r.origin.to_string_lossy().into_owned(), hk, family(&r.kind));
        let s = spans.entry(key).or_default();
        if s.start
            .is_none_or(|st| cmp_key(t, st) == std::cmp::Ordering::Less)
        {
            s.start = Some(t);
        }
        if s.end
            .is_none_or(|e| cmp_key(t, e) == std::cmp::Ordering::Greater)
        {
            s.end = Some(t);
        }
        s.n += 1;
        let _ = counts;
    };
    for r in host {
        add(&mut spans, r, true);
    }
    for r in sight {
        add(&mut spans, r, false);
    }
    // Windows come from the alive span of the origin/host, not just the
    // kind's own records: one file is one collector configuration.
    let mut out: Vec<KindCoverage> = Vec::new();
    for ((origin, hk, kind), s) in &spans {
        let (start, end) = match alive.get(&(origin.clone(), hk.clone())) {
            Some(a) => (a.start, a.end),
            None => (s.start, s.end),
        };
        let (start, end) = (start.or(s.start), end.or(s.end));
        let health = health_by_origin.get(origin);
        let sequenced = health.is_some_and(|h| h.sequenced(kind));
        let mut partial: Vec<Interval> = Vec::new();
        if let Some(h) = health {
            for d in &h.domains {
                for g in &d.gap_ranges {
                    partial.push(Interval {
                        start: g.start.clone().unwrap_or_default(),
                        end: g.end.clone().unwrap_or_default(),
                        source: origin.clone(),
                        reason: format!("sequence gap after {}", g.after),
                    });
                }
            }
            for d in &h.drops {
                partial.push(Interval {
                    start: d.start.clone().unwrap_or_default(),
                    end: d.end.clone().unwrap_or_default(),
                    source: origin.clone(),
                    reason: format!("drop signal: {}", d.signal),
                });
            }
        }
        let counts = matches!(kind.as_str(), "process" | "file" | "network")
            && !is_sighting_kind(kind)
            && host
                .iter()
                .any(|r| family(&r.kind) == *kind && host_key(&r.host) == *hk);
        out.push(KindCoverage {
            host: hk.clone(),
            kind: kind.clone(),
            counts_as_coverage: counts,
            records: s.n,
            start: start.map(format_epoch).unwrap_or_default(),
            end: end.map(format_epoch).unwrap_or_default(),
            windows: vec![CoverWindow {
                source: origin.clone(),
                start: start.map(format_epoch).unwrap_or_default(),
                end: end.map(format_epoch).unwrap_or_default(),
                records: s.n,
                sequenced,
            }],
            health: health
                .map(|h| h.verdict.clone())
                .unwrap_or_else(|| "UNKNOWN".into()),
            partial,
            ..Default::default()
        });
    }
    out.sort_by(|a, b| a.host.cmp(&b.host).then(a.kind.cmp(&b.kind)));
    out
}

fn is_sighting_kind(_kind: &str) -> bool {
    false
}

fn format_epoch(k: (i64, u32)) -> String {
    // Reuse endpoint's normalization via a synthetic RFC 3339 string.
    // ParsedTime::normalized is the canonical formatter; reconstruct it
    // from the epoch key by parsing a placeholder is overkill, so format
    // directly with the same civil algorithm as endpoint.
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

/// Resolve the health report of every source file the records came from:
/// the one `Load` computed (opts.health), or one derived from the records.
pub(crate) fn source_health(
    records: &[Record],
    given: &[SourceHealth],
) -> (HashMap<String, SourceHealth>, Vec<SourceHealth>) {
    let mut by_origin: HashMap<String, SourceHealth> = HashMap::new();
    for h in given {
        by_origin.insert(h.origin.to_string_lossy().into_owned(), h.clone());
    }
    let mut groups: BTreeMap<String, Vec<Record>> = BTreeMap::new();
    for r in records {
        groups
            .entry(r.origin.to_string_lossy().into_owned())
            .or_default()
            .push(r.clone());
    }
    for (origin, recs) in &groups {
        by_origin
            .entry(origin.clone())
            .or_insert_with(|| agentdfir_endpoint::records_health(origin, recs));
    }
    let mut list: Vec<SourceHealth> = by_origin.values().cloned().collect();
    list.sort_by(|a, b| a.file.cmp(&b.file).then(a.sha256.cmp(&b.sha256)));
    (by_origin, list)
}

/// Say what the coverage in `kc` tells about `kind` on `host` at `t`,
/// within ±`window`. The one rule both the correlation pass and the proof
/// report apply.
pub fn assess_coverage(
    kc: &[KindCoverage],
    host: &str,
    kind: &str,
    t: &str,
    window: Duration,
) -> Assessment {
    let hk = host_key(host);
    let Some(tk) = time_key(t) else {
        return Assessment {
            coverage: COVER_NO_KIND.into(),
            reason: format!(
                "no {kind} telemetry for {}",
                if host.is_empty() { "this host" } else { host }
            ),
            sources: Vec::new(),
        };
    };
    let lo = tk.0.saturating_sub(window.as_secs() as i64);
    let hi = tk.0.saturating_add(window.as_secs() as i64);
    let named: HashSet<&str> = kc
        .iter()
        .filter(|c| c.counts_as_coverage && !c.host.is_empty())
        .map(|c| c.host.as_str())
        .collect();
    let mut attribution = String::new();
    if !hk.is_empty() && named.len() == 1 && !named.contains(hk.as_str()) {
        attribution = format!(
            "; host attribution unverified: the telemetry names host {}, the case was acquired on {host}",
            named.iter().next().unwrap()
        );
    }
    let mut any_kind = false;
    let mut srcs: Vec<String> = Vec::new();
    let mut partial: Vec<String> = Vec::new();
    let mut in_window = false;
    let mut all_seq = true;
    for c in kc {
        if c.kind != kind || !c.counts_as_coverage {
            continue;
        }
        if !c.host.is_empty() && !hk.is_empty() && c.host != hk && attribution.is_empty() {
            continue;
        }
        any_kind = true;
        let mut hit = false;
        for w in &c.windows {
            if let (Some(ws), Some(we)) = (time_key(&w.start), time_key(&w.end)) {
                if hi >= ws.0 && lo <= we.0 {
                    hit = true;
                    in_window = true;
                    all_seq &= w.sequenced;
                    srcs.push(w.source.clone());
                }
            }
        }
        if !hit {
            continue;
        }
        for p in &c.partial {
            let p_start = time_key(&p.start).map(|k| k.0).unwrap_or(i64::MIN);
            let p_end = time_key(&p.end).map(|k| k.0).unwrap_or(i64::MAX);
            if p_end >= lo && p_start <= hi {
                partial.push(format!("{} ({})", p.reason, p.source));
            }
        }
        if c.partial_omitted > 0 {
            partial.push(format!(
                "{} more incomplete interval(s) not listed",
                c.partial_omitted
            ));
        }
    }
    srcs = dedupe_sorted(srcs);
    let host_txt = if host.is_empty() { "this host" } else { host };
    let mut a = if !any_kind {
        Assessment {
            coverage: COVER_NO_KIND.into(),
            reason: format!("no {kind} telemetry for {host_txt}"),
            sources: Vec::new(),
        }
    } else if !in_window {
        Assessment {
            coverage: COVER_OUTSIDE.into(),
            reason: format!("{kind} telemetry for {host_txt} does not cover {t}"),
            sources: Vec::new(),
        }
    } else if !partial.is_empty() {
        partial.sort_unstable();
        partial.dedup();
        if partial.len() > 3 {
            let extra = partial.len() - 3;
            partial.truncate(3);
            partial.push(format!("and {extra} more"));
        }
        Assessment {
            coverage: COVER_PARTIAL.into(),
            reason: format!("{kind} telemetry partial: {}", partial.join("; ")),
            sources: srcs,
        }
    } else if all_seq {
        Assessment {
            coverage: COVER_HEALTHY.into(),
            reason: format!("{kind} telemetry covers the time; sequence numbers contiguous"),
            sources: srcs,
        }
    } else {
        Assessment {
            coverage: COVER_UNVERIFIED.into(),
            reason: format!(
                "{kind} telemetry covers the time; completeness unverified (no sequence numbers)"
            ),
            sources: srcs,
        }
    };
    if !attribution.is_empty() && a.coverage != COVER_NO_KIND {
        a.reason.push_str(&attribution);
    }
    a
}

/// Go-named alias for [`assess_coverage`].
#[allow(non_snake_case)]
pub fn AssessCoverage(
    kc: &[KindCoverage],
    host: &str,
    kind: &str,
    t: &str,
    window: Duration,
) -> Assessment {
    assess_coverage(kc, host, kind, t, window)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_endpoint::Record;

    fn rec(kind: &str, time: &str, origin: &str) -> Record {
        let mut r = Record::default();
        r.kind = kind.into();
        r.time = time.into();
        r.origin = origin.into();
        r
    }

    #[test]
    fn family_maps_process_file_network() {
        assert_eq!(family("process"), "process");
        assert_eq!(family("file"), "file");
        assert_eq!(family("network"), "network");
        assert_eq!(family("cloud"), "cloud");
    }

    #[test]
    fn host_key_first_label_lowercase() {
        assert_eq!(host_key("Workstation-1.corp.local"), "workstation-1");
        assert_eq!(host_key("  10.0.0.1 "), "10.0.0.1");
        assert_eq!(host_key(""), "");
    }

    #[test]
    fn assess_no_kind() {
        let a = assess_coverage(
            &[],
            "host1",
            "process",
            "2026-01-01T00:00:00Z",
            Duration::from_secs(3),
        );
        assert_eq!(a.coverage, COVER_NO_KIND);
    }

    #[test]
    fn assess_unverified_when_window_covers() {
        let kc = vec![KindCoverage {
            host: String::new(),
            kind: "process".into(),
            counts_as_coverage: true,
            records: 1,
            start: "2026-01-01T00:00:00Z".into(),
            end: "2026-01-01T01:00:00Z".into(),
            windows: vec![CoverWindow {
                source: "log".into(),
                start: "2026-01-01T00:00:00Z".into(),
                end: "2026-01-01T01:00:00Z".into(),
                records: 1,
                sequenced: false,
            }],
            health: "UNKNOWN".into(),
            ..Default::default()
        }];
        let a = assess_coverage(
            &kc,
            "",
            "process",
            "2026-01-01T00:30:00Z",
            Duration::from_secs(3),
        );
        assert_eq!(a.coverage, COVER_UNVERIFIED);
        assert_eq!(a.sources, vec!["log"]);
    }

    #[test]
    fn build_coverage_counts_host_records() {
        let all = vec![rec("process", "2026-01-01T00:00:00Z", "log")];
        let host = vec![rec("process", "2026-01-01T00:00:00Z", "log")];
        let kc = build_coverage(&all, &host, &[], &HashMap::new());
        assert_eq!(kc.len(), 1);
        assert_eq!(kc[0].kind, "process");
        assert!(kc[0].counts_as_coverage);
        assert_eq!(kc[0].records, 1);
    }

    #[test]
    fn endpoint_helpers_compile() {
        assert!(!agentdfir_endpoint::is_context(&rec("process", "", "x")));
        assert!(!agentdfir_endpoint::is_sighting(&rec("process", "", "x")));
    }
}
