//! Transcript-free evaluation: the `fields` rules of the loaded packs
//! run over endpoint records with no agent transcript involved. A
//! record that is another engine's alert never counts as a witness: it
//! becomes one `EXTERNAL_ALERT` finding carrying the engine's claim.

use crate::{cmp_key, key_of_record, short_id, trim_str, unknown_attribution, HostRuleCoverage};
use agentdfir_endpoint::{alert_meta, is_external_alert, Record};
use agentdfir_rulepack::{self as rp, Event as RpEvent, Pack, Rule};
use agentdfir_schema::{Event, Finding, STATE_OBSERVED, STATE_UNKNOWN};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

/// Bounds for the external evaluation. Zero values take the defaults.
#[derive(Clone, Default)]
pub struct ExternalOptions {
    /// A second match of the same rule on the same event identity within
    /// this much event time is suppressed (default 5m).
    pub dedup_window: Duration,
    /// Cap on the dedup set (least recently used out, default 100000).
    pub max_dedup: usize,
    /// How far behind the newest event time a record may arrive and still
    /// be put back in order for correlation rules (default 1m).
    pub reorder: Duration,
    /// Cap on records held for reordering (default 10000).
    pub max_reorder: usize,
    /// Cap on correlation group keys (default 10000).
    pub max_correlation_keys: usize,
    /// Cap on suppressed matches listed (all are counted).
    pub max_suppressed: usize,
    /// Reports whether a record reference cites bytes sealed in the case.
    pub sealed: Option<crate::SealedFn>,
    /// Maps a lineage key to the sealed reference of the record it is
    /// the key of.
    pub sources: BTreeMap<String, String>,
    /// Maps an endpoint record reference to the transcript tool call that
    /// record corroborated.
    pub corroborated: HashMap<String, Corroboration>,
    /// Alert sources whose scanner ran over the evidence even if it
    /// matched nothing.
    pub scanned: Vec<String>,
}

impl ExternalOptions {
    pub fn resolved(&self) -> ExternalOptions {
        let mut o = self.clone();
        if o.dedup_window.is_zero() {
            o.dedup_window = Duration::from_secs(300);
        }
        if o.max_dedup == 0 {
            o.max_dedup = 100_000;
        }
        if o.reorder.is_zero() {
            o.reorder = Duration::from_secs(60);
        }
        if o.max_reorder == 0 {
            o.max_reorder = 10_000;
        }
        if o.max_correlation_keys == 0 {
            o.max_correlation_keys = 10_000;
        }
        if o.max_suppressed == 0 {
            o.max_suppressed = 1000;
        }
        o
    }
}

/// The transcript tool call one endpoint record matched.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Corroboration {
    pub event_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<agentdfir_schema::Attribution>,
}

/// Index the endpoint matches by record reference.
pub fn corroboration_index(
    matches: &[crate::Match],
    events: &[Event],
) -> HashMap<String, Corroboration> {
    let by_id: HashMap<&str, &Event> = events.iter().map(|e| (e.event_id.as_str(), e)).collect();
    let mut out = HashMap::new();
    for m in matches {
        let Some(ev) = by_id.get(m.event_id.as_str()) else {
            continue;
        };
        if m.record.ref_.is_empty() {
            continue;
        }
        out.insert(
            m.record.ref_.clone(),
            Corroboration {
                event_ref: format!(
                    "{}:{} (artifact {}, offset {})",
                    ev.source_logical_path.as_deref().unwrap_or(""),
                    ev.source_line,
                    short_id(&ev.source_artifact),
                    ev.source_offset
                ),
                attribution: m.attribution.clone(),
            },
        );
    }
    out
}

/// Go-named alias for [`corroboration_index`].
#[allow(non_snake_case)]
pub fn CorroborationIndex(
    matches: &[crate::Match],
    events: &[Event],
) -> HashMap<String, Corroboration> {
    corroboration_index(matches, events)
}

/// A rule match that produced no finding, and why.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedMatch {
    pub rule: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ref_: String,
    /// Event identity.
    pub event: String,
    pub reason: String,
}

/// What an external evaluation produced.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExternalResult {
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<SuppressedMatch>,
    #[serde(default)]
    pub suppressed_total: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage: Vec<HostRuleCoverage>,
    /// Fields rules loaded.
    pub rules: usize,
    pub records: usize,
    #[serde(default)]
    pub external_alerts: usize,
    #[serde(default)]
    pub same_event: usize,
    #[serde(default)]
    pub no_event_time: usize,
    #[serde(default)]
    pub late: usize,
    #[serde(default)]
    pub reorder_overflow: usize,
    #[serde(default)]
    pub correlation_late: usize,
    #[serde(default)]
    pub correlation_keys: usize,
    #[serde(default)]
    pub dedup_evicted: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub correlation_timeless: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub correlation_truncated: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub stats_timeless: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stat_notes: Vec<String>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Evaluates records one at a time. Not safe for concurrent use; the
/// caller serializes `feed`.
pub struct ExternalEngine {
    opts: ExternalOptions,
    rules: Vec<Rule>,
    seen: Vec<bool>,
    dedup: HashMap<String, (i64, u32)>,
    dedup_order: Vec<String>,
    res: ExternalResult,
}

impl ExternalEngine {
    fn keep(&mut self, rule: &str, id: &str, rec: &Record) -> bool {
        let key = format!("{rule}\0{id}");
        if let Some((t, _)) = self.dedup.get(&key) {
            if let Some(rt) = key_of_record(rec) {
                if (rt.0 - *t).unsigned_abs() <= self.opts.dedup_window.as_secs() {
                    self.res.suppressed_total += 1;
                    if self.res.suppressed.len() < self.opts.max_suppressed {
                        self.res.suppressed.push(SuppressedMatch {
                            rule: rule.to_string(),
                            ref_: rec.ref_.clone(),
                            event: id.to_string(),
                            reason: "duplicate within dedup window".into(),
                        });
                    }
                    return false;
                }
            }
        }
        if !self.dedup.contains_key(&key) && self.dedup.len() >= self.opts.max_dedup {
            if let Some(old) = self.dedup_order.first().cloned() {
                self.dedup.remove(&old);
                self.dedup_order.remove(0);
                self.res.dedup_evicted += 1;
            }
        }
        self.dedup
            .insert(key.clone(), key_of_record(rec).unwrap_or((0, 0)));
        self.dedup_order.push(key);
        true
    }

    fn native_finding(&self, rule: &Rule, rec: &Record, detail: &str) -> Finding {
        let mut f = Finding {
            rule_id: rule.id.clone(),
            severity: rule.severity.clone(),
            title: rule.title.clone(),
            description: format!(
                "{} {} Evaluated by AgentDFIR on {} telemetry; no agent transcript was involved.",
                rule.description.trim(),
                detail,
                rec.source
            )
            .trim()
            .to_string(),
            evidence_refs: vec![rec.ref_.clone()],
            status: STATE_OBSERVED.into(),
            endpoint_corroboration: STATE_OBSERVED.into(),
            mitre_atlas: rule.mitre_atlas.clone(),
            mitre_attack: rule.mitre_attack.clone(),
            false_positive_notes: Some(rule.false_positive.clone()).filter(|s| !s.is_empty()),
            source_kind: Some("native".into()),
            attribution: Some(unknown_attribution()),
            ..Default::default()
        };
        if let Some(sealed) = &self.opts.sealed {
            f.proof_grade = Some(
                if sealed(&rec.ref_) {
                    agentdfir_schema::PROOF_VERIFIED
                } else {
                    agentdfir_schema::PROOF_EXTERNAL_UNVERIFIED
                }
                .into(),
            );
        }
        if !rec.time.is_empty() {
            f.timestamp = Some(rec.time.clone());
        }
        f
    }

    fn external_alert(&mut self, rec: &Record) -> Vec<Finding> {
        self.res.external_alerts += 1;
        let id = alert_identity(rec);
        let meta = alert_meta(rec);
        let mut sev = "LOW".to_string();
        let mut engine = rec.source.clone();
        let mut rule_id = rec.operation.clone();
        let mut rule_name = String::new();
        let mut rule_rev = String::new();
        let mut engine_version = String::new();
        let mut rule_confidence = String::new();
        if matches!(
            rec.source.as_str(),
            "wazuh-alert" | "suricata" | "external-alert-v1"
        ) {
            engine = meta.engine.clone();
            engine_version = meta.engine_version.clone();
            rule_id = meta.rule_id.clone();
            rule_name = meta.rule_name.clone();
            rule_rev = meta.rule_rev.clone();
            if !meta.severity.is_empty() {
                sev = crate::alert_severity(&rec.source, &meta.severity);
            }
            if !meta.confidence.is_empty() {
                rule_confidence = meta.confidence.clone();
                let c = crate::alert_severity("", &meta.confidence);
                if sev_rank(&c) > sev_rank(&sev) {
                    sev = c;
                }
            }
        }
        let mut f = Finding {
            rule_id: "EXTERNAL_ALERT".into(),
            severity: sev,
            title: format!("External engine alert: {engine} {}", trim_str(&rule_id, 80)),
            description: format!(
                "Another engine's verdict, imported as a lead and not matched by AgentDFIR: {}",
                trim_str(&rec.detection, 300)
            ),
            evidence_refs: vec![rec.ref_.clone()],
            status: STATE_UNKNOWN.into(),
            endpoint_corroboration: STATE_UNKNOWN.into(),
            source_kind: Some("external_alert".into()),
            proof_grade: Some(agentdfir_schema::PROOF_EXTERNAL_UNVERIFIED.into()),
            attribution: Some(unknown_attribution()),
            external: Some(agentdfir_schema::ExternalAlert {
                engine: Some(engine),
                engine_version: Some(engine_version).filter(|s| !s.is_empty()),
                rule_id: Some(rule_id).filter(|s| !s.is_empty()),
                rule_name: Some(rule_name).filter(|s| !s.is_empty()),
                rule_rev: Some(rule_rev).filter(|s| !s.is_empty()),
                rule_confidence: Some(rule_confidence).filter(|s| !s.is_empty()),
                alert_sha256: Some(rec.alert_sha256.clone()).filter(|s| !s.is_empty()),
            }),
            ..Default::default()
        };
        if !rec.time.is_empty() {
            f.timestamp = Some(rec.time.clone());
        }
        if !self.keep("EXTERNAL_ALERT", &id, rec) {
            return Vec::new();
        }
        if let Some(sealed) = &self.opts.sealed {
            if !sealed(&rec.ref_) {
                f.description.push_str(" The alert was read from an --endpoint path and is not sealed in the case (external, unsealed).");
            }
        }
        if let Some(src) = self.opts.sources.get(&rec.lineage) {
            f.related
                .push(format!("the line the alert fired on is sealed at {src}"));
        }
        vec![f]
    }

    fn alert_rules(&mut self, rec: &Record) -> Vec<Finding> {
        let mut out = Vec::new();
        for ri in 0..self.rules.len() {
            let rule = self.rules[ri].clone();
            if rule.match_.correlation.is_some() {
                continue;
            }
            let Some(ls) = &rule.match_.logsource else {
                continue;
            };
            let Some(product) = &ls.product else { continue };
            if product != &rec.source && !rp::engine_sources(product).contains(&rec.source) {
                continue;
            }
            let ev = record_to_event(rec);
            if rp::apply(
                &[Pack {
                    pack: String::new(),
                    version: String::new(),
                    attribution: None,
                    rules: vec![rule.clone()],
                }],
                &[ev],
            )
            .is_empty()
            {
                continue;
            }
            if !self.keep(&rule.id, &alert_identity(rec), rec) {
                continue;
            }
            let mut f = Finding {
                rule_id: rule.id.clone(),
                severity: rule.severity.clone(),
                title: rule.title.clone(),
                description: format!(
                    "{} Matched on an imported alert, not on bytes AgentDFIR read: {}",
                    rule.description.trim(),
                    trim_str(&rec.detection, 300)
                )
                .trim()
                .to_string(),
                evidence_refs: vec![rec.ref_.clone()],
                status: STATE_UNKNOWN.into(),
                endpoint_corroboration: STATE_UNKNOWN.into(),
                source_kind: Some("external_alert".into()),
                proof_grade: Some(agentdfir_schema::PROOF_EXTERNAL_UNVERIFIED.into()),
                attribution: Some(unknown_attribution()),
                mitre_atlas: rule.mitre_atlas.clone(),
                mitre_attack: rule.mitre_attack.clone(),
                false_positive_notes: Some(rule.false_positive.clone()).filter(|s| !s.is_empty()),
                ..Default::default()
            };
            if !rec.time.is_empty() {
                f.timestamp = Some(rec.time.clone());
            }
            out.push(f);
        }
        out
    }

    /// Evaluate one record. Single-event rules answer at once.
    pub fn feed(&mut self, rec: Record) -> Vec<Finding> {
        self.res.records += 1;
        if is_external_alert(&rec) {
            let mut out = self.external_alert(&rec);
            out.extend(self.alert_rules(&rec));
            return out;
        }
        if rec.time.is_empty() {
            self.res.no_event_time += 1;
        }
        let ev = record_to_event(&rec);
        let mut out = Vec::new();
        for ri in 0..self.rules.len() {
            let rule = self.rules[ri].clone();
            if rule.match_.correlation.is_some() {
                continue;
            }
            let Some(ls) = &rule.match_.logsource else {
                continue;
            };
            if !logsource_matches(ls, &rec) {
                continue;
            }
            let hits = rp::apply(
                &[Pack {
                    pack: String::new(),
                    version: String::new(),
                    attribution: None,
                    rules: vec![rule.clone()],
                }],
                std::slice::from_ref(&ev),
            );
            if hits.is_empty() {
                continue;
            }
            let id = event_identity(&rec);
            if !self.keep(&rule.id, &id, &rec) {
                continue;
            }
            out.push(self.native_finding(&rule, &rec, ""));
        }
        out
    }

    /// Flush held state; the offline path feeds in event-time order, so
    /// there is nothing held back.
    pub fn flush(&mut self) -> Vec<Finding> {
        Vec::new()
    }

    pub fn result(&self) -> ExternalResult {
        self.res.clone()
    }
}

fn sev_rank(s: &str) -> usize {
    match s {
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

fn logsource_matches(ls: &rp::Logsource, rec: &Record) -> bool {
    if let Some(product) = &ls.product {
        if !product.is_empty()
            && product != &rec.source
            && !rp::engine_sources(product).contains(&rec.source)
        {
            return false;
        }
    }
    if let Some(category) = &ls.category {
        if !category.is_empty() {
            let kind = match category.as_str() {
                "process_creation" => "process",
                "file_event" => "file",
                "dns_query" => "dns",
                "registry_set" => "registry",
                "external_alert" => "external_alert",
                _ => category.as_str(),
            };
            if kind != rec.kind {
                return false;
            }
        }
    }
    if let Some(service) = &ls.service {
        if !service.is_empty() && service != &rec.source {
            return false;
        }
    }
    true
}

fn alert_identity(rec: &Record) -> String {
    if !rec.alert_sha256.is_empty() {
        format!("alert:{}", rec.alert_sha256)
    } else {
        event_identity(rec)
    }
}

fn event_identity(rec: &Record) -> String {
    for keys in [
        &["Computer", "Channel", "EventRecordID"][..],
        &["eventID"][..],
        &["insertId"][..],
        &["uuid"][..],
    ] {
        let mut parts = Vec::new();
        let mut ok = true;
        for k in keys {
            match rec.raw.get(*k) {
                Some(v) if !v.is_empty() => parts.push(v.join(",")),
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return format!("id:{}", parts.join("/"));
        }
    }
    format!("sha256:{}", raw_digest(rec))
}

fn raw_digest(rec: &Record) -> String {
    use agentdfir_endpoint::sha256_hex;
    let mut s = format!("{} \0 {} \0", rec.host, rec.time);
    if rec.raw.is_empty() {
        s.push_str(&format!(
            "{} \0 {} \0 {}",
            rec.source, rec.ref_, rec.cmdline
        ));
    } else {
        for (k, v) in &rec.raw {
            s.push_str(&format!("{k} \0 {v:?} \0"));
        }
    }
    sha256_hex(s.as_bytes())
}

#[allow(dead_code)]
fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Build the rulepack event a record is matched against: its raw fields
/// plus the normalized fields the packs read.
pub fn record_to_event(rec: &Record) -> RpEvent {
    let mut fields: BTreeMap<String, Vec<String>> = rec.raw.clone();
    let put = |fields: &mut BTreeMap<String, Vec<String>>, k: &str, v: &str| {
        if !v.is_empty() {
            fields.entry(k.to_string()).or_default().push(v.to_string());
        }
    };
    put(&mut fields, "time", &rec.time);
    put(&mut fields, "kind", &rec.kind);
    put(&mut fields, "source", &rec.source);
    put(&mut fields, "ref", &rec.ref_);
    put(&mut fields, "exe", &rec.exe);
    put(&mut fields, "cmdline", &rec.cmdline);
    put(&mut fields, "parent_exe", &rec.parent_exe);
    put(&mut fields, "user", &rec.user);
    put(&mut fields, "dest_ip", &rec.dest_ip);
    put(&mut fields, "dest_host", &rec.dest_host);
    put(&mut fields, "file_path", &rec.file_path);
    put(&mut fields, "file_op", &rec.file_op);
    put(&mut fields, "url", &rec.url);
    put(&mut fields, "provider", &rec.provider);
    put(&mut fields, "operation", &rec.operation);
    put(&mut fields, "resource", &rec.resource);
    put(&mut fields, "source_ip", &rec.source_ip);
    put(&mut fields, "host", &rec.host);
    put(&mut fields, "message", &rec.message);
    put(&mut fields, "detection", &rec.detection);
    put(&mut fields, "subject_user", &rec.subject_user);
    put(&mut fields, "logon_type", &rec.logon_type);
    put(&mut fields, "cwd", &rec.cwd);
    put(&mut fields, "container_id", &rec.container_id);
    put(&mut fields, "container_name", &rec.container_name);
    put(&mut fields, "container_image", &rec.container_image);
    put(&mut fields, "pod", &rec.pod);
    put(&mut fields, "k8s_namespace", &rec.k8s_namespace);
    put(&mut fields, "exec_id", &rec.exec_id);
    put(&mut fields, "parent_exec_id", &rec.parent_exec_id);
    put(&mut fields, "uid", &rec.uid);
    put(&mut fields, "euid", &rec.euid);
    put(&mut fields, "value_name", &rec.value_name);
    put(&mut fields, "details", &rec.details);
    put(&mut fields, "answers", &rec.answers);
    put(&mut fields, "failed", &rec.failed);
    if rec.pid != 0 {
        put(&mut fields, "pid", &rec.pid.to_string());
    }
    if rec.ppid != 0 {
        put(&mut fields, "ppid", &rec.ppid.to_string());
    }
    if rec.dest_port != 0 {
        put(&mut fields, "dest_port", &rec.dest_port.to_string());
    }
    RpEvent {
        id: rec.ref_.clone(),
        time: rec.time.clone(),
        source: rec.source.clone(),
        kind: rec.kind.clone(),
        fields,
        command: rec.cmdline.clone(),
        summary: rec.message.clone(),
        content: rec.detection.clone(),
        file_op: rec.file_op.clone(),
    }
}

/// Prepare the fields rules of packs for evaluation.
pub fn new_external_engine(packs: &[Pack], opts: ExternalOptions) -> ExternalEngine {
    let opts = opts.resolved();
    let mut rules = Vec::new();
    let mut coverage = Vec::new();
    for pack in packs {
        for rule in &pack.rules {
            if rule.match_.kind != "fields" {
                continue;
            }
            if rule.match_.logsource.is_none() {
                coverage.push(HostRuleCoverage {
                    rule: rule.id.clone(),
                    evaluated: false,
                    missing: "fields rule without a logsource".into(),
                    ..Default::default()
                });
                continue;
            }
            rules.push(rule.clone());
        }
    }
    let rule_count = rules.len();
    let mut engine = ExternalEngine {
        opts,
        rules,
        seen: vec![false; 0],
        dedup: HashMap::new(),
        dedup_order: Vec::new(),
        res: ExternalResult {
            rules: rule_count,
            coverage,
            ..Default::default()
        },
    };
    engine.seen = vec![false; engine.rules.len()];
    engine
}

/// Go-named alias for [`new_external_engine`].
#[allow(non_snake_case)]
pub fn NewExternalEngine(packs: &[Pack], opts: ExternalOptions) -> ExternalEngine {
    new_external_engine(packs, opts)
}

/// Run the fields rules of packs over records, in event-time order
/// (external alerts last, so each can find the native finding on its
/// event whichever was logged first).
pub fn evaluate_external(recs: &[Record], packs: &[Pack], opts: ExternalOptions) -> ExternalResult {
    let mut sorted: Vec<Record> = recs.to_vec();
    sorted.sort_by(|a, b| {
        let (ai, aj) = (is_external_alert(a), is_external_alert(b));
        if ai != aj {
            return aj.cmp(&ai);
        }
        cmp_key(
            key_of_record(a).unwrap_or((0, 0)),
            key_of_record(b).unwrap_or((0, 0)),
        )
    });
    let mut engine = new_external_engine(packs, opts);
    let mut out = Vec::new();
    for r in &sorted {
        out.extend(engine.feed(r.clone()));
    }
    out.extend(engine.flush());
    // A native finding on a corroborated record also cites the tool call.
    for f in &mut out {
        if f.source_kind.as_deref() != Some("external_alert") {
            if let Some(first) = f.evidence_refs.first().cloned() {
                if let Some(c) = engine.opts.corroborated.get(&first) {
                    f.evidence_refs.push(c.event_ref.clone());
                    f.related.push(format!(
                        "the record corroborated the transcript tool call at {}",
                        c.event_ref
                    ));
                    if let Some(attr) = &c.attribution {
                        f.attribution = Some(attr.clone());
                    }
                }
            }
        }
    }
    let mut res = engine.result();
    res.findings = out;
    res
}

/// Go-named alias for [`evaluate_external`].
#[allow(non_snake_case)]
pub fn EvaluateExternal(recs: &[Record], packs: &[Pack], opts: ExternalOptions) -> ExternalResult {
    evaluate_external(recs, packs, opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdfir_rulepack::{FieldCond, Logsource, Match, Pack, Rule};

    fn fields_rule(id: &str, product: &str, field: &str, value: &str) -> Rule {
        Rule {
            id: id.into(),
            title: id.into(),
            severity: "HIGH".into(),
            match_: Match {
                kind: "fields".into(),
                logsource: Some(Logsource {
                    product: Some(product.into()),
                    category: Some("process_creation".into()),
                    service: None,
                }),
                condition: Some("sel".into()),
                selections: BTreeMap::from([(
                    "sel".into(),
                    vec![vec![FieldCond {
                        field: Some(field.into()),
                        mods: vec!["contains".into()],
                        values: vec![value.into()],
                        null: false,
                    }]],
                )]),
                ..Default::default()
            },
            description: String::new(),
            confidence: String::new(),
            false_positive: String::new(),
            references: Vec::new(),
            mitre_atlas: None,
            mitre_attack: None,
        }
    }

    #[test]
    fn evaluate_external_matches_fields_rule() {
        let pack = Pack {
            pack: "test".into(),
            version: "1".into(),
            attribution: None,
            rules: vec![fields_rule("R1", "linux", "cmdline", "curl")],
        };
        let rec = {
            let mut r = Record::default();
            r.kind = "process".into();
            r.source = "auditd".into();
            r.cmdline = "curl https://example.com".into();
            r.time = "2026-01-01T00:00:00Z".into();
            r.ref_ = "log:1".into();
            r
        };
        let res = evaluate_external(&[rec], &[pack], ExternalOptions::default());
        assert_eq!(res.rules, 1);
        assert_eq!(res.records, 1);
        assert!(!res.findings.is_empty(), "{res:?}");
        assert_eq!(res.findings[0].rule_id, "R1");
    }

    #[test]
    fn evaluate_external_dedupes_same_rule() {
        let pack = Pack {
            pack: "test".into(),
            version: "1".into(),
            attribution: None,
            rules: vec![fields_rule("R1", "linux", "cmdline", "curl")],
        };
        let mk = |t: &str| {
            let mut r = Record::default();
            r.kind = "process".into();
            r.source = "auditd".into();
            r.cmdline = "curl https://example.com".into();
            r.time = t.into();
            r.ref_ = "log:1".into();
            r
        };
        let res = evaluate_external(
            &[mk("2026-01-01T00:00:00Z"), mk("2026-01-01T00:00:00Z")],
            &[pack],
            ExternalOptions::default(),
        );
        assert_eq!(res.findings.len(), 1);
        assert_eq!(res.suppressed_total, 1);
    }

    #[test]
    fn external_alert_finding() {
        let rec = {
            let mut r = Record::default();
            r.kind = "external-alert".into();
            r.source = "suricata".into();
            r.detection = "ET SCAN".into();
            r.time = "2026-01-01T00:00:00Z".into();
            r.ref_ = "alert:1".into();
            r
        };
        let res = evaluate_external(&[rec], &[], ExternalOptions::default());
        assert_eq!(res.external_alerts, 1);
        assert_eq!(res.findings[0].rule_id, "EXTERNAL_ALERT");
    }

    #[test]
    fn corroboration_index_keys_by_record_ref() {
        let ev = Event {
            event_id: "e1".into(),
            source_logical_path: Some("transcript".into()),
            source_line: 3,
            ..Default::default()
        };
        let m = crate::Match {
            event_id: "e1".into(),
            record: {
                let mut r = Record::default();
                r.ref_ = "log:9".into();
                r
            },
            ..Default::default()
        };
        let idx = corroboration_index(&[m], &[ev]);
        assert!(idx.contains_key("log:9"));
    }
}
